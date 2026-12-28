package org.pqchat.dht.traffic

import android.content.Context
import androidx.work.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.pqchat.dht.PQChatApplication
import org.pqchat.dht.debug.SecureLog
import org.pqchat.dht.dht.leaf.DhtClient
import java.util.concurrent.TimeUnit

/**
 * Dedicated WorkManager periodic worker refreshing unacknowledged messages every 60–90 minutes.
 * Operates independently from the incoming polling loop according to AGENTS.md spec.
 *
 * Architecture requirements:
 * - Refreshes unacknowledged DHT messages (BEP 44 mutable items) every 60–90 minutes to prevent node eviction (~2h).
 * - Verifies pending ACKs before republishing.
 * - Expires messages exceeding TTL (48h) and sets status to "EXPIRED_OFFLINE" / "EXPIRED_DHT".
 * - When all messages are delivered or expired, cancels periodic republish work to prevent radio wakeups.
 */
class RepublishWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    /**
     * Expires outdated offline messages, checks pending ACKs, retransmits unconfirmed group
     * controls, executes a backoff republish pass, and updates the WorkManager republish schedule.
     *
     * @return `Result.success()` on completion, `Result.failure()` if uninitialized, or `Result.retry()` on failure.
     */
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val app = applicationContext as? PQChatApplication
        val repository = app?.repository
        if (repository == null) {
            SecureLog.e("RepublishWorker", "PQChatApplication repository not initialized, aborting worker")
            return@withContext Result.failure()
        }
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            return@withContext Result.success()
        }

        try {
            val settingsManager = app.settingsManager
            val policy = settingsManager.getRepublishPolicy()

            // 1. Mark any messages that expired offline in Room DB
            repository.expireOutdatedPendingMessages(policy.maxTtlMs)

            // 2. Check pending ACKs before republishing (in case an ACK arrived)
            repository.checkPendingAcks()

            // 2b. Retransmit unconfirmed group control frames (Invites & Rekeys) for offline members
            repository.retransmitUnconfirmedGroupControls(policy)

            // 2c. Refill durable DHT outbox records due for refresh or retry
            repository.publishPendingDhtWrites()

            // 3. Execute periodic republish pass with Exponential Backoff (60-90m tiers)
            repository.republishUnacknowledgedMessages(policy = policy)

            // 3b. Execute blind cooperative republish pass for cached third-party BEP-44 records
            if (app.dualStackClient.torTransportMode != org.pqchat.dht.dht.leaf.TorTransportMode.BLOCKED_ERROR) {
                executeBlindRepublishPass(
                    dhtClient = repository.dhtLeafNode,
                    blindRepublishPool = repository.blindRepublishPool,
                    trafficGenerator = app.trafficGenerator,
                    isCrowdsourcedEnabled = settingsManager.isCrowdsourcedRepublishEnabled.value
                )
            }

            // 4. Update republish WorkManager schedule (adjust interval or cancel if empty)
            app.pollingScheduler.applyRepublishSchedule(policy = policy)

            Result.success()
        } catch (e: Exception) {
            SecureLog.e("RepublishWorker", "Error during RepublishWorker background execution", e)
            Result.retry()
        }
    }

    /** Companion constants and WorkManager scheduling helpers for [RepublishWorker]. */
    companion object {
        /** Unique WorkManager name for periodic republish execution. */
        const val WORK_NAME = "PQChatRepublishPeriodicWorker"

        /** WorkManager tag applied to periodic republish work requests. */
        const val TAG_REPUBLISH = "republish_work"

        /** Default repeat interval in minutes (75 min with 15 min flex for a 60–90 min window). */
        const val DEFAULT_INTERVAL_MINUTES = 75L // 60–90 min window (75m ± 15m flex)

        /**
         * Enqueues or updates the unique periodic [RepublishWorker] with a 15-minute flex interval.
         *
         * @param context Android application context.
         * @param intervalMinutes Requested repeat interval in minutes (clamped to >= 15).
         */
        fun scheduleRepublishWork(context: Context, intervalMinutes: Long = DEFAULT_INTERVAL_MINUTES) {
            try {
                // Ensure interval is within 60–90 minutes range (constrained by minimum 15m)
                val targetInterval = intervalMinutes.coerceAtLeast(15L)
                val constraints = Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()

                val workRequest = PeriodicWorkRequestBuilder<RepublishWorker>(
                    targetInterval, TimeUnit.MINUTES,
                    15L, TimeUnit.MINUTES // 15m flex window -> executes every 60-90 minutes
                )
                    .setConstraints(constraints)
                    .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
                    .addTag(TAG_REPUBLISH)
                    .build()

                WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                    WORK_NAME,
                    ExistingPeriodicWorkPolicy.UPDATE,
                    workRequest
                )
            } catch (e: Throwable) {
                SecureLog.w("RepublishWorker", "Failed to schedule republish work", e)
            }
        }

        /**
         * Cancels the unique periodic republish work identified by [WORK_NAME].
         *
         * @param context Android application context.
         */
        fun cancelRepublishWork(context: Context) {
            try {
                WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
            } catch (e: Throwable) {
                SecureLog.w("RepublishWorker", "Failed to cancel republish work", e)
            }
        }

        /**
         * Delegates execution of republish pass to PollingWorker static task pool.
         */
        suspend fun executeRepublishPass(
            dhtClient: DhtClient,
            policy: RepublishPolicy = RepublishPolicy(),
            currentTimeMs: Long = System.currentTimeMillis(),
            onMessageExpired: (suspend (messageId: Long) -> Unit)? = null,
            strictPoissonShaping: Boolean = false,
            outboundQueue: OutboundPoissonQueue? = null,
            onEnqueueRepublish: (suspend (PollingWorker.RepublishTask, Long) -> Boolean)? = null
        ): Int {
            return PollingWorker.executeRepublishPass(
                dhtClient = dhtClient,
                policy = policy,
                currentTimeMs = currentTimeMs,
                onMessageExpired = onMessageExpired,
                strictPoissonShaping = strictPoissonShaping,
                outboundQueue = outboundQueue,
                onEnqueueRepublish = onEnqueueRepublish
            )
        }

        /**
         * Executes a blind cooperative republishing pass for cached third-party BEP-44 entries
         * in [blindRepublishPool], optionally scheduling the emission through [trafficGenerator]
         * according to its Poisson inter-arrival distribution.
         *
         * @param dhtClient DHT client used when emitting directly without [trafficGenerator].
         * @param blindRepublishPool Cache of verified third-party BEP-44 mutable records.
         * @param trafficGenerator Optional Poisson traffic generator used for shaped emission.
         * @param isCrowdsourcedEnabled Whether blind crowdsourced republishing is enabled.
         * @param delayBeforeEmit When `true` and [trafficGenerator] is provided, suspends for one
         * computed Poisson interval before ticking.
         * @param currentTimeMs Current epoch timestamp in milliseconds for TTL evaluation.
         * @return `true` if a third-party record was blindly republished, `false` otherwise.
         */
        suspend fun executeBlindRepublishPass(
            dhtClient: DhtClient,
            blindRepublishPool: BlindRepublishPool,
            trafficGenerator: PoissonTrafficGenerator? = null,
            isCrowdsourcedEnabled: Boolean = true,
            delayBeforeEmit: Boolean = false,
            currentTimeMs: Long = System.currentTimeMillis()
        ): Boolean {
            if (!isCrowdsourcedEnabled || !blindRepublishPool.isEnabled) return false
            if (blindRepublishPool.size(currentTimeMs) == 0) return false
            if (trafficGenerator != null) {
                if (!delayBeforeEmit && trafficGenerator.isStrictShapingActive() &&
                    (trafficGenerator.isLoopRunning || trafficGenerator.nextScheduledTickAtMs > 0L)
                ) {
                    val event = trafficGenerator.processScheduledTickIfDue(currentTimeMs) ?: return false
                    return event.isBlindRepublish && event.success && event.payloadSize > 0
                }
                val delayMs = if (delayBeforeEmit) {
                    trafficGenerator.computeNextIntervalMs().also { kotlinx.coroutines.delay(it) }
                } else {
                    0L
                }
                val event = trafficGenerator.processCoverTrafficTick(delayMs = delayMs)
                return event.isBlindRepublish && event.success && event.payloadSize > 0
            }
            val entry = blindRepublishPool.sampleRandomEntry(currentTimeMs) ?: return false
            return dhtClient.putMutablePreSigned(
                target = entry.target,
                v = entry.v,
                seq = entry.seq,
                salt = entry.salt,
                pk = entry.publicKey,
                sig = entry.sig,
                skipLocalStore = true
            )
        }
    }
}
