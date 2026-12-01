package org.pqchat.dht.traffic

import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.PQChatApplication
import org.pqchat.dht.debug.SecureLog
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.ui.util.BatteryOptimizationHelper
import org.pqchat.dht.ui.util.NotificationHelper
import java.util.concurrent.TimeUnit

/**
 * Background WorkManager worker executed during Doze mode and periodic background windows.
 *
 * Audited for Android 15 (targetSdk 35) Doze restrictions:
 * - Promotes to a `FOREGROUND_SERVICE_TYPE_DATA_SYNC` foreground notification via [getForegroundInfo]
 *   and [setForeground] (with fail-safe handling for background start restrictions).
 * - Coalesces inbound DHT batch polling with bounded [PoissonTrafficGenerator] ticks in a single
 *   radio wake window guided by [BatteryOptimizationHelper.evaluatePowerProfile].
 * - Enforces a strict [MAX_DATASYNC_WORKER_DURATION_MS] execution cap to preserve the 6-hour
 *   rolling Android 15 `dataSync` foreground service budget.
 */
class PollingWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun getForegroundInfo(): ForegroundInfo {
        return createForegroundInfo(applicationContext)
    }

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val app = applicationContext as? PQChatApplication
        val repository = app?.repository
        if (repository == null) {
            SecureLog.e(TAG, "PQChatApplication repository not initialized, aborting worker")
            return@withContext Result.failure()
        }

        val powerProfile = BatteryOptimizationHelper.evaluatePowerProfile(applicationContext)
        val hasPendingOutbound = try {
            app.trafficGenerator.outboundPoissonQueue.peek() != null ||
                app.trafficGenerator.pendingAckQueue.peek() != null
        } catch (_: Throwable) {
            false
        }

        if (powerProfile.allowForegroundDataSyncPromotion || hasPendingOutbound) {
            try {
                setForeground(createForegroundInfo(applicationContext))
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalStateException) {
                // Android 12-15 ForegroundServiceStartNotAllowedException when started from deep Doze
                SecureLog.w(TAG, "Deferred dataSync FGS promotion in background/Doze (${e.javaClass.simpleName}); running bounded pass")
            } catch (e: Throwable) {
                SecureLog.w(TAG, "Unable to promote PollingWorker to dataSync foreground (${e.javaClass.simpleName})")
            }
        }

        return@withContext try {
            val policy = app.settingsManager.getRepublishPolicy()

            val completedWithinBudget = withTimeoutOrNull(MAX_DATASYNC_WORKER_DURATION_MS) {
                // 1. Poll incoming contact and group slots via constant-size decoy-padded batch
                repository.pollConstantBatch(null)

                // 2. Check pending ACKs
                repository.checkPendingAcks()

                // 3. Keep Poisson cover/outbound shaping uninterrupted during Doze while coalescing radio wakeups
                if (app.dualStackClient.torTransportMode != TorTransportMode.BLOCKED_ERROR) {
                    executeDozePoissonPass(app.trafficGenerator, powerProfile)
                }

                // 4. Retransmit unconfirmed group control frames (Invites & Rekeys) for offline members
                repository.retransmitUnconfirmedGroupControls(policy)

                // 5. Mark any messages that expired offline in Room DB
                repository.expireOutdatedPendingMessages(policy.maxTtlMs)
                true
            }

            if (completedWithinBudget == null) {
                SecureLog.w(TAG, "PollingWorker hit ${MAX_DATASYNC_WORKER_DURATION_MS}ms dataSync safety cap; yielding cleanly")
            }

            // 6. Keep Doze alarm synced for maintenance windows even if timeout occurred
            app.pollingScheduler.scheduleNextDozeAlarm()

            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            SecureLog.e(TAG, "Error during PollingWorker background execution", e)
            Result.retry()
        }
    }

    class RepublishTask(
        val messageId: Long,
        val contactId: String,
        val target: ByteArray,
        val payload: ByteArray,
        edPrivateKeySeed: ByteArray,
        val seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        val initialSentTimestamp: Long = System.currentTimeMillis(),
        var lastRepublishedTimestamp: Long = initialSentTimestamp,
        val intervalMs: Long = 60_000L,
        val maxRetries: Int = 40,
        var currentAttempts: Int = 0
    ) {
        val edPrivateKeySeed: ByteArray = edPrivateKeySeed.copyOf()

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is RepublishTask) return false
            return messageId == other.messageId && contactId == other.contactId
        }

        override fun hashCode(): Int = messageId.hashCode()
    }

    companion object {
        private const val TAG = "PollingWorker"
        const val WORK_NAME = "PQChatPollingWorker"
        const val REPUBLISH_WORK_NAME = "PQChatRepublishWorker"
        const val TAG_REPUBLISH = "republish_work"
        const val MAX_DATASYNC_WORKER_DURATION_MS = 180_000L

        private val republishTasks = java.util.concurrent.ConcurrentHashMap<Long, RepublishTask>()

        /**
         * Builds the `FOREGROUND_SERVICE_TYPE_DATA_SYNC` notification wrapper used by WorkManager
         * when promoting [PollingWorker] on Android 12–15.
         */
        fun createForegroundInfo(context: Context): ForegroundInfo {
            val isBatteryOptimized = !BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context)
            val notification = NotificationHelper.createPollingWorkerForegroundNotification(
                context = context,
                isBatteryOptimized = isBatteryOptimized
            )
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ForegroundInfo(
                    NotificationHelper.POLLING_WORKER_NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            } else {
                ForegroundInfo(NotificationHelper.POLLING_WORKER_NOTIFICATION_ID, notification)
            }
        }

        /**
         * Executes coalesced [PoissonTrafficGenerator] ticks inside an already-awake Doze maintenance
         * window so Poisson cover traffic and queued messages continue without extra modem wakeups.
         */
        suspend fun executeDozePoissonPass(
            trafficGenerator: PoissonTrafficGenerator,
            powerProfile: BatteryOptimizationHelper.PowerProfile
        ): Int {
            var emitted = 0
            val maxTicks = if (powerProfile.coalescePoissonTicks) 1 else 2
            for (i in 0 until maxTicks) {
                if (i > 0 && trafficGenerator.outboundPoissonQueue.peek() == null &&
                    trafficGenerator.pendingAckQueue.peek() == null
                ) {
                    break
                }
                val event = trafficGenerator.processCoverTrafficTick(delayMs = 0L)
                if (event.payloadSize > 0) {
                    emitted++
                }
            }
            return emitted
        }

        fun registerRepublishTask(task: RepublishTask) {
            // Remove any older republish task for the same contact targeting the exact same DHT slot to prevent self-clobbering
            val iterator = republishTasks.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.value.contactId == task.contactId && entry.value.target.contentEquals(task.target) && entry.key != task.messageId) {
                    iterator.remove()
                }
            }
            republishTasks[task.messageId] = task
        }

        fun unregisterRepublishTask(messageId: Long): RepublishTask? {
            return republishTasks.remove(messageId)
        }

        fun isRepublishTaskRegistered(messageId: Long): Boolean {
            return republishTasks.containsKey(messageId)
        }

        fun getRegisteredRepublishTasks(): List<RepublishTask> {
            return republishTasks.values.toList()
        }

        fun clearRepublishTasks() {
            republishTasks.clear()
        }

        suspend fun executeRepublishPass(
            dhtClient: DhtClient,
            policy: RepublishPolicy = RepublishPolicy(),
            currentTimeMs: Long = System.currentTimeMillis(),
            onMessageExpired: (suspend (messageId: Long) -> Unit)? = null
        ): Int {
            var count = 0
            val tasks = republishTasks.values.toList()
            for (task in tasks) {
                // Group control frames (Invites, Rekeys, Bundles) use negative task IDs and are handled by repository.retransmitUnconfirmedGroupControls
                if (task.messageId < 0) continue
                val age = (currentTimeMs - task.initialSentTimestamp).coerceAtLeast(0L)
                if (policy.isExpired(age)) {
                    republishTasks.remove(task.messageId)
                    onMessageExpired?.invoke(task.messageId)
                    continue
                }

                if (task.currentAttempts >= task.maxRetries) {
                    republishTasks.remove(task.messageId)
                    continue
                }

                val interval = policy.getIntervalForAge(age)
                val timeSinceLast = if (task.lastRepublishedTimestamp == 0L) {
                    Long.MAX_VALUE
                } else {
                    (currentTimeMs - task.lastRepublishedTimestamp).coerceAtLeast(0L)
                }

                if (timeSinceLast >= interval) {
                    val tStart = System.currentTimeMillis()
                    val ok = dhtClient.putMutable(
                        target = task.target,
                        v = task.payload,
                        seq = task.seq,
                        salt = null,
                        sk = task.edPrivateKeySeed
                    )
                    val rttMs = System.currentTimeMillis() - tStart
                    try {
                        org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager.recordPacketEvent(
                            role = org.pqchat.dht.research.PacketRole.OWN_REPUBLISH,
                            target = task.target,
                            seqNum = task.seq,
                            payloadBytes = task.payload.size,
                            rttMs = rttMs,
                            nodesQueried = dhtClient.lastNodesQueried,
                            nodesResponded = dhtClient.lastNodesResponded,
                            lookupHops = dhtClient.lastLookupHops,
                            success = ok,
                            republishAttempt = task.currentAttempts + 1,
                            messageAgeMs = age
                        )
                    } catch (_: Throwable) {}

                    if (ok) {
                        task.lastRepublishedTimestamp = currentTimeMs
                        task.currentAttempts++
                        count++
                    }
                }
            }
            return count
        }

        fun buildPeriodicWorkRequest(intervalMinutes: Long): PeriodicWorkRequest {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            return PeriodicWorkRequestBuilder<PollingWorker>(
                intervalMinutes.coerceAtLeast(15L), TimeUnit.MINUTES
            )
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
                .addTag(TAG_REPUBLISH)
                .build()
        }

        fun scheduleRepublishWork(context: Context, intervalMinutes: Long) {
            RepublishWorker.scheduleRepublishWork(context, intervalMinutes)
        }

        fun cancelRepublishWork(context: Context) {
            RepublishWorker.cancelRepublishWork(context)
        }

        fun buildDozeAwarePeriodicWorkRequest(
            context: Context,
            baseIntervalMinutes: Long = 15L
        ): PeriodicWorkRequest {
            val powerProfile = BatteryOptimizationHelper.evaluatePowerProfile(context, baseIntervalMinutes)
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(powerProfile.isPowerSaveMode)
                .build()

            return PeriodicWorkRequestBuilder<PollingWorker>(
                powerProfile.recommendedPollIntervalMinutes, TimeUnit.MINUTES
            )
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
                .build()
        }

        fun enqueuePeriodicWork(context: Context, intervalMinutes: Long = 15L) {
            try {
                val periodicWork = buildDozeAwarePeriodicWorkRequest(context, intervalMinutes)

                WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                    WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    periodicWork
                )
            } catch (e: Throwable) {
                SecureLog.w(TAG, "Failed to enqueue periodic work (e.g. in test environment)", e)
            }
        }

        fun cancelPeriodicWork(context: Context) {
            try {
                WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
            } catch (e: Throwable) {
                SecureLog.w(TAG, "Failed to cancel periodic work", e)
            }
        }

        fun enqueueImmediateOneShot(context: Context) {
            try {
                val constraints = Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()

                val oneShot = OneTimeWorkRequestBuilder<PollingWorker>()
                    .setConstraints(constraints)
                    .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
                    .build()

                WorkManager.getInstance(context).enqueue(oneShot)
            } catch (e: Throwable) {
                SecureLog.w(TAG, "Failed to enqueue one-shot work", e)
            }
        }
    }
}
