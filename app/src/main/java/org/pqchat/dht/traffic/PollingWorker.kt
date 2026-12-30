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

    /**
     * Provides the `DATA_SYNC` [ForegroundInfo] required by WorkManager when promoting
     * this worker to a foreground service.
     *
     * @return Configured [ForegroundInfo] for the polling notification.
     */
    override suspend fun getForegroundInfo(): ForegroundInfo {
        return createForegroundInfo(applicationContext)
    }

    /**
     * Executes a bounded Doze/background DHT poll, processes pending ACKs, runs a coalesced
     * Poisson tick if Tor is available, retransmits unconfirmed group controls, and expires
     * outdated offline messages before rescheduling the next Doze alarm.
     *
     * @return `Result.success()` on completion, `Result.failure()` if uninitialized, or `Result.retry()` on transient error.
     */
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val app = applicationContext as? PQChatApplication
        val repository = app?.repository
        if (repository == null) {
            SecureLog.e(TAG, "PQChatApplication repository not initialized, aborting worker")
            return@withContext Result.failure()
        }
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            return@withContext Result.success()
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

    /**
     * Metadata and signed payload state for an unacknowledged outbound DHT message
     * tracked for periodic republishing until acknowledged or expired.
     *
     * @property messageId Room database message ID (negative values denote group control frames).
     * @property contactId Recipient contact or group identifier.
     * @property seq Monotonic BEP 44 sequence number.
     * @property initialSentTimestamp Epoch timestamp in milliseconds of the original send attempt.
     * @property lastRepublishedTimestamp Epoch timestamp in milliseconds of the most recent republish.
     * @property intervalMs Configured base republish interval in milliseconds.
     * @property maxRetries Maximum number of republish attempts before giving up.
     * @property currentAttempts Number of republish attempts executed so far.
     */
    class RepublishTask(
        val messageId: Long,
        val contactId: String,
        target: ByteArray,
        payload: ByteArray,
        edPrivateKeySeed: ByteArray,
        val seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        val initialSentTimestamp: Long = System.currentTimeMillis(),
        var lastRepublishedTimestamp: Long = initialSentTimestamp,
        val intervalMs: Long = 60_000L,
        val maxRetries: Int = 40,
        var currentAttempts: Int = 0
    ) {
        /** Defensive copy of the 20-byte BEP 44 DHT target hash. */
        val target: ByteArray = target.copyOf()

        /** Defensive copy of the 900-byte encrypted wire frame bytes. */
        val payload: ByteArray = payload.copyOf()

        /** Defensive copy of the 32-byte Ed25519 private key seed used to re-sign the BEP 44 item. */
        val edPrivateKeySeed: ByteArray = edPrivateKeySeed.copyOf()

        /** Zeroes the cached Ed25519 signing seed and payload bytes in memory. */
        fun zeroSensitiveMemory() {
            edPrivateKeySeed.fill(0)
            payload.fill(0)
        }

        /** Compares tasks by [messageId] and [contactId]. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is RepublishTask) return false
            return messageId == other.messageId && contactId == other.contactId
        }

        /** Computes hash code from [messageId]. */
        override fun hashCode(): Int = messageId.hashCode()
    }

    /** WorkManager scheduling helpers and shared in-memory republish task registry. */
    companion object {
        private const val TAG = "PollingWorker"

        /** Unique WorkManager name for periodic background polling. */
        const val WORK_NAME = "PQChatPollingWorker"

        /** Unique WorkManager name reserved for republish work. */
        const val REPUBLISH_WORK_NAME = "PQChatRepublishWorker"

        /** WorkManager tag applied to republish work requests. */
        const val TAG_REPUBLISH = "republish_work"

        /** Maximum execution duration in milliseconds (3 minutes) per worker run to protect the 6-hour Android 15 `dataSync` budget. */
        const val MAX_DATASYNC_WORKER_DURATION_MS = 180_000L

        private val republishTasks = java.util.concurrent.ConcurrentHashMap<Long, RepublishTask>()
        private val queuedRepublishTaskIds = java.util.concurrent.ConcurrentHashMap.newKeySet<Long>()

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
            if (trafficGenerator.isStrictShapingActive()) {
                val event = if (trafficGenerator.isLoopRunning || trafficGenerator.nextScheduledTickAtMs > 0L) {
                    trafficGenerator.processScheduledTickIfDue()
                } else {
                    trafficGenerator.processCoverTrafficTick(delayMs = 0L)
                }
                return if (event != null && event.payloadSize > 0) 1 else 0
            }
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

        /**
         * Registers a [RepublishTask] in the active pool, replacing and zeroing any older task
         * targeting the exact same `(contactId, target)` DHT slot to prevent self-clobbering.
         *
         * @param task Republish task to register.
         */
        fun registerRepublishTask(task: RepublishTask) {
            // Remove any older republish task for the same contact targeting the exact same DHT slot to prevent self-clobbering
            val iterator = republishTasks.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.value.contactId == task.contactId && entry.value.target.contentEquals(task.target) && entry.key != task.messageId) {
                    iterator.remove()
                    queuedRepublishTaskIds.remove(entry.key)
                    entry.value.zeroSensitiveMemory()
                }
            }
            val previous = republishTasks.put(task.messageId, task)
            if (previous != null && previous !== task) {
                previous.zeroSensitiveMemory()
            }
        }

        /**
         * Removes and returns the registered republish task for [messageId], if present.
         *
         * @param messageId Room message identifier to unregister.
         * @return The removed [RepublishTask], or `null` if not found.
         */
        fun unregisterRepublishTask(messageId: Long): RepublishTask? {
            queuedRepublishTaskIds.remove(messageId)
            return republishTasks.remove(messageId)
        }

        /**
         * Removes and zeroes all registered republish tasks belonging to [contactId].
         *
         * @param contactId Contact identifier whose tasks should be purged.
         * @return Number of tasks removed and wiped.
         */
        fun unregisterRepublishTasksForContact(contactId: String): Int {
            var removed = 0
            val iterator = republishTasks.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.value.contactId == contactId) {
                    iterator.remove()
                    queuedRepublishTaskIds.remove(entry.key)
                    entry.value.zeroSensitiveMemory()
                    removed++
                }
            }
            return removed
        }

        /**
         * Returns `true` if a republish task is currently registered for [messageId].
         *
         * @param messageId Room message identifier to check.
         * @return `true` when registered.
         */
        fun isRepublishTaskRegistered(messageId: Long): Boolean {
            return republishTasks.containsKey(messageId)
        }

        /**
         * Returns a snapshot list of all currently registered [RepublishTask] entries.
         *
         * @return List of registered republish tasks.
         */
        fun getRegisteredRepublishTasks(): List<RepublishTask> {
            return republishTasks.values.toList()
        }

        /** Clears and zeroes all registered republish tasks from the in-memory pool. */
        fun clearRepublishTasks() {
            val iterator = republishTasks.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                iterator.remove()
                queuedRepublishTaskIds.remove(entry.key)
                entry.value.zeroSensitiveMemory()
            }
            queuedRepublishTaskIds.clear()
        }

        /** Marks a previously queued strict-Poisson republish attempt finished and updates counters on success. */
        internal fun markStrictRepublishCompleted(
            task: RepublishTask,
            success: Boolean,
            ageMs: Long,
            dhtClient: DhtClient
        ) {
            queuedRepublishTaskIds.remove(task.messageId)
            try {
                org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager.recordPacketEvent(
                    role = org.pqchat.dht.research.PacketRole.OWN_REPUBLISH,
                    target = task.target,
                    seqNum = task.seq,
                    payloadBytes = task.payload.size,
                    rttMs = 0L,
                    nodesQueried = dhtClient.lastNodesQueried,
                    nodesResponded = dhtClient.lastNodesResponded,
                    lookupHops = dhtClient.lastLookupHops,
                    success = success,
                    republishAttempt = task.currentAttempts + 1,
                    messageAgeMs = ageMs
                )
            } catch (_: Throwable) {}
            if (success) {
                task.lastRepublishedTimestamp = System.currentTimeMillis()
                task.currentAttempts++
            }
        }

        /**
         * Evaluates all registered positive-ID republish tasks against [policy], expires tasks
         * past TTL, and republishes due BEP 44 records via [dhtClient] (or enqueues them into
         * [outboundQueue] / [onEnqueueRepublish] when [strictPoissonShaping] is enabled).
         *
         * @param dhtClient DHT client used to perform mutable `put` operations.
         * @param policy Exponential-backoff and TTL policy governing republish intervals.
         * @param currentTimeMs Current epoch timestamp in milliseconds.
         * @param onMessageExpired Optional callback invoked when a task exceeds [RepublishPolicy.maxTtlMs].
         * @param strictPoissonShaping When `true`, queues due republish frames instead of calling `putMutable` directly.
         * @param outboundQueue Optional queue used when [strictPoissonShaping] is `true` and [onEnqueueRepublish] is unset.
         * @param onEnqueueRepublish Optional hook invoked to enqueue a due task under [strictPoissonShaping].
         * @return Number of records successfully republished (or enqueued in strict mode) in this pass.
         */
        suspend fun executeRepublishPass(
            dhtClient: DhtClient,
            policy: RepublishPolicy = RepublishPolicy(),
            currentTimeMs: Long = System.currentTimeMillis(),
            onMessageExpired: (suspend (messageId: Long) -> Unit)? = null,
            strictPoissonShaping: Boolean = false,
            outboundQueue: OutboundPoissonQueue? = null,
            onEnqueueRepublish: (suspend (RepublishTask, Long) -> Boolean)? = null
        ): Int {
            var count = 0
            val tasks = republishTasks.values.toList()
            for (task in tasks) {
                // Group control frames (Invites, Rekeys, Bundles) use negative task IDs and are handled by repository.retransmitUnconfirmedGroupControls
                if (task.messageId < 0) continue
                val age = (currentTimeMs - task.initialSentTimestamp).coerceAtLeast(0L)
                if (policy.isExpired(age)) {
                    republishTasks.remove(task.messageId)
                    queuedRepublishTaskIds.remove(task.messageId)
                    onMessageExpired?.invoke(task.messageId)
                    continue
                }

                if (task.currentAttempts >= task.maxRetries) {
                    republishTasks.remove(task.messageId)
                    queuedRepublishTaskIds.remove(task.messageId)
                    continue
                }

                val interval = policy.getIntervalForAge(age)
                val timeSinceLast = if (task.lastRepublishedTimestamp == 0L) {
                    Long.MAX_VALUE
                } else {
                    (currentTimeMs - task.lastRepublishedTimestamp).coerceAtLeast(0L)
                }

                if (timeSinceLast >= interval) {
                    if (strictPoissonShaping && (onEnqueueRepublish != null || outboundQueue != null)) {
                        if (!queuedRepublishTaskIds.add(task.messageId)) continue
                        val enqueued = if (onEnqueueRepublish != null) {
                            onEnqueueRepublish(task, age)
                        } else {
                            outboundQueue!!.enqueue(
                                OutboundPoissonFrame(
                                    target = task.target,
                                    payload = task.payload.copyOf(),
                                    seq = task.seq,
                                    salt = null,
                                    sk = task.edPrivateKeySeed.copyOf(),
                                    skipLocalStore = true,
                                    messageId = task.messageId,
                                    contactId = task.contactId,
                                    packetClass = PacketClass.BACKGROUND_COVER,
                                    beforeSend = { isRepublishTaskRegistered(task.messageId) },
                                    onSent = { ok -> markStrictRepublishCompleted(task, ok, age, dhtClient) }
                                )
                            )
                            true
                        }
                        if (enqueued) {
                            count++
                        } else {
                            queuedRepublishTaskIds.remove(task.messageId)
                        }
                        continue
                    }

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

        /**
         * Builds a connected-network [PeriodicWorkRequest] for [PollingWorker] with the
         * given [intervalMinutes] (clamped to WorkManager's 15-minute minimum).
         *
         * @param intervalMinutes Requested repeat interval in minutes.
         * @return Configured [PeriodicWorkRequest].
         */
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

        /**
         * Schedules periodic republish work via [RepublishWorker.scheduleRepublishWork].
         *
         * @param context Android application context.
         * @param intervalMinutes Requested repeat interval in minutes.
         */
        fun scheduleRepublishWork(context: Context, intervalMinutes: Long) {
            RepublishWorker.scheduleRepublishWork(context, intervalMinutes)
        }

        /**
         * Cancels periodic republish work via [RepublishWorker.cancelRepublishWork].
         *
         * @param context Android application context.
         */
        fun cancelRepublishWork(context: Context) {
            RepublishWorker.cancelRepublishWork(context)
        }

        /**
         * Builds a battery- and Doze-aware [PeriodicWorkRequest] using
         * [BatteryOptimizationHelper.evaluatePowerProfile].
         *
         * @param context Android application context.
         * @param baseIntervalMinutes Desired base interval in minutes before power adjustment.
         * @return Configured [PeriodicWorkRequest].
         */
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

        /**
         * Enqueues unique periodic background polling work (`KEEP` policy) if not already scheduled.
         *
         * @param context Android application context.
         * @param intervalMinutes Base repeat interval in minutes.
         */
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

        /**
         * Cancels the unique periodic background polling work identified by [WORK_NAME].
         *
         * @param context Android application context.
         */
        fun cancelPeriodicWork(context: Context) {
            try {
                WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
            } catch (e: Throwable) {
                SecureLog.w(TAG, "Failed to cancel periodic work", e)
            }
        }

        /**
         * Enqueues an expedited one-shot [PollingWorker] execution when network connectivity is available.
         *
         * @param context Android application context.
         */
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
