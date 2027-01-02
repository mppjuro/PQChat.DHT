package org.pqchat.dht.service

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.combine
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.traffic.AdaptivePollingManager
import org.pqchat.dht.traffic.PollingWorker
import org.pqchat.dht.traffic.RepublishPolicy
import org.pqchat.dht.traffic.RepublishTier
import org.pqchat.dht.traffic.WorkScheduleDecision
import org.pqchat.dht.ui.util.NotificationHelper
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Central coordinator for DHT polling intervals and background execution:
 * 10s (Foreground Chat) / 1m (App Active) / 5m (Background Idle) / 15m (Doze Sleep).
 * Orchestrates WorkManager, AlarmManager (setAndAllowWhileIdle), and optional ChatHeadService.
 * @property repository Repository providing DHT contact/message polling and storage operations.
 * @property dhtLeafNode Optional Kademlia DHT leaf client used for adaptive K tuning and keepalives.
 * @property settingsManager Settings store providing user-configured polling and republish intervals.
 */
class PollingScheduler(
    private val context: Context? = null,
    val repository: ChatRepository,
    val dhtLeafNode: DhtClient? = null,
    val settingsManager: AppSettingsManager
) {
    private val schedulerScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val outboxPumpInFlight = AtomicBoolean(false)

    private fun pumpNonStrictOutboxAsync() {
        if (repository.isStrictPoissonShaping() || org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (!outboxPumpInFlight.compareAndSet(false, true)) return
        schedulerScope.launch {
            try {
                if (!repository.isStrictPoissonShaping()) {
                    repository.publishPendingDhtWrites()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            } finally {
                outboxPumpInFlight.set(false)
            }
        }
    }

    /** Adaptive polling state machine and interval controller managed by this scheduler. */
    val pollingManager: AdaptivePollingManager = AdaptivePollingManager(
        onPollRequested = { contactId ->
            pumpNonStrictOutboxAsync()
            repository.checkAndTriggerDeadManSwitch()
            repository.pollConstantBatch(
                focusContactId = contactId,
                batchSize = pollingManager.pollBatchSize
            )
        },
        onIdlePreWarm = { contactId ->
            if (contactId != null) {
                repository.preWarmContactNextTarget(contactId)
            } else {
                repository.preWarmAllContactsNextTargets()
            }
        }
    )

    private val isStarted = AtomicBoolean(false)

    init {
        // Wire Poisson-scheduled NAT keepalive ping (decoupled from active chat open/close)
        pollingManager.onKeepalivePingRequested = {
            dhtLeafNode?.sendKeepalivePing()
        }

        // Wire incoming message notification delivery
        repository.onIncomingMessageDelivered = { contactId, textContent, isImage ->
            handleIncomingMessageDelivered(contactId, textContent, isImage)
        }

        // Keep polling manager intervals synchronized with settings
        schedulerScope.launch {
            settingsManager.intervalForegroundChat.collect { fg ->
                pollingManager.updateIntervals(
                    foreground = fg,
                    appActive = settingsManager.intervalAppActive.value,
                    bgIdle = settingsManager.intervalBackgroundIdle.value,
                    doze = settingsManager.intervalDozeSleep.value
                )
            }
        }
        schedulerScope.launch {
            settingsManager.intervalAppActive.collect { active ->
                pollingManager.updateIntervals(
                    foreground = settingsManager.intervalForegroundChat.value,
                    appActive = active,
                    bgIdle = settingsManager.intervalBackgroundIdle.value,
                    doze = settingsManager.intervalDozeSleep.value
                )
            }
        }
        schedulerScope.launch {
            settingsManager.intervalBackgroundIdle.collect { idle ->
                pollingManager.updateIntervals(
                    foreground = settingsManager.intervalForegroundChat.value,
                    appActive = settingsManager.intervalAppActive.value,
                    bgIdle = idle,
                    doze = settingsManager.intervalDozeSleep.value
                )
            }
        }
        schedulerScope.launch {
            settingsManager.isConstantRatePollingEnabled.collect { enabled ->
                pollingManager.constantRatePollingEnabled = enabled
                pollingManager.constantRateIntervalMs =
                    org.pqchat.dht.data.settings.PrivacyProfile.CONSTANT_RATE_POLLING_INTERVAL_MS
            }
        }
        schedulerScope.launch {
            settingsManager.intervalDozeSleep.collect { doze ->
                pollingManager.updateIntervals(
                    foreground = settingsManager.intervalForegroundChat.value,
                    appActive = settingsManager.intervalAppActive.value,
                    bgIdle = settingsManager.intervalBackgroundIdle.value,
                    doze = doze
                )
            }
        }
        schedulerScope.launch {
            settingsManager.isForegroundServiceEnabled.collect { enabled ->
                if (enabled && isStarted.get() && !org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
                    startForegroundService()
                } else if (!enabled) {
                    stopForegroundService()
                }
            }
        }
        pollingManager.blindRepublishPool = repository.blindRepublishPool
        schedulerScope.launch {
            settingsManager.isCrowdsourcedRepublishEnabled.collect { enabled ->
                pollingManager.isCrowdsourcedRepublishEnabled = enabled
            }
        }

        // Synchronize republish policy changes with WorkManager scheduler
        schedulerScope.launch {
            combine(
                settingsManager.intervalRepublishTier1,
                settingsManager.intervalRepublishTier2,
                settingsManager.intervalRepublishTier3,
                settingsManager.republishMaxTtl
            ) { _, _, _, _ ->
                settingsManager.getRepublishPolicy()
            }.collect { policy ->
                if (isStarted.get()) {
                    applyRepublishSchedule(policy = policy)
                }
            }
        }

        // When a republish task is registered, unregistered, or updated in repository
        repository.onRepublishTaskUpdated = {
            if (isStarted.get()) {
                schedulerScope.launch {
                    applyRepublishSchedule()
                }
            }
        }
        // Keep Doze alarm synchronized with state transitions
        schedulerScope.launch {
            pollingManager.currentState.collect { state ->
                if (!isStarted.get() || org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@collect
                when (state) {
                    AdaptivePollingManager.PollingState.FOREGROUND_CHAT,
                    AdaptivePollingManager.PollingState.APP_ACTIVE_OTHER -> {
                        cancelDozeAlarm()
                    }

                    AdaptivePollingManager.PollingState.BACKGROUND_IDLE,
                    AdaptivePollingManager.PollingState.DOZE_SLEEP -> {
                        scheduleNextDozeAlarm()
                    }
                }
            }
        }
    }

    /**
     * Starts periodic WorkManager polling, applies the initial republish schedule,
     * activates the adaptive polling loop, and starts [ChatHeadService] if enabled.
     */
    fun start() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (!isStarted.compareAndSet(false, true)) return

        // Check network environment and set adaptive K (16 on LTE/CGNAT, 8 on Wi-Fi)
        updateNetworkAdaptiveK()

        // Enqueue WorkManager periodic background worker (every 15 min for Doze maintenance)
        context?.let { PollingWorker.enqueuePeriodicWork(it) }

        // Evaluate and schedule republishing for any pending delivery messages
        schedulerScope.launch {
            applyRepublishSchedule()
        }

        // Start adaptive polling loop
        pollingManager.onAppForegrounded()

        // Start foreground service if enabled by user
        if (settingsManager.isForegroundServiceEnabled.value) {
            startForegroundService()
        }
    }

    /**
     * Adjusts the DHT leaf node replication parameter `K` based on whether the active
     * network transport is cellular (`TRANSPORT_CELLULAR`) or Wi-Fi/wired.
     */
    fun updateNetworkAdaptiveK() {
        val ctx = context ?: return
        try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            if (cm != null) {
                val isMobile = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    val network = cm.activeNetwork
                    val caps = cm.getNetworkCapabilities(network)
                    caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true
                } else {
                    @Suppress("DEPRECATION")
                    val info = cm.activeNetworkInfo
                    @Suppress("DEPRECATION")
                    info?.type == android.net.ConnectivityManager.TYPE_MOBILE
                }
                dhtLeafNode?.setAdaptiveK(isMobile)
            }
        } catch (_: Exception) {}
    }

    /**
     * Notifies the polling manager that a specific conversation screen has been opened.
     *
     * @param contactId Identifier of the active chat contact or group.
     */
    fun onChatOpened(contactId: String) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.onChatOpened(contactId)
    }

    /** Notifies the polling manager that the active conversation screen was closed. */
    fun onChatClosed() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.onChatClosed()
    }

    /** Transitions polling to foreground mode and cancels any pending Doze alarm. */
    fun onAppForegrounded() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.onAppForegrounded()
        cancelDozeAlarm()
    }

    /** Transitions polling to background idle mode and schedules the next Doze alarm. */
    fun onAppMinimized() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.onAppMinimized()
        scheduleNextDozeAlarm()
    }

    /** Transitions polling to Doze sleep mode when the screen turns off and schedules an alarm. */
    fun onDeviceScreenOff() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.onDeviceScreenOff()
        scheduleNextDozeAlarm()
    }

    /**
     * Updates polling state when the device screen turns on.
     *
     * @param isAppForegrounded Optional override indicating whether the app is currently in the foreground.
     */
    fun onDeviceScreenOn(isAppForegrounded: Boolean? = null) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (isAppForegrounded != null) {
            pollingManager.updateInputs(
                isScreenInteractive = true,
                isAppForeground = isAppForegrounded
            )
        } else {
            pollingManager.onDeviceScreenOn()
        }
    }

    /** Triggers an immediate DHT poll cycle outside the regular timer cadence. */
    fun triggerImmediatePoll() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        pollingManager.triggerImmediatePoll()
    }

    /**
     * Optional test or UI callback invoked instead of posting a system notification
     * when a message arrives for a non-active chat: `(contactId, name, preview)`.
     */
    var notificationNotifier: ((contactId: String, name: String, preview: String) -> Unit)? = null

    internal fun handleIncomingMessageDelivered(contactId: String, textContent: String, isImage: Boolean) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() || contactId == ChatRepository.SELF_CONTACT_ID) return

        val state = pollingManager.currentState.value
        val activeChat = pollingManager.activeChatContactId

        // Do not notify if user is actively in the chat with this sender
        val isUserInThisChat = (state == AdaptivePollingManager.PollingState.FOREGROUND_CHAT && activeChat == contactId)
        if (!isUserInThisChat) {
            schedulerScope.launch {
                val contact = repository.getContact(contactId)
                val contactName = contact?.rawName ?: "PQChat"
                val messagePreview = if (isImage) "📷 Encrypted image received" else textContent
                val safePreview = NotificationHelper.sanitizeNotificationPreview(messagePreview)
                if (notificationNotifier != null) {
                    notificationNotifier?.invoke(contactId, contactName, safePreview)
                } else {
                    context?.let { ctx ->
                        NotificationHelper.showMessageNotification(
                            context = ctx,
                            contactName = contactName,
                            messagePreview = safePreview,
                            notificationId = kotlin.math.abs(contactId.hashCode())
                        )
                    }
                }
            }
        }
    }

    /**
     * Schedules the next Doze-compatible wakeup alarm via `AlarmManager.setAndAllowWhileIdle`
     * using the configured `intervalDozeSleep` duration.
     */
    fun scheduleNextDozeAlarm() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        val ctx = context ?: return
        val alarmManager = ctx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val intent = Intent(ctx, DhtAlarmReceiver::class.java).apply {
            action = DhtAlarmReceiver.ACTION_DOZE_POLL
        }
        val pendingIntent = PendingIntent.getBroadcast(
            ctx,
            DOZE_ALARM_REQUEST_CODE,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val intervalMs = settingsManager.intervalDozeSleep.value.coerceAtLeast(60_000L)
        val triggerAtMillis = System.currentTimeMillis() + intervalMs

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            alarmManager.setAndAllowWhileIdle(
                AlarmManager.RTC_WAKEUP,
                triggerAtMillis,
                pendingIntent
            )
        } else {
            alarmManager.set(
                AlarmManager.RTC_WAKEUP,
                triggerAtMillis,
                pendingIntent
            )
        }
    }

    /** Cancels any pending [DhtAlarmReceiver] Doze wakeup alarm if one is registered. */
    fun cancelDozeAlarm() {
        val ctx = context ?: return
        val alarmManager = ctx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val intent = Intent(ctx, DhtAlarmReceiver::class.java).apply {
            action = DhtAlarmReceiver.ACTION_DOZE_POLL
        }
        val pendingIntent = PendingIntent.getBroadcast(
            ctx,
            DOZE_ALARM_REQUEST_CODE,
            intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
        )
        if (pendingIntent != null) {
            alarmManager.cancel(pendingIntent)
            pendingIntent.cancel()
        }
    }

    /** Starts [ChatHeadService] as a foreground service if an Android [Context] is available. */
    fun startForegroundService() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        val ctx = context ?: return
        val intent = Intent(ctx, ChatHeadService::class.java)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
        } catch (e: Exception) {
            org.pqchat.dht.debug.SecureLog.e("PollingScheduler", "Failed to start ChatHeadService", e)
        }
    }

    /** Stops [ChatHeadService] if an Android [Context] is available. */
    fun stopForegroundService() {
        val ctx = context ?: return
        val intent = Intent(ctx, ChatHeadService::class.java)
        try {
            ctx.stopService(intent)
        } catch (e: Exception) {
            org.pqchat.dht.debug.SecureLog.e("PollingScheduler", "Failed to stop ChatHeadService", e)
        }
    }

    /**
     * Persists the foreground service preference and immediately starts or stops [ChatHeadService].
     *
     * @param enabled `true` to enable and start the foreground service, `false` to disable and stop it.
     */
    fun setForegroundServiceEnabled(enabled: Boolean) {
        settingsManager.setForegroundServiceEnabled(enabled)
        if (enabled) {
            startForegroundService()
        } else {
            stopForegroundService()
        }
    }

    /**
     * Pauses polling, cancels scheduled Doze alarms and republish work, and stops the foreground
     * service without destroying the scheduler coroutine scope.
     */
    fun pause() {
        isStarted.set(false)
        pollingManager.pause()
        cancelDozeAlarm()
        context?.let { PollingWorker.cancelRepublishWork(it) }
        stopForegroundService()
    }

    /** Stops polling, cancels scheduled Doze alarms and republish work, and shuts down the scheduler scope. */
    fun stop() {
        pause()
        pollingManager.stop()
        schedulerScope.cancel()
    }

    /**
     * Evaluates active republish tasks and determines the schedule for WorkManager.
     * Selects the earliest republish interval across all active tasks based on their ages.
     * Identifies expired tasks exceeding the TTL limit.
     */
    fun evaluateRepublishSchedule(
        currentTimeMs: Long = System.currentTimeMillis(),
        policy: RepublishPolicy = settingsManager.getRepublishPolicy(),
        tasks: List<PollingWorker.RepublishTask> = PollingWorker.getRegisteredRepublishTasks()
    ): WorkScheduleDecision {
        val expiredIds = mutableListOf<Long>()
        val activeTasks = mutableListOf<PollingWorker.RepublishTask>()

        for (task in tasks) {
            val age = (currentTimeMs - task.initialSentTimestamp).coerceAtLeast(0L)
            if (policy.isExpired(age)) {
                expiredIds.add(task.messageId)
            } else {
                activeTasks.add(task)
            }
        }

        if (activeTasks.isEmpty()) {
            return WorkScheduleDecision(
                shouldSchedule = false,
                intervalMinutes = 0L,
                tier = null,
                activeTaskCount = 0,
                expiredTaskIds = expiredIds
            )
        }

        var minIntervalMs = Long.MAX_VALUE
        var highestPriorityTier = RepublishTier.TIER3_LONG_TERM

        for (task in activeTasks) {
            val age = (currentTimeMs - task.initialSentTimestamp).coerceAtLeast(0L)
            val tier = policy.getTier(age)
            val interval = policy.getIntervalForTier(tier)
            if (interval in 1 until minIntervalMs) {
                minIntervalMs = interval
                highestPriorityTier = tier
            }
        }

        // WorkManager minimum periodic interval constraint is 15 minutes
        val intervalMinutes = TimeUnit.MILLISECONDS
            .toMinutes(minIntervalMs)
            .coerceAtLeast(15L)

        return WorkScheduleDecision(
            shouldSchedule = true,
            intervalMinutes = intervalMinutes,
            tier = highestPriorityTier,
            activeTaskCount = activeTasks.size,
            expiredTaskIds = expiredIds
        )
    }

    /**
     * Applies the calculated republish schedule:
     * - Marks expired messages as EXPIRED_OFFLINE in Room DB and unregisters them.
     * - Scans DB for any pending messages that expired offline.
     * - If active tasks remain, schedules or updates WorkManager periodic republish work.
     * - If no active tasks remain, cancels WorkManager republish work to stop waking device radio.
     */
    suspend fun applyRepublishSchedule(
        currentTimeMs: Long = System.currentTimeMillis(),
        policy: RepublishPolicy = settingsManager.getRepublishPolicy()
    ): WorkScheduleDecision = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            context?.let { PollingWorker.cancelRepublishWork(it) }
            return@withContext WorkScheduleDecision(
                shouldSchedule = false,
                intervalMinutes = 0L,
                tier = null,
                activeTaskCount = 0,
                expiredTaskIds = emptyList()
            )
        }
        val decision = evaluateRepublishSchedule(currentTimeMs, policy)

        // Mark expired messages in DB and unregister
        for (expiredId in decision.expiredTaskIds) {
            repository.markMessageExpiredOffline(expiredId)
        }

        // Also check any offline pending messages in DB that might have expired
        repository.expireOutdatedPendingMessages(policy.maxTtlMs, currentTimeMs)

        val ctx = context
        if (ctx != null) {
            if (decision.shouldSchedule) {
                PollingWorker.scheduleRepublishWork(ctx, decision.intervalMinutes)
            } else {
                PollingWorker.cancelRepublishWork(ctx)
            }
        }

        decision
    }

    /** Companion constants for [PollingScheduler]. */
    companion object {
        /** PendingIntent request code for the Doze maintenance polling alarm. */
        const val DOZE_ALARM_REQUEST_CODE = 4401
    }
}
