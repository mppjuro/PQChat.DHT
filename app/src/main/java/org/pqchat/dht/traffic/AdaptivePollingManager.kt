package org.pqchat.dht.traffic

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Adaptive Polling State Machine according to Android Lifecycle and screen state.
 *
 * State 1: Foreground Focus (Active Chat) -> Configurable (Default 10s)
 * State 2: App Active (Other Chat / Contact List) -> Configurable (Default 60s / 1m)
 * State 3: Background Idle (Screen on, app minimized) -> Configurable (Default 300s / 5m)
 * State 4: Deep Sleep / Doze (Screen off) -> Configurable (Default 900s / 15m)
 */
class AdaptivePollingManager(
    private val onPollRequested: suspend (contactId: String?) -> Unit
) {
    private var onIdlePreWarm: (suspend (contactId: String?) -> Unit)? = null

    /** Optional Poisson cover traffic generator invoked during cover ticks. */
    var trafficGenerator: PoissonTrafficGenerator? = null

    /** Pool of third-party BEP 44 packets eligible for blind cooperative republishing. */
    var blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance

    /** Whether blind crowdsourced republishing is permitted during cover ticks. */
    @Volatile var isCrowdsourcedRepublishEnabled: Boolean = true

    /** Optional callback executed on cover traffic ticks when [trafficGenerator] is unset. */
    var onCoverTrafficTick: (suspend () -> Unit)? = null

    /** Optional callback invoked on a Poisson cadence to send NAT keepalive pings. */
    var onKeepalivePingRequested: (suspend () -> Unit)? = null
    private var keepaliveJob: Job? = null

    /** Mean interval in milliseconds for the exponential NAT keepalive timer. */
    @Volatile var keepaliveMeanIntervalMs: Long = DEFAULT_KEEPALIVE_MEAN_INTERVAL_MS

    /** `true` when the background NAT keepalive coroutine loop is currently active. */
    val isKeepaliveRunning: Boolean get() = keepaliveJob?.isActive == true

    /** Number of DHT targets queried in each constant-batch poll cycle. */
    @Volatile var pollBatchSize: Int = N_POLL_TARGETS

    /** Disables cover traffic, idle pre-warming, and keepalive pings for accelerated testing. */
    @Volatile var isFastMode: Boolean = false

    /** Random source used for polling jitter and exponential keepalive delays. */
    var random: java.util.Random = org.pqchat.dht.crypto.CryptoUtils.secureRandom

    constructor(
        onPollRequested: suspend (contactId: String?) -> Unit,
        onIdlePreWarm: (suspend (contactId: String?) -> Unit)?,
        trafficGenerator: PoissonTrafficGenerator? = null,
        blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance
    ) : this(onPollRequested) {
        this.onIdlePreWarm = onIdlePreWarm
        this.trafficGenerator = trafficGenerator
        this.blindRepublishPool = blindRepublishPool
    }

    /**
     * Executes a cover traffic tick:
     * If crowdsourced republishing is enabled and BlindRepublishPool has entries,
     * republishes a random third-party BEP 44 packet.
     * Otherwise, sends a synthetic decoy dummy packet.
     */
    suspend fun executeCoverTrafficTick(dhtClient: org.pqchat.dht.dht.leaf.DhtClient? = null) {
        if (isFastMode || org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        val tg = trafficGenerator
        if (tg != null) {
            if (tg.isStrictShapingActive() && (tg.isLoopRunning || tg.nextScheduledTickAtMs > 0L)) {
                tg.processScheduledTickIfDue()
            } else {
                tg.processCoverTrafficTick()
            }
            return
        }
        val customHook = onCoverTrafficTick
        if (customHook != null) {
            customHook.invoke()
            return
        }
        if (dhtClient != null) {
            if (isCrowdsourcedRepublishEnabled && blindRepublishPool.size() > 0) {
                val entry = blindRepublishPool.sampleRandomEntry()
                if (entry != null) {
                    val tStart = System.currentTimeMillis()
                    val ok = dhtClient.putMutablePreSigned(
                        target = entry.target,
                        v = entry.v,
                        seq = entry.seq,
                        salt = entry.salt,
                        pk = entry.publicKey,
                        sig = entry.sig,
                        skipLocalStore = true
                    )
                    val rttMs = System.currentTimeMillis() - tStart
                    try {
                        org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager.recordPacketEvent(
                            role = org.pqchat.dht.research.PacketRole.CROWD_REPUBLISH,
                            target = entry.target,
                            seqNum = entry.seq,
                            payloadBytes = entry.v.size,
                            rttMs = rttMs,
                            nodesQueried = dhtClient.lastNodesQueried,
                            nodesResponded = dhtClient.lastNodesResponded,
                            lookupHops = dhtClient.lastLookupHops,
                            success = ok
                        )
                    } catch (_: Throwable) {}
                    return
                }
            }
            val dummyTarget = dhtClient.sendCoverTrafficDummy()
            if (dummyTarget != null) {
                try {
                    org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager.recordPacketEvent(
                        role = org.pqchat.dht.research.PacketRole.COVER_DUMMY_SENT,
                        target = dummyTarget,
                        payloadBytes = 900,
                        nodesQueried = dhtClient.lastNodesQueried,
                        nodesResponded = dhtClient.lastNodesResponded,
                        lookupHops = dhtClient.lastLookupHops,
                        success = true
                    )
                } catch (_: Throwable) {}
            }
        }
    }
    /**
     * Discrete lifecycle states governing the DHT polling cadence.
     *
     * @property label Human-readable name displayed in UI diagnostics.
     */
    enum class PollingState(val label: String) {
        FOREGROUND_CHAT("Foreground Chat"),
        APP_ACTIVE_OTHER("App Active"),
        BACKGROUND_IDLE("Background Idle"),
        DOZE_SLEEP("Deep Sleep / Doze")
    }

    /** Base polling interval in milliseconds when an active chat is open in the foreground. */
    @Volatile var intervalForegroundChatMs: Long = 10_000L

    /** Base polling interval in milliseconds when the app is foregrounded outside a chat. */
    @Volatile var intervalAppActiveMs: Long = 60_000L

    /** Base polling interval in milliseconds when the app is minimized while the screen is on. */
    @Volatile var intervalBackgroundIdleMs: Long = 300_000L

    /** Base polling interval in milliseconds when the device screen is off (Doze sleep). */
    @Volatile var intervalDozeSleepMs: Long = 900_000L

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var pollingJob: Job? = null
    private var idlePreWarmJob: Job? = null
    private var immediateSignal: CompletableDeferred<Unit>? = null

    private val _currentState = MutableStateFlow(PollingState.APP_ACTIVE_OTHER)

    /** Observable state flow emitting the active [PollingState]. */
    val currentState: StateFlow<PollingState> = _currentState.asStateFlow()

    /** Milliseconds remaining until the next DHT poll. Updated every 250 ms. */
    private val _nextPollInMs = MutableStateFlow(0L)

    /** Observable countdown in milliseconds until the next scheduled DHT poll, or `-1` in Doze. */
    val nextPollInMs: StateFlow<Long> = _nextPollInMs.asStateFlow()

    /** Indicates whether a DHT poll is currently running. */
    private val _isSyncing = MutableStateFlow(true)

    /** Observable flag indicating whether a DHT poll cycle is actively executing. */
    val isSyncing: StateFlow<Boolean> = _isSyncing.asStateFlow()

    @Volatile
    private var forceImmediatePoll = false

    /** Maximum duration in milliseconds allowed for a one-shot immediate poll request. */
    @Volatile
    var immediatePollTimeoutMs: Long = 35_000L

    /** Signal the polling loop to fire a poll immediately (resets the countdown). */
    fun triggerImmediatePoll() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            pause()
            return
        }
        val job = pollingJob
        if (job != null && job.isActive) {
            forceImmediatePoll = true
            immediateSignal?.complete(Unit)
            if (!_isSyncing.value) {
                _isSyncing.value = true
            }
        } else {
            // In DOZE_SLEEP or when loop is paused, launch a one-shot poll with timeout protection.
            // If already syncing, only proceed if the prior attempt has exceeded timeout (hung).
            if (_isSyncing.value) {
                val elapsed = System.currentTimeMillis() - lastPollFinishedTimestamp
                if (elapsed < immediatePollTimeoutMs) {
                    return
                }
            }
            _isSyncing.value = true
            scope.launch {
                try {
                    withTimeoutOrNull(immediatePollTimeoutMs) {
                        onPollRequested(activeChatContactId)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    org.pqchat.dht.debug.SecureLog.e("AdaptivePollingManager", "Immediate poll request failed", e)
                } finally {
                    lastPollFinishedTimestamp = System.currentTimeMillis()
                    _isSyncing.value = false
                }
            }
        }
    }

    /**
     * Random jitter ratio applied to polling intervals (±30% per docs/threat_model.md).
     * Distorts polling periodicity to prevent timing correlation attacks.
     */
    @Volatile
    var jitterRatio: Double = 0.30

    @Volatile
    private var currentCycleIntervalMs: Long = 0L

    /**
     * Computes jittered interval: `interval * (1 + Uniform(-jitterRatio, +jitterRatio))`.
     * E.g. for 0.30, resulting interval is within `[0.70 * base, 1.30 * base]`.
     */
    fun computeJitteredInterval(baseIntervalMs: Long, customJitterRatio: Double = jitterRatio): Long {
        if (customJitterRatio <= 0.0) return baseIntervalMs
        val factor = (1.0 - customJitterRatio) + (random.nextDouble() * (2.0 * customJitterRatio))
        return (baseIntervalMs * factor).toLong().coerceAtLeast(100L)
    }

    /** Identifier of the currently open chat contact or group, or `null` if none is open. */
    @Volatile
    var activeChatContactId: String? = null
        private set

    /** Current hardware screen interactive state (`true` if the display is on). */
    @Volatile
    var isScreenInteractive: Boolean = true
        private set

    /** Whether the application process is currently in the foreground. */
    @Volatile
    var isAppForeground: Boolean = true
        private set

    /** Default constants and pure state-resolution helpers for [AdaptivePollingManager]. */
    companion object {
        /** Constant number of DHT targets queried per poll batch to mask active contact count. */
        const val N_POLL_TARGETS = 8

        /** Default poll batch size matching [N_POLL_TARGETS]. */
        const val DEFAULT_POLL_BATCH_SIZE = N_POLL_TARGETS

        /** Default mean interval in milliseconds for Poisson NAT keepalive pings. */
        const val DEFAULT_KEEPALIVE_MEAN_INTERVAL_MS = 20_000L

        /** Minimum lower bound in milliseconds for scheduled NAT keepalive delays. */
        const val MIN_KEEPALIVE_DELAY_MS = 1_000L

        /** Maximum upper bound in milliseconds for NAT keepalive delays below CGNAT timeouts. */
        const val MAX_KEEPALIVE_DELAY_MS = 28_000L

        /**
         * Resolves the target PollingState based on the triplet:
         * (isScreenInteractive, isAppForeground, activeChatContactId).
         *
         * Pure function with deterministic resolution per AGENTS.md Section 6:
         * 1. Screen OFF (!isScreenInteractive) -> DOZE_SLEEP (15m, device asleep/locked, loop paused).
         * 2. Screen ON, App in background (!isAppForeground) -> BACKGROUND_IDLE (5m, device active, app minimized).
         * 3. Screen ON, App in foreground, Chat selected (activeChatContactId != null) -> FOREGROUND_CHAT (10s).
         * 4. Screen ON, App in foreground, No chat selected (activeChatContactId == null) -> APP_ACTIVE_OTHER (1m).
         */
        fun resolvePollingState(
            isScreenInteractive: Boolean,
            isAppForeground: Boolean,
            activeChatContactId: String?
        ): PollingState {
            return when {
                !isScreenInteractive -> PollingState.DOZE_SLEEP
                !isAppForeground -> PollingState.BACKGROUND_IDLE
                activeChatContactId != null -> PollingState.FOREGROUND_CHAT
                else -> PollingState.APP_ACTIVE_OTHER
            }
        }
    }

    /**
     * Updates the four polling state intervals and wakes the countdown loop if idle and changed.
     *
     * @param foreground Base interval in ms for [PollingState.FOREGROUND_CHAT].
     * @param appActive Base interval in ms for [PollingState.APP_ACTIVE_OTHER].
     * @param bgIdle Base interval in ms for [PollingState.BACKGROUND_IDLE].
     * @param doze Base interval in ms for [PollingState.DOZE_SLEEP].
     */
    fun updateIntervals(
        foreground: Long,
        appActive: Long,
        bgIdle: Long,
        doze: Long
    ) {
        val changed = intervalForegroundChatMs != foreground ||
                intervalAppActiveMs != appActive ||
                intervalBackgroundIdleMs != bgIdle ||
                intervalDozeSleepMs != doze
        intervalForegroundChatMs = foreground
        intervalAppActiveMs = appActive
        intervalBackgroundIdleMs = bgIdle
        intervalDozeSleepMs = doze
        if (changed && !_isSyncing.value) {
            val base = getCurrentIntervalMs()
            currentCycleIntervalMs = computeJitteredInterval(base)
            immediateSignal?.complete(Unit)
        }
    }

    /** Whether polling cadence stays constant across awake states regardless of active chat focus. */
    @Volatile
    var constantRatePollingEnabled: Boolean = false

    /** Base polling interval in milliseconds used across awake states when [constantRatePollingEnabled] is `true`. */
    @Volatile
    var constantRateIntervalMs: Long = 60_000L

    /**
     * Returns the unjittered base polling interval in milliseconds for the current state.
     *
     * @return Base interval in milliseconds.
     */
    fun getCurrentIntervalMs(): Long {
        if (constantRatePollingEnabled && _currentState.value != PollingState.DOZE_SLEEP) {
            return constantRateIntervalMs
        }
        return when (_currentState.value) {
            PollingState.FOREGROUND_CHAT -> intervalForegroundChatMs
            PollingState.APP_ACTIVE_OTHER -> intervalAppActiveMs
            PollingState.BACKGROUND_IDLE -> intervalBackgroundIdleMs
            PollingState.DOZE_SLEEP -> intervalDozeSleepMs
        }
    }

    /**
     * Evaluates the current lifecycle inputs and transitions the state machine if needed.
     *
     * @return The resolved [PollingState] after evaluation.
     */
    @Synchronized
    fun evaluateState(): PollingState {
        val target = resolvePollingState(isScreenInteractive, isAppForeground, activeChatContactId)
        transitionTo(target)
        return target
    }

    /**
     * Records that the user opened a conversation screen and re-evaluates polling state.
     *
     * @param contactId Identifier of the active chat contact or group.
     */
    fun onChatOpened(contactId: String) {
        activeChatContactId = contactId
        if (!constantRatePollingEnabled) {
            evaluateState()
        }
    }

    /** Clears the active chat selection and re-evaluates polling state. */
    fun onChatClosed() {
        activeChatContactId = null
        if (!constantRatePollingEnabled) {
            evaluateState()
        }
    }

    /** Marks the app as foregrounded and re-evaluates polling state. */
    fun onAppForegrounded() {
        isAppForeground = true
        evaluateState()
    }

    /** Marks the app as minimized in the background and re-evaluates polling state. */
    fun onAppMinimized() {
        isAppForeground = false
        evaluateState()
    }

    /** Marks the device screen as non-interactive (off) and re-evaluates polling state. */
    fun onDeviceScreenOff() {
        isScreenInteractive = false
        evaluateState()
    }

    /** Marks the device screen as interactive (on) and re-evaluates polling state. */
    fun onDeviceScreenOn() {
        isScreenInteractive = true
        evaluateState()
    }

    /**
     * Sets the screen interactive state explicitly and re-evaluates polling state.
     *
     * @param interactive `true` if the screen is on and interactive.
     */
    fun setScreenInteractive(interactive: Boolean) {
        isScreenInteractive = interactive
        evaluateState()
    }

    /**
     * Sets the application foreground flag explicitly and re-evaluates polling state.
     *
     * @param foreground `true` if the application is visible in the foreground.
     */
    fun setAppForeground(foreground: Boolean) {
        isAppForeground = foreground
        evaluateState()
    }

    /**
     * Atomically updates one or more lifecycle inputs and re-evaluates the polling state.
     *
     * @param isScreenInteractive Updated screen interactive flag.
     * @param isAppForeground Updated application foreground flag.
     * @param activeChatContactId Updated active chat identifier, or `null` if none.
     * @return The newly resolved [PollingState].
     */
    fun updateInputs(
        isScreenInteractive: Boolean = this.isScreenInteractive,
        isAppForeground: Boolean = this.isAppForeground,
        activeChatContactId: String? = this.activeChatContactId
    ): PollingState {
        this.isScreenInteractive = isScreenInteractive
        this.isAppForeground = isAppForeground
        this.activeChatContactId = activeChatContactId
        return evaluateState()
    }

    @Volatile
    private var lastPollFinishedTimestamp: Long = 0L

    /**
     * Transitions the state machine to [newState], starting or stopping the polling and
     * NAT keepalive loops and adjusting the active countdown when the interval changes.
     *
     * @param newState Target [PollingState] to enter.
     */
    @Synchronized
    fun transitionTo(newState: PollingState) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            pause()
            return
        }
        val previousState = _currentState.value
        val stateChanged = previousState != newState
        _currentState.value = newState

        if (newState == PollingState.DOZE_SLEEP) {
            stopKeepaliveLoop()
        } else {
            // Decouple NAT keepalive from FOREGROUND_CHAT so opening/closing a chat
            // never starts, stops, or resets the ping stream for a passive ISP observer.
            ensureKeepaliveLoopRunning()
        }

        if (newState == PollingState.DOZE_SLEEP) {
            pollingJob?.cancel()
            _isSyncing.value = false
            _nextPollInMs.value = -1L
            return
        }

        if (pollingJob?.isActive == true) {
            if (!stateChanged) return
            if (constantRatePollingEnabled && previousState != PollingState.DOZE_SLEEP) {
                return
            }
            // Screen or state changed while loop is active:
            // Do NOT unconditionally sync immediately. Instead, recalculate time to next sync.
            // If the time elapsed since last poll is already >= new interval, trigger immediate poll now.
            val interval = getCurrentIntervalMs()
            val timeSinceLastPoll = System.currentTimeMillis() - lastPollFinishedTimestamp
            if (timeSinceLastPoll >= interval) {
                // Necessary to sync immediately
                triggerImmediatePoll()
            } else {
                // Recalculate remaining countdown with jitter without forcing immediate poll
                val jittered = computeJitteredInterval(interval)
                currentCycleIntervalMs = jittered
                val remaining = (jittered - timeSinceLastPoll).coerceAtLeast(0L)
                _nextPollInMs.value = remaining
                immediateSignal?.complete(Unit)
            }
        } else {
            restartPollingLoop()
        }
    }

    private fun restartPollingLoop() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            pause()
            return
        }
        val oldJob = pollingJob
        oldJob?.cancel()
        val state = _currentState.value

        // In DOZE_SLEEP, polling is primarily driven by WorkManager / AlarmManager
        if (state == PollingState.DOZE_SLEEP) {
            _isSyncing.value = false
            _nextPollInMs.value = -1L
            return
        }

        _isSyncing.value = true
        pollingJob = scope.launch {
            val myJob = coroutineContext.job
            while (isActive) {
                _isSyncing.value = true
                val pollStartMs = System.currentTimeMillis()
                val cycleTimeout = if (isFastMode) 35_000L else 95_000L
                try {
                    withTimeoutOrNull(cycleTimeout) {
                        onPollRequested(activeChatContactId)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() && e is IllegalStateException) {
                        break
                    }
                    org.pqchat.dht.debug.SecureLog.e("AdaptivePollingManager", "Adaptive poll cycle failed", e)
                } finally {
                    lastPollFinishedTimestamp = System.currentTimeMillis()
                    if (pollingJob == myJob) {
                        val pollDurationMs = (lastPollFinishedTimestamp - pollStartMs).coerceAtLeast(0L)
                        val base = getCurrentIntervalMs()
                        val scheduledInterval = computeJitteredInterval(base)
                        val minCooldownMs = if (isFastMode) 500L else 1_000L
                        val adjustedInterval = (scheduledInterval - pollDurationMs).coerceAtLeast(minCooldownMs)
                        currentCycleIntervalMs = adjustedInterval
                        _nextPollInMs.value = adjustedInterval
                        _isSyncing.value = false
                    }
                }

                // During idle period between polls, run pre-warming in background without overlapping prior batches
                if (onIdlePreWarm != null && isActive && !isFastMode && idlePreWarmJob?.isActive != true) {
                    idlePreWarmJob = scope.launch {
                        try {
                            onIdlePreWarm?.invoke(activeChatContactId)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() && e is IllegalStateException) {
                                return@launch
                            }
                            org.pqchat.dht.debug.SecureLog.w("AdaptivePollingManager", "Idle pre-warming failed", e)
                        }
                    }
                }

                // Countdown loop; recalculates deadline whenever interval changes or state transitions occur
                while (isActive) {
                    if (forceImmediatePoll) {
                        forceImmediatePoll = false
                        break
                    }
                    val targetInterval = if (currentCycleIntervalMs > 0L) currentCycleIntervalMs else getCurrentIntervalMs()
                    val timeSinceLastPoll = System.currentTimeMillis() - lastPollFinishedTimestamp
                    val remaining = (targetInterval - timeSinceLastPoll).coerceAtLeast(0L)
                    if (remaining <= 0L) {
                        // Interval has elapsed, proceed to next poll
                        break
                    }
                    _nextPollInMs.value = remaining

                    val signal = CompletableDeferred<Unit>()
                    immediateSignal = signal
                    try {
                        withTimeoutOrNull(minOf(remaining, 250L)) { signal.await() }
                    } finally {
                        immediateSignal = null
                    }
                }
            }
        }
    }

    /**
     * Computes memoryless Poisson (exponential) NAT keepalive delay bounded below
     * carrier CGNAT UDP mapping timeouts (~30s).
     */
    fun computeNextKeepaliveDelayMs(): Long {
        val meanMs = keepaliveMeanIntervalMs.coerceAtLeast(1L)
        val minDelay = if (meanMs < MIN_KEEPALIVE_DELAY_MS) (meanMs / 4L).coerceAtLeast(1L) else MIN_KEEPALIVE_DELAY_MS
        val maxDelay = maxOf(minDelay, MAX_KEEPALIVE_DELAY_MS)
        val u = random.nextDouble().coerceIn(1e-10, 1.0 - 1e-10)
        val expMs = (-meanMs.toDouble() * kotlin.math.ln(u)).toLong()
        return expMs.coerceIn(minDelay, maxDelay)
    }

    private fun ensureKeepaliveLoopRunning() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (keepaliveJob?.isActive == true) return
        keepaliveJob = scope.launch {
            while (isActive && _currentState.value != PollingState.DOZE_SLEEP) {
                val delayMs = computeNextKeepaliveDelayMs()
                delay(delayMs)
                if (isActive && _currentState.value != PollingState.DOZE_SLEEP && !isFastMode) {
                    try {
                        onKeepalivePingRequested?.invoke()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        org.pqchat.dht.debug.SecureLog.w("AdaptivePollingManager", "Keepalive ping failed", e)
                    }
                }
            }
        }
    }

    private fun stopKeepaliveLoop() {
        keepaliveJob?.cancel()
        keepaliveJob = null
    }

    /** Pauses polling, idle pre-warming, and NAT keepalives without destroying the internal scope. */
    fun pause() {
        stopKeepaliveLoop()
        val preWarm = idlePreWarmJob
        idlePreWarmJob = null
        preWarm?.cancel()
        val job = pollingJob
        pollingJob = null
        job?.cancel()
        forceImmediatePoll = false
        _isSyncing.value = false
        _nextPollInMs.value = -1L
        scope.coroutineContext.cancelChildren()
    }

    /** Stops the polling loop, cancels NAT keepalives, and shuts down the internal scope. */
    fun stop() {
        pause()
        scope.cancel()
    }
}

