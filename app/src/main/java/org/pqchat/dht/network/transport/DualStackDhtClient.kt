package org.pqchat.dht.network.transport

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportDiagnostics
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Composite Dual-Stack [DhtClient] coordinating BitTorrent Mainline BEP-44 ([primaryDht]) and
 * libp2p Kademlia `/ipfs/kad/1.0.0` + `/pqchat/direct/1.0.0` ([secondaryLibp2p]) seamlessly
 * underneath [org.pqchat.dht.data.repository.ChatRepository] and [org.pqchat.dht.traffic.OutboundPoissonQueue].
 *
 * Preserves the rigid 900-byte frame format and Ed25519 signature authentication across all
 * operating strategies: [TransportMode.MAINLINE_BEP44_ONLY], [TransportMode.LIBP2P_ONLY],
 * [TransportMode.DUAL_STACK_RACE], [TransportMode.AUTO_FALLBACK], and
 * [TransportMode.PRIORITY_ROUTED] (per-[TransportPacketType] routing with transparent fallback).
 */
class DualStackDhtClient(
    /** Primary BitTorrent Mainline BEP-44 DHT client backend. */
    val primaryDht: DhtClient,
    /** Secondary libp2p Kademlia and direct-stream client backend. */
    val secondaryLibp2p: DhtClient,
    initialMode: TransportMode = TransportMode.DUAL_STACK_RACE,
    private val failoverThreshold: Int = DEFAULT_FAILOVER_THRESHOLD,
    private val primaryProbeIntervalMs: Long = DEFAULT_PRIMARY_PROBE_INTERVAL_MS,
    /** Optional telemetry callback invoked after each transport read or write attempt. */
    var onTransportOperation: ((TransportOperationSample) -> Unit)? = null,
    private val clockProvider: () -> Long = { System.currentTimeMillis() },
    initialPriorityPolicy: TransportPriorityPolicy = TransportPriorityPolicy.DEFAULT,
    private val onFallbackTiming: ((TransportFallbackTiming) -> Unit)? = null
) : DhtClient {

    /**
     * Default circuit-breaker thresholds and recovery probe intervals for [DualStackDhtClient].
     */
    companion object {
        /** Number of consecutive backend failures before activating circuit-breaker failover. */
        const val DEFAULT_FAILOVER_THRESHOLD = 3

        /** Minimum interval in milliseconds between recovery probes to a degraded backend. */
        const val DEFAULT_PRIMARY_PROBE_INTERVAL_MS = 60_000L

        private const val MAX_RECENT_PUT_METRICS = 64
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Bidirectional fallback and circuit-breaker coordinator shared across text, handshake,
     * and direct media transport paths.
     */
    val fallbackCoordinator: TransportPriorityFallback = TransportPriorityFallback(
        failoverThreshold = failoverThreshold,
        probeIntervalMs = primaryProbeIntervalMs,
        clockProvider = clockProvider
    )

    private val _transportMode = MutableStateFlow(initialMode)
    /** Currently active dual-stack routing strategy. */
    val transportMode: StateFlow<TransportMode> = _transportMode.asStateFlow()

    private val _priorityPolicy = MutableStateFlow(initialPriorityPolicy)
    /** Per-packet-type routing policy used when [transportMode] is [TransportMode.AUTO_FALLBACK] or [TransportMode.PRIORITY_ROUTED]. */
    val priorityPolicy: StateFlow<TransportPriorityPolicy> = _priorityPolicy.asStateFlow()

    private val _activeBackend = MutableStateFlow(
        if (initialMode == TransportMode.LIBP2P_ONLY) TransportBackend.LIBP2P_KADEMLIA else TransportBackend.MAINLINE_BEP44
    )
    /** Backend currently preferred for new DHT operations. */
    val activeBackend: StateFlow<TransportBackend> = _activeBackend.asStateFlow()

    /** Whether the primary Mainline BEP-44 backend is currently marked degraded by the circuit breaker. */
    val isPrimaryDegraded: StateFlow<Boolean>
        get() = fallbackCoordinator.isPrimaryDhtDegraded

    /** Total number of times the primary Mainline BEP-44 backend tripped its circuit breaker. */
    val failoverCount: StateFlow<Int>
        get() = fallbackCoordinator.primaryFailoverCount

    /** Total number of times the primary Mainline BEP-44 backend recovered from degraded state. */
    val recoveryCount: StateFlow<Int>
        get() = fallbackCoordinator.primaryRecoveryCount

    /** Whether the secondary libp2p direct-stream path is currently marked degraded by the circuit breaker. */
    val isLibp2pDegraded: StateFlow<Boolean>
        get() = fallbackCoordinator.isLibp2pDegraded

    /** Total number of times the libp2p backend tripped its circuit breaker. */
    val libp2pFailoverCount: StateFlow<Int>
        get() = fallbackCoordinator.libp2pFailoverCount

    /** Total number of times the libp2p backend recovered from degraded state. */
    val libp2pRecoveryCount: StateFlow<Int>
        get() = fallbackCoordinator.libp2pRecoveryCount

    private val _lastSendResult = MutableStateFlow<TransportSendResult?>(null)
    /** Detailed outcome metadata from the most recent [putFramesForPacketType] invocation. */
    val lastSendResult: StateFlow<TransportSendResult?> = _lastSendResult.asStateFlow()

    private val _lastOperationMetrics = AtomicReference(DhtOpMetrics())
    private val recentPutMetrics = ConcurrentHashMap<String, DhtOpMetrics>()

    private fun recordPutMetrics(target: ByteArray, metrics: DhtOpMetrics) {
        val hex = CryptoUtils.toHex(target)
        if (recentPutMetrics.size >= MAX_RECENT_PUT_METRICS && !recentPutMetrics.containsKey(hex)) {
            recentPutMetrics.clear()
        }
        recentPutMetrics[hex] = metrics
    }

    @Volatile
    private var torConfig: TorProxyConfig? = null

    private val _torDiagnostics = MutableStateFlow(TorTransportDiagnostics())

    /** Observable diagnostic snapshot separating Tor SOCKS5 readiness from compatible peer reachability. */
    val torDiagnostics: StateFlow<TorTransportDiagnostics> = _torDiagnostics.asStateFlow()

    init {
        (secondaryLibp2p as? Libp2pKademliaTransport)?.onStateChanged = {
            refreshTorDiagnostics()
        }
        refreshTorDiagnostics()
    }

    /** Returns an honest snapshot separating SOCKS5 proxy readiness from reachable compatible DHT peers. */
    fun getTorTransportDiagnostics(): TorTransportDiagnostics {
        val enabled = torConfig?.enabled == true
        val effectiveMode = torTransportMode
        val socksPort = if (enabled) (torConfig?.socksPort ?: 0).coerceAtLeast(0) else 0
        val socksReady = enabled && socksPort > 0 && effectiveMode != TorTransportMode.BLOCKED_ERROR
        val libp2pTransport = secondaryLibp2p as? Libp2pKademliaTransport
        val libp2pPeers = when {
            libp2pTransport != null && libp2pTransport.requireEncryptedTransport -> libp2pTransport.getActivePeerCount()
            libp2pTransport != null -> 0
            else -> secondaryLibp2p.getActivePeerCount()
        }
        val mainlinePeers = if (!enabled ||
            primaryDht.torTransportMode == TorTransportMode.SOCKS5_TCP ||
            primaryDht.torTransportMode == TorTransportMode.SOCKS5_UDP
        ) {
            primaryDht.getActivePeerCount()
        } else {
            0
        }
        val clearnetBlocked = !(libp2pTransport?.allowClearnetDirectStream ?: false)
        val summary = when {
            !enabled -> "Tor disabled (direct UDP Mainline; clearnet /pqchat/direct/1.0.0 ${if (clearnetBlocked) "blocked" else "allowed"})"

            !socksReady -> "Tor enabled — SOCKS5 proxy offline or blocked (fail-closed)"

            libp2pPeers > 0 || mainlinePeers > 0 ->
                "Tor SOCKS5 ready (port $socksPort) — $libp2pPeers encrypted libp2p peer(s), $mainlinePeers Mainline tunnel peer(s)"

            else ->
                "Tor SOCKS5 ready (port $socksPort) — 0 compatible encrypted libp2p or TCP-KRPC peers reachable"
        }
        return TorTransportDiagnostics(
            torEnabled = enabled,
            socksProxyReady = socksReady,
            socksPort = socksPort,
            torTransportMode = effectiveMode,
            libp2pEncryptedPeerCount = libp2pPeers,
            mainlineCompatiblePeerCount = mainlinePeers,
            clearnetDirectStreamBlocked = clearnetBlocked,
            diagnosticSummary = summary
        )
    }

    /** Recomputes and publishes [torDiagnostics] after Tor, routing mode, or peer-count changes. */
    fun refreshTorDiagnostics() {
        _torDiagnostics.value = getTorTransportDiagnostics()
    }

    private fun shouldPrioritizeLibp2pOverTor(): Boolean = torConfig?.enabled == true &&
        _transportMode.value != TransportMode.MAINLINE_BEP44_ONLY &&
        secondaryLibp2p.torTransportMode == TorTransportMode.SOCKS5_TCP &&
        secondaryLibp2p.getActivePeerCount() > 0

    /** Backend that most recently completed a DHT read or write operation successfully. */
    @Volatile
    var lastSuccessfulBackend: TransportBackend = _activeBackend.value
        private set

    override val myNodeId: ByteArray
        get() = primaryDht.myNodeId

    override val lastOperationMetrics: DhtOpMetrics
        get() = _lastOperationMetrics.get()

    override fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics = recentPutMetrics[CryptoUtils.toHex(target)] ?: _lastOperationMetrics.get()

    override val totalGetCalls: Long
        get() = primaryDht.totalGetCalls + secondaryLibp2p.totalGetCalls

    override val totalPutCalls: Long
        get() = primaryDht.totalPutCalls + secondaryLibp2p.totalPutCalls

    override val totalBytesSent: Long
        get() = primaryDht.totalBytesSent + secondaryLibp2p.totalBytesSent

    override val totalBytesReceived: Long
        get() = primaryDht.totalBytesReceived + secondaryLibp2p.totalBytesReceived

    override var replicationK: Int
        get() = primaryDht.replicationK
        set(value) {
            primaryDht.replicationK = value
            secondaryLibp2p.replicationK = value
        }

    override fun setAdaptiveK(isMobileOrCgnat: Boolean) {
        primaryDht.setAdaptiveK(isMobileOrCgnat)
        secondaryLibp2p.setAdaptiveK(isMobileOrCgnat)
    }

    /** Updates the active [TransportMode] and aligns [activeBackend] with the new strategy. */
    fun setTransportMode(mode: TransportMode) {
        _transportMode.value = mode
        _activeBackend.value = when (mode) {
            TransportMode.LIBP2P_ONLY -> TransportBackend.LIBP2P_KADEMLIA

            TransportMode.MAINLINE_BEP44_ONLY -> TransportBackend.MAINLINE_BEP44

            TransportMode.DUAL_STACK_RACE -> lastSuccessfulBackend

            TransportMode.AUTO_FALLBACK,
            TransportMode.PRIORITY_ROUTED ->
                if (isPrimaryDegraded.value) TransportBackend.LIBP2P_KADEMLIA else TransportBackend.MAINLINE_BEP44
        }
    }

    /** Replaces the entire per-packet-type [TransportPriorityPolicy]. */
    fun setPriorityPolicy(policy: TransportPriorityPolicy) {
        _priorityPolicy.value = policy
    }

    /** Overrides the [TransportPathPreference] for a single [packetType]. */
    fun setPacketTypePreference(
        packetType: TransportPacketType,
        preference: TransportPathPreference
    ) {
        _priorityPolicy.value = _priorityPolicy.value.withPreference(packetType, preference)
    }

    /**
     * Resolves the effective routing preference for [packetType] given the global [transportMode]
     * and the configured [priorityPolicy].
     */
    fun resolvePreferenceFor(packetType: TransportPacketType): TransportPathPreference =
        fallbackCoordinator.resolvePreference(_transportMode.value, _priorityPolicy.value, packetType)

    /**
     * Returns true when media transfers for [packetType] should attempt unchunked direct libp2p
     * streaming before splitting payloads for Mainline BEP-44 DHT fallback.
     */
    fun shouldAttemptDirectMediaFirst(
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC
    ): Boolean {
        val torBlocked = torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR
        return fallbackCoordinator.shouldAttemptDirectMediaFirst(
            mode = _transportMode.value,
            policy = _priorityPolicy.value,
            packetType = packetType,
            torBlocked = torBlocked
        )
    }

    /** Clears circuit-breaker failure counters and degraded flags for both transport backends. */
    fun resetCircuitBreaker() {
        fallbackCoordinator.reset()
        if (_transportMode.value != TransportMode.LIBP2P_ONLY) {
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
    }

    override fun setTorProxy(config: TorProxyConfig?) {
        torConfig = config
        secondaryLibp2p.setTorProxy(config)
        primaryDht.setTorProxy(config)
        if (shouldPrioritizeLibp2pOverTor()) {
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
        } else if (config?.enabled != true && _transportMode.value != TransportMode.LIBP2P_ONLY) {
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
        refreshTorDiagnostics()
    }

    override val isTorRoutingActive: Boolean
        get() = when (_transportMode.value) {
            TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.isTorRoutingActive

            TransportMode.LIBP2P_ONLY -> secondaryLibp2p.isTorRoutingActive

            TransportMode.DUAL_STACK_RACE,
            TransportMode.AUTO_FALLBACK,
            TransportMode.PRIORITY_ROUTED ->
                primaryDht.isTorRoutingActive || secondaryLibp2p.isTorRoutingActive
        }

    override val torTransportMode: TorTransportMode
        get() {
            val mode = _transportMode.value
            val pMode = primaryDht.torTransportMode
            val sMode = secondaryLibp2p.torTransportMode
            if (torConfig?.enabled == true) {
                return when (mode) {
                    TransportMode.MAINLINE_BEP44_ONLY -> pMode

                    TransportMode.LIBP2P_ONLY -> sMode

                    TransportMode.DUAL_STACK_RACE,
                    TransportMode.AUTO_FALLBACK,
                    TransportMode.PRIORITY_ROUTED ->
                        if (pMode == TorTransportMode.BLOCKED_ERROR || sMode == TorTransportMode.BLOCKED_ERROR) {
                            TorTransportMode.BLOCKED_ERROR
                        } else if (pMode != TorTransportMode.DIRECT_UDP) pMode else sMode
                }
            }
            return when (mode) {
                TransportMode.LIBP2P_ONLY -> sMode
                else -> pMode
            }
        }

    override val torDiagnosticMessage: String?
        get() = "Mainline=[${primaryDht.torDiagnosticMessage ?: primaryDht.torTransportMode}] | libp2p=[${secondaryLibp2p.torDiagnosticMessage ?: secondaryLibp2p.torTransportMode}]"

    override fun start() {
        primaryDht.start()
        secondaryLibp2p.start()
        refreshTorDiagnostics()
    }

    override fun stop() {
        primaryDht.stop()
        secondaryLibp2p.stop()
        scope.cancel()
        refreshTorDiagnostics()
    }

    override fun getActivePeerCount(): Int = when (_transportMode.value) {
        TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.getActivePeerCount()

        TransportMode.LIBP2P_ONLY -> secondaryLibp2p.getActivePeerCount()

        TransportMode.DUAL_STACK_RACE,
        TransportMode.AUTO_FALLBACK,
        TransportMode.PRIORITY_ROUTED ->
            primaryDht.getActivePeerCount() + secondaryLibp2p.getActivePeerCount()
    }

    override suspend fun rebootstrap(force: Boolean): Boolean = coroutineScope {
        when (_transportMode.value) {
            TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.rebootstrap(force)

            TransportMode.LIBP2P_ONLY -> secondaryLibp2p.rebootstrap(force)

            TransportMode.DUAL_STACK_RACE,
            TransportMode.AUTO_FALLBACK,
            TransportMode.PRIORITY_ROUTED -> {
                val p = async { primaryDht.rebootstrap(force) }
                val s = async { secondaryLibp2p.rebootstrap(force) }
                p.await() || s.await()
            }
        }
    }

    override fun clearTargetShortcuts(target: ByteArray) {
        primaryDht.clearTargetShortcuts(target)
        secondaryLibp2p.clearTargetShortcuts(target)
    }

    override suspend fun verifyMutableStored(
        target: ByteArray,
        expectedValue: ByteArray?,
        minSeq: Long,
        salt: ByteArray?,
        timeoutMs: Long
    ): Boolean {
        clearTargetShortcuts(target)
        return when (_transportMode.value) {
            TransportMode.LIBP2P_ONLY ->
                secondaryLibp2p.verifyMutableStored(target, expectedValue, minSeq, salt, timeoutMs)

            TransportMode.MAINLINE_BEP44_ONLY ->
                primaryDht.verifyMutableStored(target, expectedValue, minSeq, salt, timeoutMs)

            else ->
                primaryDht.verifyMutableStored(target, expectedValue, minSeq, salt, timeoutMs) ||
                    secondaryLibp2p.verifyMutableStored(target, expectedValue, minSeq, salt, timeoutMs)
        }
    }

    override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> = when (_transportMode.value) {
        TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.preWarmTarget(target)

        TransportMode.LIBP2P_ONLY -> secondaryLibp2p.preWarmTarget(target)

        TransportMode.DUAL_STACK_RACE,
        TransportMode.AUTO_FALLBACK,
        TransportMode.PRIORITY_ROUTED -> {
            val p = primaryDht.preWarmTarget(target)
            if (p.isNotEmpty()) p else secondaryLibp2p.preWarmTarget(target)
        }
    }

    override fun preWarmTargetAsync(target: ByteArray): Job = scope.launch {
        preWarmTarget(target)
    }

    override suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
    ): DhtLeafNode.MutableItem? = getMutableForPacketType(
        target = target,
        salt = salt,
        skipLocalStore = skipLocalStore,
        timeoutMs = timeoutMs,
        probeAllReplicas = probeAllReplicas,
        minSeq = minSeq,
        packetType = TransportPacketType.SMALL_TEXT
    )

    /**
     * Reads a mutable item according to the configured routing priority for [packetType],
     * checking any locally received direct-stream inbox records first in O(1).
     */
    suspend fun getMutableForPacketType(
        target: ByteArray,
        salt: ByteArray? = null,
        skipLocalStore: Boolean = false,
        timeoutMs: Long = DhtLeafNode.FAST_GET_TIMEOUT_MS,
        probeAllReplicas: Boolean = false,
        minSeq: Long = -1L,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): DhtLeafNode.MutableItem? {
        val mode = _transportMode.value
        val targetPrefix = CryptoUtils.toHex(target).take(8)
        if (torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true))
            return null
        }

        if (mode != TransportMode.MAINLINE_BEP44_ONLY && !probeAllReplicas) {
            val directHit = (secondaryLibp2p as? Libp2pKademliaTransport)?.peekDirectInbox(target, salt, minSeq)
            if (directHit != null) {
                val hitMetrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 0)
                _lastOperationMetrics.set(hitMetrics)
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
                emitSample(
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    mode = mode,
                    operation = "GET",
                    targetPrefix = targetPrefix,
                    seq = directHit.seq,
                    payloadBytes = directHit.v.size,
                    rttMs = 0L,
                    success = true,
                    wasFallback = false,
                    raceWinner = false,
                    client = secondaryLibp2p,
                    metricsOverride = hitMetrics,
                    packetType = packetType,
                    usedDirectStream = true
                )
                return directHit.copy(nodesQueried = 1, nodesResponded = 1, lookupHops = 0)
            }
        }

        val preference = resolvePreferenceFor(packetType)
        return when (preference) {
            TransportPathPreference.DHT_ONLY -> {
                executeGetSingle(
                    client = primaryDht,
                    backend = TransportBackend.MAINLINE_BEP44,
                    mode = mode,
                    target = target,
                    targetPrefix = targetPrefix,
                    salt = salt,
                    skipLocalStore = skipLocalStore,
                    timeoutMs = timeoutMs,
                    probeAllReplicas = probeAllReplicas,
                    minSeq = minSeq,
                    wasFallback = false,
                    packetType = packetType
                )
            }

            TransportPathPreference.LIBP2P_ONLY -> {
                executeGetSingle(
                    client = secondaryLibp2p,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    mode = mode,
                    target = target,
                    targetPrefix = targetPrefix,
                    salt = salt,
                    skipLocalStore = skipLocalStore,
                    timeoutMs = timeoutMs,
                    probeAllReplicas = probeAllReplicas,
                    minSeq = minSeq,
                    wasFallback = false,
                    packetType = packetType
                )
            }

            TransportPathPreference.DUAL_STACK_RACE -> {
                if (shouldPrioritizeLibp2pOverTor()) {
                    executeLibp2pKadFirstGet(
                        mode = mode,
                        target = target,
                        targetPrefix = targetPrefix,
                        salt = salt,
                        skipLocalStore = skipLocalStore,
                        timeoutMs = timeoutMs,
                        probeAllReplicas = probeAllReplicas,
                        minSeq = minSeq,
                        packetType = packetType
                    )
                } else {
                    executeRaceGet(
                        mode = mode,
                        target = target,
                        targetPrefix = targetPrefix,
                        salt = salt,
                        skipLocalStore = skipLocalStore,
                        timeoutMs = timeoutMs,
                        probeAllReplicas = probeAllReplicas,
                        minSeq = minSeq,
                        packetType = packetType
                    )
                }
            }

            TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK -> {
                if (shouldPrioritizeLibp2pOverTor()) {
                    executeLibp2pKadFirstGet(
                        mode = mode,
                        target = target,
                        targetPrefix = targetPrefix,
                        salt = salt,
                        skipLocalStore = skipLocalStore,
                        timeoutMs = timeoutMs,
                        probeAllReplicas = probeAllReplicas,
                        minSeq = minSeq,
                        packetType = packetType
                    )
                } else {
                    executeAutoFallbackGet(
                        mode = mode,
                        target = target,
                        targetPrefix = targetPrefix,
                        salt = salt,
                        skipLocalStore = skipLocalStore,
                        timeoutMs = timeoutMs,
                        probeAllReplicas = probeAllReplicas,
                        minSeq = minSeq,
                        packetType = packetType
                    )
                }
            }

            TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK -> {
                executeLibp2pFirstGet(
                    mode = mode,
                    target = target,
                    targetPrefix = targetPrefix,
                    salt = salt,
                    skipLocalStore = skipLocalStore,
                    timeoutMs = timeoutMs,
                    probeAllReplicas = probeAllReplicas,
                    minSeq = minSeq,
                    packetType = packetType
                )
            }
        }.also { refreshTorDiagnostics() }
    }

    private suspend fun executeLibp2pKadFirstGet(
        mode: TransportMode,
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long,
        packetType: TransportPacketType
    ): DhtLeafNode.MutableItem? {
        val secItem = executeGetSingle(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            target = target,
            targetPrefix = targetPrefix,
            salt = salt,
            skipLocalStore = skipLocalStore,
            timeoutMs = timeoutMs,
            probeAllReplicas = probeAllReplicas,
            minSeq = minSeq,
            wasFallback = false,
            packetType = packetType
        )
        if (secItem != null) {
            return secItem
        }
        if (torConfig?.enabled == true && primaryDht.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return null
        }
        return executeGetSingle(
            client = primaryDht,
            backend = TransportBackend.MAINLINE_BEP44,
            mode = mode,
            target = target,
            targetPrefix = targetPrefix,
            salt = salt,
            skipLocalStore = skipLocalStore,
            timeoutMs = timeoutMs,
            probeAllReplicas = probeAllReplicas,
            minSeq = minSeq,
            wasFallback = true,
            packetType = packetType
        )
    }

    override suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        sk: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = putMutableForPacketType(
        target = target,
        v = v,
        seq = seq,
        salt = salt,
        sk = sk,
        skipLocalStore = skipLocalStore,
        packetType = TransportPacketType.SMALL_TEXT
    ).success

    /**
     * Signs and transmits a single 900-byte record using the priority routing policy for [packetType].
     */
    suspend fun putMutableForPacketType(
        target: ByteArray,
        v: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        sk: ByteArray,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer? = null
    ): TransportSendResult {
        val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        val sig = Ed25519Engine.sign(sk, signData)
        return try {
            putFramesForPacketType(
                frames = listOf(
                    SignedFrameUnit(
                        target = target,
                        payload = v,
                        seq = seq,
                        salt = salt,
                        publicKey = kp.publicKey,
                        signature = sig,
                        signingSeed = sk
                    )
                ),
                packetType = packetType,
                skipLocalStore = skipLocalStore,
                preferredDirectPeer = preferredDirectPeer
            )
        } finally {
            kp.seed.fill(0)
        }
    }

    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = putMutablePreSignedForPacketType(
        target = target,
        v = v,
        seq = seq,
        salt = salt,
        pk = pk,
        sig = sig,
        skipLocalStore = skipLocalStore,
        packetType = TransportPacketType.SMALL_TEXT
    ).success

    /**
     * Transmits a single pre-signed 900-byte record using the priority routing policy for [packetType].
     */
    suspend fun putMutablePreSignedForPacketType(
        target: ByteArray,
        v: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer? = null
    ): TransportSendResult = putFramesForPacketType(
        frames = listOf(
            SignedFrameUnit(
                target = target,
                payload = v,
                seq = seq,
                salt = salt,
                publicKey = pk,
                signature = sig
            )
        ),
        packetType = packetType,
        skipLocalStore = skipLocalStore,
        preferredDirectPeer = preferredDirectPeer
    )

    /**
     * Transmits a 1..N frame batch (such as multi-segment LPC-10 voice notes or chunked graphics)
     * according to the preferred transport path and automatic fallback policy for [packetType].
     */
    suspend fun putFramesForPacketType(
        frames: List<SignedFrameUnit>,
        packetType: TransportPacketType,
        skipLocalStore: Boolean = true,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer? = null
    ): TransportSendResult {
        val mode = _transportMode.value
        val preference = resolvePreferenceFor(packetType)
        if (frames.isEmpty()) {
            val emptyRes = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.REJECTED,
                framesDelivered = 0,
                totalFrames = 0
            )
            _lastSendResult.value = emptyRes
            return emptyRes
        }

        if (torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val errMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
            _lastOperationMetrics.set(errMetrics)
            val blockedRes = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.TOR_BLOCKED,
                framesDelivered = 0,
                totalFrames = frames.size
            )
            _lastSendResult.value = blockedRes
            return blockedRes
        }

        val result = when (preference) {
            TransportPathPreference.DHT_ONLY -> {
                executeSingleBackendBatch(
                    client = primaryDht,
                    backend = TransportBackend.MAINLINE_BEP44,
                    mode = mode,
                    preference = preference,
                    packetType = packetType,
                    frames = frames,
                    skipLocalStore = skipLocalStore,
                    wasFallback = false
                )
            }

            TransportPathPreference.LIBP2P_ONLY -> {
                executeLibp2pOnlyBatch(
                    mode = mode,
                    preference = preference,
                    packetType = packetType,
                    frames = frames,
                    skipLocalStore = skipLocalStore,
                    preferredDirectPeer = preferredDirectPeer
                )
            }

            TransportPathPreference.DUAL_STACK_RACE -> {
                if (shouldPrioritizeLibp2pOverTor()) {
                    executeLibp2pKadFirstBatch(
                        mode = mode,
                        preference = preference,
                        packetType = packetType,
                        frames = frames,
                        skipLocalStore = skipLocalStore
                    )
                } else {
                    executeRaceBatch(
                        mode = mode,
                        preference = preference,
                        packetType = packetType,
                        frames = frames,
                        skipLocalStore = skipLocalStore
                    )
                }
            }

            TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK -> {
                if (shouldPrioritizeLibp2pOverTor()) {
                    executeLibp2pKadFirstBatch(
                        mode = mode,
                        preference = preference,
                        packetType = packetType,
                        frames = frames,
                        skipLocalStore = skipLocalStore
                    )
                } else {
                    executeDhtPrimaryLibp2pFallbackBatch(
                        mode = mode,
                        preference = preference,
                        packetType = packetType,
                        frames = frames,
                        skipLocalStore = skipLocalStore,
                        preferredDirectPeer = preferredDirectPeer
                    )
                }
            }

            TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK -> {
                executeLibp2pDirectPrimaryDhtFallbackBatch(
                    mode = mode,
                    preference = preference,
                    packetType = packetType,
                    frames = frames,
                    skipLocalStore = skipLocalStore,
                    preferredDirectPeer = preferredDirectPeer
                )
            }
        }
        _lastSendResult.value = result
        refreshTorDiagnostics()
        return result
    }

    private suspend fun executeLibp2pKadFirstBatch(
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean
    ): TransportSendResult {
        val (secOk, secDelivered, secErr) = executeBatchOnClient(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = false,
            timeoutPerFrameMs = 0L
        )
        if (secOk) {
            lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
            return TransportSendResult(
                success = true,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                usedDirectLibp2p = false,
                usedFallback = false,
                framesDelivered = secDelivered,
                totalFrames = frames.size
            )
        }
        val secFailure = fallbackCoordinator.classifyFailure(
            errorMessage = secErr,
            activePeerCount = secondaryLibp2p.getActivePeerCount()
        )
        val primaryReady = isPrimaryDhtAvailable() &&
            !(torConfig?.enabled == true && primaryDht.torTransportMode == TorTransportMode.BLOCKED_ERROR)
        if (!primaryReady) {
            return TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                usedFallback = false,
                primaryFailureReason = secFailure,
                framesDelivered = secDelivered,
                totalFrames = frames.size
            )
        }
        val (pOk, pDelivered, pErr) = executeBatchOnClient(
            client = primaryDht,
            backend = TransportBackend.MAINLINE_BEP44,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = true,
            timeoutPerFrameMs = _priorityPolicy.value.dhtAttemptTimeoutMs
        )
        if (pOk) {
            lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
        return TransportSendResult(
            success = pOk,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = if (pOk) TransportBackend.MAINLINE_BEP44 else null,
            usedDirectLibp2p = false,
            usedFallback = true,
            primaryFailureReason = if (pOk) {
                TransportFailureReason.NONE
            } else {
                fallbackCoordinator.classifyFailure(
                    errorMessage = pErr ?: secErr,
                    activePeerCount = primaryDht.getActivePeerCount()
                )
            },
            framesDelivered = pDelivered,
            totalFrames = frames.size
        )
    }

    /**
     * Attempts to push an unchunked [encryptedMediaPayload] directly over `/pqchat/direct/1.0.0`
     * without touching Mainline BEP-44 DHT or splitting via `ChunkingEngine`.
     */
    suspend fun putDirectMediaOnly(
        target: ByteArray,
        encryptedMediaPayload: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        sk: ByteArray,
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer? = null
    ): TransportSendResult {
        val mode = _transportMode.value
        val preference = resolvePreferenceFor(packetType)
        if (torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val errMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
            _lastOperationMetrics.set(errMetrics)
            val blocked = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.TOR_BLOCKED,
                framesDelivered = 0,
                totalFrames = 1
            )
            _lastSendResult.value = blocked
            return blocked
        }

        val libp2p = secondaryLibp2p as? Libp2pKademliaTransport
        if (libp2p == null) {
            val noDirect = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.NO_PEERS,
                framesDelivered = 0,
                totalFrames = 1
            )
            _lastSendResult.value = noDirect
            return noDirect
        }

        val dhtReady = isPrimaryDhtAvailable()
        val libp2pAvailable = libp2p.hasDirectPeerAvailable(preferredDirectPeer)
        val plan = fallbackCoordinator.planLibp2pPrimaryExecution(
            preference = preference,
            libp2pAvailable = libp2pAvailable,
            dhtAvailable = dhtReady
        )
        if (!plan.tryPrimaryFirst) {
            if (dhtReady && plan.skipReason == TransportFailureReason.NO_PEERS) {
                recordLibp2pFailure()
            }
            val skipped = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = plan.skipReason,
                framesDelivered = 0,
                totalFrames = 1
            )
            _lastSendResult.value = skipped
            return skipped
        }

        if (plan.probeDue) {
            fallbackCoordinator.markLibp2pProbeAttempted()
        }

        val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
        val sig = Ed25519Engine.sign(sk, Bencode.encodeBep44SignData(encryptedMediaPayload, seq, salt))
        val targetPrefix = CryptoUtils.toHex(target).take(8)
        val t0 = clockProvider()
        var caughtErr: String? = null
        val ok = try {
            libp2p.sendDirectMediaPayload(
                target = target,
                encryptedPayload = encryptedMediaPayload,
                seq = seq,
                salt = salt,
                pk = kp.publicKey,
                sig = sig,
                packetType = packetType,
                preferredPeer = preferredDirectPeer,
                timeoutMs = _priorityPolicy.value.directAttemptTimeoutMs
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            caughtErr = e.message ?: "Direct libp2p media stream failed"
            false
        } finally {
            kp.seed.fill(0)
        }
        val rtt = (clockProvider() - t0).coerceAtLeast(0L)
        val metrics = libp2p.lastOperationMetrics
        _lastOperationMetrics.set(metrics)
        val err = if (ok) null else (caughtErr ?: libp2p.lastDirectStreamError ?: metrics.dhtError ?: "Direct libp2p media stream failed")
        emitSample(
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            operation = "DIRECT_MEDIA_PUT",
            targetPrefix = targetPrefix,
            seq = seq,
            payloadBytes = encryptedMediaPayload.size,
            rttMs = rtt,
            success = ok,
            wasFallback = false,
            raceWinner = false,
            client = libp2p,
            metricsOverride = metrics,
            explicitErr = err,
            packetType = packetType,
            usedDirectStream = ok
        )

        val result = if (ok) {
            recordLibp2pRecovery()
            TransportSendResult(
                success = true,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                usedDirectLibp2p = true,
                usedFallback = false,
                usedFragmentedDhtFallback = false,
                framesDelivered = 1,
                totalFrames = 1
            )
        } else {
            val reason = fallbackCoordinator.classifyFailure(
                errorMessage = err,
                timedOut = err?.contains("Timeout", ignoreCase = true) == true,
                activePeerCount = if (libp2p.hasDirectPeerAvailable(preferredDirectPeer)) 1 else 0
            )
            if (dhtReady && reason != TransportFailureReason.TOR_BLOCKED) {
                recordLibp2pFailure()
            }
            TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                usedDirectLibp2p = false,
                usedFallback = false,
                usedFragmentedDhtFallback = false,
                primaryFailureReason = reason,
                framesDelivered = 0,
                totalFrames = 1
            )
        }
        _lastSendResult.value = result
        return result
    }

    /**
     * Routes a media payload via `/pqchat/direct/1.0.0` by default without chunking, and invokes
     * [buildDhtFallbackChunks] lazily ONLY when the direct libp2p connection cannot be established
     * (or when the active routing policy does not prefer direct libp2p).
     */
    suspend fun putDirectMediaOrFallback(
        target: ByteArray,
        encryptedMediaPayload: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        sk: ByteArray,
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC,
        skipLocalStore: Boolean = true,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer? = null,
        buildDhtFallbackChunks: () -> List<SignedFrameUnit>
    ): TransportSendResult {
        val mode = _transportMode.value
        val preference = resolvePreferenceFor(packetType)
        if (torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val errMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
            _lastOperationMetrics.set(errMetrics)
            val blocked = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.TOR_BLOCKED,
                framesDelivered = 0,
                totalFrames = 1
            )
            _lastSendResult.value = blocked
            return blocked
        }

        if (preference == TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK ||
            preference == TransportPathPreference.LIBP2P_ONLY
        ) {
            val routeStarted = System.nanoTime()
            val directRes = putDirectMediaOnly(
                target = target,
                encryptedMediaPayload = encryptedMediaPayload,
                seq = seq,
                salt = salt,
                sk = sk,
                packetType = packetType,
                preferredDirectPeer = preferredDirectPeer
            )
            if (directRes.success) {
                return directRes
            }
            if (preference == TransportPathPreference.LIBP2P_ONLY ||
                !fallbackCoordinator.shouldTriggerFallback(directRes.primaryFailureReason, isPrimaryDhtAvailable())
            ) {
                return directRes
            }

            val primaryFinished = System.nanoTime()
            val chunks = buildDhtFallbackChunks()
            if (chunks.isEmpty()) {
                val emptyChunks = TransportSendResult(
                    success = false,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = null,
                    primaryFailureReason = TransportFailureReason.REJECTED,
                    framesDelivered = 0,
                    totalFrames = 0
                )
                _lastSendResult.value = emptyChunks
                return emptyChunks
            }

            val policy = _priorityPolicy.value
            val timing = fallbackTiming(
                packetType, TransportBackend.LIBP2P_KADEMLIA, routeStarted, primaryFinished, true
            )
            val (dhtOk, dhtDelivered, dhtErr) = executeBatchOnClient(
                client = primaryDht,
                backend = TransportBackend.MAINLINE_BEP44,
                mode = mode,
                packetType = packetType,
                frames = chunks,
                skipLocalStore = skipLocalStore,
                wasFallback = true,
                timeoutPerFrameMs = policy.dhtAttemptTimeoutMs,
                operationName = "FRAGMENTED_DHT_PUT"
            )
            timing?.let { onFallbackTiming?.invoke(it) }
            if (dhtOk) {
                lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
                _activeBackend.value = TransportBackend.MAINLINE_BEP44
            }
            val reason = if (directRes.primaryFailureReason != TransportFailureReason.NONE) {
                directRes.primaryFailureReason
            } else {
                fallbackCoordinator.classifyFailure(dhtErr, activePeerCount = primaryDht.getActivePeerCount())
            }
            val fallbackRes = TransportSendResult(
                success = dhtOk,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = if (dhtOk) TransportBackend.MAINLINE_BEP44 else null,
                usedDirectLibp2p = false,
                usedFallback = true,
                usedFragmentedDhtFallback = true,
                primaryFailureReason = reason,
                framesDelivered = dhtDelivered,
                totalFrames = chunks.size
            )
            _lastSendResult.value = fallbackRes
            return fallbackRes
        }

        val chunks = buildDhtFallbackChunks()
        return putFramesForPacketType(
            frames = chunks,
            packetType = packetType,
            skipLocalStore = skipLocalStore,
            preferredDirectPeer = preferredDirectPeer
        )
    }

    /**
     * Publishes a pre-signed 900-byte chunk directly to Mainline BEP-44 DHT as part of an explicit
     * chunked DHT fallback transfer without retrying direct libp2p first.
     */
    suspend fun putFallbackChunkToDht(
        target: ByteArray,
        v: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC
    ): TransportSendResult {
        val mode = _transportMode.value
        val preference = resolvePreferenceFor(packetType)
        if (torConfig?.enabled == true && torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val errMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
            _lastOperationMetrics.set(errMetrics)
            val blocked = TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                primaryFailureReason = TransportFailureReason.TOR_BLOCKED,
                framesDelivered = 0,
                totalFrames = 1
            )
            _lastSendResult.value = blocked
            return blocked
        }
        val (ok, delivered, err) = executeBatchOnClient(
            client = primaryDht,
            backend = TransportBackend.MAINLINE_BEP44,
            mode = mode,
            packetType = packetType,
            frames = listOf(SignedFrameUnit(target, v, seq, salt, pk, sig)),
            skipLocalStore = skipLocalStore,
            wasFallback = true,
            timeoutPerFrameMs = _priorityPolicy.value.dhtAttemptTimeoutMs,
            operationName = "FRAGMENTED_DHT_PUT"
        )
        if (ok) {
            lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
        val result = TransportSendResult(
            success = ok,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = if (ok) TransportBackend.MAINLINE_BEP44 else null,
            usedDirectLibp2p = false,
            usedFallback = true,
            usedFragmentedDhtFallback = true,
            primaryFailureReason = if (ok) TransportFailureReason.NONE else fallbackCoordinator.classifyFailure(
                errorMessage = err,
                activePeerCount = primaryDht.getActivePeerCount()
            ),
            framesDelivered = delivered,
            totalFrames = 1
        )
        _lastSendResult.value = result
        return result
    }

    override suspend fun sendCoverTrafficDummy(): ByteArray? {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val noise = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        return try {
            val res = putMutableForPacketType(
                target = target,
                v = noise,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = kp.seed,
                skipLocalStore = true,
                packetType = TransportPacketType.COVER_AND_BACKGROUND
            )
            if (res.success) target else null
        } finally {
            kp.seed.fill(0)
        }
    }

    override suspend fun sendKeepalivePing(): Boolean = when (_transportMode.value) {
        TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.sendKeepalivePing()

        TransportMode.LIBP2P_ONLY -> secondaryLibp2p.sendKeepalivePing()

        TransportMode.DUAL_STACK_RACE -> coroutineScope {
            val p = async { primaryDht.sendKeepalivePing() }
            val s = async { secondaryLibp2p.sendKeepalivePing() }
            p.await() || s.await()
        }

        TransportMode.AUTO_FALLBACK,
        TransportMode.PRIORITY_ROUTED -> {
            if (isPrimaryDegraded.value) secondaryLibp2p.sendKeepalivePing()
            else primaryDht.sendKeepalivePing() || secondaryLibp2p.sendKeepalivePing()
        }
    }

    override suspend fun samplePopulatedTargets(maxTargets: Int): List<ByteArray> = when (_transportMode.value) {
        TransportMode.LIBP2P_ONLY -> secondaryLibp2p.samplePopulatedTargets(maxTargets)
        else -> primaryDht.samplePopulatedTargets(maxTargets)
    }

    // ==================== Internal Batch & Priority Execution ====================

    private suspend fun putUnitWithTimeout(
        client: DhtClient,
        unit: SignedFrameUnit,
        skipLocalStore: Boolean,
        timeoutMs: Long
    ): Pair<Boolean, String?> {
        suspend fun invokePut(): Boolean {
            val seed = unit.signingSeed
            return if (seed != null && seed.size == Ed25519Engine.SEED_SIZE) {
                client.putMutable(unit.target, unit.payload, unit.seq, unit.salt, seed, skipLocalStore)
            } else {
                client.putMutablePreSigned(
                    unit.target, unit.payload, unit.seq, unit.salt, unit.publicKey, unit.signature, skipLocalStore
                )
            }
        }
        if (timeoutMs <= 0L) {
            return try {
                val ok = invokePut()
                ok to if (ok) null else client.lastOperationMetrics.dhtError
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                false to (e.message ?: "Network error")
            }
        }
        var timedOut = false
        var caughtErr: String? = null
        val ok = withTimeoutOrNull(timeoutMs) {
            try {
                invokePut()
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                caughtErr = e.message ?: "Network error"
                false
            }
        }
        if (ok == null) {
            timedOut = true
            return false to "Timeout waiting for transport (${timeoutMs}ms)"
        }
        val err = if (ok) null else (caughtErr ?: client.lastOperationMetrics.dhtError)
        return ok to if (timedOut) "Timeout waiting for transport" else err
    }

    private suspend fun executeBatchOnClient(
        client: DhtClient,
        backend: TransportBackend,
        mode: TransportMode,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        wasFallback: Boolean,
        timeoutPerFrameMs: Long,
        operationName: String = "PUT"
    ): Triple<Boolean, Int, String?> {
        var delivered = 0
        var firstError: String? = null
        for (unit in frames) {
            val targetPrefix = CryptoUtils.toHex(unit.target).take(8)
            val t0 = clockProvider()
            val (ok, err) = putUnitWithTimeout(client, unit, skipLocalStore, timeoutPerFrameMs)
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val clientMetrics = client.lastPutMetricsForTarget(unit.target)
            val metrics = if (err != null && clientMetrics.dhtError == null) {
                clientMetrics.copy(dhtError = err)
            } else {
                clientMetrics
            }
            _lastOperationMetrics.set(metrics)
            recordPutMetrics(unit.target, metrics)
            emitSample(
                backend = backend,
                mode = mode,
                operation = operationName,
                targetPrefix = targetPrefix,
                seq = unit.seq,
                payloadBytes = unit.payload.size,
                rttMs = rtt,
                success = ok,
                wasFallback = wasFallback,
                raceWinner = false,
                client = client,
                metricsOverride = metrics,
                explicitErr = err,
                packetType = packetType
            )
            if (ok) {
                delivered++
            } else {
                if (firstError == null) firstError = err ?: "Transport PUT failed"
                return Triple(false, delivered, firstError)
            }
        }
        return Triple(true, delivered, null)
    }

    private suspend fun tryDirectLibp2pStreamBatch(
        mode: TransportMode,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer?,
        wasFallback: Boolean,
        timeoutMs: Long
    ): Triple<Boolean, Int, String?> {
        val libp2p = secondaryLibp2p as? Libp2pKademliaTransport
        val targetPrefix = CryptoUtils.toHex(frames.first().target).take(8)
        if (libp2p != null) {
            val t0 = clockProvider()
            val ok = try {
                libp2p.sendDirectFrames(
                    frames = frames,
                    packetType = packetType,
                    preferredPeer = preferredDirectPeer,
                    timeoutMs = timeoutMs
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                val err = e.message ?: "Direct libp2p stream failed"
                val metrics = DhtOpMetrics(dhtError = err)
                _lastOperationMetrics.set(metrics)
                frames.forEach { recordPutMetrics(it.target, metrics) }
                emitSample(
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    mode = mode,
                    operation = "DIRECT_PUT",
                    targetPrefix = targetPrefix,
                    seq = frames.first().seq,
                    payloadBytes = frames.sumOf { it.payload.size },
                    rttMs = (clockProvider() - t0).coerceAtLeast(0L),
                    success = false,
                    wasFallback = wasFallback,
                    raceWinner = false,
                    client = libp2p,
                    metricsOverride = metrics,
                    explicitErr = err,
                    packetType = packetType,
                    usedDirectStream = false
                )
                return Triple(false, 0, err)
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val metrics = libp2p.lastOperationMetrics
            _lastOperationMetrics.set(metrics)
            frames.forEach { recordPutMetrics(it.target, metrics) }
            emitSample(
                backend = TransportBackend.LIBP2P_KADEMLIA,
                mode = mode,
                operation = "DIRECT_PUT",
                targetPrefix = targetPrefix,
                seq = frames.first().seq,
                payloadBytes = frames.sumOf { it.payload.size },
                rttMs = rtt,
                success = ok,
                wasFallback = wasFallback,
                raceWinner = false,
                client = libp2p,
                metricsOverride = metrics,
                explicitErr = if (ok) null else (libp2p.lastDirectStreamError ?: metrics.dhtError),
                packetType = packetType,
                usedDirectStream = ok
            )
            return if (ok) {
                Triple(true, frames.size, null)
            } else {
                Triple(false, 0, libp2p.lastDirectStreamError ?: metrics.dhtError ?: "Direct libp2p stream failed")
            }
        }

        // Generic DhtClient test double: push batch with directAttemptTimeoutMs
        return executeBatchOnClient(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = wasFallback,
            timeoutPerFrameMs = timeoutMs,
            operationName = "DIRECT_PUT"
        )
    }

    private suspend fun executeSingleBackendBatch(
        client: DhtClient,
        backend: TransportBackend,
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        wasFallback: Boolean
    ): TransportSendResult {
        val (ok, delivered, err) = executeBatchOnClient(
            client = client,
            backend = backend,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = wasFallback,
            timeoutPerFrameMs = 0L
        )
        if (ok) {
            lastSuccessfulBackend = backend
            _activeBackend.value = backend
        }
        return TransportSendResult(
            success = ok,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = if (ok) backend else null,
            usedDirectLibp2p = false,
            usedFallback = wasFallback,
            usedFragmentedDhtFallback = false,
            primaryFailureReason = if (ok) TransportFailureReason.NONE else classifyTransportFailure(err),
            framesDelivered = delivered,
            totalFrames = frames.size
        )
    }

    private suspend fun executeLibp2pOnlyBatch(
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer?
    ): TransportSendResult {
        val policy = _priorityPolicy.value
        val preferDirect = (packetType == TransportPacketType.VECTOR_GRAPHIC || packetType == TransportPacketType.VOICE_NOTE_LPC10) &&
            (secondaryLibp2p as? Libp2pKademliaTransport)?.directPeersOrPreferredAvailable(preferredDirectPeer) == true
        if (preferDirect) {
            val (directOk, directCount, _) = tryDirectLibp2pStreamBatch(
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                preferredDirectPeer = preferredDirectPeer,
                wasFallback = false,
                timeoutMs = policy.directAttemptTimeoutMs
            )
            if (directOk) {
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                    usedDirectLibp2p = true,
                    usedFallback = false,
                    framesDelivered = directCount,
                    totalFrames = frames.size
                )
            }
        }
        val (kadOk, kadCount, err) = executeBatchOnClient(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = false,
            timeoutPerFrameMs = 0L
        )
        if (kadOk) {
            lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
        }
        return TransportSendResult(
            success = kadOk,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = if (kadOk) TransportBackend.LIBP2P_KADEMLIA else null,
            usedDirectLibp2p = false,
            usedFallback = false,
            primaryFailureReason = if (kadOk) TransportFailureReason.NONE else classifyTransportFailure(err),
            framesDelivered = kadCount,
            totalFrames = frames.size
        )
    }

    private fun Libp2pKademliaTransport.directPeersOrPreferredAvailable(
        preferred: Libp2pKademliaTransport.Libp2pPeer?
    ): Boolean = isDirectStreamPermitted() && (preferred != null || getDirectPeers().isNotEmpty())

    private suspend fun executeRaceBatch(
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean
    ): TransportSendResult {
        var allOk = true
        var delivered = 0
        var lastWinner: TransportBackend? = null
        var firstErr: String? = null
        for (unit in frames) {
            val targetPrefix = CryptoUtils.toHex(unit.target).take(8)
            val ok = executeRacePut(
                mode = mode,
                packetType = packetType,
                operation = "PUT",
                target = unit.target,
                targetPrefix = targetPrefix,
                seq = unit.seq,
                payloadBytes = unit.payload.size,
                putPrimary = {
                    if (unit.signingSeed != null) {
                        primaryDht.putMutable(
                            unit.target, unit.payload, unit.seq, unit.salt, unit.signingSeed, skipLocalStore
                        )
                    } else {
                        primaryDht.putMutablePreSigned(
                            unit.target, unit.payload, unit.seq, unit.salt, unit.publicKey, unit.signature, skipLocalStore
                        )
                    }
                },
                putSecondary = {
                    if (unit.signingSeed != null) {
                        secondaryLibp2p.putMutable(
                            unit.target, unit.payload, unit.seq, unit.salt, unit.signingSeed, skipLocalStore
                        )
                    } else {
                        secondaryLibp2p.putMutablePreSigned(
                            unit.target, unit.payload, unit.seq, unit.salt, unit.publicKey, unit.signature, skipLocalStore
                        )
                    }
                }
            )
            if (ok) {
                delivered++
                lastWinner = lastSuccessfulBackend
            } else {
                allOk = false
                if (firstErr == null) firstErr = _lastOperationMetrics.get().dhtError
                break
            }
        }
        return TransportSendResult(
            success = allOk,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = if (allOk) lastWinner else null,
            usedDirectLibp2p = false,
            usedFallback = false,
            primaryFailureReason = if (allOk) TransportFailureReason.NONE else classifyTransportFailure(firstErr),
            framesDelivered = delivered,
            totalFrames = frames.size
        )
    }

    private suspend fun executeDhtPrimaryLibp2pFallbackBatch(
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer?
    ): TransportSendResult {
        val routeStarted = System.nanoTime()
        val policy = _priorityPolicy.value
        val primaryReady = isPrimaryDhtAvailable()
        val secondaryReady = isSecondaryAvailable() || preferredDirectPeer != null
        val plan = fallbackCoordinator.planDhtPrimaryExecution(
            preference = preference,
            primaryAvailable = primaryReady,
            secondaryAvailable = secondaryReady
        )
        var triedPrimary = false
        var primaryFinished = routeStarted
        var primaryFailureReason = TransportFailureReason.NONE

        val primaryTimeoutMs = if (secondaryReady) policy.dhtAttemptTimeoutMs else 0L

        if (plan.tryPrimaryFirst) {
            triedPrimary = true
            if (plan.probeDue) {
                fallbackCoordinator.markPrimaryProbeAttempted()
            }
            val (primaryOk, delivered, err) = executeBatchOnClient(
                client = primaryDht,
                backend = TransportBackend.MAINLINE_BEP44,
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                wasFallback = false,
                timeoutPerFrameMs = primaryTimeoutMs
            )
            primaryFinished = System.nanoTime()
            if (primaryOk) {
                recordPrimaryRecovery()
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.MAINLINE_BEP44,
                    usedDirectLibp2p = false,
                    usedFallback = false,
                    framesDelivered = delivered,
                    totalFrames = frames.size
                )
            }
            primaryFailureReason = fallbackCoordinator.classifyFailure(
                errorMessage = err,
                timedOut = err?.contains("Timeout", ignoreCase = true) == true,
                activePeerCount = primaryDht.getActivePeerCount()
            )
            if (primaryFailureReason != TransportFailureReason.TOR_BLOCKED) {
                recordPrimaryFailure()
            }
            if (!fallbackCoordinator.shouldTriggerFallback(primaryFailureReason, secondaryReady)) {
                return TransportSendResult(
                    success = false,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = null,
                    usedFallback = false,
                    primaryFailureReason = primaryFailureReason,
                    framesDelivered = 0,
                    totalFrames = frames.size
                )
            }
        } else {
            primaryFailureReason = plan.skipReason
            if (primaryFailureReason == TransportFailureReason.NO_PEERS) {
                recordPrimaryFailure()
            }
        }

        if (!secondaryReady) {
            return TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                usedFallback = false,
                primaryFailureReason = primaryFailureReason,
                framesDelivered = 0,
                totalFrames = frames.size
            )
        }

        // Fallback to libp2p: prioritize direct streams (/pqchat/direct/1.0.0) first, then Kademlia PUT_VALUE
        val libp2p = secondaryLibp2p as? Libp2pKademliaTransport
        val timing = fallbackTiming(
            packetType, TransportBackend.MAINLINE_BEP44, routeStarted, primaryFinished, triedPrimary
        )
        if (libp2p != null && libp2p.isDirectStreamPermitted()) {
            val (directOk, directCount, _) = tryDirectLibp2pStreamBatch(
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                preferredDirectPeer = preferredDirectPeer,
                wasFallback = true,
                timeoutMs = policy.directAttemptTimeoutMs
            )
            if (directOk) {
                timing?.let { onFallbackTiming?.invoke(it) }
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                    usedDirectLibp2p = true,
                    usedFallback = true,
                    primaryFailureReason = primaryFailureReason,
                    framesDelivered = directCount,
                    totalFrames = frames.size
                )
            }
        }

        val (secOk, secDelivered, secErr) = executeBatchOnClient(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = true,
            timeoutPerFrameMs = 0L
        )
        timing?.let { onFallbackTiming?.invoke(it) }
        if (secOk) {
            lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
            return TransportSendResult(
                success = true,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                usedDirectLibp2p = false,
                usedFallback = true,
                primaryFailureReason = primaryFailureReason,
                framesDelivered = secDelivered,
                totalFrames = frames.size
            )
        }

        // If primary was skipped via circuit breaker and secondary also failed, try primary as last resort
        if (!triedPrimary && primaryReady) {
            fallbackCoordinator.markPrimaryProbeAttempted()
            val (rescueOk, rescueCount, rescueErr) = executeBatchOnClient(
                client = primaryDht,
                backend = TransportBackend.MAINLINE_BEP44,
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                wasFallback = true,
                timeoutPerFrameMs = policy.dhtAttemptTimeoutMs
            )
            if (rescueOk) {
                recordPrimaryRecovery()
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.MAINLINE_BEP44,
                    usedFallback = true,
                    framesDelivered = rescueCount,
                    totalFrames = frames.size
                )
            }
            primaryFailureReason = fallbackCoordinator.classifyFailure(rescueErr, activePeerCount = primaryDht.getActivePeerCount())
        } else if (primaryFailureReason == TransportFailureReason.NONE) {
            primaryFailureReason = fallbackCoordinator.classifyFailure(secErr, activePeerCount = secondaryLibp2p.getActivePeerCount())
        }

        return TransportSendResult(
            success = false,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = null,
            usedFallback = true,
            primaryFailureReason = primaryFailureReason,
            framesDelivered = 0,
            totalFrames = frames.size
        )
    }

    private suspend fun executeLibp2pDirectPrimaryDhtFallbackBatch(
        mode: TransportMode,
        preference: TransportPathPreference,
        packetType: TransportPacketType,
        frames: List<SignedFrameUnit>,
        skipLocalStore: Boolean,
        preferredDirectPeer: Libp2pKademliaTransport.Libp2pPeer?
    ): TransportSendResult {
        val routeStarted = System.nanoTime()
        val policy = _priorityPolicy.value
        val dhtReady = isPrimaryDhtAvailable()
        val libp2pAvailable = when (val lib = secondaryLibp2p) {
            is Libp2pKademliaTransport ->
                lib.isDirectStreamPermitted() && (preferredDirectPeer != null || lib.getActivePeerCount() > 0)

            else -> secondaryLibp2p.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode
        }
        val plan = fallbackCoordinator.planLibp2pPrimaryExecution(
            preference = preference,
            libp2pAvailable = libp2pAvailable,
            dhtAvailable = dhtReady
        )
        var triedLibp2p = false
        var primaryFinished = routeStarted
        var primaryFailureReason = TransportFailureReason.NONE

        if (plan.tryPrimaryFirst) {
            triedLibp2p = true
            if (plan.probeDue) {
                fallbackCoordinator.markLibp2pProbeAttempted()
            }
            val (directOk, directCount, directErr) = tryDirectLibp2pStreamBatch(
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                preferredDirectPeer = preferredDirectPeer,
                wasFallback = false,
                timeoutMs = policy.directAttemptTimeoutMs
            )
            primaryFinished = System.nanoTime()
            if (directOk) {
                recordLibp2pRecovery()
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                    usedDirectLibp2p = true,
                    usedFallback = false,
                    usedFragmentedDhtFallback = false,
                    framesDelivered = directCount,
                    totalFrames = frames.size
                )
            }
            primaryFailureReason = fallbackCoordinator.classifyFailure(
                errorMessage = directErr,
                timedOut = directErr?.contains("Timeout", ignoreCase = true) == true,
                activePeerCount = if (libp2pAvailable) secondaryLibp2p.getActivePeerCount() else 0
            )
            if (dhtReady && primaryFailureReason != TransportFailureReason.TOR_BLOCKED) {
                recordLibp2pFailure()
            }
            if (!fallbackCoordinator.shouldTriggerFallback(primaryFailureReason, dhtReady)) {
                return TransportSendResult(
                    success = false,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = null,
                    usedDirectLibp2p = false,
                    usedFallback = false,
                    usedFragmentedDhtFallback = false,
                    primaryFailureReason = primaryFailureReason,
                    framesDelivered = 0,
                    totalFrames = frames.size
                )
            }
        } else {
            primaryFailureReason = plan.skipReason
            if (dhtReady && primaryFailureReason == TransportFailureReason.NO_PEERS) {
                recordLibp2pFailure()
            }
        }

        if (!dhtReady) {
            return TransportSendResult(
                success = false,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = null,
                usedDirectLibp2p = false,
                usedFallback = false,
                usedFragmentedDhtFallback = false,
                primaryFailureReason = primaryFailureReason,
                framesDelivered = 0,
                totalFrames = frames.size
            )
        }

        // Transparent fallback to fragmented Mainline BEP-44 DHT transfer (each 900B fragment stored in DHT)
        val timing = fallbackTiming(
            packetType, TransportBackend.LIBP2P_KADEMLIA, routeStarted, primaryFinished, triedLibp2p
        )
        val (dhtOk, dhtDelivered, dhtErr) = executeBatchOnClient(
            client = primaryDht,
            backend = TransportBackend.MAINLINE_BEP44,
            mode = mode,
            packetType = packetType,
            frames = frames,
            skipLocalStore = skipLocalStore,
            wasFallback = true,
            timeoutPerFrameMs = policy.dhtAttemptTimeoutMs,
            operationName = "FRAGMENTED_DHT_PUT"
        )
        timing?.let { onFallbackTiming?.invoke(it) }
        if (dhtOk) {
            lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
            return TransportSendResult(
                success = true,
                packetType = packetType,
                chosenPreference = preference,
                finalBackend = TransportBackend.MAINLINE_BEP44,
                usedDirectLibp2p = false,
                usedFallback = true,
                usedFragmentedDhtFallback = true,
                primaryFailureReason = primaryFailureReason,
                framesDelivered = dhtDelivered,
                totalFrames = frames.size
            )
        }

        // If libp2p was skipped via circuit breaker and DHT also failed, rescue-probe direct libp2p once
        if (!triedLibp2p && libp2pAvailable) {
            fallbackCoordinator.markLibp2pProbeAttempted()
            val (rescueOk, rescueCount, _) = tryDirectLibp2pStreamBatch(
                mode = mode,
                packetType = packetType,
                frames = frames,
                skipLocalStore = skipLocalStore,
                preferredDirectPeer = preferredDirectPeer,
                wasFallback = true,
                timeoutMs = policy.directAttemptTimeoutMs
            )
            if (rescueOk) {
                recordLibp2pRecovery()
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                    usedDirectLibp2p = true,
                    usedFallback = true,
                    usedFragmentedDhtFallback = false,
                    framesDelivered = rescueCount,
                    totalFrames = frames.size
                )
            }
        }

        if (primaryFailureReason == TransportFailureReason.NONE) {
            primaryFailureReason = fallbackCoordinator.classifyFailure(dhtErr, activePeerCount = primaryDht.getActivePeerCount())
        }
        return TransportSendResult(
            success = false,
            packetType = packetType,
            chosenPreference = preference,
            finalBackend = null,
            usedDirectLibp2p = false,
            usedFallback = true,
            usedFragmentedDhtFallback = true,
            primaryFailureReason = primaryFailureReason,
            framesDelivered = dhtDelivered,
            totalFrames = frames.size
        )
    }

    private suspend fun executeRacePut(
        mode: TransportMode,
        packetType: TransportPacketType,
        operation: String,
        target: ByteArray,
        targetPrefix: String,
        seq: Long,
        payloadBytes: Int,
        putPrimary: suspend () -> Boolean,
        putSecondary: suspend () -> Boolean
    ): Boolean = coroutineScope {
        val tStart = clockProvider()
        val pDef = scope.async {
            val s0 = clockProvider()
            val ok = try { putPrimary() } catch (_: Exception) { false }
            val dt = (clockProvider() - s0).coerceAtLeast(0L)
            Triple(ok, dt, primaryDht.lastPutMetricsForTarget(target))
        }
        val sDef = scope.async {
            val s0 = clockProvider()
            val ok = try { putSecondary() } catch (_: Exception) { false }
            val dt = (clockProvider() - s0).coerceAtLeast(0L)
            Triple(ok, dt, secondaryLibp2p.lastPutMetricsForTarget(target))
        }

        // Wait for the first result, then give the peer backend a brief bounded grace window
        // so both complete synchronously when fast, while slow timeouts never stall the caller.
        while (!pDef.isCompleted && !sDef.isCompleted) {
            delay(5L)
        }
        val firstSucceeded = (pDef.isCompleted && pDef.getCompleted().first) ||
            (sDef.isCompleted && sDef.getCompleted().first)
        if (firstSucceeded) {
            withTimeoutOrNull(350L) {
                if (!pDef.isCompleted) pDef.await()
                if (!sDef.isCompleted) sDef.await()
            }
        } else {
            pDef.await()
            sDef.await()
        }

        val pRes = if (pDef.isCompleted) pDef.getCompleted() else null
        val sRes = if (sDef.isCompleted) sDef.getCompleted() else null
        if (pRes == null) {
            scope.launch {
                val (pOk, pRtt, pMetrics) = pDef.await()
                emitSample(TransportBackend.MAINLINE_BEP44, mode, operation, targetPrefix, seq, payloadBytes, pRtt, pOk, wasFallback = false, raceWinner = false, client = primaryDht, metricsOverride = pMetrics, packetType = packetType)
            }
        }
        if (sRes == null) {
            scope.launch {
                val (sOk, sRtt, sMetrics) = sDef.await()
                emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, operation, targetPrefix, seq, payloadBytes, sRtt, sOk, wasFallback = false, raceWinner = false, client = secondaryLibp2p, metricsOverride = sMetrics, packetType = packetType)
            }
        }

        val pOk = pRes?.first == true
        val pRtt = pRes?.second ?: 0L
        val pMetrics = pRes?.third ?: primaryDht.lastPutMetricsForTarget(target)
        val sOk = sRes?.first == true
        val sRtt = sRes?.second ?: 0L
        val sMetrics = sRes?.third ?: secondaryLibp2p.lastPutMetricsForTarget(target)

        val winner: TransportBackend? = when {
            pOk && sOk -> if (pRtt <= sRtt) TransportBackend.MAINLINE_BEP44 else TransportBackend.LIBP2P_KADEMLIA
            pOk -> TransportBackend.MAINLINE_BEP44
            sOk -> TransportBackend.LIBP2P_KADEMLIA
            else -> null
        }

        if (pRes != null) {
            emitSample(TransportBackend.MAINLINE_BEP44, mode, operation, targetPrefix, seq, payloadBytes, pRtt, pOk, wasFallback = false, raceWinner = winner == TransportBackend.MAINLINE_BEP44, client = primaryDht, metricsOverride = pMetrics, packetType = packetType)
        }
        if (sRes != null) {
            emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, operation, targetPrefix, seq, payloadBytes, sRtt, sOk, wasFallback = false, raceWinner = winner == TransportBackend.LIBP2P_KADEMLIA, client = secondaryLibp2p, metricsOverride = sMetrics, packetType = packetType)
        }

        when (winner) {
            TransportBackend.MAINLINE_BEP44 -> {
                _lastOperationMetrics.set(pMetrics)
                recordPutMetrics(target, pMetrics)
                lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
                _activeBackend.value = TransportBackend.MAINLINE_BEP44
            }

            TransportBackend.LIBP2P_KADEMLIA -> {
                _lastOperationMetrics.set(sMetrics)
                recordPutMetrics(target, sMetrics)
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
            }

            null -> {
                val combinedErr = listOfNotNull(pMetrics.dhtError, sMetrics.dhtError).distinct().joinToString("; ").ifBlank { null }
                val combinedMetrics = pMetrics.copy(
                    nodesQueried = pMetrics.nodesQueried + sMetrics.nodesQueried,
                    dhtError = combinedErr
                )
                _lastOperationMetrics.set(combinedMetrics)
                recordPutMetrics(target, combinedMetrics)
            }
        }
        val total = pOk || sOk
        if (!total && clockProvider() < tStart) return@coroutineScope false
        total
    }

    private suspend fun executeGetSingle(
        client: DhtClient,
        backend: TransportBackend,
        mode: TransportMode,
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long,
        wasFallback: Boolean,
        packetType: TransportPacketType
    ): DhtLeafNode.MutableItem? {
        val t0 = clockProvider()
        val item = try {
            client.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
        } catch (_: Exception) {
            null
        }
        val rtt = (clockProvider() - t0).coerceAtLeast(0L)
        _lastOperationMetrics.set(client.lastOperationMetrics)
        val ok = item != null
        if (ok) {
            lastSuccessfulBackend = backend
            _activeBackend.value = backend
        }
        emitSample(
            backend = backend,
            mode = mode,
            operation = "GET",
            targetPrefix = targetPrefix,
            seq = item?.seq ?: 1L,
            payloadBytes = item?.v?.size ?: 0,
            rttMs = rtt,
            success = ok,
            wasFallback = wasFallback,
            raceWinner = false,
            client = client,
            packetType = packetType
        )
        return item
    }

    private suspend fun executeRaceGet(
        mode: TransportMode,
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long,
        packetType: TransportPacketType
    ): DhtLeafNode.MutableItem? = coroutineScope {
        if (probeAllReplicas) {
            val pDef = async {
                val t0 = clockProvider()
                val res = try { primaryDht.getMutable(target, salt, skipLocalStore, timeoutMs, true, minSeq) } catch (_: Exception) { null }
                Triple(res, (clockProvider() - t0).coerceAtLeast(0L), primaryDht.lastOperationMetrics)
            }
            val sDef = async {
                val t0 = clockProvider()
                val res = try { secondaryLibp2p.getMutable(target, salt, skipLocalStore, timeoutMs, true, minSeq) } catch (_: Exception) { null }
                Triple(res, (clockProvider() - t0).coerceAtLeast(0L), secondaryLibp2p.lastOperationMetrics)
            }
            val (pRes, pRtt, pMetrics) = pDef.await()
            val (sRes, sRtt, sMetrics) = sDef.await()
            val winner: TransportBackend? = when {
                pRes != null && sRes != null -> if (pRes.seq > sRes.seq || (pRes.seq == sRes.seq && pRtt <= sRtt)) TransportBackend.MAINLINE_BEP44 else TransportBackend.LIBP2P_KADEMLIA
                pRes != null -> TransportBackend.MAINLINE_BEP44
                sRes != null -> TransportBackend.LIBP2P_KADEMLIA
                else -> null
            }
            emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, pRes?.seq ?: 1L, pRes?.v?.size ?: 0, pRtt, pRes != null, wasFallback = false, raceWinner = winner == TransportBackend.MAINLINE_BEP44, client = primaryDht, metricsOverride = pMetrics, packetType = packetType)
            emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, "GET", targetPrefix, sRes?.seq ?: 1L, sRes?.v?.size ?: 0, sRtt, sRes != null, wasFallback = false, raceWinner = winner == TransportBackend.LIBP2P_KADEMLIA, client = secondaryLibp2p, metricsOverride = sMetrics, packetType = packetType)
            return@coroutineScope when (winner) {
                TransportBackend.LIBP2P_KADEMLIA -> { _lastOperationMetrics.set(sMetrics); sRes }
                TransportBackend.MAINLINE_BEP44 -> { _lastOperationMetrics.set(pMetrics); pRes }
                null -> { _lastOperationMetrics.set(pMetrics); null }
            }
        }

        // First-verified-hit wins immediately when probeAllReplicas == false
        val firstHit = CompletableDeferred<Pair<TransportBackend, DhtLeafNode.MutableItem>>()
        val remaining = AtomicInteger(2)

        val pJob = launch {
            val t0 = clockProvider()
            val res = try {
                primaryDht.getMutable(target, salt, skipLocalStore, timeoutMs, false, minSeq)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                null
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val won = res != null && firstHit.complete(TransportBackend.MAINLINE_BEP44 to res)
            emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, res?.seq ?: 1L, res?.v?.size ?: 0, rtt, res != null, wasFallback = false, raceWinner = won, client = primaryDht, packetType = packetType)
            if (remaining.decrementAndGet() == 0 && !firstHit.isCompleted) {
                firstHit.cancel()
            }
        }

        val sJob = launch {
            val t0 = clockProvider()
            val res = try {
                secondaryLibp2p.getMutable(target, salt, skipLocalStore, timeoutMs, false, minSeq)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                null
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val won = res != null && firstHit.complete(TransportBackend.LIBP2P_KADEMLIA to res)
            emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, "GET", targetPrefix, res?.seq ?: 1L, res?.v?.size ?: 0, rtt, res != null, wasFallback = false, raceWinner = won, client = secondaryLibp2p, packetType = packetType)
            if (remaining.decrementAndGet() == 0 && !firstHit.isCompleted) {
                firstHit.cancel()
            }
        }

        val winnerPair = try {
            firstHit.await()
        } catch (_: CancellationException) {
            null
        }
        pJob.cancel()
        sJob.cancel()

        if (winnerPair != null) {
            lastSuccessfulBackend = winnerPair.first
            _activeBackend.value = winnerPair.first
            _lastOperationMetrics.set(
                if (winnerPair.first == TransportBackend.MAINLINE_BEP44) primaryDht.lastOperationMetrics else secondaryLibp2p.lastOperationMetrics
            )
            winnerPair.second
        } else {
            null
        }
    }

    private suspend fun executeAutoFallbackGet(
        mode: TransportMode,
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long,
        packetType: TransportPacketType
    ): DhtLeafNode.MutableItem? {
        val preference = resolvePreferenceFor(packetType)
        val primaryReady = isPrimaryDhtAvailable()
        val secondaryReady = isSecondaryAvailable()
        val plan = fallbackCoordinator.planDhtPrimaryExecution(
            preference = preference,
            primaryAvailable = primaryReady,
            secondaryAvailable = secondaryReady
        )
        var triedPrimary = false

        if (plan.tryPrimaryFirst) {
            triedPrimary = true
            if (plan.probeDue) {
                fallbackCoordinator.markPrimaryProbeAttempted()
            }
            val t0 = clockProvider()
            val pItem = try {
                primaryDht.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            } catch (_: Exception) {
                null
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val pMetrics = primaryDht.lastOperationMetrics
            val pErr = pMetrics.dhtError
            if (pItem != null) {
                recordPrimaryRecovery()
                _lastOperationMetrics.set(pMetrics)
                emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, pItem.seq, pItem.v.size, rtt, true, wasFallback = false, raceWinner = false, client = primaryDht, packetType = packetType)
                return pItem
            }
            emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, 1L, 0, rtt, false, wasFallback = false, raceWinner = false, client = primaryDht, packetType = packetType)
            if (pMetrics.nodesResponded > 0 && pErr == null) {
                // Primary queried peers and received healthy empty responses (target simply unoccupied)
                recordPrimaryRecovery()
            } else if (pMetrics.nodesResponded == 0 && (pErr != null || primaryDht.getActivePeerCount() == 0)) {
                recordPrimaryFailure()
            }
        }

        if (!secondaryReady) {
            _lastOperationMetrics.set(primaryDht.lastOperationMetrics)
            return null
        }

        val secItem = executeGetSingle(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = mode,
            target = target,
            targetPrefix = targetPrefix,
            salt = salt,
            skipLocalStore = skipLocalStore,
            timeoutMs = timeoutMs,
            probeAllReplicas = probeAllReplicas,
            minSeq = minSeq,
            wasFallback = true,
            packetType = packetType
        )
        if (secItem != null) return secItem

        // If primary was skipped via circuit breaker and secondary returned an error, try primary once
        if (!triedPrimary && primaryReady && secondaryLibp2p.lastOperationMetrics.dhtError != null) {
            fallbackCoordinator.markPrimaryProbeAttempted()
            val t0 = clockProvider()
            val pItem = try {
                primaryDht.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            } catch (_: Exception) {
                null
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            if (pItem != null) {
                recordPrimaryRecovery()
                _lastOperationMetrics.set(primaryDht.lastOperationMetrics)
                emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, pItem.seq, pItem.v.size, rtt, true, wasFallback = true, raceWinner = false, client = primaryDht, packetType = packetType)
                return pItem
            }
            emitSample(TransportBackend.MAINLINE_BEP44, mode, "GET", targetPrefix, 1L, 0, rtt, false, wasFallback = true, raceWinner = false, client = primaryDht, packetType = packetType)
        }
        return null
    }

    private suspend fun executeLibp2pFirstGet(
        mode: TransportMode,
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long,
        packetType: TransportPacketType
    ): DhtLeafNode.MutableItem? {
        val preference = resolvePreferenceFor(packetType)
        val dhtReady = isPrimaryDhtAvailable()
        val libReady = isSecondaryAvailable()
        val plan = fallbackCoordinator.planLibp2pPrimaryExecution(
            preference = preference,
            libp2pAvailable = libReady,
            dhtAvailable = dhtReady
        )
        var triedLib = false

        if (plan.tryPrimaryFirst && libReady) {
            triedLib = true
            if (plan.probeDue) {
                fallbackCoordinator.markLibp2pProbeAttempted()
            }
            val t0 = clockProvider()
            val libItem = try {
                secondaryLibp2p.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            } catch (_: Exception) {
                null
            }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            val libMetrics = secondaryLibp2p.lastOperationMetrics
            if (libItem != null) {
                recordLibp2pRecovery()
                _lastOperationMetrics.set(libMetrics)
                emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, "GET", targetPrefix, libItem.seq, libItem.v.size, rtt, true, wasFallback = false, raceWinner = false, client = secondaryLibp2p, packetType = packetType)
                return libItem
            }
            emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, "GET", targetPrefix, 1L, 0, rtt, false, wasFallback = false, raceWinner = false, client = secondaryLibp2p, packetType = packetType)
            if (libMetrics.nodesResponded > 0 && libMetrics.dhtError == null) {
                recordLibp2pRecovery()
            } else if (libMetrics.nodesResponded == 0 && (libMetrics.dhtError != null || secondaryLibp2p.getActivePeerCount() == 0)) {
                if (dhtReady) recordLibp2pFailure()
            }
        }

        if (!dhtReady) {
            _lastOperationMetrics.set(secondaryLibp2p.lastOperationMetrics)
            return null
        }

        val dhtItem = executeGetSingle(
            client = primaryDht,
            backend = TransportBackend.MAINLINE_BEP44,
            mode = mode,
            target = target,
            targetPrefix = targetPrefix,
            salt = salt,
            skipLocalStore = skipLocalStore,
            timeoutMs = timeoutMs,
            probeAllReplicas = probeAllReplicas,
            minSeq = minSeq,
            wasFallback = triedLib,
            packetType = packetType
        )
        if (dhtItem != null) return dhtItem

        if (!triedLib && libReady && primaryDht.lastOperationMetrics.dhtError != null) {
            fallbackCoordinator.markLibp2pProbeAttempted()
            val libItem = executeGetSingle(
                client = secondaryLibp2p,
                backend = TransportBackend.LIBP2P_KADEMLIA,
                mode = mode,
                target = target,
                targetPrefix = targetPrefix,
                salt = salt,
                skipLocalStore = skipLocalStore,
                timeoutMs = timeoutMs,
                probeAllReplicas = probeAllReplicas,
                minSeq = minSeq,
                wasFallback = true,
                packetType = packetType
            )
            if (libItem != null) {
                recordLibp2pRecovery()
                return libItem
            }
        }
        return null
    }

    private fun isSecondaryAvailable(): Boolean =
        secondaryLibp2p.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode

    private fun isPrimaryDhtAvailable(): Boolean =
        primaryDht.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode

    private fun recordPrimaryFailure() {
        if (fallbackCoordinator.recordPrimaryFailure(isSecondaryAvailable())) {
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
        }
    }

    private fun recordPrimaryRecovery() {
        fallbackCoordinator.recordPrimaryRecovery()
        lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
        _activeBackend.value = TransportBackend.MAINLINE_BEP44
    }

    private fun recordLibp2pFailure() {
        if (fallbackCoordinator.recordLibp2pFailure(isPrimaryDhtAvailable())) {
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
    }

    private fun recordLibp2pRecovery() {
        fallbackCoordinator.recordLibp2pRecovery()
        lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
        _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
    }

    private fun fallbackTiming(
        packetType: TransportPacketType,
        from: TransportBackend,
        routeStarted: Long,
        primaryFinished: Long,
        primaryAttempted: Boolean
    ): TransportFallbackTiming? {
        if (onFallbackTiming == null) return null
        val alternateStarted = System.nanoTime()
        val to = when (from) {
            TransportBackend.MAINLINE_BEP44 -> TransportBackend.LIBP2P_KADEMLIA
            TransportBackend.LIBP2P_KADEMLIA -> TransportBackend.MAINLINE_BEP44
        }
        return TransportFallbackTiming(
            packetType, from, to, primaryAttempted,
            alternateStarted - routeStarted,
            alternateStarted - primaryFinished
        )
    }

    private fun emitSample(
        backend: TransportBackend,
        mode: TransportMode,
        operation: String,
        targetPrefix: String,
        seq: Long,
        payloadBytes: Int,
        rttMs: Long,
        success: Boolean,
        wasFallback: Boolean,
        raceWinner: Boolean,
        client: DhtClient,
        metricsOverride: DhtOpMetrics? = null,
        explicitErr: String? = null,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        usedDirectStream: Boolean = false
    ) {
        val callback = onTransportOperation ?: return
        val metrics = metricsOverride ?: client.lastOperationMetrics
        val libp2p = client as? Libp2pKademliaTransport
        val sample = TransportOperationSample(
            operation = operation,
            configuredMode = mode,
            backend = backend,
            targetPrefix = targetPrefix,
            seqNum = seq,
            payloadBytes = payloadBytes,
            rttMs = rttMs,
            success = success,
            wasFallback = wasFallback,
            raceWinner = raceWinner,
            nodesQueried = metrics.nodesQueried,
            nodesResponded = metrics.nodesResponded,
            lookupHops = metrics.lookupHops,
            autoNatStatus = libp2p?.autoNatStatus?.value ?: AutoNatStatus.UNKNOWN,
            usedCircuitRelay = libp2p?.lastOperationUsedRelay == true,
            torActive = client.isTorRoutingActive || client.torTransportMode == TorTransportMode.BLOCKED_ERROR,
            errorCode = explicitErr ?: metrics.dhtError,
            timestampEpochMs = clockProvider(),
            packetType = packetType,
            usedDirectStream = usedDirectStream || (libp2p?.lastOperationUsedDirectStream == true)
        )
        try {
            callback.invoke(sample)
        } catch (_: Throwable) {
        }
    }
}
