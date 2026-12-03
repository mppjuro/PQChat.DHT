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
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
    initialMode: TransportMode = TransportMode.AUTO_FALLBACK,
    private val failoverThreshold: Int = DEFAULT_FAILOVER_THRESHOLD,
    private val primaryProbeIntervalMs: Long = DEFAULT_PRIMARY_PROBE_INTERVAL_MS,
    /** Optional telemetry callback invoked after each transport read or write attempt. */
    var onTransportOperation: ((TransportOperationSample) -> Unit)? = null,
    private val clockProvider: () -> Long = { System.currentTimeMillis() },
    initialPriorityPolicy: TransportPriorityPolicy = TransportPriorityPolicy.DEFAULT
) : DhtClient {

    /**
     * Default circuit-breaker thresholds and recovery probe intervals for [DualStackDhtClient].
     */
    companion object {
        /** Number of consecutive backend failures before activating circuit-breaker failover. */
        const val DEFAULT_FAILOVER_THRESHOLD = 3

        /** Minimum interval in milliseconds between recovery probes to a degraded backend. */
        const val DEFAULT_PRIMARY_PROBE_INTERVAL_MS = 60_000L
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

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

    private val _failoverCount = MutableStateFlow(0)
    /** Total number of times the primary Mainline BEP-44 backend tripped its circuit breaker. */
    val failoverCount: StateFlow<Int> = _failoverCount.asStateFlow()

    private val _recoveryCount = MutableStateFlow(0)
    /** Total number of times the primary Mainline BEP-44 backend recovered from degraded state. */
    val recoveryCount: StateFlow<Int> = _recoveryCount.asStateFlow()

    private val _isPrimaryDegraded = MutableStateFlow(false)
    /** Whether the primary Mainline BEP-44 backend is currently marked degraded by the circuit breaker. */
    val isPrimaryDegraded: StateFlow<Boolean> = _isPrimaryDegraded.asStateFlow()

    private val _isLibp2pDegraded = MutableStateFlow(false)
    /** Whether the secondary libp2p direct-stream path is currently marked degraded by the circuit breaker. */
    val isLibp2pDegraded: StateFlow<Boolean> = _isLibp2pDegraded.asStateFlow()

    private val _libp2pFailoverCount = MutableStateFlow(0)
    /** Total number of times the libp2p backend tripped its circuit breaker. */
    val libp2pFailoverCount: StateFlow<Int> = _libp2pFailoverCount.asStateFlow()

    private val _libp2pRecoveryCount = MutableStateFlow(0)
    /** Total number of times the libp2p backend recovered from degraded state. */
    val libp2pRecoveryCount: StateFlow<Int> = _libp2pRecoveryCount.asStateFlow()

    private val _lastSendResult = MutableStateFlow<TransportSendResult?>(null)
    /** Detailed outcome metadata from the most recent [putFramesForPacketType] invocation. */
    val lastSendResult: StateFlow<TransportSendResult?> = _lastSendResult.asStateFlow()

    private val consecutivePrimaryFailures = AtomicInteger(0)
    private val lastPrimaryProbeMs = AtomicLong(0L)
    private val consecutiveLibp2pFailures = AtomicInteger(0)
    private val lastLibp2pProbeMs = AtomicLong(0L)
    private val _lastOperationMetrics = AtomicReference(DhtOpMetrics())

    @Volatile
    private var torConfig: TorProxyConfig? = null

    /** Backend that most recently completed a DHT read or write operation successfully. */
    @Volatile
    var lastSuccessfulBackend: TransportBackend = _activeBackend.value
        private set

    override val myNodeId: ByteArray
        get() = primaryDht.myNodeId

    override val lastOperationMetrics: DhtOpMetrics
        get() = _lastOperationMetrics.get()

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
                if (_isPrimaryDegraded.value) TransportBackend.LIBP2P_KADEMLIA else TransportBackend.MAINLINE_BEP44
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
        when (_transportMode.value) {
            TransportMode.MAINLINE_BEP44_ONLY -> TransportPathPreference.DHT_ONLY
            TransportMode.LIBP2P_ONLY -> TransportPathPreference.LIBP2P_ONLY
            TransportMode.DUAL_STACK_RACE -> TransportPathPreference.DUAL_STACK_RACE
            TransportMode.AUTO_FALLBACK,
            TransportMode.PRIORITY_ROUTED -> _priorityPolicy.value.preferenceFor(packetType)
        }

    /** Clears circuit-breaker failure counters and degraded flags for both transport backends. */
    fun resetCircuitBreaker() {
        consecutivePrimaryFailures.set(0)
        lastPrimaryProbeMs.set(0L)
        _isPrimaryDegraded.value = false
        consecutiveLibp2pFailures.set(0)
        lastLibp2pProbeMs.set(0L)
        _isLibp2pDegraded.value = false
        if (_transportMode.value != TransportMode.LIBP2P_ONLY) {
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
    }

    override fun setTorProxy(config: TorProxyConfig?) {
        torConfig = config
        primaryDht.setTorProxy(config)
        secondaryLibp2p.setTorProxy(config)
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
    }

    override fun stop() {
        primaryDht.stop()
        secondaryLibp2p.stop()
        scope.cancel()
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
            TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK -> {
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
        }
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
                executeRaceBatch(
                    mode = mode,
                    preference = preference,
                    packetType = packetType,
                    frames = frames,
                    skipLocalStore = skipLocalStore
                )
            }
            TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK -> {
                executeDhtPrimaryLibp2pFallbackBatch(
                    mode = mode,
                    preference = preference,
                    packetType = packetType,
                    frames = frames,
                    skipLocalStore = skipLocalStore,
                    preferredDirectPeer = preferredDirectPeer
                )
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
            if (_isPrimaryDegraded.value) secondaryLibp2p.sendKeepalivePing()
            else primaryDht.sendKeepalivePing() || secondaryLibp2p.sendKeepalivePing()
        }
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
            val metrics = if (err != null && client.lastOperationMetrics.dhtError == null) {
                client.lastOperationMetrics.copy(dhtError = err)
            } else {
                client.lastOperationMetrics
            }
            _lastOperationMetrics.set(metrics)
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
    ): Boolean = preferred != null || getDirectPeers().isNotEmpty()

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
                targetPrefix = targetPrefix,
                seq = unit.seq,
                payloadBytes = unit.payload.size,
                putPrimary = {
                    primaryDht.putMutablePreSigned(
                        unit.target, unit.payload, unit.seq, unit.salt, unit.publicKey, unit.signature, skipLocalStore
                    )
                },
                putSecondary = {
                    secondaryLibp2p.putMutablePreSigned(
                        unit.target, unit.payload, unit.seq, unit.salt, unit.publicKey, unit.signature, skipLocalStore
                    )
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
        val policy = _priorityPolicy.value
        val now = clockProvider()
        val degraded = _isPrimaryDegraded.value
        val probeDue = degraded && (now - lastPrimaryProbeMs.get()) >= primaryProbeIntervalMs
        val secondaryReady = isSecondaryAvailable()
        val shouldTryPrimaryFirst = !degraded || probeDue || !secondaryReady
        var triedPrimary = false
        var primaryFailureReason = TransportFailureReason.NONE

        val primaryTimeoutMs = if (secondaryReady) policy.dhtAttemptTimeoutMs else 0L

        if (shouldTryPrimaryFirst) {
            triedPrimary = true
            if (probeDue) {
                lastPrimaryProbeMs.set(now)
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
            primaryFailureReason = classifyTransportFailure(err, timedOut = err?.contains("Timeout", ignoreCase = true) == true)
            recordPrimaryFailure()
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

        // Fallback execution on libp2p Kademlia (and direct stream fallback if Kademlia has no ACK)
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
                primaryFailureReason = if (triedPrimary) primaryFailureReason else TransportFailureReason.NETWORK_ERROR,
                framesDelivered = secDelivered,
                totalFrames = frames.size
            )
        }

        if ((secondaryLibp2p as? Libp2pKademliaTransport)?.directPeersOrPreferredAvailable(preferredDirectPeer) == true) {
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
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
                return TransportSendResult(
                    success = true,
                    packetType = packetType,
                    chosenPreference = preference,
                    finalBackend = TransportBackend.LIBP2P_KADEMLIA,
                    usedDirectLibp2p = true,
                    usedFallback = true,
                    primaryFailureReason = if (triedPrimary) primaryFailureReason else TransportFailureReason.NETWORK_ERROR,
                    framesDelivered = directCount,
                    totalFrames = frames.size
                )
            }
        }

        // If primary was skipped via circuit breaker and secondary also failed, try primary as last resort
        if (!triedPrimary) {
            lastPrimaryProbeMs.set(clockProvider())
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
            primaryFailureReason = classifyTransportFailure(rescueErr)
        } else if (primaryFailureReason == TransportFailureReason.NONE) {
            primaryFailureReason = classifyTransportFailure(secErr)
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
        val policy = _priorityPolicy.value
        val now = clockProvider()
        val degraded = _isLibp2pDegraded.value
        val probeDue = degraded && (now - lastLibp2pProbeMs.get()) >= primaryProbeIntervalMs
        val dhtReady = isPrimaryDhtAvailable()
        val shouldTryLibp2pFirst = !degraded || probeDue || !dhtReady
        var triedLibp2p = false
        var primaryFailureReason = TransportFailureReason.NONE

        if (shouldTryLibp2pFirst) {
            triedLibp2p = true
            if (probeDue) {
                lastLibp2pProbeMs.set(now)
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
            primaryFailureReason = classifyTransportFailure(
                directErr,
                timedOut = directErr?.contains("Timeout", ignoreCase = true) == true
            )
            if (dhtReady) {
                recordLibp2pFailure()
            }
        } else {
            primaryFailureReason = TransportFailureReason.NETWORK_ERROR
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
        if (!triedLibp2p) {
            lastLibp2pProbeMs.set(clockProvider())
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
            primaryFailureReason = classifyTransportFailure(dhtErr)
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
        targetPrefix: String,
        seq: Long,
        payloadBytes: Int,
        putPrimary: suspend () -> Boolean,
        putSecondary: suspend () -> Boolean
    ): Boolean = coroutineScope {
        val tStart = clockProvider()
        val pDef = async {
            val s0 = clockProvider()
            val ok = try { putPrimary() } catch (_: Exception) { false }
            val dt = (clockProvider() - s0).coerceAtLeast(0L)
            Triple(ok, dt, primaryDht.lastOperationMetrics)
        }
        val sDef = async {
            val s0 = clockProvider()
            val ok = try { putSecondary() } catch (_: Exception) { false }
            val dt = (clockProvider() - s0).coerceAtLeast(0L)
            Triple(ok, dt, secondaryLibp2p.lastOperationMetrics)
        }

        val (pOk, pRtt, pMetrics) = pDef.await()
        val (sOk, sRtt, sMetrics) = sDef.await()

        val winner: TransportBackend? = when {
            pOk && sOk -> if (pRtt <= sRtt) TransportBackend.MAINLINE_BEP44 else TransportBackend.LIBP2P_KADEMLIA
            pOk -> TransportBackend.MAINLINE_BEP44
            sOk -> TransportBackend.LIBP2P_KADEMLIA
            else -> null
        }

        emitSample(TransportBackend.MAINLINE_BEP44, mode, operation, targetPrefix, seq, payloadBytes, pRtt, pOk, wasFallback = false, raceWinner = winner == TransportBackend.MAINLINE_BEP44, client = primaryDht, metricsOverride = pMetrics, packetType = packetType)
        emitSample(TransportBackend.LIBP2P_KADEMLIA, mode, operation, targetPrefix, seq, payloadBytes, sRtt, sOk, wasFallback = false, raceWinner = winner == TransportBackend.LIBP2P_KADEMLIA, client = secondaryLibp2p, metricsOverride = sMetrics, packetType = packetType)

        when (winner) {
            TransportBackend.MAINLINE_BEP44 -> {
                _lastOperationMetrics.set(pMetrics)
                lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
                _activeBackend.value = TransportBackend.MAINLINE_BEP44
            }
            TransportBackend.LIBP2P_KADEMLIA -> {
                _lastOperationMetrics.set(sMetrics)
                lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
                _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
            }
            null -> {
                val combinedErr = listOfNotNull(pMetrics.dhtError, sMetrics.dhtError).distinct().joinToString("; ").ifBlank { null }
                _lastOperationMetrics.set(
                    pMetrics.copy(
                        nodesQueried = pMetrics.nodesQueried + sMetrics.nodesQueried,
                        dhtError = combinedErr
                    )
                )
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
        val now = clockProvider()
        val degraded = _isPrimaryDegraded.value
        val probeDue = degraded && (now - lastPrimaryProbeMs.get()) >= primaryProbeIntervalMs
        val secondaryReady = isSecondaryAvailable()
        val shouldTryPrimaryFirst = !degraded || probeDue || !secondaryReady
        var triedPrimary = false

        if (shouldTryPrimaryFirst) {
            triedPrimary = true
            if (probeDue) {
                lastPrimaryProbeMs.set(now)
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
        if (!triedPrimary && secondaryLibp2p.lastOperationMetrics.dhtError != null) {
            lastPrimaryProbeMs.set(clockProvider())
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
        val now = clockProvider()
        val degraded = _isLibp2pDegraded.value
        val probeDue = degraded && (now - lastLibp2pProbeMs.get()) >= primaryProbeIntervalMs
        val dhtReady = isPrimaryDhtAvailable()
        val libReady = isSecondaryAvailable()
        val shouldTryLibFirst = libReady && (!degraded || probeDue || !dhtReady)
        var triedLib = false

        if (shouldTryLibFirst) {
            triedLib = true
            if (probeDue) {
                lastLibp2pProbeMs.set(now)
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
            lastLibp2pProbeMs.set(clockProvider())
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
        val count = consecutivePrimaryFailures.incrementAndGet()
        if (count >= failoverThreshold && !_isPrimaryDegraded.value && isSecondaryAvailable()) {
            _isPrimaryDegraded.value = true
            lastPrimaryProbeMs.set(clockProvider())
            _failoverCount.value += 1
            _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
        }
    }

    private fun recordPrimaryRecovery() {
        val wasDegraded = _isPrimaryDegraded.getAndSetFalseCompat()
        consecutivePrimaryFailures.set(0)
        lastSuccessfulBackend = TransportBackend.MAINLINE_BEP44
        _activeBackend.value = TransportBackend.MAINLINE_BEP44
        if (wasDegraded) {
            _recoveryCount.value += 1
        }
    }

    private fun recordLibp2pFailure() {
        val count = consecutiveLibp2pFailures.incrementAndGet()
        if (count >= failoverThreshold && !_isLibp2pDegraded.value && isPrimaryDhtAvailable()) {
            _isLibp2pDegraded.value = true
            lastLibp2pProbeMs.set(clockProvider())
            _libp2pFailoverCount.value += 1
            _activeBackend.value = TransportBackend.MAINLINE_BEP44
        }
    }

    private fun recordLibp2pRecovery() {
        val wasDegraded = _isLibp2pDegraded.getAndSetFalseCompat()
        consecutiveLibp2pFailures.set(0)
        lastSuccessfulBackend = TransportBackend.LIBP2P_KADEMLIA
        _activeBackend.value = TransportBackend.LIBP2P_KADEMLIA
        if (wasDegraded) {
            _libp2pRecoveryCount.value += 1
        }
    }

    private fun MutableStateFlow<Boolean>.getAndSetFalseCompat(): Boolean {
        val prev = value
        if (prev) value = false
        return prev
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
