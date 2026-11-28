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
 * libp2p Kademlia `/ipfs/kad/1.0.0` ([secondaryLibp2p]) seamlessly underneath [ChatRepository]
 * and [OutboundPoissonQueue].
 *
 * Preserves the rigid 900-byte frame format and Ed25519 signature authentication across all
 * four operating strategies: [TransportMode.MAINLINE_BEP44_ONLY], [TransportMode.LIBP2P_ONLY],
 * [TransportMode.DUAL_STACK_RACE], and [TransportMode.AUTO_FALLBACK].
 */
class DualStackDhtClient(
    val primaryDht: DhtClient,
    val secondaryLibp2p: DhtClient,
    initialMode: TransportMode = TransportMode.AUTO_FALLBACK,
    private val failoverThreshold: Int = DEFAULT_FAILOVER_THRESHOLD,
    private val primaryProbeIntervalMs: Long = DEFAULT_PRIMARY_PROBE_INTERVAL_MS,
    var onTransportOperation: ((TransportOperationSample) -> Unit)? = null,
    private val clockProvider: () -> Long = { System.currentTimeMillis() }
) : DhtClient {

    companion object {
        const val DEFAULT_FAILOVER_THRESHOLD = 3
        const val DEFAULT_PRIMARY_PROBE_INTERVAL_MS = 60_000L
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val _transportMode = MutableStateFlow(initialMode)
    val transportMode: StateFlow<TransportMode> = _transportMode.asStateFlow()

    private val _activeBackend = MutableStateFlow(
        if (initialMode == TransportMode.LIBP2P_ONLY) TransportBackend.LIBP2P_KADEMLIA else TransportBackend.MAINLINE_BEP44
    )
    val activeBackend: StateFlow<TransportBackend> = _activeBackend.asStateFlow()

    private val _failoverCount = MutableStateFlow(0)
    val failoverCount: StateFlow<Int> = _failoverCount.asStateFlow()

    private val _recoveryCount = MutableStateFlow(0)
    val recoveryCount: StateFlow<Int> = _recoveryCount.asStateFlow()

    private val _isPrimaryDegraded = MutableStateFlow(false)
    val isPrimaryDegraded: StateFlow<Boolean> = _isPrimaryDegraded.asStateFlow()

    private val consecutivePrimaryFailures = AtomicInteger(0)
    private val lastPrimaryProbeMs = AtomicLong(0L)
    private val _lastOperationMetrics = AtomicReference(DhtOpMetrics())

    @Volatile
    private var torConfig: TorProxyConfig? = null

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

    fun setTransportMode(mode: TransportMode) {
        _transportMode.value = mode
        _activeBackend.value = when (mode) {
            TransportMode.LIBP2P_ONLY -> TransportBackend.LIBP2P_KADEMLIA
            TransportMode.MAINLINE_BEP44_ONLY -> TransportBackend.MAINLINE_BEP44
            TransportMode.DUAL_STACK_RACE -> lastSuccessfulBackend
            TransportMode.AUTO_FALLBACK -> if (_isPrimaryDegraded.value) TransportBackend.LIBP2P_KADEMLIA else TransportBackend.MAINLINE_BEP44
        }
    }

    fun resetCircuitBreaker() {
        consecutivePrimaryFailures.set(0)
        lastPrimaryProbeMs.set(0L)
        _isPrimaryDegraded.value = false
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
            TransportMode.DUAL_STACK_RACE, TransportMode.AUTO_FALLBACK ->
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
                    TransportMode.DUAL_STACK_RACE, TransportMode.AUTO_FALLBACK ->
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
        TransportMode.DUAL_STACK_RACE, TransportMode.AUTO_FALLBACK ->
            primaryDht.getActivePeerCount() + secondaryLibp2p.getActivePeerCount()
    }

    override suspend fun rebootstrap(force: Boolean): Boolean = coroutineScope {
        when (_transportMode.value) {
            TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.rebootstrap(force)
            TransportMode.LIBP2P_ONLY -> secondaryLibp2p.rebootstrap(force)
            TransportMode.DUAL_STACK_RACE, TransportMode.AUTO_FALLBACK -> {
                val p = async { primaryDht.rebootstrap(force) }
                val s = async { secondaryLibp2p.rebootstrap(force) }
                p.await() || s.await()
            }
        }
    }

    override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> = when (_transportMode.value) {
        TransportMode.MAINLINE_BEP44_ONLY -> primaryDht.preWarmTarget(target)
        TransportMode.LIBP2P_ONLY -> secondaryLibp2p.preWarmTarget(target)
        TransportMode.DUAL_STACK_RACE, TransportMode.AUTO_FALLBACK -> {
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
    ): DhtLeafNode.MutableItem? {
        val mode = _transportMode.value
        val targetPrefix = CryptoUtils.toHex(target).take(8)
        return when (mode) {
            TransportMode.MAINLINE_BEP44_ONLY -> {
                executeGetSingle(primaryDht, TransportBackend.MAINLINE_BEP44, mode, target, targetPrefix, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq, wasFallback = false)
            }
            TransportMode.LIBP2P_ONLY -> {
                executeGetSingle(secondaryLibp2p, TransportBackend.LIBP2P_KADEMLIA, mode, target, targetPrefix, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq, wasFallback = false)
            }
            TransportMode.DUAL_STACK_RACE -> {
                executeRaceGet(target, targetPrefix, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            }
            TransportMode.AUTO_FALLBACK -> {
                executeAutoFallbackGet(target, targetPrefix, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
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
    ): Boolean {
        val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        val sig = Ed25519Engine.sign(sk, signData)
        return executePutInternal(
            operation = "PUT",
            target = target,
            seq = seq,
            payloadBytes = v.size,
            putPrimary = { primaryDht.putMutable(target, v, seq, salt, sk, skipLocalStore) },
            putSecondary = { secondaryLibp2p.putMutablePreSigned(target, v, seq, salt, kp.publicKey, sig, skipLocalStore) }
        )
    }

    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean {
        return executePutInternal(
            operation = "PUT_PRESIGNED",
            target = target,
            seq = seq,
            payloadBytes = v.size,
            putPrimary = { primaryDht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore) },
            putSecondary = { secondaryLibp2p.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore) }
        )
    }

    override suspend fun sendCoverTrafficDummy(): ByteArray? {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val noise = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        return try {
            val ok = executePutInternal(
                operation = "COVER_DUMMY",
                target = target,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                payloadBytes = noise.size,
                putPrimary = {
                    primaryDht.putMutable(target, noise, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, true)
                },
                putSecondary = {
                    secondaryLibp2p.putMutable(target, noise, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, true)
                }
            )
            if (ok) target else null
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
        TransportMode.AUTO_FALLBACK -> {
            if (_isPrimaryDegraded.value) secondaryLibp2p.sendKeepalivePing()
            else primaryDht.sendKeepalivePing() || secondaryLibp2p.sendKeepalivePing()
        }
    }

    // ==================== Internal Strategy Execution ====================

    private suspend fun executePutInternal(
        operation: String,
        target: ByteArray,
        seq: Long,
        payloadBytes: Int,
        putPrimary: suspend () -> Boolean,
        putSecondary: suspend () -> Boolean
    ): Boolean {
        val mode = _transportMode.value
        val targetPrefix = CryptoUtils.toHex(target).take(8)
        return when (mode) {
            TransportMode.MAINLINE_BEP44_ONLY -> {
                executePutSingle(primaryDht, TransportBackend.MAINLINE_BEP44, mode, operation, targetPrefix, seq, payloadBytes, wasFallback = false, putPrimary)
            }
            TransportMode.LIBP2P_ONLY -> {
                executePutSingle(secondaryLibp2p, TransportBackend.LIBP2P_KADEMLIA, mode, operation, targetPrefix, seq, payloadBytes, wasFallback = false, putSecondary)
            }
            TransportMode.DUAL_STACK_RACE -> {
                executeRacePut(operation, targetPrefix, seq, payloadBytes, putPrimary, putSecondary)
            }
            TransportMode.AUTO_FALLBACK -> {
                executeAutoFallbackPut(operation, targetPrefix, seq, payloadBytes, putPrimary, putSecondary)
            }
        }
    }

    private suspend fun executePutSingle(
        client: DhtClient,
        backend: TransportBackend,
        mode: TransportMode,
        operation: String,
        targetPrefix: String,
        seq: Long,
        payloadBytes: Int,
        wasFallback: Boolean,
        block: suspend () -> Boolean
    ): Boolean {
        val t0 = clockProvider()
        val ok = try {
            block()
        } catch (e: Exception) {
            emitSample(backend, mode, operation, targetPrefix, seq, payloadBytes, clockProvider() - t0, success = false, wasFallback = wasFallback, raceWinner = false, client = client, explicitErr = e.message)
            _lastOperationMetrics.set(client.lastOperationMetrics)
            return false
        }
        val rtt = (clockProvider() - t0).coerceAtLeast(0L)
        _lastOperationMetrics.set(client.lastOperationMetrics)
        if (ok) {
            lastSuccessfulBackend = backend
            _activeBackend.value = backend
        }
        emitSample(backend, mode, operation, targetPrefix, seq, payloadBytes, rtt, success = ok, wasFallback = wasFallback, raceWinner = false, client = client)
        return ok
    }

    private suspend fun executeRacePut(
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

        emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.DUAL_STACK_RACE, operation, targetPrefix, seq, payloadBytes, pRtt, pOk, wasFallback = false, raceWinner = winner == TransportBackend.MAINLINE_BEP44, client = primaryDht, metricsOverride = pMetrics)
        emitSample(TransportBackend.LIBP2P_KADEMLIA, TransportMode.DUAL_STACK_RACE, operation, targetPrefix, seq, payloadBytes, sRtt, sOk, wasFallback = false, raceWinner = winner == TransportBackend.LIBP2P_KADEMLIA, client = secondaryLibp2p, metricsOverride = sMetrics)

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

    private suspend fun executeAutoFallbackPut(
        operation: String,
        targetPrefix: String,
        seq: Long,
        payloadBytes: Int,
        putPrimary: suspend () -> Boolean,
        putSecondary: suspend () -> Boolean
    ): Boolean {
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
            val primaryOk = try { putPrimary() } catch (_: Exception) { false }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, operation, targetPrefix, seq, payloadBytes, rtt, primaryOk, wasFallback = false, raceWinner = false, client = primaryDht)
            if (primaryOk) {
                recordPrimaryRecovery()
                _lastOperationMetrics.set(primaryDht.lastOperationMetrics)
                return true
            }
            recordPrimaryFailure()
        }

        if (!secondaryReady) {
            _lastOperationMetrics.set(primaryDht.lastOperationMetrics)
            return false
        }

        // Fallback execution on libp2p Kademlia
        val secOk = executePutSingle(
            client = secondaryLibp2p,
            backend = TransportBackend.LIBP2P_KADEMLIA,
            mode = TransportMode.AUTO_FALLBACK,
            operation = operation,
            targetPrefix = targetPrefix,
            seq = seq,
            payloadBytes = payloadBytes,
            wasFallback = true,
            block = putSecondary
        )
        if (secOk) return true

        // If primary was skipped via circuit breaker and secondary also failed, try primary as last resort
        if (!triedPrimary) {
            lastPrimaryProbeMs.set(clockProvider())
            val t0 = clockProvider()
            val rescueOk = try { putPrimary() } catch (_: Exception) { false }
            val rtt = (clockProvider() - t0).coerceAtLeast(0L)
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, operation, targetPrefix, seq, payloadBytes, rtt, rescueOk, wasFallback = true, raceWinner = false, client = primaryDht)
            if (rescueOk) {
                recordPrimaryRecovery()
                _lastOperationMetrics.set(primaryDht.lastOperationMetrics)
                return true
            }
        }
        return false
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
        wasFallback: Boolean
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
        emitSample(backend, mode, "GET", targetPrefix, item?.seq ?: 1L, item?.v?.size ?: 0, rtt, ok, wasFallback = wasFallback, raceWinner = false, client = client)
        return item
    }

    private suspend fun executeRaceGet(
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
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
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.DUAL_STACK_RACE, "GET", targetPrefix, pRes?.seq ?: 1L, pRes?.v?.size ?: 0, pRtt, pRes != null, wasFallback = false, raceWinner = winner == TransportBackend.MAINLINE_BEP44, client = primaryDht, metricsOverride = pMetrics)
            emitSample(TransportBackend.LIBP2P_KADEMLIA, TransportMode.DUAL_STACK_RACE, "GET", targetPrefix, sRes?.seq ?: 1L, sRes?.v?.size ?: 0, sRtt, sRes != null, wasFallback = false, raceWinner = winner == TransportBackend.LIBP2P_KADEMLIA, client = secondaryLibp2p, metricsOverride = sMetrics)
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
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.DUAL_STACK_RACE, "GET", targetPrefix, res?.seq ?: 1L, res?.v?.size ?: 0, rtt, res != null, wasFallback = false, raceWinner = won, client = primaryDht)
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
            emitSample(TransportBackend.LIBP2P_KADEMLIA, TransportMode.DUAL_STACK_RACE, "GET", targetPrefix, res?.seq ?: 1L, res?.v?.size ?: 0, rtt, res != null, wasFallback = false, raceWinner = won, client = secondaryLibp2p)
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
        target: ByteArray,
        targetPrefix: String,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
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
                emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, "GET", targetPrefix, pItem.seq, pItem.v.size, rtt, true, wasFallback = false, raceWinner = false, client = primaryDht)
                return pItem
            }
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, "GET", targetPrefix, 1L, 0, rtt, false, wasFallback = false, raceWinner = false, client = primaryDht)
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
            mode = TransportMode.AUTO_FALLBACK,
            target = target,
            targetPrefix = targetPrefix,
            salt = salt,
            skipLocalStore = skipLocalStore,
            timeoutMs = timeoutMs,
            probeAllReplicas = probeAllReplicas,
            minSeq = minSeq,
            wasFallback = true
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
                emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, "GET", targetPrefix, pItem.seq, pItem.v.size, rtt, true, wasFallback = true, raceWinner = false, client = primaryDht)
                return pItem
            }
            emitSample(TransportBackend.MAINLINE_BEP44, TransportMode.AUTO_FALLBACK, "GET", targetPrefix, 1L, 0, rtt, false, wasFallback = true, raceWinner = false, client = primaryDht)
        }
        return null
    }

    private fun isSecondaryAvailable(): Boolean =
        secondaryLibp2p.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode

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
        explicitErr: String? = null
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
            timestampEpochMs = clockProvider()
        )
        try {
            callback.invoke(sample)
        } catch (_: Throwable) {
        }
    }
}
