package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.krpc.KrpcMessage
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * BEP-44 mutable item storage, Ed25519 signature & target verification, iterative
 * get/put replica quorum operations, write-token validation, and cover-traffic dummies.
 */
class Bep44MutableStorage(
    private val autoBootstrap: Boolean = true,
    private val scope: CoroutineScope,
    private val transport: KrpcUdpTransport,
    private val routing: KademliaRoutingTable,
    private val myNodeIdProvider: () -> ByteArray,
    private val replicationKProvider: () -> Int,
    private val sendQueryProvider: suspend (InetSocketAddress, KrpcMessage.Query, Long) -> KrpcMessage.Response?,
    private val sendQueryWithResultProvider: suspend (InetSocketAddress, KrpcMessage.Query, Long) -> DhtLeafNode.QueryResult,
    private val preWarmTargetProvider: suspend (ByteArray) -> List<PeerContact>,
    private val putMutableProvider: suspend (ByteArray, ByteArray, Long, ByteArray?, ByteArray, Boolean) -> Boolean,
    private val logInfo: (String, String) -> Unit
) {
    private val localWriteTokenSecret = CryptoUtils.secureRandomBytes(32)

    /** Bounded in-memory BEP-44 mutable item store used in loopback and local testbed modes. */
    val localMutableStore = DhtLeafNode.LocalMutableStore(DhtLeafNode.MAX_LOCAL_STORE_ENTRIES)

    /** Map from hex target ID to remote peers that acknowledged storing the item. */
    val remoteStoredPeers = ConcurrentHashMap<String, CopyOnWriteArrayList<InetSocketAddress>>()

    private val penalizedPutPeers = ConcurrentHashMap<InetSocketAddress, Long>()

    private val recentPutMetrics = ConcurrentHashMap<String, DhtOpMetrics>()

    /** Returns the most recent PUT metrics recorded for [target], or [lastOperationMetrics] if untracked. */
    fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics = recentPutMetrics[CryptoUtils.toHex(target)] ?: lastOperationMetrics.get()

    private fun recordPutMetrics(targetHex: String, metrics: DhtOpMetrics) {
        if (recentPutMetrics.size >= MAX_RECENT_PUT_METRICS && !recentPutMetrics.containsKey(targetHex)) {
            recentPutMetrics.clear()
        }
        recentPutMetrics[targetHex] = metrics
    }

    internal fun penalizePutPeer(address: InetSocketAddress, nowMs: Long = System.currentTimeMillis()) {
        if (penalizedPutPeers.size >= MAX_PENALIZED_PUT_PEERS) {
            val cutoff = nowMs - PUT_PEER_PENALTY_TTL_MS
            penalizedPutPeers.entries.removeIf { it.value < cutoff }
            if (penalizedPutPeers.size >= MAX_PENALIZED_PUT_PEERS) {
                penalizedPutPeers.clear()
            }
        }
        penalizedPutPeers[address] = nowMs
    }

    internal fun isPutPeerPenalized(address: InetSocketAddress, nowMs: Long = System.currentTimeMillis()): Boolean {
        val ts = penalizedPutPeers[address] ?: return false
        if (nowMs - ts >= PUT_PEER_PENALTY_TTL_MS) {
            penalizedPutPeers.remove(address, ts)
            return false
        }
        return true
    }

    /**
     * Clears local route and stored-peer shortcuts for [target] so subsequent lookups perform
     * an independent Kademlia traversal across remote DHT peers.
     */
    fun clearTargetShortcuts(target: ByteArray) {
        routing.targetRouteCache.remove(target)
        remoteStoredPeers.remove(CryptoUtils.toHex(target))
    }

    /**
     * Independently verifies that a mutable record at [target] with `seq >= minSeq` is stored
     * and retrievable from the DHT without relying on locally cached PUT-ACK peer shortcuts.
     */
    suspend fun verifyMutableStored(
        target: ByteArray,
        expectedValue: ByteArray? = null,
        minSeq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        timeoutMs: Long = DhtLeafNode.LIVE_GET_TIMEOUT_MS
    ): Boolean {
        if (DhtLeafNode.isTestLoopbackMode) {
            val item = localMutableStore[CryptoUtils.toHex(target)] ?: return false
            return item.seq >= minSeq && (expectedValue == null || item.v.contentEquals(expectedValue))
        }
        clearTargetShortcuts(target)
        val item = getMutable(
            target = target,
            salt = salt,
            skipLocalStore = true,
            timeoutMs = timeoutMs,
            probeAllReplicas = false,
            minSeq = minSeq - 1L,
            useStoredShortcuts = false
        )
        return item != null && item.seq >= minSeq && (expectedValue == null || item.v.contentEquals(expectedValue))
    }

    private val _totalGetCalls = AtomicLong(0L)

    /** Cumulative count of BEP-44 `getMutable` invocations. */
    val totalGetCalls: Long get() = _totalGetCalls.get()

    private val _totalPutCalls = AtomicLong(0L)

    /** Cumulative count of BEP-44 `putMutable` and `putMutablePreSigned` invocations. */
    val totalPutCalls: Long get() = _totalPutCalls.get()

    /** Most recent KRPC or transport error description, or null if the last operation succeeded. */
    val lastDhtError = AtomicReference<String?>(null)

    /** Operational metrics snapshot captured from the most recent BEP-44 operation. */
    val lastOperationMetrics = AtomicReference(DhtOpMetrics())

    /**
     * Telemetry event summarizing a completed BEP-44 `GET`, `PUT`, or `PUT_PRESIGNED` operation.
     *
     * @property operation Operation identifier (`"GET"`, `"PUT"`, or `"PUT_PRESIGNED"`).
     * @property targetPrefix First 8 hex characters of the 20-byte BEP-44 target.
     * @property payloadBytes Payload size in bytes (`0` on unsuccessful `GET`).
     * @property rttMs Total operation wall-clock duration in milliseconds.
     * @property nodesQueried Total remote peers queried.
     * @property nodesResponded Number of peers that responded or verified the item.
     * @property lookupHops Iterative Kademlia lookup hops executed.
     * @property putNodesAttempted Number of replica nodes targeted during `PUT`.
     * @property putNodesSucceeded Number of replica nodes acknowledging `PUT`.
     * @property success Whether the operation succeeded.
     * @property timestampEpochMs UTC epoch completion timestamp in milliseconds.
     */
    data class StorageOperationTelemetry(
        /** Operation identifier (`"GET"`, `"PUT"`, or `"PUT_PRESIGNED"`). */
        val operation: String,
        /** First 8 hex characters of the 20-byte BEP-44 target. */
        val targetPrefix: String,
        /** Payload size in bytes (`0` on unsuccessful `GET`). */
        val payloadBytes: Int,
        /** Total operation wall-clock duration in milliseconds. */
        val rttMs: Long,
        /** Total remote peers queried. */
        val nodesQueried: Int,
        /** Number of peers that responded or verified the item. */
        val nodesResponded: Int,
        /** Iterative Kademlia lookup hops executed. */
        val lookupHops: Int,
        /** Number of replica nodes targeted during `PUT`. */
        val putNodesAttempted: Int,
        /** Number of replica nodes acknowledging `PUT`. */
        val putNodesSucceeded: Int,
        /** Whether the operation succeeded. */
        val success: Boolean,
        /** UTC epoch completion timestamp in milliseconds. */
        val timestampEpochMs: Long = System.currentTimeMillis()
    )

    /** Optional callback invoked whenever a [StorageOperationTelemetry] event is recorded. */
    @Volatile
    var onStorageOperation: ((StorageOperationTelemetry) -> Unit)? = null

    private val operationTelemetryRing = java.util.concurrent.ConcurrentLinkedQueue<StorageOperationTelemetry>()

    /**
     * Returns a snapshot list of recent [StorageOperationTelemetry] events from the bounded ring buffer.
     */
    fun getRecentStorageTelemetry(): List<StorageOperationTelemetry> = operationTelemetryRing.toList()

    private fun recordStorageTelemetry(event: StorageOperationTelemetry) {
        operationTelemetryRing.add(event)
        while (operationTelemetryRing.size > 512) {
            operationTelemetryRing.poll()
        }
        onStorageOperation?.invoke(event)
    }

    private fun emitStorageTelemetry(
        operation: String,
        targetHex: String,
        payloadBytes: Int,
        startMs: Long,
        metrics: DhtOpMetrics,
        success: Boolean
    ) {
        val now = System.currentTimeMillis()
        recordStorageTelemetry(
            StorageOperationTelemetry(
                operation = operation,
                targetPrefix = targetHex.take(8),
                payloadBytes = payloadBytes,
                rttMs = (now - startMs).coerceAtLeast(0L),
                nodesQueried = metrics.nodesQueried,
                nodesResponded = metrics.nodesResponded,
                lookupHops = metrics.lookupHops,
                putNodesAttempted = metrics.putNodesAttempted,
                putNodesSucceeded = metrics.putNodesSucceeded,
                success = success,
                timestampEpochMs = now
            )
        )
    }

    /**
     * Generates an 8-byte HMAC-SHA256 write token bound to [sender]'s address for local testbed BEP-44 queries.
     */
    fun generateLocalWriteToken(sender: InetSocketAddress): ByteArray {
        val senderIpBytes = sender.address?.address ?: sender.hostString.toByteArray(StandardCharsets.UTF_8)
        return CryptoUtils.hmacSha256(localWriteTokenSecret, senderIpBytes).copyOf(8)
    }

    /**
     * Verifies in constant time whether [token] matches the expected local write token for [sender].
     */
    fun verifyLocalWriteToken(sender: InetSocketAddress, token: ByteArray?): Boolean {
        if (!isValidDhtToken(token)) return false
        return CryptoUtils.constantTimeEquals(token!!, generateLocalWriteToken(sender))
    }

    /**
     * Validates that a BEP-44 write [token] is non-null and within the allowed 1..64-byte size bounds.
     */
    fun isValidDhtToken(token: ByteArray?): Boolean = token != null && token.size in 1..64

    /**
     * Verifies a `get` response for [target] and atomically updates [highestNetworkSeq] if a newer valid sequence is observed.
     */
    fun updateHighestVerifiedSeq(
        resp: KrpcMessage.Response,
        target: ByteArray,
        salt: ByteArray?,
        responderAddress: InetSocketAddress,
        highestNetworkSeq: AtomicLong
    ) {
        val verified = parseAndVerifyGetResult(resp, target, salt, responderAddress) ?: return
        if (verified.seq >= 0L && verified.seq < Long.MAX_VALUE - 1024L) {
            highestNetworkSeq.updateAndGet { cur -> maxOf(cur, verified.seq) }
        }
    }

    /**
     * Handles an inbound KRPC query in loopback or local testbed mode (`ping`, `find_node`, `get`, `get_peers`, `put`).
     */
    fun handleIncomingQuery(msg: KrpcMessage.Query, sender: InetSocketAddress) {
        if (!DhtLeafNode.isTestLoopbackMode &&
            (!DhtLeafNode.isLocalTestbedActive() || !DhtLeafNode.isLoopbackOrLocal(sender))
        ) {
            return
        }
        when (msg.method) {
            "ping" -> {
                val resp = KrpcMessage.createPingResponse(myNodeIdProvider(), msg.transactionId)
                transport.sendKrpcResponse(resp.toBencoded(), sender)
            }

            "find_node" -> {
                val target = msg.arguments["target"] as? ByteArray
                val closest = if (target != null && target.size == 20) {
                    routing.findClosestNodes(target, count = 8)
                } else {
                    routing.routingTable.take(8)
                }
                val compactNodes = routing.serializeCompactNodes(closest)
                val resp = KrpcMessage.Response(
                    msg.transactionId,
                    mapOf("id" to myNodeIdProvider(), "nodes" to compactNodes)
                )
                transport.sendKrpcResponse(resp.toBencoded(), sender)
            }

            "get" -> {
                val target = msg.arguments["target"] as? ByteArray ?: return
                val targetHex = CryptoUtils.toHex(target)
                val item = localMutableStore[targetHex]
                val token = generateLocalWriteToken(sender)
                val respMap = mutableMapOf<String, Any>(
                    "id" to myNodeIdProvider(),
                    "token" to token
                )
                if (item != null) {
                    respMap["v"] = item.v
                    respMap["k"] = item.k
                    respMap["sig"] = item.sig
                    respMap["seq"] = item.seq
                    if (item.salt != null) respMap["salt"] = item.salt
                } else {
                    val closest = routing.findClosestNodes(target, count = 8)
                    val compactNodes = routing.serializeCompactNodes(closest)
                    if (compactNodes.isNotEmpty()) {
                        respMap["nodes"] = compactNodes
                    }
                }
                val resp = KrpcMessage.Response(msg.transactionId, respMap)
                transport.sendKrpcResponse(resp.toBencoded(), sender)
            }

            "get_peers" -> {
                val infoHash = msg.arguments["info_hash"] as? ByteArray ?: return
                val token = generateLocalWriteToken(sender)
                val closest = routing.findClosestNodes(infoHash, count = 8)
                val compactNodes = routing.serializeCompactNodes(closest)
                val respMap = mutableMapOf<String, Any>(
                    "id" to myNodeIdProvider(),
                    "token" to token
                )
                if (compactNodes.isNotEmpty()) {
                    respMap["nodes"] = compactNodes
                }
                val resp = KrpcMessage.Response(msg.transactionId, respMap)
                transport.sendKrpcResponse(resp.toBencoded(), sender)
            }

            "put" -> {
                val token = msg.arguments["token"] as? ByteArray
                if (!verifyLocalWriteToken(sender, token)) {
                    val err = KrpcMessage.Error(msg.transactionId, 203, "Invalid write token")
                    transport.sendKrpcResponse(err.toBencoded(), sender)
                    return
                }
                val v = msg.arguments["v"] as? ByteArray
                val k = msg.arguments["k"] as? ByteArray
                val sig = msg.arguments["sig"] as? ByteArray
                val seq = (msg.arguments["seq"] as? Long) ?: 0L
                val salt = msg.arguments["salt"] as? ByteArray
                if (v == null || v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                    val err = KrpcMessage.Error(msg.transactionId, 203, "Invalid BEP-44 value size")
                    transport.sendKrpcResponse(err.toBencoded(), sender)
                    return
                }
                if (k != null && k.size == Ed25519Engine.PUBLIC_KEY_SIZE &&
                    sig != null && sig.size == Ed25519Engine.SIGNATURE_SIZE &&
                    seq >= 0L
                ) {
                    val signData = Bencode.encodeBep44SignData(v, seq, salt)
                    if (Ed25519Engine.verify(k, signData, sig)) {
                        val target =
                            if (salt != null && salt.isNotEmpty()) CryptoUtils.sha1(k + salt) else CryptoUtils.sha1(k)
                        val targetHex = CryptoUtils.toHex(target)
                        val existing = localMutableStore[targetHex]
                        if (existing == null || seq > existing.seq) {
                            localMutableStore[targetHex] = DhtLeafNode.MutableItem(v, seq, k, sig, salt, null, sender)
                        }
                        val resp = KrpcMessage.Response(msg.transactionId, mapOf("id" to myNodeIdProvider()))
                        transport.sendKrpcResponse(resp.toBencoded(), sender)
                    }
                }
            }
        }
    }

    /**
     * Parses a BEP-44 `get` [resp] and verifies its salt, Ed25519 signature, and `SHA-1(k [+ salt])` target binding.
     *
     * @return Verified [DhtLeafNode.MutableItem] or null if any field is missing or cryptographic verification fails.
     */
    fun parseAndVerifyGetResult(
        resp: KrpcMessage.Response,
        target: ByteArray,
        salt: ByteArray?,
        responderAddress: InetSocketAddress
    ): DhtLeafNode.MutableItem? {
        val v = resp.responseData["v"] as? ByteArray ?: return null
        val k = resp.responseData["k"] as? ByteArray ?: return null
        val sig = resp.responseData["sig"] as? ByteArray ?: return null
        val seq = (resp.responseData["seq"] as? Long) ?: 0L
        if (seq < 0L) return null
        if (resp.responseData.containsKey("salt")) {
            val respSalt = resp.responseData["salt"] as? ByteArray ?: return null
            if (salt == null || !respSalt.contentEquals(salt)) {
                return null
            }
        }
        val token = resp.responseData["token"] as? ByteArray

        val dataToVerify = Bencode.encodeBep44SignData(v, seq, salt)
        if (!Ed25519Engine.verify(k, dataToVerify, sig)) {
            return null
        }

        val expectedTarget = if (salt != null && salt.isNotEmpty()) {
            CryptoUtils.sha1(k + salt)
        } else {
            CryptoUtils.sha1(k)
        }
        if (!expectedTarget.contentEquals(target)) {
            return null
        }

        return DhtLeafNode.MutableItem(v, seq, k, sig, salt, token, responderAddress)
    }

    /**
     * Executes an iterative BEP-44 mutable `get` lookup for [target], returning the highest-sequence verified item.
     *
     * @param target 20-byte SHA-1 target identifier (`SHA-1(k)` or `SHA-1(k + salt)`).
     * @param salt Optional BEP-44 salt bytes.
     * @param skipLocalStore Whether to bypass [localMutableStore] in loopback/testbed modes.
     * @param timeoutMs Per-query timeout in milliseconds.
     * @param probeAllReplicas When true, queries all closest replicas without early termination.
     * @param minSeq Minimum sequence threshold; items with `seq <= minSeq` are treated as stale.
     */
    suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray? = null,
        skipLocalStore: Boolean = false,
        timeoutMs: Long = DhtLeafNode.FAST_GET_TIMEOUT_MS,
        probeAllReplicas: Boolean = false,
        minSeq: Long = -1L,
        useStoredShortcuts: Boolean = true
    ): DhtLeafNode.MutableItem? = withContext(Dispatchers.IO) {
        val tStart = System.currentTimeMillis()
        _totalGetCalls.incrementAndGet()
        val targetHex = CryptoUtils.toHex(target)

        if (DhtLeafNode.isTestLoopbackMode) {
            val localItem = localMutableStore[targetHex]
            if (localItem != null && (minSeq < 0L || localItem.seq > minSeq)) {
                val metrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                lastOperationMetrics.set(metrics)
                emitStorageTelemetry("GET", targetHex, localItem.v.size, tStart, metrics, true)
                logInfo(DhtLeafNode.TAG, "[PQChat] Loopback GET found=true")
                return@withContext localItem.copy(nodesQueried = 1, nodesResponded = 1, lookupHops = 1)
            } else if (localItem != null && minSeq >= 0L && localItem.seq <= minSeq) {
                val metrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                lastOperationMetrics.set(metrics)
                emitStorageTelemetry("GET", targetHex, 0, tStart, metrics, false)
                logInfo(DhtLeafNode.TAG, "[PQChat] Loopback GET found=false (stale seq ${localItem.seq} <= minSeq $minSeq)")
                return@withContext null
            } else {
                val metrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                lastOperationMetrics.set(metrics)
                emitStorageTelemetry("GET", targetHex, 0, tStart, metrics, false)
                logInfo(DhtLeafNode.TAG, "[PQChat] Loopback GET found=false")
                return@withContext null
            }
        }

        if ((DhtLeafNode.isTestLoopbackMode || DhtLeafNode.isLocalTestbedActive()) && !skipLocalStore) {
            val localItem = localMutableStore[targetHex]
            if (localItem != null && (minSeq < 0L || localItem.seq > minSeq)) {
                val metrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 1, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                lastOperationMetrics.set(metrics)
                emitStorageTelemetry("GET", targetHex, localItem.v.size, tStart, metrics, true)
                return@withContext localItem.copy(nodesQueried = 0, nodesResponded = 1, lookupHops = 0)
            }
        }

        val wasPrewarmed = useStoredShortcuts && !routing.targetRouteCache[target].isNullOrEmpty()
        val prewarmed = if (useStoredShortcuts) {
            routing.targetRouteCache[target] ?: preWarmTargetProvider(target)
        } else {
            emptyList()
        }
        val storedPeers = if (useStoredShortcuts) {
            remoteStoredPeers[targetHex]?.mapNotNull { addr ->
                (prewarmed + routing.routingTable).firstOrNull { it.address == addr } ?: DhtLeafNode.DhtPeer(target, addr)
            } ?: emptyList()
        } else {
            emptyList()
        }
        val closestCandidates = routing.findClosestNodes(target, count = if (useStoredShortcuts) 24 else 32)
        val localPeers = routing.getLocalPeers()
        val cachedFastest = routing.getCachedFastestNodes()

        val remoteCandidates = if (wasPrewarmed && prewarmed.isNotEmpty()) {
            val prewarmedAddrs = prewarmed.map { it.address }.toSet()
            val remaining = (closestCandidates + cachedFastest)
                .filter { it.address !in prewarmedAddrs && !routing.isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(a.nodeId, target),
                        DhtLeafNode.xorDistance(b.nodeId, target)
                    )
                }
            prewarmed + remaining
        } else {
            (prewarmed + closestCandidates + cachedFastest)
                .distinctBy { it.address }
                .filter { !routing.isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(a.nodeId, target),
                        DhtLeafNode.xorDistance(b.nodeId, target)
                    )
                }
        }

        val isLocalMode = DhtLeafNode.isLocalTestbedActive()
        val allCandidates = (storedPeers + remoteCandidates)
            .distinctBy { it.address }
            .filter { !routing.isBootstrapRouter(it.address) }
            .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
            .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
        val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()
        allCandidates.forEach { candidatePool[it.address] = it }
        if (candidatePool.isEmpty()) {
            if (isLocalMode && localPeers.isNotEmpty()) {
                localPeers.forEach { candidatePool[it.address] = it }
            } else if (autoBootstrap && !isLocalMode) {
                routing.resolveBootstrapNodes().forEach {
                    candidatePool[it] = DhtLeafNode.DhtPeer(CryptoUtils.secureRandomBytes(20), it)
                }
            }
        }

        if (candidatePool.isEmpty() || transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val metrics = DhtOpMetrics(
                nodesQueried = 0,
                nodesResponded = 0,
                lookupHops = 0,
                tokensReceived = 0,
                putNodesAttempted = 0,
                putNodesSucceeded = 0,
                dhtError = if (transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) "Tor blocked" else null
            )
            lastOperationMetrics.set(metrics)
            emitStorageTelemetry("GET", targetHex, 0, tStart, metrics, false)
            return@withContext null
        }

        val isLiveNetwork = !isLocalMode && candidatePool.values.any { !DhtLeafNode.isLoopbackOrLocal(it.address) }
        val minHops = if (isLiveNetwork) 4 else 1
        val maxHops = if (isLiveNetwork) 6 else 2
        val effectiveQueryTimeoutMs = DhtLeafNode.resolveEffectiveGetQueryTimeoutMs(timeoutMs, isLiveNetwork)
        val fastTermQuorum = DhtLeafNode.resolveFastTerminationEmptyQuorum(isLiveNetwork)

        val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val emptyResponses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val foundItem = AtomicReference<DhtLeafNode.MutableItem?>(null)
        val verifiedResponses = AtomicInteger(0)
        val totalResponses = AtomicInteger(0)
        val tokensReceived = AtomicInteger(0)
        val verifiedSubnets = ConcurrentHashMap.newKeySet<String>()
        var hopsExecuted = 0

        for (hop in 1..maxHops) {
            val unqueried = candidatePool.values
                .filter { it.address !in queriedAddresses && !routing.isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(a.nodeId, target),
                        DhtLeafNode.xorDistance(b.nodeId, target)
                    )
                }

            if (unqueried.isEmpty()) break

            val batchCount = if (hop == 1) minOf(20, unqueried.size) else if (isLiveNetwork) minOf(12, unqueried.size) else minOf(8, unqueried.size)
            val currentHopNodes = if (isLiveNetwork) {
                DhtLeafNode.diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
            } else {
                unqueried.take(batchCount)
            }

            if (currentHopNodes.isEmpty()) break

            currentHopNodes.forEach { queriedAddresses.add(it.address) }
            hopsExecuted = hop

            coroutineScope {
                val getSemaphore = Semaphore(if (isLocalMode) 6 else LIVE_HOP_CONCURRENCY)
                val hopResponses = AtomicInteger(0)
                val firstFreshHitAtMs = AtomicLong(-1L)
                var queryJobs: List<Job> = emptyList()
                queryJobs = currentHopNodes.map { peer ->
                    launch {
                        getSemaphore.withPermit {
                            try {
                                val query = KrpcMessage.createBep44GetQuery(myNodeIdProvider(), target)
                                val resp = sendQueryProvider(peer.address, query, effectiveQueryTimeoutMs) ?: return@withPermit
                                totalResponses.incrementAndGet()
                                hopResponses.incrementAndGet()

                                val respId = resp.responseData["id"] as? ByteArray
                                if (respId != null && respId.size == 20 && !routing.isBootstrapRouter(peer.address)) {
                                    candidatePool[peer.address] = DhtLeafNode.DhtPeer(respId, peer.address)
                                    routing.addPeer(respId, peer.address)
                                }

                                val token = resp.responseData["token"] as? ByteArray
                                if (isValidDhtToken(token)) {
                                    tokensReceived.incrementAndGet()
                                }

                                val nodesBytes = resp.responseData["nodes"] as? ByteArray
                                if (nodesBytes != null) {
                                    routing.ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                }

                                val verified = parseAndVerifyGetResult(resp, target, salt, peer.address)
                                if (verified != null) {
                                    verifiedResponses.incrementAndGet()
                                    verifiedSubnets.add(DhtLeafNode.getSubnet24Prefix(peer.address))

                                    while (true) {
                                        val current = foundItem.get()
                                        if (current == null || verified.seq > current.seq) {
                                            if (foundItem.compareAndSet(current, verified)) {
                                                break
                                            }
                                        } else {
                                            break
                                        }
                                    }

                                    val isFresh = minSeq < 0L || verified.seq > minSeq
                                    if (isFresh) {
                                        firstFreshHitAtMs.compareAndSet(-1L, System.currentTimeMillis())
                                    }
                                    if (!probeAllReplicas && isFresh) {
                                        val currBest = foundItem.get()
                                        val currSeq = currBest?.seq ?: 0L
                                        val isTombstoneOrOverwrite = currSeq > DhtClient.DEFAULT_MUTABLE_SEQ
                                        val minQuorum = minOf(3, currentHopNodes.size)
                                        val canTerminate = (wasPrewarmed && (isTombstoneOrOverwrite || currentHopNodes.size <= 1)) ||
                                            (isTombstoneOrOverwrite && verifiedResponses.get() >= minOf(2, currentHopNodes.size)) ||
                                            (verifiedResponses.get() >= minQuorum && verifiedSubnets.size >= minOf(2, minQuorum)) ||
                                            (verifiedResponses.get() >= minOf(5, currentHopNodes.size))
                                        if (canTerminate) {
                                            queryJobs.forEach { job ->
                                                if (job != coroutineContext.job) job.cancel()
                                            }
                                            return@withPermit
                                        }
                                    }
                                } else {
                                    emptyResponses.add(peer.address)

                                    val hasFreshItem = foundItem.get() != null && (minSeq < 0L || foundItem.get()!!.seq > minSeq)
                                    if (!isLiveNetwork && !probeAllReplicas && !DhtLeafNode.enableLocalPutVerificationAudit && hop >= minHops && !hasFreshItem && foundItem.get() == null) {
                                        val eligible = candidatePool.values.filter { !routing.isBootstrapRouter(it.address) }
                                        val top3 = eligible.sortedWith { a, b ->
                                            DhtLeafNode.compareBytes(
                                                DhtLeafNode.xorDistance(a.nodeId, target),
                                                DhtLeafNode.xorDistance(b.nodeId, target)
                                            )
                                        }.take(3)
                                        val required = minOf(3, eligible.size)
                                        if (top3.size >= required && top3.take(required).all { it.address in emptyResponses }) {
                                            val storedAddrs = storedPeers.map { it.address }.toSet()
                                            if (storedAddrs.all { it in emptyResponses }) {
                                                queryJobs.forEach { job ->
                                                    if (job != coroutineContext.job) job.cancel()
                                                }
                                            }
                                        }
                                    }
                                }
                            } catch (_: Exception) {
                            }
                        }
                    }
                }
                if (probeAllReplicas) {
                    queryJobs.joinAll()
                } else {
                    val minHopResponses = minOf(currentHopNodes.size, maxOf(4, currentHopNodes.size / 2))
                    val hopMaxWaitMs = if (isLocalMode) {
                        effectiveQueryTimeoutMs
                    } else {
                        minOf(effectiveQueryTimeoutMs, LIVE_GET_HOP_MAX_WAIT_MS)
                    }
                    val hopStartMs = System.currentTimeMillis()
                    var quorumReachedAtMs = -1L
                    while (queryJobs.any { it.isActive }) {
                        val now = System.currentTimeMillis()
                        val elapsed = now - hopStartMs
                        val respCount = hopResponses.get()
                        val hitAt = firstFreshHitAtMs.get()
                        val bestSeq = foundItem.get()?.seq ?: 0L
                        val waitingForPossibleTombstone = !isLiveNetwork && bestSeq == DhtClient.DEFAULT_MUTABLE_SEQ
                        if (hitAt > 0L && !waitingForPossibleTombstone && now - hitAt >= 450L) {
                            break
                        }
                        if (respCount >= minHopResponses && !waitingForPossibleTombstone) {
                            if (quorumReachedAtMs < 0L) quorumReachedAtMs = now
                            if (now - quorumReachedAtMs >= (if (isLocalMode) 150L else 300L)) {
                                break
                            }
                        } else if (isLiveNetwork && respCount > 0 && elapsed >= hopMaxWaitMs) {
                            break
                        } else if (elapsed >= effectiveQueryTimeoutMs + 50L) {
                            break
                        }
                        delay(15L)
                    }
                    queryJobs.forEach { it.cancel() }
                }
            }

            val currFound = foundItem.get()
            if (currFound != null && !probeAllReplicas && (minSeq < 0L || currFound.seq > minSeq)) {
                break
            }

            if (!probeAllReplicas && !DhtLeafNode.enableLocalPutVerificationAudit && foundItem.get() == null) {
                val eligiblePeers = candidatePool.values.filter { !routing.isBootstrapRouter(it.address) }
                val topClosestOverall = eligiblePeers.sortedWith { a, b ->
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(a.nodeId, target),
                        DhtLeafNode.xorDistance(b.nodeId, target)
                    )
                }.take(fastTermQuorum)

                val topCount = minOf(fastTermQuorum, eligiblePeers.size)
                val allTopEmpty = topClosestOverall.size >= topCount &&
                    topClosestOverall.take(topCount).all { it.address in emptyResponses }

                val storedAddrs = storedPeers.map { it.address }.toSet()
                val storedPending = storedAddrs.any { it !in emptyResponses }

                val unqueriedPeers = candidatePool.values.filter {
                    it.address !in queriedAddresses && !routing.isBootstrapRouter(it.address)
                }

                var minQueriedDist: ByteArray? = null
                for (addr in queriedAddresses) {
                    val p = candidatePool[addr] ?: continue
                    if (p.nodeId.all { it == 0.toByte() }) continue
                    val d = DhtLeafNode.xorDistance(p.nodeId, target)
                    if (minQueriedDist == null || DhtLeafNode.compareBytes(d, minQueriedDist) < 0) {
                        minQueriedDist = d
                    }
                }

                val hasCloserUnqueried = minQueriedDist != null && unqueriedPeers.any {
                    it.nodeId.any { b -> b != 0.toByte() } &&
                        DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(it.nodeId, target), minQueriedDist) < 0
                }

                val canFastTerminate = (hop >= minHops || !hasCloserUnqueried || unqueriedPeers.isEmpty())

                if (canFastTerminate && allTopEmpty && !storedPending) {
                    println("[PQChat] Fast Termination: $topCount closest nodes from pool returned no 'v', no closer candidates in queue (hop=$hop, minHops=$minHops)")
                    break
                }
            }
        }

        val totalQueried = queriedAddresses.size
        val totalResponded = if (probeAllReplicas) {
            verifiedResponses.get()
        } else if (foundItem.get() != null) {
            maxOf(1, verifiedResponses.get())
        } else {
            totalResponses.get()
        }
        val hops = maxOf(1, hopsExecuted)

        val getHealthy = foundItem.get() != null || totalResponded > 0
        if (getHealthy) {
            lastDhtError.set(null)
        }
        val metrics = DhtOpMetrics(
            nodesQueried = totalQueried,
            nodesResponded = totalResponded,
            lookupHops = hops,
            tokensReceived = tokensReceived.get(),
            putNodesAttempted = 0,
            putNodesSucceeded = 0,
            dhtError = if (getHealthy) null else lastDhtError.get(),
            isLiveNetwork = isLiveNetwork
        )
        lastOperationMetrics.set(metrics)

        if (isLiveNetwork && foundItem.get() == null && (totalResponded <= 2 || hops <= 1 || totalQueried < 10) && autoBootstrap) {
            logInfo(DhtLeafNode.TAG, "[PQChat] getMutable shallow traversal detected (candidates=$totalQueried, responded=$totalResponded, hops=$hops), triggering background rebootstrap")
            scope.launch { routing.rebootstrap(force = true) }
        }

        val bestItem = foundItem.get()
        val finalBestItem = bestItem?.copy(
            nodesQueried = totalQueried,
            nodesResponded = totalResponded,
            lookupHops = hops
        )

        if (finalBestItem != null) {
            if ((DhtLeafNode.isTestLoopbackMode || DhtLeafNode.isLocalTestbedActive()) && !skipLocalStore &&
                finalBestItem.v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
            ) {
                localMutableStore[targetHex] = finalBestItem
            }
            finalBestItem.responder?.let { respAddr ->
                val respPeer = DhtLeafNode.DhtPeer(finalBestItem.k.copyOf(20), respAddr)
                val existing = routing.targetRouteCache[target] ?: emptyList()
                routing.targetRouteCache.put(target, (listOf(respPeer) + existing).distinctBy { it.address }.take(8))
            }
        } else {
            routing.targetRouteCache.remove(target)
        }

        val vFoundSize = finalBestItem?.v?.size ?: 0
        val sigValid = finalBestItem != null
        logInfo(DhtLeafNode.TAG, "[PQChat] getMutable skipLocal=$skipLocalStore, candidates=$totalQueried, responded=$totalResponded, hops=$hops, found=${finalBestItem != null}, vFoundSize=$vFoundSize, sigValid=$sigValid")
        if (finalBestItem != null && minSeq >= 0L && finalBestItem.seq <= minSeq) {
            emitStorageTelemetry("GET", targetHex, 0, tStart, metrics, false)
            logInfo(DhtLeafNode.TAG, "[PQChat] getMutable returning null because best seq ${finalBestItem.seq} <= minSeq $minSeq")
            return@withContext null
        }
        emitStorageTelemetry("GET", targetHex, vFoundSize, tStart, metrics, finalBestItem != null)
        finalBestItem
    }

    /**
     * Publishes a pre-signed BEP-44 mutable item using caller-supplied Ed25519 [pk] and [sig].
     */
    suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean = false
    ): Boolean = putMutableInternal(target, v, seq, salt, pk, sig, skipLocalStore, sk = null)

    /**
     * Signs and publishes a BEP-44 mutable item [v] at [target] using Ed25519 seed [sk].
     */
    suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        sk: ByteArray,
        skipLocalStore: Boolean = false
    ): Boolean {
        require(v.size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES) {
            "BEP 44 payload cannot exceed ${BinaryFrameCodec.MAX_DHT_VALUE_BYTES} bytes (got ${v.size})"
        }
        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        val sig = Ed25519Engine.sign(sk, signData)
        val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
        val pk = kp.publicKey
        kp.seed.fill(0)
        return putMutableInternal(target, v, seq, salt, pk, sig, skipLocalStore, sk = sk)
    }

    private suspend fun putMutableInternal(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean,
        sk: ByteArray? = null
    ): Boolean = withContext(Dispatchers.IO) {
        val tStart = System.currentTimeMillis()
        _totalPutCalls.incrementAndGet()
        require(v.size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES) {
            "BEP 44 payload cannot exceed ${BinaryFrameCodec.MAX_DHT_VALUE_BYTES} bytes (got ${v.size})"
        }
        val targetHex = CryptoUtils.toHex(target)

        if (DhtLeafNode.isTestLoopbackMode) {
            val opName = if (sk == null) "PUT_PRESIGNED" else "PUT"
            if (v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                val errMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Invalid BEP-44 value size")
                lastOperationMetrics.set(errMetrics)
                emitStorageTelemetry(opName, targetHex, v.size, tStart, errMetrics, false)
                return@withContext false
            }
            val signData = Bencode.encodeBep44SignData(v, seq, salt)
            if (!Ed25519Engine.verify(pk, signData, sig)) {
                val errMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Invalid Ed25519 signature")
                lastOperationMetrics.set(errMetrics)
                emitStorageTelemetry(opName, targetHex, v.size, tStart, errMetrics, false)
                return@withContext false
            }
            val localItem = DhtLeafNode.MutableItem(v, seq, pk, sig, salt, null, null)
            val existing = localMutableStore[targetHex]
            if (existing == null || seq >= existing.seq) {
                localMutableStore[targetHex] = localItem
            }
            val okMetrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 1, putNodesSucceeded = 1, dhtError = null)
            lastOperationMetrics.set(okMetrics)
            emitStorageTelemetry(opName, targetHex, v.size, tStart, okMetrics, true)
            logInfo(DhtLeafNode.TAG, "[PQChat] Loopback PUT success=true")
            return@withContext true
        }

        if (transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val opName = if (sk == null) "PUT_PRESIGNED" else "PUT"
            logInfo(DhtLeafNode.TAG, "[PQChat] putMutablePreSigned blocked: Tor Fail-Closed active")
            val errMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Tor blocked")
            lastOperationMetrics.set(errMetrics)
            lastDhtError.set("Tor blocked")
            emitStorageTelemetry(opName, targetHex, v.size, tStart, errMetrics, false)
            return@withContext false
        }

        val isLocalMode = DhtLeafNode.isLocalTestbedActive()
        val allowLocalStore = isLocalMode && !skipLocalStore && v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
        val queriesSent = AtomicInteger(0)
        val responsesReceived = AtomicInteger(0)
        val highestNetworkSeq = AtomicLong(if (allowLocalStore) (localMutableStore[targetHex]?.seq ?: 0L) else 0L)
        var hopsExecuted = 0
        var lastOpError: String? = null

        val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()
        val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val tokenMap = ConcurrentHashMap<InetSocketAddress, ByteArray>()
        val peersWithoutToken = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()

        val cachedRoute = routing.targetRouteCache[target] ?: emptyList()
        val storedPeers = remoteStoredPeers[targetHex]?.mapNotNull { addr ->
            (cachedRoute + routing.routingTable).firstOrNull { it.address == addr } ?: DhtLeafNode.DhtPeer(target, addr)
        } ?: emptyList()
        val routingPeers = routing.findClosestNodes(target, count = 32)
        val fastestNodes = routing.getCachedFastestNodes()
        val localPeers = routing.getLocalPeers()

        (storedPeers + cachedRoute + routingPeers + fastestNodes + (if (isLocalMode) localPeers else emptyList()))
            .filter { !routing.isBootstrapRouter(it.address) }
            .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
            .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
            .distinctBy { it.address }
            .forEach { candidatePool[it.address] = it }

        if ((candidatePool.size < 16 || candidatePool.values.count { !routing.isBootstrapRouter(it.address) } < 8) && autoBootstrap && !isLocalMode) {
            routing.resolveBootstrapNodes().forEach {
                candidatePool[it] = DhtLeafNode.DhtPeer(CryptoUtils.secureRandomBytes(20), it)
            }
        }

        val isLiveNetwork = !isLocalMode && candidatePool.values.any { !DhtLeafNode.isLoopbackOrLocal(it.address) }
        val maxLookupHops = if (isLiveNetwork) 6 else 5
        val maxLookupQueries = if (isLiveNetwork) 64 else if (isLocalMode) 32 else 48
        val queryTimeoutMs = if (isLocalMode) 1200L else LIVE_PUT_TOKEN_QUERY_TIMEOUT_MS
        val repK = replicationKProvider()
        val desiredTokenCount = maxOf(16, repK)

        suspend fun queryPeerForToken(peer: DhtLeafNode.DhtPeer, hopResponses: AtomicInteger? = null) {
            try {
                queriesSent.incrementAndGet()
                val getQuery = KrpcMessage.createBep44GetQuery(myNodeIdProvider(), target)
                when (val res = sendQueryWithResultProvider(peer.address, getQuery, queryTimeoutMs)) {
                    is DhtLeafNode.QueryResult.Success -> {
                        responsesReceived.incrementAndGet()
                        hopResponses?.incrementAndGet()
                        val resp = res.response
                        val respId = resp.responseData["id"] as? ByteArray
                        if (respId != null && respId.size == 20 && !routing.isBootstrapRouter(peer.address)) {
                            val verifiedPeer = DhtLeafNode.DhtPeer(respId, peer.address)
                            candidatePool[peer.address] = verifiedPeer
                            routing.addPeer(respId, peer.address)
                        }
                        updateHighestVerifiedSeq(resp, target, salt, peer.address, highestNetworkSeq)
                        val token = resp.responseData["token"] as? ByteArray
                        if (isValidDhtToken(token)) {
                            tokenMap[peer.address] = token!!
                        } else {
                            peersWithoutToken[peer.address] = candidatePool[peer.address] ?: peer
                        }
                        val nodesBytes = resp.responseData["nodes"] as? ByteArray
                        if (nodesBytes != null) {
                            routing.ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                        }
                    }

                    is DhtLeafNode.QueryResult.Error -> {
                        hopResponses?.incrementAndGet()
                        lastOpError = "[${res.code}] ${res.message}"
                    }

                    is DhtLeafNode.QueryResult.Failure -> {
                        if (lastOpError == null) lastOpError = res.reason
                    }
                }
            } catch (e: Exception) {
                if (lastOpError == null) lastOpError = e.message ?: e.javaClass.simpleName
            }
        }

        suspend fun executeTokenHop(peers: List<DhtLeafNode.DhtPeer>) {
            // Cut off unresponsive stragglers once a healthy hop quorum responds so dead DHT peers do not stall PUTs.
            coroutineScope {
                val hopResponses = AtomicInteger(0)
                val hopJobs = peers.map { peer ->
                    launch { queryPeerForToken(peer, hopResponses) }
                }
                val minHopResponses = minOf(peers.size, maxOf(3, peers.size / 2))
                val hopMaxWaitMs = if (isLocalMode) 1200L else LIVE_PUT_TOKEN_HOP_MAX_WAIT_MS
                val hopStartMs = System.currentTimeMillis()
                var quorumReachedAtMs = -1L
                while (hopJobs.any { it.isActive }) {
                    val now = System.currentTimeMillis()
                    val elapsed = now - hopStartMs
                    val respCount = hopResponses.get()
                    if (respCount >= minHopResponses) {
                        if (quorumReachedAtMs < 0L) {
                            quorumReachedAtMs = now
                        }
                        if (now - quorumReachedAtMs >= 250L) {
                            break
                        }
                    } else if (respCount > 0 && elapsed >= hopMaxWaitMs) {
                        break
                    } else if (elapsed >= queryTimeoutMs + 50L) {
                        break
                    }
                    delay(15L)
                }
                hopJobs.forEach { it.cancel() }
            }
        }

        for (hop in 1..maxLookupHops) {
            if (queriesSent.get() >= maxLookupQueries) break

            val unqueried = candidatePool.values
                .filter { it.address !in queriedAddresses && (candidatePool.size <= 3 || !routing.isBootstrapRouter(it.address)) }
                .filter { !isLocalMode || DhtLeafNode.isLoopbackOrLocal(it.address) }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(a.nodeId, target),
                        DhtLeafNode.xorDistance(b.nodeId, target)
                    )
                }

            if (isLiveNetwork && hop >= 2 && tokenMap.size >= desiredTokenCount) {
                val targetTopCount = maxOf(8, repK)
                val closestTokenPeers = tokenMap.keys.mapNotNull { addr ->
                    candidatePool[addr]?.takeIf { it.nodeId.any { b -> b != 0.toByte() } }
                }.sortedWith { a, b ->
                    DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
                }
                val diversifiedTokenCount = DhtLeafNode.diversifyCandidatesBySubnet(
                    closestTokenPeers,
                    count = desiredTokenCount,
                    maxPerSubnet = 2
                ).size
                if (closestTokenPeers.size >= targetTopCount &&
                    diversifiedTokenCount >= minOf(desiredTokenCount, targetTopCount)
                ) {
                    val kthBestDist = DhtLeafNode.xorDistance(closestTokenPeers[targetTopCount - 1].nodeId, target)
                    val closestUnqueried = unqueried.firstOrNull()
                    if (closestUnqueried == null || DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(closestUnqueried.nodeId, target), kthBestDist) >= 0) {
                        break
                    }
                }
            } else if (!isLiveNetwork && tokenMap.size >= (if (isLocalMode) 8 else 12) && hop >= (if (isLocalMode) 2 else 4)) {
                if (unqueried.isEmpty()) break
                val closestTokenPeers = tokenMap.keys.mapNotNull { addr ->
                    candidatePool[addr]?.takeIf { it.nodeId.any { b -> b != 0.toByte() } }
                }.sortedWith { a, b ->
                    DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
                }
                val kthBest = closestTokenPeers.getOrNull(minOf(7, closestTokenPeers.size - 1))
                if (kthBest != null && DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(unqueried.first().nodeId, target), DhtLeafNode.xorDistance(kthBest.nodeId, target)) >= 0) {
                    break
                }
            }

            if (unqueried.isEmpty()) {
                if (tokenMap.size < 3 && queriesSent.get() < maxLookupQueries && !isLocalMode && autoBootstrap) {
                    val freshBootstrap = routing.resolveBootstrapNodes().filter { it !in queriedAddresses }
                    if (freshBootstrap.isNotEmpty()) {
                        freshBootstrap.forEach { addr ->
                            candidatePool.putIfAbsent(addr, DhtLeafNode.DhtPeer(CryptoUtils.secureRandomBytes(20), addr))
                        }
                        continue
                    }
                }
                break
            }

            val remainingBudget = maxLookupQueries - queriesSent.get()
            val batchCount = if (hop == 1) minOf(16, remainingBudget) else minOf(8, remainingBudget)
            val currentHopNodes = if (isLiveNetwork) {
                DhtLeafNode.diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
            } else {
                unqueried.take(batchCount)
            }

            if (currentHopNodes.isEmpty()) break

            currentHopNodes.forEach { queriedAddresses.add(it.address) }
            hopsExecuted = hop
            executeTokenHop(currentHopNodes)
        }

        val minDesiredTokens = if (isLocalMode) 8 else desiredTokenCount
        if (queriesSent.get() < maxLookupQueries && tokenMap.size < minDesiredTokens) {
            val unqueriedCandidates = candidatePool.values
                .filter { it.address !in queriedAddresses && !routing.isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
                }
            val finalBatchLimit = minOf(8, maxLookupQueries - queriesSent.get())
            val unqueriedFinal = if (isLiveNetwork) {
                DhtLeafNode.diversifyCandidatesBySubnet(unqueriedCandidates, count = finalBatchLimit, maxPerSubnet = 2)
            } else {
                unqueriedCandidates.take(finalBatchLimit)
            }

            if (unqueriedFinal.isNotEmpty()) {
                unqueriedFinal.forEach { queriedAddresses.add(it.address) }
                executeTokenHop(unqueriedFinal)
            }
        }

        if (isLocalMode) {
            val top3Missing = candidatePool.values
                .filter { !routing.isBootstrapRouter(it.address) && it.nodeId.any { b -> b != 0.toByte() } }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
                }
                .take(3)
                .filter { !tokenMap.containsKey(it.address) && !peersWithoutToken.containsKey(it.address) }
            val retryPeers = when {
                top3Missing.isNotEmpty() -> top3Missing
                tokenMap.isEmpty() && localPeers.isNotEmpty() -> localPeers.filter { !tokenMap.containsKey(it.address) }
                else -> emptyList()
            }
            if (retryPeers.isNotEmpty()) {
                coroutineScope {
                    retryPeers.map { peer ->
                        launch { queryPeerForToken(peer) }
                    }.joinAll()
                }
            }
        }

        if (tokenMap.size < 4) {
            val fallbackCandidates = (peersWithoutToken.values + routing.routingTable + candidatePool.values)
                .filter { it.address !in tokenMap.keys && !routing.isBootstrapRouter(it.address) }
                .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
                .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
                .distinctBy { it.address }
                .sortedWith { a, b ->
                    DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
                }
            val potentialPeers = if (isLiveNetwork) {
                DhtLeafNode.diversifyCandidatesBySubnet(fallbackCandidates, count = 16, maxPerSubnet = 2)
            } else {
                fallbackCandidates.take(16)
            }

            if (potentialPeers.isNotEmpty()) {
                coroutineScope {
                    potentialPeers.map { peer ->
                        launch {
                            try {
                                queriesSent.incrementAndGet()
                                val getPeersQuery = KrpcMessage.createGetPeersQuery(myNodeIdProvider(), target)
                                val res = sendQueryWithResultProvider(peer.address, getPeersQuery, queryTimeoutMs)
                                if (res is DhtLeafNode.QueryResult.Success) {
                                    responsesReceived.incrementAndGet()
                                    val token = res.response.responseData["token"] as? ByteArray
                                    if (isValidDhtToken(token)) {
                                        tokenMap[peer.address] = token!!
                                        candidatePool.putIfAbsent(peer.address, peer)
                                    }
                                    val nodesBytes = res.response.responseData["nodes"] as? ByteArray
                                    if (nodesBytes != null) {
                                        routing.ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                    }
                                }
                            } catch (_: Exception) {
                            }
                        }
                    }.joinAll()
                }
            }
        }

        var seqToPut = seq
        var sigToPut = sig
        if (sk != null) {
            val netSeq = highestNetworkSeq.get()
            val finalSeq = maxOf(seq, netSeq + 1L)
            if (finalSeq > seq) {
                seqToPut = finalSeq
                val newSignData = Bencode.encodeBep44SignData(v, finalSeq, salt)
                sigToPut = Ed25519Engine.sign(sk, newSignData)
            }
        }

        if (allowLocalStore) {
            val localItem = DhtLeafNode.MutableItem(v, seqToPut, pk, sigToPut, salt, null, null)
            val existing = localMutableStore[targetHex]
            if (existing == null || seqToPut >= existing.seq) {
                localMutableStore[targetHex] = localItem
            }
        }

        if (tokenMap.isEmpty()) {
            val finalMetrics = DhtOpMetrics(
                nodesQueried = queriesSent.get(),
                nodesResponded = responsesReceived.get(),
                lookupHops = hopsExecuted,
                tokensReceived = 0,
                putNodesAttempted = 0,
                putNodesSucceeded = 0,
                dhtError = lastOpError ?: lastDhtError.get(),
                isLiveNetwork = isLiveNetwork
            )
            lastOperationMetrics.set(finalMetrics)
            if (finalMetrics.dhtError != null) {
                lastDhtError.set(finalMetrics.dhtError)
            }
            val rttMs = System.currentTimeMillis() - tStart
            emitStorageTelemetry(if (sk == null) "PUT_PRESIGNED" else "PUT", targetHex, v.size, tStart, finalMetrics, allowLocalStore)
            logInfo(DhtLeafNode.TAG, "[PQChat] PUT tokenMap empty (skipLocalStore=$skipLocalStore, queried=${queriesSent.get()}, responded=${responsesReceived.get()}) rtt=${rttMs}ms err=${finalMetrics.dhtError}")
            return@withContext allowLocalStore
        }

        val allPeersWithToken = tokenMap.keys.map { addr ->
            candidatePool[addr] ?: DhtLeafNode.DhtPeer(ByteArray(20), addr)
        }.sortedWith { a, b ->
            DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(a.nodeId, target), DhtLeafNode.xorDistance(b.nodeId, target))
        }
        val auditEnabled = isLiveNetwork || (isLocalMode && DhtLeafNode.enableLocalPutVerificationAudit)
        val nowPutMs = System.currentTimeMillis()
        val peersWithToken = if (auditEnabled) {
            val nonPenalized = allPeersWithToken.filter { !isPutPeerPenalized(it.address, nowPutMs) }
            if (nonPenalized.isNotEmpty()) nonPenalized else allPeersWithToken
        } else {
            allPeersWithToken
        }

        val targetPutNodes = if (isLiveNetwork) {
            DhtLeafNode.diversifyCandidatesBySubnet(peersWithToken, count = maxOf(16, repK), maxPerSubnet = 2)
        } else {
            peersWithToken.take(maxOf(12, minOf(16, repK)))
        }
        val putNodesAttemptedCount = AtomicInteger(targetPutNodes.size)
        val putAcks = AtomicInteger(0)
        val putCompleted = AtomicInteger(0)
        val attemptedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        targetPutNodes.forEach { attemptedAddresses.add(it.address) }
        val ackedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val top3LocalAddrs = if (isLocalMode) {
            targetPutNodes.take(minOf(3, targetPutNodes.size)).map { it.address }.toSet()
        } else {
            emptySet()
        }

        suspend fun runPutWave(peersToPut: List<DhtLeafNode.DhtPeer>, waitLimitMs: Long, targetAcks: Int) {
            if (peersToPut.isEmpty()) return
            val wavePeerAddrs = peersToPut.map { it.address }.toSet()
            val waveCompleted = AtomicInteger(0)
            coroutineScope {
                var putJobs: List<Job> = emptyList()
                putJobs = peersToPut.map { peer ->
                    launch {
                        try {
                            val token = tokenMap[peer.address] ?: return@launch
                            val putQuery = KrpcMessage.createBep44PutQuery(
                                myNodeId = myNodeIdProvider(),
                                token = token,
                                v = v,
                                k = pk,
                                sig = sigToPut,
                                seq = seqToPut,
                                salt = salt,
                                readOnly = false
                            )
                            when (val res = sendQueryWithResultProvider(peer.address, putQuery, if (isLocalMode) 2000L else 3000L)) {
                                is DhtLeafNode.QueryResult.Success -> {
                                    ackedAddresses.add(peer.address)
                                    putAcks.incrementAndGet()
                                    remoteStoredPeers.computeIfAbsent(targetHex) { CopyOnWriteArrayList() }.addIfAbsent(peer.address)
                                    val successfulPeer = DhtLeafNode.DhtPeer(
                                        if (peer.nodeId.any { it != 0.toByte() }) peer.nodeId else target,
                                        peer.address
                                    )
                                    val currentCached = routing.targetRouteCache[target] ?: emptyList()
                                    routing.targetRouteCache.put(
                                        target,
                                        (listOf(successfulPeer) + currentCached).distinctBy { it.address }.take(8)
                                    )
                                }

                                is DhtLeafNode.QueryResult.Error -> {
                                    lastOpError = "[${res.code}] ${res.message}"
                                    if (isLiveNetwork) {
                                        penalizePutPeer(peer.address)
                                    }
                                }

                                is DhtLeafNode.QueryResult.Failure -> {
                                    if (lastOpError == null) lastOpError = res.reason
                                }
                            }
                        } catch (e: Exception) {
                            if (lastOpError == null) lastOpError = e.message ?: e.javaClass.simpleName
                        } finally {
                            putCompleted.incrementAndGet()
                            waveCompleted.incrementAndGet()
                        }
                    }
                }

                val startPut = System.currentTimeMillis()
                while ((putAcks.get() < targetAcks ||
                        (isLocalMode && top3LocalAddrs.any { it in wavePeerAddrs && it !in ackedAddresses && !isPutPeerPenalized(it) })) &&
                    waveCompleted.get() < peersToPut.size &&
                    (System.currentTimeMillis() - startPut) < waitLimitMs
                ) {
                    delay(10)
                }
                putJobs.forEach { it.cancel() }
            }
        }

        val initialRequiredAcks = when {
            isLocalMode -> minOf(8, targetPutNodes.size)
            isLiveNetwork -> minOf(12, targetPutNodes.size)
            else -> minOf(8, targetPutNodes.size)
        }
        runPutWave(targetPutNodes, if (isLocalMode) 3000L else 4500L, initialRequiredAcks)

        // Audit a sample of ACKing peers to detect silent-dropping / lying-storage nodes.
        if (auditEnabled && !DhtLeafNode.isTestLoopbackMode && ackedAddresses.isNotEmpty()) {
            val auditLimit = minOf(if (isLocalMode) 8 else 3, ackedAddresses.size)
            val auditPeers = ackedAddresses
                .sortedWith { addrA, addrB ->
                    val peerIdA = candidatePool[addrA]?.nodeId ?: ByteArray(20)
                    val peerIdB = candidatePool[addrB]?.nodeId ?: ByteArray(20)
                    DhtLeafNode.compareBytes(
                        DhtLeafNode.xorDistance(peerIdA, target),
                        DhtLeafNode.xorDistance(peerIdB, target)
                    )
                }
                .take(auditLimit)
            coroutineScope {
                auditPeers.map { addr ->
                    launch {
                        try {
                            val checkQuery = KrpcMessage.createBep44GetQuery(myNodeIdProvider(), target)
                            val res = sendQueryWithResultProvider(addr, checkQuery, 1500L)
                            if (res is DhtLeafNode.QueryResult.Success) {
                                val verified = parseAndVerifyGetResult(res.response, target, salt, addr)
                                if (verified == null || verified.seq < seqToPut) {
                                    penalizePutPeer(addr)
                                    if (ackedAddresses.remove(addr)) {
                                        putAcks.decrementAndGet()
                                    }
                                    remoteStoredPeers[targetHex]?.remove(addr)
                                    val cached = routing.targetRouteCache[target]
                                    if (cached != null) {
                                        val filtered = cached.filterNot { it.address == addr }
                                        if (filtered.isEmpty()) routing.targetRouteCache.remove(target) else routing.targetRouteCache.put(target, filtered)
                                    }
                                }
                            }
                        } catch (_: Exception) {
                        }
                    }
                }.joinAll()
            }

            if (putAcks.get() < 3) {
                val nowRetryMs = System.currentTimeMillis()
                val supplementalPeers = peersWithToken
                    .filter { it.address !in attemptedAddresses && !isPutPeerPenalized(it.address, nowRetryMs) }
                    .take(8)
                if (supplementalPeers.isNotEmpty()) {
                    supplementalPeers.forEach { attemptedAddresses.add(it.address) }
                    putNodesAttemptedCount.addAndGet(supplementalPeers.size)
                    runPutWave(supplementalPeers, 2500L, 2)
                }
            }
        }

        val putOkCount = putAcks.get().coerceAtLeast(0)
        val nowCheckMs = System.currentTimeMillis()
        val unpenalizedTop3LocalAddrs = top3LocalAddrs.filter { !isPutPeerPenalized(it, nowCheckMs) }
        val hasTop3LocalAck = !isLocalMode || unpenalizedTop3LocalAddrs.isEmpty() || unpenalizedTop3LocalAddrs.any { it in ackedAddresses }
        val putSuccess = if (!allowLocalStore || isLiveNetwork) {
            putOkCount >= 1 && hasTop3LocalAck
        } else {
            true
        }

        val finalMetrics = DhtOpMetrics(
            nodesQueried = queriesSent.get(),
            nodesResponded = responsesReceived.get(),
            lookupHops = hopsExecuted,
            tokensReceived = tokenMap.size,
            putNodesAttempted = putNodesAttemptedCount.get(),
            putNodesSucceeded = putOkCount,
            dhtError = if (putSuccess) null else (lastOpError ?: if (putOkCount > 0) "Local testbed PUT missed top-3 closest nodes" else lastDhtError.get()),
            isLiveNetwork = isLiveNetwork
        )
        lastOperationMetrics.set(finalMetrics)
        recordPutMetrics(targetHex, finalMetrics)
        if (putSuccess) {
            lastDhtError.set(null)
        } else if (finalMetrics.dhtError != null) {
            lastDhtError.set(finalMetrics.dhtError)
        }

        if (isLiveNetwork && putOkCount < 2 && autoBootstrap) {
            logInfo(DhtLeafNode.TAG, "[PQChat] PUT weakly replicated: putAcks=$putOkCount (queried=${queriesSent.get()}, responded=${responsesReceived.get()}), triggering rebootstrap")
            scope.launch { routing.rebootstrap(force = true) }
        }

        if (!putSuccess && !allowLocalStore) {
            routing.targetRouteCache.remove(target)
        }

        val rttMs = System.currentTimeMillis() - tStart
        emitStorageTelemetry(if (sk == null) "PUT_PRESIGNED" else "PUT", targetHex, v.size, tStart, finalMetrics, putSuccess)
        logInfo(DhtLeafNode.TAG, "[PQChat] PUT success=$putSuccess rtt=${rttMs}ms queried=${queriesSent.get()} responded=${responsesReceived.get()} tokens=${tokenMap.size} putSent=${putNodesAttemptedCount.get()} putAck=$putOkCount err=${finalMetrics.dhtError}")

        putSuccess
    }

    /** Internal constants for silent-drop peer cooldown tracking. */
    companion object {
        internal const val PUT_PEER_PENALTY_TTL_MS = 5 * 60_000L
        private const val MAX_PENALIZED_PUT_PEERS = 512
        private const val MAX_RECENT_PUT_METRICS = 64
        internal const val LIVE_HOP_CONCURRENCY = 16
        internal const val LIVE_GET_HOP_MAX_WAIT_MS = 1650L
        internal const val LIVE_PUT_TOKEN_QUERY_TIMEOUT_MS = 2000L
        internal const val LIVE_PUT_TOKEN_HOP_MAX_WAIT_MS = 1600L
    }

    /**
     * Publishes a 900-byte CSPRNG cover-traffic dummy item to an ephemeral random target.
     *
     * @return The 20-byte target published on success, or null if skipped or failed.
     */
    suspend fun sendCoverTrafficDummy(): ByteArray? {
        if (DhtLeafNode.isFastTestMode || transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return null
        }
        val dummySeed = CryptoUtils.secureRandomBytes(32)
        var dummyKeyPair: Ed25519Engine.KeyPair? = null
        return try {
            dummyKeyPair = Ed25519Engine.generateKeyPairFromSeed(dummySeed)
            val target = Ed25519Engine.computeTarget(dummyKeyPair.publicKey)
            val dummyPayload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

            val ok = putMutableProvider(
                target,
                dummyPayload,
                DhtClient.DEFAULT_MUTABLE_SEQ,
                null,
                dummySeed,
                true
            )
            if (ok) target else null
        } finally {
            dummySeed.fill(0)
            dummyKeyPair?.seed?.fill(0)
        }
    }

    /**
     * Queries active routing peers with BEP-51 `sample_infohashes` to discover populated 20-byte
     * DHT target hashes for decoy target replenishment and blind cooperative republishing.
     */
    suspend fun samplePopulatedTargets(maxTargets: Int = 8): List<ByteArray> = withContext(Dispatchers.IO) {
        if (maxTargets <= 0 || DhtLeafNode.isTestLoopbackMode || transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return@withContext emptyList()
        }
        val isLocalMode = DhtLeafNode.isLocalTestbedActive()
        val candidates = (routing.routingTable + if (isLocalMode) routing.getLocalPeers() else emptyList())
            .distinctBy { it.address }
            .filter { !routing.isBootstrapRouter(it.address) }
        if (candidates.isEmpty()) return@withContext emptyList()

        val selected = candidates.shuffled().take(minOf(8, candidates.size))
        val timeoutMs = if (isLocalMode) 1_500L else 2_500L
        val discovered = ConcurrentHashMap<String, ByteArray>()

        coroutineScope {
            selected.map { peer ->
                launch {
                    try {
                        val query = KrpcMessage.createSampleInfohashesQuery(myNodeIdProvider())
                        val resp = sendQueryProvider(peer.address, query, timeoutMs) ?: return@launch
                        val nodesBytes = resp.responseData["nodes"] as? ByteArray
                        if (nodesBytes != null) {
                            routing.parseCompactNodes(nodesBytes)
                        }
                        val samplesBytes = resp.responseData["samples"] as? ByteArray ?: return@launch
                        val usableLen = (samplesBytes.size / 20) * 20
                        var offset = 0
                        while (offset < usableLen && discovered.size < maxTargets * 2) {
                            val chunk = samplesBytes.copyOfRange(offset, offset + 20)
                            discovered.putIfAbsent(CryptoUtils.toHex(chunk), chunk)
                            offset += 20
                        }
                    } catch (_: Exception) {
                    }
                }
            }.joinAll()
        }

        discovered.values.take(maxTargets)
    }
}
