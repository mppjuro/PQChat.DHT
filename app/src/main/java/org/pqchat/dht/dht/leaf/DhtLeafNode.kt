package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.krpc.KrpcMessage
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

typealias PeerContact = DhtLeafNode.DhtPeer

/**
 * Client-Only / Read-Only BitTorrent Mainline DHT Node (BEP 43 / BEP 44).
 *
 * Coordinates [KrpcUdpTransport], [KademliaRoutingTable], and [Bep44MutableStorage]
 * with ephemeral Node ID rotation while enforcing strict leaf-only behavior.
 */
open class DhtLeafNode(
    myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20),
    port: Int = 0,
    nodeCacheDao: org.pqchat.dht.data.db.DhtNodeCacheDao? = null,
    val autoBootstrap: Boolean = true,
    private val nodeIdRotationIntervalMs: Long = DEFAULT_NODE_ID_ROTATION_INTERVAL_MS
) : DhtClient {
    companion object {
        const val TAG = "PQChat"
        const val DEFAULT_DHT_PORT = 49160
        const val MAX_CACHED_NODES = 40
        const val MAX_LOCAL_STORE_ENTRIES = 256
        const val MIN_HEALTHY_ROUTING_TABLE_SIZE = 16
        const val DEFAULT_K = 8
        const val CGNAT_LTE_K = 16
        const val K = DEFAULT_K
        const val TIMEOUT_MS = 3000L
        const val FAST_GET_TIMEOUT_MS = 600L
        const val LIVE_GET_TIMEOUT_MS = 2000L
        const val BOOTSTRAP_TIMEOUT_MS = 2500L

        internal fun resolveEffectiveGetQueryTimeoutMs(requestedTimeoutMs: Long, isLiveNetwork: Boolean): Long =
            if (isLiveNetwork) maxOf(requestedTimeoutMs, LIVE_GET_TIMEOUT_MS) else requestedTimeoutMs

        internal fun resolveFastTerminationEmptyQuorum(isLiveNetwork: Boolean): Int =
            if (isLiveNetwork) 8 else 3

        const val DEFAULT_NODE_ID_ROTATION_INTERVAL_MS = 15 * 60 * 1000L

        val sharedCacheLock = Any()
        val sharedLivePeerCache = CopyOnWriteArrayList<DhtPeer>()

        @Volatile
        var isTestLoopbackMode: Boolean = false

        @Volatile
        var isFastTestMode: Boolean = false

        @Volatile
        var isLocalTestbedMode: Boolean = false

        @Volatile
        var customBootstrapEndpoints: List<Pair<String, Int>> = emptyList()

        fun isEmulator(): Boolean {
            if (android.os.Build.FINGERPRINT == "robolectric") return false
            return (android.os.Build.FINGERPRINT.startsWith("generic")
                || android.os.Build.FINGERPRINT.startsWith("unknown")
                || android.os.Build.MODEL.contains("google_sdk")
                || android.os.Build.MODEL.contains("Emulator")
                || android.os.Build.MODEL.contains("Android SDK built for x86")
                || android.os.Build.MANUFACTURER.contains("Genymotion")
                || android.os.Build.HARDWARE.contains("goldfish")
                || android.os.Build.HARDWARE.contains("ranchu"))
        }

        fun isLocalTestbedActive(): Boolean {
            if (isLocalTestbedMode) return true
            if (customBootstrapEndpoints.isNotEmpty()) {
                return customBootstrapEndpoints.all { (host, _) ->
                    host == "10.0.2.2" || host == "127.0.0.1" || host == "localhost" ||
                        host.startsWith("10.") || host.startsWith("192.168.") || host.startsWith("172.")
                }
            }
            return false
        }

        val BOOTSTRAP_HOSTS = listOf(
            Pair("router.bittorrent.com", 6881),
            Pair("dht.transmissionbt.com", 6881),
            Pair("router.utorrent.com", 6881),
            Pair("dht.aelitis.com", 6881),
            Pair("dht.libtorrent.org", 25401)
        )

        fun getSubnet24Prefix(address: InetSocketAddress): String {
            val inet = address.address
            if (inet != null) {
                val raw = inet.address
                if (raw.size == 4) {
                    return "${raw[0].toInt() and 0xFF}.${raw[1].toInt() and 0xFF}.${raw[2].toInt() and 0xFF}.0/24"
                } else if (raw.size == 16) {
                    return String.format(
                        java.util.Locale.US,
                        "%02x%02x:%02x%02x:%02x%02x::/48",
                        raw[0].toInt() and 0xFF,
                        raw[1].toInt() and 0xFF,
                        raw[2].toInt() and 0xFF,
                        raw[3].toInt() and 0xFF,
                        raw[4].toInt() and 0xFF,
                        raw[5].toInt() and 0xFF
                    )
                }
            }
            val host = address.hostString
            val parts = host.split(".")
            return if (parts.size == 4) {
                "${parts[0]}.${parts[1]}.${parts[2]}.0/24"
            } else {
                host
            }
        }

        fun isLoopbackOrLocal(address: InetSocketAddress): Boolean {
            val inet = address.address
            if (inet != null) {
                return inet.isLoopbackAddress || inet.isSiteLocalAddress
            }
            val host = address.hostString
            return host == "127.0.0.1" || host == "localhost" || host.startsWith("192.168.") || host.startsWith("10.")
        }

        fun diversifyCandidatesBySubnet(
            candidates: List<DhtPeer>,
            count: Int,
            maxPerSubnet: Int = 2
        ): List<DhtPeer> {
            if (count <= 0 || maxPerSubnet <= 0) return emptyList()
            if (candidates.size <= count && candidates.all { isLoopbackOrLocal(it.address) }) {
                return candidates
            }
            val selected = mutableListOf<DhtPeer>()
            val subnetCounts = mutableMapOf<String, Int>()
            for (peer in candidates) {
                if (selected.size >= count) break
                val subnet = getSubnet24Prefix(peer.address)
                val current = subnetCounts.getOrDefault(subnet, 0)
                if (current < maxPerSubnet) {
                    selected.add(peer)
                    subnetCounts[subnet] = current + 1
                }
            }
            return selected
        }

        fun xorDistance(a: ByteArray, b: ByteArray): ByteArray {
            val result = ByteArray(20)
            for (i in 0 until 20) {
                result[i] = (a[i].toInt() xor b[i].toInt()).toByte()
            }
            return result
        }

        fun compareBytes(a: ByteArray, b: ByteArray): Int {
            for (i in a.indices) {
                val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (diff != 0) return diff
            }
            return 0
        }
    }

    class TargetRouteCache(private val maxCapacity: Int = 64) : MutableMap<ByteArray, List<PeerContact>> {
        private val lock = Any()
        private val storage = object : LinkedHashMap<String, Pair<ByteArray, List<PeerContact>>>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<ByteArray, List<PeerContact>>>?): Boolean {
                return size > maxCapacity
            }
        }

        override val size: Int get() = synchronized(lock) { storage.size }
        override fun isEmpty(): Boolean = synchronized(lock) { storage.isEmpty() }
        override fun containsKey(key: ByteArray): Boolean =
            synchronized(lock) { storage.containsKey(CryptoUtils.toHex(key)) }

        override fun containsValue(value: List<PeerContact>): Boolean =
            synchronized(lock) { storage.values.any { it.second == value } }

        override fun get(key: ByteArray): List<PeerContact>? = synchronized(lock) {
            storage[CryptoUtils.toHex(key)]?.second
        }

        fun getRoute(target: ByteArray): List<PeerContact>? = get(target)

        override fun put(key: ByteArray, value: List<PeerContact>): List<PeerContact>? = synchronized(lock) {
            val hex = CryptoUtils.toHex(key)
            val closest8 = value.distinctBy { it.address }.take(8)
            val prev = storage.put(hex, Pair(key.copyOf(), closest8))
            prev?.second
        }

        fun putRoute(target: ByteArray, value: List<PeerContact>) {
            put(target, value)
        }

        override fun remove(key: ByteArray): List<PeerContact>? = synchronized(lock) {
            storage.remove(CryptoUtils.toHex(key))?.second
        }

        override fun putAll(from: Map<out ByteArray, List<PeerContact>>) {
            from.forEach { (k, v) -> put(k, v) }
        }

        override fun clear() = synchronized(lock) { storage.clear() }

        override val keys: MutableSet<ByteArray>
            get() = synchronized(lock) { storage.values.map { it.first.copyOf() }.toMutableSet() }

        override val values: MutableCollection<List<PeerContact>>
            get() = synchronized(lock) { storage.values.map { it.second }.toMutableList() }

        override val entries: MutableSet<MutableMap.MutableEntry<ByteArray, List<PeerContact>>>
            get() = synchronized(lock) {
                storage.values.map { pair ->
                    object : MutableMap.MutableEntry<ByteArray, List<PeerContact>> {
                        override val key: ByteArray = pair.first.copyOf()
                        override val value: List<PeerContact> = pair.second
                        override fun setValue(newValue: List<PeerContact>): List<PeerContact> {
                            put(key, newValue)
                            return pair.second
                        }
                    }
                }.toMutableSet()
            }
    }

    data class DhtPeer(
        val nodeId: ByteArray,
        val address: InetSocketAddress,
        var lastSeen: Long = System.currentTimeMillis(),
        var rttMs: Long = Long.MAX_VALUE
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DhtPeer) return false
            return address == other.address || (nodeId.size == 20 && other.nodeId.size == 20 && nodeId.contentEquals(other.nodeId))
        }

        override fun hashCode(): Int = address.hashCode()
    }

    data class MutableItem(
        val v: ByteArray,
        val seq: Long,
        val k: ByteArray,
        val sig: ByteArray,
        val salt: ByteArray?,
        val token: ByteArray?,
        val responder: InetSocketAddress? = null,
        val nodesQueried: Int = 0,
        val nodesResponded: Int = 0,
        val lookupHops: Int = 0
    )

    class KrpcErrorException(val code: Int, override val message: String) : Exception("[$code] $message")

    sealed class QueryResult {
        data class Success(val response: KrpcMessage.Response) : QueryResult()
        data class Error(val code: Int, val message: String) : QueryResult()
        data class Failure(val reason: String) : QueryResult()
    }

    class LocalMutableStore(private val maxCapacity: Int = MAX_LOCAL_STORE_ENTRIES) : MutableMap<String, MutableItem> {
        private val lock = Any()
        private val storage = object : LinkedHashMap<String, MutableItem>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MutableItem>?): Boolean {
                return size > maxCapacity
            }
        }

        override val size: Int get() = synchronized(lock) { storage.size }
        override fun isEmpty(): Boolean = synchronized(lock) { storage.isEmpty() }
        override fun containsKey(key: String): Boolean = synchronized(lock) { storage.containsKey(key) }
        override fun containsValue(value: MutableItem): Boolean = synchronized(lock) { storage.containsValue(value) }
        override fun get(key: String): MutableItem? = synchronized(lock) { storage[key] }

        override fun put(key: String, value: MutableItem): MutableItem? {
            if (!isTestLoopbackMode && !isLocalTestbedActive()) return null
            if (value.v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) return null
            return synchronized(lock) { storage.put(key, value) }
        }

        override fun remove(key: String): MutableItem? = synchronized(lock) { storage.remove(key) }

        override fun putAll(from: Map<out String, MutableItem>) {
            from.forEach { (k, v) -> put(k, v) }
        }

        override fun clear() = synchronized(lock) { storage.clear() }

        override val keys: MutableSet<String>
            get() = synchronized(lock) { storage.keys.toMutableSet() }

        override val values: MutableCollection<MutableItem>
            get() = synchronized(lock) { storage.values.toMutableList() }

        override val entries: MutableSet<MutableMap.MutableEntry<String, MutableItem>>
            get() = synchronized(lock) { storage.entries.toMutableSet() }
    }

    private val currentNodeId = AtomicReference(
        if (myNodeId.size == 20) myNodeId.copyOf() else CryptoUtils.secureRandomBytes(20)
    )
    override val myNodeId: ByteArray
        get() = currentNodeId.get().copyOf()

    private val nodeIdRotationLock = Any()
    private val lastNodeIdRotationMs = AtomicLong(System.currentTimeMillis())
    private val _nodeIdRotationCount = AtomicLong(0L)
    private val lastNetworkSignature = AtomicReference<String?>(null)
    private val lastTorCircuitSignature = AtomicReference<String?>(null)
    private var nodeIdRotationJob: Job? = null

    @Volatile
    var onNodeIdRotated: ((newNodeId: ByteArray, reason: String) -> Unit)? = null

    fun getNodeIdRotationCount(): Long = _nodeIdRotationCount.get()

    fun rotateNodeId(reason: String = "manual"): ByteArray {
        val nextId = synchronized(nodeIdRotationLock) {
            val prev = currentNodeId.get()
            var candidate = CryptoUtils.secureRandomBytes(20)
            while (candidate.contentEquals(prev)) {
                candidate = CryptoUtils.secureRandomBytes(20)
            }
            currentNodeId.set(candidate)
            lastNodeIdRotationMs.set(System.currentTimeMillis())
            _nodeIdRotationCount.incrementAndGet()
            candidate.copyOf()
        }
        onNodeIdRotated?.invoke(nextId.copyOf(), reason)
        return nextId
    }

    fun maybeRotatePeriodicNodeId(nowMs: Long = System.currentTimeMillis()): Boolean {
        val interval = nodeIdRotationIntervalMs
        if (interval <= 0L) return false
        if (nowMs - lastNodeIdRotationMs.get() < interval) return false
        synchronized(nodeIdRotationLock) {
            if (nowMs - lastNodeIdRotationMs.get() < interval) return false
            val prev = currentNodeId.get()
            var candidate = CryptoUtils.secureRandomBytes(20)
            while (candidate.contentEquals(prev)) {
                candidate = CryptoUtils.secureRandomBytes(20)
            }
            currentNodeId.set(candidate)
            lastNodeIdRotationMs.set(nowMs)
            _nodeIdRotationCount.incrementAndGet()
            onNodeIdRotated?.invoke(candidate.copyOf(), "periodic_15m")
            return true
        }
    }

    fun onNetworkInterfaceChanged(interfaceSignature: String? = null): Boolean {
        val shouldRotate = if (interfaceSignature == null) {
            lastNetworkSignature.set(null)
            true
        } else {
            val prev = lastNetworkSignature.getAndSet(interfaceSignature)
            prev != interfaceSignature
        }
        if (shouldRotate) {
            rotateNodeId("network_interface:${interfaceSignature ?: "unspecified"}")
        }
        return shouldRotate
    }

    fun onNetworkInterfaceLost() {
        lastNetworkSignature.set("__LOST__")
    }

    fun onTorCircuitChanged(circuitSignature: String? = null): Boolean {
        val shouldRotate = if (circuitSignature == null) {
            lastTorCircuitSignature.set(null)
            true
        } else {
            val prev = lastTorCircuitSignature.getAndSet(circuitSignature)
            prev != circuitSignature
        }
        if (shouldRotate) {
            rotateNodeId("tor_circuit:${circuitSignature ?: "unspecified"}")
        }
        return shouldRotate
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private fun logInfo(tag: String, msg: String) {
        println("[$tag] $msg")
        try {
            android.util.Log.i(tag, msg)
        } catch (_: Throwable) {
            // Ignored in non-Android unit test environments
        }
    }

    @Volatile
    override var replicationK: Int = DEFAULT_K

    override fun setAdaptiveK(isMobileOrCgnat: Boolean) {
        replicationK = if (isMobileOrCgnat) CGNAT_LTE_K else DEFAULT_K
    }

    val transport: KrpcUdpTransport = KrpcUdpTransport(
        port = port,
        scope = scope,
        myNodeIdProvider = { myNodeId },
        maybeRotateNodeId = { maybeRotatePeriodicNodeId() },
        onTorCircuitChanged = { sig -> onTorCircuitChanged(sig) },
        onTorUnblockedBootstrap = {
            if (autoBootstrap) {
                scope.launch { bootstrap() }
            }
        },
        onPeerResponded = { addr, rtt, responderId -> routing.recordNodeSuccess(addr, rtt, responderId) },
        onQueryError = { errStr -> bep44Storage.lastDhtError.set(errStr) },
        onIncomingKrpcMessage = { msg, sender -> handleDispatchedKrpcMessage(msg, sender) }
    )

    val routing: KademliaRoutingTable = KademliaRoutingTable(
        nodeCacheDao = nodeCacheDao,
        autoBootstrap = autoBootstrap,
        scope = scope,
        transport = transport,
        myNodeIdProvider = { myNodeId },
        replicationKProvider = { replicationK },
        sendQueryProvider = { addr, q, timeout -> sendQuery(addr, q, timeout) },
        preWarmTargetProvider = { target -> preWarmTarget(target) },
        logInfo = { tag, msg -> logInfo(tag, msg) }
    )

    val bep44Storage: Bep44MutableStorage = Bep44MutableStorage(
        autoBootstrap = autoBootstrap,
        scope = scope,
        transport = transport,
        routing = routing,
        myNodeIdProvider = { myNodeId },
        replicationKProvider = { replicationK },
        sendQueryProvider = { addr, q, timeout -> sendQuery(addr, q, timeout) },
        sendQueryWithResultProvider = { addr, q, timeout -> sendQueryWithResult(addr, q, timeout) },
        preWarmTargetProvider = { target -> preWarmTarget(target) },
        putMutableProvider = { target, v, seq, salt, sk, skipLocal ->
            putMutable(target, v, seq, salt, sk, skipLocal)
        },
        logInfo = { tag, msg -> logInfo(tag, msg) }
    )

    private fun handleDispatchedKrpcMessage(msg: KrpcMessage, sender: InetSocketAddress) {
        val txKey = CryptoUtils.toHex(msg.transactionId)
        when (msg) {
            is KrpcMessage.Response -> {
                val responderId = msg.responseData["id"] as? ByteArray
                if (responderId != null && responderId.size == 20) {
                    if (!isLocalTestbedActive() || isLoopbackOrLocal(sender)) {
                        routing.addPeer(responderId, sender)
                    }
                }
                val nodesBytes = msg.responseData["nodes"] as? ByteArray
                if (nodesBytes != null) {
                    routing.parseCompactNodes(nodesBytes)
                }
                transport.completePendingResponse(txKey, msg)
            }
            is KrpcMessage.Error -> {
                bep44Storage.lastDhtError.set("[${msg.code}] ${msg.message}")
                transport.failPendingError(txKey, msg.code, msg.message)
            }
            is KrpcMessage.Query -> {
                bep44Storage.handleIncomingQuery(msg, sender)
            }
        }
    }

    val localPort: Int get() = transport.localPort
    override val totalGetCalls: Long get() = bep44Storage.totalGetCalls
    override val totalPutCalls: Long get() = bep44Storage.totalPutCalls
    override val totalBytesSent: Long get() = transport.totalBytesSent
    override val totalBytesReceived: Long get() = transport.totalBytesReceived
    override val lastOperationMetrics: DhtOpMetrics get() = bep44Storage.lastOperationMetrics.get()
    override val torTransportMode: TorTransportMode get() = transport.torTransportMode
    override val torDiagnosticMessage: String? get() = transport.torDiagnosticMessage
    override val isTorRoutingActive: Boolean get() = transport.isTorRoutingActive

    val localMutableStore: LocalMutableStore get() = bep44Storage.localMutableStore
    val storage: MutableMap<String, MutableItem> get() = bep44Storage.localMutableStore
    val remoteStoredPeers: ConcurrentHashMap<String, CopyOnWriteArrayList<InetSocketAddress>> get() = bep44Storage.remoteStoredPeers
    val targetRouteCache: TargetRouteCache get() = routing.targetRouteCache
    val bootstrapRouterIps: MutableSet<String> get() = routing.bootstrapRouterIps

    internal fun generateLocalWriteToken(sender: InetSocketAddress): ByteArray =
        bep44Storage.generateLocalWriteToken(sender)

    internal fun verifyLocalWriteToken(sender: InetSocketAddress, token: ByteArray?): Boolean =
        bep44Storage.verifyLocalWriteToken(sender, token)

    fun isBootstrapRouter(address: InetSocketAddress): Boolean = routing.isBootstrapRouter(address)

    override fun setTorProxy(config: TorProxyConfig?) = transport.setTorProxy(config)

    fun initSocket(): DatagramSocket = transport.initSocket()

    override fun start() {
        if (!transport.markStarted()) return
        transport.initSocket()

        scope.launch {
            loadCachedNodesFromDb()
            transport.listenLoop()
        }

        if (nodeIdRotationIntervalMs > 0L) {
            nodeIdRotationJob?.cancel()
            nodeIdRotationJob = scope.launch {
                while (transport.isRunning && isActive) {
                    delay(nodeIdRotationIntervalMs)
                    if (transport.isRunning && isActive) {
                        maybeRotatePeriodicNodeId()
                    }
                }
            }
        }

        if (autoBootstrap) {
            scope.launch {
                bootstrap()
            }
        }
    }

    override fun stop() {
        nodeIdRotationJob?.cancel()
        nodeIdRotationJob = null
        transport.stop()
        routing.clear()
        scope.cancel()
    }

    override fun getActivePeerCount(): Int = routing.getActivePeerCount()

    fun getCachedFastestNodes(): List<DhtPeer> = routing.getCachedFastestNodes()

    suspend fun loadCachedNodesFromDb() = routing.loadCachedNodesFromDb()

    fun recordNodeSuccess(
        address: InetSocketAddress,
        rttMs: Long,
        nodeId: ByteArray? = null
    ) = routing.recordNodeSuccess(address, rttMs, nodeId)

    internal fun isValidDiscoveredPeer(
        nodeId: ByteArray,
        address: InetSocketAddress,
        isLocalMode: Boolean = isLocalTestbedActive()
    ): Boolean = routing.isValidDiscoveredPeer(nodeId, address, isLocalMode)

    internal fun isValidDhtToken(token: ByteArray?): Boolean = bep44Storage.isValidDhtToken(token)

    fun addPeer(nodeId: ByteArray, address: InetSocketAddress) = routing.addPeer(nodeId, address)

    fun parseCompactNodesList(bytes: ByteArray): List<DhtPeer> = routing.parseCompactNodesList(bytes)

    fun serializeCompactNodes(nodes: List<DhtPeer>): ByteArray = routing.serializeCompactNodes(nodes)

    fun getLocalPeers(): List<DhtPeer> = routing.getLocalPeers()

    suspend fun resolveBootstrapNodes(hosts: List<Pair<String, Int>> = BOOTSTRAP_HOSTS): List<InetSocketAddress> =
        routing.resolveBootstrapNodes(hosts)

    fun reconfigureCustomBootstrap(endpoints: List<Pair<String, Int>>) = routing.reconfigureCustomBootstrap(endpoints)

    override suspend fun rebootstrap(force: Boolean): Boolean = routing.rebootstrap(force)

    suspend fun bootstrap() = routing.bootstrap()

    suspend fun sendQueryWithResult(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): QueryResult = transport.sendQueryWithResult(targetAddress, query, timeoutMs)

    open suspend fun sendQuery(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): KrpcMessage.Response? {
        val res = sendQueryWithResult(targetAddress, query, timeoutMs)
        return (res as? QueryResult.Success)?.response
    }

    fun findClosestNodes(target: ByteArray, count: Int = K): List<DhtPeer> = routing.findClosestNodes(target, count)

    internal suspend fun iterativeFindClosestNodes(target: ByteArray, k: Int = replicationK): List<DhtPeer> =
        routing.iterativeFindClosestNodes(target, k)

    override suspend fun preWarmTarget(target: ByteArray): List<PeerContact> = routing.preWarmTarget(target)

    override fun preWarmTargetAsync(target: ByteArray): Job = routing.preWarmTargetAsync(target)

    override suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
    ): MutableItem? = bep44Storage.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)

    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = bep44Storage.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)

    override suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        sk: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = bep44Storage.putMutable(target, v, seq, salt, sk, skipLocalStore)

    override suspend fun sendCoverTrafficDummy(): ByteArray? = bep44Storage.sendCoverTrafficDummy()

    override suspend fun sendKeepalivePing(): Boolean = routing.sendKeepalivePing()
}
