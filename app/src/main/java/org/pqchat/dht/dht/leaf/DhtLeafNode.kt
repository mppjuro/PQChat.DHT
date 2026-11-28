package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.*
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.krpc.KrpcMessage
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import org.pqchat.dht.network.tor.Socks5Client
import org.pqchat.dht.network.tor.Socks5CommandNotSupportedException
import org.pqchat.dht.network.tor.TorTcpTunnelClient

typealias PeerContact = DhtLeafNode.DhtPeer

/**
 * Client-Only / Read-Only BitTorrent Mainline DHT Node (BEP 43 / BEP 44).
 *
 * Characteristics:
 * - Does NOT route external traffic.
 * - Does NOT hoard third-party data in RAM.
 * - Stores & retrieves 1000-byte encrypted messages via BEP 44 mutable items.
 */
open class DhtLeafNode(
    myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20),
    private val port: Int = 0, // 0 means ephemeral port
    private val nodeCacheDao: org.pqchat.dht.data.db.DhtNodeCacheDao? = null,
    val autoBootstrap: Boolean = true,
    private val nodeIdRotationIntervalMs: Long = DEFAULT_NODE_ID_ROTATION_INTERVAL_MS
) : DhtClient {
    companion object {
        const val TAG = "PQChat"
        const val DEFAULT_DHT_PORT = 49160
        const val MAX_CACHED_NODES = 40
        const val MAX_LOCAL_STORE_ENTRIES = 256
        const val MIN_HEALTHY_ROUTING_TABLE_SIZE = 16
        const val DEFAULT_K = 8 // Default replication / closest nodes factor
        const val CGNAT_LTE_K = 16 // Adaptive replication factor under LTE / Restrictive NAT / CGNAT
        const val K = DEFAULT_K
        const val TIMEOUT_MS = 3000L
        const val FAST_GET_TIMEOUT_MS = 600L
        const val LIVE_GET_TIMEOUT_MS = 2000L
        const val BOOTSTRAP_TIMEOUT_MS = 2500L

        internal fun resolveEffectiveGetQueryTimeoutMs(requestedTimeoutMs: Long, isLiveNetwork: Boolean): Long =
            if (isLiveNetwork) maxOf(requestedTimeoutMs, LIVE_GET_TIMEOUT_MS) else requestedTimeoutMs

        internal fun resolveFastTerminationEmptyQuorum(isLiveNetwork: Boolean): Int =
            if (isLiveNetwork) 8 else 3
        const val DEFAULT_NODE_ID_ROTATION_INTERVAL_MS = 15 * 60 * 1000L // 15 minutes

        /**
         * Global in-process cache of active, responsive DHT peers across node instances and test runs.
         * Prevents cold bootstrap failure and rate-limiting on CI runners (e.g. Azure).
         */
        val sharedCacheLock = Any()
        val sharedLivePeerCache = java.util.concurrent.CopyOnWriteArrayList<DhtPeer>()

        /**
         * Test-safe loopback mode flag.
         * When enabled (e.g. during single-device instrumented UI or smoke tests without a live DHT network),
         * all BEP 44 putMutable / getMutable operations succeed immediately in-memory via localMutableStore
         * without sending UDP queries to external bootstrap nodes or timing out.
         */
        @Volatile
        var isTestLoopbackMode: Boolean = false

        /**
         * Strict E2E Fast Mode flag to eliminate non-essential background DHT traffic
         * (decoys, slow pre-warming, cover dummy writes) competing for UDP sockets.
         */
        @Volatile
        var isFastTestMode: Boolean = false

        /**
         * Testbed mode flag (isolated local DHT cluster, no public internet nodes).
         */
        @Volatile
        var isLocalTestbedMode: Boolean = false

        /**
         * Additional custom bootstrap endpoints (e.g. local testbed / emulator cluster).
         */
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

        /**
         * Extracts the IPv4 /24 (or IPv6 /48) subnet prefix for an address.
         */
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

        /**
         * Checks if an address is loopback or local testing network.
         */
        fun isLoopbackOrLocal(address: InetSocketAddress): Boolean {
            val inet = address.address
            if (inet != null) {
                return inet.isLoopbackAddress || inet.isSiteLocalAddress
            }
            val host = address.hostString
            return host == "127.0.0.1" || host == "localhost" || host.startsWith("192.168.") || host.startsWith("10.")
        }

        /**
         * Diversifies candidate peers by /24 IPv4 (or /48 IPv6) subnet bucketing.
         * Strictly enforces a ceiling of [maxPerSubnet] nodes per subnet without backfilling
         * rejected excess peers, preventing Sybil/Eclipse attackers from monopolizing
         * the routing table or K-replica list even when candidate diversity is low.
         */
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

    /**
     * LRU-bounded route cache holding the 8 closest nodes to a DHT target hash.
     * Keys are matched by byte content (via hex string) to guarantee seamless ByteArray lookups.
     */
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
            return address == other.address || (nodeId.size == 20 && other.nodeId.size == 20 && nodeId.contentEquals(
                other.nodeId
            ))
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

    private val currentNodeId = java.util.concurrent.atomic.AtomicReference(
        if (myNodeId.size == 20) myNodeId.copyOf() else CryptoUtils.secureRandomBytes(20)
    )
    override val myNodeId: ByteArray
        get() = currentNodeId.get().copyOf()

    private val nodeIdRotationLock = Any()
    private val lastNodeIdRotationMs = java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis())
    private val _nodeIdRotationCount = java.util.concurrent.atomic.AtomicLong(0L)
    private val lastNetworkSignature = java.util.concurrent.atomic.AtomicReference<String?>(null)
    private val lastTorCircuitSignature = java.util.concurrent.atomic.AtomicReference<String?>(null)
    private var nodeIdRotationJob: Job? = null

    @Volatile
    var onNodeIdRotated: ((newNodeId: ByteArray, reason: String) -> Unit)? = null

    fun getNodeIdRotationCount(): Long = _nodeIdRotationCount.get()

    /**
     * Rotates the ephemeral 20-byte DHT Node ID immediately.
     * Safe in leaf-only (ro=1) mode because peers do not store our Node ID in routing tables.
     */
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

    /**
     * Rotates the ephemeral Node ID if at least [nodeIdRotationIntervalMs] has elapsed
     * since the previous rotation (e.g., 15-minute periodic rotation or Doze wakeup).
     */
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

    /**
     * Notifies the leaf node that the active network interface/transport changed
     * (e.g., Wi-Fi <-> LTE <-> VPN). Rotates [myNodeId] so the device cannot be tracked across networks.
     */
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

    /**
     * Marks the current network interface as lost so the next connection always receives a fresh Node ID.
     */
    fun onNetworkInterfaceLost() {
        lastNetworkSignature.set("__LOST__")
    }

    /**
     * Notifies the leaf node that the active Tor circuit or proxy transport changed.
     * Rotates [myNodeId] so exit nodes and DHT peers cannot correlate circuits.
     */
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

    @Volatile
    var localPort: Int = port
        private set

    @Volatile
    private var socket: DatagramSocket? = null
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var bootstrapJob: Job? = null
    private val pendingTransactions = ConcurrentHashMap<String, CompletableDeferred<KrpcMessage.Response>>()
    private val routingTable = CopyOnWriteArrayList<DhtPeer>()
    private fun logInfo(tag: String, msg: String) {
        println("[$tag] $msg")
        try {
            android.util.Log.i(tag, msg)
        } catch (_: Throwable) {
            // Ignored in non-Android unit test environments
        }
    }

    private val fastestNodesMap = java.util.concurrent.ConcurrentHashMap<InetSocketAddress, DhtPeer>()
    private val _totalGetCalls = java.util.concurrent.atomic.AtomicLong(0L)
    override val totalGetCalls: Long get() = _totalGetCalls.get()

    private val _totalPutCalls = java.util.concurrent.atomic.AtomicLong(0L)
    override val totalPutCalls: Long get() = _totalPutCalls.get()

    private val _totalBytesSent = java.util.concurrent.atomic.AtomicLong(0L)
    override val totalBytesSent: Long get() = _totalBytesSent.get()

    private val _totalBytesReceived = java.util.concurrent.atomic.AtomicLong(0L)
    override val totalBytesReceived: Long get() = _totalBytesReceived.get()

    class KrpcErrorException(val code: Int, override val message: String) : Exception("[$code] $message")

    sealed class QueryResult {
        data class Success(val response: KrpcMessage.Response) : QueryResult()
        data class Error(val code: Int, val message: String) : QueryResult()
        data class Failure(val reason: String) : QueryResult()
    }

    private val _lastDhtError = java.util.concurrent.atomic.AtomicReference<String?>(null)

    private val _lastOperationMetrics = java.util.concurrent.atomic.AtomicReference(DhtOpMetrics())
    override val lastOperationMetrics: DhtOpMetrics get() = _lastOperationMetrics.get()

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

    private val localWriteTokenSecret = CryptoUtils.secureRandomBytes(32)

    internal fun generateLocalWriteToken(sender: InetSocketAddress): ByteArray {
        val senderIpBytes = sender.address?.address ?: sender.hostString.toByteArray(StandardCharsets.UTF_8)
        return CryptoUtils.hmacSha256(localWriteTokenSecret, senderIpBytes).copyOf(8)
    }

    internal fun verifyLocalWriteToken(sender: InetSocketAddress, token: ByteArray?): Boolean {
        if (!isValidDhtToken(token)) return false
        return CryptoUtils.constantTimeEquals(token!!, generateLocalWriteToken(sender))
    }

    val localMutableStore = LocalMutableStore(MAX_LOCAL_STORE_ENTRIES)
    val storage: MutableMap<String, MutableItem> get() = localMutableStore
    val remoteStoredPeers = ConcurrentHashMap<String, CopyOnWriteArrayList<InetSocketAddress>>()
    val targetRouteCache = TargetRouteCache()

    @Volatile
    override var replicationK: Int = DEFAULT_K

    override fun setAdaptiveK(isMobileOrCgnat: Boolean) {
        replicationK = if (isMobileOrCgnat) CGNAT_LTE_K else DEFAULT_K
    }

    val bootstrapRouterIps = ConcurrentHashMap.newKeySet<String>()

    fun isBootstrapRouter(address: InetSocketAddress): Boolean {
        if (BOOTSTRAP_HOSTS.any { it.first.equals(address.hostString, ignoreCase = true) }) return true
        val ip = address.address?.hostAddress ?: return false
        return bootstrapRouterIps.contains(ip)
    }

    @Volatile
    private var torProxyConfig: TorProxyConfig? = null

    @Volatile
    private var torUdpAssociation: Socks5Client.Socks5UdpAssociation? = null

    @Volatile
    private var torTcpTunnelClient: TorTcpTunnelClient? = null

    @Volatile
    final override var torTransportMode: TorTransportMode = TorTransportMode.DIRECT_UDP
        private set

    @Volatile
    final override var torDiagnosticMessage: String? = null
        private set

    private var torListenerJob: Job? = null

    override val isTorRoutingActive: Boolean
        get() = torProxyConfig?.enabled == true &&
                ((torTransportMode == TorTransportMode.SOCKS5_UDP && torUdpAssociation?.isClosed == false) ||
                 torTransportMode == TorTransportMode.SOCKS5_TCP)

    @Synchronized
    override fun setTorProxy(config: TorProxyConfig?) {
        val previousConfig = torProxyConfig
        val previousMode = torTransportMode
        torProxyConfig = config
        torListenerJob?.cancel()
        torListenerJob = null
        try {
            torUdpAssociation?.close()
        } catch (_: Exception) {
        }
        torUdpAssociation = null
        torTcpTunnelClient = null

        if (config?.enabled == true) {
            val wasBlocked = torTransportMode == TorTransportMode.BLOCKED_ERROR
            if (config.socksPort <= 0) {
                torTransportMode = TorTransportMode.BLOCKED_ERROR
                torDiagnosticMessage = "Tor is enabled in settings, waiting for SOCKS5 tunnel establishment (port ${config.socksPort}). Fail-Closed active."
                println("[PQChat] DhtLeafNode: $torDiagnosticMessage")
                if (previousConfig?.enabled != true || previousMode != TorTransportMode.BLOCKED_ERROR) {
                    onTorCircuitChanged("tor_blocked_${config.socksHost}:${config.socksPort}")
                }
                return
            }
            val client = Socks5Client(
                proxyHost = config.socksHost,
                proxyPort = config.socksPort,
                connectTimeoutMs = config.timeoutMs,
                readTimeoutMs = config.timeoutMs
            )
            try {
                val assoc = client.createUdpAssociation()
                torUdpAssociation = assoc
                torTransportMode = TorTransportMode.SOCKS5_UDP
                startTorRelayListener(assoc)
                torDiagnosticMessage = "Tor SOCKS5 UDP ASSOCIATE active (${config.socksHost}:${config.socksPort})"
                println("[PQChat] DhtLeafNode: $torDiagnosticMessage")
            } catch (e: Socks5CommandNotSupportedException) {
                // Standard Tor daemon: UDP ASSOCIATE is rejected (CMD 0x03 not supported)
                // Switch to length-prefixed KRPC over streaming TCP SOCKS5 sockets!
                torUdpAssociation = null
                torTcpTunnelClient = TorTcpTunnelClient(client)
                torTransportMode = TorTransportMode.SOCKS5_TCP
                torDiagnosticMessage = "Standard Tor daemon: UDP ASSOCIATE not supported (code 0x%02X). Active TCP SOCKS5 tunnel (length-prefixed KRPC).".format(e.replyCode)
                println("[PQChat] DhtLeafNode: $torDiagnosticMessage")
            } catch (e: Exception) {
                torUdpAssociation = null
                torTransportMode = TorTransportMode.BLOCKED_ERROR
                torDiagnosticMessage = "Error connecting to Tor SOCKS5 proxy (${config.socksHost}:${config.socksPort}): ${e.message}. Fail-Closed active."
                println("[PQChat] DhtLeafNode: $torDiagnosticMessage")
            }

            if (previousConfig != config || previousMode != torTransportMode || wasBlocked) {
                onTorCircuitChanged("tor:${config.socksHost}:${config.socksPort}:$torTransportMode")
            }

            if (wasBlocked && isTorRoutingActive && autoBootstrap && isRunning) {
                scope.launch {
                    bootstrap()
                }
            }
        } else {
            torTransportMode = TorTransportMode.DIRECT_UDP
            torDiagnosticMessage = null
            if (previousConfig?.enabled == true || previousMode != TorTransportMode.DIRECT_UDP) {
                onTorCircuitChanged("direct_udp")
            }
            println("[PQChat] DhtLeafNode: Tor routing disabled, returned to direct UDP transport")
        }
    }

    private fun startTorRelayListener(assoc: org.pqchat.dht.network.tor.Socks5Client.Socks5UdpAssociation) {
        torListenerJob = scope.launch(Dispatchers.IO) {
            val buffer = ByteArray(4096)
            while (isRunning && !assoc.isClosed && isTorRoutingActive) {
                try {
                    val packet = assoc.receive(buffer) ?: continue
                    _totalBytesReceived.addAndGet(packet.data.size.toLong())
                    handleIncomingPacket(packet.data, packet.sender)
                } catch (e: Exception) {
                    if (!isRunning || assoc.isClosed) break
                }
            }
        }
    }

    @Volatile
    private var isRunning = false

    @Synchronized
    fun initSocket(): DatagramSocket {
        val existing = socket
        if (existing != null && !existing.isClosed && existing.isBound) {
            return existing
        }
        val s = try {
            if (localPort > 0) {
                DatagramSocket(localPort).apply {
                    reuseAddress = true
                    try {
                        receiveBufferSize = 1024 * 1024
                        sendBufferSize = 1024 * 1024
                    } catch (_: Exception) {}
                }
            } else {
                DatagramSocket(0).apply {
                    reuseAddress = true
                    try {
                        receiveBufferSize = 1024 * 1024
                        sendBufferSize = 1024 * 1024
                    } catch (_: Exception) {}
                }
            }
        } catch (e: Exception) {
            println("[PQChat] initSocket bind error for port $localPort: $e, falling back to random free system port")
            DatagramSocket(0).apply {
                reuseAddress = true
                try {
                    receiveBufferSize = 1024 * 1024
                    sendBufferSize = 1024 * 1024
                } catch (_: Exception) {}
            }
        }
        localPort = s.localPort
        socket = s
        return s
    }

    override fun start() {
        if (isRunning) return
        isRunning = true
        initSocket()

        scope.launch {
            loadCachedNodesFromDb()
            listenLoop()
        }

        if (nodeIdRotationIntervalMs > 0L) {
            nodeIdRotationJob?.cancel()
            nodeIdRotationJob = scope.launch {
                while (isRunning && isActive) {
                    delay(nodeIdRotationIntervalMs)
                    if (isRunning && isActive) {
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
        isRunning = false
        nodeIdRotationJob?.cancel()
        nodeIdRotationJob = null
        torListenerJob?.cancel()
        torListenerJob = null
        try {
            torUdpAssociation?.close()
        } catch (_: Exception) {
        }
        torUdpAssociation = null
        torTcpTunnelClient = null
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        socket = null
        scope.cancel()
        pendingTransactions.clear()
        routingTable.clear()
        fastestNodesMap.clear()
    }

    override fun getActivePeerCount(): Int = if (isTestLoopbackMode) routingTable.size.coerceAtLeast(8) else routingTable.size

    fun getCachedFastestNodes(): List<DhtPeer> {
        val list = fastestNodesMap.values.sortedBy { it.rttMs }.take(MAX_CACHED_NODES)
        return if (isLocalTestbedActive()) {
            list.filter { isLoopbackOrLocal(it.address) }
        } else {
            list
        }
    }

    suspend fun loadCachedNodesFromDb() = withContext(Dispatchers.IO) {
        if (isLocalTestbedActive()) return@withContext
        val dao = nodeCacheDao ?: return@withContext
        try {
            val cachedEntities = dao.getFastestNodes(MAX_CACHED_NODES)
            for (entity in cachedEntities) {
                val ip = try {
                    InetAddress.getByName(entity.ip)
                } catch (_: Exception) {
                    null
                } ?: continue
                val addr = InetSocketAddress(ip, entity.port)
                val nodeId = if (entity.nodeIdHex != null && entity.nodeIdHex.length == 40) {
                    CryptoUtils.fromHex(entity.nodeIdHex)
                } else {
                    CryptoUtils.secureRandomBytes(20)
                }
                val peer = DhtPeer(
                    nodeId = nodeId,
                    address = addr,
                    lastSeen = entity.lastSeen,
                    rttMs = entity.rttMs
                )
                recordNodeSuccessInternal(peer, persistToDb = false)
            }
            println("[PQChat] Loaded ${fastestNodesMap.size} fastest DHT nodes from persistent cache")
        } catch (_: Exception) {
        }
    }

    fun recordNodeSuccess(
        address: InetSocketAddress,
        rttMs: Long,
        nodeId: ByteArray? = null
    ) {
        if (isLocalTestbedActive() && !isLoopbackOrLocal(address)) {
            return
        }
        val nId = if (nodeId != null && nodeId.size == 20) nodeId else ByteArray(20)
        val peer = DhtPeer(
            nodeId = nId,
            address = address,
            lastSeen = System.currentTimeMillis(),
            rttMs = rttMs
        )
        recordNodeSuccessInternal(peer, persistToDb = true)
    }

    private fun recordNodeSuccessInternal(peer: DhtPeer, persistToDb: Boolean) {
        addPeer(peer.nodeId, peer.address)

        fastestNodesMap.compute(peer.address) { _, existing ->
            if (existing != null) {
                existing.lastSeen = peer.lastSeen
                existing.rttMs = if (existing.rttMs == Long.MAX_VALUE) peer.rttMs else (existing.rttMs + peer.rttMs) / 2
                if (peer.nodeId.any { it != 0.toByte() }) {
                    System.arraycopy(peer.nodeId, 0, existing.nodeId, 0, minOf(peer.nodeId.size, existing.nodeId.size))
                }
                existing
            } else {
                peer
            }
        }
        if (fastestNodesMap.size > MAX_CACHED_NODES * 2) {
            val toKeep = fastestNodesMap.values.sortedBy { it.rttMs }.take(MAX_CACHED_NODES).map { it.address }.toSet()
            fastestNodesMap.keys.retainAll(toKeep)
        }

        // Populate shared live peer cache for cross-node / cross-test reuse
        if (peer.nodeId.any { it != 0.toByte() } || peer.address.port > 0) {
            synchronized(sharedCacheLock) {
                val existing = sharedLivePeerCache.indexOfFirst { it.address == peer.address }
                if (existing >= 0) {
                    sharedLivePeerCache[existing] = peer
                } else {
                    if (sharedLivePeerCache.size >= 64) {
                        sharedLivePeerCache.removeAt(0)
                    }
                    sharedLivePeerCache.add(peer)
                }
            }
        }

        if (persistToDb && nodeCacheDao != null) {
            val hostStr = peer.address.address?.hostAddress ?: peer.address.hostString
            val entity = org.pqchat.dht.data.db.DhtNodeCacheEntity(
                ip = hostStr,
                port = peer.address.port,
                lastSeen = peer.lastSeen,
                rttMs = peer.rttMs,
                nodeIdHex = if (peer.nodeId.any { it != 0.toByte() }) CryptoUtils.toHex(peer.nodeId) else null
            )
            scope.launch {
                try {
                    nodeCacheDao.upsertAndTrim(entity, MAX_CACHED_NODES)
                } catch (_: Exception) {
                }
            }
        }
    }

    internal fun isValidDiscoveredPeer(
        nodeId: ByteArray,
        address: InetSocketAddress,
        isLocalMode: Boolean = isLocalTestbedActive()
    ): Boolean {
        if (nodeId.size != 20) return false
        if (nodeId.all { it == 0.toByte() }) return false
        if (nodeId.contentEquals(myNodeId)) return false
        if (address.port !in 1..65535) return false
        val ip = address.address ?: return false
        if (ip !is java.net.Inet4Address) return false
        if (ip.isAnyLocalAddress || ip.isMulticastAddress || ip.isLinkLocalAddress) return false
        if (isLocalMode && !isLoopbackOrLocal(address)) return false
        return true
    }

    internal fun isValidDhtToken(token: ByteArray?): Boolean {
        return token != null && token.size in 1..64
    }

    private fun updateHighestVerifiedSeq(
        resp: KrpcMessage.Response,
        target: ByteArray,
        salt: ByteArray?,
        responderAddress: InetSocketAddress,
        highestNetworkSeq: java.util.concurrent.atomic.AtomicLong
    ) {
        val verified = parseAndVerifyGetResult(resp, target, salt, responderAddress) ?: return
        if (verified.seq >= 0L && verified.seq < Long.MAX_VALUE - 1024L) {
            highestNetworkSeq.updateAndGet { cur -> maxOf(cur, verified.seq) }
        }
    }

    private fun ingestDiscoveredNodes(
        nodesBytes: ByteArray,
        candidatePool: MutableMap<InetSocketAddress, DhtPeer>,
        isLocalMode: Boolean
    ) {
        val discovered = parseCompactNodesList(nodesBytes)
        discovered.forEach { node ->
            if ((!isLocalMode || isLoopbackOrLocal(node.address)) &&
                !isBootstrapRouter(node.address) &&
                node.nodeId.any { b -> b != 0.toByte() }
            ) {
                candidatePool.putIfAbsent(node.address, node)
            }
        }
    }

    fun addPeer(nodeId: ByteArray, address: InetSocketAddress) {
        if (!isValidDiscoveredPeer(nodeId, address)) {
            return
        }
        val peer = DhtPeer(nodeId, address)
        if (!isLoopbackOrLocal(address)) {
            val subnet = getSubnet24Prefix(address)
            val subnetCount = routingTable.count { !isLoopbackOrLocal(it.address) && getSubnet24Prefix(it.address) == subnet }
            if (subnetCount >= 4 && routingTable.none { it.address == address }) {
                return
            }
        }
        if (!routingTable.contains(peer)) {
            if (routingTable.size < 128) {
                routingTable.add(peer)
            }
        }
    }

    private suspend fun listenLoop() = withContext(Dispatchers.IO) {
        val buffer = ByteArray(2048)
        while (isRunning) {
            try {
                val packet = DatagramPacket(buffer, buffer.size)
                socket?.receive(packet) ?: break
                _totalBytesReceived.addAndGet(packet.length.toLong())
                val data = packet.data.copyOf(packet.length)
                handleIncomingPacket(data, packet.socketAddress as InetSocketAddress)
            } catch (e: Exception) {
                if (!isRunning) break
            }
        }
    }

    private fun handleIncomingPacket(data: ByteArray, sender: InetSocketAddress) {
        try {
            val msg = KrpcMessage.parse(data)
            val txKey = CryptoUtils.toHex(msg.transactionId)

            when (msg) {
                is KrpcMessage.Response -> {
                    // Update routing table if node ID is present
                    val responderId = msg.responseData["id"] as? ByteArray
                    if (responderId != null && responderId.size == 20) {
                        if (!isLocalTestbedActive() || isLoopbackOrLocal(sender)) {
                            addPeer(responderId, sender)
                        }
                    }

                    // Parse compact 'nodes' list if present in response
                    val nodesBytes = msg.responseData["nodes"] as? ByteArray
                    if (nodesBytes != null) {
                        parseCompactNodes(nodesBytes)
                    }

                    val deferred = pendingTransactions.remove(txKey)
                    deferred?.complete(msg)
                }

                is KrpcMessage.Error -> {
                    val deferred = pendingTransactions.remove(txKey)
                    val errStr = "[${msg.code}] ${msg.message}"
                    _lastDhtError.set(errStr)
                    deferred?.completeExceptionally(KrpcErrorException(msg.code, msg.message))
                }

                is KrpcMessage.Query -> {
                    if (!isTestLoopbackMode && (!isLocalTestbedActive() || !isLoopbackOrLocal(sender))) {
                        return
                    }
                    when (msg.method) {
                        "ping" -> {
                            val resp = KrpcMessage.createPingResponse(myNodeId, msg.transactionId)
                            val bencoded = resp.toBencoded()
                            sendKrpcResponse(bencoded, sender)
                        }

                        "find_node" -> {
                            val target = msg.arguments["target"] as? ByteArray
                            val closest = if (target != null && target.size == 20) {
                                findClosestNodes(target, count = 8)
                            } else {
                                routingTable.take(8)
                            }
                            val compactNodes = serializeCompactNodes(closest)
                            val resp = KrpcMessage.Response(
                                msg.transactionId,
                                mapOf("id" to myNodeId, "nodes" to compactNodes)
                            )
                            val bencoded = resp.toBencoded()
                            sendKrpcResponse(bencoded, sender)
                        }

                        "get" -> {
                            val target = msg.arguments["target"] as? ByteArray
                            if (target != null) {
                                val targetHex = CryptoUtils.toHex(target)
                                val item = localMutableStore[targetHex]
                                val token = generateLocalWriteToken(sender)
                                val respMap = mutableMapOf<String, Any>(
                                    "id" to myNodeId,
                                    "token" to token
                                )
                                if (item != null) {
                                    respMap["v"] = item.v
                                    respMap["k"] = item.k
                                    respMap["sig"] = item.sig
                                    respMap["seq"] = item.seq
                                    if (item.salt != null) respMap["salt"] = item.salt
                                } else {
                                    val closest = findClosestNodes(target, count = 8)
                                    val compactNodes = serializeCompactNodes(closest)
                                    if (compactNodes.isNotEmpty()) {
                                        respMap["nodes"] = compactNodes
                                    }
                                }
                                val resp = KrpcMessage.Response(msg.transactionId, respMap)
                                val bencoded = resp.toBencoded()
                                sendKrpcResponse(bencoded, sender)
                            }
                        }

                        "get_peers" -> {
                            val infoHash = msg.arguments["info_hash"] as? ByteArray
                            if (infoHash != null) {
                                val token = generateLocalWriteToken(sender)
                                val closest = findClosestNodes(infoHash, count = 8)
                                val compactNodes = serializeCompactNodes(closest)
                                val respMap = mutableMapOf<String, Any>(
                                    "id" to myNodeId,
                                    "token" to token
                                )
                                if (compactNodes.isNotEmpty()) {
                                    respMap["nodes"] = compactNodes
                                }
                                val resp = KrpcMessage.Response(msg.transactionId, respMap)
                                val bencoded = resp.toBencoded()
                                sendKrpcResponse(bencoded, sender)
                            }
                        }

                        "put" -> {
                            val token = msg.arguments["token"] as? ByteArray
                            if (!verifyLocalWriteToken(sender, token)) {
                                val err = KrpcMessage.Error(msg.transactionId, 203, "Invalid write token")
                                sendKrpcResponse(err.toBencoded(), sender)
                                return
                            }
                            val v = msg.arguments["v"] as? ByteArray
                            val k = msg.arguments["k"] as? ByteArray
                            val sig = msg.arguments["sig"] as? ByteArray
                            val seq = (msg.arguments["seq"] as? Long) ?: 0L
                            val salt = msg.arguments["salt"] as? ByteArray
                            if (v == null || v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                                val err = KrpcMessage.Error(msg.transactionId, 203, "Invalid BEP-44 value size")
                                sendKrpcResponse(err.toBencoded(), sender)
                                return
                            }
                            if (k != null && k.size == Ed25519Engine.PUBLIC_KEY_SIZE &&
                                sig != null && sig.size == Ed25519Engine.SIGNATURE_SIZE &&
                                seq >= 0L
                            ) {
                                val signData = Bencode.encodeBep44SignData(v, seq, salt)
                                if (Ed25519Engine.verify(k, signData, sig)) {
                                    val target =
                                        if (salt != null && salt.isNotEmpty()) CryptoUtils.sha1(k + salt) else CryptoUtils.sha1(
                                            k
                                        )
                                    val targetHex = CryptoUtils.toHex(target)
                                    val existing = localMutableStore[targetHex]
                                    if (existing == null || seq > existing.seq) {
                                        localMutableStore[targetHex] = MutableItem(v, seq, k, sig, salt, null, sender)
                                    }
                                    val resp = KrpcMessage.Response(msg.transactionId, mapOf("id" to myNodeId))
                                    val bencoded = resp.toBencoded()
                                    sendKrpcResponse(bencoded, sender)
                                }
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Malformed packet, safely ignore
        }
    }

    private fun sendKrpcResponse(bencoded: ByteArray, recipient: InetSocketAddress) {
        if (torProxyConfig?.enabled == true) {
            if (torTransportMode == TorTransportMode.SOCKS5_UDP) {
                torUdpAssociation?.send(bencoded, recipient)
                _totalBytesSent.addAndGet(bencoded.size.toLong())
            }
            // In SOCKS5_TCP or BLOCKED_ERROR, never leak responses over direct clearnet socket.
        } else {
            socket?.send(DatagramPacket(bencoded, bencoded.size, recipient))
            _totalBytesSent.addAndGet(bencoded.size.toLong())
        }
    }

    fun parseCompactNodesList(bytes: ByteArray): List<DhtPeer> {
        val count = bytes.size / 26
        val list = ArrayList<DhtPeer>(count)
        val isLocalMode = isLocalTestbedActive()
        val subnetCounts = HashMap<String, Int>()
        for (i in 0 until count) {
            val offset = i * 26
            val nodeId = bytes.copyOfRange(offset, offset + 20)
            val ipBytes = bytes.copyOfRange(offset + 20, offset + 24)
            val ip = InetAddress.getByAddress(ipBytes)
            val port = ((bytes[offset + 24].toInt() and 0xFF) shl 8) or (bytes[offset + 25].toInt() and 0xFF)
            val addr = InetSocketAddress(ip, port)
            if (!isValidDiscoveredPeer(nodeId, addr, isLocalMode)) {
                continue
            }
            if (!isLoopbackOrLocal(addr)) {
                val subnet = getSubnet24Prefix(addr)
                val current = subnetCounts[subnet] ?: 0
                if (current >= 2) {
                    continue
                }
                subnetCounts[subnet] = current + 1
            }
            addPeer(nodeId, addr)
            list.add(DhtPeer(nodeId, addr))
        }
        return list
    }

    private fun parseCompactNodes(bytes: ByteArray) {
        parseCompactNodesList(bytes)
    }

    fun serializeCompactNodes(nodes: List<DhtPeer>): ByteArray {
        val baos = java.io.ByteArrayOutputStream(nodes.size * 26)
        for (node in nodes) {
            val ip = node.address.address ?: continue
            if (ip !is java.net.Inet4Address) continue
            val id = if (node.nodeId.size == 20) node.nodeId else node.nodeId.copyOf(20)
            baos.write(id)
            baos.write(ip.address)
            val port = node.address.port
            baos.write((port ushr 8) and 0xFF)
            baos.write(port and 0xFF)
        }
        return baos.toByteArray()
    }

    fun getLocalPeers(): List<DhtPeer> {
        val baseEndpoints = if (isLocalTestbedActive()) {
            listOf(
                Pair("10.0.2.2", DEFAULT_DHT_PORT),
                Pair("10.0.2.2", 49161),
                Pair("10.0.2.2", 49162),
                Pair("127.0.0.1", DEFAULT_DHT_PORT),
                Pair("127.0.0.1", 49161),
                Pair("127.0.0.1", 49162),
                Pair("10.0.2.15", DEFAULT_DHT_PORT),
                Pair("10.0.2.16", DEFAULT_DHT_PORT),
                Pair("10.0.2.17", DEFAULT_DHT_PORT)
            )
        } else {
            listOf(
                Pair("127.0.0.1", DEFAULT_DHT_PORT)
            )
        }
        val localEndpoints = if (customBootstrapEndpoints.isNotEmpty()) {
            customBootstrapEndpoints
        } else {
            baseEndpoints
        }
        return localEndpoints.mapNotNull { (ipStr, p) ->
            try {
                val addr = InetAddress.getByName(ipStr)
                if (addr is java.net.Inet4Address) DhtPeer(ByteArray(20), InetSocketAddress(addr, p)) else null
            } catch (_: Exception) {
                null
            }
        }
    }

    suspend fun resolveBootstrapNodes(hosts: List<Pair<String, Int>> = BOOTSTRAP_HOSTS): List<InetSocketAddress> = withContext(Dispatchers.IO) {
        val list = mutableListOf<InetSocketAddress>()
        if (torProxyConfig?.enabled != true) {
            for (peer in getLocalPeers()) {
                list.add(peer.address)
            }
        }
        if (isLocalTestbedActive()) {
            return@withContext list
        }
        if (torProxyConfig?.enabled == true) {
            for ((host, port) in hosts) {
                // Prevent DNS leaks: pass unresolved domain to be resolved by Tor exit node
                list.add(InetSocketAddress.createUnresolved(host, port))
            }
        } else {
            val deferreds = hosts.map { (host, port) ->
                async {
                    try {
                        withTimeoutOrNull(2000L) {
                            val ips = InetAddress.getAllByName(host)
                            ips.filterIsInstance<java.net.Inet4Address>().map { ip ->
                                ip.hostAddress?.let { bootstrapRouterIps.add(it) }
                                InetSocketAddress(ip, port)
                            }
                        } ?: emptyList()
                    } catch (_: Exception) {
                        emptyList()
                    }
                }
            }
            list.addAll(deferreds.awaitAll().flatten())
        }
        list
    }

    fun reconfigureCustomBootstrap(endpoints: List<Pair<String, Int>>) {
        customBootstrapEndpoints = endpoints
        val isLocal = endpoints.isNotEmpty() && endpoints.all { (h, _) ->
            h == "10.0.2.2" || h == "127.0.0.1" || h == "localhost" || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("172.")
        }
        if (isLocal) {
            isLocalTestbedMode = true
        }
        routingTable.clear()
        fastestNodesMap.clear()
        targetRouteCache.clear()
        startBootstrapWithRetry()
    }

    private val isBootstrapping = java.util.concurrent.atomic.AtomicBoolean(false)
    private val lastBootstrapTime = java.util.concurrent.atomic.AtomicLong(0L)

    override suspend fun rebootstrap(force: Boolean): Boolean = withContext(Dispatchers.IO) {
        val isLocalMode = isLocalTestbedActive()
        if (isTestLoopbackMode || isLocalMode) return@withContext true
        val now = System.currentTimeMillis()
        if (!force && routingTable.size >= MIN_HEALTHY_ROUTING_TABLE_SIZE && (now - lastBootstrapTime.get()) < 20_000L) {
            return@withContext true
        }
        if (!isBootstrapping.compareAndSet(false, true)) {
            return@withContext false
        }
        try {
            logInfo(TAG, "[PQChat] rebootstrap triggered (force=$force, routingTableSize=${routingTable.size}, fastestNodes=${fastestNodesMap.size})")
            bootstrap()
            lastBootstrapTime.set(System.currentTimeMillis())
            routingTable.size >= MIN_HEALTHY_ROUTING_TABLE_SIZE
        } catch (_: Exception) {
            false
        } finally {
            isBootstrapping.set(false)
        }
    }

    /**
     * Emulator and mobile network interfaces can become routable shortly after the
     * process starts. Retry initial discovery so a transient ENETUNREACH does not
     * leave the leaf node permanently without peers.
     */
    private fun startBootstrapWithRetry() {
        bootstrapJob?.cancel()
        bootstrapJob = scope.launch {
            repeat(8) { attempt ->
                bootstrap()
                if (routingTable.size >= MIN_HEALTHY_ROUTING_TABLE_SIZE || !isActive) return@launch
                if (attempt < 7) delay(1200L)
            }
        }
    }

    suspend fun bootstrap() = withContext(Dispatchers.IO) {
        if (isTestLoopbackMode) return@withContext
        val isLocal = isLocalTestbedActive()
        val cached = (getCachedFastestNodes() + (if (!isLocal) sharedLivePeerCache.take(16) else emptyList()))
            .filter { !isLocal || isLoopbackOrLocal(it.address) }
            .distinctBy { it.address }
        val randomTarget = CryptoUtils.secureRandomBytes(20)

        // Probe local LAN / emulator subnet neighbors in parallel
        val localNodes = if (torProxyConfig?.enabled == true) emptyList() else getLocalPeers().map { it.address }
        val localJobs = localNodes.map { node ->
            launch {
                try {
                    val query = KrpcMessage.createFindNodeQuery(myNodeId, randomTarget)
                    sendQuery(node, query, if (isLocal) 500L else 1000L)
                } catch (_: Exception) {
                }
            }
        }

        val cachedJobs = if (cached.isNotEmpty()) {
            println("[PQChat] Bootstrapping from ${cached.size} cached DHT nodes...")
            cached.take(16).map { peer ->
                launch {
                    try {
                        val query = KrpcMessage.createFindNodeQuery(myNodeId, randomTarget)
                        sendQuery(peer.address, query, if (isLocal) 500L else TIMEOUT_MS)
                    } catch (_: Exception) {
                    }
                }
            }
        } else emptyList()

        // Fallback or augment with public bootstrap servers (ONLY if not in local testbed mode!)
        val bootstrapNodes = if (isLocal) emptyList() else resolveBootstrapNodes()
        val initialJobs = bootstrapNodes.map { bootstrapNode ->
            launch {
                try {
                    val query = KrpcMessage.createFindNodeQuery(myNodeId, randomTarget)
                    sendQuery(bootstrapNode, query, BOOTSTRAP_TIMEOUT_MS)
                } catch (_: Exception) {
                }
            }
        }

        // Wait for initial discover queries across local, cached, and public bootstrap nodes
        (localJobs + cachedJobs + initialJobs).joinAll()

        // Iteratively query first waves of discovered peers to populate routing table
        val queried = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        queried.addAll(bootstrapNodes)
        queried.addAll(localNodes)

        var rounds = 0
        while (routingTable.size < MIN_HEALTHY_ROUTING_TABLE_SIZE && rounds < 4) {
            rounds++
            val peersToQuery = routingTable.filter { it.address !in queried && !isBootstrapRouter(it.address) }.take(16)
            if (peersToQuery.isEmpty()) {
                if (!isLocal && bootstrapNodes.isNotEmpty() && rounds < 3) {
                    val secondTarget = CryptoUtils.secureRandomBytes(20)
                    val extraJobs = bootstrapNodes.map { node ->
                        launch {
                            try {
                                val query = KrpcMessage.createFindNodeQuery(myNodeId, secondTarget)
                                sendQuery(node, query, BOOTSTRAP_TIMEOUT_MS)
                            } catch (_: Exception) {}
                        }
                    }
                    extraJobs.joinAll()
                }
                break
            }
            peersToQuery.forEach { queried.add(it.address) }
            val waveJobs = peersToQuery.map { peer ->
                launch {
                    try {
                        val query = KrpcMessage.createFindNodeQuery(myNodeId, randomTarget)
                        sendQuery(peer.address, query, if (isLocal) 500L else TIMEOUT_MS)
                    } catch (_: Exception) {
                    }
                }
            }
            waveJobs.joinAll()
        }
    }

    suspend fun sendQueryWithResult(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): QueryResult = withContext(Dispatchers.IO) {
        maybeRotatePeriodicNodeId()
        val deferred = CompletableDeferred<KrpcMessage.Response>()
        val txKey = CryptoUtils.toHex(query.transactionId)
        pendingTransactions[txKey] = deferred

        val startTime = System.currentTimeMillis()
        try {
            val bytes = query.toBencoded()

            // FAIL-CLOSED PROTECTION: If Tor is enabled in settings, NEVER emit to clearnet UDP!
            if (torProxyConfig?.enabled == true) {
                when (torTransportMode) {
                    TorTransportMode.SOCKS5_UDP -> {
                        val assoc = torUdpAssociation
                        if (assoc == null || assoc.isClosed) {
                            println("[PQChat] DhtLeafNode: Tor UDP association unavailable. Dropping packet to prevent clearnet leak (Fail-Closed).")
                            return@withContext QueryResult.Failure("Tor UDP association unavailable")
                        }
                        assoc.send(bytes, targetAddress)
                        _totalBytesSent.addAndGet(bytes.size.toLong())
                    }
                    TorTransportMode.SOCKS5_TCP -> {
                        val tcpClient = torTcpTunnelClient
                        if (tcpClient == null) {
                            println("[PQChat] DhtLeafNode: Tor TCP tunnel client unavailable. Dropping packet to prevent clearnet leak (Fail-Closed).")
                            return@withContext QueryResult.Failure("Tor TCP tunnel client unavailable")
                        }
                        return@withContext try {
                            val respBytes = tcpClient.sendQuery(targetAddress, bytes, timeoutMs)
                            _totalBytesSent.addAndGet(bytes.size.toLong())
                            _totalBytesReceived.addAndGet(respBytes.size.toLong())
                            val parsed = KrpcMessage.parse(respBytes)
                            if (parsed is KrpcMessage.Response) {
                                val rtt = (System.currentTimeMillis() - startTime).coerceAtLeast(1L)
                                val responderId = parsed.responseData["id"] as? ByteArray
                                recordNodeSuccess(targetAddress, rtt, responderId)
                                QueryResult.Success(parsed)
                            } else if (parsed is KrpcMessage.Error) {
                                val errStr = "[${parsed.code}] ${parsed.message}"
                                _lastDhtError.set(errStr)
                                QueryResult.Error(parsed.code, parsed.message)
                            } else {
                                QueryResult.Failure("Unexpected KRPC message")
                            }
                        } catch (e: Exception) {
                            val errStr = e.message ?: e.javaClass.simpleName
                            _lastDhtError.set(errStr)
                            QueryResult.Failure(errStr)
                        }
                    }
                    else -> {
                        // TorTransportMode.BLOCKED_ERROR or any inactive state:
                        // FAIL-CLOSED! Strictly no raw UDP packet emission!
                        println("[PQChat] DhtLeafNode: Clearnet transmission blocked: Tor is enabled but routing mode is $torTransportMode (Fail-Closed).")
                        return@withContext QueryResult.Failure("Tor blocked")
                    }
                }
            } else {
                // Direct clearnet UDP socket (only when Tor is explicitly disabled in settings)
                val s = socket ?: return@withContext QueryResult.Failure("Socket null")
                if (s.isClosed) return@withContext QueryResult.Failure("Socket closed")
                val packet = DatagramPacket(bytes, bytes.size, targetAddress)
                s.send(packet)
                _totalBytesSent.addAndGet(bytes.size.toLong())
            }

            val effectiveTimeout = if (isTorRoutingActive) maxOf(timeoutMs, 4000L) else timeoutMs
            val resp = try {
                withTimeoutOrNull(effectiveTimeout) {
                    deferred.await()
                }
            } catch (e: KrpcErrorException) {
                val errStr = "[${e.code}] ${e.message}"
                _lastDhtError.set(errStr)
                return@withContext QueryResult.Error(e.code, e.message)
            } catch (e: Exception) {
                val errStr = e.message ?: e.javaClass.simpleName
                _lastDhtError.set(errStr)
                return@withContext QueryResult.Failure(errStr)
            }

            if (resp != null) {
                val rtt = (System.currentTimeMillis() - startTime).coerceAtLeast(1L)
                val responderId = resp.responseData["id"] as? ByteArray
                recordNodeSuccess(targetAddress, rtt, responderId)
                QueryResult.Success(resp)
            } else {
                QueryResult.Failure("Timeout (${effectiveTimeout}ms)")
            }
        } catch (e: Exception) {
            val errStr = e.message ?: e.javaClass.simpleName
            _lastDhtError.set(errStr)
            QueryResult.Failure(errStr)
        } finally {
            pendingTransactions.remove(txKey)
        }
    }

    open suspend fun sendQuery(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): KrpcMessage.Response? {
        val res = sendQueryWithResult(targetAddress, query, timeoutMs)
        return (res as? QueryResult.Success)?.response
    }

    fun findClosestNodes(target: ByteArray, count: Int = K): List<DhtPeer> {
        return routingTable.sortedWith { a, b ->
            val distA = xorDistance(a.nodeId, target)
            val distB = xorDistance(b.nodeId, target)
            compareBytes(distA, distB)
        }.take(count)
    }


    /**
     * Performs iterative Kademlia find_node lookup to discover the [k] closest swarm peers to [target].
     * Traverses the DHT across multiple hops, querying closest candidates in batches and updating
     * the candidate pool with returned compact node info until convergence or maximum hops reached.
     */
    internal suspend fun iterativeFindClosestNodes(target: ByteArray, k: Int = replicationK): List<DhtPeer> = withContext(Dispatchers.IO) {
        if (socket == null && torProxyConfig?.enabled != true) {
            return@withContext emptyList()
        }
        val targetHex = CryptoUtils.toHex(target)
        val isLocalMode = isLocalTestbedActive()
        val localPeers = getLocalPeers()
        val cachedRoute = targetRouteCache[target] ?: emptyList()
        val routingPeers = findClosestNodes(target, count = maxOf(16, k * 2))
        val cachedFastest = getCachedFastestNodes()

        val swarmPeers = (cachedRoute + routingPeers + cachedFastest)
            .filter { !isBootstrapRouter(it.address) }
            .filter { !isLocalMode || isLoopbackOrLocal(it.address) }
            .distinctBy { it.address }

        val initialPeers = if (swarmPeers.isNotEmpty()) {
            swarmPeers
        } else if (localPeers.isNotEmpty()) {
            localPeers
        } else if (autoBootstrap && !isLocalMode) {
            resolveBootstrapNodes().map { DhtPeer(CryptoUtils.secureRandomBytes(20), it) }
        } else {
            emptyList()
        }

        if (initialPeers.isEmpty() || torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return@withContext emptyList()
        }

        val isLiveNetwork = !isLocalMode && initialPeers.any { !isLoopbackOrLocal(it.address) }
        val maxHops = if (isLiveNetwork) 5 else 3

        val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtPeer>()
        initialPeers.forEach { candidatePool[it.address] = it }

        val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val verifiedNodes = ConcurrentHashMap<InetSocketAddress, DhtPeer>()

        for (hop in 1..maxHops) {
            val unqueried = candidatePool.values
                .filter { it.address !in queriedAddresses && (candidatePool.size <= 3 || !isBootstrapRouter(it.address)) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }

            if (unqueried.isEmpty()) break

            val batchCount = if (hop == 1) minOf(20, unqueried.size) else minOf(8, unqueried.size)
            val currentHopNodes = if (isLiveNetwork) {
                diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
            } else {
                unqueried.take(batchCount)
            }

            if (currentHopNodes.isEmpty()) break

            currentHopNodes.forEach { queriedAddresses.add(it.address) }

            coroutineScope {
                currentHopNodes.map { peer ->
                    launch {
                        try {
                            val query = KrpcMessage.createFindNodeQuery(myNodeId, target)
                            val resp = sendQuery(peer.address, query, timeoutMs = if (isLocalMode) 500L else 2500L)
                            if (resp != null) {
                                val respId = resp.responseData["id"] as? ByteArray
                                if (respId != null && respId.size == 20 && !isBootstrapRouter(peer.address)) {
                                    val verifiedPeer = DhtPeer(respId, peer.address)
                                    verifiedNodes[peer.address] = verifiedPeer
                                    addPeer(respId, peer.address)
                                }
                                val nodesBytes = resp.responseData["nodes"] as? ByteArray
                                if (nodesBytes != null) {
                                    ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                }
                            }
                        } catch (_: Exception) {}
                    }
                }.joinAll()
            }

            if (verifiedNodes.size >= k) {
                val sortedVerified = verifiedNodes.values.sortedWith { a, b ->
                    compareBytes(xorDistance(a.nodeId, target), xorDistance(b.nodeId, target))
                }
                val topK = sortedVerified.take(k)
                val allTopKQueried = topK.all { it.address in queriedAddresses }
                val farthestTopKDist = xorDistance(topK.last().nodeId, target)
                val hasCloserUnqueried = candidatePool.values.any {
                    it.address !in queriedAddresses &&
                    it.nodeId.any { b -> b != 0.toByte() } &&
                    compareBytes(xorDistance(it.nodeId, target), farthestTopKDist) < 0
                }
                if (allTopKQueried && !hasCloserUnqueried) {
                    break
                }
            }
        }

        val poolToSelect = if (verifiedNodes.isNotEmpty()) {
            verifiedNodes.values.toList()
        } else {
            candidatePool.values.toList()
        }

        val filtered = poolToSelect
            .filter { (poolToSelect.size <= 2 || !isBootstrapRouter(it.address)) && it.nodeId.any { b -> b != 0.toByte() } }
            .distinctBy { it.address }
            .sortedWith { a, b ->
                val distA = xorDistance(a.nodeId, target)
                val distB = xorDistance(b.nodeId, target)
                compareBytes(distA, distB)
            }

        val closest = if (isLiveNetwork) {
            diversifyCandidatesBySubnet(filtered, count = k, maxPerSubnet = 2)
        } else {
            filtered.take(k)
        }

        if (closest.isNotEmpty()) {
            targetRouteCache.put(target, closest)
        }

        closest
    }

    /**
     * Target Pre-warming:
     * In the background or during idle, issues KRPC find_node(nextExpectedTarget)
     * to populate targetRouteCache with closest nodes to the target hash,
     * avoiding multi-hop Kademlia lookups when get(target) is called later.
     */
    override suspend fun preWarmTarget(target: ByteArray): List<PeerContact> = withContext(Dispatchers.IO) {
        if (isFastTestMode || isTestLoopbackMode) return@withContext emptyList()
        val existing = targetRouteCache[target]
        if (!existing.isNullOrEmpty()) {
            return@withContext existing
        }
        val closest = iterativeFindClosestNodes(target, k = 8)
        logInfo(TAG, "[PQChat] Pre-warmed target ${CryptoUtils.toHex(target)} with ${closest.size} closest nodes in TargetRouteCache")
        closest
    }

    override fun preWarmTargetAsync(target: ByteArray): Job {
        if (isFastTestMode) return CompletableDeferred<Unit>().apply { complete(Unit) }
        return scope.launch {
            try {
                preWarmTarget(target)
            } catch (_: Exception) {
            }
        }
    }

    private fun parseAndVerifyGetResult(
        resp: KrpcMessage.Response,
        target: ByteArray,
        salt: ByteArray?,
        responderAddress: InetSocketAddress
    ): MutableItem? {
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

        // 1. Verify Ed25519 signature
        val dataToVerify = Bencode.encodeBep44SignData(v, seq, salt)
        if (!Ed25519Engine.verify(k, dataToVerify, sig)) {
            return null
        }

        // 2. Verify target matches SHA-1(k) or SHA-1(k + salt) as mandated by BEP 44
        val expectedTarget = if (salt != null && salt.isNotEmpty()) {
            CryptoUtils.sha1(k + salt)
        } else {
            CryptoUtils.sha1(k)
        }
        if (!expectedTarget.contentEquals(target)) {
            return null
        }

        return MutableItem(v, seq, k, sig, salt, token, responderAddress)
    }

    /**
     * BEP 44 get query to retrieve mutable item for target.
     * Implements Fast Termination: if the first 3 nodes with the smallest XOR distance
     * return a response without field 'v' and do not indicate closer nodes to target,
     * immediately aborts search and returns null (verifying empty slots in < 600 ms).
     * When minSeq >= 0, responses with seq <= minSeq are treated as stale and do NOT trigger fast termination.
     * Validates that Target == SHA-1(k) and Ed25519 signature is authentic.
     */
    override suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
    ): MutableItem? = withContext(Dispatchers.IO) {
        _totalGetCalls.incrementAndGet()
        val targetHex = CryptoUtils.toHex(target)

        if (isTestLoopbackMode) {
            val localItem = localMutableStore[targetHex]
            if (localItem != null && (minSeq < 0L || localItem.seq > minSeq)) {
                val metrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                _lastOperationMetrics.set(metrics)
                logInfo(TAG, "[PQChat] Loopback GET target=$targetHex found=true")
                return@withContext localItem.copy(nodesQueried = 1, nodesResponded = 1, lookupHops = 1)
            } else if (localItem != null && minSeq >= 0L && localItem.seq <= minSeq) {
                val metrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                _lastOperationMetrics.set(metrics)
                logInfo(TAG, "[PQChat] Loopback GET target=$targetHex found=false (stale seq ${localItem.seq} <= minSeq $minSeq)")
                return@withContext null
            } else {
                val metrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                _lastOperationMetrics.set(metrics)
                logInfo(TAG, "[PQChat] Loopback GET target=$targetHex found=false")
                return@withContext null
            }
        }

        if ((isTestLoopbackMode || isLocalTestbedActive()) && !skipLocalStore) {
            val localItem = localMutableStore[targetHex]
            if (localItem != null && (minSeq < 0L || localItem.seq > minSeq)) {
                val metrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 1, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = null)
                _lastOperationMetrics.set(metrics)
                return@withContext localItem.copy(nodesQueried = 0, nodesResponded = 1, lookupHops = 0)
            }
        }

        val wasPrewarmed = !targetRouteCache[target].isNullOrEmpty()
        val prewarmed = targetRouteCache[target] ?: preWarmTarget(target)
        val storedPeers = remoteStoredPeers[targetHex]?.mapNotNull { addr ->
            (prewarmed + routingTable).firstOrNull { it.address == addr } ?: DhtPeer(target, addr)
        } ?: emptyList()
        val closestCandidates = findClosestNodes(target, count = 24)
        val localPeers = getLocalPeers()
        val cachedFastest = getCachedFastestNodes()

        val remoteCandidates = if (wasPrewarmed && prewarmed.isNotEmpty()) {
            val prewarmedAddrs = prewarmed.map { it.address }.toSet()
            val remaining = (closestCandidates + cachedFastest)
                .filter { it.address !in prewarmedAddrs && !isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }
            prewarmed + remaining
        } else {
            (prewarmed + closestCandidates + cachedFastest)
                .distinctBy { it.address }
                .filter { !isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }
        }

        val isLocalMode = isLocalTestbedActive()
        val allCandidates = (storedPeers + remoteCandidates)
            .distinctBy { it.address }
            .filter { !isBootstrapRouter(it.address) }
            .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
            .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
        val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtPeer>()
        allCandidates.forEach { candidatePool[it.address] = it }
        if (candidatePool.isEmpty()) {
            if (isLocalMode && localPeers.isNotEmpty()) {
                localPeers.forEach { candidatePool[it.address] = it }
            } else if (autoBootstrap && !isLocalMode) {
                resolveBootstrapNodes().forEach {
                    candidatePool[it] = DhtPeer(CryptoUtils.secureRandomBytes(20), it)
                }
            }
        }

        if (candidatePool.isEmpty() || torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            _lastOperationMetrics.set(DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = if (torTransportMode == TorTransportMode.BLOCKED_ERROR) "Tor blocked" else null))
            return@withContext null
        }

        val isLiveNetwork = !isLocalMode && candidatePool.values.any { !isLoopbackOrLocal(it.address) }
        val minHops = if (isLiveNetwork) 4 else 1
        val maxHops = if (isLiveNetwork) 6 else 2
        val effectiveQueryTimeoutMs = resolveEffectiveGetQueryTimeoutMs(timeoutMs, isLiveNetwork)
        val fastTermQuorum = resolveFastTerminationEmptyQuorum(isLiveNetwork)

        val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val emptyResponses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val foundItem = java.util.concurrent.atomic.AtomicReference<MutableItem?>(null)
        val verifiedResponses = java.util.concurrent.atomic.AtomicInteger(0)
        val totalResponses = java.util.concurrent.atomic.AtomicInteger(0)
        val tokensReceived = java.util.concurrent.atomic.AtomicInteger(0)
        val verifiedSubnets = ConcurrentHashMap.newKeySet<String>()
        var hopsExecuted = 0

        for (hop in 1..maxHops) {
            val unqueried = candidatePool.values
                .filter { it.address !in queriedAddresses && !isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }

            if (unqueried.isEmpty()) break

            val batchCount = if (hop == 1) minOf(20, unqueried.size) else if (isLiveNetwork) minOf(12, unqueried.size) else minOf(8, unqueried.size)
            val currentHopNodes = if (isLiveNetwork) {
                diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
            } else {
                unqueried.take(batchCount)
            }

            if (currentHopNodes.isEmpty()) break

            currentHopNodes.forEach { queriedAddresses.add(it.address) }
            hopsExecuted = hop

            coroutineScope {
                var queryJobs: List<Job> = emptyList()
                queryJobs = currentHopNodes.map { peer ->
                    launch {
                        try {
                            val query = KrpcMessage.createBep44GetQuery(myNodeId, target)
                            val resp = sendQuery(peer.address, query, timeoutMs = effectiveQueryTimeoutMs) ?: return@launch
                            totalResponses.incrementAndGet()

                            val respId = resp.responseData["id"] as? ByteArray
                            if (respId != null && respId.size == 20 && !isBootstrapRouter(peer.address)) {
                                candidatePool[peer.address] = DhtPeer(respId, peer.address)
                                addPeer(respId, peer.address)
                            }

                            val token = resp.responseData["token"] as? ByteArray
                            if (isValidDhtToken(token)) {
                                tokensReceived.incrementAndGet()
                            }

                            val nodesBytes = resp.responseData["nodes"] as? ByteArray
                            if (nodesBytes != null) {
                                ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                            }

                            val verified = parseAndVerifyGetResult(resp, target, salt, peer.address)
                            if (verified != null) {
                                verifiedResponses.incrementAndGet()
                                verifiedSubnets.add(getSubnet24Prefix(peer.address))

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
                                if (!probeAllReplicas && isFresh) {
                                    val currBest = foundItem.get()
                                    val currSeq = currBest?.seq ?: 0L
                                    val isTombstoneOrOverwrite = currSeq > DhtClient.DEFAULT_MUTABLE_SEQ
                                    val minQuorum = minOf(3, currentHopNodes.size)
                                    // Do not cancel concurrent replica queries on a single prewarmed response
                                    // when currSeq <= DEFAULT_MUTABLE_SEQ so a fast Byzantine node cannot
                                    // suppress an honest seq = 2 Secure Tombstone from another replica.
                                    val canTerminate = (wasPrewarmed && (isTombstoneOrOverwrite || currentHopNodes.size <= 1)) ||
                                            (isTombstoneOrOverwrite && verifiedResponses.get() >= minOf(2, currentHopNodes.size)) ||
                                            (verifiedResponses.get() >= minQuorum && verifiedSubnets.size >= minOf(2, minQuorum)) ||
                                            (verifiedResponses.get() >= minOf(5, currentHopNodes.size))
                                    if (canTerminate) {
                                        queryJobs.forEach { job ->
                                            if (job != coroutineContext.job) job.cancel()
                                        }
                                        return@launch
                                    }
                                }
                            } else {
                                emptyResponses.add(peer.address)

                                // In-batch Fast Termination check only on non-live networks when we've reached minHops and no fresh item found
                                val hasFreshItem = foundItem.get() != null && (minSeq < 0L || foundItem.get()!!.seq > minSeq)
                                if (!isLiveNetwork && !probeAllReplicas && hop >= minHops && !hasFreshItem && foundItem.get() == null) {
                                    val eligible = candidatePool.values.filter { !isBootstrapRouter(it.address) }
                                    val top3 = eligible.sortedWith { a, b ->
                                        val distA = xorDistance(a.nodeId, target)
                                        val distB = xorDistance(b.nodeId, target)
                                        compareBytes(distA, distB)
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
                queryJobs.joinAll()
            }

            // If we found a verified fresh item and probeAllReplicas is false, finish search immediately
            val currFound = foundItem.get()
            if (currFound != null && !probeAllReplicas && (minSeq < 0L || currFound.seq > minSeq)) {
                break
            }

            // Fast-Termination evaluation
            if (!probeAllReplicas && foundItem.get() == null) {
                val eligiblePeers = candidatePool.values.filter { !isBootstrapRouter(it.address) }
                val topClosestOverall = eligiblePeers.sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }.take(fastTermQuorum)

                val topCount = minOf(fastTermQuorum, eligiblePeers.size)
                val allTopEmpty = topClosestOverall.size >= topCount && topClosestOverall.take(topCount).all { it.address in emptyResponses }

                val storedAddrs = storedPeers.map { it.address }.toSet()
                val storedPending = storedAddrs.any { it !in emptyResponses }

                val unqueriedPeers = candidatePool.values.filter { it.address !in queriedAddresses && !isBootstrapRouter(it.address) }

                // Find minimum XOR distance among all nodes queried so far
                var minQueriedDist: ByteArray? = null
                for (addr in queriedAddresses) {
                    val p = candidatePool[addr] ?: continue
                    if (p.nodeId.all { it == 0.toByte() }) continue
                    val d = xorDistance(p.nodeId, target)
                    if (minQueriedDist == null || compareBytes(d, minQueriedDist) < 0) {
                        minQueriedDist = d
                    }
                }

                val hasCloserUnqueried = minQueriedDist != null && unqueriedPeers.any {
                    it.nodeId.any { b -> b != 0.toByte() } && compareBytes(xorDistance(it.nodeId, target), minQueriedDist) < 0
                }

                val canFastTerminate = (hop >= minHops || !hasCloserUnqueried || unqueriedPeers.isEmpty())

                if (canFastTerminate && allTopEmpty && !storedPending) {
                    println("[PQChat] Fast Termination: $topCount closest nodes from pool returned no 'v', no closer candidates in queue (hop=$hop, minHops=$minHops) for target=$targetHex")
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
            _lastDhtError.set(null)
        }
        val metrics = DhtOpMetrics(
            nodesQueried = totalQueried,
            nodesResponded = totalResponded,
            lookupHops = hops,
            tokensReceived = tokensReceived.get(),
            putNodesAttempted = 0,
            putNodesSucceeded = 0,
            dhtError = if (getHealthy) null else _lastDhtError.get(),
            isLiveNetwork = isLiveNetwork
        )
        _lastOperationMetrics.set(metrics)

        if (isLiveNetwork && foundItem.get() == null && (totalResponded <= 2 || hops <= 1 || totalQueried < 10) && autoBootstrap) {
            logInfo(TAG, "[PQChat] getMutable shallow traversal detected (candidates=$totalQueried, responded=$totalResponded, hops=$hops), triggering background rebootstrap")
            scope.launch { rebootstrap(force = true) }
        }

        val bestItem = foundItem.get()
        val finalBestItem = bestItem?.copy(
            nodesQueried = totalQueried,
            nodesResponded = totalResponded,
            lookupHops = hops
        )

        if (finalBestItem != null) {
            if ((isTestLoopbackMode || isLocalTestbedActive()) && !skipLocalStore && finalBestItem.v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                localMutableStore[targetHex] = finalBestItem
            }
            finalBestItem.responder?.let { respAddr ->
                val respPeer = DhtPeer(finalBestItem.k.copyOf(20), respAddr)
                val existing = targetRouteCache[target] ?: emptyList()
                targetRouteCache.put(target, (listOf(respPeer) + existing).distinctBy { it.address }.take(8))
            }
        } else {
            targetRouteCache.remove(target)
        }

        val vFoundSize = finalBestItem?.v?.size ?: 0
        val sigValid = finalBestItem != null
        logInfo(TAG, "[PQChat] getMutable target=$targetHex, skipLocal=$skipLocalStore, candidates=$totalQueried, responded=$totalResponded, hops=$hops, found=${finalBestItem != null}, vFoundSize=$vFoundSize, sigValid=$sigValid")
        if (finalBestItem != null && minSeq >= 0L && finalBestItem.seq <= minSeq) {
            logInfo(TAG, "[PQChat] getMutable target=$targetHex returning null because best seq ${finalBestItem.seq} <= minSeq $minSeq")
            return@withContext null
        }
        finalBestItem
    }

    /**
     * BEP 44 put query to store mutable item using pre-existing public key and Ed25519 signature.
     * Signs v using Ed25519 sk and stores in local store and propagates to remote DHT peers.
     */
    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = putMutableInternal(target, v, seq, salt, pk, sig, skipLocalStore, sk = null)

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

        if (isTestLoopbackMode) {
            if (v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                val failMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Invalid BEP-44 value size")
                _lastOperationMetrics.set(failMetrics)
                return@withContext false
            }
            val signData = Bencode.encodeBep44SignData(v, seq, salt)
            if (!Ed25519Engine.verify(pk, signData, sig)) {
                val failMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Invalid Ed25519 signature")
                _lastOperationMetrics.set(failMetrics)
                return@withContext false
            }
            val localItem = MutableItem(v, seq, pk, sig, salt, null, null)
            val existing = localMutableStore[targetHex]
            if (existing == null || seq >= existing.seq) {
                localMutableStore[targetHex] = localItem
            }
            val metrics = DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, tokensReceived = 1, putNodesAttempted = 1, putNodesSucceeded = 1, dhtError = null)
            _lastOperationMetrics.set(metrics)
            logInfo(TAG, "[PQChat] Loopback PUT target=$targetHex success=true")
            return@withContext true
        }

        if (torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            logInfo(TAG, "[PQChat] putMutablePreSigned blocked: Tor Fail-Closed active")
            val failMetrics = DhtOpMetrics(nodesQueried = 0, nodesResponded = 0, lookupHops = 0, tokensReceived = 0, putNodesAttempted = 0, putNodesSucceeded = 0, dhtError = "Tor blocked")
            _lastOperationMetrics.set(failMetrics)
            _lastDhtError.set("Tor blocked")
            return@withContext false
        }

        val isLocalMode = isLocalTestbedActive()
        val allowLocalStore = isLocalMode && !skipLocalStore && v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
        // Local tracking counters for this specific operation (avoids concurrent background poll interference)
        val queriesSent = java.util.concurrent.atomic.AtomicInteger(0)
        val responsesReceived = java.util.concurrent.atomic.AtomicInteger(0)
        val highestNetworkSeq = java.util.concurrent.atomic.AtomicLong(if (allowLocalStore) (localMutableStore[targetHex]?.seq ?: 0L) else 0L)
        var hopsExecuted = 0
        var lastOpError: String? = null

        val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtPeer>()
        val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        val tokenMap = ConcurrentHashMap<InetSocketAddress, ByteArray>()
        val peersWithoutToken = ConcurrentHashMap<InetSocketAddress, DhtPeer>()

        // 1. Initial candidates population
        val cachedRoute = targetRouteCache[target] ?: emptyList()
        val storedPeers = remoteStoredPeers[targetHex]?.mapNotNull { addr ->
            (cachedRoute + routingTable).firstOrNull { it.address == addr } ?: DhtPeer(target, addr)
        } ?: emptyList()
        val routingPeers = findClosestNodes(target, count = 32)
        val fastestNodes = getCachedFastestNodes()
        val localPeers = getLocalPeers()

        (storedPeers + cachedRoute + routingPeers + fastestNodes + (if (isLocalMode) localPeers else emptyList()))
            .filter { !isBootstrapRouter(it.address) }
            .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
            .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
            .distinctBy { it.address }
            .forEach { candidatePool[it.address] = it }

        if ((candidatePool.size < 16 || candidatePool.values.count { !isBootstrapRouter(it.address) } < 8) && autoBootstrap && !isLocalMode) {
            resolveBootstrapNodes().forEach {
                candidatePool[it] = DhtPeer(CryptoUtils.secureRandomBytes(20), it)
            }
        }

        val isLiveNetwork = !isLocalMode && candidatePool.values.any { !isLoopbackOrLocal(it.address) }
        val maxLookupHops = if (isLiveNetwork) 6 else 5
        val maxLookupQueries = if (isLiveNetwork) 64 else if (isLocalMode) 32 else 48
        val queryTimeoutMs = if (isLocalMode) 500L else 2500L

        // 2. Iterative BEP 44 token-harvesting lookup (sending "q": "get" to harvest tokens and closest nodes simultaneously)
        for (hop in 1..maxLookupHops) {
            if (queriesSent.get() >= maxLookupQueries) break

            val unqueried = candidatePool.values
                .filter { it.address !in queriedAddresses && (candidatePool.size <= 3 || !isBootstrapRouter(it.address)) }
                .filter { !isLocalMode || isLoopbackOrLocal(it.address) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }

            if (isLiveNetwork && hop > 4 && tokenMap.size >= 16) {
                val targetTopCount = maxOf(8, replicationK)
                val closestTokenPeers = tokenMap.keys.mapNotNull { addr ->
                    candidatePool[addr]?.takeIf { it.nodeId.any { b -> b != 0.toByte() } }
                }.sortedWith { a, b ->
                    compareBytes(xorDistance(a.nodeId, target), xorDistance(b.nodeId, target))
                }
                if (closestTokenPeers.size >= targetTopCount) {
                    val kthBestDist = xorDistance(closestTokenPeers[targetTopCount - 1].nodeId, target)
                    val closestUnqueried = unqueried.firstOrNull()
                    if (closestUnqueried == null || compareBytes(xorDistance(closestUnqueried.nodeId, target), kthBestDist) >= 0) {
                        break
                    }
                }
            } else if (!isLiveNetwork && tokenMap.size >= (if (isLocalMode) 8 else 12) && hop >= (if (isLocalMode) 2 else 4)) {
                if (unqueried.isEmpty()) break
                val closestTokenPeers = tokenMap.keys.mapNotNull { addr ->
                    candidatePool[addr]?.takeIf { it.nodeId.any { b -> b != 0.toByte() } }
                }.sortedWith { a, b ->
                    compareBytes(xorDistance(a.nodeId, target), xorDistance(b.nodeId, target))
                }
                val kthBest = closestTokenPeers.getOrNull(minOf(7, closestTokenPeers.size - 1))
                if (kthBest != null && compareBytes(xorDistance(unqueried.first().nodeId, target), xorDistance(kthBest.nodeId, target)) >= 0) {
                    break
                }
            }

            if (unqueried.isEmpty()) {
                if (tokenMap.size < 3 && queriesSent.get() < maxLookupQueries && !isLocalMode && autoBootstrap) {
                    val freshBootstrap = resolveBootstrapNodes().filter { it !in queriedAddresses }
                    if (freshBootstrap.isNotEmpty()) {
                        freshBootstrap.forEach { addr ->
                            candidatePool.putIfAbsent(addr, DhtPeer(CryptoUtils.secureRandomBytes(20), addr))
                        }
                        continue
                    }
                }
                break
            }

            val remainingBudget = maxLookupQueries - queriesSent.get()
            val batchCount = if (hop == 1) minOf(16, remainingBudget) else minOf(8, remainingBudget)
            val currentHopNodes = if (isLiveNetwork) {
                diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
            } else {
                unqueried.take(batchCount)
            }

            if (currentHopNodes.isEmpty()) break

            currentHopNodes.forEach { queriedAddresses.add(it.address) }
            hopsExecuted = hop

            coroutineScope {
                currentHopNodes.map { peer ->
                    launch {
                        try {
                            queriesSent.incrementAndGet()
                            val getQuery = KrpcMessage.createBep44GetQuery(myNodeId, target)
                            val res = sendQueryWithResult(peer.address, getQuery, timeoutMs = queryTimeoutMs)
                            when (res) {
                                is QueryResult.Success -> {
                                    responsesReceived.incrementAndGet()
                                    val resp = res.response
                                    val respId = resp.responseData["id"] as? ByteArray
                                    if (respId != null && respId.size == 20 && !isBootstrapRouter(peer.address)) {
                                        val verifiedPeer = DhtPeer(respId, peer.address)
                                        candidatePool[peer.address] = verifiedPeer
                                        addPeer(respId, peer.address)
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
                                        ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                    }
                                }
                                is QueryResult.Error -> {
                                    lastOpError = "[${res.code}] ${res.message}"
                                }
                                is QueryResult.Failure -> {
                                    if (lastOpError == null) lastOpError = res.reason
                                }
                            }
                        } catch (e: Exception) {
                            if (lastOpError == null) lastOpError = e.message ?: e.javaClass.simpleName
                        }
                    }
                }.joinAll()
            }
        }

        // 3. Final Token Harvest: Query up to 8 closest unqueried peers discovered during the last hop
        if (queriesSent.get() < maxLookupQueries) {
            val unqueriedCandidates = candidatePool.values
                .filter { it.address !in queriedAddresses && !isBootstrapRouter(it.address) }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }
            val finalBatchLimit = minOf(8, maxLookupQueries - queriesSent.get())
            val unqueriedFinal = if (isLiveNetwork) {
                diversifyCandidatesBySubnet(unqueriedCandidates, count = finalBatchLimit, maxPerSubnet = 2)
            } else {
                unqueriedCandidates.take(finalBatchLimit)
            }

            if (unqueriedFinal.isNotEmpty()) {
                unqueriedFinal.forEach { queriedAddresses.add(it.address) }
                coroutineScope {
                    unqueriedFinal.map { peer ->
                        launch {
                            try {
                                queriesSent.incrementAndGet()
                                val getQuery = KrpcMessage.createBep44GetQuery(myNodeId, target)
                                val res = sendQueryWithResult(peer.address, getQuery, timeoutMs = queryTimeoutMs)
                                when (res) {
                                    is QueryResult.Success -> {
                                        responsesReceived.incrementAndGet()
                                        val resp = res.response
                                        val respId = resp.responseData["id"] as? ByteArray
                                        if (respId != null && respId.size == 20 && !isBootstrapRouter(peer.address)) {
                                            val verifiedPeer = DhtPeer(respId, peer.address)
                                            candidatePool[peer.address] = verifiedPeer
                                            addPeer(respId, peer.address)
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
                                            ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                        }
                                    }
                                    is QueryResult.Error -> {
                                        lastOpError = "[${res.code}] ${res.message}"
                                    }
                                    is QueryResult.Failure -> {
                                        if (lastOpError == null) lastOpError = res.reason
                                    }
                                }
                            } catch (e: Exception) {
                                if (lastOpError == null) lastOpError = e.message ?: e.javaClass.simpleName
                            }
                        }
                    }.joinAll()
                }
            }
        }

        // 4. Token Acquisition via BEP 5 get_peers fallback if tokenMap.size < 4
        if (tokenMap.size < 4) {
            val fallbackCandidates = (peersWithoutToken.values + routingTable + candidatePool.values)
                .filter { it.address !in tokenMap.keys && !isBootstrapRouter(it.address) }
                .filter { it.address.address is java.net.Inet4Address || it.address.isUnresolved }
                .filter { isLocalMode || (!it.address.hostString.startsWith("10.0.2.") && it.address.port !in 49160..49162) || it.address.hostString == "127.0.0.1" }
                .distinctBy { it.address }
                .sortedWith { a, b ->
                    val distA = xorDistance(a.nodeId, target)
                    val distB = xorDistance(b.nodeId, target)
                    compareBytes(distA, distB)
                }
            val potentialPeers = if (isLiveNetwork) {
                diversifyCandidatesBySubnet(fallbackCandidates, count = 16, maxPerSubnet = 2)
            } else {
                fallbackCandidates.take(16)
            }

            if (potentialPeers.isNotEmpty()) {
                coroutineScope {
                    potentialPeers.map { peer ->
                        launch {
                            try {
                                queriesSent.incrementAndGet()
                                val getPeersQuery = KrpcMessage.createGetPeersQuery(myNodeId, target)
                                val res = sendQueryWithResult(peer.address, getPeersQuery, timeoutMs = queryTimeoutMs)
                                if (res is QueryResult.Success) {
                                    responsesReceived.incrementAndGet()
                                    val token = res.response.responseData["token"] as? ByteArray
                                    if (isValidDhtToken(token)) {
                                        tokenMap[peer.address] = token!!
                                        candidatePool.putIfAbsent(peer.address, peer)
                                    }
                                    val nodesBytes = res.response.responseData["nodes"] as? ByteArray
                                    if (nodesBytes != null) {
                                        ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                    }
                                }
                            } catch (_: Exception) {}
                        }
                    }.joinAll()
                }
            }
        }

        // Compute monotonic sequence number if sk is provided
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

        // Store in our node's BEP 44 mutable store ONLY in local testbed mode when skipLocalStore is false
        if (allowLocalStore) {
            val localItem = MutableItem(v, seqToPut, pk, sigToPut, salt, null, null)
            val existing = localMutableStore[targetHex]
            if (existing == null || seqToPut >= existing.seq) {
                localMutableStore[targetHex] = localItem
            }
        }

        // If storing locally and no remote peers are reachable/tokenMap is empty
        if (tokenMap.isEmpty()) {
            val finalMetrics = DhtOpMetrics(
                nodesQueried = queriesSent.get(),
                nodesResponded = responsesReceived.get(),
                lookupHops = hopsExecuted,
                tokensReceived = 0,
                putNodesAttempted = 0,
                putNodesSucceeded = 0,
                dhtError = lastOpError ?: _lastDhtError.get(),
                isLiveNetwork = isLiveNetwork
            )
            _lastOperationMetrics.set(finalMetrics)
            if (finalMetrics.dhtError != null) {
                _lastDhtError.set(finalMetrics.dhtError)
            }
            val rttMs = System.currentTimeMillis() - tStart
            logInfo(TAG, "[PQChat] PUT target=$targetHex tokenMap empty (skipLocalStore=$skipLocalStore, queried=${queriesSent.get()}, responded=${responsesReceived.get()}) rtt=${rttMs}ms err=${finalMetrics.dhtError}")
            return@withContext allowLocalStore
        }

        // 5. Select closest nodes with verified write token (filter by valid token FIRST, then sort by XOR distance)
        val peersWithToken = tokenMap.keys.map { addr ->
            candidatePool[addr] ?: DhtPeer(ByteArray(20), addr)
        }.sortedWith { a, b ->
            val distA = xorDistance(a.nodeId, target)
            val distB = xorDistance(b.nodeId, target)
            compareBytes(distA, distB)
        }

        val targetPutNodes = if (isLiveNetwork) {
            diversifyCandidatesBySubnet(peersWithToken, count = maxOf(16, replicationK), maxPerSubnet = 2)
        } else {
            peersWithToken.take(maxOf(12, minOf(16, replicationK)))
        }
        val putNodesAttemptedCount = targetPutNodes.size
        val putAcks = java.util.concurrent.atomic.AtomicInteger(0)
        val putCompleted = java.util.concurrent.atomic.AtomicInteger(0)

        // 6. Send "q": "put" in parallel to closest peers with token
        coroutineScope {
            var putJobs: List<Job> = emptyList()
            putJobs = targetPutNodes.map { peer ->
                launch {
                    try {
                        val token = tokenMap[peer.address] ?: return@launch
                        val putQuery = KrpcMessage.createBep44PutQuery(
                            myNodeId = myNodeId,
                            token = token,
                            v = v,
                            k = pk,
                            sig = sigToPut,
                            seq = seqToPut,
                            salt = salt,
                            readOnly = false
                        )
                        val res = sendQueryWithResult(peer.address, putQuery, timeoutMs = if (isLocalMode) 1000L else 3000L)
                        when (res) {
                            is QueryResult.Success -> {
                                putAcks.incrementAndGet()
                                remoteStoredPeers.computeIfAbsent(targetHex) { CopyOnWriteArrayList() }.add(peer.address)
                                val successfulPeer = DhtPeer(if (peer.nodeId.any { it != 0.toByte() }) peer.nodeId else target, peer.address)
                                val currentCached = targetRouteCache[target] ?: emptyList()
                                targetRouteCache.put(target, (listOf(successfulPeer) + currentCached).distinctBy { it.address }.take(8))
                            }
                            is QueryResult.Error -> {
                                lastOpError = "[${res.code}] ${res.message}"
                            }
                            is QueryResult.Failure -> {
                                if (lastOpError == null) lastOpError = res.reason
                            }
                        }
                    } catch (e: Exception) {
                        if (lastOpError == null) lastOpError = e.message ?: e.javaClass.simpleName
                    } finally {
                        putCompleted.incrementAndGet()
                    }
                }
            }

            val startPut = System.currentTimeMillis()
            val maxPutWait = if (isLocalMode) 1000L else 4500L
            val requiredAcks = when {
                isLocalMode -> minOf(3, targetPutNodes.size)
                isLiveNetwork -> minOf(12, targetPutNodes.size)
                else -> minOf(8, targetPutNodes.size)
            }
            // Wait until we reach required ACKs or all target nodes reply or maxPutWait timeout
            while (putAcks.get() < requiredAcks &&
                putCompleted.get() < putNodesAttemptedCount &&
                (System.currentTimeMillis() - startPut) < maxPutWait
            ) {
                delay(10)
            }
            putJobs.forEach { it.cancel() }
        }

        val putOkCount = putAcks.get()
        // Mobile quorum: live network requires at least 1 remote ACK so callers retry/republish on failure;
        // local/testbed mode preserves localMutableStore success when remote peers are absent.
        val putSuccess = if (!allowLocalStore || isLiveNetwork) {
            putOkCount >= 1
        } else {
            true
        }

        val finalMetrics = DhtOpMetrics(
            nodesQueried = queriesSent.get(),
            nodesResponded = responsesReceived.get(),
            lookupHops = hopsExecuted,
            tokensReceived = tokenMap.size,
            putNodesAttempted = putNodesAttemptedCount,
            putNodesSucceeded = putOkCount,
            dhtError = if (putOkCount > 0) null else (lastOpError ?: _lastDhtError.get()),
            isLiveNetwork = isLiveNetwork
        )
        _lastOperationMetrics.set(finalMetrics)
        if (putOkCount > 0) {
            _lastDhtError.set(null)
        } else if (finalMetrics.dhtError != null) {
            _lastDhtError.set(finalMetrics.dhtError)
        }

        if (isLiveNetwork && putOkCount < 2 && autoBootstrap) {
            logInfo(TAG, "[PQChat] PUT weakly replicated: putAcks=$putOkCount (queried=${queriesSent.get()}, responded=${responsesReceived.get()}), triggering rebootstrap")
            scope.launch { rebootstrap(force = true) }
        }

        if (!putSuccess && !allowLocalStore) {
            targetRouteCache.remove(target)
        }

        val rttMs = System.currentTimeMillis() - tStart
        logInfo(TAG, "[PQChat] PUT target=$targetHex success=$putSuccess rtt=${rttMs}ms queried=${queriesSent.get()} responded=${responsesReceived.get()} tokens=${tokenMap.size} putSent=$putNodesAttemptedCount putAck=$putOkCount err=${finalMetrics.dhtError}")

        putSuccess
    }

    /**
     * BEP 44 put query to store mutable item.
     * Signs v using Ed25519 sk and delegates to putMutableInternal with sk for strict monotonicity.
     */
    override suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        sk: ByteArray,
        skipLocalStore: Boolean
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

    /**
     * Send dummy cover traffic (chaffing) to random target.
     */
    override suspend fun sendCoverTrafficDummy(): ByteArray? {
        if (isFastTestMode || torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return null
        }
        val dummySeed = CryptoUtils.secureRandomBytes(32)
        var dummyKeyPair: Ed25519Engine.KeyPair? = null
        return try {
            dummyKeyPair = Ed25519Engine.generateKeyPairFromSeed(dummySeed)
            val target = Ed25519Engine.computeTarget(dummyKeyPair.publicKey)
            val dummyPayload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

            val ok = putMutable(
                target = target,
                v = dummyPayload,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = dummySeed,
                skipLocalStore = true
            )
            if (ok) target else null
        } finally {
            dummySeed.fill(0)
            dummyKeyPair?.seed?.fill(0)
        }
    }

    /**
     * Sends a lightweight KRPC ping query to maintain carrier UDP NAT mapping table (20–25s timeout).
     */
    override suspend fun sendKeepalivePing(): Boolean = withContext(Dispatchers.IO) {
        if (isTestLoopbackMode) return@withContext true
        val fallbackPeer = if (!isLocalTestbedActive()) {
            resolveBootstrapNodes().firstOrNull()?.let { DhtPeer(ByteArray(20), it) }
        } else null
        val targetPeer = getCachedFastestNodes().firstOrNull()
            ?: routingTable.firstOrNull()
            ?: getLocalPeers().firstOrNull()
            ?: fallbackPeer
            ?: return@withContext false

        try {
            val pingQuery = KrpcMessage.createPingQuery(myNodeId)
            val resp = sendQuery(targetPeer.address, pingQuery, timeoutMs = 2000L)
            resp != null
        } catch (_: Exception) {
            false
        }
    }
}
