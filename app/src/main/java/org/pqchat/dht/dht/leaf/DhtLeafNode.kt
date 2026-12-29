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

/** Convenience alias for [DhtLeafNode.DhtPeer] used across routing and storage helpers. */
typealias PeerContact = DhtLeafNode.DhtPeer

/**
 * Client-Only / Read-Only BitTorrent Mainline DHT Node (BEP 43 / BEP 44).
 *
 * Coordinates [KrpcUdpTransport], [KademliaRoutingTable], and [Bep44MutableStorage]
 * with ephemeral Node ID rotation while enforcing strict leaf-only behavior.
 *
 * @property autoBootstrap Whether the node automatically resolves and queries bootstrap routers on startup.
 */
open class DhtLeafNode(
    myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20),
    port: Int = 0,
    nodeCacheDao: org.pqchat.dht.data.db.DhtNodeCacheDao? = null,
    /** Whether the node automatically resolves and queries bootstrap routers on startup. */
    val autoBootstrap: Boolean = true,
    private val nodeIdRotationIntervalMs: Long = DEFAULT_NODE_ID_ROTATION_INTERVAL_MS
) : DhtClient {
    /**
     * Protocol constants, test-mode switches, shared peer caches, and Kademlia distance utilities.
     */
    companion object {
        /** Log tag used for DHT diagnostics via `SecureLog`. */
        const val TAG = "PQChat"

        /** Default UDP port used by local testbed DHT nodes. */
        const val DEFAULT_DHT_PORT = 49160

        /** Maximum number of fastest-responding peers persisted in the local Room cache. */
        const val MAX_CACHED_NODES = 40

        /** Maximum number of BEP-44 mutable items retained in [LocalMutableStore]. */
        const val MAX_LOCAL_STORE_ENTRIES = 256

        /** Minimum routing table size considered healthy before triggering re-bootstrap. */
        const val MIN_HEALTHY_ROUTING_TABLE_SIZE = 16

        /** Default Kademlia replication factor (`K = 8`) on stable Wi-Fi networks. */
        const val DEFAULT_K = 8

        /** Adaptive Kademlia replication factor (`K = 16`) for mobile LTE and restrictive CGNAT. */
        const val CGNAT_LTE_K = 16

        /** Alias for [DEFAULT_K] specifying default closest-node lookup count. */
        const val K = DEFAULT_K

        /** Standard KRPC query timeout in milliseconds. */
        const val TIMEOUT_MS = 3000L

        /** Fast BEP-44 `get` query timeout in milliseconds for local or pre-warmed lookups. */
        const val FAST_GET_TIMEOUT_MS = 600L

        /** Minimum per-query timeout in milliseconds on the live public DHT. */
        const val LIVE_GET_TIMEOUT_MS = 2000L

        /** Timeout in milliseconds for initial bootstrap router `find_node` queries. */
        const val BOOTSTRAP_TIMEOUT_MS = 2500L

        internal fun resolveEffectiveGetQueryTimeoutMs(requestedTimeoutMs: Long, isLiveNetwork: Boolean): Long =
            if (isLiveNetwork) maxOf(requestedTimeoutMs, LIVE_GET_TIMEOUT_MS) else requestedTimeoutMs

        internal fun resolveFastTerminationEmptyQuorum(isLiveNetwork: Boolean): Int =
            if (isLiveNetwork) 8 else 3

        /** Default periodic ephemeral Node ID rotation interval (15 minutes). */
        const val DEFAULT_NODE_ID_ROTATION_INTERVAL_MS = 15 * 60 * 1000L

        /** Synchronization monitor protecting [sharedLivePeerCache]. */
        val sharedCacheLock = Any()

        /** Process-wide in-memory cache of recently responsive live DHT peers shared across node instances. */
        val sharedLivePeerCache = CopyOnWriteArrayList<DhtPeer>()

        /** Enables pure in-memory loopback storage without opening network sockets (unit tests). */
        @Volatile
        var isTestLoopbackMode: Boolean = false

        /** Enables fast-mode test shortcuts that skip background cover traffic and pre-warming delays. */
        @Volatile
        var isFastTestMode: Boolean = false

        /** Forces local testbed routing mode restricting peer discovery to loopback and private addresses. */
        @Volatile
        var isLocalTestbedMode: Boolean = false

        /** Enables post-PUT GET verification auditing and peer penalization in local testbed mode. */
        @Volatile
        var enableLocalPutVerificationAudit: Boolean = false

        /** Optional list of `(host, port)` bootstrap endpoints overriding [BOOTSTRAP_HOSTS]. */
        @Volatile
        var customBootstrapEndpoints: List<Pair<String, Int>> = emptyList()

        /**
         * Returns `true` when running inside an Android emulator rather than Robolectric or physical hardware.
         */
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

        /**
         * Returns `true` if [isLocalTestbedMode] is enabled or all [customBootstrapEndpoints] target private/loopback hosts.
         */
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

        /** Public BitTorrent Mainline DHT bootstrap routers used when no custom local endpoints are configured. */
        val BOOTSTRAP_HOSTS = listOf(
            Pair("router.bittorrent.com", 6881),
            Pair("dht.transmissionbt.com", 6881),
            Pair("router.utorrent.com", 6881),
            Pair("dht.aelitis.com", 6881),
            Pair("dht.libtorrent.org", 25401)
        )

        /**
         * Returns the `/24` IPv4 (or `/48` IPv6) subnet prefix string for [address] used for Sybil diversity filtering.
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
         * Returns `true` if [address] points to a loopback or RFC-1918 site-local address.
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
         * Selects up to [count] peers from [candidates] while capping peers per `/24` subnet at [maxPerSubnet].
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

        /**
         * Computes the 20-byte Kademlia XOR distance metric between 160-bit identifiers [a] and [b].
         */
        fun xorDistance(a: ByteArray, b: ByteArray): ByteArray {
            val result = ByteArray(20)
            for (i in 0 until 20) {
                result[i] = (a[i].toInt() xor b[i].toInt()).toByte()
            }
            return result
        }

        /**
         * Compares two byte arrays lexicographically as big-endian unsigned integers.
         */
        fun compareBytes(a: ByteArray, b: ByteArray): Int {
            for (i in a.indices) {
                val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (diff != 0) return diff
            }
            return 0
        }
    }

    /**
     * Thread-safe bounded LRU cache mapping 20-byte BEP-44 target hashes to their closest known [PeerContact] list.
     */
    class TargetRouteCache(private val maxCapacity: Int = 64) : MutableMap<ByteArray, List<PeerContact>> {
        private val lock = Any()
        private val storage = object : LinkedHashMap<String, Pair<ByteArray, List<PeerContact>>>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<ByteArray, List<PeerContact>>>?): Boolean {
                return size > maxCapacity
            }
        }

        /** Number of cached target routes currently stored. */
        override val size: Int get() = synchronized(lock) { storage.size }

        /** Returns `true` if no target routes are cached. */
        override fun isEmpty(): Boolean = synchronized(lock) { storage.isEmpty() }

        /** Returns `true` if a route list is cached for the given 20-byte [key]. */
        override fun containsKey(key: ByteArray): Boolean =
            synchronized(lock) { storage.containsKey(CryptoUtils.toHex(key)) }

        /** Returns `true` if any cached target maps to [value]. */
        override fun containsValue(value: List<PeerContact>): Boolean =
            synchronized(lock) { storage.values.any { it.second == value } }

        /** Returns the cached closest peers for [key], or null if absent. */
        override fun get(key: ByteArray): List<PeerContact>? = synchronized(lock) {
            storage[CryptoUtils.toHex(key)]?.second
        }

        /** Convenience alias for [get] returning cached peers for [target]. */
        fun getRoute(target: ByteArray): List<PeerContact>? = get(target)

        /** Caches up to 8 distinct closest peers for [key] and returns any previous route list. */
        override fun put(key: ByteArray, value: List<PeerContact>): List<PeerContact>? = synchronized(lock) {
            val hex = CryptoUtils.toHex(key)
            val closest8 = value.distinctBy { it.address }.take(8)
            val prev = storage.put(hex, Pair(key.copyOf(), closest8))
            prev?.second
        }

        /** Convenience alias for [put] storing [value] under [target]. */
        fun putRoute(target: ByteArray, value: List<PeerContact>) {
            put(target, value)
        }

        /** Removes the cached route for [key] and returns it if present. */
        override fun remove(key: ByteArray): List<PeerContact>? = synchronized(lock) {
            storage.remove(CryptoUtils.toHex(key))?.second
        }

        /** Inserts all target-to-peer mappings from [from]. */
        override fun putAll(from: Map<out ByteArray, List<PeerContact>>) {
            from.forEach { (k, v) -> put(k, v) }
        }

        /** Removes all cached target routes. */
        override fun clear() = synchronized(lock) { storage.clear() }

        /** Snapshot set of defensive copies of all cached target keys. */
        override val keys: MutableSet<ByteArray>
            get() = synchronized(lock) { storage.values.map { it.first.copyOf() }.toMutableSet() }

        /** Snapshot collection of all cached peer route lists. */
        override val values: MutableCollection<List<PeerContact>>
            get() = synchronized(lock) { storage.values.map { it.second }.toMutableList() }

        /** Snapshot set of mutable entries backed by [TargetRouteCache]. */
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

    /**
     * Representation of a remote Kademlia DHT peer node.
     *
     * @property nodeId 20-byte Kademlia node identifier.
     * @property address IPv4 socket endpoint of the peer.
     * @property lastSeen UTC epoch timestamp in milliseconds of the last observed interaction.
     * @property rttMs Smoothed round-trip time in milliseconds (`Long.MAX_VALUE` if unmeasured).
     */
    data class DhtPeer(
        /** 20-byte Kademlia node identifier. */
        val nodeId: ByteArray,
        /** IPv4 socket endpoint of the peer. */
        val address: InetSocketAddress,
        /** UTC epoch timestamp in milliseconds of the last observed interaction. */
        var lastSeen: Long = System.currentTimeMillis(),
        /** Smoothed round-trip time in milliseconds (`Long.MAX_VALUE` if unmeasured). */
        var rttMs: Long = Long.MAX_VALUE
    ) {
        /** Compares peers by socket [address] or matching 20-byte [nodeId]. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DhtPeer) return false
            return address == other.address || (nodeId.size == 20 && other.nodeId.size == 20 && nodeId.contentEquals(other.nodeId))
        }

        /** Computes hash code consistent with socket [address]. */
        override fun hashCode(): Int = address.hashCode()
    }

    /**
     * Verified BEP-44 mutable DHT item along with retrieval metadata.
     *
     * @property v Raw mutable payload bytes (900-byte PQChat frame).
     * @property seq Monotonic BEP-44 sequence number.
     * @property k 32-byte Ed25519 public key.
     * @property sig 64-byte Ed25519 signature over `(salt, seq, v)`.
     * @property salt Optional BEP-44 salt bytes.
     * @property token Optional write token returned by the responding peer.
     * @property responder Socket address of the peer that returned the winning item.
     * @property nodesQueried Number of DHT nodes queried during retrieval.
     * @property nodesResponded Number of nodes that returned a verified response.
     * @property lookupHops Iterative Kademlia lookup hops executed.
     */
    data class MutableItem(
        /** Raw mutable payload bytes (900-byte PQChat frame). */
        val v: ByteArray,
        /** Monotonic BEP-44 sequence number. */
        val seq: Long,
        /** 32-byte Ed25519 public key. */
        val k: ByteArray,
        /** 64-byte Ed25519 signature over `(salt, seq, v)`. */
        val sig: ByteArray,
        /** Optional BEP-44 salt bytes. */
        val salt: ByteArray?,
        /** Optional write token returned by the responding peer. */
        val token: ByteArray?,
        /** Socket address of the peer that returned the winning item. */
        val responder: InetSocketAddress? = null,
        /** Number of DHT nodes queried during retrieval. */
        val nodesQueried: Int = 0,
        /** Number of nodes that returned a verified response. */
        val nodesResponded: Int = 0,
        /** Iterative Kademlia lookup hops executed. */
        val lookupHops: Int = 0
    )

    /**
     * Exception thrown internally when a remote peer returns a KRPC error frame.
     *
     * @property code Numeric KRPC error code.
     * @property message Human-readable error message from the remote node.
     */
    class KrpcErrorException(
        /** Numeric KRPC error code. */
        val code: Int,
        /** Human-readable error message from the remote node. */
        override val message: String
    ) : Exception("[$code] $message")

    /**
     * Outcome of a single KRPC query attempt over UDP or Tor SOCKS5.
     */
    sealed class QueryResult {
        /**
         * Remote peer replied with a valid KRPC [response].
         */
        data class Success(
            /** Parsed KRPC response dictionary. */
            val response: KrpcMessage.Response
        ) : QueryResult()

        /**
         * Remote peer replied with a KRPC error frame.
         */
        data class Error(
            /** Numeric KRPC error code. */
            val code: Int,
            /** Human-readable KRPC error description. */
            val message: String
        ) : QueryResult()

        /**
         * Transport-level failure or timeout prevented receiving a KRPC reply.
         */
        data class Failure(
            /** Diagnostic failure reason string. */
            val reason: String
        ) : QueryResult()
    }

    /**
     * Thread-safe bounded LRU in-memory BEP-44 item store active only in loopback or local testbed modes.
     */
    class LocalMutableStore(private val maxCapacity: Int = MAX_LOCAL_STORE_ENTRIES) : MutableMap<String, MutableItem> {
        private val lock = Any()
        private val storage = object : LinkedHashMap<String, MutableItem>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MutableItem>?): Boolean {
                return size > maxCapacity
            }
        }

        /** Number of BEP-44 items currently stored locally. */
        override val size: Int get() = synchronized(lock) { storage.size }

        /** Returns `true` if no local BEP-44 items are stored. */
        override fun isEmpty(): Boolean = synchronized(lock) { storage.isEmpty() }

        /** Returns `true` if an item exists for hex target [key]. */
        override fun containsKey(key: String): Boolean = synchronized(lock) { storage.containsKey(key) }

        /** Returns `true` if [value] is present in the local store. */
        override fun containsValue(value: MutableItem): Boolean = synchronized(lock) { storage.containsValue(value) }

        /** Returns the [MutableItem] stored under hex target [key], or null if absent. */
        override fun get(key: String): MutableItem? = synchronized(lock) { storage[key] }

        /** Stores [value] under hex target [key] when in loopback/testbed mode and payload is 900 bytes. */
        override fun put(key: String, value: MutableItem): MutableItem? {
            if (!isTestLoopbackMode && !isLocalTestbedActive()) return null
            if (value.v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) return null
            return synchronized(lock) { storage.put(key, value) }
        }

        /** Removes and returns the stored item for hex target [key], or null if absent. */
        override fun remove(key: String): MutableItem? = synchronized(lock) { storage.remove(key) }

        /** Inserts all entries from [from] obeying local mode and frame size invariants. */
        override fun putAll(from: Map<out String, MutableItem>) {
            from.forEach { (k, v) -> put(k, v) }
        }

        /** Clears all locally stored mutable items. */
        override fun clear() = synchronized(lock) { storage.clear() }

        /** Snapshot set of hex target keys currently stored. */
        override val keys: MutableSet<String>
            get() = synchronized(lock) { storage.keys.toMutableSet() }

        /** Snapshot collection of all stored [MutableItem] values. */
        override val values: MutableCollection<MutableItem>
            get() = synchronized(lock) { storage.values.toMutableList() }

        /** Snapshot set of all stored key-value entries. */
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

    /** Optional callback invoked whenever the ephemeral 20-byte Node ID rotates. */
    @Volatile
    var onNodeIdRotated: ((newNodeId: ByteArray, reason: String) -> Unit)? = null

    /** Returns the cumulative count of ephemeral Node ID rotations performed by this node. */
    fun getNodeIdRotationCount(): Long = _nodeIdRotationCount.get()

    /**
     * Immediately rotates the ephemeral 20-byte Kademlia Node ID and invokes [onNodeIdRotated].
     *
     * @param reason Diagnostic rotation cause label (such as `"manual"`, `"periodic_15m"`, or `"tor_circuit"`).
     * @return Defensive copy of the newly generated 20-byte Node ID.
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
     * Rotates the ephemeral Node ID if at least `nodeIdRotationIntervalMs` milliseconds have elapsed since the last rotation.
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
     * Rotates the Node ID when the active network interface signature changes to prevent cross-network correlation.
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
     * Marks the active network interface as lost so the next restored interface triggers a Node ID rotation.
     */
    fun onNetworkInterfaceLost() {
        lastNetworkSignature.set("__LOST__")
    }

    /**
     * Rotates the Node ID when the underlying Tor circuit or proxy endpoint changes.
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

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private fun logInfo(tag: String, msg: String) {
        val cleaned = msg.removePrefix("[$tag] ").trimStart()
        org.pqchat.dht.debug.SecureLog.i(tag, cleaned)
    }

    @Volatile
    override var replicationK: Int = DEFAULT_K

    override fun setAdaptiveK(isMobileOrCgnat: Boolean) {
        replicationK = if (isMobileOrCgnat) CGNAT_LTE_K else DEFAULT_K
    }

    /** Underlying KRPC UDP and fail-closed Tor SOCKS5 transport layer. */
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
        onIncomingKrpcMessage = { msg, sender -> handleDispatchedKrpcMessage(msg, sender) },
        onDirectUdpRestored = {
            scope.launch {
                loadCachedNodesFromDb()
                transport.listenLoop()
            }
        }
    )

    /** Kademlia routing table, peer discovery, and target pre-warming coordinator. */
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

    /** BEP-44 mutable item storage, Ed25519 verification, and replica quorum engine. */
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

    /** Bound local UDP port exposed by [transport]. */
    val localPort: Int get() = transport.localPort
    override val totalGetCalls: Long get() = bep44Storage.totalGetCalls
    override val totalPutCalls: Long get() = bep44Storage.totalPutCalls
    override val totalBytesSent: Long get() = transport.totalBytesSent
    override val totalBytesReceived: Long get() = transport.totalBytesReceived
    override val lastOperationMetrics: DhtOpMetrics get() = bep44Storage.lastOperationMetrics.get()
    override fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics = bep44Storage.lastPutMetricsForTarget(target)
    override val torTransportMode: TorTransportMode get() = transport.torTransportMode
    override val torDiagnosticMessage: String? get() = transport.torDiagnosticMessage
    override val isTorRoutingActive: Boolean get() = transport.isTorRoutingActive

    /** In-memory BEP-44 store backing loopback and local testbed operations. */
    val localMutableStore: LocalMutableStore get() = bep44Storage.localMutableStore

    /** Mutable map view of [localMutableStore] for backwards compatibility. */
    val storage: MutableMap<String, MutableItem> get() = bep44Storage.localMutableStore

    /** Map from hex target ID to remote peers confirmed to hold the stored item. */
    val remoteStoredPeers: ConcurrentHashMap<String, CopyOnWriteArrayList<InetSocketAddress>> get() = bep44Storage.remoteStoredPeers

    /** LRU route cache mapping 20-byte target hashes to their closest known DHT peers. */
    val targetRouteCache: TargetRouteCache get() = routing.targetRouteCache

    /** Set of resolved IPv4 addresses belonging to known public bootstrap routers. */
    val bootstrapRouterIps: MutableSet<String> get() = routing.bootstrapRouterIps

    internal fun generateLocalWriteToken(sender: InetSocketAddress): ByteArray =
        bep44Storage.generateLocalWriteToken(sender)

    internal fun verifyLocalWriteToken(sender: InetSocketAddress, token: ByteArray?): Boolean =
        bep44Storage.verifyLocalWriteToken(sender, token)

    /** Returns `true` if [address] corresponds to a known public DHT bootstrap router. */
    fun isBootstrapRouter(address: InetSocketAddress): Boolean = routing.isBootstrapRouter(address)

    override fun setTorProxy(config: TorProxyConfig?) = transport.setTorProxy(config)

    /** Initializes and binds the underlying UDP socket via [transport]. */
    fun initSocket(): DatagramSocket = transport.initSocket()

    override fun start() {
        if (!transport.markStarted()) return
        if (transport.torProxyConfig?.enabled != true) {
            transport.initSocket()
            scope.launch {
                loadCachedNodesFromDb()
                transport.listenLoop()
            }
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

    /** Returns cached responsive DHT peers ordered by lowest observed RTT. */
    fun getCachedFastestNodes(): List<DhtPeer> = routing.getCachedFastestNodes()

    /** Loads persisted fastest DHT nodes from the Room cache into the in-memory routing table. */
    suspend fun loadCachedNodesFromDb() = routing.loadCachedNodesFromDb()

    /** Records a successful KRPC response from [address], updating RTT metrics and persistent cache. */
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

    /** Validates and adds a discovered Kademlia peer to the routing table subject to `/24` subnet caps. */
    fun addPeer(nodeId: ByteArray, address: InetSocketAddress) = routing.addPeer(nodeId, address)

    /** Parses BEP-5 compact 26-byte `(nodeId, IPv4, port)` node entries and returns valid discovered peers. */
    fun parseCompactNodesList(bytes: ByteArray): List<DhtPeer> = routing.parseCompactNodesList(bytes)

    /** Serializes a list of [DhtPeer] entries into BEP-5 compact 26-byte node format. */
    fun serializeCompactNodes(nodes: List<DhtPeer>): ByteArray = routing.serializeCompactNodes(nodes)

    /** Returns loopback or local testbed peer endpoints for offline/emulator testing. */
    fun getLocalPeers(): List<DhtPeer> = routing.getLocalPeers()

    /** Resolves bootstrap [hosts] into socket addresses while keeping hostnames unresolved when Tor is enabled. */
    suspend fun resolveBootstrapNodes(hosts: List<Pair<String, Int>> = BOOTSTRAP_HOSTS): List<InetSocketAddress> =
        routing.resolveBootstrapNodes(hosts)

    /** Configures custom local or testbed bootstrap [endpoints], clears caches, and triggers bootstrap retries. */
    fun reconfigureCustomBootstrap(endpoints: List<Pair<String, Int>>) = routing.reconfigureCustomBootstrap(endpoints)

    override suspend fun rebootstrap(force: Boolean): Boolean = routing.rebootstrap(force)

    /** Bootstraps the routing table from cached peers, local testbed peers, and public DHT routers. */
    suspend fun bootstrap() = routing.bootstrap()

    /** Sends a KRPC [query] to [targetAddress] and returns the detailed [QueryResult] outcome. */
    suspend fun sendQueryWithResult(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): QueryResult = transport.sendQueryWithResult(targetAddress, query, timeoutMs)

    /** Sends a KRPC [query] to [targetAddress] and returns the [KrpcMessage.Response] on success or `null`. */
    open suspend fun sendQuery(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = TIMEOUT_MS
    ): KrpcMessage.Response? {
        val res = sendQueryWithResult(targetAddress, query, timeoutMs)
        return (res as? QueryResult.Success)?.response
    }

    /** Returns up to [count] peers from the routing table sorted by Kademlia XOR distance to [target]. */
    fun findClosestNodes(target: ByteArray, count: Int = K): List<DhtPeer> = routing.findClosestNodes(target, count)

    internal suspend fun iterativeFindClosestNodes(target: ByteArray, k: Int = replicationK): List<DhtPeer> =
        routing.iterativeFindClosestNodes(target, k)

    override suspend fun preWarmTarget(target: ByteArray): List<PeerContact> = routing.preWarmTarget(target)

    override fun preWarmTargetAsync(target: ByteArray): Job = routing.preWarmTargetAsync(target)

    override fun clearTargetShortcuts(target: ByteArray) = bep44Storage.clearTargetShortcuts(target)

    override suspend fun verifyMutableStored(
        target: ByteArray,
        expectedValue: ByteArray?,
        minSeq: Long,
        salt: ByteArray?,
        timeoutMs: Long
    ): Boolean = bep44Storage.verifyMutableStored(target, expectedValue, minSeq, salt, timeoutMs)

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

    override suspend fun samplePopulatedTargets(maxTargets: Int): List<ByteArray> =
        bep44Storage.samplePopulatedTargets(maxTargets)
}
