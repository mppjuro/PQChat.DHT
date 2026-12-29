package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.DhtNodeCacheDao
import org.pqchat.dht.data.db.DhtNodeCacheEntity
import org.pqchat.dht.dht.krpc.KrpcMessage
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Kademlia leaf-mode routing table, subnet-diversified peer discovery, persistent
 * fastest-node cache, and iterative `find_node` target pre-warming coordinator.
 */
class KademliaRoutingTable(
    private val nodeCacheDao: DhtNodeCacheDao? = null,
    private val autoBootstrap: Boolean = true,
    private val scope: CoroutineScope,
    private val transport: KrpcUdpTransport,
    private val myNodeIdProvider: () -> ByteArray,
    private val replicationKProvider: () -> Int,
    private val sendQueryProvider: suspend (InetSocketAddress, KrpcMessage.Query, Long) -> KrpcMessage.Response?,
    private val preWarmTargetProvider: suspend (ByteArray) -> List<PeerContact>,
    private val logInfo: (String, String) -> Unit
) {
    /** Active list of validated Kademlia DHT peers in the leaf routing table. */
    val routingTable = CopyOnWriteArrayList<DhtLeafNode.DhtPeer>()

    /** Map of peer socket addresses to their smoothed RTT and last-seen metadata. */
    val fastestNodesMap = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()

    /** LRU cache mapping 20-byte target hashes to pre-warmed closest peers. */
    val targetRouteCache = DhtLeafNode.TargetRouteCache()

    /** Set of resolved IPv4 addresses belonging to known public bootstrap routers. */
    val bootstrapRouterIps: MutableSet<String> = ConcurrentHashMap.newKeySet()

    private var bootstrapJob: Job? = null
    private val isBootstrapping = AtomicBoolean(false)
    private val lastBootstrapTime = AtomicLong(0L)
    private val inFlightPreWarms = ConcurrentHashMap<String, CompletableDeferred<List<PeerContact>>>()

    /** Returns the number of active peers in [routingTable], floored at 8 in loopback test mode. */
    fun getActivePeerCount(): Int =
        if (DhtLeafNode.isTestLoopbackMode) routingTable.size.coerceAtLeast(8) else routingTable.size

    /** Returns `true` if [address] matches a configured public bootstrap router hostname or resolved IP. */
    fun isBootstrapRouter(address: InetSocketAddress): Boolean {
        if (DhtLeafNode.BOOTSTRAP_HOSTS.any { it.first.equals(address.hostString, ignoreCase = true) }) return true
        val ip = address.address?.hostAddress ?: return false
        return bootstrapRouterIps.contains(ip)
    }

    /** Returns up to [DhtLeafNode.MAX_CACHED_NODES] responsive peers sorted by ascending RTT. */
    fun getCachedFastestNodes(): List<DhtLeafNode.DhtPeer> {
        val list = fastestNodesMap.values.sortedBy { it.rttMs }.take(DhtLeafNode.MAX_CACHED_NODES)
        return if (DhtLeafNode.isLocalTestbedActive()) {
            list.filter { DhtLeafNode.isLoopbackOrLocal(it.address) }
        } else {
            list
        }
    }

    /** Hydrates [fastestNodesMap] and [routingTable] from the Room `nodeCacheDao` on startup. */
    suspend fun loadCachedNodesFromDb() = withContext(Dispatchers.IO) {
        if (DhtLeafNode.isLocalTestbedActive()) return@withContext
        if (transport.torProxyConfig?.enabled == true) return@withContext
        val dao = nodeCacheDao ?: return@withContext
        try {
            val cachedEntities = dao.getFastestNodes(DhtLeafNode.MAX_CACHED_NODES)
            for (entity in cachedEntities) {
                val ip = parseNumericInetAddress(entity.ip) ?: continue
                val addr = InetSocketAddress(ip, entity.port)
                val nodeId = if (entity.nodeIdHex != null && entity.nodeIdHex.length == 40) {
                    CryptoUtils.fromHex(entity.nodeIdHex)
                } else {
                    CryptoUtils.secureRandomBytes(20)
                }
                val peer = DhtLeafNode.DhtPeer(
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

    internal fun parseNumericInetAddress(raw: String): InetAddress? {
        val trimmed = raw.trim().removePrefix("[").removeSuffix("]")
        if (trimmed.isEmpty()) return null
        val ipv4Parts = trimmed.split('.')
        if (ipv4Parts.size == 4) {
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val octet = ipv4Parts[i].toIntOrNull() ?: return null
                if (octet !in 0..255) return null
                bytes[i] = octet.toByte()
            }
            return InetAddress.getByAddress(bytes)
        }
        if (':' in trimmed && trimmed.all { it in "0123456789abcdefABCDEF:." }) {
            return try {
                InetAddress.getByName(trimmed)
            } catch (_: Exception) {
                null
            }
        }
        return null
    }

    /** Records a successful KRPC reply from [address] with [rttMs], updating RTT caches and Room persistence. */
    fun recordNodeSuccess(
        address: InetSocketAddress,
        rttMs: Long,
        nodeId: ByteArray? = null
    ) {
        if (DhtLeafNode.isLocalTestbedActive() && !DhtLeafNode.isLoopbackOrLocal(address)) {
            return
        }
        val nId = if (nodeId != null && nodeId.size == 20) nodeId else ByteArray(20)
        val peer = DhtLeafNode.DhtPeer(
            nodeId = nId,
            address = address,
            lastSeen = System.currentTimeMillis(),
            rttMs = rttMs
        )
        recordNodeSuccessInternal(peer, persistToDb = true)
    }

    private fun recordNodeSuccessInternal(peer: DhtLeafNode.DhtPeer, persistToDb: Boolean) {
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
        if (fastestNodesMap.size > DhtLeafNode.MAX_CACHED_NODES * 2) {
            val toKeep = fastestNodesMap.values.sortedBy { it.rttMs }.take(DhtLeafNode.MAX_CACHED_NODES).map { it.address }.toSet()
            fastestNodesMap.keys.retainAll(toKeep)
        }

        if (peer.nodeId.any { it != 0.toByte() } || peer.address.port > 0) {
            synchronized(DhtLeafNode.sharedCacheLock) {
                val existing = DhtLeafNode.sharedLivePeerCache.indexOfFirst { it.address == peer.address }
                if (existing >= 0) {
                    DhtLeafNode.sharedLivePeerCache[existing] = peer
                } else {
                    if (DhtLeafNode.sharedLivePeerCache.size >= 64) {
                        DhtLeafNode.sharedLivePeerCache.removeAt(0)
                    }
                    DhtLeafNode.sharedLivePeerCache.add(peer)
                }
            }
        }

        if (persistToDb && nodeCacheDao != null) {
            val hostStr = peer.address.address?.hostAddress ?: peer.address.hostString
            val entity = DhtNodeCacheEntity(
                ip = hostStr,
                port = peer.address.port,
                lastSeen = peer.lastSeen,
                rttMs = peer.rttMs,
                nodeIdHex = if (peer.nodeId.any { it != 0.toByte() }) CryptoUtils.toHex(peer.nodeId) else null
            )
            scope.launch {
                try {
                    nodeCacheDao.upsertAndTrim(entity, DhtLeafNode.MAX_CACHED_NODES)
                } catch (_: Exception) {
                }
            }
        }
    }

    /** Validates that a discovered peer's [nodeId] and IPv4 [address] are well-formed, non-self, and routable. */
    fun isValidDiscoveredPeer(
        nodeId: ByteArray,
        address: InetSocketAddress,
        isLocalMode: Boolean = DhtLeafNode.isLocalTestbedActive()
    ): Boolean {
        if (nodeId.size != 20) return false
        if (nodeId.all { it == 0.toByte() }) return false
        if (nodeId.contentEquals(myNodeIdProvider())) return false
        if (address.port !in 1..65535) return false
        val ip = address.address ?: return false
        if (ip !is java.net.Inet4Address) return false
        if (ip.isAnyLocalAddress || ip.isMulticastAddress || ip.isLinkLocalAddress) return false
        if (isLocalMode && !DhtLeafNode.isLoopbackOrLocal(address)) return false
        return true
    }

    /** Parses BEP-5 compact [nodesBytes] and inserts valid, non-bootstrap peers into [candidatePool]. */
    fun ingestDiscoveredNodes(
        nodesBytes: ByteArray,
        candidatePool: MutableMap<InetSocketAddress, DhtLeafNode.DhtPeer>,
        isLocalMode: Boolean
    ) {
        val discovered = parseCompactNodesList(nodesBytes)
        discovered.forEach { node ->
            if ((!isLocalMode || DhtLeafNode.isLoopbackOrLocal(node.address)) &&
                !isBootstrapRouter(node.address) &&
                node.nodeId.any { b -> b != 0.toByte() }
            ) {
                candidatePool.putIfAbsent(node.address, node)
            }
        }
    }

    /** Adds a validated peer to [routingTable] while enforcing per-subnet (`/24`) and capacity limits. */
    fun addPeer(nodeId: ByteArray, address: InetSocketAddress) {
        if (!isValidDiscoveredPeer(nodeId, address)) {
            return
        }
        val peer = DhtLeafNode.DhtPeer(nodeId, address)
        if (!DhtLeafNode.isLoopbackOrLocal(address)) {
            val subnet = DhtLeafNode.getSubnet24Prefix(address)
            val subnetCount = routingTable.count {
                !DhtLeafNode.isLoopbackOrLocal(it.address) && DhtLeafNode.getSubnet24Prefix(it.address) == subnet
            }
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

    /** Parses BEP-5 compact 26-byte node entries, applies Sybil `/24` diversity caps, and populates [routingTable]. */
    fun parseCompactNodesList(bytes: ByteArray): List<DhtLeafNode.DhtPeer> {
        val count = bytes.size / 26
        val list = ArrayList<DhtLeafNode.DhtPeer>(count)
        val isLocalMode = DhtLeafNode.isLocalTestbedActive()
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
            if (!DhtLeafNode.isLoopbackOrLocal(addr)) {
                val subnet = DhtLeafNode.getSubnet24Prefix(addr)
                val current = subnetCounts[subnet] ?: 0
                if (current >= 2) {
                    continue
                }
                subnetCounts[subnet] = current + 1
            }
            addPeer(nodeId, addr)
            list.add(DhtLeafNode.DhtPeer(nodeId, addr))
        }
        return list
    }

    /** Parses BEP-5 compact [bytes] and ingests discovered peers into [routingTable]. */
    fun parseCompactNodes(bytes: ByteArray) {
        parseCompactNodesList(bytes)
    }

    /** Serializes [nodes] into BEP-5 compact 26-byte `(nodeId, IPv4, port)` wire format. */
    fun serializeCompactNodes(nodes: List<DhtLeafNode.DhtPeer>): ByteArray {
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

    /** Returns local loopback or testbed endpoints configured via [DhtLeafNode.customBootstrapEndpoints] or defaults. */
    fun getLocalPeers(): List<DhtLeafNode.DhtPeer> {
        val baseEndpoints = if (DhtLeafNode.isLocalTestbedActive()) {
            listOf(
                Pair("10.0.2.2", DhtLeafNode.DEFAULT_DHT_PORT),
                Pair("10.0.2.2", 49161),
                Pair("10.0.2.2", 49162),
                Pair("127.0.0.1", DhtLeafNode.DEFAULT_DHT_PORT),
                Pair("127.0.0.1", 49161),
                Pair("127.0.0.1", 49162),
                Pair("10.0.2.15", DhtLeafNode.DEFAULT_DHT_PORT),
                Pair("10.0.2.16", DhtLeafNode.DEFAULT_DHT_PORT),
                Pair("10.0.2.17", DhtLeafNode.DEFAULT_DHT_PORT)
            )
        } else {
            listOf(Pair("127.0.0.1", DhtLeafNode.DEFAULT_DHT_PORT))
        }
        val localEndpoints = if (DhtLeafNode.customBootstrapEndpoints.isNotEmpty()) {
            DhtLeafNode.customBootstrapEndpoints
        } else {
            baseEndpoints
        }
        return localEndpoints.mapNotNull { (ipStr, p) ->
            try {
                val addr = InetAddress.getByName(ipStr)
                if (addr is java.net.Inet4Address) DhtLeafNode.DhtPeer(ByteArray(20), InetSocketAddress(addr, p)) else null
            } catch (_: Exception) {
                null
            }
        }
    }

    /**
     * Resolves bootstrap [hosts] into [InetSocketAddress] entries, deferring DNS resolution to Tor when Tor is active.
     */
    suspend fun resolveBootstrapNodes(hosts: List<Pair<String, Int>> = DhtLeafNode.BOOTSTRAP_HOSTS): List<InetSocketAddress> =
        withContext(Dispatchers.IO) {
            val list = mutableListOf<InetSocketAddress>()
            if (transport.torProxyConfig?.enabled != true) {
                for (peer in getLocalPeers()) {
                    list.add(peer.address)
                }
            }
            if (DhtLeafNode.isLocalTestbedActive()) {
                return@withContext list
            }
            if (transport.torProxyConfig?.enabled == true) {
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

    /**
     * Replaces bootstrap endpoints with [endpoints], resets routing caches, and starts background bootstrap retries.
     */
    fun reconfigureCustomBootstrap(endpoints: List<Pair<String, Int>>) {
        DhtLeafNode.customBootstrapEndpoints = endpoints
        val isLocal = endpoints.isNotEmpty() && endpoints.all { (h, _) ->
            h == "10.0.2.2" || h == "127.0.0.1" || h == "localhost" ||
                h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("172.")
        }
        if (isLocal) {
            DhtLeafNode.isLocalTestbedMode = true
        }
        routingTable.clear()
        fastestNodesMap.clear()
        targetRouteCache.clear()
        startBootstrapWithRetry()
    }

    /**
     * Re-bootstraps the routing table when starved or when [force] is `true`, returning whether the table is healthy.
     */
    suspend fun rebootstrap(force: Boolean = false): Boolean = withContext(Dispatchers.IO) {
        val isLocalMode = DhtLeafNode.isLocalTestbedActive()
        if (DhtLeafNode.isTestLoopbackMode || (isLocalMode && !force)) return@withContext true
        val now = System.currentTimeMillis()
        if (!force && routingTable.size >= DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE && (now - lastBootstrapTime.get()) < 20_000L) {
            return@withContext true
        }
        if (!isBootstrapping.compareAndSet(false, true)) {
            return@withContext false
        }
        try {
            logInfo(DhtLeafNode.TAG, "[PQChat] rebootstrap triggered (force=$force, routingTableSize=${routingTable.size}, fastestNodes=${fastestNodesMap.size})")
            bootstrap()
            lastBootstrapTime.set(System.currentTimeMillis())
            routingTable.size >= DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE
        } catch (_: Exception) {
            false
        } finally {
            isBootstrapping.set(false)
        }
    }

    /**
     * Launches an asynchronous bootstrap loop that retries up to 8 times until [routingTable] reaches healthy size.
     */
    fun startBootstrapWithRetry() {
        bootstrapJob?.cancel()
        bootstrapJob = scope.launch {
            repeat(8) { attempt ->
                bootstrap()
                if (routingTable.size >= DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE || !isActive) return@launch
                if (attempt < 7) delay(1200L)
            }
        }
    }

    /**
     * Queries cached fastest nodes, local peers, and public bootstrap routers with `find_node` to populate [routingTable].
     */
    suspend fun bootstrap() = withContext(Dispatchers.IO) {
        if (DhtLeafNode.isTestLoopbackMode) return@withContext
        val isLocal = DhtLeafNode.isLocalTestbedActive()
        val cached = (getCachedFastestNodes() + (if (!isLocal) DhtLeafNode.sharedLivePeerCache.take(16) else emptyList()))
            .filter { !isLocal || DhtLeafNode.isLoopbackOrLocal(it.address) }
            .distinctBy { it.address }
        val randomTarget = CryptoUtils.secureRandomBytes(20)

        val localNodes = if (transport.torProxyConfig?.enabled == true) emptyList() else getLocalPeers().map { it.address }
        val localJobs = localNodes.map { node ->
            launch {
                try {
                    val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), randomTarget)
                    sendQueryProvider(node, query, if (isLocal) 1200L else 1000L).let {}
                } catch (_: Exception) {
                }
            }
        }

        val cachedJobs = if (cached.isNotEmpty()) {
            println("[PQChat] Bootstrapping from ${cached.size} cached DHT nodes...")
            cached.take(16).map { peer ->
                launch {
                    try {
                        val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), randomTarget)
                        sendQueryProvider(peer.address, query, if (isLocal) 1200L else DhtLeafNode.TIMEOUT_MS).let {}
                    } catch (_: Exception) {
                    }
                }
            }
        } else emptyList()

        val bootstrapNodes = if (isLocal) emptyList() else resolveBootstrapNodes()
        val initialJobs = bootstrapNodes.map { bootstrapNode ->
            launch {
                try {
                    val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), randomTarget)
                    sendQueryProvider(bootstrapNode, query, DhtLeafNode.BOOTSTRAP_TIMEOUT_MS).let {}
                } catch (_: Exception) {
                }
            }
        }

        (localJobs + cachedJobs + initialJobs).joinAll()

        val queried = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        queried.addAll(bootstrapNodes)
        queried.addAll(localNodes)

        var rounds = 0
        while (routingTable.size < DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE && rounds < 4) {
            rounds++
            val peersToQuery = routingTable.filter { it.address !in queried && !isBootstrapRouter(it.address) }.take(16)
            if (peersToQuery.isEmpty()) {
                if (!isLocal && bootstrapNodes.isNotEmpty() && rounds < 3) {
                    val secondTarget = CryptoUtils.secureRandomBytes(20)
                    val extraJobs = bootstrapNodes.map { node ->
                        launch {
                            try {
                                val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), secondTarget)
                                sendQueryProvider(node, query, DhtLeafNode.BOOTSTRAP_TIMEOUT_MS).let {}
                            } catch (_: Exception) {
                            }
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
                        val waveTarget = if (isLocal) CryptoUtils.secureRandomBytes(20) else randomTarget
                        val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), waveTarget)
                        sendQueryProvider(peer.address, query, if (isLocal) 1200L else DhtLeafNode.TIMEOUT_MS).let {}
                    } catch (_: Exception) {
                    }
                }
            }
            waveJobs.joinAll()
        }
    }

    /**
     * Returns up to [count] peers from [routingTable] ordered by ascending XOR distance to [target].
     */
    fun findClosestNodes(target: ByteArray, count: Int = DhtLeafNode.K): List<DhtLeafNode.DhtPeer> {
        return routingTable.sortedWith { a, b ->
            val distA = DhtLeafNode.xorDistance(a.nodeId, target)
            val distB = DhtLeafNode.xorDistance(b.nodeId, target)
            DhtLeafNode.compareBytes(distA, distB)
        }.take(count)
    }

    /**
     * Runs an iterative Kademlia `find_node` traversal for [target] and caches the [k] closest subnet-diversified peers.
     */
    suspend fun iterativeFindClosestNodes(target: ByteArray, k: Int = replicationKProvider()): List<DhtLeafNode.DhtPeer> =
        withContext(Dispatchers.IO) {
            if (!transport.hasActiveTransport) {
                return@withContext emptyList()
            }
            val isLocalMode = DhtLeafNode.isLocalTestbedActive()
            val localPeers = getLocalPeers()
            val cachedRoute = targetRouteCache[target] ?: emptyList()
            val routingPeers = findClosestNodes(target, count = maxOf(16, k * 2))
            val cachedFastest = getCachedFastestNodes()

            val swarmPeers = (cachedRoute + routingPeers + cachedFastest)
                .filter { !isBootstrapRouter(it.address) }
                .filter { !isLocalMode || DhtLeafNode.isLoopbackOrLocal(it.address) }
                .distinctBy { it.address }

            val initialPeers = if (swarmPeers.isNotEmpty()) {
                swarmPeers
            } else if (localPeers.isNotEmpty()) {
                localPeers
            } else if (autoBootstrap && !isLocalMode) {
                resolveBootstrapNodes().map { DhtLeafNode.DhtPeer(CryptoUtils.secureRandomBytes(20), it) }
            } else {
                emptyList()
            }

            if (initialPeers.isEmpty() || transport.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
                return@withContext emptyList()
            }

            val isLiveNetwork = !isLocalMode && initialPeers.any { !DhtLeafNode.isLoopbackOrLocal(it.address) }
            val maxHops = if (isLiveNetwork) 5 else 3

            val candidatePool = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()
            initialPeers.forEach { candidatePool[it.address] = it }

            val queriedAddresses = ConcurrentHashMap.newKeySet<InetSocketAddress>()
            val verifiedNodes = ConcurrentHashMap<InetSocketAddress, DhtLeafNode.DhtPeer>()

            for (hop in 1..maxHops) {
                val unqueried = candidatePool.values
                    .filter { it.address !in queriedAddresses && (candidatePool.size <= 3 || !isBootstrapRouter(it.address)) }
                    .sortedWith { a, b ->
                        val distA = DhtLeafNode.xorDistance(a.nodeId, target)
                        val distB = DhtLeafNode.xorDistance(b.nodeId, target)
                        DhtLeafNode.compareBytes(distA, distB)
                    }

                if (unqueried.isEmpty()) break

                val batchCount = if (hop == 1) minOf(20, unqueried.size) else minOf(8, unqueried.size)
                val currentHopNodes = if (isLiveNetwork) {
                    DhtLeafNode.diversifyCandidatesBySubnet(unqueried, count = batchCount, maxPerSubnet = 2)
                } else {
                    unqueried.take(batchCount)
                }

                if (currentHopNodes.isEmpty()) break

                currentHopNodes.forEach { queriedAddresses.add(it.address) }

                coroutineScope {
                    val queryTimeout = if (isLocalMode) 1200L else 2500L
                    val findNodeSemaphore = Semaphore(if (isLocalMode) 6 else Bep44MutableStorage.LIVE_HOP_CONCURRENCY)
                    val hopResponses = AtomicInteger(0)
                    val hopJobs = currentHopNodes.map { peer ->
                        launch {
                            findNodeSemaphore.withPermit {
                                try {
                                    val query = KrpcMessage.createFindNodeQuery(myNodeIdProvider(), target)
                                    val resp = sendQueryProvider(peer.address, query, queryTimeout)
                                    if (resp != null) {
                                        hopResponses.incrementAndGet()
                                        val respId = resp.responseData["id"] as? ByteArray
                                        if (respId != null && respId.size == 20 && !isBootstrapRouter(peer.address)) {
                                            val verifiedPeer = DhtLeafNode.DhtPeer(respId, peer.address)
                                            verifiedNodes[peer.address] = verifiedPeer
                                            addPeer(respId, peer.address)
                                        }
                                        val nodesBytes = resp.responseData["nodes"] as? ByteArray
                                        if (nodesBytes != null) {
                                            ingestDiscoveredNodes(nodesBytes, candidatePool, isLocalMode)
                                        }
                                    }
                                } catch (_: Exception) {
                                }
                            }
                        }
                    }
                    val minHopResponses = minOf(currentHopNodes.size, maxOf(3, currentHopNodes.size / 2))
                    val hopMaxWaitMs = if (isLocalMode) 900L else 1500L
                    val hopStartMs = System.currentTimeMillis()
                    var quorumReachedAtMs = -1L
                    while (hopJobs.any { it.isActive }) {
                        val now = System.currentTimeMillis()
                        val elapsed = now - hopStartMs
                        val respCount = hopResponses.get()
                        if (respCount >= minHopResponses) {
                            if (quorumReachedAtMs < 0L) quorumReachedAtMs = now
                            if (now - quorumReachedAtMs >= 250L) break
                        } else if (respCount > 0 && elapsed >= hopMaxWaitMs) {
                            break
                        } else if (elapsed >= queryTimeout + 50L) {
                            break
                        }
                        delay(15L)
                    }
                    hopJobs.forEach { it.cancel() }
                }

                if (verifiedNodes.size >= k) {
                    val sortedVerified = verifiedNodes.values.sortedWith { a, b ->
                        DhtLeafNode.compareBytes(
                            DhtLeafNode.xorDistance(a.nodeId, target),
                            DhtLeafNode.xorDistance(b.nodeId, target)
                        )
                    }
                    val topK = sortedVerified.take(k)
                    val allTopKQueried = topK.all { it.address in queriedAddresses }
                    val farthestTopKDist = DhtLeafNode.xorDistance(topK.last().nodeId, target)
                    val hasCloserUnqueried = candidatePool.values.any {
                        it.address !in queriedAddresses &&
                            it.nodeId.any { b -> b != 0.toByte() } &&
                            DhtLeafNode.compareBytes(DhtLeafNode.xorDistance(it.nodeId, target), farthestTopKDist) < 0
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
                    val distA = DhtLeafNode.xorDistance(a.nodeId, target)
                    val distB = DhtLeafNode.xorDistance(b.nodeId, target)
                    DhtLeafNode.compareBytes(distA, distB)
                }

            val closest = if (isLiveNetwork) {
                DhtLeafNode.diversifyCandidatesBySubnet(filtered, count = k, maxPerSubnet = 2)
            } else {
                filtered.take(k)
            }

            if (closest.isNotEmpty()) {
                targetRouteCache.put(target, closest)
            }

            closest
        }

    /**
     * Pre-warms [targetRouteCache] for [target] using [iterativeFindClosestNodes] if not already cached.
     */
    suspend fun preWarmTarget(target: ByteArray): List<PeerContact> = withContext(Dispatchers.IO) {
        if (DhtLeafNode.isFastTestMode || DhtLeafNode.isTestLoopbackMode) return@withContext emptyList()
        val existing = targetRouteCache[target]
        if (!existing.isNullOrEmpty()) {
            return@withContext existing
        }
        val targetHex = CryptoUtils.toHex(target)
        val newDeferred = CompletableDeferred<List<PeerContact>>()
        val existingDeferred = inFlightPreWarms.putIfAbsent(targetHex, newDeferred)
        if (existingDeferred != null) {
            return@withContext existingDeferred.await()
        }
        try {
            val cached = targetRouteCache[target]
            val closest = if (!cached.isNullOrEmpty()) {
                cached
            } else {
                iterativeFindClosestNodes(target, k = 8).also {
                    logInfo(DhtLeafNode.TAG, "[PQChat] Pre-warmed target with ${it.size} closest nodes in TargetRouteCache")
                }
            }
            newDeferred.complete(closest)
            closest
        } catch (e: CancellationException) {
            newDeferred.complete(emptyList())
            throw e
        } catch (e: Throwable) {
            newDeferred.completeExceptionally(e)
            throw e
        } finally {
            inFlightPreWarms.remove(targetHex, newDeferred)
        }
    }

    /**
     * Launches a non-blocking background job to pre-warm [target] via `preWarmTargetProvider`.
     */
    fun preWarmTargetAsync(target: ByteArray): Job {
        if (DhtLeafNode.isFastTestMode) return CompletableDeferred<Unit>().apply { complete(Unit) }
        return scope.launch {
            try {
                preWarmTargetProvider(target).let {}
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Sends a lightweight KRPC `ping` query to a responsive peer to keep carrier NAT mappings alive.
     */
    suspend fun sendKeepalivePing(): Boolean = withContext(Dispatchers.IO) {
        if (DhtLeafNode.isTestLoopbackMode) return@withContext true
        val fallbackPeer = if (!DhtLeafNode.isLocalTestbedActive()) {
            resolveBootstrapNodes().firstOrNull()?.let { DhtLeafNode.DhtPeer(ByteArray(20), it) }
        } else null
        val targetPeer = getCachedFastestNodes().firstOrNull()
            ?: routingTable.firstOrNull()
            ?: getLocalPeers().firstOrNull()
            ?: fallbackPeer
            ?: return@withContext false

        try {
            val pingQuery = KrpcMessage.createPingQuery(myNodeIdProvider())
            val resp = sendQueryProvider(targetPeer.address, pingQuery, 2000L)
            resp != null
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Cancels active bootstrap jobs and clears [routingTable] and [fastestNodesMap].
     */
    fun clear() {
        bootstrapJob?.cancel()
        bootstrapJob = null
        routingTable.clear()
        fastestNodesMap.clear()
    }
}
