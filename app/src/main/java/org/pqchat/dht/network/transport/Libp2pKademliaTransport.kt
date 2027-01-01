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
import org.pqchat.dht.network.tor.Socks5Client
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Parallel libp2p Kademlia DHT transport (`/ipfs/kad/1.0.0`) implementing [DhtClient].
 *
 * Features:
 * - Multistream-select 1.0 + protobuf Kademlia RPCs (`PUT_VALUE`, `GET_VALUE`, `FIND_NODE`, `PING`)
 * - Strict 900-byte Ed25519 BEP-44 record compatibility (`Target = SHA-1(pk)`)
 * - `/libp2p/autonat/1.0.0` NAT reachability probing
 * - `/libp2p/circuit/relay/0.2.0/{hop,stop}` Circuit Relay v2 reservations & bidirectional stream splicing
 * - Fail-closed Tor SOCKS5 TCP tunneling (`ATYP 0x03`, zero DNS/clearnet leaks)
 */
class Libp2pKademliaTransport(
    identitySeed: ByteArray = CryptoUtils.secureRandomBytes(32),
    private val listenPort: Int = -1,
    /** Whether [rebootstrap] requires at least one known peer when auto-bootstrapping is enabled. */
    val autoBootstrap: Boolean = false,
    private val enableRelayHopService: Boolean = false,
    private val connectTimeoutMs: Int = 2500,
    private val readTimeoutMs: Int = 3500,
    private val clockProvider: () -> Long = { System.currentTimeMillis() },
    /** When `true` (default), all libp2p streams require `/noise` (`Noise_XX`) + `/yamux/1.0.0`. */
    val requireEncryptedTransport: Boolean = true
) : DhtClient {

    /**
     * Storage bounds and default public bootstrap endpoints for [Libp2pKademliaTransport].
     */
    companion object {
        /** Maximum number of BEP-44 records retained in the local LRU store. */
        const val MAX_LOCAL_RECORDS = 256

        /** Maximum number of direct-stream frames cached in the local inbox LRU map. */
        const val MAX_DIRECT_INBOX_RECORDS = 512

        /** Maximum number of peers tracked in the Kademlia routing table. */
        const val MAX_ROUTING_PEERS = 256

        /** Default public libp2p bootstrap host and port pairs. */
        val DEFAULT_LIBP2P_BOOTSTRAP_PEERS: List<Pair<String, Int>> = listOf(
            "bootstrap.libp2p.io" to 4001,
            "ipfs.io" to 4001
        )
    }

    private val myKeyPair = Ed25519Engine.generateKeyPairFromSeed(
        if (identitySeed.size == Ed25519Engine.SEED_SIZE) identitySeed.copyOf()
        else CryptoUtils.sha256(identitySeed).copyOf(Ed25519Engine.SEED_SIZE)
    )
    override val myNodeId: ByteArray = Ed25519Engine.computeTarget(myKeyPair.publicKey)

    /**
     * Routing and reachability descriptor for a remote libp2p peer.
     */
    data class Libp2pPeer(
        /** 20-byte Kademlia node identifier (`SHA-1(pk)`). */
        val nodeId: ByteArray,
        /** Direct TCP hostname or IP address of the peer. */
        val host: String,
        /** Direct TCP listen port of the peer. */
        val port: Int,
        /** Optional Circuit Relay v2 hop hostname if the peer is behind NAT. */
        val relayHost: String? = null,
        /** Optional Circuit Relay v2 hop TCP port if the peer is behind NAT. */
        val relayPort: Int? = null,
        /** Epoch timestamp in milliseconds when this peer was last observed. */
        var lastSeenMs: Long = System.currentTimeMillis()
    ) {
        /** Canonical deduplication key combining endpoint host/port, relay endpoint, and hex node ID. */
        val endpointKey: String
            get() = "${host}:${port}:${relayHost ?: ""}:${relayPort ?: 0}:${CryptoUtils.toHex(nodeId)}"
    }

    private class UpgradedStream(
        val socket: Socket,
        val input: InputStream,
        val output: OutputStream,
        val noise: NoiseSecureChannel? = null,
        val yamux: Libp2pYamuxSession? = null,
        val yamuxStream: Libp2pYamuxSession.YamuxStream? = null,
        val parent: UpgradedStream? = null
    ) : Closeable {
        fun shutdownOutput() {
            try {
                when {
                    yamuxStream != null -> yamuxStream.closeWrite()
                    noise != null -> noise.close()
                    else -> socket.shutdownOutput()
                }
            } catch (_: Throwable) {
            }
        }

        override fun close() {
            try {
                yamuxStream?.close()
            } catch (_: Throwable) {
            }
            try {
                yamux?.close()
            } catch (_: Throwable) {
            }
            try {
                noise?.close()
            } catch (_: Throwable) {
            }
            if (parent != null) {
                try {
                    parent.close()
                } catch (_: Throwable) {
                }
            } else {
                try {
                    socket.close()
                } catch (_: Throwable) {
                }
            }
        }
    }

    private data class RelayReservation(
        val peerId: ByteArray,
        val stopHost: String,
        val stopPort: Int,
        val standbyStream: UpgradedStream? = null,
        val lastRenewedMs: Long = System.currentTimeMillis()
    )

    private val isRunningFlag = AtomicBoolean(false)
    private var scope: CoroutineScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val acceptLock = Any()

    @Volatile
    private var serverSocket: ServerSocket? = null

    private var acceptJob: Job? = null
    private var boundListenPort: Int = if (listenPort > 0) listenPort else -1

    /** Bound local TCP listen port when the server socket is active, or the configured port fallback. */
    val localPort: Int
        get() = if (torProxyConfig?.bridgeOnly == true) -1 else serverSocket?.localPort ?: boundListenPort

    private val routingPeers = ConcurrentHashMap<String, Libp2pPeer>()
    private val directPeers = ConcurrentHashMap<String, Libp2pPeer>()
    private val localStoreLock = Any()
    private val localRecordStore = object : LinkedHashMap<String, DhtLeafNode.MutableItem>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DhtLeafNode.MutableItem>?): Boolean {
            return size > MAX_LOCAL_RECORDS
        }
    }
    private val directInboxLock = Any()
    private val directInboxStore = object : LinkedHashMap<String, DhtLeafNode.MutableItem>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DhtLeafNode.MutableItem>?): Boolean {
            return size > MAX_DIRECT_INBOX_RECORDS
        }
    }

    private val relayReservations = ConcurrentHashMap<String, RelayReservation>()
    private val activeRelayPeer = AtomicReference<Libp2pPeer?>(null)
    private val relayStandbyStreams = java.util.concurrent.CopyOnWriteArrayList<UpgradedStream>()

    @Volatile
    private var torProxyConfig: TorProxyConfig? = null
    private var socketRouteGeneration = 0L
    private val routeSockets = HashSet<Socket>()

    @Volatile
    private var _torTransportMode: TorTransportMode = TorTransportMode.DIRECT_UDP

    @Volatile
    private var _torDiagnosticMessage: String? = null

    @Volatile
    private var _replicationK: Int = DhtLeafNode.DEFAULT_K

    /** Controls whether direct `/pqchat/direct/1.0.0` frame pushing is permitted when routed over Tor (or explicitly allowed). */
    @Volatile
    var directStreamEnabled: Boolean = true

    /**
     * Controls whether `/pqchat/direct/1.0.0` direct peer-to-peer streams are permitted over clearnet
     * when Tor is disabled. Defaults to `false` to prevent direct IP-pairing metadata leaks.
     */
    @Volatile
    var allowClearnetDirectStream: Boolean = false

    /** Optional listener invoked when peer counts or Tor routing mode change so diagnostics stay current. */
    @Volatile
    internal var onStateChanged: (() -> Unit)? = null

    /** Returns `true` iff `/pqchat/direct/1.0.0` direct streams are currently permitted by policy. */
    fun isDirectStreamPermitted(): Boolean = directStreamEnabled && (isTorRoutingActive || allowClearnetDirectStream)

    /** True if the most recent outbound operation traversed a Circuit Relay v2 hop. */
    @Volatile
    var lastOperationUsedRelay: Boolean = false
        private set

    /** True if the most recent GET or PUT completed via the `/pqchat/direct/1.0.0` direct stream. */
    @Volatile
    var lastOperationUsedDirectStream: Boolean = false
        private set

    /** Error message from the most recent failed direct-stream attempt, or null if none. */
    @Volatile
    var lastDirectStreamError: String? = null
        private set

    /** Optional callback invoked immediately when a verified frame arrives over `/pqchat/direct/1.0.0`. */
    var onDirectFrameReceived: ((target: ByteArray, item: DhtLeafNode.MutableItem, packetType: TransportPacketType) -> Unit)? = null

    private val _autoNatStatus = MutableStateFlow(AutoNatStatus.UNKNOWN)
    /** Observable NAT reachability status determined via AutoNAT probes or relay reservations. */
    val autoNatStatus: StateFlow<AutoNatStatus> = _autoNatStatus.asStateFlow()

    private val _lastOperationMetrics = AtomicReference(DhtOpMetrics())
    private val _totalGetCalls = AtomicLong(0L)
    private val _totalPutCalls = AtomicLong(0L)
    private val _totalBytesSent = AtomicLong(0L)
    private val _totalBytesReceived = AtomicLong(0L)
    private val _totalDirectStreamPushes = AtomicLong(0L)
    private val _totalDirectStreamHits = AtomicLong(0L)

    /** Total number of successful direct-stream frame batch pushes. */
    val totalDirectStreamPushes: Long
        get() = _totalDirectStreamPushes.get()
    /** Total number of `getMutable` lookups satisfied directly from the local direct-stream inbox. */
    val totalDirectStreamHits: Long
        get() = _totalDirectStreamHits.get()

    override val lastOperationMetrics: DhtOpMetrics
        get() = _lastOperationMetrics.get()
    override val totalGetCalls: Long
        get() = _totalGetCalls.get()
    override val totalPutCalls: Long
        get() = _totalPutCalls.get()
    override val totalBytesSent: Long
        get() = _totalBytesSent.get()
    override val totalBytesReceived: Long
        get() = _totalBytesReceived.get()

    override var replicationK: Int
        get() = _replicationK
        set(value) {
            _replicationK = value.coerceIn(1, 32)
        }

    override fun setAdaptiveK(isMobileOrCgnat: Boolean) {
        _replicationK = if (isMobileOrCgnat) DhtLeafNode.CGNAT_LTE_K else DhtLeafNode.DEFAULT_K
    }

    override val isTorRoutingActive: Boolean
        get() = torProxyConfig?.enabled == true && _torTransportMode != TorTransportMode.DIRECT_UDP

    override val torTransportMode: TorTransportMode
        get() = _torTransportMode

    override val torDiagnosticMessage: String?
        get() = _torDiagnosticMessage

    @Synchronized
    override fun setTorProxy(config: TorProxyConfig?) {
        if (torProxyConfig == config) return
        torProxyConfig = config
        socketRouteGeneration++
        closeRouteSockets()
        if (config == null || !config.enabled) {
            _torTransportMode = TorTransportMode.DIRECT_UDP
            _torDiagnosticMessage = "Tor disabled: libp2p direct TCP streams active"
        } else if (config.socksPort <= 0) {
            _torTransportMode = TorTransportMode.BLOCKED_ERROR
            _torDiagnosticMessage = "Tor Fail-Closed: waiting for Tor SOCKS5 proxy before libp2p traffic"
        } else {
            _torTransportMode = TorTransportMode.SOCKS5_TCP
            _torDiagnosticMessage = if (config.bridgeOnly) "libp2p is using bridged Tor via SOCKS5"
            else "libp2p SOCKS5 TCP tunneling active via ${config.socksHost}:${config.socksPort}"
        }
        if (config?.bridgeOnly == true) closeListener()
        else if (isRunningFlag.get()) startListener()
        onStateChanged?.invoke()
    }

    @Synchronized
    override fun start() {
        if (!isRunningFlag.compareAndSet(false, true)) return
        if (scope.coroutineContext[Job]?.isActive != true) {
            scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        }
        if (torProxyConfig?.bridgeOnly != true) startListener()
    }

    private fun startListener() {
        if (listenPort >= 0 && serverSocket == null) {
            val ss = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(listenPort))
            }
            serverSocket = ss
            boundListenPort = ss.localPort
            acceptJob = scope.launch {
                while (isActive && !ss.isClosed) {
                    val client = try {
                        // Never take the route monitor while holding acceptLock. Closing the
                        // listener must be able to interrupt accept even during a route change.
                        synchronized(acceptLock) { if (ss.isClosed) null else ss.accept() } ?: break
                    } catch (_: Exception) {
                        break
                    }
                    synchronized(this@Libp2pKademliaTransport) {
                        if (serverSocket !== ss || torProxyConfig?.bridgeOnly == true) {
                            try { client.close() } catch (_: Throwable) {}
                        } else {
                            routeSockets.removeAll { it.isClosed }
                            routeSockets.add(client)
                            launch { handleIncomingSocket(client) }
                        }
                    }
                }
            }
        }
    }

    private fun closeListener() {
        // The JVM may defer the final descriptor close until a blocked accept returns.
        // Interrupt it first, then wait for the syscall before reporting bridge-only mode.
        serverSocket?.close()
        synchronized(acceptLock) {
            serverSocket = null
        }
        acceptJob?.cancel()
        acceptJob = null
    }

    private fun closeRouteSockets() {
        routeSockets.forEach { try { it.close() } catch (_: Throwable) {} }
        routeSockets.clear()
        relayStandbyStreams.forEach {
            try {
                it.close()
            } catch (_: Throwable) {
            }
        }
        relayStandbyStreams.clear()
        relayReservations.values.forEach {
            try {
                it.standbyStream?.close()
            } catch (_: Throwable) {
            }
        }
        relayReservations.clear()
    }

    /** Closes cached sockets and standby relay tunnels when the active network interface changes. */
    @Synchronized
    fun onNetworkInterfaceChanged() {
        socketRouteGeneration++
        closeRouteSockets()
        activeRelayPeer.set(null)
        onStateChanged?.invoke()
    }

    /** Closes cached sockets and standby relay tunnels immediately when connectivity is lost. */
    @Synchronized
    fun onNetworkInterfaceLost() {
        socketRouteGeneration++
        closeRouteSockets()
        activeRelayPeer.set(null)
        onStateChanged?.invoke()
    }

    @Synchronized
    override fun stop() {
        isRunningFlag.set(false)
        socketRouteGeneration++
        closeListener()
        closeRouteSockets()
        scope.cancel()
        onStateChanged?.invoke()
    }

    /** Inserts or refreshes a [Libp2pPeer] in the bounded Kademlia routing table. */
    fun addPeer(peer: Libp2pPeer) {
        val key = CryptoUtils.toHex(peer.nodeId)
        if (routingPeers.size >= MAX_ROUTING_PEERS && !routingPeers.containsKey(key)) {
            val oldest = routingPeers.entries.minByOrNull { it.value.lastSeenMs }?.key
            if (oldest != null) routingPeers.remove(oldest)
        }
        routingPeers[key] = peer
        onStateChanged?.invoke()
    }

    /** Registers a peer in the Kademlia routing table from raw socket and optional relay addresses. */
    fun addPeer(nodeId: ByteArray, address: InetSocketAddress, relayAddress: InetSocketAddress? = null) {
        val host = if (address.isUnresolved) address.hostName else (address.address?.hostAddress ?: address.hostString)
        val relayHost = relayAddress?.let {
            if (it.isUnresolved) it.hostName else (it.address?.hostAddress ?: it.hostString)
        }
        addPeer(Libp2pPeer(nodeId = nodeId.copyOf(), host = host, port = address.port, relayHost = relayHost, relayPort = relayAddress?.port))
    }

    /** Registers a Circuit Relay v2 hop peer and sets it as the active fallback relay. */
    fun addRelayPeer(relayNodeId: ByteArray, host: String, port: Int): Libp2pPeer {
        val relay = Libp2pPeer(nodeId = relayNodeId.copyOf(), host = host, port = port)
        addPeer(relay)
        activeRelayPeer.set(relay)
        return relay
    }

    /** Returns a snapshot of all peers currently in the Kademlia routing table. */
    fun getPeers(): List<Libp2pPeer> = routingPeers.values.toList()

    /** Registers a peer eligible for direct `/pqchat/direct/1.0.0` frame delivery. */
    fun registerDirectPeer(peer: Libp2pPeer) {
        directPeers[CryptoUtils.toHex(peer.nodeId)] = peer
        onStateChanged?.invoke()
    }

    /** Removes a previously registered direct peer identified by [nodeId]. */
    fun unregisterDirectPeer(nodeId: ByteArray) {
        directPeers.remove(CryptoUtils.toHex(nodeId))
        onStateChanged?.invoke()
    }

    /** Returns a snapshot of all registered direct-stream peers. */
    fun getDirectPeers(): List<Libp2pPeer> = directPeers.values.toList()

    /** Returns true if direct `/pqchat/direct/1.0.0` streaming is permitted by policy and a target peer is available. */
    fun hasDirectPeerAvailable(preferredPeer: Libp2pPeer? = null): Boolean =
        isDirectStreamPermitted() && (preferredPeer != null || directPeers.isNotEmpty())

    /**
     * Checks the local direct-stream inbox in O(1) for frames pushed directly over `/pqchat/direct/1.0.0`.
     */
    fun peekDirectInbox(
        target: ByteArray,
        salt: ByteArray? = null,
        minSeq: Long = -1L
    ): DhtLeafNode.MutableItem? {
        val hex = CryptoUtils.toHex(target)
        val item = synchronized(directInboxLock) { directInboxStore[hex] } ?: return null
        if (minSeq >= 0L && item.seq <= minSeq) return null
        if (salt != null && !(item.salt?.contentEquals(salt) == true)) return null
        if (salt == null && item.salt != null) return null
        return item
    }

    override fun getActivePeerCount(): Int {
        val routingKeys = routingPeers.keys
        val extraDirect = directPeers.keys.count { it !in routingKeys }
        return routingPeers.size + extraDirect
    }

    /** Signs and stores a mutable record directly in the local store for test scenarios. */
    fun storeLocalRecordForTest(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        sk: ByteArray,
        salt: ByteArray? = null
    ) {
        val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        val sig = Ed25519Engine.sign(sk, signData)
        synchronized(localStoreLock) {
            localRecordStore[CryptoUtils.toHex(target)] = DhtLeafNode.MutableItem(
                v = v.copyOf(),
                seq = seq,
                k = kp.publicKey,
                sig = sig,
                salt = salt?.copyOf(),
                token = null,
                nodesResponded = 1
            )
        }
    }

    override suspend fun rebootstrap(force: Boolean): Boolean {
        return getActivePeerCount() > 0 || !autoBootstrap
    }

    override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> {
        val closest = selectClosestPeers(target, count = 8)
        return closest.map { peer ->
            DhtLeafNode.DhtPeer(
                nodeId = peer.nodeId,
                address = InetSocketAddress.createUnresolved(peer.host, peer.port.coerceAtLeast(1))
            )
        }
    }

    override fun preWarmTargetAsync(target: ByteArray): Job = scope.launch {
        preWarmTarget(target)
    }

    // ==================== Stream Creation & Fail-Closed Tor ====================

    @Throws(IOException::class)
    private fun openStream(
        host: String,
        port: Int,
        connectTimeoutOverrideMs: Int = connectTimeoutMs,
        readTimeoutOverrideMs: Int = readTimeoutMs
    ): Socket {
        if (port <= 0 || host.isBlank()) {
            throw IOException("Invalid libp2p destination endpoint: $host:$port")
        }
        val (tor, generation) = synchronized(this) { torProxyConfig to socketRouteGeneration }
        if (tor != null && tor.enabled) {
            if (tor.socksPort <= 0) {
                throw IOException("Tor Fail-Closed: libp2p direct stream blocked while Tor is offline")
            }
            return try {
                val socks = Socks5Client(
                    proxyHost = tor.socksHost,
                    proxyPort = tor.socksPort,
                    connectTimeoutMs = connectTimeoutOverrideMs,
                    readTimeoutMs = readTimeoutOverrideMs
                )
                socks.connectTcp(host, port).also { registerRouteSocket(it, generation) }
            } catch (e: Exception) {
                throw IOException("Tor SOCKS5 TCP connect failed to $host:$port: ${e.message}", e)
            }
        }

        val socket = Socket()
        return try {
            registerRouteSocket(socket, generation)
            socket.soTimeout = readTimeoutOverrideMs
            socket.connect(InetSocketAddress(host, port), connectTimeoutOverrideMs)
            socket
        } catch (error: Exception) {
            try { socket.close() } catch (_: Throwable) {}
            throw error
        }
    }

    @Synchronized
    private fun registerRouteSocket(socket: Socket, generation: Long) {
        if (generation != socketRouteGeneration) {
            try { socket.close() } catch (_: Throwable) {}
            throw IOException("libp2p route changed during connection setup")
        }
        routeSockets.removeAll { it.isClosed }
        routeSockets.add(socket)
    }

    @Throws(IOException::class)
    private fun upgradeClientStream(
        input: InputStream,
        output: OutputStream,
        socket: Socket,
        parent: UpgradedStream? = null
    ): UpgradedStream {
        if (!requireEncryptedTransport) {
            return UpgradedStream(socket = socket, input = input, output = output, parent = parent)
        }
        var noise: NoiseSecureChannel? = null
        var yamux: Libp2pYamuxSession? = null
        return try {
            if (!Libp2pWireCodec.negotiateClient(input, output, Libp2pWireCodec.PROTOCOL_NOISE)) {
                throw IOException("Peer rejected mandatory ${Libp2pWireCodec.PROTOCOL_NOISE} security upgrade")
            }
            noise = Libp2pNoiseChannel.performClientHandshake(
                input = input,
                output = output,
                localIdentitySeed = myKeyPair.seed,
                localIdentityPublicKey = myKeyPair.publicKey
            )
            if (!Libp2pWireCodec.negotiateClient(noise.inputStream, noise.outputStream, Libp2pWireCodec.PROTOCOL_YAMUX)) {
                throw IOException("Peer rejected mandatory ${Libp2pWireCodec.PROTOCOL_YAMUX} muxer upgrade")
            }
            yamux = Libp2pYamuxSession(noise.inputStream, noise.outputStream)
            val yamuxStream = yamux.openClientStream(1)
            UpgradedStream(
                socket = socket,
                input = yamuxStream.inputStream,
                output = yamuxStream.outputStream,
                noise = noise,
                yamux = yamux,
                yamuxStream = yamuxStream,
                parent = parent
            )
        } catch (e: Exception) {
            try {
                yamux?.close()
            } catch (_: Throwable) {
            }
            try {
                noise?.close()
            } catch (_: Throwable) {
            }
            if (parent != null) {
                try {
                    parent.close()
                } catch (_: Throwable) {
                }
            } else {
                try {
                    socket.close()
                } catch (_: Throwable) {
                }
            }
            if (e is IOException) throw e
            throw IOException("libp2p Noise/Yamux client upgrade failed: ${e.message}", e)
        }
    }

    private fun upgradeServerStream(
        input: InputStream,
        output: OutputStream,
        socket: Socket,
        parent: UpgradedStream? = null
    ): UpgradedStream? {
        if (!requireEncryptedTransport) {
            return UpgradedStream(socket = socket, input = input, output = output, parent = parent)
        }
        var noise: NoiseSecureChannel? = null
        var yamux: Libp2pYamuxSession? = null
        return try {
            val sec = Libp2pWireCodec.negotiateServer(input, output, setOf(Libp2pWireCodec.PROTOCOL_NOISE))
                ?: return null
            if (sec != Libp2pWireCodec.PROTOCOL_NOISE) return null
            noise = Libp2pNoiseChannel.performServerHandshake(
                input = input,
                output = output,
                localIdentitySeed = myKeyPair.seed,
                localIdentityPublicKey = myKeyPair.publicKey
            )
            val mux = Libp2pWireCodec.negotiateServer(
                noise.inputStream,
                noise.outputStream,
                setOf(Libp2pWireCodec.PROTOCOL_YAMUX)
            ) ?: return null.also {
                try {
                    noise.close()
                } catch (_: Throwable) {
                }
            }
            if (mux != Libp2pWireCodec.PROTOCOL_YAMUX) {
                try {
                    noise.close()
                } catch (_: Throwable) {
                }
                return null
            }
            yamux = Libp2pYamuxSession(noise.inputStream, noise.outputStream)
            val yamuxStream = yamux.acceptServerStream()
            UpgradedStream(
                socket = socket,
                input = yamuxStream.inputStream,
                output = yamuxStream.outputStream,
                noise = noise,
                yamux = yamux,
                yamuxStream = yamuxStream,
                parent = parent
            )
        } catch (_: Exception) {
            try {
                yamux?.close()
            } catch (_: Throwable) {
            }
            try {
                noise?.close()
            } catch (_: Throwable) {
            }
            if (parent != null) {
                try {
                    parent.close()
                } catch (_: Throwable) {
                }
            } else {
                try {
                    socket.close()
                } catch (_: Throwable) {
                }
            }
            null
        }
    }

    @Throws(IOException::class)
    private fun openUpgradedStream(
        host: String,
        port: Int,
        connectTimeoutOverrideMs: Int = connectTimeoutMs,
        readTimeoutOverrideMs: Int = readTimeoutMs
    ): UpgradedStream {
        val sock = openStream(host, port, connectTimeoutOverrideMs, readTimeoutOverrideMs)
        sock.soTimeout = readTimeoutOverrideMs
        return upgradeClientStream(sock.getInputStream(), sock.getOutputStream(), sock)
    }

    @Throws(IOException::class)
    private fun connectToPeerWithRelayFallback(
        peer: Libp2pPeer,
        connectTimeoutOverrideMs: Int = connectTimeoutMs,
        readTimeoutOverrideMs: Int = readTimeoutMs
    ): Pair<UpgradedStream, Boolean> {
        if (peer.port > 0 && peer.host.isNotBlank()) {
            try {
                val direct = openUpgradedStream(peer.host, peer.port, connectTimeoutOverrideMs, readTimeoutOverrideMs)
                return direct to false
            } catch (directErr: IOException) {
                val rHost = peer.relayHost ?: activeRelayPeer.get()?.host
                val rPort = peer.relayPort ?: activeRelayPeer.get()?.port ?: 0
                if (rHost.isNullOrBlank() || rPort <= 0) {
                    throw directErr
                }
                return openRelayedUpgradedStream(rHost, rPort, peer.nodeId, connectTimeoutOverrideMs, readTimeoutOverrideMs) to true
            }
        }
        val rHost = peer.relayHost ?: activeRelayPeer.get()?.host
        val rPort = peer.relayPort ?: activeRelayPeer.get()?.port ?: 0
        if (rHost.isNullOrBlank() || rPort <= 0) {
            throw IOException("No direct port or Circuit Relay v2 endpoint available for peer")
        }
        return openRelayedUpgradedStream(rHost, rPort, peer.nodeId, connectTimeoutOverrideMs, readTimeoutOverrideMs) to true
    }

    /**
     * Opens a Circuit Relay v2 stream through [relayHost]:[relayPort] to [targetNodeId]
     * using `/libp2p/circuit/relay/0.2.0/hop`, establishing a nested end-to-end encrypted
     * Noise_XX + Yamux session over the spliced relay channel when [requireEncryptedTransport] is `true`.
     */
    @Throws(IOException::class)
    private fun openRelayedUpgradedStream(
        relayHost: String,
        relayPort: Int,
        targetNodeId: ByteArray,
        connectTimeoutOverrideMs: Int = connectTimeoutMs,
        readTimeoutOverrideMs: Int = readTimeoutMs
    ): UpgradedStream {
        val relayStream = openUpgradedStream(relayHost, relayPort, connectTimeoutOverrideMs, readTimeoutOverrideMs)
        try {
            relayStream.socket.soTimeout = readTimeoutOverrideMs
            if (!Libp2pWireCodec.negotiateClient(relayStream.input, relayStream.output, Libp2pWireCodec.PROTOCOL_RELAY_HOP)) {
                throw IOException("Relay peer rejected ${Libp2pWireCodec.PROTOCOL_RELAY_HOP}")
            }
            val connectReq = Libp2pWireCodec.encodeRelayHopMessage(
                Libp2pWireCodec.RelayHopMessage(
                    type = Libp2pWireCodec.RELAY_HOP_CONNECT,
                    peerId = targetNodeId
                )
            )
            sendWireFrame(relayStream.output, connectReq)
            val respBytes = receiveWireFrame(relayStream.input)
            val resp = Libp2pWireCodec.decodeRelayHopMessage(respBytes)
            if (resp.type != Libp2pWireCodec.RELAY_HOP_STATUS || resp.status != Libp2pWireCodec.RELAY_STATUS_OK) {
                throw IOException("Circuit Relay v2 CONNECT failed with status=${resp.status}")
            }
            lastOperationUsedRelay = true
            return upgradeClientStream(
                input = relayStream.input,
                output = relayStream.output,
                socket = relayStream.socket,
                parent = relayStream
            )
        } catch (e: Exception) {
            try {
                relayStream.close()
            } catch (_: Throwable) {
            }
            if (e is IOException) throw e
            throw IOException("Circuit Relay v2 error: ${e.message}", e)
        }
    }

    // ==================== AutoNAT & Circuit Relay v2 ====================

    /**
     * Sends a `/libp2p/autonat/1.0.0` dial-back probe to [peer] and updates [autoNatStatus].
     */
    suspend fun probeAutoNat(
        peer: Libp2pPeer,
        advertisedHost: String = "127.0.0.1",
        advertisedPort: Int = localPort.coerceAtLeast(0)
    ): AutoNatStatus = withContext(Dispatchers.IO) {
        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return@withContext AutoNatStatus.UNKNOWN
        }
        if (torProxyConfig?.bridgeOnly == true) return@withContext AutoNatStatus.PRIVATE
        var stream: UpgradedStream? = null
        try {
            stream = openUpgradedStream(peer.host, peer.port)
            stream.socket.soTimeout = readTimeoutMs
            if (!Libp2pWireCodec.negotiateClient(stream.input, stream.output, Libp2pWireCodec.PROTOCOL_AUTONAT)) {
                return@withContext _autoNatStatus.value
            }
            val req = Libp2pWireCodec.encodeAutoNatMessage(
                Libp2pWireCodec.AutoNatMessage(
                    type = Libp2pWireCodec.AUTONAT_DIAL,
                    dialHost = advertisedHost,
                    dialPort = advertisedPort
                )
            )
            sendWireFrame(stream.output, req)
            val resp = Libp2pWireCodec.decodeAutoNatMessage(receiveWireFrame(stream.input))
            val status = if (resp.status == Libp2pWireCodec.AUTONAT_OK) {
                AutoNatStatus.PUBLIC
            } else {
                AutoNatStatus.PRIVATE
            }
            _autoNatStatus.value = status
            status
        } catch (_: Exception) {
            AutoNatStatus.UNKNOWN
        } finally {
            try {
                stream?.close()
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Reserves a Circuit Relay v2 slot on [relay]. Keeps a standby tunnel open when [keepStandbyTunnel]
     * is true so NAT-blocked peers without an inbound listening port can accept relayed Kademlia RPCs.
     */
    suspend fun reserveCircuitRelay(
        relay: Libp2pPeer,
        advertisedLocalHost: String = "127.0.0.1",
        advertisedLocalPort: Int = localPort.coerceAtLeast(0),
        keepStandbyTunnel: Boolean = true
    ): Boolean = withContext(Dispatchers.IO) {
        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return@withContext false
        }
        val bridgeOnly = torProxyConfig?.bridgeOnly == true
        if (bridgeOnly && !keepStandbyTunnel) return@withContext false
        var stream: UpgradedStream? = null
        try {
            stream = openUpgradedStream(relay.host, relay.port)
            stream.socket.soTimeout = readTimeoutMs
            if (!Libp2pWireCodec.negotiateClient(stream.input, stream.output, Libp2pWireCodec.PROTOCOL_RELAY_HOP)) {
                stream.close()
                return@withContext false
            }
            val reserveReq = Libp2pWireCodec.encodeRelayHopMessage(
                Libp2pWireCodec.RelayHopMessage(
                    type = Libp2pWireCodec.RELAY_HOP_RESERVE,
                    peerId = myNodeId,
                    stopHost = if (bridgeOnly) "" else advertisedLocalHost,
                    stopPort = if (bridgeOnly) 0 else advertisedLocalPort
                )
            )
            sendWireFrame(stream.output, reserveReq)
            val resp = Libp2pWireCodec.decodeRelayHopMessage(receiveWireFrame(stream.input))
            if (resp.type != Libp2pWireCodec.RELAY_HOP_STATUS || resp.status != Libp2pWireCodec.RELAY_STATUS_OK) {
                stream.close()
                return@withContext false
            }

            activeRelayPeer.set(relay)
            _autoNatStatus.value = AutoNatStatus.RELAYED
            if (keepStandbyTunnel) {
                val activeStream = stream
                relayStandbyStreams.add(activeStream)
                activeStream.socket.soTimeout = 0
                scope.launch {
                    handleStandbyRelayTunnel(activeStream, relay, advertisedLocalHost, advertisedLocalPort)
                }
            } else {
                stream.close()
            }
            true
        } catch (_: Exception) {
            try {
                stream?.close()
            } catch (_: Throwable) {
            }
            false
        }
    }

    private suspend fun handleStandbyRelayTunnel(
        stream: UpgradedStream,
        relay: Libp2pPeer,
        advertisedLocalHost: String,
        advertisedLocalPort: Int
    ) {
        try {
            val selected = Libp2pWireCodec.negotiateServer(
                stream.input,
                stream.output,
                setOf(Libp2pWireCodec.PROTOCOL_RELAY_STOP)
            ) ?: run {
                stream.close()
                return
            }
            if (selected != Libp2pWireCodec.PROTOCOL_RELAY_STOP) {
                stream.close()
                return
            }
            val stopReq = Libp2pWireCodec.decodeRelayStopMessage(receiveWireFrame(stream.input))
            if (stopReq.type != Libp2pWireCodec.RELAY_STOP_CONNECT) {
                stream.close()
                return
            }
            sendWireFrame(
                stream.output,
                Libp2pWireCodec.encodeRelayStopMessage(
                    Libp2pWireCodec.RelayStopMessage(
                        type = Libp2pWireCodec.RELAY_STOP_STATUS,
                        peerId = myNodeId,
                        status = Libp2pWireCodec.RELAY_STATUS_OK
                    )
                )
            )
            // Re-establish another standby tunnel immediately so concurrent/subsequent relays stay ready
            if (isRunningFlag.get()) {
                scope.launch {
                    reserveCircuitRelay(relay, advertisedLocalHost, advertisedLocalPort, keepStandbyTunnel = true)
                }
            }
            val endToEnd = upgradeServerStream(
                input = stream.input,
                output = stream.output,
                socket = stream.socket,
                parent = stream
            ) ?: run {
                stream.close()
                return
            }
            handleUpgradedStream(endToEnd, alreadyAccepted = true)
        } catch (_: Exception) {
            try {
                stream.close()
            } catch (_: Throwable) {
            }
        } finally {
            relayStandbyStreams.remove(stream)
        }
    }

    // ==================== Server-Side RPC & Relay Handlers ====================

    private fun handleIncomingSocket(socket: Socket, alreadyAccepted: Boolean = false) {
        try {
            socket.soTimeout = readTimeoutMs.coerceAtLeast(3000)
            val upgraded = upgradeServerStream(socket.getInputStream(), socket.getOutputStream(), socket) ?: run {
                if (!alreadyAccepted) {
                    try {
                        socket.close()
                    } catch (_: Throwable) {
                    }
                }
                return
            }
            handleUpgradedStream(upgraded, alreadyAccepted = alreadyAccepted)
        } catch (_: Exception) {
            try {
                socket.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleUpgradedStream(stream: UpgradedStream, alreadyAccepted: Boolean = false) {
        try {
            stream.socket.soTimeout = readTimeoutMs.coerceAtLeast(3000)
            val supported = buildSet {
                add(Libp2pWireCodec.PROTOCOL_KAD)
                if (isDirectStreamPermitted()) add(Libp2pWireCodec.PROTOCOL_DIRECT_STREAM)
                add(Libp2pWireCodec.PROTOCOL_AUTONAT)
                add(Libp2pWireCodec.PROTOCOL_RELAY_STOP)
                if (enableRelayHopService) add(Libp2pWireCodec.PROTOCOL_RELAY_HOP)
            }
            val protocol = Libp2pWireCodec.negotiateServer(stream.input, stream.output, supported) ?: run {
                stream.close()
                return
            }

            when (protocol) {
                Libp2pWireCodec.PROTOCOL_KAD -> {
                    handleKadStream(stream)
                }

                Libp2pWireCodec.PROTOCOL_DIRECT_STREAM -> {
                    handleDirectStream(stream)
                }

                Libp2pWireCodec.PROTOCOL_AUTONAT -> {
                    handleAutoNatStream(stream)
                }

                Libp2pWireCodec.PROTOCOL_RELAY_HOP -> {
                    handleRelayHopStream(stream)
                }

                Libp2pWireCodec.PROTOCOL_RELAY_STOP -> {
                    handleRelayStopStream(stream)
                }

                else -> if (!alreadyAccepted) stream.close()
            }
        } catch (_: Exception) {
            try {
                stream.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleKadStream(stream: UpgradedStream) {
        val socket = stream.socket
        val input = stream.input
        val output = stream.output
        try {
            while (!socket.isClosed && isRunningFlag.get()) {
                val frame = try {
                    receiveWireFrame(input)
                } catch (_: Exception) {
                    break
                }
                val req = try {
                    Libp2pWireCodec.decodeKadRpc(frame)
                } catch (_: Exception) {
                    break
                }

                val resp = when (req.type) {
                    Libp2pWireCodec.KAD_PING -> Libp2pWireCodec.KadRpcMessage(type = Libp2pWireCodec.KAD_PING)

                    Libp2pWireCodec.KAD_FIND_NODE -> {
                        val lookupTarget = if (req.key.size == 20) req.key else CryptoUtils.sha1(req.key)
                        Libp2pWireCodec.KadRpcMessage(
                            type = Libp2pWireCodec.KAD_FIND_NODE,
                            key = req.key,
                            closerPeers = selectClosestPeers(lookupTarget, count = 16).map { it.toWirePeerInfo() }
                        )
                    }

                    Libp2pWireCodec.KAD_PUT_VALUE -> {
                        val rec = req.record
                        val target = rec?.key?.let { Libp2pWireCodec.extractTargetFromKadKey(it) }
                            ?: Libp2pWireCodec.extractTargetFromKadKey(req.key)
                        val decoded = if (rec != null && target != null) {
                            Libp2pWireCodec.decodeAndVerifySignedRecordValue(target, rec.value)
                        } else null

                        if (target != null && decoded != null) {
                            val hex = CryptoUtils.toHex(target)
                            synchronized(localStoreLock) {
                                val existing = localRecordStore[hex]
                                if (existing == null || decoded.seq >= existing.seq) {
                                    localRecordStore[hex] = DhtLeafNode.MutableItem(
                                        v = decoded.v,
                                        seq = decoded.seq,
                                        k = decoded.pk,
                                        sig = decoded.sig,
                                        salt = decoded.salt,
                                        token = null
                                    )
                                }
                            }
                            Libp2pWireCodec.KadRpcMessage(
                                type = Libp2pWireCodec.KAD_PUT_VALUE,
                                key = req.key,
                                record = rec
                            )
                        } else {
                            Libp2pWireCodec.KadRpcMessage(type = Libp2pWireCodec.KAD_PUT_VALUE, key = req.key)
                        }
                    }

                    Libp2pWireCodec.KAD_GET_VALUE -> {
                        val target = Libp2pWireCodec.extractTargetFromKadKey(req.key)
                        val stored = target?.let { t ->
                            synchronized(localStoreLock) { localRecordStore[CryptoUtils.toHex(t)] }
                        }
                        val wireRec = stored?.let { item ->
                            val encodedVal = Libp2pWireCodec.encodeSignedRecordValue(
                                v = item.v,
                                seq = item.seq,
                                pk = item.k,
                                sig = item.sig,
                                salt = item.salt
                            )
                            Libp2pWireCodec.KadRecord(key = req.key, value = encodedVal)
                        }
                        val lookupTarget = target ?: CryptoUtils.sha1(req.key)
                        Libp2pWireCodec.KadRpcMessage(
                            type = Libp2pWireCodec.KAD_GET_VALUE,
                            key = req.key,
                            record = wireRec,
                            closerPeers = selectClosestPeers(lookupTarget, count = 16).map { it.toWirePeerInfo() }
                        )
                    }

                    else -> Libp2pWireCodec.KadRpcMessage(type = req.type, key = req.key)
                }
                sendWireFrame(output, Libp2pWireCodec.encodeKadRpc(resp))
            }
        } finally {
            try {
                stream.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleDirectStream(stream: UpgradedStream) {
        val input = stream.input
        val output = stream.output
        try {
            val rawFirst = receiveWireFrame(input, maxLen = Libp2pWireCodec.MAX_DIRECT_MEDIA_MESSAGE_BYTES)
            val firstMsg = Libp2pWireCodec.decodeDirectStreamMessage(
                rawFirst,
                maxBytes = Libp2pWireCodec.MAX_DIRECT_MEDIA_MESSAGE_BYTES
            )
            val packetType = TransportPacketType.fromWireCode(firstMsg.packetTypeCode)

            if (firstMsg.type == Libp2pWireCodec.DIRECT_STREAM_MEDIA_PUSH) {
                if (firstMsg.target.size != 20) {
                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeDirectStreamMessage(
                            Libp2pWireCodec.DirectStreamMessage(
                                type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                                packetTypeCode = packetType.wireCode,
                                status = Libp2pWireCodec.DIRECT_STATUS_REJECTED_PAYLOAD,
                                acceptedCount = 0
                            )
                        )
                    )
                    return
                }
                val decoded = Libp2pWireCodec.decodeAndVerifySignedMediaRecordValue(firstMsg.target, firstMsg.recordValue)
                if (decoded == null) {
                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeDirectStreamMessage(
                            Libp2pWireCodec.DirectStreamMessage(
                                type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                                packetTypeCode = packetType.wireCode,
                                status = Libp2pWireCodec.DIRECT_STATUS_REJECTED_SIGNATURE,
                                acceptedCount = 0
                            )
                        )
                    )
                    return
                }
                val item = DhtLeafNode.MutableItem(
                    v = decoded.v,
                    seq = decoded.seq,
                    k = decoded.pk,
                    sig = decoded.sig,
                    salt = decoded.salt,
                    token = null,
                    nodesQueried = 1,
                    nodesResponded = 1,
                    lookupHops = 0
                )
                val hex = CryptoUtils.toHex(firstMsg.target)
                // Store unchunked media payloads solely in directInboxStore to keep localRecordStore strictly 900B BEP-44.
                synchronized(directInboxLock) {
                    val existing = directInboxStore[hex]
                    if (existing == null || item.seq >= existing.seq) {
                        directInboxStore[hex] = item
                    }
                }
                try {
                    onDirectFrameReceived?.invoke(firstMsg.target, item, packetType)
                } catch (_: Throwable) {
                }
                sendWireFrame(
                    output,
                    Libp2pWireCodec.encodeDirectStreamMessage(
                        Libp2pWireCodec.DirectStreamMessage(
                            type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                            packetTypeCode = packetType.wireCode,
                            totalFrames = 1,
                            status = Libp2pWireCodec.DIRECT_STATUS_OK,
                            acceptedCount = 1
                        )
                    )
                )
                return
            }

            if (firstMsg.type != Libp2pWireCodec.DIRECT_STREAM_PUSH ||
                firstMsg.totalFrames !in 1..Libp2pWireCodec.MAX_DIRECT_STREAM_FRAMES
            ) {
                sendWireFrame(
                    output,
                    Libp2pWireCodec.encodeDirectStreamMessage(
                        Libp2pWireCodec.DirectStreamMessage(
                            type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                            status = Libp2pWireCodec.DIRECT_STATUS_REJECTED_PAYLOAD,
                            acceptedCount = 0
                        )
                    )
                )
                return
            }

            val total = firstMsg.totalFrames
            val messages = ArrayList<Libp2pWireCodec.DirectStreamMessage>(total).apply {
                add(firstMsg)
            }
            for (idx in 1 until total) {
                messages.add(Libp2pWireCodec.decodeDirectStreamMessage(receiveWireFrame(input)))
            }

            val verifiedItems = ArrayList<Pair<ByteArray, DhtLeafNode.MutableItem>>(total)
            for (msg in messages) {
                if (msg.type != Libp2pWireCodec.DIRECT_STREAM_PUSH || msg.target.size != 20) {
                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeDirectStreamMessage(
                            Libp2pWireCodec.DirectStreamMessage(
                                type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                                status = Libp2pWireCodec.DIRECT_STATUS_REJECTED_PAYLOAD,
                                acceptedCount = 0
                            )
                        )
                    )
                    return
                }
                val decoded = Libp2pWireCodec.decodeAndVerifySignedRecordValue(msg.target, msg.recordValue)
                if (decoded == null) {
                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeDirectStreamMessage(
                            Libp2pWireCodec.DirectStreamMessage(
                                type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                                status = Libp2pWireCodec.DIRECT_STATUS_REJECTED_SIGNATURE,
                                acceptedCount = 0
                            )
                        )
                    )
                    return
                }
                verifiedItems.add(
                    msg.target.copyOf() to DhtLeafNode.MutableItem(
                        v = decoded.v,
                        seq = decoded.seq,
                        k = decoded.pk,
                        sig = decoded.sig,
                        salt = decoded.salt,
                        token = null,
                        nodesQueried = 1,
                        nodesResponded = 1,
                        lookupHops = 0
                    )
                )
            }

            for ((target, item) in verifiedItems) {
                val hex = CryptoUtils.toHex(target)
                synchronized(directInboxLock) {
                    val existing = directInboxStore[hex]
                    if (existing == null || item.seq >= existing.seq) {
                        directInboxStore[hex] = item
                    }
                }
                synchronized(localStoreLock) {
                    val existing = localRecordStore[hex]
                    if (existing == null || item.seq >= existing.seq) {
                        localRecordStore[hex] = item
                    }
                }
                try {
                    onDirectFrameReceived?.invoke(target, item, packetType)
                } catch (_: Throwable) {
                }
            }

            sendWireFrame(
                output,
                Libp2pWireCodec.encodeDirectStreamMessage(
                    Libp2pWireCodec.DirectStreamMessage(
                        type = Libp2pWireCodec.DIRECT_STREAM_ACK,
                        packetTypeCode = packetType.wireCode,
                        totalFrames = total,
                        status = Libp2pWireCodec.DIRECT_STATUS_OK,
                        acceptedCount = total
                    )
                )
            )
        } catch (_: Exception) {
        } finally {
            try {
                stream.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleAutoNatStream(stream: UpgradedStream) {
        val socket = stream.socket
        val input = stream.input
        val output = stream.output
        try {
            val req = Libp2pWireCodec.decodeAutoNatMessage(receiveWireFrame(input))
            if (req.type != Libp2pWireCodec.AUTONAT_DIAL) return
            val dialStatus = if (req.dialHost.isNotBlank() && req.dialPort > 0) {
                try {
                    openStream(req.dialHost, req.dialPort, 1000, 1000).use {
                        Libp2pWireCodec.AUTONAT_OK
                    }
                } catch (_: Exception) {
                    Libp2pWireCodec.AUTONAT_E_DIAL_ERROR
                }
            } else {
                Libp2pWireCodec.AUTONAT_E_DIAL_ERROR
            }
            val remoteObserved = (socket.remoteSocketAddress as? InetSocketAddress)?.let {
                "${it.address?.hostAddress ?: it.hostString}:${it.port}"
            } ?: ""
            sendWireFrame(
                output,
                Libp2pWireCodec.encodeAutoNatMessage(
                    Libp2pWireCodec.AutoNatMessage(
                        type = Libp2pWireCodec.AUTONAT_DIAL_RESPONSE,
                        status = dialStatus,
                        observedAddr = remoteObserved
                    )
                )
            )
        } finally {
            try {
                stream.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleRelayHopStream(stream: UpgradedStream) {
        val input = stream.input
        val output = stream.output
        var keepOpenForStandby = false
        try {
            val req = Libp2pWireCodec.decodeRelayHopMessage(receiveWireFrame(input))
            when (req.type) {
                Libp2pWireCodec.RELAY_HOP_RESERVE -> {
                    if (req.peerId.size != 20) {
                        sendWireFrame(
                            output,
                            Libp2pWireCodec.encodeRelayHopMessage(
                                Libp2pWireCodec.RelayHopMessage(
                                    type = Libp2pWireCodec.RELAY_HOP_STATUS,
                                    status = Libp2pWireCodec.RELAY_STATUS_RESERVATION_REFUSED
                                )
                            )
                        )
                        return
                    }
                    val peerHex = CryptoUtils.toHex(req.peerId)
                    relayReservations[peerHex] = RelayReservation(
                        peerId = req.peerId,
                        stopHost = req.stopHost,
                        stopPort = req.stopPort,
                        standbyStream = stream,
                        lastRenewedMs = clockProvider()
                    )
                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeRelayHopMessage(
                            Libp2pWireCodec.RelayHopMessage(
                                type = Libp2pWireCodec.RELAY_HOP_STATUS,
                                peerId = myNodeId,
                                status = Libp2pWireCodec.RELAY_STATUS_OK
                            )
                        )
                    )
                    keepOpenForStandby = true
                }

                Libp2pWireCodec.RELAY_HOP_CONNECT -> {
                    val targetHex = CryptoUtils.toHex(req.peerId)
                    var res = relayReservations[targetHex]
                    if (res == null) {
                        val waitDeadline = System.currentTimeMillis() + 500L
                        while (res == null && isRunningFlag.get() && System.currentTimeMillis() < waitDeadline) {
                            Thread.sleep(25L)
                            res = relayReservations[targetHex]
                        }
                    }
                    if (res == null) {
                        sendWireFrame(
                            output,
                            Libp2pWireCodec.encodeRelayHopMessage(
                                Libp2pWireCodec.RelayHopMessage(
                                    type = Libp2pWireCodec.RELAY_HOP_STATUS,
                                    status = Libp2pWireCodec.RELAY_STATUS_NO_RESERVATION
                                )
                            )
                        )
                        return
                    }

                    val targetStream = acquireRelayedTargetStream(targetHex, res)
                    if (targetStream == null) {
                        sendWireFrame(
                            output,
                            Libp2pWireCodec.encodeRelayHopMessage(
                                Libp2pWireCodec.RelayHopMessage(
                                    type = Libp2pWireCodec.RELAY_HOP_STATUS,
                                    status = Libp2pWireCodec.RELAY_STATUS_CONNECTION_FAILED
                                )
                            )
                        )
                        return
                    }

                    sendWireFrame(
                        output,
                        Libp2pWireCodec.encodeRelayHopMessage(
                            Libp2pWireCodec.RelayHopMessage(
                                type = Libp2pWireCodec.RELAY_HOP_STATUS,
                                peerId = req.peerId,
                                status = Libp2pWireCodec.RELAY_STATUS_OK
                            )
                        )
                    )
                    keepOpenForStandby = true
                    spliceStreamsBidirectionally(stream, targetStream)
                }
            }
        } finally {
            if (!keepOpenForStandby) {
                try {
                    stream.close()
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun acquireRelayedTargetStream(targetHex: String, res: RelayReservation): UpgradedStream? {
        val standby = res.standbyStream
        if (standby != null && !standby.socket.isClosed) {
            relayReservations.remove(targetHex, res)
            try {
                standby.socket.soTimeout = readTimeoutMs.coerceAtLeast(3000)
                if (Libp2pWireCodec.negotiateClient(standby.input, standby.output, Libp2pWireCodec.PROTOCOL_RELAY_STOP)) {
                    sendWireFrame(
                        standby.output,
                        Libp2pWireCodec.encodeRelayStopMessage(
                            Libp2pWireCodec.RelayStopMessage(
                                type = Libp2pWireCodec.RELAY_STOP_CONNECT,
                                peerId = res.peerId
                            )
                        )
                    )
                    val ack = Libp2pWireCodec.decodeRelayStopMessage(receiveWireFrame(standby.input))
                    if (ack.type == Libp2pWireCodec.RELAY_STOP_STATUS && ack.status == Libp2pWireCodec.RELAY_STATUS_OK) {
                        return standby
                    }
                }
                standby.close()
            } catch (_: Exception) {
                try {
                    standby.close()
                } catch (_: Throwable) {
                }
            }
        }

        if (res.stopHost.isNotBlank() && res.stopPort > 0) {
            var dialStream: UpgradedStream? = null
            try {
                dialStream = openUpgradedStream(
                    host = res.stopHost,
                    port = res.stopPort,
                    readTimeoutOverrideMs = readTimeoutMs.coerceAtLeast(3000)
                )
                if (Libp2pWireCodec.negotiateClient(dialStream.input, dialStream.output, Libp2pWireCodec.PROTOCOL_RELAY_STOP)) {
                    sendWireFrame(
                        dialStream.output,
                        Libp2pWireCodec.encodeRelayStopMessage(
                            Libp2pWireCodec.RelayStopMessage(
                                type = Libp2pWireCodec.RELAY_STOP_CONNECT,
                                peerId = res.peerId
                            )
                        )
                    )
                    val ack = Libp2pWireCodec.decodeRelayStopMessage(receiveWireFrame(dialStream.input))
                    if (ack.type == Libp2pWireCodec.RELAY_STOP_STATUS && ack.status == Libp2pWireCodec.RELAY_STATUS_OK) {
                        return dialStream
                    }
                }
            } catch (_: Exception) {
            }
            try {
                dialStream?.close()
            } catch (_: Throwable) {
            }
        }
        return null
    }

    private fun handleRelayStopStream(stream: UpgradedStream) {
        val req = Libp2pWireCodec.decodeRelayStopMessage(receiveWireFrame(stream.input))
        if (req.type != Libp2pWireCodec.RELAY_STOP_CONNECT) {
            stream.close()
            return
        }
        sendWireFrame(
            stream.output,
            Libp2pWireCodec.encodeRelayStopMessage(
                Libp2pWireCodec.RelayStopMessage(
                    type = Libp2pWireCodec.RELAY_STOP_STATUS,
                    peerId = myNodeId,
                    status = Libp2pWireCodec.RELAY_STATUS_OK
                )
            )
        )
        val endToEnd = upgradeServerStream(
            input = stream.input,
            output = stream.output,
            socket = stream.socket,
            parent = stream
        ) ?: run {
            stream.close()
            return
        }
        handleUpgradedStream(endToEnd, alreadyAccepted = true)
    }

    private fun spliceStreamsBidirectionally(a: UpgradedStream, b: UpgradedStream) {
        val t1 = Thread {
            copyStreamQuietly(a.input, b.output)
            b.shutdownOutput()
        }.apply { isDaemon = true; start() }
        val t2 = Thread {
            copyStreamQuietly(b.input, a.output)
            a.shutdownOutput()
        }.apply { isDaemon = true; start() }
        try { t1.join() } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        try { t2.join() } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        try {
            a.close()
        } catch (_: Throwable) {
        }
        try {
            b.close()
        } catch (_: Throwable) {
        }
    }

    private fun copyStreamQuietly(input: InputStream, output: OutputStream) {
        val buf = ByteArray(8192)
        try {
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                output.write(buf, 0, read)
                output.flush()
            }
        } catch (_: Exception) {
        }
    }

    // ==================== Core Kademlia GET / PUT Operations ====================

    override suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray?,
        skipLocalStore: Boolean,
        timeoutMs: Long,
        probeAllReplicas: Boolean,
        minSeq: Long
    ): DhtLeafNode.MutableItem? = withContext(Dispatchers.IO) {
        _totalGetCalls.incrementAndGet()
        lastOperationUsedRelay = false
        lastOperationUsedDirectStream = false
        val targetHex = CryptoUtils.toHex(target)

        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true))
            return@withContext null
        }

        if (!probeAllReplicas) {
            val directItem = peekDirectInbox(target, salt, minSeq)
            if (directItem != null) {
                lastOperationUsedDirectStream = true
                _totalDirectStreamHits.incrementAndGet()
                _lastOperationMetrics.set(DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 0))
                return@withContext directItem.copy(nodesQueried = 1, nodesResponded = 1, lookupHops = 0)
            }
        }

        if (DhtLeafNode.isTestLoopbackMode && !skipLocalStore) {
            val localItem = synchronized(localStoreLock) { localRecordStore[targetHex] }
            if (localItem != null && (minSeq < 0L || localItem.seq > minSeq)) {
                _lastOperationMetrics.set(DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1))
                return@withContext localItem.copy(nodesQueried = 1, nodesResponded = 1, lookupHops = 1)
            }
            if (routingPeers.isEmpty()) {
                _lastOperationMetrics.set(DhtOpMetrics())
                return@withContext null
            }
        }

        val effectiveTimeout = timeoutMs.coerceAtLeast(connectTimeoutMs.toLong())
        val peers = selectClosestPeers(target, count = maxOf(8, _replicationK))
        if (peers.isEmpty()) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "No libp2p peers available"))
            return@withContext null
        }

        val kadKey = Libp2pWireCodec.buildKadKey(target)
        val reqBytes = Libp2pWireCodec.encodeKadRpc(
            Libp2pWireCodec.KadRpcMessage(type = Libp2pWireCodec.KAD_GET_VALUE, key = kadKey)
        )

        val candidatePool = ConcurrentHashMap<String, Libp2pPeer>()
        peers.forEach { candidatePool[it.endpointKey] = it }
        val queriedKeys = ConcurrentHashMap.newKeySet<String>()
        val queriesSent = AtomicInteger(0)
        val responsesReceived = AtomicInteger(0)
        val validItemHolders = AtomicInteger(0)
        val bestItem = AtomicReference<DhtLeafNode.MutableItem?>(null)
        var lastErr: String? = null
        var hops = 0
        val maxHops = 3

        withTimeoutOrNull(effectiveTimeout) {
            for (hop in 1..maxHops) {
                val batch = candidatePool.values
                    .filter { it.endpointKey !in queriedKeys }
                    .sortedWith { a, b ->
                        Libp2pWireCodec.compareKadDistance(target, a.nodeId, b.nodeId)
                    }
                    .take(maxOf(8, _replicationK))
                if (batch.isEmpty()) break
                hops = hop
                batch.forEach { queriedKeys.add(it.endpointKey) }

                coroutineScope {
                    batch.map { peer ->
                        launch {
                            queriesSent.incrementAndGet()
                            try {
                                val resp = sendKadRpcToPeer(peer, reqBytes)
                                responsesReceived.incrementAndGet()
                                for (wirePeer in resp.closerPeers) {
                                    val discovered = Libp2pPeer(
                                        nodeId = wirePeer.peerId,
                                        host = wirePeer.host,
                                        port = wirePeer.port,
                                        relayHost = wirePeer.relayHost,
                                        relayPort = wirePeer.relayPort
                                    )
                                    if (!discovered.nodeId.contentEquals(myNodeId)) {
                                        addPeer(discovered)
                                        candidatePool.putIfAbsent(discovered.endpointKey, discovered)
                                    }
                                }
                                val rec = resp.record
                                if (rec != null) {
                                    val decoded = Libp2pWireCodec.decodeAndVerifySignedRecordValue(target, rec.value)
                                    if (decoded != null && (minSeq < 0L || decoded.seq > minSeq)) {
                                        validItemHolders.incrementAndGet()
                                        val candidate = DhtLeafNode.MutableItem(
                                            v = decoded.v,
                                            seq = decoded.seq,
                                            k = decoded.pk,
                                            sig = decoded.sig,
                                            salt = decoded.salt,
                                            token = null,
                                            responder = InetSocketAddress.createUnresolved(peer.host, peer.port.coerceAtLeast(1)),
                                            nodesQueried = queriesSent.get(),
                                            nodesResponded = validItemHolders.get(),
                                            lookupHops = hop
                                        )
                                        bestItem.updateAndGet { current ->
                                            if (current == null || candidate.seq > current.seq) candidate else current
                                        }
                                    }
                                }
                            } catch (e: Exception) {
                                if (lastErr == null) lastErr = e.message ?: "libp2p GET failed"
                            }
                        }
                    }.joinAll()
                }
                if (!probeAllReplicas && bestItem.get() != null) break
            }
        }

        val item = bestItem.get()?.copy(
            nodesQueried = queriesSent.get(),
            nodesResponded = if (probeAllReplicas) validItemHolders.get() else responsesReceived.get(),
            lookupHops = hops
        )
        _lastOperationMetrics.set(
            DhtOpMetrics(
                nodesQueried = queriesSent.get(),
                nodesResponded = if (probeAllReplicas) validItemHolders.get() else responsesReceived.get(),
                lookupHops = hops,
                dhtError = if (item != null) null else lastErr,
                isLiveNetwork = peers.any { it.host != "127.0.0.1" && it.host != "localhost" }
            )
        )
        item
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
        val sig = try {
            val signData = Bencode.encodeBep44SignData(v, seq, salt)
            Ed25519Engine.sign(sk, signData)
        } finally {
            kp.seed.fill(0)
        }
        return putMutablePreSigned(target, v, seq, salt, kp.publicKey, sig, skipLocalStore)
    }

    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        _totalPutCalls.incrementAndGet()
        lastOperationUsedRelay = false
        lastOperationUsedDirectStream = false

        if (v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "Invalid payload size ${v.size}"))
            return@withContext false
        }
        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        if (!Ed25519Engine.computeTarget(pk, salt).contentEquals(target) || !Ed25519Engine.verify(pk, signData, sig)) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "Invalid Ed25519 signature"))
            return@withContext false
        }
        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true))
            return@withContext false
        }

        val targetHex = CryptoUtils.toHex(target)
        if (DhtLeafNode.isTestLoopbackMode && !skipLocalStore) {
            synchronized(localStoreLock) {
                val existing = localRecordStore[targetHex]
                if (existing == null || seq >= existing.seq) {
                    localRecordStore[targetHex] = DhtLeafNode.MutableItem(v.copyOf(), seq, pk.copyOf(), sig.copyOf(), salt?.copyOf(), null)
                }
            }
            if (routingPeers.isEmpty()) {
                _lastOperationMetrics.set(
                    DhtOpMetrics(nodesQueried = 1, nodesResponded = 1, lookupHops = 1, putNodesAttempted = 1, putNodesSucceeded = 1)
                )
                return@withContext true
            }
        }

        val peers = selectClosestPeers(target, count = maxOf(8, _replicationK))
        if (peers.isEmpty()) {
            val allowLocal = DhtLeafNode.isTestLoopbackMode && !skipLocalStore
            _lastOperationMetrics.set(
                DhtOpMetrics(dhtError = if (allowLocal) null else "No libp2p peers available")
            )
            return@withContext allowLocal
        }

        // Iterative FIND_NODE discovery to expand closest candidate set up to replicationK
        val candidatePool = ConcurrentHashMap<String, Libp2pPeer>()
        peers.forEach { candidatePool[it.endpointKey] = it }
        val discoveredForLookup = selectClosestPeersFromLookup(target, candidatePool, hops = 2)
        val targets = discoveredForLookup.take(_replicationK)

        val kadKey = Libp2pWireCodec.buildKadKey(target)
        val encodedValue = Libp2pWireCodec.encodeSignedRecordValue(v, seq, pk, sig, salt)
        val putReq = Libp2pWireCodec.encodeKadRpc(
            Libp2pWireCodec.KadRpcMessage(
                type = Libp2pWireCodec.KAD_PUT_VALUE,
                key = kadKey,
                record = Libp2pWireCodec.KadRecord(key = kadKey, value = encodedValue)
            )
        )

        val acks = AtomicInteger(0)
        val errors = AtomicReference<String?>(null)
        coroutineScope {
            targets.map { peer ->
                launch {
                    try {
                        val resp = sendKadRpcToPeer(peer, putReq)
                        if (resp.type == Libp2pWireCodec.KAD_PUT_VALUE && resp.record != null) {
                            acks.incrementAndGet()
                        }
                    } catch (e: Exception) {
                        errors.compareAndSet(null, e.message ?: "libp2p PUT failed")
                    }
                }
            }.joinAll()
        }

        val ok = acks.get() >= 1
        _lastOperationMetrics.set(
            DhtOpMetrics(
                nodesQueried = targets.size,
                nodesResponded = acks.get(),
                lookupHops = 1,
                tokensReceived = acks.get(),
                putNodesAttempted = targets.size,
                putNodesSucceeded = acks.get(),
                dhtError = if (ok) null else (errors.get() ?: "libp2p PUT zero ACKs"),
                isLiveNetwork = targets.any { it.host != "127.0.0.1" && it.host != "localhost" }
            )
        )
        ok
    }

    override suspend fun sendCoverTrafficDummy(): ByteArray? {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val noise = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        return try {
            val ok = putMutable(target = target, v = noise, seq = DhtClient.DEFAULT_MUTABLE_SEQ, salt = null, sk = kp.seed, skipLocalStore = true)
            if (ok) target else null
        } finally {
            kp.seed.fill(0)
        }
    }

    override suspend fun sendKeepalivePing(): Boolean = withContext(Dispatchers.IO) {
        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) return@withContext false
        val peer = activeRelayPeer.get() ?: routingPeers.values.firstOrNull() ?: return@withContext false
        val pingReq = Libp2pWireCodec.encodeKadRpc(Libp2pWireCodec.KadRpcMessage(type = Libp2pWireCodec.KAD_PING))
        return@withContext try {
            val resp = sendKadRpcToPeer(peer, pingReq)
            resp.type == Libp2pWireCodec.KAD_PING
        } catch (_: Exception) {
            false
        }
    }

    private suspend fun selectClosestPeersFromLookup(
        target: ByteArray,
        candidatePool: ConcurrentHashMap<String, Libp2pPeer>,
        hops: Int
    ): List<Libp2pPeer> {
        val findReq = Libp2pWireCodec.encodeKadRpc(
            Libp2pWireCodec.KadRpcMessage(type = Libp2pWireCodec.KAD_FIND_NODE, key = target)
        )
        val queried = HashSet<String>()
        for (h in 0 until hops) {
            val batch = candidatePool.values
                .filter { it.endpointKey !in queried }
                .sortedWith { a, b ->
                    Libp2pWireCodec.compareKadDistance(target, a.nodeId, b.nodeId)
                }
                .take(4)
            if (batch.isEmpty()) break
            batch.forEach { queried.add(it.endpointKey) }
            coroutineScope {
                batch.map { peer ->
                    launch {
                        try {
                            val resp = sendKadRpcToPeer(peer, findReq)
                            for (wirePeer in resp.closerPeers) {
                                val discovered = Libp2pPeer(
                                    nodeId = wirePeer.peerId,
                                    host = wirePeer.host,
                                    port = wirePeer.port,
                                    relayHost = wirePeer.relayHost,
                                    relayPort = wirePeer.relayPort
                                )
                                if (!discovered.nodeId.contentEquals(myNodeId)) {
                                    addPeer(discovered)
                                    candidatePool.putIfAbsent(discovered.endpointKey, discovered)
                                }
                            }
                        } catch (_: Exception) {
                        }
                    }
                }.joinAll()
            }
        }
        return candidatePool.values.sortedWith { a, b ->
            Libp2pWireCodec.compareKadDistance(target, a.nodeId, b.nodeId)
        }
    }

    private fun selectClosestPeers(target: ByteArray, count: Int): List<Libp2pPeer> = routingPeers.values
        .sortedWith { a, b ->
            Libp2pWireCodec.compareKadDistance(target, a.nodeId, b.nodeId)
        }
        .take(count)

    private fun sendKadRpcToPeer(peer: Libp2pPeer, reqBytes: ByteArray): Libp2pWireCodec.KadRpcMessage {
        val (stream, usedRelay) = connectToPeerWithRelayFallback(peer)
        if (usedRelay) lastOperationUsedRelay = true
        return stream.use { s ->
            s.socket.soTimeout = readTimeoutMs
            if (!Libp2pWireCodec.negotiateClient(s.input, s.output, Libp2pWireCodec.PROTOCOL_KAD)) {
                throw IOException("Peer rejected ${Libp2pWireCodec.PROTOCOL_KAD}")
            }
            sendWireFrame(s.output, reqBytes)
            val respBytes = receiveWireFrame(s.input)
            Libp2pWireCodec.decodeKadRpc(respBytes)
        }
    }

    private fun sendWireFrame(
        output: OutputStream,
        payload: ByteArray,
        maxLen: Int = Libp2pWireCodec.MAX_MESSAGE_BYTES
    ) {
        Libp2pWireCodec.writeLengthPrefixedBytes(output, payload, maxLen)
        _totalBytesSent.addAndGet(payload.size.toLong())
    }

    private fun receiveWireFrame(
        input: InputStream,
        maxLen: Int = Libp2pWireCodec.MAX_MESSAGE_BYTES
    ): ByteArray {
        val payload = Libp2pWireCodec.readLengthPrefixedBytes(input, maxLen)
        _totalBytesReceived.addAndGet(payload.size.toLong())
        return payload
    }

    /**
     * Streams a single unchunked encrypted media payload directly to a peer over `/pqchat/direct/1.0.0`
     * using the `PQM1` signed media envelope without splitting via `ChunkingEngine`.
     */
    suspend fun sendDirectMediaPayload(
        target: ByteArray,
        encryptedPayload: ByteArray,
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        pk: ByteArray,
        sig: ByteArray,
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC,
        preferredPeer: Libp2pPeer? = null,
        timeoutMs: Long = readTimeoutMs.toLong()
    ): Boolean = withContext(Dispatchers.IO) {
        _totalPutCalls.incrementAndGet()
        lastOperationUsedRelay = false
        lastOperationUsedDirectStream = false
        lastDirectStreamError = null

        if (encryptedPayload.size !in 1..Libp2pWireCodec.MAX_DIRECT_MEDIA_BYTES) {
            val err = "Invalid direct media payload size: ${encryptedPayload.size}"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }
        val signData = Bencode.encodeBep44SignData(encryptedPayload, seq, salt)
        if (!Ed25519Engine.computeTarget(pk, salt).contentEquals(target) ||
            !Ed25519Engine.verify(pk, signData, sig)
        ) {
            val err = "Invalid Ed25519 signature"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }
        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val err = "Tor blocked"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err, isLiveNetwork = true))
            return@withContext false
        }
        if (!isDirectStreamPermitted()) {
            val err = if (!directStreamEnabled) {
                "Direct libp2p stream disabled"
            } else {
                "Direct libp2p clearnet stream disabled (anti-IP-pairing)"
            }
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }

        val candidates = LinkedHashMap<String, Libp2pPeer>()
        when {
            preferredPeer != null -> candidates[preferredPeer.endpointKey] = preferredPeer
            directPeers.isNotEmpty() -> directPeers.values.forEach { candidates.putIfAbsent(it.endpointKey, it) }
        }
        if (candidates.isEmpty()) {
            val err = "No direct libp2p peers available"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }

        val encodedMediaRecord = Libp2pWireCodec.encodeSignedMediaRecordValue(
            v = encryptedPayload,
            seq = seq,
            pk = pk,
            sig = sig,
            salt = salt
        )
        val effectiveTimeout = timeoutMs.coerceAtLeast(100L)
        val timeoutInt = effectiveTimeout.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val activeStream = AtomicReference<UpgradedStream?>(null)
        val attempted = AtomicInteger(0)
        val lastErr = AtomicReference<String?>(null)
        val delivered = AtomicBoolean(false)
        val usedRelayRef = AtomicBoolean(false)

        val completedWithinTimeout = withTimeoutOrNull(effectiveTimeout) {
            for (peer in candidates.values) {
                attempted.incrementAndGet()
                var stream: UpgradedStream? = null
                try {
                    val (opened, usedRelay) = connectToPeerWithRelayFallback(
                        peer = peer,
                        connectTimeoutOverrideMs = minOf(connectTimeoutMs, timeoutInt),
                        readTimeoutOverrideMs = minOf(readTimeoutMs, timeoutInt)
                    )
                    stream = opened
                    activeStream.set(opened)
                    opened.socket.soTimeout = timeoutInt
                    val input = opened.input
                    val output = opened.output
                    if (!Libp2pWireCodec.negotiateClient(input, output, Libp2pWireCodec.PROTOCOL_DIRECT_STREAM)) {
                        throw IOException("Peer rejected ${Libp2pWireCodec.PROTOCOL_DIRECT_STREAM}")
                    }
                    val msgBytes = Libp2pWireCodec.encodeDirectStreamMessage(
                        Libp2pWireCodec.DirectStreamMessage(
                            type = Libp2pWireCodec.DIRECT_STREAM_MEDIA_PUSH,
                            packetTypeCode = packetType.wireCode,
                            totalFrames = 1,
                            frameIndex = 0,
                            target = target,
                            recordValue = encodedMediaRecord
                        )
                    )
                    sendWireFrame(output, msgBytes, maxLen = Libp2pWireCodec.MAX_DIRECT_MEDIA_MESSAGE_BYTES)
                    val ack = Libp2pWireCodec.decodeDirectStreamMessage(receiveWireFrame(input))
                    if (ack.type == Libp2pWireCodec.DIRECT_STREAM_ACK &&
                        ack.status == Libp2pWireCodec.DIRECT_STATUS_OK &&
                        ack.acceptedCount == 1
                    ) {
                        usedRelayRef.set(usedRelay)
                        delivered.set(true)
                        return@withTimeoutOrNull true
                    }
                    lastErr.set("Direct media stream rejected with status=${ack.status}")
                } catch (ce: CancellationException) {
                    try {
                        stream?.close()
                    } catch (_: Throwable) {
                    }
                    throw ce
                } catch (e: Exception) {
                    lastErr.set(e.message ?: "Direct libp2p media stream failed")
                } finally {
                    activeStream.compareAndSet(stream, null)
                    try {
                        stream?.close()
                    } catch (_: Throwable) {
                    }
                }
            }
            false
        }

        if (completedWithinTimeout == null) {
            try {
                activeStream.getAndSet(null)?.close()
            } catch (_: Throwable) {
            }
            val err = "Timeout waiting for direct libp2p media stream (${effectiveTimeout}ms)"
            lastDirectStreamError = err
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = attempted.get(),
                    nodesResponded = 0,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 0,
                    dhtError = err,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
            return@withContext false
        }

        val ok = delivered.get()
        if (ok) {
            lastOperationUsedDirectStream = true
            lastOperationUsedRelay = usedRelayRef.get()
            _totalDirectStreamPushes.incrementAndGet()
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = 1,
                    nodesResponded = 1,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 1,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
        } else {
            val err = lastErr.get() ?: "Direct libp2p media stream failed"
            lastDirectStreamError = err
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = attempted.get(),
                    nodesResponded = 0,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 0,
                    dhtError = err,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
        }
        ok
    }

    /**
     * Convenience helper pushing a single pre-signed 900-byte record over `/pqchat/direct/1.0.0`.
     */
    suspend fun putDirectMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC,
        preferredPeer: Libp2pPeer? = null,
        timeoutMs: Long = readTimeoutMs.toLong()
    ): Boolean = sendDirectFrames(
        frames = listOf(SignedFrameUnit(target = target, payload = v, seq = seq, salt = salt, publicKey = pk, signature = sig)),
        packetType = packetType,
        preferredPeer = preferredPeer,
        timeoutMs = timeoutMs
    )

    /**
     * Streams a batch of 1..N pre-signed 900-byte frames directly to a peer via `/pqchat/direct/1.0.0`
     * (with Circuit Relay v2 and fail-closed Tor SOCKS5 support).
     */
    suspend fun sendDirectFrames(
        frames: List<SignedFrameUnit>,
        packetType: TransportPacketType,
        preferredPeer: Libp2pPeer? = null,
        timeoutMs: Long = readTimeoutMs.toLong()
    ): Boolean = withContext(Dispatchers.IO) {
        _totalPutCalls.incrementAndGet()
        lastOperationUsedRelay = false
        lastOperationUsedDirectStream = false
        lastDirectStreamError = null

        if (frames.isEmpty() || frames.size > Libp2pWireCodec.MAX_DIRECT_STREAM_FRAMES) {
            val err = "Invalid direct stream batch size: ${frames.size}"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }

        val encodedRecords = ArrayList<ByteArray>(frames.size)
        for (unit in frames) {
            if (unit.payload.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
                val err = "Invalid payload size ${unit.payload.size}"
                lastDirectStreamError = err
                _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
                return@withContext false
            }
            val signData = Bencode.encodeBep44SignData(unit.payload, unit.seq, unit.salt)
            if (!Ed25519Engine.computeTarget(unit.publicKey, unit.salt).contentEquals(unit.target) ||
                !Ed25519Engine.verify(unit.publicKey, signData, unit.signature)
            ) {
                val err = "Invalid Ed25519 signature"
                lastDirectStreamError = err
                _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
                return@withContext false
            }
            encodedRecords.add(
                Libp2pWireCodec.encodeSignedRecordValue(
                    v = unit.payload,
                    seq = unit.seq,
                    pk = unit.publicKey,
                    sig = unit.signature,
                    salt = unit.salt
                )
            )
        }

        if (_torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            val err = "Tor blocked"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err, isLiveNetwork = true))
            return@withContext false
        }

        if (!isDirectStreamPermitted()) {
            val err = if (!directStreamEnabled) {
                "Direct libp2p stream disabled"
            } else {
                "Direct libp2p clearnet stream disabled (anti-IP-pairing)"
            }
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }

        val candidates = LinkedHashMap<String, Libp2pPeer>()
        when {
            preferredPeer != null -> candidates[preferredPeer.endpointKey] = preferredPeer

            directPeers.isNotEmpty() -> directPeers.values.forEach { candidates.putIfAbsent(it.endpointKey, it) }

            else -> selectClosestPeers(frames.first().target, count = 4).forEach {
                candidates.putIfAbsent(it.endpointKey, it)
            }
        }

        if (candidates.isEmpty()) {
            val err = "No direct libp2p peers available"
            lastDirectStreamError = err
            _lastOperationMetrics.set(DhtOpMetrics(dhtError = err))
            return@withContext false
        }

        val effectiveTimeout = timeoutMs.coerceAtLeast(100L)
        val timeoutInt = effectiveTimeout.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val activeStream = AtomicReference<UpgradedStream?>(null)
        val attempted = AtomicInteger(0)
        val lastErr = AtomicReference<String?>(null)
        val delivered = AtomicBoolean(false)
        val usedRelayRef = AtomicBoolean(false)

        val completedWithinTimeout = withTimeoutOrNull(effectiveTimeout) {
            for (peer in candidates.values) {
                attempted.incrementAndGet()
                var stream: UpgradedStream? = null
                try {
                    val (opened, usedRelay) = connectToPeerWithRelayFallback(
                        peer = peer,
                        connectTimeoutOverrideMs = minOf(connectTimeoutMs, timeoutInt),
                        readTimeoutOverrideMs = minOf(readTimeoutMs, timeoutInt)
                    )
                    stream = opened
                    activeStream.set(opened)
                    opened.socket.soTimeout = timeoutInt
                    val input = opened.input
                    val output = opened.output
                    if (!Libp2pWireCodec.negotiateClient(input, output, Libp2pWireCodec.PROTOCOL_DIRECT_STREAM)) {
                        throw IOException("Peer rejected ${Libp2pWireCodec.PROTOCOL_DIRECT_STREAM}")
                    }
                    for (idx in frames.indices) {
                        val msgBytes = Libp2pWireCodec.encodeDirectStreamMessage(
                            Libp2pWireCodec.DirectStreamMessage(
                                type = Libp2pWireCodec.DIRECT_STREAM_PUSH,
                                packetTypeCode = packetType.wireCode,
                                totalFrames = frames.size,
                                frameIndex = idx,
                                target = frames[idx].target,
                                recordValue = encodedRecords[idx]
                            )
                        )
                        sendWireFrame(output, msgBytes)
                    }
                    val ack = Libp2pWireCodec.decodeDirectStreamMessage(receiveWireFrame(input))
                    if (ack.type == Libp2pWireCodec.DIRECT_STREAM_ACK &&
                        ack.status == Libp2pWireCodec.DIRECT_STATUS_OK &&
                        ack.acceptedCount == frames.size
                    ) {
                        usedRelayRef.set(usedRelay)
                        delivered.set(true)
                        return@withTimeoutOrNull true
                    }
                    lastErr.set("Direct stream rejected with status=${ack.status}")
                } catch (ce: CancellationException) {
                    try {
                        stream?.close()
                    } catch (_: Throwable) {
                    }
                    throw ce
                } catch (e: Exception) {
                    lastErr.set(e.message ?: "Direct libp2p stream failed")
                } finally {
                    activeStream.compareAndSet(stream, null)
                    try {
                        stream?.close()
                    } catch (_: Throwable) {
                    }
                }
            }
            false
        }

        if (completedWithinTimeout == null) {
            try {
                activeStream.getAndSet(null)?.close()
            } catch (_: Throwable) {
            }
            val err = "Timeout waiting for direct libp2p stream (${effectiveTimeout}ms)"
            lastDirectStreamError = err
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = attempted.get(),
                    nodesResponded = 0,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 0,
                    dhtError = err,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
            return@withContext false
        }

        val ok = delivered.get()
        if (ok) {
            lastOperationUsedDirectStream = true
            lastOperationUsedRelay = usedRelayRef.get()
            _totalDirectStreamPushes.incrementAndGet()
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = 1,
                    nodesResponded = 1,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 1,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
        } else {
            val err = lastErr.get() ?: "Direct libp2p stream failed"
            lastDirectStreamError = err
            _lastOperationMetrics.set(
                DhtOpMetrics(
                    nodesQueried = attempted.get(),
                    nodesResponded = 0,
                    lookupHops = 0,
                    putNodesAttempted = attempted.get(),
                    putNodesSucceeded = 0,
                    dhtError = err,
                    isLiveNetwork = candidates.values.any { it.host != "127.0.0.1" && it.host != "localhost" }
                )
            )
        }
        ok
    }

    private fun Libp2pPeer.toWirePeerInfo(): Libp2pWireCodec.KadPeerInfo = Libp2pWireCodec.KadPeerInfo(
        peerId = nodeId,
        host = host,
        port = port,
        relayHost = relayHost,
        relayPort = relayPort
    )
}
