package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.krpc.KrpcMessage
import org.pqchat.dht.network.tor.Socks5Client
import org.pqchat.dht.network.tor.Socks5CommandNotSupportedException
import org.pqchat.dht.network.tor.TorTcpTunnelClient
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Low-level KRPC UDP and fail-closed Tor SOCKS5 transport layer for [DhtLeafNode].
 *
 * Manages the local UDP socket, Tor SOCKS5 UDP/TCP circuit tunneling, pending
 * transaction correlation, inbound KRPC packet dispatch, and NAT keepalive pings.
 */
class KrpcUdpTransport(
    port: Int = 0,
    private val scope: CoroutineScope,
    private val myNodeIdProvider: () -> ByteArray,
    private val maybeRotateNodeId: () -> Boolean,
    private val onTorCircuitChanged: (String) -> Unit,
    private val onTorUnblockedBootstrap: () -> Unit,
    private val onPeerResponded: (InetSocketAddress, Long, ByteArray?) -> Unit,
    private val onQueryError: (String) -> Unit,
    private val onIncomingKrpcMessage: (KrpcMessage, InetSocketAddress) -> Unit,
    private val onDirectUdpRestored: () -> Unit = {}
) {
    /** Local UDP port bound by [socket], or the requested port before initialization. */
    @Volatile
    var localPort: Int = port
        private set

    /** Active clearnet UDP [DatagramSocket], or null if uninitialized or stopped. */
    @Volatile
    var socket: DatagramSocket? = null
        private set

    /** Whether the transport receive loops are currently active. */
    @Volatile
    var isRunning: Boolean = false
        private set

    private val queryDispatcher = Dispatchers.IO.limitedParallelism(MAX_CONCURRENT_QUERIES)

    private val transportLock = ReentrantReadWriteLock()

    /** Map from hex KRPC transaction ID to the awaiting response deferred. */
    val pendingTransactions = ConcurrentHashMap<String, CompletableDeferred<KrpcMessage.Response>>()

    private val _totalBytesSent = AtomicLong(0L)

    /** Cumulative KRPC payload bytes transmitted over UDP or Tor SOCKS5. */
    val totalBytesSent: Long get() = _totalBytesSent.get()

    private val _totalBytesReceived = AtomicLong(0L)

    /** Cumulative KRPC payload bytes received over UDP or Tor SOCKS5. */
    val totalBytesReceived: Long get() = _totalBytesReceived.get()

    /** Active Tor SOCKS5 proxy configuration, or null when direct UDP is used. */
    @Volatile
    var torProxyConfig: TorProxyConfig? = null
        private set

    @Volatile
    private var torUdpAssociation: Socks5Client.Socks5UdpAssociation? = null

    @Volatile
    private var torTcpTunnelClient: TorTcpTunnelClient? = null

    /** Current transport routing mode enforcing fail-closed Tor protection when enabled. */
    @Volatile
    var torTransportMode: TorTransportMode = TorTransportMode.DIRECT_UDP
        private set

    /** Human-readable diagnostic status for the current Tor SOCKS5 transport state. */
    @Volatile
    var torDiagnosticMessage: String? = null
        private set

    private var torListenerJob: Job? = null

    /** Whether KRPC traffic is actively routed through an established Tor SOCKS5 UDP or TCP tunnel. */
    val isTorRoutingActive: Boolean
        get() = torProxyConfig?.enabled == true &&
            ((torTransportMode == TorTransportMode.SOCKS5_UDP && torUdpAssociation?.isClosed == false) ||
                torTransportMode == TorTransportMode.SOCKS5_TCP)

    /** Whether either a bound UDP socket or an enabled Tor proxy configuration is present. */
    val hasActiveTransport: Boolean
        get() = socket != null || torProxyConfig?.enabled == true

    /**
     * Configures or clears Tor SOCKS5 proxy routing, switching between direct UDP,
     * SOCKS5 UDP ASSOCIATE, SOCKS5 TCP tunneling, or fail-closed [TorTransportMode.BLOCKED_ERROR].
     */
    fun setTorProxy(config: TorProxyConfig?): Unit = transportLock.write {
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
            try {
                socket?.close()
            } catch (_: Exception) {
            }
            socket = null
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
                if (config.bridgeOnly) {
                    torTcpTunnelClient = TorTcpTunnelClient(client)
                    torTransportMode = TorTransportMode.SOCKS5_TCP
                    torDiagnosticMessage = "Bridged Tor SOCKS5 TCP tunnel active"
                } else {
                    val assoc = client.createUdpAssociation()
                    torUdpAssociation = assoc
                    torTransportMode = TorTransportMode.SOCKS5_UDP
                    startTorRelayListener(assoc)
                    torDiagnosticMessage = "Tor SOCKS5 UDP ASSOCIATE active (${config.socksHost}:${config.socksPort})"
                }
                println("[PQChat] DhtLeafNode: $torDiagnosticMessage")
            } catch (e: Socks5CommandNotSupportedException) {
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

            if (wasBlocked && isTorRoutingActive && isRunning) {
                onTorUnblockedBootstrap()
            }
        } else {
            torTransportMode = TorTransportMode.DIRECT_UDP
            torDiagnosticMessage = null
            if (isRunning && (socket == null || socket?.isClosed == true)) {
                initSocket()
                onDirectUdpRestored()
            }
            if (previousConfig?.enabled == true || previousMode != TorTransportMode.DIRECT_UDP) {
                onTorCircuitChanged("direct_udp")
            }
            println("[PQChat] DhtLeafNode: Tor routing disabled, returned to direct UDP transport")
        }
    }

    private fun startTorRelayListener(assoc: Socks5Client.Socks5UdpAssociation) {
        torListenerJob = scope.launch(Dispatchers.IO) {
            val buffer = ByteArray(4096)
            while (isRunning && !assoc.isClosed && isTorRoutingActive) {
                try {
                    val packet = assoc.receive(buffer) ?: continue
                    _totalBytesReceived.addAndGet(packet.data.size.toLong())
                    handleIncomingPacket(packet.data, packet.sender)
                } catch (_: Exception) {
                    if (!isRunning || assoc.isClosed) break
                }
            }
        }
    }

    /**
     * Initializes and binds the local [DatagramSocket] if not already open, falling back to an ephemeral port on conflict.
     */
    fun initSocket(): DatagramSocket = transportLock.write {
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

    /**
     * Atomically transitions [isRunning] to `true`, returning `false` if already started.
     */
    fun markStarted(): Boolean {
        if (isRunning) return false
        isRunning = true
        return true
    }

    /**
     * Continuously receives inbound UDP datagrams and dispatches parsed KRPC packets while [isRunning] is `true`.
     */
    suspend fun listenLoop() = withContext(Dispatchers.IO) {
        val buffer = ByteArray(2048)
        while (isRunning && torProxyConfig?.enabled != true) {
            try {
                val activeSocket = socket ?: break
                val packet = DatagramPacket(buffer, buffer.size)
                activeSocket.receive(packet)
                if (torProxyConfig?.enabled == true) break
                _totalBytesReceived.addAndGet(packet.length.toLong())
                val data = packet.data.copyOf(packet.length)
                handleIncomingPacket(data, packet.socketAddress as InetSocketAddress)
            } catch (_: Exception) {
                if (!isRunning || torProxyConfig?.enabled == true || socket == null) break
            }
        }
    }

    private fun handleIncomingPacket(data: ByteArray, sender: InetSocketAddress) {
        try {
            val msg = KrpcMessage.parse(data)
            onIncomingKrpcMessage(msg, sender)
        } catch (_: Exception) {
            // Malformed packet, safely ignore
        }
    }

    /**
     * Completes the pending transaction deferred identified by [txKey] with [msg].
     */
    fun completePendingResponse(txKey: String, msg: KrpcMessage.Response) {
        val deferred = pendingTransactions.remove(txKey)
        deferred?.complete(msg)
    }

    /**
     * Completes the pending transaction identified by [txKey] exceptionally with a [DhtLeafNode.KrpcErrorException].
     */
    fun failPendingError(txKey: String, code: Int, message: String) {
        val deferred = pendingTransactions.remove(txKey)
        deferred?.completeExceptionally(DhtLeafNode.KrpcErrorException(code, message))
    }

    /**
     * Sends a pre-encoded KRPC response [bencoded] to [recipient], respecting fail-closed Tor routing.
     */
    fun sendKrpcResponse(bencoded: ByteArray, recipient: InetSocketAddress) = transportLock.read {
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

    /**
     * Transmits [query] to [targetAddress] over the active transport (fail-closed Tor SOCKS5 or direct UDP)
     * and awaits a correlated response up to [timeoutMs].
     */
    suspend fun sendQueryWithResult(
        targetAddress: InetSocketAddress,
        query: KrpcMessage.Query,
        timeoutMs: Long = DhtLeafNode.TIMEOUT_MS
    ): DhtLeafNode.QueryResult = withContext(queryDispatcher) {
        maybeRotateNodeId().let {}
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
                            return@withContext DhtLeafNode.QueryResult.Failure("Tor UDP association unavailable")
                        }
                        assoc.send(bytes, targetAddress)
                        _totalBytesSent.addAndGet(bytes.size.toLong())
                    }

                    TorTransportMode.SOCKS5_TCP -> {
                        val tcpClient = torTcpTunnelClient
                        if (tcpClient == null) {
                            println("[PQChat] DhtLeafNode: Tor TCP tunnel client unavailable. Dropping packet to prevent clearnet leak (Fail-Closed).")
                            return@withContext DhtLeafNode.QueryResult.Failure("Tor TCP tunnel client unavailable")
                        }
                        return@withContext try {
                            val respBytes = tcpClient.sendQuery(targetAddress, bytes, timeoutMs)
                            _totalBytesSent.addAndGet(bytes.size.toLong())
                            _totalBytesReceived.addAndGet(respBytes.size.toLong())
                            val parsed = KrpcMessage.parse(respBytes)
                            if (parsed is KrpcMessage.Response) {
                                val rtt = (System.currentTimeMillis() - startTime).coerceAtLeast(1L)
                                val responderId = parsed.responseData["id"] as? ByteArray
                                onPeerResponded(targetAddress, rtt, responderId)
                                DhtLeafNode.QueryResult.Success(parsed)
                            } else if (parsed is KrpcMessage.Error) {
                                val errStr = "[${parsed.code}] ${parsed.message}"
                                onQueryError(errStr)
                                DhtLeafNode.QueryResult.Error(parsed.code, parsed.message)
                            } else {
                                DhtLeafNode.QueryResult.Failure("Unexpected KRPC message")
                            }
                        } catch (e: Exception) {
                            val errStr = e.message ?: e.javaClass.simpleName
                            onQueryError(errStr)
                            DhtLeafNode.QueryResult.Failure(errStr)
                        }
                    }

                    else -> {
                        println("[PQChat] DhtLeafNode: Clearnet transmission blocked: Tor is enabled but routing mode is $torTransportMode (Fail-Closed).")
                        return@withContext DhtLeafNode.QueryResult.Failure("Tor blocked")
                    }
                }
            } else {
                transportLock.read {
                    if (torProxyConfig?.enabled == true) {
                        return@withContext DhtLeafNode.QueryResult.Failure("Tor route changed")
                    }
                    val s = socket ?: return@withContext DhtLeafNode.QueryResult.Failure("Socket null")
                    if (s.isClosed) return@withContext DhtLeafNode.QueryResult.Failure("Socket closed")
                    val packet = DatagramPacket(bytes, bytes.size, targetAddress)
                    s.send(packet)
                    _totalBytesSent.addAndGet(bytes.size.toLong())
                }
            }

            val effectiveTimeout = if (isTorRoutingActive) maxOf(timeoutMs, 4000L) else timeoutMs
            val resp = try {
                withTimeoutOrNull(effectiveTimeout) {
                    deferred.await()
                }
            } catch (e: DhtLeafNode.KrpcErrorException) {
                val errStr = "[${e.code}] ${e.message}"
                onQueryError(errStr)
                return@withContext DhtLeafNode.QueryResult.Error(e.code, e.message)
            } catch (e: Exception) {
                val errStr = e.message ?: e.javaClass.simpleName
                onQueryError(errStr)
                return@withContext DhtLeafNode.QueryResult.Failure(errStr)
            }

            if (resp != null) {
                val rtt = (System.currentTimeMillis() - startTime).coerceAtLeast(1L)
                val responderId = resp.responseData["id"] as? ByteArray
                onPeerResponded(targetAddress, rtt, responderId)
                DhtLeafNode.QueryResult.Success(resp)
            } else {
                DhtLeafNode.QueryResult.Failure("Timeout (${effectiveTimeout}ms)")
            }
        } catch (e: Exception) {
            val errStr = e.message ?: e.javaClass.simpleName
            onQueryError(errStr)
            DhtLeafNode.QueryResult.Failure(errStr)
        } finally {
            pendingTransactions.remove(txKey)
        }
    }

    /**
     * Stops the transport, cancels Tor relay listeners, closes sockets, and clears pending transactions.
     */
    fun stop() = transportLock.write {
        isRunning = false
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
        pendingTransactions.clear()
    }

    /** Internal transport tuning constants. */
    companion object {
        /** Upper bound on concurrent outbound KRPC queries to prevent exhausting `Dispatchers.IO`. */
        const val MAX_CONCURRENT_QUERIES = 16
    }
}
