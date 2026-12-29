package org.pqchat.dht.dht.leaf

import kotlinx.coroutines.Job

/**
 * Configuration for routing KRPC DHT traffic through a Tor SOCKS5 proxy.
 *
 * @property enabled Whether Tor SOCKS5 routing is enabled (`true` enforces fail-closed policy).
 * @property socksHost Hostname or IP address of the local Tor SOCKS5 proxy.
 * @property socksPort TCP port on which the Tor SOCKS5 proxy listens.
 * @property timeoutMs Connection and read timeout in milliseconds for SOCKS5 handshakes.
 */
data class TorProxyConfig(
    /** Whether Tor SOCKS5 routing is enabled (`true` enforces fail-closed policy). */
    val enabled: Boolean = true,
    /** Hostname or IP address of the local Tor SOCKS5 proxy. */
    val socksHost: String = "127.0.0.1",
    /** TCP port on which the Tor SOCKS5 proxy listens. */
    val socksPort: Int = 9050,
    /** Connection and read timeout in milliseconds for SOCKS5 handshakes. */
    val timeoutMs: Int = 3000,
    /** Bridge routes use outbound SOCKS streams exclusively, including relayed inbound libp2p. */
    val bridgeOnly: Boolean = false
)

/**
 * Operating transport mode for DHT packet transmission.
 */
enum class TorTransportMode {
    /** Tor disabled in settings: raw direct UDP socket used. */
    DIRECT_UDP,
    /** Tor enabled: datagrams routed via RFC 1928 SOCKS5 UDP ASSOCIATE relay. */
    SOCKS5_UDP,
    /** Tor enabled: standard Tor daemon rejected UDP ASSOCIATE; tunneled via SOCKS5 TCP streaming socket (length-prefixed KRPC). */
    SOCKS5_TCP,
    /** Tor enabled in settings, but SOCKS5 proxy is offline or errored. Fail-closed: all direct UDP transmission is blocked. */
    BLOCKED_ERROR
}

/**
 * Honest diagnostic snapshot separating Tor SOCKS5 proxy readiness from reachability of
 * compatible DHT peers (encrypted `libp2p` peers and TCP-KRPC Mainline relays).
 */
data class TorTransportDiagnostics(
    /** Whether Tor routing is enabled in settings. */
    val torEnabled: Boolean = false,
    /** Whether the local Tor SOCKS5 proxy port is configured and active (not blocked). */
    val socksProxyReady: Boolean = false,
    /** Configured local SOCKS5 TCP port, or 0 if unavailable. */
    val socksPort: Int = 0,
    /** Effective aggregate Tor transport mode across configured backends. */
    val torTransportMode: TorTransportMode = TorTransportMode.DIRECT_UDP,
    /** Number of active encrypted (`Noise_XX + Yamux`) `libp2p` peers currently known. */
    val libp2pEncryptedPeerCount: Int = 0,
    /** Number of active Mainline peers reachable over Tor SOCKS5 TCP/UDP tunneling. */
    val mainlineCompatiblePeerCount: Int = 0,
    /** Whether clearnet `/pqchat/direct/1.0.0` IP-pairing streams are blocked. */
    val clearnetDirectStreamBlocked: Boolean = true,
    /** Human-readable single-line summary for diagnostics and UI display. */
    val diagnosticSummary: String = ""
) {
    /** `true` only when at least one compatible encrypted `libp2p` or Mainline tunnel peer is known. */
    val hasCompatiblePeers: Boolean
        get() = libp2pEncryptedPeerCount > 0 || mainlineCompatiblePeerCount > 0
}

/**
 * Operational telemetry metrics captured during the most recent BEP 44 DHT operation.
 * Used for empirical academic analysis (nodes queried, responding replicas, Kademlia routing hops, write tokens, put sent/ack, errors).
 */
data class DhtOpMetrics(
    /** Total number of DHT nodes queried during the operation. */
    val nodesQueried: Int = 0,
    /** Number of DHT nodes that returned a valid response. */
    val nodesResponded: Int = 0,
    /** Number of iterative Kademlia lookup hops executed. */
    val lookupHops: Int = 0,
    /** Number of BEP-44 write tokens collected. */
    val tokensReceived: Int = 0,
    /** Number of replica nodes targeted with `put` requests. */
    val putNodesAttempted: Int = 0,
    /** Number of replica nodes that acknowledged `put` storage. */
    val putNodesSucceeded: Int = 0,
    /** Error summary string if the operation failed, or null on success. */
    val dhtError: String? = null,
    /** Whether the operation ran against the live public DHT rather than local/loopback mode. */
    val isLiveNetwork: Boolean = false
)

/**
 * Common abstraction for DHT client implementations (production leaf node, fake/mock nodes for testing).
 */
interface DhtClient {
    /**
     * Unique 20-byte Node ID.
     */
    val myNodeId: ByteArray

    /**
     * Configures Tor SOCKS5 proxy routing.
     * When null or enabled=false, direct UDP networking is used immediately.
     */
    fun setTorProxy(config: TorProxyConfig?) {}

    /**
     * Whether KRPC queries are currently routed through Tor SOCKS5 proxy.
     */
    val isTorRoutingActive: Boolean get() = false

    /**
     * Current Tor transport mode.
     */
    val torTransportMode: TorTransportMode get() = TorTransportMode.DIRECT_UDP

    /**
     * Real-time diagnostic message about Tor proxy capabilities and transport state.
     */
    val torDiagnosticMessage: String? get() = null

    /**
     * Operational telemetry: metrics (queried, responded, hops, tokens, put sent/ack, errors) from the most recent DHT operation.
     */
    val lastOperationMetrics: DhtOpMetrics get() = DhtOpMetrics()

    /** Returns the most recent PUT operation metrics recorded for [target], or [lastOperationMetrics] if untracked. */
    fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics = lastOperationMetrics

    /** Number of nodes queried in the most recent DHT operation. */
    val lastNodesQueried: Int get() = lastOperationMetrics.nodesQueried

    /** Number of nodes that responded in the most recent DHT operation. */
    val lastNodesResponded: Int get() = lastOperationMetrics.nodesResponded

    /** Number of iterative lookup hops executed in the most recent DHT operation. */
    val lastLookupHops: Int get() = lastOperationMetrics.lookupHops

    /** Number of BEP-44 write tokens received in the most recent DHT operation. */
    val lastTokensReceived: Int get() = lastOperationMetrics.tokensReceived

    /** Number of replica nodes targeted for `put` in the most recent DHT operation. */
    val lastPutNodesAttempted: Int get() = lastOperationMetrics.putNodesAttempted

    /** Number of replica nodes that acknowledged `put` in the most recent DHT operation. */
    val lastPutNodesSucceeded: Int get() = lastOperationMetrics.putNodesSucceeded

    /** Error string from the most recent DHT operation, or null if healthy. */
    val lastDhtError: String? get() = lastOperationMetrics.dhtError

    /** Whether the most recent DHT operation ran on the live public DHT network. */
    val isLastOperationOnLiveNetwork: Boolean get() = lastOperationMetrics.isLiveNetwork

    /**
     * Empirical telemetry: cumulative count of BEP 44 GET queries executed.
     */
    val totalGetCalls: Long get() = 0L

    /**
     * Empirical telemetry: cumulative count of BEP 44 PUT queries executed.
     */
    val totalPutCalls: Long get() = 0L

    /**
     * Empirical telemetry: cumulative number of bytes sent via the UDP / KRPC socket.
     */
    val totalBytesSent: Long get() = 0L

    /**
     * Empirical telemetry: cumulative number of bytes received via the UDP / KRPC socket.
     */
    val totalBytesReceived: Long get() = 0L

    /**
     * Start DHT client background loops, listeners or workers.
     */
    fun start()

    /**
     * Gracefully stop the DHT client and release networking resources.
     */
    fun stop()

    /**
     * Returns count of active discovered peers in routing table / swarm.
     */
    fun getActivePeerCount(): Int

    /**
     * Forces or triggers re-bootstrapping when routing table is starved or shallow.
     */
    suspend fun rebootstrap(force: Boolean = false): Boolean = true

    /**
     * Asynchronously pre-warms routes/nodes closest to target.
     */
    suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer>

    /**
     * Non-blocking trigger to pre-warm target in background scope.
     */
    fun preWarmTargetAsync(target: ByteArray): Job

    /**
     * Removes any cached route or previously-stored-peer shortcuts for [target] so the next
     * lookup performs an independent Kademlia traversal across public DHT peers.
     */
    fun clearTargetShortcuts(target: ByteArray) {}

    /**
     * Independently verifies from the DHT (bypassing local stored-peer shortcuts on live networks)
     * that a mutable record at [target] with `seq >= minSeq` (and optional [expectedValue]) is
     * retrievable from the network.
     */
    suspend fun verifyMutableStored(
        target: ByteArray,
        expectedValue: ByteArray? = null,
        minSeq: Long = DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        timeoutMs: Long = DhtLeafNode.LIVE_GET_TIMEOUT_MS
    ): Boolean {
        clearTargetShortcuts(target)
        val item = getMutable(
            target = target,
            salt = salt,
            skipLocalStore = true,
            timeoutMs = timeoutMs,
            probeAllReplicas = false,
            minSeq = minSeq - 1L
        )
        return item != null && item.seq >= minSeq && (expectedValue == null || item.v.contentEquals(expectedValue))
    }

    /**
     * BEP 44 get query to retrieve mutable item for target.
     * Returns null if not found, timeout or verification failure.
     * When [probeAllReplicas] is true, queries all closest swarm nodes without early cancellation
     * to measure empirical multi-point replica retention/decay (nodesResponded).
     * When [minSeq] >= 0, responses with seq <= minSeq are treated as stale and do NOT trigger fast-termination.
     */
    suspend fun getMutable(
        target: ByteArray,
        salt: ByteArray? = null,
        skipLocalStore: Boolean = false,
        timeoutMs: Long = DhtLeafNode.FAST_GET_TIMEOUT_MS,
        probeAllReplicas: Boolean = false,
        minSeq: Long = -1L
    ): DhtLeafNode.MutableItem?

    /**
     * BEP-44 protocol constants shared across [DhtClient] implementations.
     */
    companion object {
        /**
         * Constant sequence number used for BEP 44 mutable puts across unique ephemeral targets.
         * Using a constant seq prevents metadata leakage (such as conversation counters or file transfer sizes)
         * to public DHT nodes.
         */
        const val DEFAULT_MUTABLE_SEQ: Long = 1L
    }

    /**
     * BEP 44 put query to store mutable item.
     */
    suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long = DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        sk: ByteArray,
        skipLocalStore: Boolean = true
    ): Boolean

    /**
     * BEP 44 put query to store mutable item using pre-existing public key and Ed25519 signature.
     * Used for Blind Cooperative Republishing of third-party encrypted records where private seed is unknown.
     */
    suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long = DEFAULT_MUTABLE_SEQ,
        salt: ByteArray? = null,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean = true
    ): Boolean

    /**
     * Send dummy cover traffic (chaffing) to random target.
     * Returns the 20-byte target actually published to DHT, or null on failure.
     */
    suspend fun sendCoverTrafficDummy(): ByteArray?

    /**
     * Replication factor K: number of closest DHT nodes storing mutable items.
     * Default is 8 on Wi-Fi, adaptive 16 on Mobile LTE / Restrictive NAT / CGNAT.
     */
    var replicationK: Int
        get() = 8
        set(_) {}

    /**
     * Dynamically sets replication factor K based on mobile / CGNAT network environment.
     */
    fun setAdaptiveK(isMobileOrCgnat: Boolean) {}

    /**
     * Sends a lightweight KRPC ping query to maintain carrier NAT mapping tables (20–25s timeout).
     */
    suspend fun sendKeepalivePing(): Boolean = false

    /**
     * Samples populated 20-byte DHT target hashes via BEP-51 `sample_infohashes` for decoy target
     * replenishment and blind cooperative republishing discovery.
     */
    suspend fun samplePopulatedTargets(maxTargets: Int = 8): List<ByteArray> = emptyList()
}

