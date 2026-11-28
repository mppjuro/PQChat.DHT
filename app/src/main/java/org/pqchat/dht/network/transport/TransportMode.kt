package org.pqchat.dht.network.transport

/**
 * Selectable decentralized transport routing strategy for PQChat.DHT.
 *
 * Allows direct BitTorrent Mainline DHT (BEP-44), parallel/failover libp2p Kademlia DHT
 * (`/ipfs/kad/1.0.0` with Circuit Relay v2 and AutoNAT), or empirical racing between both stacks.
 */
enum class TransportMode(
    val displayName: String,
    val description: String
) {
    MAINLINE_BEP44_ONLY(
        displayName = "Mainline BEP-44 Only",
        description = "BitTorrent Mainline DHT (UDP KRPC) exclusively"
    ),
    LIBP2P_ONLY(
        displayName = "libp2p Kademlia Only",
        description = "libp2p /ipfs/kad/1.0.0 over TCP streams with Circuit Relay v2 & AutoNAT"
    ),
    DUAL_STACK_RACE(
        displayName = "Dual-Stack Race",
        description = "Parallel Mainline BEP-44 + libp2p Kademlia; fastest verified response wins"
    ),
    AUTO_FALLBACK(
        displayName = "Auto Fallback (Recommended)",
        description = "Mainline BEP-44 primary with automatic libp2p circuit-breaker failover & recovery"
    );

    companion object {
        fun fromNameOrDefault(raw: String?, defaultMode: TransportMode = AUTO_FALLBACK): TransportMode {
            if (raw.isNullOrBlank()) return defaultMode
            return entries.firstOrNull { it.name == raw } ?: defaultMode
        }
    }
}

/**
 * Underlying network backend that handled or attempted a DHT operation.
 */
enum class TransportBackend(val wireName: String) {
    MAINLINE_BEP44("MAINLINE_BEP44"),
    LIBP2P_KADEMLIA("LIBP2P_KADEMLIA")
}

/**
 * Reachability state detected via `/libp2p/autonat/1.0.0` and Circuit Relay v2 negotiation.
 */
enum class AutoNatStatus {
    UNKNOWN,
    PUBLIC,
    PRIVATE,
    RELAYED
}

/**
 * Comparative per-operation telemetry sample emitted by [DualStackDhtClient] whenever
 * Mainline BEP-44 and/or libp2p Kademlia executes a read, write, republish, or cover-traffic call.
 *
 * Strictly contains zero plaintext, zero keys, and only an 8-character target prefix.
 */
data class TransportOperationSample(
    val operation: String,
    val configuredMode: TransportMode,
    val backend: TransportBackend,
    val targetPrefix: String,
    val seqNum: Long = 1L,
    val payloadBytes: Int = 900,
    val rttMs: Long = 0L,
    val success: Boolean = true,
    val wasFallback: Boolean = false,
    val raceWinner: Boolean = false,
    val nodesQueried: Int = 0,
    val nodesResponded: Int = 0,
    val lookupHops: Int = 0,
    val republishAttempt: Int = 0,
    val autoNatStatus: AutoNatStatus = AutoNatStatus.UNKNOWN,
    val usedCircuitRelay: Boolean = false,
    val torActive: Boolean = false,
    val errorCode: String? = null,
    val timestampEpochMs: Long = System.currentTimeMillis()
)
