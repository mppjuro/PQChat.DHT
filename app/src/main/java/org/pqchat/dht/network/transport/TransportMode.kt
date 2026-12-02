package org.pqchat.dht.network.transport

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.traffic.PacketClass

/**
 * Selectable decentralized transport routing strategy for PQChat.DHT.
 *
 * Allows direct BitTorrent Mainline DHT (BEP-44), parallel/failover libp2p Kademlia DHT
 * (`/ipfs/kad/1.0.0` with Circuit Relay v2 and AutoNAT), empirical racing between both stacks,
 * or configurable per-packet-type routing priorities with transparent automatic fallback.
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
    ),
    PRIORITY_ROUTED(
        displayName = "Configurable Packet Priorities",
        description = "Per-packet-type preferred transport path with automatic fallback (DHT for handshakes/text, direct libp2p for vector graphics & LPC-10 voice)"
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
 * Logical payload category used to resolve preferred primary transport and fallback path.
 */
enum class TransportPacketType(
    val displayName: String,
    val description: String,
    val wireCode: Int
) {
    HANDSHAKE(
        displayName = "Handshakes & Rekey",
        description = "Initial ML-KEM-512/X25519 handshakes, rekeys, and group control frames",
        wireCode = 1
    ),
    SMALL_TEXT(
        displayName = "Small Text Messages",
        description = "1-on-1 & group text, reactions, location pins, and micro-docs",
        wireCode = 2
    ),
    VECTOR_GRAPHIC(
        displayName = "Vector Graphics & Images",
        description = "Vector sketches and chunked visual payloads",
        wireCode = 3
    ),
    VOICE_NOTE_LPC10(
        displayName = "Voice Notes (LPC-10)",
        description = "Low-bitrate LPC-10 micro-voice segments (1-3 frames)",
        wireCode = 4
    ),
    COVER_AND_BACKGROUND(
        displayName = "Cover Traffic & Republish",
        description = "Cover ACKs, dummy cover traffic, and cooperative blind republishing",
        wireCode = 5
    );

    companion object {
        fun fromWireCode(code: Int): TransportPacketType =
            entries.firstOrNull { it.wireCode == code } ?: SMALL_TEXT

        fun fromFrameType(msgType: Byte, isVectorSketch: Boolean = false): TransportPacketType {
            if (isVectorSketch) return VECTOR_GRAPHIC
            return when (msgType) {
                BinaryFrameCodec.TYPE_HANDSHAKE_FINALIZE,
                BinaryFrameCodec.TYPE_REKEY_OFFER,
                BinaryFrameCodec.TYPE_REKEY_RESPONSE,
                BinaryFrameCodec.TYPE_GROUP_CONTROL,
                BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE,
                BinaryFrameCodec.TYPE_RATCHET_RESYNC,
                BinaryFrameCodec.TYPE_KEY_REVOCATION -> HANDSHAKE
                BinaryFrameCodec.TYPE_CHUNK_DATA -> VECTOR_GRAPHIC
                BinaryFrameCodec.TYPE_VOICE_NOTE -> VOICE_NOTE_LPC10
                BinaryFrameCodec.TYPE_SAFETY_CANARY -> COVER_AND_BACKGROUND
                else -> SMALL_TEXT
            }
        }

        fun fromPacketClass(packetClass: PacketClass): TransportPacketType = when (packetClass) {
            PacketClass.URGENT_CONTROL -> HANDSHAKE
            PacketClass.DIRECT_MESSAGE,
            PacketClass.GROUP_MESSAGE -> SMALL_TEXT
            PacketClass.IMAGE_CHUNK -> VECTOR_GRAPHIC
            PacketClass.BACKGROUND_COVER -> COVER_AND_BACKGROUND
        }
    }
}

/**
 * Preferred primary path and automatic fallback strategy for a [TransportPacketType].
 */
enum class TransportPathPreference(
    val displayName: String,
    val primaryBackend: TransportBackend,
    val fallbackBackend: TransportBackend?,
    val preferDirectLibp2p: Boolean = false,
    val useFragmentedDhtFallback: Boolean = false,
    val raceBoth: Boolean = false
) {
    DHT_PRIMARY_LIBP2P_FALLBACK(
        displayName = "DHT Primary -> libp2p Fallback",
        primaryBackend = TransportBackend.MAINLINE_BEP44,
        fallbackBackend = TransportBackend.LIBP2P_KADEMLIA,
        preferDirectLibp2p = false,
        useFragmentedDhtFallback = false
    ),
    LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK(
        displayName = "Direct libp2p Primary -> Fragmented DHT Fallback",
        primaryBackend = TransportBackend.LIBP2P_KADEMLIA,
        fallbackBackend = TransportBackend.MAINLINE_BEP44,
        preferDirectLibp2p = true,
        useFragmentedDhtFallback = true
    ),
    DUAL_STACK_RACE(
        displayName = "Dual-Stack Parallel Race",
        primaryBackend = TransportBackend.MAINLINE_BEP44,
        fallbackBackend = TransportBackend.LIBP2P_KADEMLIA,
        raceBoth = true
    ),
    DHT_ONLY(
        displayName = "Mainline DHT Only",
        primaryBackend = TransportBackend.MAINLINE_BEP44,
        fallbackBackend = null
    ),
    LIBP2P_ONLY(
        displayName = "libp2p Only",
        primaryBackend = TransportBackend.LIBP2P_KADEMLIA,
        fallbackBackend = null,
        preferDirectLibp2p = true
    );

    companion object {
        fun fromNameOrDefault(
            raw: String?,
            defaultPreference: TransportPathPreference = DHT_PRIMARY_LIBP2P_FALLBACK
        ): TransportPathPreference {
            if (raw.isNullOrBlank()) return defaultPreference
            return entries.firstOrNull { it.name == raw } ?: defaultPreference
        }
    }
}

/**
 * Configurable per-packet-type routing policy specifying primary and fallback transports.
 *
 * Defaults:
 * - Handshakes & small text messages: Mainline DHT primary, libp2p fallback.
 * - Vector graphics & LPC-10 voice notes: direct libp2p connection primary, fragmented DHT transfer fallback.
 */
data class TransportPriorityPolicy(
    val handshake: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    val smallText: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    val vectorGraphic: TransportPathPreference = TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK,
    val voiceNoteLpc10: TransportPathPreference = TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK,
    val coverAndBackground: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    val directAttemptTimeoutMs: Long = DEFAULT_DIRECT_ATTEMPT_TIMEOUT_MS,
    val dhtAttemptTimeoutMs: Long = DEFAULT_DHT_ATTEMPT_TIMEOUT_MS
) {
    fun preferenceFor(packetType: TransportPacketType): TransportPathPreference = when (packetType) {
        TransportPacketType.HANDSHAKE -> handshake
        TransportPacketType.SMALL_TEXT -> smallText
        TransportPacketType.VECTOR_GRAPHIC -> vectorGraphic
        TransportPacketType.VOICE_NOTE_LPC10 -> voiceNoteLpc10
        TransportPacketType.COVER_AND_BACKGROUND -> coverAndBackground
    }

    fun withPreference(
        packetType: TransportPacketType,
        preference: TransportPathPreference
    ): TransportPriorityPolicy = when (packetType) {
        TransportPacketType.HANDSHAKE -> copy(handshake = preference)
        TransportPacketType.SMALL_TEXT -> copy(smallText = preference)
        TransportPacketType.VECTOR_GRAPHIC -> copy(vectorGraphic = preference)
        TransportPacketType.VOICE_NOTE_LPC10 -> copy(voiceNoteLpc10 = preference)
        TransportPacketType.COVER_AND_BACKGROUND -> copy(coverAndBackground = preference)
    }

    companion object {
        const val DEFAULT_DIRECT_ATTEMPT_TIMEOUT_MS = 3_000L
        const val DEFAULT_DHT_ATTEMPT_TIMEOUT_MS = 5_000L
        val DEFAULT = TransportPriorityPolicy()
    }
}

/**
 * Normalized classification of a transport failure triggering automatic fallback.
 */
enum class TransportFailureReason {
    NONE,
    TIMEOUT,
    NETWORK_ERROR,
    ISP_BLOCKED,
    TOR_BLOCKED,
    NO_PEERS,
    REJECTED
}

/**
 * Classifies a raw transport error string / timeout flag into a [TransportFailureReason].
 */
fun classifyTransportFailure(errorMessage: String?, timedOut: Boolean = false): TransportFailureReason {
    if (timedOut) return TransportFailureReason.TIMEOUT
    val msg = errorMessage?.lowercase()?.trim().orEmpty()
    if (msg.isEmpty()) return TransportFailureReason.NONE
    return when {
        "tor blocked" in msg || "fail-closed" in msg || "tor fail-closed" in msg -> TransportFailureReason.TOR_BLOCKED
        "timeout" in msg || "timed out" in msg || "deadline" in msg -> TransportFailureReason.TIMEOUT
        "isp" in msg || "blocked" in msg || "permission denied" in msg ||
            "network is unreachable" in msg || "host is unreachable" in msg ||
            "connection refused" in msg || "enetunreach" in msg || "econnrefused" in msg ||
            "ehostunreach" in msg -> TransportFailureReason.ISP_BLOCKED
        "no libp2p peers" in msg || "no dht peers" in msg || "no direct" in msg ||
            "no peers" in msg || "routing table empty" in msg -> TransportFailureReason.NO_PEERS
        "invalid" in msg || "rejected" in msg || "signature" in msg -> TransportFailureReason.REJECTED
        else -> TransportFailureReason.NETWORK_ERROR
    }
}

/**
 * Pre-signed 900-byte BEP-44 record unit suitable for both direct libp2p streaming and fragmented DHT fallback.
 * When [signingSeed] is provided, [DhtClient.putMutable] is preferred on Mainline DHT backends.
 */
data class SignedFrameUnit(
    val target: ByteArray,
    val payload: ByteArray,
    val seq: Long,
    val salt: ByteArray? = null,
    val publicKey: ByteArray,
    val signature: ByteArray,
    val signingSeed: ByteArray? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedFrameUnit) return false
        return target.contentEquals(other.target) &&
            payload.contentEquals(other.payload) &&
            seq == other.seq &&
            (salt?.contentEquals(other.salt) ?: (other.salt == null)) &&
            publicKey.contentEquals(other.publicKey) &&
            signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int {
        var result = target.contentHashCode()
        result = 31 * result + payload.contentHashCode()
        result = 31 * result + seq.hashCode()
        result = 31 * result + (salt?.contentHashCode() ?: 0)
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + signature.contentHashCode()
        return result
    }
}

/**
 * Outcome metadata returned by priority-routed send operations in [DualStackDhtClient].
 */
data class TransportSendResult(
    val success: Boolean,
    val packetType: TransportPacketType,
    val chosenPreference: TransportPathPreference,
    val finalBackend: TransportBackend?,
    val usedDirectLibp2p: Boolean = false,
    val usedFallback: Boolean = false,
    val usedFragmentedDhtFallback: Boolean = false,
    val primaryFailureReason: TransportFailureReason = TransportFailureReason.NONE,
    val framesDelivered: Int = 0,
    val totalFrames: Int = 1
)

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
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
    val usedDirectStream: Boolean = false
)
