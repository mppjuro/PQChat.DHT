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
    /** Short human-readable label for UI display. */
    val displayName: String,
    /** Detailed summary of how this routing mode behaves. */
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
        displayName = "Auto Fallback",
        description = "Mainline BEP-44 primary with automatic libp2p circuit-breaker failover & recovery"
    ),
    PRIORITY_ROUTED(
        displayName = "Configurable Packet Priorities",
        description = "Per-packet-type preferred transport path with automatic fallback (DHT for handshakes/text, direct libp2p for vector graphics & LPC-10 voice)"
    );

    /**
     * Parsing helpers for [TransportMode].
     */
    companion object {
        /** Parses a [TransportMode] enum name or falls back to [defaultMode] when blank or unknown. */
        fun fromNameOrDefault(raw: String?, defaultMode: TransportMode = DUAL_STACK_RACE): TransportMode {
            if (raw.isNullOrBlank()) return defaultMode
            return entries.firstOrNull { it.name == raw } ?: defaultMode
        }
    }
}

/**
 * Underlying network backend that handled or attempted a DHT operation.
 */
enum class TransportBackend(
    /** Canonical backend name used in telemetry and persisted logs. */
    val wireName: String
) {
    MAINLINE_BEP44("MAINLINE_BEP44"),
    LIBP2P_KADEMLIA("LIBP2P_KADEMLIA")
}

/**
 * Logical payload category used to resolve preferred primary transport and fallback path.
 */
enum class TransportPacketType(
    /** Short human-readable category name for UI display. */
    val displayName: String,
    /** Description of the message and payload types mapped to this category. */
    val description: String,
    /** Compact integer code transmitted over `/pqchat/direct/1.0.0`. */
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

    /**
     * Wire-code and frame-type mapping helpers for [TransportPacketType].
     */
    companion object {
        /** Resolves a [TransportPacketType] from its [wireCode], defaulting to [SMALL_TEXT]. */
        fun fromWireCode(code: Int): TransportPacketType =
            entries.firstOrNull { it.wireCode == code } ?: SMALL_TEXT

        /** Maps a binary frame message type byte (and optional vector-sketch flag) to a [TransportPacketType]. */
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

        /** Maps an outbound queue [PacketClass] to its corresponding [TransportPacketType]. */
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
    /** Short human-readable label for UI display. */
    val displayName: String,
    /** Primary transport backend attempted first. */
    val primaryBackend: TransportBackend,
    /** Optional fallback transport backend attempted when the primary fails, or null if disabled. */
    val fallbackBackend: TransportBackend?,
    /** Whether to prefer `/pqchat/direct/1.0.0` streaming on libp2p before Kademlia DHT puts. */
    val preferDirectLibp2p: Boolean = false,
    /** Whether fallback to Mainline BEP-44 transmits each 900-byte fragment independently. */
    val useFragmentedDhtFallback: Boolean = false,
    /** Whether both backends should be executed concurrently in a race. */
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

    /**
     * Parsing helpers for [TransportPathPreference].
     */
    companion object {
        /** Parses a [TransportPathPreference] enum name or falls back to [defaultPreference] when blank or unknown. */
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
    /** Path preference applied to [TransportPacketType.HANDSHAKE] traffic. */
    val handshake: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    /** Path preference applied to [TransportPacketType.SMALL_TEXT] traffic. */
    val smallText: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    /** Path preference applied to [TransportPacketType.VECTOR_GRAPHIC] traffic. */
    val vectorGraphic: TransportPathPreference = TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK,
    /** Path preference applied to [TransportPacketType.VOICE_NOTE_LPC10] traffic. */
    val voiceNoteLpc10: TransportPathPreference = TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK,
    /** Path preference applied to [TransportPacketType.COVER_AND_BACKGROUND] traffic. */
    val coverAndBackground: TransportPathPreference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
    /** Per-attempt timeout in milliseconds for direct libp2p stream pushes. */
    val directAttemptTimeoutMs: Long = DEFAULT_DIRECT_ATTEMPT_TIMEOUT_MS,
    /** Per-frame timeout in milliseconds for Mainline BEP-44 DHT attempts before fallback. */
    val dhtAttemptTimeoutMs: Long = DEFAULT_DHT_ATTEMPT_TIMEOUT_MS
) {
    /** Returns the configured [TransportPathPreference] for [packetType]. */
    fun preferenceFor(packetType: TransportPacketType): TransportPathPreference = when (packetType) {
        TransportPacketType.HANDSHAKE -> handshake
        TransportPacketType.SMALL_TEXT -> smallText
        TransportPacketType.VECTOR_GRAPHIC -> vectorGraphic
        TransportPacketType.VOICE_NOTE_LPC10 -> voiceNoteLpc10
        TransportPacketType.COVER_AND_BACKGROUND -> coverAndBackground
    }

    /** Returns a copy of this policy with [packetType] updated to [preference]. */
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

    /**
     * Default timeout constants and preset policy for [TransportPriorityPolicy].
     */
    companion object {
        /** Default timeout in milliseconds for direct libp2p stream attempts. */
        const val DEFAULT_DIRECT_ATTEMPT_TIMEOUT_MS = 3_000L

        /** Default timeout in milliseconds for Mainline DHT attempts before fallback. */
        const val DEFAULT_DHT_ATTEMPT_TIMEOUT_MS = 5_000L

        /** Default [TransportPriorityPolicy] instance. */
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
    REJECTED,
    /** Authentication, authorization, signature, or BEP-44 write-token error on the transport path. */
    AUTH_ERROR
}

/**
 * Classifies a raw transport error string, timeout flag, and optional peer count into a [TransportFailureReason].
 */
fun classifyTransportFailure(
    errorMessage: String?,
    timedOut: Boolean = false,
    activePeerCount: Int = -1
): TransportFailureReason {
    if (timedOut) return TransportFailureReason.TIMEOUT
    val msg = errorMessage?.lowercase()?.trim().orEmpty()
    if (msg.isEmpty()) {
        return if (activePeerCount == 0) TransportFailureReason.NO_PEERS else TransportFailureReason.NONE
    }
    return when {
        "tor blocked" in msg || "fail-closed" in msg || "tor fail-closed" in msg -> TransportFailureReason.TOR_BLOCKED

        "[203]" in msg || "[206]" in msg || "bad token" in msg || "invalid token" in msg ||
            "token mismatch" in msg || "token expired" in msg || "tokenmap empty" in msg ||
            "missing token" in msg || "unauthorized" in msg || "authentication" in msg ||
            "auth error" in msg || "auth failed" in msg || "forbidden" in msg ||
            "401" in msg || "403" in msg || "signature" in msg -> TransportFailureReason.AUTH_ERROR

        "timeout" in msg || "timed out" in msg || "deadline" in msg -> TransportFailureReason.TIMEOUT

        "isp" in msg || "blocked" in msg || "permission denied" in msg ||
            "network is unreachable" in msg || "host is unreachable" in msg ||
            "connection refused" in msg || "enetunreach" in msg || "econnrefused" in msg ||
            "ehostunreach" in msg -> TransportFailureReason.ISP_BLOCKED

        "no libp2p peers" in msg || "no dht peers" in msg || "no direct" in msg ||
            "no peers" in msg || "no nodes" in msg || "zero peers" in msg ||
            "routing table empty" in msg || "0 peers" in msg ||
            "peer list empty" in msg -> TransportFailureReason.NO_PEERS

        "invalid" in msg || "rejected" in msg || "malformed" in msg -> TransportFailureReason.REJECTED

        activePeerCount == 0 &&
            ("put failed" in msg || "zero acks" in msg || "transport put failed" in msg) ->
            TransportFailureReason.NO_PEERS

        else -> TransportFailureReason.NETWORK_ERROR
    }
}

/**
 * Pre-signed 900-byte BEP-44 record unit suitable for both direct libp2p streaming and fragmented DHT fallback.
 * When [signingSeed] is provided, [org.pqchat.dht.dht.leaf.DhtClient.putMutable] is preferred on Mainline DHT backends.
 */
data class SignedFrameUnit(
    /** 20-byte BEP-44 SHA-1 target derived from [publicKey]. */
    val target: ByteArray,
    /** Rigid 900-byte encrypted frame payload. */
    val payload: ByteArray,
    /** Monotonic BEP-44 sequence number. */
    val seq: Long,
    /** Optional BEP-44 salt bytes, or null when unsalted. */
    val salt: ByteArray? = null,
    /** 32-byte ephemeral Ed25519 public key for this slot. */
    val publicKey: ByteArray,
    /** 64-byte Ed25519 signature over the BEP-44 signing payload. */
    val signature: ByteArray,
    /** Optional 32-byte Ed25519 signing seed used by Mainline DHT backends that sign on send. */
    val signingSeed: ByteArray? = null
) {
    /** Compares two [SignedFrameUnit] instances by value across all byte-array fields. */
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

    /** Computes a content-based hash code across [target], [payload], [seq], [salt], [publicKey], and [signature]. */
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
    /** Whether all frames in the batch were delivered successfully. */
    val success: Boolean,
    /** Logical [TransportPacketType] routed by this operation. */
    val packetType: TransportPacketType,
    /** Resolved [TransportPathPreference] applied to the send attempt. */
    val chosenPreference: TransportPathPreference,
    /** Backend that ultimately succeeded, or null if all attempts failed. */
    val finalBackend: TransportBackend?,
    /** True if delivery completed over `/pqchat/direct/1.0.0`. */
    val usedDirectLibp2p: Boolean = false,
    /** True if delivery fell back to a secondary backend after primary failure or circuit-breaker skip. */
    val usedFallback: Boolean = false,
    /** True if direct libp2p delivery fell back to fragmented Mainline BEP-44 DHT storage. */
    val usedFragmentedDhtFallback: Boolean = false,
    /** Normalized reason for primary path failure when fallback or failure occurred. */
    val primaryFailureReason: TransportFailureReason = TransportFailureReason.NONE,
    /** Number of frames successfully delivered before completion or failure. */
    val framesDelivered: Int = 0,
    /** Total number of frames in the submitted batch. */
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
    /** Operation identifier such as `GET`, `PUT`, `DIRECT_PUT`, or `FRAGMENTED_DHT_PUT`. */
    val operation: String,
    /** Global [TransportMode] active when the operation executed. */
    val configuredMode: TransportMode,
    /** Transport backend that executed this sampled attempt. */
    val backend: TransportBackend,
    /** 8-character hexadecimal prefix of the 20-byte DHT target. */
    val targetPrefix: String,
    /** BEP-44 sequence number associated with the operation. */
    val seqNum: Long = 1L,
    /** Wire payload size in bytes (typically 900 bytes on success). */
    val payloadBytes: Int = 900,
    /** Measured round-trip latency in milliseconds for this attempt. */
    val rttMs: Long = 0L,
    /** Whether this attempt succeeded. */
    val success: Boolean = true,
    /** Whether this attempt ran as a fallback after another path failed or was skipped. */
    val wasFallback: Boolean = false,
    /** Whether this attempt won a parallel dual-stack race. */
    val raceWinner: Boolean = false,
    /** Number of DHT or libp2p peers queried during the operation. */
    val nodesQueried: Int = 0,
    /** Number of peers that returned a valid response or ACK. */
    val nodesResponded: Int = 0,
    /** Number of iterative Kademlia lookup hops executed. */
    val lookupHops: Int = 0,
    /** Republish attempt counter for diagnostic telemetry. */
    val republishAttempt: Int = 0,
    /** Observed AutoNAT reachability state when the backend is libp2p. */
    val autoNatStatus: AutoNatStatus = AutoNatStatus.UNKNOWN,
    /** True if the operation traversed a Circuit Relay v2 tunnel. */
    val usedCircuitRelay: Boolean = false,
    /** True if Tor routing or Tor fail-closed blocking was active during the operation. */
    val torActive: Boolean = false,
    /** Normalized or backend error summary when the attempt failed. */
    val errorCode: String? = null,
    /** UTC epoch timestamp in milliseconds when the sample was emitted. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** Logical [TransportPacketType] associated with the operation. */
    val packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
    /** True if the operation completed via `/pqchat/direct/1.0.0` direct streaming. */
    val usedDirectStream: Boolean = false
)
