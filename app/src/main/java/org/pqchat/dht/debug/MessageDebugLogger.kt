package org.pqchat.dht.debug

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.pqchat.dht.BuildConfig
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.RatchetChain
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Diagnostic & Cryptographic Metadata Logger for PQChat DHT.
 *
 * Formats outgoing and incoming message metadata into structured, readable JSON logs.
 * Strictly complies with AGENTS.md §8.1:
 * - NO plaintext messages or decrypted payloads.
 * - NO private key seeds (edPrivateKeySeed), initial seeds (seedInit), or symmetric keys (msgKey).
 * - ONLY protocol metadata, frame sizes, offsets, sequence counters, and public routing identifiers.
 *
 * Prints to stdout (console) and logs to Android Logcat under tag "PQChat-Debug".
 * STRICTLY DISABLED in release builds or when isEnabled is false.
 */
object MessageDebugLogger {

    /** Enables or disables structured debug logging and traffic timeline recording. */
    var isEnabled: Boolean = BuildConfig.DEBUG &&
        System.getProperty("pqchat.disableDebugMessageLogger") != "true"

    /** Total number of structured log banners emitted since process start. */
    val emitCount = AtomicInteger(0)

    /**
     * Classification of DHT frame emissions displayed in the debug traffic timeline.
     */
    enum class TrafficPacketCategory {
        /** User-initiated encrypted message or media chunk frame. */
        REAL_MESSAGE,
        /** Empty cover-traffic slot emitted to maintain uniform frame cadence. */
        COVER_TRAFFIC,
        /** Dummy Poisson chaff packet sent to a disposable random target. */
        POISSON_NOISE,
        /** Indistinguishable cover-traffic acknowledgment frame. */
        COVER_ACK,
        /** Blind cooperative republication of a cached DHT record. */
        BLIND_REPUBLISH,
        /** Protocol control frame such as handshake, rekey, or group control. */
        CONTROL_FRAME
    }

    /**
     * Single debug-only timeline entry representing a DHT frame transmission or receipt.
     *
     * @property id Monotonic event identifier.
     * @property timestampMs UTC epoch timestamp in milliseconds.
     * @property category Packet category for timeline coloring and filtering.
     * @property direction Traffic direction (`"OUTGOING"` or `"INCOMING"`).
     * @property frameSizeBytes Wire payload size in bytes (nominally 900 bytes).
     * @property targetHashPrefix First 8 hex characters of the BEP-44 target hash.
     * @property label Short human-readable frame type label.
     * @property intervalSeconds Optional inter-arrival interval in seconds for Poisson shaping visualization.
     */
    data class TrafficTimelineEvent(
        /** Monotonic event identifier. */
        val id: Long,
        /** UTC epoch timestamp in milliseconds. */
        val timestampMs: Long,
        /** Packet category for timeline coloring and filtering. */
        val category: TrafficPacketCategory,
        /** Traffic direction (`"OUTGOING"` or `"INCOMING"`). */
        val direction: String,
        /** Wire payload size in bytes (nominally 900 bytes). */
        val frameSizeBytes: Int,
        /** First 8 hex characters of the BEP-44 target hash. */
        val targetHashPrefix: String,
        /** Short human-readable frame type label. */
        val label: String,
        /** Optional inter-arrival interval in seconds for Poisson shaping visualization. */
        val intervalSeconds: Double? = null
    )

    private const val MAX_TRAFFIC_EVENTS = 120
    private val nextTrafficEventId = AtomicLong(0L)
    private val _trafficEvents = MutableStateFlow<List<TrafficTimelineEvent>>(emptyList())

    /** Reactive ring buffer of recent debug-only [TrafficTimelineEvent] entries. */
    val trafficEvents: StateFlow<List<TrafficTimelineEvent>> = _trafficEvents.asStateFlow()

    private fun recordTrafficEvent(
        category: TrafficPacketCategory,
        direction: String,
        targetHashHex: String,
        frameSizeBytes: Int = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
        intervalSeconds: Double? = null,
        label: String = category.name,
        timestampMs: Long = System.currentTimeMillis()
    ) {
        if (!BuildConfig.DEBUG || !isEnabled) return
        val prefix = targetHashHex.take(8).ifBlank { "00000000" }
        val event = TrafficTimelineEvent(
            id = nextTrafficEventId.incrementAndGet(),
            timestampMs = timestampMs,
            category = category,
            direction = direction,
            frameSizeBytes = frameSizeBytes,
            targetHashPrefix = prefix,
            label = label,
            intervalSeconds = intervalSeconds
        )
        synchronized(this) {
            val current = _trafficEvents.value
            val updated = if (current.size >= MAX_TRAFFIC_EVENTS) {
                current.drop(current.size - MAX_TRAFFIC_EVENTS + 1) + event
            } else {
                current + event
            }
            _trafficEvents.value = updated
        }
    }

    /**
     * Records a scheduled Poisson / Cover Traffic / ACK / Republish emission into the
     * debug-only visualizer stream without emitting noisy JSON banners or advancing [emitCount].
     */
    fun logCoverTrafficEvent(
        category: TrafficPacketCategory,
        targetHashHex: String,
        frameSizeBytes: Int = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
        intervalSeconds: Double? = null,
        label: String = category.name
    ) {
        recordTrafficEvent(
            category = category,
            direction = "OUTGOING",
            targetHashHex = targetHashHex,
            frameSizeBytes = frameSizeBytes,
            intervalSeconds = intervalSeconds,
            label = label
        )
    }

    /**
     * Clears all recorded events from the [trafficEvents] debug timeline stream.
     */
    fun clearTrafficEvents() {
        synchronized(this) {
            _trafficEvents.value = emptyList()
        }
    }

    /**
     * Emits a synthetic debug-only Poisson + Cover Traffic burst (uniform 900-byte frames)
     * for live topology and adversary-indistinguishability demonstrations.
     */
    fun emitDebugDemoBurst() {
        if (!BuildConfig.DEBUG) return
        val prevEnabled = isEnabled
        isEnabled = true
        try {
            val now = System.currentTimeMillis()
            val sample = listOf(
                Triple(TrafficPacketCategory.POISSON_NOISE, "Poisson Noise", 1.8),
                Triple(TrafficPacketCategory.COVER_TRAFFIC, "Empty Cover Slot", 2.4),
                Triple(TrafficPacketCategory.REAL_MESSAGE, "Text Message (0x02)", 1.1),
                Triple(TrafficPacketCategory.COVER_ACK, "Cover ACK (0x01)", 2.1),
                Triple(TrafficPacketCategory.POISSON_NOISE, "Poisson Noise", 3.0),
                Triple(TrafficPacketCategory.BLIND_REPUBLISH, "Blind Republish", 2.7),
                Triple(TrafficPacketCategory.COVER_TRAFFIC, "Empty Cover Slot", 1.5),
                Triple(TrafficPacketCategory.REAL_MESSAGE, "Voice / Media", 0.9),
                Triple(TrafficPacketCategory.POISSON_NOISE, "Poisson Noise", 2.2),
                Triple(TrafficPacketCategory.COVER_ACK, "Cover ACK (0x01)", 1.9),
                Triple(TrafficPacketCategory.COVER_TRAFFIC, "Empty Cover Slot", 2.6),
                Triple(TrafficPacketCategory.REAL_MESSAGE, "Group Frame", 1.4)
            )
            sample.forEachIndexed { idx, (category, label, interval) ->
                val ts = now - ((sample.size - 1 - idx) * 2_200L)
                val targetPrefix = "%08x".format(0xA100_0000L + idx * 0x1357L)
                recordTrafficEvent(
                    category = category,
                    direction = "OUTGOING",
                    targetHashHex = targetPrefix,
                    frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                    intervalSeconds = interval,
                    label = label,
                    timestampMs = ts
                )
            }
        } finally {
            isEnabled = prevEnabled
        }
    }

    // ==========================================
    // OUTGOING MESSAGES (SENT TO SERVER / DHT)
    // ==========================================

    /**
     * Logs metadata for an outgoing `TYPE_TEXT_MESSAGE` (`0x02`) frame without exposing plaintext or key material.
     *
     * @param contactId Contact identifier (hashed before emission).
     * @param textLength UTF-8 byte length of the encrypted text payload.
     * @param slot Ratchet slot parameters defining the DHT target and ephemeral Ed25519 key.
     * @param seqNum Monotonic message sequence number.
     * @param ackNum Latest acknowledged peer sequence number.
     * @param frame Full encrypted 900-byte DHT frame.
     */
    fun logOutgoingTextMessage(
        contactId: String,
        textLength: Int,
        slot: RatchetChain.SlotParameters,
        seqNum: Int,
        ackNum: Int,
        frame: ByteArray
    ) {
        if (!isEnabled) return

        val paddingCount = BinaryFrameCodec.INNER_PAYLOAD_SIZE - 2 - textLength
        val now = System.currentTimeMillis()

        val jsonMap = linkedMapOf<String, Any?>(
            "event" to "MESSAGE_SENT_TO_DHT_SERVER",
            "direction" to "OUTGOING",
            "context" to "Text message sent to contact",
            "contactIdHash" to SecureLog.sha256Token(contactId),
            "timestampIso" to formatIsoTimestamp(now),
            "dhtServerNetwork" to linkedMapOf(
                "targetSha256" to SecureLog.sha256Token(slot.target),
                "bep44Seq" to DhtClient.DEFAULT_MUTABLE_SEQ,
                "ed25519PublicKeySha256" to SecureLog.sha256Token(slot.edPublicKey)
            ),
            "beforeEncryption_Metadata" to linkedMapOf(
                "totalPlaintextSize" to "${BinaryFrameCodec.CIPHERTEXT_SIZE} bytes (fixed size)",
                "header" to linkedMapOf(
                    "messageType" to "0x02 (TYPE_TEXT_MESSAGE)",
                    "seqNum" to seqNum,
                    "ackNum" to ackNum,
                    "timestampUTC" to now,
                    "timestampIso" to formatIsoTimestamp(now)
                ),
                "payload" to linkedMapOf(
                    "type" to "TextMessage (0x02)",
                    "textByteLength" to textLength,
                    "paddingBytesCount" to maxOf(0, paddingCount),
                    "description" to "Text payload protected by AES-256-GCM encryption (plaintext omitted per AGENTS.md §8.1)"
                )
            ),
            "afterEncryption_Structure" to buildEncryptedStructureMap(
                frame = frame,
                pqcLayerInfo = linkedMapOf(
                    "isDirectPqcCiphertextInPayload" to false,
                    "pqcAlgorithm" to "ML-KEM-512 (Kyber-512 / FIPS 203)",
                    "relation" to "Derivation of ratchet key from KDF initialized with post-quantum exchange",
                    "description" to "Message protected symmetrically by AES-256-GCM using slot key ${slot.counter} from KDF chain (Ratchet)."
                ),
                dhtTarget = slot.target,
                dhtSeq = DhtClient.DEFAULT_MUTABLE_SEQ,
                edPublicKey = slot.edPublicKey
            )
        )

        recordTrafficEvent(
            category = TrafficPacketCategory.REAL_MESSAGE,
            direction = "OUTGOING",
            targetHashHex = CryptoUtils.toHex(slot.target),
            frameSizeBytes = frame.size,
            label = "TEXT (0x02)"
        )
        emitLog("MESSAGE SENT TO DHT SERVER [TEXT]", jsonMap)
    }

    /**
     * Logs metadata for an outgoing `TYPE_REKEY_OFFER` (`0x03`) post-quantum key rotation offer.
     *
     * @param contactId Contact identifier (hashed before emission).
     * @param epoch Target rekey epoch number.
     * @param slot Ratchet slot parameters used for transmission.
     * @param seqNum Monotonic message sequence number.
     * @param ackNum Latest acknowledged peer sequence number.
     * @param mlKemPublicKeySize Size in bytes of the embedded hybrid/ML-KEM public key.
     * @param frame Full encrypted 900-byte DHT frame.
     */
    fun logOutgoingRekeyOffer(
        contactId: String,
        epoch: Long,
        slot: RatchetChain.SlotParameters,
        seqNum: Int,
        ackNum: Int,
        mlKemPublicKeySize: Int,
        frame: ByteArray
    ) {
        if (!isEnabled) return

        val now = System.currentTimeMillis()
        val jsonMap = linkedMapOf<String, Any?>(
            "event" to "MESSAGE_SENT_TO_DHT_SERVER",
            "direction" to "OUTGOING",
            "context" to "PQC key rotation offer (Rekey Offer)",
            "contactIdHash" to SecureLog.sha256Token(contactId),
            "timestampIso" to formatIsoTimestamp(now),
            "dhtServerNetwork" to linkedMapOf(
                "targetSha256" to SecureLog.sha256Token(slot.target),
                "bep44Seq" to DhtClient.DEFAULT_MUTABLE_SEQ,
                "ed25519PublicKeySha256" to SecureLog.sha256Token(slot.edPublicKey)
            ),
            "beforeEncryption_Metadata" to linkedMapOf(
                "totalPlaintextSize" to "${BinaryFrameCodec.CIPHERTEXT_SIZE} bytes",
                "header" to linkedMapOf(
                    "messageType" to "0x03 (TYPE_REKEY_OFFER)",
                    "seqNum" to seqNum,
                    "ackNum" to ackNum,
                    "rekeyEpoch" to epoch
                ),
                "payload" to linkedMapOf(
                    "type" to "RekeyOffer",
                    "rekeyEpoch" to epoch,
                    "pqcPublicKey_MLKEM512" to linkedMapOf(
                        "algorithm" to "ML-KEM-512 (Kyber-512 / FIPS 203)",
                        "role" to "New PQC public key (pk_new)",
                        "sizeBytes" to mlKemPublicKeySize,
                        "description" to "Post-quantum public key for periodic KDF chain rotation"
                    ),
                    "paddingBytesCount" to BinaryFrameCodec.T3_PADDING_SIZE
                )
            ),
            "afterEncryption_Structure" to buildEncryptedStructureMap(
                frame = frame,
                pqcLayerInfo = linkedMapOf(
                    "isDirectPqcCiphertextInPayload" to false,
                    "isPqcPublicKeyInPayload" to true,
                    "pqcAlgorithm" to "ML-KEM-512",
                    "description" to "Payload carries new ML-KEM-512 public key wrapped in symmetric AES-256-GCM encryption."
                ),
                dhtTarget = slot.target,
                dhtSeq = DhtClient.DEFAULT_MUTABLE_SEQ,
                edPublicKey = slot.edPublicKey
            )
        )

        recordTrafficEvent(
            category = TrafficPacketCategory.CONTROL_FRAME,
            direction = "OUTGOING",
            targetHashHex = CryptoUtils.toHex(slot.target),
            frameSizeBytes = frame.size,
            label = "REKEY OFFER (0x03)"
        )
        emitLog("SENT PQC KEY ROTATION OFFER (REKEY OFFER)", jsonMap)
    }

    /**
     * Logs metadata for an outgoing `TYPE_REKEY_RESPONSE` (`0x04`) hybrid KEM encapsulation response.
     *
     * @param contactId Contact identifier (hashed before emission).
     * @param epoch Target rekey epoch number.
     * @param slot Ratchet slot parameters used for transmission.
     * @param seqNum Monotonic message sequence number.
     * @param ackNum Latest acknowledged peer sequence number.
     * @param frame Full encrypted 900-byte DHT frame.
     */
    fun logOutgoingRekeyResponse(
        contactId: String,
        epoch: Long,
        slot: RatchetChain.SlotParameters,
        seqNum: Int,
        ackNum: Int,
        frame: ByteArray
    ) {
        if (!isEnabled) return

        val now = System.currentTimeMillis()
        val jsonMap = linkedMapOf<String, Any?>(
            "event" to "MESSAGE_SENT_TO_DHT_SERVER",
            "direction" to "OUTGOING",
            "context" to "PQC key rotation response (Rekey Response)",
            "contactIdHash" to SecureLog.sha256Token(contactId),
            "timestampIso" to formatIsoTimestamp(now),
            "dhtServerNetwork" to linkedMapOf(
                "targetSha256" to SecureLog.sha256Token(slot.target),
                "bep44Seq" to DhtClient.DEFAULT_MUTABLE_SEQ,
                "ed25519PublicKeySha256" to SecureLog.sha256Token(slot.edPublicKey)
            ),
            "beforeEncryption_Metadata" to linkedMapOf(
                "totalPlaintextSize" to "${BinaryFrameCodec.CIPHERTEXT_SIZE} bytes",
                "header" to linkedMapOf(
                    "messageType" to "0x04 (TYPE_REKEY_RESPONSE)",
                    "seqNum" to seqNum,
                    "ackNum" to ackNum,
                    "rekeyEpoch" to epoch
                ),
                "payload" to linkedMapOf(
                    "type" to "RekeyResponse",
                    "rekeyEpoch" to epoch,
                    "pqcCiphertext_Hybrid" to linkedMapOf(
                        "algorithm" to "Hybrid (ML-KEM-512 + X25519)",
                        "role" to "Hybrid encrypted new rotation secret (ct_new)",
                        "sizeBytes" to BinaryFrameCodec.T4_CIPHERTEXT_SIZE,
                        "description" to "Hybrid ciphertext generated by HybridKem in response to Rekey Offer"
                    ),
                    "paddingBytesCount" to BinaryFrameCodec.T4_PADDING_SIZE
                )
            ),
            "afterEncryption_Structure" to buildEncryptedStructureMap(
                frame = frame,
                pqcLayerInfo = linkedMapOf(
                    "isDirectPqcCiphertextInPayload" to true,
                    "pqcAlgorithm" to "Hybrid (ML-KEM-512 + X25519)",
                    "pqcCiphertextSize" to BinaryFrameCodec.T4_CIPHERTEXT_SIZE,
                    "description" to "DIRECT POST-QUANTUM AND CLASSICAL ENCRYPTION: Hybrid ciphertext capsule (800 B) inside AES-256-GCM frame."
                ),
                dhtTarget = slot.target,
                dhtSeq = DhtClient.DEFAULT_MUTABLE_SEQ,
                edPublicKey = slot.edPublicKey
            )
        )

        recordTrafficEvent(
            category = TrafficPacketCategory.CONTROL_FRAME,
            direction = "OUTGOING",
            targetHashHex = CryptoUtils.toHex(slot.target),
            frameSizeBytes = frame.size,
            label = "REKEY RESPONSE (0x04)"
        )
        emitLog("SENT PQC ROTATION RESPONSE (REKEY RESPONSE)", jsonMap)
    }

    /**
     * Logs metadata for an outgoing `TYPE_CHUNK_DATA` (`0x05`) binary media chunk frame.
     *
     * @param contactId Contact identifier (hashed before emission).
     * @param transferId Unique multipart transfer identifier bytes.
     * @param chunkIndex Zero-based index of this chunk.
     * @param totalChunks Total number of chunks in the transfer.
     * @param dataSize Payload byte count carried by this chunk.
     * @param target 20-byte BEP-44 target hash.
     * @param seq BEP-44 mutable item sequence number.
     * @param frame Full encrypted 900-byte DHT frame.
     */
    fun logOutgoingChunkData(
        contactId: String,
        transferId: ByteArray,
        chunkIndex: Int,
        totalChunks: Int,
        dataSize: Int,
        target: ByteArray,
        seq: Long,
        frame: ByteArray
    ) {
        if (!isEnabled) return

        val now = System.currentTimeMillis()
        val jsonMap = linkedMapOf<String, Any?>(
            "event" to "MESSAGE_SENT_TO_DHT_SERVER",
            "direction" to "OUTGOING",
            "context" to "Binary data fragment (file / PNG image)",
            "contactIdHash" to SecureLog.sha256Token(contactId),
            "timestampIso" to formatIsoTimestamp(now),
            "dhtServerNetwork" to linkedMapOf(
                "targetSha256" to SecureLog.sha256Token(target),
                "bep44Seq" to seq
            ),
            "beforeEncryption_Metadata" to linkedMapOf(
                "totalPlaintextSize" to "${BinaryFrameCodec.CIPHERTEXT_SIZE} bytes",
                "header" to linkedMapOf(
                    "messageType" to "0x05 (TYPE_CHUNK_DATA)",
                    "chunkIndex" to chunkIndex,
                    "totalChunks" to totalChunks,
                    "transferIdHex" to CryptoUtils.toHex(transferId)
                ),
                "payload" to linkedMapOf(
                    "type" to "ChunkData",
                    "chunkIndex" to chunkIndex,
                    "totalChunks" to totalChunks,
                    "transferId" to CryptoUtils.toHex(transferId),
                    "chunkPayloadBytes" to dataSize,
                    "description" to "Fragment of multipart binary transfer"
                )
            ),
            "afterEncryption_Structure" to buildEncryptedStructureMap(
                frame = frame,
                pqcLayerInfo = linkedMapOf(
                    "isDirectPqcCiphertextInPayload" to false,
                    "pqcAlgorithm" to "ML-KEM-512",
                    "description" to "AES key for chunk was derived deterministically from post-quantum protected ratchet."
                ),
                dhtTarget = target,
                dhtSeq = seq,
                edPublicKey = null
            )
        )

        recordTrafficEvent(
            category = TrafficPacketCategory.REAL_MESSAGE,
            direction = "OUTGOING",
            targetHashHex = CryptoUtils.toHex(target),
            frameSizeBytes = frame.size,
            label = "CHUNK (0x05)"
        )
        emitLog("SENT BINARY CHUNK [CHUNK ${chunkIndex + 1}/$totalChunks]", jsonMap)
    }

    /**
     * Logs metadata for Bob's outgoing `TYPE_HANDSHAKE_FINALIZE` (`0x01`) post-quantum handshake frame.
     *
     * @param seq BEP-44 mutable item sequence number.
     * @param frameSize Size in bytes of the serialized handshake frame.
     */
    fun logOutgoingBobHandshake(
        seq: Long,
        frameSize: Int
    ) {
        if (!isEnabled) return

        emitLog(
            "SENT POST-QUANTUM HANDSHAKE FINALIZE TO DHT (BOB -> ALICE)",
            linkedMapOf(
                "timestampIso" to formatIsoTimestamp(System.currentTimeMillis()),
                "bep44Seq" to seq,
                "frameSizeBytes" to frameSize
            )
        )
        recordTrafficEvent(
            category = TrafficPacketCategory.CONTROL_FRAME,
            direction = "OUTGOING",
            targetHashHex = "",
            frameSizeBytes = frameSize,
            label = "HANDSHAKE (0x01)"
        )
    }

    // ==========================================
    // INCOMING MESSAGES (RECEIVED FROM SERVER / DHT)
    // ==========================================

    /**
     * Logs protocol and cryptographic structure metadata for a decrypted incoming DHT frame.
     *
     * @param contactId Optional contact identifier (hashed before emission).
     * @param target 20-byte BEP-44 target hash where the frame was retrieved.
     * @param seq BEP-44 mutable item sequence number.
     * @param senderEdPublicKey Optional sender Ed25519 public key (hashed before emission).
     * @param senderSignature Optional Ed25519 signature bytes used to record signature presence.
     * @param frame Raw encrypted 900-byte frame fetched from the DHT.
     * @param frameMsg Decoded frame header and typed payload.
     */
    fun logIncomingMessage(
        contactId: String?,
        target: ByteArray,
        seq: Long,
        senderEdPublicKey: ByteArray?,
        senderSignature: ByteArray?,
        frame: ByteArray,
        frameMsg: BinaryFrameCodec.FrameMessage
    ) {
        if (!isEnabled) return

        val payloadMap = when (val p = frameMsg.payload) {
            is BinaryFrameCodec.DecodedPayload.TextMessage -> linkedMapOf<String, Any?>(
                "type" to "TextMessage (0x02)",
                "textByteLength" to p.text.toByteArray(Charsets.UTF_8).size,
                "description" to "Decoded message payload (plaintext omitted per AGENTS.md §8.1)"
            )

            is BinaryFrameCodec.DecodedPayload.HandshakeFinalize -> linkedMapOf<String, Any?>(
                "type" to "HandshakeFinalize (0x01)",
                "pqcCiphertext_Hybrid" to linkedMapOf(
                    "algorithm" to "Hybrid (ML-KEM-512 + X25519)",
                    "sizeBytes" to p.hybridCiphertext.size,
                    "description" to "Hybrid encrypted shared secret SS_init"
                ),
                "saltBytesCount" to p.saltParameter.size
            )

            is BinaryFrameCodec.DecodedPayload.RekeyOffer -> linkedMapOf<String, Any?>(
                "type" to "RekeyOffer (0x03)",
                "rekeyEpoch" to p.rekeyEpoch,
                "pqcPublicKey_Hybrid" to linkedMapOf(
                    "algorithm" to "Hybrid (ML-KEM-512 + X25519)",
                    "sizeBytes" to p.hybridPublicKey.size,
                    "description" to "Sender's new public key for KDF rotation"
                )
            )

            is BinaryFrameCodec.DecodedPayload.RekeyResponse -> linkedMapOf<String, Any?>(
                "type" to "RekeyResponse (0x04)",
                "rekeyEpoch" to p.rekeyEpoch,
                "pqcCiphertext_Hybrid" to linkedMapOf(
                    "algorithm" to "Hybrid (ML-KEM-512 + X25519)",
                    "sizeBytes" to p.hybridCiphertext.size,
                    "description" to "Hybrid encrypted new rotation secret SS_rekey"
                )
            )

            is BinaryFrameCodec.DecodedPayload.ChunkData -> linkedMapOf<String, Any?>(
                "type" to "ChunkData (0x05)",
                "transferIdHex" to CryptoUtils.toHex(p.transferId),
                "chunkIndex" to p.chunkIndex,
                "totalChunks" to p.totalChunks,
                "dataSizeBytes" to p.data.size
            )

            is BinaryFrameCodec.DecodedPayload.GroupControl -> linkedMapOf<String, Any?>(
                "type" to "GroupControl (0x06)",
                "controlSubType" to when (p.controlSubType) {
                    BinaryFrameCodec.GROUP_SUBTYPE_INVITE -> "INVITE"
                    BinaryFrameCodec.GROUP_SUBTYPE_REKEY -> "REKEY"
                    BinaryFrameCodec.GROUP_SUBTYPE_LEAVE -> "LEAVE"
                    else -> "UNKNOWN (${p.controlSubType})"
                },
                "groupEpoch" to p.groupEpoch,
                "currentCounter" to p.currentCounter,
                "groupNameSha256" to SecureLog.sha256Token(p.groupName),
                "groupNameByteLength" to p.groupName.toByteArray(Charsets.UTF_8).size,
                "memberCount" to p.members.size,
                "description" to "Decentralized group control PQ Sender Keys over BEP 44 (group name redacted)"
            )

            is BinaryFrameCodec.DecodedPayload.Reaction -> linkedMapOf<String, Any?>(
                "type" to "Reaction (0x07)",
                "targetSeqEpoch" to p.targetSeqEpoch,
                "targetSeqNum" to p.targetSeqNum,
                "emojiSha256" to SecureLog.sha256Token(p.emoji),
                "description" to "Single-frame micro-payload: Emoji reaction linked to message (emoji redacted)"
            )

            is BinaryFrameCodec.DecodedPayload.LocationPin -> linkedMapOf<String, Any?>(
                "type" to "LocationPin (0x08)",
                "latitude" to p.latitude,
                "longitude" to p.longitude,
                "altitude" to p.altitude,
                "accuracy" to p.accuracy,
                "noteSha256" to SecureLog.sha256Token(p.note),
                "noteByteLength" to p.note.toByteArray(Charsets.UTF_8).size,
                "description" to "Single-frame micro-payload: Geographic coordinates pin / Security status (note redacted)"
            )

            is BinaryFrameCodec.DecodedPayload.VoiceNote -> linkedMapOf<String, Any?>(
                "type" to "VoiceNote (0x09)",
                "voiceClipId" to p.voiceClipId,
                "segmentIndex" to p.segmentIndex,
                "totalSegments" to p.totalSegments,
                "durationMs" to p.durationMs,
                "codecMode" to p.codecMode,
                "voiceByteLength" to p.voiceData.size,
                "ephemeralTtlSeconds" to p.ephemeralTtlSeconds,
                "description" to "Ultra-low-bitrate PTT micro-voice note over BEP 44"
            )

            is BinaryFrameCodec.DecodedPayload.GroupPollCreate -> linkedMapOf<String, Any?>(
                "type" to "GroupPollCreate (0x0A:0x01)",
                "pollIdSha256" to SecureLog.sha256Token(p.pollId),
                "questionSha256" to SecureLog.sha256Token(p.question),
                "questionByteLength" to p.question.toByteArray(Charsets.UTF_8).size,
                "optionCount" to p.options.size,
                "isMultiChoice" to p.isMultiChoice,
                "expirationTimestamp" to p.expirationTimestamp,
                "description" to "Single-frame cryptographic group poll creation (question redacted)"
            )

            is BinaryFrameCodec.DecodedPayload.GroupPollVote -> linkedMapOf<String, Any?>(
                "type" to "GroupPollVote (0x0A:0x02)",
                "pollIdSha256" to SecureLog.sha256Token(p.pollId),
                "selectedOptionsBitmask" to p.selectedOptionsBitmask,
                "voteTimestamp" to p.voteTimestamp,
                "description" to "Single-frame cryptographic group poll vote sealed with Group AAD"
            )

            is BinaryFrameCodec.DecodedPayload.GroupPollClose -> linkedMapOf<String, Any?>(
                "type" to "GroupPollClose (0x0A:0x03)",
                "pollIdSha256" to SecureLog.sha256Token(p.pollId),
                "closedTimestamp" to p.closedTimestamp,
                "description" to "Single-frame cryptographic group poll closure sealed with Group AAD"
            )

            is BinaryFrameCodec.DecodedPayload.SafetyCanary -> linkedMapOf<String, Any?>(
                "type" to "SafetyCanary (0x0B)",
                "triggerReason" to p.triggerReason,
                "canaryIdSha256" to SecureLog.sha256Token(p.canaryId),
                "triggerTimestamp" to p.triggerTimestamp,
                "latitude" to p.latitude,
                "longitude" to p.longitude,
                "noteSha256" to SecureLog.sha256Token(p.note),
                "noteByteLength" to p.note.toByteArray(Charsets.UTF_8).size,
                "description" to "Dead Man's Switch / Duress safety canary alarm frame (note redacted)"
            )

            is BinaryFrameCodec.DecodedPayload.CompressedMicroDoc -> linkedMapOf<String, Any?>(
                "type" to "CompressedMicroDoc (0x0C:0x01)",
                "titleByteLength" to p.title.toByteArray(Charsets.UTF_8).size,
                "bodyByteLength" to p.markdownBody.toByteArray(Charsets.UTF_8).size,
                "compressionAlg" to p.compressionAlg,
                "ephemeralTtlSeconds" to p.ephemeralTtlSeconds,
                "description" to "Single-frame Deflate compressed Markdown/code micro-doc (content omitted)"
            )

            is BinaryFrameCodec.DecodedPayload.ContactIntroducer -> linkedMapOf<String, Any?>(
                "type" to "ContactIntroducer (0x0C:0x02)",
                "qrPayloadByteLength" to p.qrPayload.size,
                "description" to "Single-frame Trusted Contact Introducer card (keys/seed omitted)"
            )

            is BinaryFrameCodec.DecodedPayload.SealedGroupInvite -> linkedMapOf<String, Any?>(
                "type" to "SealedGroupInvite (0x0D)",
                "groupEpoch" to p.groupEpoch,
                "dhtReplicationK" to p.dhtReplicationK,
                "dhtTtlHours" to p.dhtTtlHours,
                "sealedKeyBytes" to p.sealedGroupKey.size,
                "description" to "Single-frame zero-metadata sealed group invite (no third-party member list)"
            )

            is BinaryFrameCodec.DecodedPayload.RatchetResync -> linkedMapOf<String, Any?>(
                "type" to "RatchetResync (0x0E)",
                "resyncEpoch" to p.resyncEpoch,
                "senderCounterOut" to p.senderCounterOut,
                "resyncTimestampUtc" to p.resyncTimestampUtc,
                "hasHybridPublicKey" to (p.hybridPublicKey != null),
                "description" to "Deterministic rendezvous ratchet resync beacon"
            )

            is BinaryFrameCodec.DecodedPayload.KeyRevocation -> linkedMapOf<String, Any?>(
                "type" to "KeyRevocation (0x0F)",
                "revokedEpoch" to p.revokedEpoch,
                "reasonCode" to p.reasonCode,
                "isGroupScoped" to p.isGroupScoped,
                "requiresQrRehandshake" to p.requiresQrRehandshake,
                "hasValidSignature" to BinaryFrameCodec.verifyKeyRevocationSignature(p),
                "description" to "Decentralized key revocation signed by Offline Master Key"
            )
        }

        val pqcAnalysis = when (frameMsg.msgType) {
            BinaryFrameCodec.TYPE_HANDSHAKE_FINALIZE -> linkedMapOf(
                "isDirectPqcCiphertextInPayload" to true,
                "pqcAlgorithm" to "ML-KEM-512",
                "description" to "Received ML-KEM-512 capsule. Requires decapsulation with private key sk_A to recover SS_init."
            )

            BinaryFrameCodec.TYPE_REKEY_OFFER -> linkedMapOf(
                "isDirectPqcCiphertextInPayload" to false,
                "isPqcPublicKeyInPayload" to true,
                "pqcAlgorithm" to "ML-KEM-512",
                "description" to "Received new PQC public key pk_new. Will be used to encapsulate new rotation secret SS_rekey."
            )

            BinaryFrameCodec.TYPE_REKEY_RESPONSE -> linkedMapOf(
                "isDirectPqcCiphertextInPayload" to true,
                "pqcAlgorithm" to "ML-KEM-512",
                "description" to "Received capsule of new rotation secret. Will be decapsulated with key sk_new to update KDF chain."
            )

            else -> linkedMapOf(
                "isDirectPqcCiphertextInPayload" to false,
                "pqcAlgorithm" to "ML-KEM-512",
                "description" to "Message decrypted symmetrically with AES key derived from post-quantum KDF chain (Ratchet)."
            )
        }

        val typeLabel = when (frameMsg.msgType) {
            BinaryFrameCodec.TYPE_TEXT_MESSAGE -> "TEXT"
            BinaryFrameCodec.TYPE_HANDSHAKE_FINALIZE -> "HANDSHAKE FINALIZE"
            BinaryFrameCodec.TYPE_REKEY_OFFER -> "REKEY OFFER"
            BinaryFrameCodec.TYPE_REKEY_RESPONSE -> "REKEY RESPONSE"
            BinaryFrameCodec.TYPE_CHUNK_DATA -> "CHUNK"
            BinaryFrameCodec.TYPE_GROUP_CONTROL -> "GROUP CONTROL"
            BinaryFrameCodec.TYPE_REACTION -> "EMOJI REACTION"
            BinaryFrameCodec.TYPE_LOCATION_PIN -> "LOCATION PIN"
            BinaryFrameCodec.TYPE_VOICE_NOTE -> "VOICE NOTE"
            BinaryFrameCodec.TYPE_COMPRESSED_MICRO_DOC -> "COMPRESSED MICRO-DOC / INTRODUCER"
            BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE -> "SEALED GROUP INVITE"
            BinaryFrameCodec.TYPE_RATCHET_RESYNC -> "RATCHET RESYNC"
            BinaryFrameCodec.TYPE_KEY_REVOCATION -> "KEY REVOCATION"
            else -> "TYPE 0x%02X".format(frameMsg.msgType)
        }

        val now = System.currentTimeMillis()
        val jsonMap = linkedMapOf<String, Any?>(
            "event" to "MESSAGE_RECEIVED_FROM_DHT_SERVER",
            "direction" to "INCOMING",
            "context" to "Received message from DHT server ($typeLabel)",
            "contactIdHash" to contactId?.let { SecureLog.sha256Token(it) },
            "timestampIso" to formatIsoTimestamp(now),
            "dhtServerNetwork" to linkedMapOf(
                "targetSha256" to SecureLog.sha256Token(target),
                "bep44Seq" to seq,
                "senderEd25519PublicKeySha256" to (senderEdPublicKey?.let { SecureLog.sha256Token(it) } ?: "unknown"),
                "hasSignature" to (senderSignature != null)
            ),
            "beforeDecryption_EncryptedStructure" to linkedMapOf(
                "totalFrameSize" to "${frame.size} bytes (raw data fetched from DHT)",
                "layer1_Symmetric_AES_GCM" to linkedMapOf(
                    "algorithm" to "AES-256-GCM (NIST SP 800-38D)",
                    "symmetricKeyRole" to "AES-256-GCM key derived from Ratchet KDF",
                    "iv" to linkedMapOf(
                        "offset" to "Bytes 0..11 (12 bytes)",
                        "role" to "Initialization Vector (IV)",
                        "sizeBytes" to BinaryFrameCodec.IV_SIZE
                    ),
                    "authenticationTag" to linkedMapOf(
                        "offset" to "Bytes 12..27 (16 bytes)",
                        "role" to "GMAC Authentication Tag",
                        "sizeBytes" to BinaryFrameCodec.TAG_SIZE
                    ),
                    "ciphertext" to linkedMapOf(
                        "offset" to "Bytes 28..899 (872 bytes)",
                        "role" to "AES-256-GCM Ciphertext",
                        "sizeBytes" to BinaryFrameCodec.CIPHERTEXT_SIZE
                    )
                )
            ),
            "afterDecryption_Metadata" to linkedMapOf(
                "decryptionStatus" to "SUCCESS (AES-GCM integrity tag verified successfully)",
                "header" to linkedMapOf(
                    "messageType" to "0x%02X".format(frameMsg.msgType),
                    "seqNum" to frameMsg.seqNum,
                    "ackNum" to frameMsg.ackNum,
                    "timestampUTC" to frameMsg.timestampUTC,
                    "timestampIso" to formatIsoTimestamp(frameMsg.timestampUTC)
                ),
                "payload" to payloadMap,
                "postQuantumAnalysis" to pqcAnalysis
            )
        )

        val trafficCategory = when (frameMsg.msgType) {
            BinaryFrameCodec.TYPE_TEXT_MESSAGE,
            BinaryFrameCodec.TYPE_CHUNK_DATA,
            BinaryFrameCodec.TYPE_VOICE_NOTE,
            BinaryFrameCodec.TYPE_LOCATION_PIN,
            BinaryFrameCodec.TYPE_REACTION,
            BinaryFrameCodec.TYPE_COMPRESSED_MICRO_DOC -> TrafficPacketCategory.REAL_MESSAGE

            else -> TrafficPacketCategory.CONTROL_FRAME
        }
        recordTrafficEvent(
            category = trafficCategory,
            direction = "INCOMING",
            targetHashHex = CryptoUtils.toHex(target),
            frameSizeBytes = frame.size,
            label = typeLabel
        )
        emitLog("RECEIVED MESSAGE FROM DHT SERVER [$typeLabel]", jsonMap)
    }

    /**
     * Logs Alice's receipt and decapsulation status for an incoming `TYPE_HANDSHAKE_FINALIZE` (`0x01`) frame.
     *
     * @param seq BEP-44 mutable item sequence number.
     * @param frameSize Size in bytes of the received handshake frame.
     * @param decapsulationSuccess Whether hybrid KEM decapsulation succeeded.
     */
    fun logIncomingAliceHandshakeFinalize(
        seq: Long,
        frameSize: Int,
        decapsulationSuccess: Boolean
    ) {
        if (!isEnabled) return

        emitLog(
            "RECEIVED POST-QUANTUM HANDSHAKE (ALICE <- BOB)",
            linkedMapOf(
                "timestampIso" to formatIsoTimestamp(System.currentTimeMillis()),
                "bep44Seq" to seq,
                "frameSizeBytes" to frameSize,
                "decapsulationSuccess" to decapsulationSuccess
            )
        )
        recordTrafficEvent(
            category = TrafficPacketCategory.CONTROL_FRAME,
            direction = "INCOMING",
            targetHashHex = "",
            frameSizeBytes = frameSize,
            label = "HANDSHAKE (0x01)"
        )
    }

    // ==========================================
    // STRUCTURAL HELPERS
    // ==========================================

    private fun buildEncryptedStructureMap(
        frame: ByteArray,
        pqcLayerInfo: Map<String, Any?>,
        dhtTarget: ByteArray,
        dhtSeq: Long,
        edPublicKey: ByteArray?
    ): Map<String, Any?> {
        return linkedMapOf(
            "totalFrameSize" to "${frame.size} bytes (BEP 44 frame standard)",
            "layer1_Symmetric_AES_GCM" to linkedMapOf(
                "algorithm" to "AES-256-GCM (NIST SP 800-38D)",
                "symmetricKeyRole" to "AES-256-GCM session key derived from Ratchet KDF",
                "keySizeBytes" to 32,
                "iv" to linkedMapOf(
                    "offset" to "Bytes 0..11 (12 bytes)",
                    "role" to "Initialization Vector (IV / Nonce)",
                    "sizeBytes" to BinaryFrameCodec.IV_SIZE,
                    "description" to "Random initialization vector ensuring ciphertext uniqueness"
                ),
                "authenticationTag" to linkedMapOf(
                    "offset" to "Bytes 12..27 (16 bytes)",
                    "role" to "GMAC Authentication Tag (MAC)",
                    "sizeBytes" to BinaryFrameCodec.TAG_SIZE,
                    "description" to "Cryptographic integrity and authenticity tag for message"
                ),
                "ciphertext" to linkedMapOf(
                    "offset" to "Bytes 28..899 (872 bytes)",
                    "role" to "AES-256-GCM Ciphertext",
                    "sizeBytes" to BinaryFrameCodec.CIPHERTEXT_SIZE,
                    "description" to "Encrypted content covering frame header and payload"
                )
            ),
            "layer2_PostQuantum_PQC" to pqcLayerInfo,
            "layer3_DhtRouting_BEP44" to linkedMapOf(
                "protocol" to "BitTorrent Mainline DHT (BEP 44 Mutable Item)",
                "targetSha256" to SecureLog.sha256Token(dhtTarget),
                "bep44Seq" to dhtSeq,
                "ed25519PublicKeySha256" to (edPublicKey?.let { SecureLog.sha256Token(it) } ?: "derived from seed")
            )
        )
    }

    private fun formatIsoTimestamp(millis: Long): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date(millis))
    }

    // ==========================================
    // JSON FORMATTER & CONSOLE EMITTER
    // ==========================================

    private const val HEX_DIGITS = "0123456789abcdef"

    private fun emitLog(title: String, jsonMap: Map<String, Any?>) {
        if (!BuildConfig.DEBUG || !isEnabled) return
        emitCount.incrementAndGet()
        val rawBanner = StringBuilder(512).apply {
            appendLine("╔══════════════════════════════════════════════════════════════════════════════")
            appendLine("║ [PQChat-DEBUG] $title")
            appendLine("╚══════════════════════════════════════════════════════════════════════════════")
            appendJsonValue(this, jsonMap, indentLevel = 0)
        }.toString()
        val banner = SecureLog.redactAndHash(rawBanner)

        // Emit once via SecureLog to avoid duplicate System.out banners and GC pressure on Android.
        // Pure JVM unit tests still receive output via SecureLog's stdout fallback.
        var start = 0
        var chunkStart = 0
        val totalLen = banner.length
        while (start < totalLen) {
            val nl = banner.indexOf('\n', start)
            val lineEnd = if (nl < 0) totalLen else nl + 1
            if (lineEnd - chunkStart > 3500 && start > chunkStart) {
                SecureLog.i("PQChat-Debug", banner.substring(chunkStart, start).trimEnd())
                chunkStart = start
            }
            start = lineEnd
        }
        if (chunkStart < totalLen) {
            SecureLog.i("PQChat-Debug", banner.substring(chunkStart, totalLen).trimEnd())
        }
    }

    /**
     * Formats an arbitrary Kotlin value (maps, collections, arrays, scalars) into pretty-printed JSON.
     *
     * @param value Value to serialize.
     * @param indentLevel Current indentation depth in 2-space increments.
     * @return Formatted JSON representation.
     */
    fun toJsonString(value: Any?, indentLevel: Int = 0): String {
        val sb = StringBuilder(256)
        appendJsonValue(sb, value, indentLevel)
        return sb.toString()
    }

    private fun appendIndent(sb: StringBuilder, indentLevel: Int) {
        repeat(indentLevel) {
            sb.append("  ")
        }
    }

    private fun appendJsonValue(sb: StringBuilder, value: Any?, indentLevel: Int) {
        when (value) {
            null -> sb.append("null")

            is Boolean -> sb.append(value)

            is Number -> sb.append(value)

            is String -> appendEscapedJsonString(sb, value)

            is Map<*, *> -> {
                if (value.isEmpty()) {
                    sb.append("{}")
                    return
                }
                sb.append("{\n")
                var first = true
                for ((k, v) in value.entries) {
                    if (!first) sb.append(",\n")
                    first = false
                    appendIndent(sb, indentLevel + 1)
                    sb.append('"').append(k).append("\": ")
                    appendJsonValue(sb, v, indentLevel + 1)
                }
                sb.append('\n')
                appendIndent(sb, indentLevel)
                sb.append('}')
            }

            is Collection<*> -> {
                if (value.isEmpty()) {
                    sb.append("[]")
                    return
                }
                sb.append("[\n")
                var first = true
                for (v in value) {
                    if (!first) sb.append(",\n")
                    first = false
                    appendIndent(sb, indentLevel + 1)
                    appendJsonValue(sb, v, indentLevel + 1)
                }
                sb.append('\n')
                appendIndent(sb, indentLevel)
                sb.append(']')
            }

            is Array<*> -> {
                if (value.isEmpty()) {
                    sb.append("[]")
                    return
                }
                sb.append("[\n")
                for (i in value.indices) {
                    if (i > 0) sb.append(",\n")
                    appendIndent(sb, indentLevel + 1)
                    appendJsonValue(sb, value[i], indentLevel + 1)
                }
                sb.append('\n')
                appendIndent(sb, indentLevel)
                sb.append(']')
            }

            else -> appendEscapedJsonString(sb, value.toString())
        }
    }

    private fun appendEscapedJsonString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '\\' -> sb.append("\\\\")

                '"' -> sb.append("\\\"")

                '\b' -> sb.append("\\b")

                '\u000C' -> sb.append("\\f")

                '\n' -> sb.append("\\n")

                '\r' -> sb.append("\\r")

                '\t' -> sb.append("\\t")

                else -> {
                    val code = ch.code
                    if (code < 32) {
                        sb.append("\\u00")
                        sb.append(HEX_DIGITS[(code ushr 4) and 0xF])
                        sb.append(HEX_DIGITS[code and 0xF])
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
    }
}
