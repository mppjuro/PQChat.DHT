package org.pqchat.dht.crypto

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater

object BinaryFrameCodec {
    /**
     * BEP 44 hard limit for the bencoded 'v' field (including bencode string length prefix "len:...").
     */
    const val MAX_DHT_VALUE_BYTES = 1000

    /**
     * Maximum binary frame payload size to guarantee that Bencode.encode(frame) <= MAX_DHT_VALUE_BYTES.
     * For 900 bytes: "900:" (4 bytes) + 900 bytes = 904 bytes <= 1000 bytes.
     */
    const val MAX_FRAME_PAYLOAD_BYTES = 900

    const val TOTAL_FRAME_SIZE = MAX_FRAME_PAYLOAD_BYTES
    const val IV_SIZE = 12
    const val TAG_SIZE = 16
    const val CIPHERTEXT_SIZE = MAX_FRAME_PAYLOAD_BYTES - IV_SIZE - TAG_SIZE // 872
    const val INNER_HEADER_SIZE = 13
    const val INNER_PAYLOAD_SIZE = CIPHERTEXT_SIZE - INNER_HEADER_SIZE // 859

    const val TYPE_HANDSHAKE_FINALIZE: Byte = 0x01
    const val TYPE_TEXT_MESSAGE: Byte = 0x02
    const val TYPE_REKEY_OFFER: Byte = 0x03
    const val TYPE_REKEY_RESPONSE: Byte = 0x04
    const val TYPE_CHUNK_DATA: Byte = 0x05
    const val TYPE_GROUP_CONTROL: Byte = 0x06
    const val TYPE_REACTION: Byte = 0x07
    const val TYPE_LOCATION_PIN: Byte = 0x08
    const val TYPE_VOICE_NOTE: Byte = 0x09
    const val TYPE_GROUP_POLL: Byte = 0x0A
    const val TYPE_SAFETY_CANARY: Byte = 0x0B
    const val TYPE_COMPRESSED_MICRO_DOC: Byte = 0x0C
    const val TYPE_SEALED_GROUP_INVITE: Byte = 0x0D
    const val TYPE_RATCHET_RESYNC: Byte = 0x0E
    const val TYPE_KEY_REVOCATION: Byte = 0x0F

    const val KEY_REVOCATION_VERSION: Byte = 0x01
    const val KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE: Byte = 0x01
    const val KEY_REVOCATION_FLAG_GROUP_SCOPED: Byte = 0x02

    const val REVOCATION_REASON_DEVICE_COMPROMISED: Byte = 0x01
    const val REVOCATION_REASON_KEY_LOST: Byte = 0x02
    const val REVOCATION_REASON_DURESS_COMPROMISE: Byte = 0x03
    const val REVOCATION_REASON_GROUP_MEMBER_REJECTED: Byte = 0x04

    // Type 0x0F fixed body layout:
    // version(1) + flags(1) + reasonCode(1) + revokedEpoch(8) + revokedAtTimestampUtc(8)
    // + groupId(16) + compromisedIdentityHash(32) + offlineMasterPublicKey(32)
    // + offlineMasterSignature(64) + idLen(1) + noteLen(1) = 165 bytes
    const val KEY_REVOCATION_FIXED_HEADER_SIZE = 165
    const val KEY_REVOCATION_MAX_ID_BYTES = 64
    const val KEY_REVOCATION_MAX_NOTE_BYTES = 160
    private val KEY_REVOCATION_TRANSCRIPT_DOMAIN =
        "PQCHAT_KEY_REVOCATION_FRAME_V1".toByteArray(Charsets.UTF_8)

    // Micro-Reply 8-byte embedded header: MAGIC_REPLY (2B) + replyToSeqEpoch (2B) + replyToSeqNum (4B)
    const val MAGIC_REPLY: Short = 0x5250
    const val REPLY_HEADER_SIZE = 8

    // Type 0x0E (Ratchet Resync Beacon) constants
    const val RATCHET_RESYNC_VERSION: Byte = 0x01
    const val RESYNC_FLAG_HAS_HYBRID_PK: Byte = 0x01
    const val RATCHET_RESYNC_HEADER_SIZE = 20 // version(1) + flags(1) + epoch(4) + counterOut(4) + timestampUtc(8) + hybridPkLen(2)

    // Type 0x0D (Sealed Group Invite) constants: zero third-party member metadata in a single 900B frame
    const val SEALED_GROUP_INVITE_VERSION: Byte = 0x01
    const val SEALED_INVITE_FLAG_ENCRYPTED_KEY: Byte = 0x01
    const val SEALED_INVITE_TRANSPORT_MAINLINE: Byte = 0x01
    const val SEALED_INVITE_TRANSPORT_LIBP2P: Byte = 0x02
    const val SEALED_INVITE_TRANSPORT_DUAL_STACK: Byte = 0x03
    const val SEALED_INVITE_SALT_SIZE = 16
    const val SEALED_INVITE_NONCE_SIZE = 12
    const val SEALED_INVITE_MIN_SEALED_KEY_SIZE = 48
    const val SEALED_INVITE_MAX_SEALED_KEY_SIZE = 160
    const val SEALED_INVITE_MAX_GROUP_NAME_BYTES = 64
    const val SEALED_INVITE_MAX_DHT_HINT_BYTES = 256
    const val SEALED_INVITE_FIXED_HEADER_SIZE = 95 // 1+1+16+4+16+16+4+16+1+2+1+12+2+1+2

    const val MICRO_DOC_SUBTYPE_MARKDOWN: Byte = 0x01
    const val MICRO_DOC_SUBTYPE_INTRODUCER: Byte = 0x02
    const val MICRO_DOC_COMPRESSION_NONE: Byte = 0x00
    const val MICRO_DOC_COMPRESSION_DEFLATE: Byte = 0x01
    const val MICRO_DOC_COMPRESSION_MLKEM512_BASE3329: Byte = 0x02
    const val MICRO_DOC_MAX_DECOMPRESSED_BYTES = 8192
    const val MICRO_DOC_MARKDOWN_HEADER_SIZE = 10 // subType(1) + alg(1) + uncompressedLen(2) + encodedLen(2) + ttl(4)
    const val MICRO_DOC_MAX_ENCODED_BYTES = INNER_PAYLOAD_SIZE - MICRO_DOC_MARKDOWN_HEADER_SIZE // 849
    const val MICRO_DOC_MAX_TITLE_BYTES = 128

    // ML-KEM-512 public key = 768 bytes encoding 512 coefficients in [0, 3328] + 32B rho.
    // Packing all 512 mod-3329 coefficients in radix 3329 requires ceil(512 * log2(3329) / 8) = 749 bytes lossless.
    const val MICRO_DOC_INTRODUCER_MLKEM_Q = 3329
    const val MICRO_DOC_INTRODUCER_MLKEM_COEFFS = 512
    const val MICRO_DOC_INTRODUCER_RAW_T_SIZE = 768
    const val MICRO_DOC_INTRODUCER_PACKED_T_SIZE = 749
    const val MICRO_DOC_INTRODUCER_TAIL_SIZE = 96 // 32B rho + 32B X25519 pk + 32B Seed_init
    const val MICRO_DOC_INTRODUCER_RAW_QR_SIZE = MICRO_DOC_INTRODUCER_RAW_T_SIZE + MICRO_DOC_INTRODUCER_TAIL_SIZE // 864
    const val MICRO_DOC_INTRODUCER_PACKED_QR_SIZE = MICRO_DOC_INTRODUCER_PACKED_T_SIZE + MICRO_DOC_INTRODUCER_TAIL_SIZE // 845
    const val MICRO_DOC_INTRODUCER_HEADER_SIZE = 3 // subType(1) + alg(1) + nameLen(1)
    const val MICRO_DOC_INTRODUCER_MAX_NAME_BYTES = INNER_PAYLOAD_SIZE - MICRO_DOC_INTRODUCER_HEADER_SIZE - MICRO_DOC_INTRODUCER_PACKED_QR_SIZE // 11

    const val GROUP_SUBTYPE_INVITE: Byte = 0x01
    const val GROUP_SUBTYPE_REKEY: Byte = 0x02
    const val GROUP_SUBTYPE_LEAVE: Byte = 0x03
    const val GROUP_SUBTYPE_KEY_BUNDLE: Byte = 0x04
    const val GROUP_REKEY_MESSAGE_INTERVAL = 50

    const val POLL_SUBTYPE_CREATE: Byte = 0x01
    const val POLL_SUBTYPE_VOTE: Byte = 0x02
    const val POLL_SUBTYPE_CLOSE: Byte = 0x03

    const val POLL_FLAG_MULTI_CHOICE: Byte = 0x01
    const val POLL_MAX_QUESTION_SIZE = 200
    const val POLL_MAX_OPTIONS = 8
    const val POLL_MIN_OPTIONS = 2
    const val POLL_MAX_OPTION_SIZE = 64

    const val CANARY_REASON_DEAD_MAN_TIMEOUT: Byte = 0x01
    const val CANARY_REASON_DURESS_PIN: Byte = 0x02
    const val CANARY_REASON_MANUAL_SOS: Byte = 0x03
    const val CANARY_MAX_NOTE_SIZE = 300

    const val T7_MAX_EMOJI_SIZE = 64
    private const val DIRECT_REACTION_SENDER_TARGET = Int.MIN_VALUE
    const val T8_MAX_NOTE_SIZE = 829 // 859 - 30 (lat:8, lon:8, alt:8, acc:4, len:2)

    // Type 0x09 limits: VoiceClipId (8 B) + SegIdx (1 B) + TotSeg (1 B) + DurMs (2 B) + Mode (1 B) + TTL (4 B) + DataLen (2 B) = 19 B header
    const val T9_HEADER_SIZE = 19
    const val T9_MAX_VOICE_SIZE = INNER_PAYLOAD_SIZE - T9_HEADER_SIZE // 859 - 19 = 840
    const val T9_MAX_VOICE_SIZE_WITH_REPLY = T9_MAX_VOICE_SIZE - REPLY_HEADER_SIZE // 832

    // Type 0x01 limits: Hybrid ct (800 B: 768 B ML-KEM + 32 B X25519) + Salt (24 B) + Tag (32 B) = 856 <= 859
    const val T1_CIPHERTEXT_SIZE = HybridKemEngine.HYBRID_CIPHERTEXT_SIZE // 800
    const val T1_SALT_SIZE = 24
    const val T1_CONFIRMATION_TAG_SIZE = 32
    const val T1_PADDING_SIZE = 3 // 859 - 856

    // Type 0x02 limits
    const val T2_MAX_TEXT_SIZE = 857 // 859 - 2
    const val T2_MAX_TEXT_WITH_REPLY_SIZE = T2_MAX_TEXT_SIZE - REPLY_HEADER_SIZE // 849

    // Type 0x03 limits: Combined pk (832 B: 800 B ML-KEM + 32 B X25519) + RekeyEpoch (4 B) = 836 <= 859
    const val T3_PUBLIC_KEY_SIZE = HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE // 832
    const val T3_PADDING_SIZE = 23 // 859 - 836

    // Type 0x04 limits: Hybrid ct (800 B: 768 B ML-KEM + 32 B X25519) + RekeyEpoch (4 B) = 804 <= 859
    const val T4_CIPHERTEXT_SIZE = HybridKemEngine.HYBRID_CIPHERTEXT_SIZE // 800
    const val T4_PADDING_SIZE = 55 // 859 - 804

    // Type 0x05 limits
    const val T5_TRANSFER_ID_SIZE = 16
    const val T5_MAX_CHUNK_SIZE = 837 // 859 - 22

    const val MAGIC_EPHEMERAL: Long = 0x5051435F4550484DL // "PQC_EPHM"
    const val EPHEMERAL_HEADER_SIZE = 12 // 8 bytes magic + 4 bytes TTL seconds
    const val TIMESTAMP_QUANTUM_MS = 1_000L
    const val DEFAULT_TIMESTAMP_JITTER_SECONDS = 2L

    /**
     * Quantizes [timestampUTC] to full seconds (removing sub-second clock-skew fingerprints)
     * and applies symmetric random jitter in [-maxJitterSeconds, +maxJitterSeconds] seconds (default ±2s).
     * Preserves the 13-byte inner header layout and 900-byte frame invariant.
     */
    fun obfuscateTimestamp(
        timestampUTC: Long,
        quantizeToSeconds: Boolean = true,
        maxJitterSeconds: Long = DEFAULT_TIMESTAMP_JITTER_SECONDS,
        random: java.util.Random = CryptoUtils.secureRandom
    ): Long {
        val quantized = if (quantizeToSeconds) {
            (timestampUTC / TIMESTAMP_QUANTUM_MS) * TIMESTAMP_QUANTUM_MS
        } else {
            timestampUTC
        }
        if (maxJitterSeconds <= 0L) return quantized.coerceAtLeast(0L)
        val jitterMs = if (quantizeToSeconds) {
            val span = (maxJitterSeconds * 2L + 1L).toInt()
            (random.nextInt(span).toLong() - maxJitterSeconds) * TIMESTAMP_QUANTUM_MS
        } else {
            val maxMs = maxJitterSeconds * TIMESTAMP_QUANTUM_MS
            val span = maxMs * 2L + 1L
            (random.nextDouble() * span).toLong() - maxMs
        }
        return (quantized + jitterMs).coerceAtLeast(0L)
    }

    sealed class DecodedPayload {
        data class HandshakeFinalize(
            val hybridCiphertext: ByteArray,
            val saltParameter: ByteArray,
            val confirmationTag: ByteArray = ByteArray(T1_CONFIRMATION_TAG_SIZE)
        ) : DecodedPayload() {
            // Backward-compatible alias
            val mlKemCiphertext: ByteArray get() = hybridCiphertext

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is HandshakeFinalize) return false
                return hybridCiphertext.contentEquals(other.hybridCiphertext) &&
                        saltParameter.contentEquals(other.saltParameter) &&
                        confirmationTag.contentEquals(other.confirmationTag)
            }
            override fun hashCode(): Int {
                var result = hybridCiphertext.contentHashCode()
                result = 31 * result + saltParameter.contentHashCode()
                result = 31 * result + confirmationTag.contentHashCode()
                return result
            }
        }

        data class TextMessage(
            val text: String,
            val ephemeralTtlSeconds: Long = 0L,
            val replyToSeqEpoch: Int? = null,
            val replyToSeqNum: Int? = null
        ) : DecodedPayload()

        data class RekeyOffer(
            val rekeyEpoch: Long,
            val hybridPublicKey: ByteArray
        ) : DecodedPayload() {
            // Backward-compatible alias
            val mlKemPublicKey: ByteArray get() = hybridPublicKey

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RekeyOffer) return false
                return rekeyEpoch == other.rekeyEpoch &&
                        hybridPublicKey.contentEquals(other.hybridPublicKey)
            }
            override fun hashCode(): Int =
                31 * rekeyEpoch.hashCode() + hybridPublicKey.contentHashCode()
        }

        data class RekeyResponse(
            val rekeyEpoch: Long,
            val hybridCiphertext: ByteArray
        ) : DecodedPayload() {
            // Backward-compatible alias
            val mlKemCiphertext: ByteArray get() = hybridCiphertext

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RekeyResponse) return false
                return rekeyEpoch == other.rekeyEpoch &&
                        hybridCiphertext.contentEquals(other.hybridCiphertext)
            }
            override fun hashCode(): Int =
                31 * rekeyEpoch.hashCode() + hybridCiphertext.contentHashCode()
        }

        data class ChunkData(
            val transferId: ByteArray,
            val chunkIndex: Int,
            val totalChunks: Int,
            val data: ByteArray,
            val ephemeralTtlSeconds: Long = 0L
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is ChunkData) return false
                return transferId.contentEquals(other.transferId) &&
                        chunkIndex == other.chunkIndex &&
                        totalChunks == other.totalChunks &&
                        data.contentEquals(other.data) &&
                        ephemeralTtlSeconds == other.ephemeralTtlSeconds
            }
            override fun hashCode(): Int {
                var result = transferId.contentHashCode()
                result = 31 * result + chunkIndex
                result = 31 * result + totalChunks
                result = 31 * result + data.contentHashCode()
                result = 31 * result + ephemeralTtlSeconds.hashCode()
                return result
            }
        }

        data class GroupMemberSummary(
            val memberId: ByteArray,
            val memberName: String
        ) {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupMemberSummary) return false
                return memberId.contentEquals(other.memberId) && memberName == other.memberName
            }
            override fun hashCode(): Int = 31 * memberId.contentHashCode() + memberName.hashCode()
        }

        data class GroupMemberKey(
            val memberId: ByteArray,
            val counter: Long,
            val chainKey: ByteArray
        ) {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupMemberKey) return false
                return memberId.contentEquals(other.memberId) &&
                        counter == other.counter &&
                        chainKey.contentEquals(other.chainKey)
            }

            override fun hashCode(): Int {
                var result = memberId.contentHashCode()
                result = 31 * result + counter.hashCode()
                result = 31 * result + chainKey.contentHashCode()
                return result
            }
        }

        data class GroupControl(
            val controlSubType: Byte,
            val groupId: ByteArray,
            val groupEpoch: Long,
            val senderMemberId: ByteArray,
            val senderGroupChainKey: ByteArray,
            val currentCounter: Long,
            val groupName: String,
            val members: List<GroupMemberSummary> = emptyList(),
            val memberKeys: List<GroupMemberKey> = emptyList()
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupControl) return false
                return controlSubType == other.controlSubType &&
                        groupId.contentEquals(other.groupId) &&
                        groupEpoch == other.groupEpoch &&
                        senderMemberId.contentEquals(other.senderMemberId) &&
                        senderGroupChainKey.contentEquals(other.senderGroupChainKey) &&
                        currentCounter == other.currentCounter &&
                        groupName == other.groupName &&
                        members == other.members &&
                        memberKeys == other.memberKeys
            }
            override fun hashCode(): Int {
                var result = controlSubType.toInt()
                result = 31 * result + groupId.contentHashCode()
                result = 31 * result + groupEpoch.hashCode()
                result = 31 * result + senderMemberId.contentHashCode()
                result = 31 * result + senderGroupChainKey.contentHashCode()
                result = 31 * result + currentCounter.hashCode()
                result = 31 * result + groupName.hashCode()
                result = 31 * result + members.hashCode()
                result = 31 * result + memberKeys.hashCode()
                return result
            }
        }

        data class Reaction(
            val targetSeqEpoch: Int,
            val targetSeqNum: Int,
            val emoji: String
        ) : DecodedPayload() {
            val directTargetAuthoredBySender: Boolean
                get() = targetSeqEpoch and DIRECT_REACTION_SENDER_TARGET != 0

            val directTargetSeqEpoch: Int
                get() = targetSeqEpoch and Int.MAX_VALUE
        }

        data class LocationPin(
            val latitude: Double,
            val longitude: Double,
            val altitude: Double,
            val accuracy: Float,
            val note: String,
            val ephemeralTtlSeconds: Long = 0L
        ) : DecodedPayload()

        data class VoiceNote(
            val voiceClipId: Long,
            val segmentIndex: Int,
            val totalSegments: Int,
            val durationMs: Int,
            val codecMode: Byte,
            val voiceData: ByteArray,
            val ephemeralTtlSeconds: Long = 0L,
            val replyToSeqEpoch: Int? = null,
            val replyToSeqNum: Int? = null
        ) : DecodedPayload() {
            val voiceBytes: ByteArray get() = voiceData
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is VoiceNote) return false
                return voiceClipId == other.voiceClipId &&
                        segmentIndex == other.segmentIndex &&
                        totalSegments == other.totalSegments &&
                        durationMs == other.durationMs &&
                        codecMode == other.codecMode &&
                        voiceData.contentEquals(other.voiceData) &&
                        ephemeralTtlSeconds == other.ephemeralTtlSeconds &&
                        replyToSeqEpoch == other.replyToSeqEpoch &&
                        replyToSeqNum == other.replyToSeqNum
            }
            override fun hashCode(): Int {
                var result = voiceClipId.hashCode()
                result = 31 * result + segmentIndex
                result = 31 * result + totalSegments
                result = 31 * result + durationMs
                result = 31 * result + codecMode.toInt()
                result = 31 * result + voiceData.contentHashCode()
                result = 31 * result + ephemeralTtlSeconds.hashCode()
                result = 31 * result + (replyToSeqEpoch ?: 0)
                result = 31 * result + (replyToSeqNum ?: 0)
                return result
            }
        }

        data class GroupPollCreate(
            val pollId: ByteArray, // 16 bytes UUID
            val expirationTimestamp: Long,
            val flags: Byte,
            val question: String,
            val options: List<String>
        ) : DecodedPayload() {
            val pollSubType: Byte get() = POLL_SUBTYPE_CREATE
            val isMultiChoice: Boolean get() = (flags.toInt() and POLL_FLAG_MULTI_CHOICE.toInt()) != 0

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollCreate) return false
                return pollId.contentEquals(other.pollId) &&
                        expirationTimestamp == other.expirationTimestamp &&
                        flags == other.flags &&
                        question == other.question &&
                        options == other.options
            }

            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + expirationTimestamp.hashCode()
                result = 31 * result + flags.toInt()
                result = 31 * result + question.hashCode()
                result = 31 * result + options.hashCode()
                return result
            }
        }

        data class GroupPollVote(
            val pollId: ByteArray, // 16 bytes UUID
            val selectedOptionsBitmask: Int, // 1 byte unsigned 0..255
            val voteTimestamp: Long
        ) : DecodedPayload() {
            val pollSubType: Byte get() = POLL_SUBTYPE_VOTE

            fun isOptionSelected(index: Int): Boolean {
                if (index !in 0..7) return false
                return (selectedOptionsBitmask and (1 shl index)) != 0
            }

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollVote) return false
                return pollId.contentEquals(other.pollId) &&
                        selectedOptionsBitmask == other.selectedOptionsBitmask &&
                        voteTimestamp == other.voteTimestamp
            }

            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + selectedOptionsBitmask
                result = 31 * result + voteTimestamp.hashCode()
                return result
            }
        }

        data class GroupPollClose(
            val pollId: ByteArray, // 16 bytes UUID
            val closedTimestamp: Long
        ) : DecodedPayload() {
            val pollSubType: Byte get() = POLL_SUBTYPE_CLOSE

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollClose) return false
                return pollId.contentEquals(other.pollId) &&
                        closedTimestamp == other.closedTimestamp
            }

            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + closedTimestamp.hashCode()
                return result
            }
        }

        data class SafetyCanary(
            val triggerReason: Byte,
            val canaryId: ByteArray, // 16 bytes UUID
            val triggerTimestamp: Long,
            val latitude: Double,
            val longitude: Double,
            val note: String
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is SafetyCanary) return false
                return triggerReason == other.triggerReason &&
                        canaryId.contentEquals(other.canaryId) &&
                        triggerTimestamp == other.triggerTimestamp &&
                        latitude == other.latitude &&
                        longitude == other.longitude &&
                        note == other.note
            }

            override fun hashCode(): Int {
                var result = triggerReason.toInt()
                result = 31 * result + canaryId.contentHashCode()
                result = 31 * result + triggerTimestamp.hashCode()
                result = 31 * result + latitude.hashCode()
                result = 31 * result + longitude.hashCode()
                result = 31 * result + note.hashCode()
                return result
            }
        }

        data class CompressedMicroDoc(
            val title: String,
            val markdownBody: String,
            val ephemeralTtlSeconds: Long = 0L,
            val compressionAlg: Byte = MICRO_DOC_COMPRESSION_DEFLATE
        ) : DecodedPayload()

        data class ContactIntroducer(
            val introducedName: String,
            val qrPayload: ByteArray
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is ContactIntroducer) return false
                return introducedName == other.introducedName && qrPayload.contentEquals(other.qrPayload)
            }

            override fun hashCode(): Int = 31 * introducedName.hashCode() + qrPayload.contentHashCode()
        }

        /**
         * Single-frame zero-metadata group invitation (`0x0D`): delivers an AES-256-GCM sealed group
         * key and DHT channel parameters strictly for [recipientMemberId] without disclosing any
         * other group member list or public keys.
         */
        data class SealedGroupInvite(
            val version: Byte,
            val flags: Byte,
            val groupId: ByteArray,
            val groupEpoch: Long,
            val inviterMemberId: ByteArray,
            val recipientMemberId: ByteArray,
            val currentCounter: Long,
            val dhtChannelSalt: ByteArray,
            val dhtReplicationK: Int,
            val dhtTtlHours: Int,
            val dhtTransportFlags: Byte,
            val sealedKeyNonce: ByteArray,
            val sealedGroupKey: ByteArray,
            val groupName: String,
            val dhtBootstrapHint: String = ""
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is SealedGroupInvite) return false
                return version == other.version &&
                    flags == other.flags &&
                    groupId.contentEquals(other.groupId) &&
                    groupEpoch == other.groupEpoch &&
                    inviterMemberId.contentEquals(other.inviterMemberId) &&
                    recipientMemberId.contentEquals(other.recipientMemberId) &&
                    currentCounter == other.currentCounter &&
                    dhtChannelSalt.contentEquals(other.dhtChannelSalt) &&
                    dhtReplicationK == other.dhtReplicationK &&
                    dhtTtlHours == other.dhtTtlHours &&
                    dhtTransportFlags == other.dhtTransportFlags &&
                    sealedKeyNonce.contentEquals(other.sealedKeyNonce) &&
                    sealedGroupKey.contentEquals(other.sealedGroupKey) &&
                    groupName == other.groupName &&
                    dhtBootstrapHint == other.dhtBootstrapHint
            }

            override fun hashCode(): Int {
                var result = version.toInt()
                result = 31 * result + flags.toInt()
                result = 31 * result + groupId.contentHashCode()
                result = 31 * result + groupEpoch.hashCode()
                result = 31 * result + inviterMemberId.contentHashCode()
                result = 31 * result + recipientMemberId.contentHashCode()
                result = 31 * result + currentCounter.hashCode()
                result = 31 * result + dhtChannelSalt.contentHashCode()
                result = 31 * result + dhtReplicationK
                result = 31 * result + dhtTtlHours
                result = 31 * result + dhtTransportFlags.toInt()
                result = 31 * result + sealedKeyNonce.contentHashCode()
                result = 31 * result + sealedGroupKey.contentHashCode()
                result = 31 * result + groupName.hashCode()
                result = 31 * result + dhtBootstrapHint.hashCode()
                return result
            }
        }

        /**
         * Rendezvous Fallback / Ratchet Desync Recovery beacon (`0x0E`):
         * carries the sender's current ratchet epoch and outgoing counter so an out-of-sync peer
         * can deterministically fast-forward its incoming chain (and optionally trigger an immediate
         * Hybrid KEM rekey).
         */
        data class RatchetResync(
            val version: Byte = RATCHET_RESYNC_VERSION,
            val flags: Byte,
            val resyncEpoch: Long,
            val senderCounterOut: Int,
            val resyncTimestampUtc: Long,
            val hybridPublicKey: ByteArray? = null
        ) : DecodedPayload() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RatchetResync) return false
                return version == other.version &&
                    flags == other.flags &&
                    resyncEpoch == other.resyncEpoch &&
                    senderCounterOut == other.senderCounterOut &&
                    resyncTimestampUtc == other.resyncTimestampUtc &&
                    (hybridPublicKey?.contentEquals(other.hybridPublicKey) ?: (other.hybridPublicKey == null))
            }

            override fun hashCode(): Int {
                var result = version.toInt()
                result = 31 * result + flags.toInt()
                result = 31 * result + resyncEpoch.hashCode()
                result = 31 * result + senderCounterOut
                result = 31 * result + resyncTimestampUtc.hashCode()
                result = 31 * result + (hybridPublicKey?.contentHashCode() ?: 0)
                return result
            }
        }

        /**
         * Type `0x0F` Decentralized Key Revocation certificate payload signed by an Offline Master Key.
         */
        data class KeyRevocation(
            val version: Byte,
            val flags: Byte,
            val reasonCode: Byte,
            val revokedEpoch: Long,
            val revokedAtTimestampUtc: Long,
            val groupId: ByteArray,
            val compromisedIdentityHash: ByteArray,
            val offlineMasterPublicKey: ByteArray,
            val offlineMasterSignature: ByteArray,
            val revokedIdentifier: String,
            val note: String
        ) : DecodedPayload() {
            val requiresQrRehandshake: Boolean
                get() = (flags.toInt() and KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE.toInt()) != 0

            val isGroupScoped: Boolean
                get() = (flags.toInt() and KEY_REVOCATION_FLAG_GROUP_SCOPED.toInt()) != 0

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is KeyRevocation) return false
                if (version != other.version) return false
                if (flags != other.flags) return false
                if (reasonCode != other.reasonCode) return false
                if (revokedEpoch != other.revokedEpoch) return false
                if (revokedAtTimestampUtc != other.revokedAtTimestampUtc) return false
                if (!groupId.contentEquals(other.groupId)) return false
                if (!compromisedIdentityHash.contentEquals(other.compromisedIdentityHash)) return false
                if (!offlineMasterPublicKey.contentEquals(other.offlineMasterPublicKey)) return false
                if (!offlineMasterSignature.contentEquals(other.offlineMasterSignature)) return false
                if (revokedIdentifier != other.revokedIdentifier) return false
                if (note != other.note) return false
                return true
            }

            override fun hashCode(): Int {
                var result = version.toInt()
                result = 31 * result + flags.toInt()
                result = 31 * result + reasonCode.toInt()
                result = 31 * result + revokedEpoch.hashCode()
                result = 31 * result + revokedAtTimestampUtc.hashCode()
                result = 31 * result + groupId.contentHashCode()
                result = 31 * result + compromisedIdentityHash.contentHashCode()
                result = 31 * result + offlineMasterPublicKey.contentHashCode()
                result = 31 * result + offlineMasterSignature.contentHashCode()
                result = 31 * result + revokedIdentifier.hashCode()
                result = 31 * result + note.hashCode()
                return result
            }
        }
    }

    data class FrameMessage(
        val msgType: Byte,
        val seqNum: Int,
        val ackNum: Int,
        val timestampUTC: Long,
        val payload: DecodedPayload
    ) {
        val last_received_seq: Int get() = ackNum
        val lastReceivedSeq: Int get() = ackNum
    }

    // ==========================================
    // ENCODING / PACKING
    // ==========================================

    fun encodeHandshakeFinalize(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        hybridCiphertext: ByteArray,
        saltParameter: ByteArray,
        confirmationTag: ByteArray = ByteArray(T1_CONFIRMATION_TAG_SIZE),
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(hybridCiphertext.size == T1_CIPHERTEXT_SIZE)
        require(saltParameter.size == T1_SALT_SIZE)
        require(confirmationTag.size == T1_CONFIRMATION_TAG_SIZE)

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE)
        buffer.put(hybridCiphertext)
        buffer.put(saltParameter)
        buffer.put(confirmationTag)
        buffer.put(CryptoUtils.secureRandomBytes(T1_PADDING_SIZE))

        return packPlaintext(TYPE_HANDSHAKE_FINALIZE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeTextMessage(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): ByteArray {
        require((replyToSeqEpoch == null) == (replyToSeqNum == null)) {
            "replyToSeqEpoch and replyToSeqNum must both be set or both null"
        }
        val hasReply = replyToSeqEpoch != null && replyToSeqNum != null
        if (hasReply) {
            require(replyToSeqEpoch in 0..0xFFFF) {
                "replyToSeqEpoch out of range: $replyToSeqEpoch"
            }
            require(replyToSeqNum >= 0) {
                "replyToSeqNum must be non-negative: $replyToSeqNum"
            }
        }
        val textBytes = text.toByteArray(Charsets.UTF_8)
        val baseMax = if (hasReply) T2_MAX_TEXT_WITH_REPLY_SIZE else T2_MAX_TEXT_SIZE
        val maxText = if (ephemeralTtlSeconds > 0) {
            baseMax - EPHEMERAL_HEADER_SIZE
        } else {
            baseMax
        }
        require(textBytes.size <= maxText) {
            "Text exceeds maximum size of $maxText bytes (was ${textBytes.size})"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        if (hasReply) {
            buffer.putShort(MAGIC_REPLY)
            buffer.putShort(replyToSeqEpoch.toShort())
            buffer.putInt(replyToSeqNum)
        }
        buffer.putShort(textBytes.size.toShort())
        buffer.put(textBytes)

        if (ephemeralTtlSeconds > 0) {
            buffer.putLong(MAGIC_EPHEMERAL)
            buffer.putInt(ephemeralTtlSeconds.toInt())
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_TEXT_MESSAGE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeRekeyOffer(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        rekeyEpoch: Long,
        hybridPublicKey: ByteArray,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(hybridPublicKey.size == T3_PUBLIC_KEY_SIZE)

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.putInt(rekeyEpoch.toInt())
        buffer.put(hybridPublicKey)
        buffer.put(CryptoUtils.secureRandomBytes(T3_PADDING_SIZE))

        return packPlaintext(TYPE_REKEY_OFFER, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeRekeyResponse(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        rekeyEpoch: Long,
        hybridCiphertext: ByteArray,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(hybridCiphertext.size == T4_CIPHERTEXT_SIZE)

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.putInt(rekeyEpoch.toInt())
        buffer.put(hybridCiphertext)
        buffer.put(CryptoUtils.secureRandomBytes(T4_PADDING_SIZE))

        return packPlaintext(TYPE_REKEY_RESPONSE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeChunkData(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        transferId: ByteArray,
        chunkIndex: Int,
        totalChunks: Int,
        chunkData: ByteArray,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(transferId.size == T5_TRANSFER_ID_SIZE)
        val maxChunk = if (ephemeralTtlSeconds > 0) {
            T5_MAX_CHUNK_SIZE - EPHEMERAL_HEADER_SIZE
        } else {
            T5_MAX_CHUNK_SIZE
        }
        require(chunkData.size <= maxChunk) {
            "Chunk size ${chunkData.size} exceeds maximum $maxChunk"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(transferId)
        buffer.putShort(chunkIndex.toShort())
        buffer.putShort(totalChunks.toShort())
        buffer.putShort(chunkData.size.toShort())
        buffer.put(chunkData)

        if (ephemeralTtlSeconds > 0) {
            buffer.putLong(MAGIC_EPHEMERAL)
            buffer.putInt(ephemeralTtlSeconds.toInt())
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_CHUNK_DATA, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeGroupControl(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        controlSubType: Byte,
        groupId: ByteArray,
        groupEpoch: Long,
        senderMemberId: ByteArray,
        senderGroupChainKey: ByteArray,
        currentCounter: Long,
        groupName: String,
        members: List<DecodedPayload.GroupMemberSummary> = emptyList(),
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes" }
        require(senderMemberId.size == 16) { "senderMemberId must be 16 bytes" }
        require(senderGroupChainKey.size == 64) { "senderGroupChainKey must be 64 bytes" }

        val nameBytes = truncateUtf8ToMaxBytes(groupName, 64)

        // Pre-calculate exact member count that fits into the remaining buffer.
        // Fixed payload before member list:
        // controlSubType (1) + groupId (16) + groupEpoch (4) + senderMemberId (16) +
        // senderGroupChainKey (64) + currentCounter (4) + nameBytesLen (2) + nameBytes (N) +
        // memberCount (2) = 109 + N bytes.
        val fixedHeaderSize = 1 + 16 + 4 + 16 + 64 + 4 + 2 + nameBytes.size + 2
        var remainingBytes = INNER_PAYLOAD_SIZE - fixedHeaderSize

        val eligibleMembers = mutableListOf<Pair<ByteArray, ByteArray>>()
        for (m in members) {
            if (eligibleMembers.size >= 64) break
            val mNameBytes = truncateUtf8ToMaxBytes(m.memberName, 32)
            val required = 16 + 1 + mNameBytes.size
            if (remainingBytes < required) break
            val mId = if (m.memberId.size == 16) m.memberId else m.memberId.copyOf(16)
            eligibleMembers.add(Pair(mId, mNameBytes))
            remainingBytes -= required
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(controlSubType)
        buffer.put(groupId)
        buffer.putInt(groupEpoch.toInt())
        buffer.put(senderMemberId)
        buffer.put(senderGroupChainKey)
        buffer.putInt(currentCounter.toInt())
        buffer.putShort(nameBytes.size.toShort())
        buffer.put(nameBytes)

        // Write the EXACT number of members that actually fit
        buffer.putShort(eligibleMembers.size.toShort())
        for ((mId, mNameBytes) in eligibleMembers) {
            buffer.put(mId)
            buffer.put(mNameBytes.size.toByte())
            buffer.put(mNameBytes)
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_GROUP_CONTROL, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Safely truncates a UTF-8 string to at most [maxBytes] without splitting
     * multi-byte characters or surrogate pairs (Unicode code points).
     */
    fun truncateUtf8ToMaxBytes(input: String, maxBytes: Int): ByteArray {
        if (maxBytes <= 0 || input.isEmpty()) return ByteArray(0)
        val raw = input.toByteArray(Charsets.UTF_8)
        if (raw.size <= maxBytes) return raw

        var byteCount = 0
        var lastValidIndex = 0
        var offset = 0
        while (offset < input.length) {
            val codePoint = input.codePointAt(offset)
            val charCount = Character.charCount(codePoint)
            val cpLen = when {
                codePoint <= 0x7F -> 1
                codePoint <= 0x7FF -> 2
                codePoint <= 0xFFFF -> 3
                else -> 4
            }
            if (byteCount + cpLen > maxBytes) break
            byteCount += cpLen
            offset += charCount
            lastValidIndex = offset
        }
        return input.substring(0, lastValidIndex).toByteArray(Charsets.UTF_8)
    }

    fun encodeGroupRekey(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        groupId: ByteArray,
        groupEpoch: Long,
        senderMemberId: ByteArray,
        senderGroupChainKey: ByteArray,
        currentCounter: Long,
        groupName: String = "",
        obfuscateTimestamp: Boolean = false
    ): ByteArray = encodeGroupControl(
        seqNum = seqNum,
        ackNum = ackNum,
        timestampUTC = timestampUTC,
        controlSubType = GROUP_SUBTYPE_REKEY,
        groupId = groupId,
        groupEpoch = groupEpoch,
        senderMemberId = senderMemberId,
        senderGroupChainKey = senderGroupChainKey,
        currentCounter = currentCounter,
        groupName = groupName,
        members = emptyList(),
        obfuscateTimestamp = obfuscateTimestamp
    )

    fun encodeGroupLeave(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        groupId: ByteArray,
        groupEpoch: Long,
        senderMemberId: ByteArray,
        groupName: String = "",
        obfuscateTimestamp: Boolean = false
    ): ByteArray = encodeGroupControl(
        seqNum = seqNum,
        ackNum = ackNum,
        timestampUTC = timestampUTC,
        controlSubType = GROUP_SUBTYPE_LEAVE,
        groupId = groupId,
        groupEpoch = groupEpoch,
        senderMemberId = senderMemberId,
        senderGroupChainKey = ByteArray(64),
        currentCounter = 0L,
        groupName = groupName,
        members = emptyList(),
        obfuscateTimestamp = obfuscateTimestamp
    )

    fun encodeGroupKeysBundle(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        groupId: ByteArray,
        groupEpoch: Long,
        senderMemberId: ByteArray,
        memberKeys: List<DecodedPayload.GroupMemberKey>,
        groupName: String = "",
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes" }
        require(senderMemberId.size == 16) { "senderMemberId must be 16 bytes" }

        val nameBytes = truncateUtf8ToMaxBytes(groupName, 64)
        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(GROUP_SUBTYPE_KEY_BUNDLE)
        buffer.put(groupId)
        buffer.putInt(groupEpoch.toInt())
        buffer.put(senderMemberId)
        buffer.put(ByteArray(64))
        buffer.putInt(0)
        buffer.putShort(nameBytes.size.toShort())
        buffer.put(nameBytes)

        val count = memberKeys.size.coerceAtMost(9)
        buffer.putShort(count.toShort())
        for (i in 0 until count) {
            val mk = memberKeys[i]
            val mId = if (mk.memberId.size == 16) mk.memberId else mk.memberId.copyOf(16)
            buffer.put(mId)
            buffer.putInt(mk.counter.toInt())
            val cKey = if (mk.chainKey.size == 64) mk.chainKey else mk.chainKey.copyOf(64)
            buffer.put(cKey)
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_GROUP_CONTROL, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeReaction(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        targetSeqEpoch: Int,
        targetSeqNum: Int,
        emoji: String,
        obfuscateTimestamp: Boolean = false,
        directTargetAuthoredBySender: Boolean = false
    ): ByteArray {
        val emojiBytes = emoji.toByteArray(Charsets.UTF_8)
        require(emojiBytes.size <= T7_MAX_EMOJI_SIZE) {
            "Emoji length ${emojiBytes.size} exceeds maximum $T7_MAX_EMOJI_SIZE bytes"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        val wireTargetEpoch = if (directTargetAuthoredBySender) {
            targetSeqEpoch or DIRECT_REACTION_SENDER_TARGET
        } else {
            targetSeqEpoch
        }
        buffer.putInt(wireTargetEpoch)
        buffer.putShort((targetSeqNum and 0xFFFF).toShort())
        buffer.put((emojiBytes.size and 0xFF).toByte())
        buffer.put(emojiBytes)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_REACTION, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeLocationPin(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        latitude: Double,
        longitude: Double,
        altitude: Double,
        accuracy: Float,
        note: String,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        val noteBytes = note.toByteArray(Charsets.UTF_8)
        val maxNote = if (ephemeralTtlSeconds > 0) {
            T8_MAX_NOTE_SIZE - EPHEMERAL_HEADER_SIZE
        } else {
            T8_MAX_NOTE_SIZE
        }
        require(noteBytes.size <= maxNote) {
            "Note length ${noteBytes.size} exceeds maximum $maxNote bytes"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.putDouble(latitude)
        buffer.putDouble(longitude)
        buffer.putDouble(altitude)
        buffer.putFloat(accuracy)
        buffer.putShort(noteBytes.size.toShort())
        buffer.put(noteBytes)

        if (ephemeralTtlSeconds > 0) {
            buffer.putLong(MAGIC_EPHEMERAL)
            buffer.putInt(ephemeralTtlSeconds.toInt())
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_LOCATION_PIN, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeVoiceNote(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        voiceClipId: Long,
        segmentIndex: Int,
        totalSegments: Int,
        durationMs: Int,
        codecMode: Byte,
        voiceBytes: ByteArray,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): ByteArray {
        require((replyToSeqEpoch == null) == (replyToSeqNum == null)) {
            "replyToSeqEpoch and replyToSeqNum must both be set or both null"
        }
        val hasReply = replyToSeqEpoch != null && replyToSeqNum != null
        if (hasReply) {
            require(replyToSeqEpoch in 0..0xFFFF) {
                "replyToSeqEpoch out of range: $replyToSeqEpoch"
            }
            require(replyToSeqNum >= 0) {
                "replyToSeqNum must be non-negative: $replyToSeqNum"
            }
        }
        val voiceData = voiceBytes
        val maxVoiceBytes = if (hasReply) T9_MAX_VOICE_SIZE_WITH_REPLY else T9_MAX_VOICE_SIZE
        require(segmentIndex in 0..2) { "Segment index must be 0..2, got $segmentIndex" }
        require(totalSegments in 1..3) { "Total segments must be 1..3, got $totalSegments" }
        require(segmentIndex < totalSegments) { "Segment index $segmentIndex >= total segments $totalSegments" }
        require(voiceData.size <= maxVoiceBytes) {
            "Voice data size ${voiceData.size} exceeds maximum $maxVoiceBytes bytes"
        }

        // Prevent a random non-reply voiceClipId whose top 16 bits match MAGIC_REPLY (0x5250)
        // from being misinterpreted as an embedded reply header.
        val wireClipId = if (!hasReply && (((voiceClipId ushr 48).toInt() and 0xFFFF) == (MAGIC_REPLY.toInt() and 0xFFFF))) {
            voiceClipId xor (1L shl 63)
        } else {
            voiceClipId
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        if (hasReply) {
            buffer.putShort(MAGIC_REPLY)
            buffer.putShort(replyToSeqEpoch.toShort())
            buffer.putInt(replyToSeqNum)
        }
        buffer.putLong(wireClipId)
        buffer.put(segmentIndex.toByte())
        buffer.put(totalSegments.toByte())
        buffer.putShort(durationMs.toShort())
        buffer.put(codecMode)
        buffer.putInt(ephemeralTtlSeconds.toInt())
        buffer.putShort(voiceData.size.toShort())
        buffer.put(voiceData)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_VOICE_NOTE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeGroupPollCreate(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        pollId: ByteArray,
        expirationTimestamp: Long,
        flags: Byte,
        question: String,
        options: List<String>,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(pollId.size == 16) { "PollId must be exactly 16 bytes (UUID)" }
        require(options.size in POLL_MIN_OPTIONS..POLL_MAX_OPTIONS) {
            "Poll options count must be between $POLL_MIN_OPTIONS and $POLL_MAX_OPTIONS, got ${options.size}"
        }
        val qBytes = question.toByteArray(Charsets.UTF_8)
        require(qBytes.size <= POLL_MAX_QUESTION_SIZE) {
            "Question byte length ${qBytes.size} exceeds maximum $POLL_MAX_QUESTION_SIZE"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(POLL_SUBTYPE_CREATE)
        buffer.put(pollId)
        buffer.putLong(expirationTimestamp)
        buffer.put(flags)
        buffer.putShort(qBytes.size.toShort())
        buffer.put(qBytes)
        buffer.put(options.size.toByte())
        for (opt in options) {
            val optBytes = opt.toByteArray(Charsets.UTF_8)
            require(optBytes.size <= POLL_MAX_OPTION_SIZE) {
                "Option '$opt' length ${optBytes.size} exceeds maximum $POLL_MAX_OPTION_SIZE bytes"
            }
            buffer.put(optBytes.size.toByte())
            buffer.put(optBytes)
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_GROUP_POLL, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeGroupPollVote(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        pollId: ByteArray,
        selectedOptionsBitmask: Int,
        voteTimestamp: Long,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(pollId.size == 16) { "PollId must be exactly 16 bytes (UUID)" }
        require(selectedOptionsBitmask in 0..0xFF) { "Selected options bitmask must fit in 1 byte (0..255)" }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(POLL_SUBTYPE_VOTE)
        buffer.put(pollId)
        buffer.put(selectedOptionsBitmask.toByte())
        buffer.putLong(voteTimestamp)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_GROUP_POLL, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Encodes a poll close frame (`TYPE_GROUP_POLL` / `POLL_SUBTYPE_CLOSE`) padded to 859 bytes.
     */
    fun encodeGroupPollClose(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        pollId: ByteArray,
        closedTimestamp: Long,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(pollId.size == 16) { "PollId must be exactly 16 bytes (UUID)" }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(POLL_SUBTYPE_CLOSE)
        buffer.put(pollId)
        buffer.putLong(closedTimestamp)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_GROUP_POLL, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    fun encodeSafetyCanary(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        triggerReason: Byte,
        canaryId: ByteArray,
        triggerTimestamp: Long,
        latitude: Double = 0.0,
        longitude: Double = 0.0,
        note: String = "",
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(canaryId.size == 16) { "CanaryId must be exactly 16 bytes (UUID)" }
        val noteBytes = note.toByteArray(Charsets.UTF_8)
        require(noteBytes.size <= CANARY_MAX_NOTE_SIZE) {
            "Safety canary note length ${noteBytes.size} exceeds maximum $CANARY_MAX_NOTE_SIZE bytes"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(triggerReason)
        buffer.put(canaryId)
        buffer.putLong(triggerTimestamp)
        buffer.putDouble(latitude)
        buffer.putDouble(longitude)
        buffer.putShort(noteBytes.size.toShort())
        buffer.put(noteBytes)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_SAFETY_CANARY, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Losslessly packs an 864-byte hybrid handshake QR payload (`800 B ML-KEM-512 pk + 32 B X25519 pk + 32 B Seed_init`)
     * into 845 bytes by representing the 512 12-bit polynomial coefficients (`q = 3329`) in radix 3329 (`749 B`)
     * followed by the remaining 96 high-entropy bytes (`rho + X25519 pk + Seed_init`).
     */
    fun packIntroducerQrPayload(qrPayload: ByteArray): ByteArray {
        require(qrPayload.size == MICRO_DOC_INTRODUCER_RAW_QR_SIZE) {
            "Introducer QR payload must be $MICRO_DOC_INTRODUCER_RAW_QR_SIZE bytes, got ${qrPayload.size}"
        }
        val base = BigInteger.valueOf(MICRO_DOC_INTRODUCER_MLKEM_Q.toLong())
        var acc = BigInteger.ZERO
        for (pairIdx in 0 until MICRO_DOC_INTRODUCER_MLKEM_COEFFS / 2) {
            val offset = pairIdx * 3
            val b0 = qrPayload[offset].toInt() and 0xFF
            val b1 = qrPayload[offset + 1].toInt() and 0xFF
            val b2 = qrPayload[offset + 2].toInt() and 0xFF
            val c0 = b0 or ((b1 and 0x0F) shl 8)
            val c1 = (b1 ushr 4) or (b2 shl 4)
            require(c0 < MICRO_DOC_INTRODUCER_MLKEM_Q && c1 < MICRO_DOC_INTRODUCER_MLKEM_Q) {
                "Invalid ML-KEM-512 coefficient out of mod-$MICRO_DOC_INTRODUCER_MLKEM_Q range"
            }
            acc = acc.multiply(base).add(BigInteger.valueOf(c0.toLong()))
            acc = acc.multiply(base).add(BigInteger.valueOf(c1.toLong()))
        }
        val rawBig = acc.toByteArray()
        val srcOffset = if (rawBig.size > 1 && rawBig[0] == 0.toByte()) 1 else 0
        val sigBytes = rawBig.size - srcOffset
        require(sigBytes <= MICRO_DOC_INTRODUCER_PACKED_T_SIZE) {
            "Packed polynomial exceeds $MICRO_DOC_INTRODUCER_PACKED_T_SIZE bytes ($sigBytes)"
        }
        val out = ByteArray(MICRO_DOC_INTRODUCER_PACKED_QR_SIZE)
        System.arraycopy(rawBig, srcOffset, out, MICRO_DOC_INTRODUCER_PACKED_T_SIZE - sigBytes, sigBytes)
        System.arraycopy(
            qrPayload,
            MICRO_DOC_INTRODUCER_RAW_T_SIZE,
            out,
            MICRO_DOC_INTRODUCER_PACKED_T_SIZE,
            MICRO_DOC_INTRODUCER_TAIL_SIZE
        )
        return out
    }

    /**
     * Reconstructs the exact 864-byte hybrid handshake QR payload from an 845-byte base-3329 packed form.
     */
    fun unpackIntroducerQrPayload(packed: ByteArray): ByteArray {
        require(packed.size == MICRO_DOC_INTRODUCER_PACKED_QR_SIZE) {
            "Packed introducer payload must be $MICRO_DOC_INTRODUCER_PACKED_QR_SIZE bytes, got ${packed.size}"
        }
        val base = BigInteger.valueOf(MICRO_DOC_INTRODUCER_MLKEM_Q.toLong())
        var acc = BigInteger(1, packed.copyOfRange(0, MICRO_DOC_INTRODUCER_PACKED_T_SIZE))
        val coeffs = IntArray(MICRO_DOC_INTRODUCER_MLKEM_COEFFS)
        for (i in MICRO_DOC_INTRODUCER_MLKEM_COEFFS - 1 downTo 0) {
            val divRem = acc.divideAndRemainder(base)
            acc = divRem[0]
            coeffs[i] = divRem[1].toInt()
        }
        require(acc == BigInteger.ZERO) {
            "Malformed packed introducer payload: value exceeds 3329^512 bound"
        }

        val qrOut = ByteArray(MICRO_DOC_INTRODUCER_RAW_QR_SIZE)
        for (pairIdx in 0 until MICRO_DOC_INTRODUCER_MLKEM_COEFFS / 2) {
            val c0 = coeffs[pairIdx * 2]
            val c1 = coeffs[pairIdx * 2 + 1]
            val offset = pairIdx * 3
            qrOut[offset] = (c0 and 0xFF).toByte()
            qrOut[offset + 1] = (((c0 ushr 8) and 0x0F) or ((c1 and 0x0F) shl 4)).toByte()
            qrOut[offset + 2] = ((c1 ushr 4) and 0xFF).toByte()
        }
        System.arraycopy(
            packed,
            MICRO_DOC_INTRODUCER_PACKED_T_SIZE,
            qrOut,
            MICRO_DOC_INTRODUCER_RAW_T_SIZE,
            MICRO_DOC_INTRODUCER_TAIL_SIZE
        )
        return qrOut
    }

    /**
     * Compresses a structured Markdown/code micro-document (`title` + `markdownBody`) using Deflate
     * into a single 900-byte BEP 44 Type `0x0C` frame, enforcing an 8 KB decompressed cap.
     */
    fun encodeCompressedMicroDoc(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        title: String,
        markdownBody: String,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        val titleBytes = title.toByteArray(Charsets.UTF_8)
        require(titleBytes.size <= MICRO_DOC_MAX_TITLE_BYTES) {
            "Micro-doc title length ${titleBytes.size} exceeds maximum $MICRO_DOC_MAX_TITLE_BYTES bytes"
        }
        val bodyBytes = markdownBody.toByteArray(Charsets.UTF_8)
        val rawSize = 2 + titleBytes.size + bodyBytes.size
        require(rawSize in 1..MICRO_DOC_MAX_DECOMPRESSED_BYTES) {
            "Micro-doc uncompressed size $rawSize exceeds hard limit of $MICRO_DOC_MAX_DECOMPRESSED_BYTES bytes"
        }

        val rawStream = ByteArray(rawSize)
        rawStream[0] = ((titleBytes.size ushr 8) and 0xFF).toByte()
        rawStream[1] = (titleBytes.size and 0xFF).toByte()
        System.arraycopy(titleBytes, 0, rawStream, 2, titleBytes.size)
        System.arraycopy(bodyBytes, 0, rawStream, 2 + titleBytes.size, bodyBytes.size)

        val deflated = deflateBytes(rawStream)
        val useDeflate = deflated.size < rawStream.size
        val encodedBytes = if (useDeflate) deflated else rawStream
        val alg = if (useDeflate) MICRO_DOC_COMPRESSION_DEFLATE else MICRO_DOC_COMPRESSION_NONE
        require(encodedBytes.size <= MICRO_DOC_MAX_ENCODED_BYTES) {
            "Compressed micro-doc size ${encodedBytes.size} exceeds single-frame capacity $MICRO_DOC_MAX_ENCODED_BYTES bytes"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(MICRO_DOC_SUBTYPE_MARKDOWN)
        buffer.put(alg)
        buffer.putShort(rawSize.toShort())
        buffer.putShort(encodedBytes.size.toShort())
        buffer.putInt(ephemeralTtlSeconds.toInt())
        buffer.put(encodedBytes)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_COMPRESSED_MICRO_DOC, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Encodes a Trusted Contact Introducer card (`pk_C || Seed_init`, 864 B losslessly packed to 845 B)
     * into a single 900-byte BEP 44 Type `0x0C` frame for QR-less friend introduction.
     */
    fun encodeContactIntroducer(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        introducedName: String,
        qrPayload: ByteArray,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        val nameBytes = truncateUtf8ToMaxBytes(introducedName.ifBlank { "Contact" }, MICRO_DOC_INTRODUCER_MAX_NAME_BYTES)
        val packedQr = packIntroducerQrPayload(qrPayload)

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(MICRO_DOC_SUBTYPE_INTRODUCER)
        buffer.put(MICRO_DOC_COMPRESSION_MLKEM512_BASE3329)
        buffer.put(nameBytes.size.toByte())
        buffer.put(nameBytes)
        buffer.put(packedQr)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_COMPRESSED_MICRO_DOC, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Builds domain-separated AAD binding [sealGroupKeyForInvite] to its exact group,
     * epoch, recipient, and DHT channel parameters so any tampering invalidates the GCM tag.
     */
    fun buildSealedInviteKeyAad(
        groupId: ByteArray,
        groupEpoch: Long,
        inviterMemberId: ByteArray,
        recipientMemberId: ByteArray,
        dhtChannelSalt: ByteArray,
        dhtReplicationK: Int,
        dhtTtlHours: Int,
        dhtTransportFlags: Byte
    ): ByteArray {
        val domain = "PQCHAT_SEALED_GROUP_INVITE_V1".toByteArray(Charsets.UTF_8)
        val bb = ByteBuffer.allocate(domain.size + 16 + 4 + 16 + 16 + 16 + 1 + 2 + 1)
            .order(ByteOrder.BIG_ENDIAN)
        bb.put(domain)
        bb.put(groupId)
        bb.putInt(groupEpoch.toInt())
        bb.put(inviterMemberId)
        bb.put(recipientMemberId)
        bb.put(dhtChannelSalt)
        bb.put(dhtReplicationK.toByte())
        bb.putShort(dhtTtlHours.toShort())
        bb.put(dhtTransportFlags)
        return bb.array()
    }

    /**
     * Seals [groupChainKey] with AES-256-GCM under [wrappingKey] bound to the single recipient's
     * Type `0x0D` invite channel parameters. Returns `(nonce12B, ciphertextPlusTag)`.
     */
    fun sealGroupKeyForInvite(
        wrappingKey: ByteArray,
        groupChainKey: ByteArray,
        groupId: ByteArray,
        groupEpoch: Long,
        inviterMemberId: ByteArray,
        recipientMemberId: ByteArray,
        dhtChannelSalt: ByteArray,
        dhtReplicationK: Int = 8,
        dhtTtlHours: Int = 48,
        dhtTransportFlags: Byte = SEALED_INVITE_TRANSPORT_DUAL_STACK
    ): Pair<ByteArray, ByteArray> {
        require(wrappingKey.size == AesGcmEngine.KEY_SIZE_BYTES) { "Wrapping key must be 32 bytes" }
        require(groupChainKey.size in 32..64) { "Group chain key must be 32..64 bytes" }
        require(groupId.size == 16) { "groupId must be 16 bytes" }
        require(inviterMemberId.size == 16) { "inviterMemberId must be 16 bytes" }
        require(recipientMemberId.size == 16) { "recipientMemberId must be 16 bytes" }
        require(dhtChannelSalt.size == SEALED_INVITE_SALT_SIZE) { "dhtChannelSalt must be $SEALED_INVITE_SALT_SIZE bytes" }
        require(dhtReplicationK in 1..64) { "dhtReplicationK must be in 1..64" }
        require(dhtTtlHours in 1..720) { "dhtTtlHours must be in 1..720" }

        val nonce = CryptoUtils.secureRandomBytes(SEALED_INVITE_NONCE_SIZE)
        val aad = buildSealedInviteKeyAad(
            groupId = groupId,
            groupEpoch = groupEpoch,
            inviterMemberId = inviterMemberId,
            recipientMemberId = recipientMemberId,
            dhtChannelSalt = dhtChannelSalt,
            dhtReplicationK = dhtReplicationK,
            dhtTtlHours = dhtTtlHours,
            dhtTransportFlags = dhtTransportFlags
        )
        val (tag, ciphertext) = AesGcmEngine.encrypt(wrappingKey, nonce, groupChainKey, aad)
        val sealed = ByteArray(ciphertext.size + tag.size)
        System.arraycopy(ciphertext, 0, sealed, 0, ciphertext.size)
        System.arraycopy(tag, 0, sealed, ciphertext.size, tag.size)
        return nonce to sealed
    }

    /**
     * Unseals and authenticates the group chain key carried inside a Type `0x0D` [DecodedPayload.SealedGroupInvite].
     */
    fun unsealGroupKeyFromInvite(
        wrappingKey: ByteArray,
        invite: DecodedPayload.SealedGroupInvite
    ): ByteArray {
        require(wrappingKey.size == AesGcmEngine.KEY_SIZE_BYTES) { "Wrapping key must be 32 bytes" }
        require(invite.sealedKeyNonce.size == SEALED_INVITE_NONCE_SIZE) { "Invalid sealed key nonce size" }
        require(invite.sealedGroupKey.size >= SEALED_INVITE_MIN_SEALED_KEY_SIZE) { "Truncated sealed group key" }

        val ctLen = invite.sealedGroupKey.size - TAG_SIZE
        val ciphertext = invite.sealedGroupKey.copyOfRange(0, ctLen)
        val tag = invite.sealedGroupKey.copyOfRange(ctLen, invite.sealedGroupKey.size)
        val aad = buildSealedInviteKeyAad(
            groupId = invite.groupId,
            groupEpoch = invite.groupEpoch,
            inviterMemberId = invite.inviterMemberId,
            recipientMemberId = invite.recipientMemberId,
            dhtChannelSalt = invite.dhtChannelSalt,
            dhtReplicationK = invite.dhtReplicationK,
            dhtTtlHours = invite.dhtTtlHours,
            dhtTransportFlags = invite.dhtTransportFlags
        )
        return AesGcmEngine.decrypt(wrappingKey, invite.sealedKeyNonce, tag, ciphertext, aad)
    }

    /**
     * Encodes a Type `0x0D` (`TYPE_SEALED_GROUP_INVITE`) single-frame zero-metadata group invite
     * into an 872-byte AEAD plaintext buffer (exact 900 bytes on wire after [packAeadFrame]).
     */
    fun encodeSealedGroupInvite(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        groupId: ByteArray,
        groupEpoch: Long,
        inviterMemberId: ByteArray,
        recipientMemberId: ByteArray,
        currentCounter: Long = 0L,
        dhtChannelSalt: ByteArray,
        dhtReplicationK: Int = 8,
        dhtTtlHours: Int = 48,
        dhtTransportFlags: Byte = SEALED_INVITE_TRANSPORT_DUAL_STACK,
        sealedKeyNonce: ByteArray,
        sealedGroupKey: ByteArray,
        groupName: String,
        dhtBootstrapHint: String = "",
        flags: Byte = SEALED_INVITE_FLAG_ENCRYPTED_KEY,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes" }
        require(inviterMemberId.size == 16) { "inviterMemberId must be 16 bytes" }
        require(recipientMemberId.size == 16) { "recipientMemberId must be 16 bytes" }
        require(dhtChannelSalt.size == SEALED_INVITE_SALT_SIZE) { "dhtChannelSalt must be $SEALED_INVITE_SALT_SIZE bytes" }
        require(dhtReplicationK in 1..64) { "dhtReplicationK must be in 1..64" }
        require(dhtTtlHours in 1..720) { "dhtTtlHours must be in 1..720" }
        require(sealedKeyNonce.size == SEALED_INVITE_NONCE_SIZE) { "sealedKeyNonce must be $SEALED_INVITE_NONCE_SIZE bytes" }
        require(sealedGroupKey.size in SEALED_INVITE_MIN_SEALED_KEY_SIZE..SEALED_INVITE_MAX_SEALED_KEY_SIZE) {
            "sealedGroupKey length (${sealedGroupKey.size}) out of range"
        }

        val nameBytes = truncateUtf8ToMaxBytes(groupName, SEALED_INVITE_MAX_GROUP_NAME_BYTES)
        val hintBytes = truncateUtf8ToMaxBytes(dhtBootstrapHint, SEALED_INVITE_MAX_DHT_HINT_BYTES)
        val totalUsed = SEALED_INVITE_FIXED_HEADER_SIZE + sealedGroupKey.size + nameBytes.size + hintBytes.size
        require(totalUsed <= INNER_PAYLOAD_SIZE) {
            "Sealed group invite payload ($totalUsed B) exceeds $INNER_PAYLOAD_SIZE B single-frame budget"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(SEALED_GROUP_INVITE_VERSION)
        buffer.put(flags)
        buffer.put(groupId)
        buffer.putInt(groupEpoch.toInt())
        buffer.put(inviterMemberId)
        buffer.put(recipientMemberId)
        buffer.putInt(currentCounter.toInt())
        buffer.put(dhtChannelSalt)
        buffer.put(dhtReplicationK.toByte())
        buffer.putShort(dhtTtlHours.toShort())
        buffer.put(dhtTransportFlags)
        buffer.put(sealedKeyNonce)
        buffer.putShort(sealedGroupKey.size.toShort())
        buffer.put(nameBytes.size.toByte())
        buffer.putShort(hintBytes.size.toShort())
        buffer.put(sealedGroupKey)
        buffer.put(nameBytes)
        buffer.put(hintBytes)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_SEALED_GROUP_INVITE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Encodes a Type `0x0E` (`TYPE_RATCHET_RESYNC`) Rendezvous Fallback beacon into an 872-byte
     * AEAD plaintext buffer (exact 900 bytes on wire after [packAeadFrame]).
     */
    fun encodeRatchetResync(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        resyncEpoch: Long,
        senderCounterOut: Int,
        resyncTimestampUtc: Long = timestampUTC,
        hybridPublicKey: ByteArray? = null,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(resyncEpoch in 0L..0xFFFFFFFFL) {
            "resyncEpoch out of uint32 range: $resyncEpoch"
        }
        require(senderCounterOut >= 0) {
            "senderCounterOut must be non-negative: $senderCounterOut"
        }
        if (hybridPublicKey != null) {
            require(hybridPublicKey.size == T3_PUBLIC_KEY_SIZE) {
                "hybridPublicKey must be $T3_PUBLIC_KEY_SIZE bytes, got ${hybridPublicKey.size}"
            }
        }

        val flags: Byte = if (hybridPublicKey != null) RESYNC_FLAG_HAS_HYBRID_PK else 0x00
        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(RATCHET_RESYNC_VERSION)
        buffer.put(flags)
        buffer.putInt(resyncEpoch.toInt())
        buffer.putInt(senderCounterOut)
        buffer.putLong(resyncTimestampUtc)
        buffer.putShort((hybridPublicKey?.size ?: 0).toShort())
        if (hybridPublicKey != null) {
            buffer.put(hybridPublicKey)
        }

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }

        return packPlaintext(TYPE_RATCHET_RESYNC, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Builds the canonical domain-separated transcript signed by the Offline Master Key
     * inside a Type `0x0F` (`TYPE_KEY_REVOCATION`) frame.
     */
    fun buildKeyRevocationTranscript(
        version: Byte,
        flags: Byte,
        reasonCode: Byte,
        revokedEpoch: Long,
        revokedAtTimestampUtc: Long,
        groupId: ByteArray,
        compromisedIdentityHash: ByteArray,
        offlineMasterPublicKey: ByteArray,
        revokedIdentifier: String,
        note: String
    ): ByteArray {
        val idBytes = truncateUtf8ToMaxBytes(revokedIdentifier, KEY_REVOCATION_MAX_ID_BYTES)
        val noteBytes = truncateUtf8ToMaxBytes(note, KEY_REVOCATION_MAX_NOTE_BYTES)
        val totalLen = KEY_REVOCATION_TRANSCRIPT_DOMAIN.size +
            1 + 1 + 1 + 8 + 8 + 16 + 32 + 32 + 1 + idBytes.size + 1 + noteBytes.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(KEY_REVOCATION_TRANSCRIPT_DOMAIN)
        buf.put(version)
        buf.put(flags)
        buf.put(reasonCode)
        buf.putLong(revokedEpoch)
        buf.putLong(revokedAtTimestampUtc)
        buf.put(groupId)
        buf.put(compromisedIdentityHash)
        buf.put(offlineMasterPublicKey)
        buf.put(idBytes.size.toByte())
        buf.put(idBytes)
        buf.put(noteBytes.size.toByte())
        buf.put(noteBytes)
        return buf.array()
    }

    /**
     * Verifies the Ed25519 Offline Master Key signature embedded in a decoded Type `0x0F` payload.
     */
    fun verifyKeyRevocationSignature(payload: DecodedPayload.KeyRevocation): Boolean {
        if (payload.groupId.size != 16) return false
        if (payload.compromisedIdentityHash.size != 32) return false
        if (payload.offlineMasterPublicKey.size != Ed25519Engine.PUBLIC_KEY_SIZE) return false
        if (payload.offlineMasterSignature.size != Ed25519Engine.SIGNATURE_SIZE) return false
        val transcript = buildKeyRevocationTranscript(
            version = payload.version,
            flags = payload.flags,
            reasonCode = payload.reasonCode,
            revokedEpoch = payload.revokedEpoch,
            revokedAtTimestampUtc = payload.revokedAtTimestampUtc,
            groupId = payload.groupId,
            compromisedIdentityHash = payload.compromisedIdentityHash,
            offlineMasterPublicKey = payload.offlineMasterPublicKey,
            revokedIdentifier = payload.revokedIdentifier,
            note = payload.note
        )
        return Ed25519Engine.verify(
            payload.offlineMasterPublicKey,
            transcript,
            payload.offlineMasterSignature
        )
    }

    /**
     * Encodes and signs a Type `0x0F` (`TYPE_KEY_REVOCATION`) configuration frame into an
     * 872-byte padded plaintext block ready for 900-byte AEAD BEP-44 transport.
     */
    fun encodeKeyRevocation(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        flags: Byte = KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
        reasonCode: Byte = REVOCATION_REASON_DEVICE_COMPROMISED,
        revokedEpoch: Long,
        revokedAtTimestampUtc: Long = timestampUTC,
        groupId: ByteArray = ByteArray(16),
        compromisedIdentityHash: ByteArray,
        offlineMasterPrivateSeed: ByteArray,
        revokedIdentifier: String,
        note: String = "",
        obfuscateTimestamp: Boolean = true
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes, got ${groupId.size}" }
        require(compromisedIdentityHash.size == 32) {
            "compromisedIdentityHash must be 32 bytes, got ${compromisedIdentityHash.size}"
        }
        require(offlineMasterPrivateSeed.size == Ed25519Engine.SEED_SIZE) {
            "offlineMasterPrivateSeed must be ${Ed25519Engine.SEED_SIZE} bytes"
        }

        val idBytes = truncateUtf8ToMaxBytes(revokedIdentifier, KEY_REVOCATION_MAX_ID_BYTES)
        val noteBytes = truncateUtf8ToMaxBytes(note, KEY_REVOCATION_MAX_NOTE_BYTES)
        require(idBytes.isNotEmpty()) { "revokedIdentifier must not be blank" }
        require(KEY_REVOCATION_FIXED_HEADER_SIZE + idBytes.size + noteBytes.size <= INNER_PAYLOAD_SIZE) {
            "Type 0x0F key revocation payload exceeds $INNER_PAYLOAD_SIZE bytes"
        }

        val offlineMasterKp = Ed25519Engine.generateKeyPairFromSeed(offlineMasterPrivateSeed)
        try {
            val transcript = buildKeyRevocationTranscript(
                version = KEY_REVOCATION_VERSION,
                flags = flags,
                reasonCode = reasonCode,
                revokedEpoch = revokedEpoch,
                revokedAtTimestampUtc = revokedAtTimestampUtc,
                groupId = groupId,
                compromisedIdentityHash = compromisedIdentityHash,
                offlineMasterPublicKey = offlineMasterKp.publicKey,
                revokedIdentifier = String(idBytes, Charsets.UTF_8),
                note = String(noteBytes, Charsets.UTF_8)
            )
            val signature = Ed25519Engine.sign(offlineMasterKp.seed, transcript)

            val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
            buffer.put(KEY_REVOCATION_VERSION)
            buffer.put(flags)
            buffer.put(reasonCode)
            buffer.putLong(revokedEpoch)
            buffer.putLong(revokedAtTimestampUtc)
            buffer.put(groupId)
            buffer.put(compromisedIdentityHash)
            buffer.put(offlineMasterKp.publicKey)
            buffer.put(signature)
            buffer.put(idBytes.size.toByte())
            buffer.put(noteBytes.size.toByte())
            buffer.put(idBytes)
            buffer.put(noteBytes)

            val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
            if (paddingNeeded > 0) {
                buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
            }

            return packPlaintext(TYPE_KEY_REVOCATION, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
        } finally {
            offlineMasterKp.seed.fill(0)
        }
    }

    internal fun deflateBytes(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        return try {
            deflater.setInput(input)
            deflater.finish()
            val out = ByteArrayOutputStream(input.size.coerceAtLeast(32))
            val chunk = ByteArray(1024)
            while (!deflater.finished()) {
                val count = deflater.deflate(chunk)
                if (count == 0 && deflater.needsInput()) break
                out.write(chunk, 0, count)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    /**
     * Decompresses [compressed] using bounded Deflate with strict Zip-Bomb protection:
     * aborts immediately if inflated output exceeds [maxBytes] (regardless of any header length claim).
     */
    internal fun inflateBounded(
        compressed: ByteArray,
        expectedUncompressedLen: Int,
        maxBytes: Int = MICRO_DOC_MAX_DECOMPRESSED_BYTES
    ): ByteArray {
        require(expectedUncompressedLen in 1..maxBytes) {
            "Uncompressed length $expectedUncompressedLen outside permitted bounds 1..$maxBytes"
        }
        val inflater = Inflater()
        return try {
            inflater.setInput(compressed)
            val out = ByteArrayOutputStream(expectedUncompressedLen)
            val buf = ByteArray(512)
            var total = 0
            while (!inflater.finished()) {
                if (inflater.needsDictionary()) {
                    throw IllegalArgumentException("Preset zlib dictionary is not permitted")
                }
                val count = try {
                    inflater.inflate(buf)
                } catch (e: DataFormatException) {
                    throw IllegalArgumentException("Invalid Deflate stream: ${e.message}", e)
                }
                if (count == 0) {
                    if (inflater.needsInput()) {
                        throw IllegalArgumentException("Truncated Deflate stream")
                    }
                    continue
                }
                if (total + count > maxBytes) {
                    throw IllegalArgumentException(
                        "Zip bomb protection: decompressed payload exceeds hard limit of $maxBytes bytes"
                    )
                }
                out.write(buf, 0, count)
                total += count
            }
            val result = out.toByteArray()
            require(result.size == expectedUncompressedLen) {
                "Decompressed length ${result.size} does not match declared length $expectedUncompressedLen"
            }
            result
        } finally {
            inflater.end()
        }
    }

    private fun packPlaintext(
        msgType: Byte,
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        payloadBytes: ByteArray,
        obfuscateTimestamp: Boolean = false
    ): ByteArray {
        require(payloadBytes.size == INNER_PAYLOAD_SIZE)
        val wireTimestamp = if (obfuscateTimestamp) {
            obfuscateTimestamp(timestampUTC)
        } else {
            timestampUTC
        }

        val buffer = ByteBuffer.allocate(CIPHERTEXT_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(msgType)
        buffer.putShort(seqNum.toShort())
        buffer.putShort(ackNum.toShort())
        buffer.putLong(wireTimestamp)
        buffer.put(payloadBytes)

        val plaintext = buffer.array()
        require(plaintext.size == CIPHERTEXT_SIZE)
        return plaintext
    }

    // ==========================================
    // AEAD ENVELOPE (Creates exactly MAX_FRAME_PAYLOAD_BYTES)
    // ==========================================

    fun buildAad(target: ByteArray, direction: String): ByteArray {
        val dirBytes = direction.toByteArray(Charsets.UTF_8)
        val aad = ByteArray(target.size + dirBytes.size)
        System.arraycopy(target, 0, aad, 0, target.size)
        System.arraycopy(dirBytes, 0, aad, target.size, dirBytes.size)
        return aad
    }

    fun packAeadFrame(
        key: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray
    ): ByteArray {
        require(plaintext.size == CIPHERTEXT_SIZE)
        val iv = CryptoUtils.secureRandomBytes(IV_SIZE)
        val (tag, ciphertext) = AesGcmEngine.encrypt(key, iv, plaintext, aad)

        val frame = ByteArray(MAX_FRAME_PAYLOAD_BYTES)
        System.arraycopy(iv, 0, frame, 0, IV_SIZE)
        System.arraycopy(tag, 0, frame, IV_SIZE, TAG_SIZE)
        System.arraycopy(ciphertext, 0, frame, IV_SIZE + TAG_SIZE, CIPHERTEXT_SIZE)

        require(frame.size == MAX_FRAME_PAYLOAD_BYTES)
        return frame
    }

    fun packAeadFrame(
        key: ByteArray,
        plaintext: ByteArray,
        target: ByteArray,
        direction: String
    ): ByteArray {
        val aad = buildAad(target, direction)
        return packAeadFrame(key, plaintext, aad)
    }

    fun unpackAeadFrame(
        key: ByteArray,
        frame: ByteArray,
        aad: ByteArray
    ): FrameMessage {
        require(frame.size == MAX_FRAME_PAYLOAD_BYTES) {
            "Invalid frame size: ${frame.size}, expected $MAX_FRAME_PAYLOAD_BYTES"
        }

        val iv = ByteArray(IV_SIZE)
        val tag = ByteArray(TAG_SIZE)
        val ciphertext = ByteArray(CIPHERTEXT_SIZE)

        System.arraycopy(frame, 0, iv, 0, IV_SIZE)
        System.arraycopy(frame, IV_SIZE, tag, 0, TAG_SIZE)
        System.arraycopy(frame, IV_SIZE + TAG_SIZE, ciphertext, 0, CIPHERTEXT_SIZE)

        val plaintext = AesGcmEngine.decrypt(key, iv, tag, ciphertext, aad)
        require(plaintext.size == CIPHERTEXT_SIZE)

        try {
            val buffer = ByteBuffer.wrap(plaintext).order(ByteOrder.BIG_ENDIAN)
            val msgType = buffer.get()
            val seqNum = buffer.short.toInt() and 0xFFFF
            val ackNum = buffer.short.toInt() and 0xFFFF
            val timestampUTC = buffer.long

            val payload = when (msgType) {
                TYPE_HANDSHAKE_FINALIZE -> {
                    require(buffer.remaining() >= T1_CIPHERTEXT_SIZE + T1_SALT_SIZE + T1_CONFIRMATION_TAG_SIZE) {
                        "Malformed handshake finalize payload"
                    }
                    val ct = ByteArray(T1_CIPHERTEXT_SIZE)
                    val salt = ByteArray(T1_SALT_SIZE)
                    val confTag = ByteArray(T1_CONFIRMATION_TAG_SIZE)
                    buffer.get(ct)
                    buffer.get(salt)
                    buffer.get(confTag)
                    DecodedPayload.HandshakeFinalize(ct, salt, confTag)
                }
                TYPE_TEXT_MESSAGE -> {
                    require(buffer.remaining() >= 2) { "Malformed text message: missing length" }
                    val firstShort = buffer.short
                    var replyToSeqEpoch: Int? = null
                    var replyToSeqNum: Int? = null
                    val maxLen: Int
                    val len: Int
                    if (firstShort == MAGIC_REPLY) {
                        require(buffer.remaining() >= (REPLY_HEADER_SIZE - 2) + 2) {
                            "Malformed text message: truncated micro-reply header"
                        }
                        replyToSeqEpoch = buffer.short.toInt() and 0xFFFF
                        replyToSeqNum = buffer.int
                        require(replyToSeqNum >= 0) { "Negative replyToSeqNum: $replyToSeqNum" }
                        len = buffer.short.toInt() and 0xFFFF
                        maxLen = T2_MAX_TEXT_WITH_REPLY_SIZE
                    } else {
                        len = firstShort.toInt() and 0xFFFF
                        maxLen = T2_MAX_TEXT_SIZE
                    }
                    require(len in 0..maxLen && len <= buffer.remaining()) {
                        "Text length $len exceeds bounds (max $maxLen, remaining ${buffer.remaining()})"
                    }
                    val textBytes = ByteArray(len)
                    buffer.get(textBytes)
                    var ttl = 0L
                    if (buffer.remaining() >= EPHEMERAL_HEADER_SIZE) {
                        val mark = buffer.position()
                        val magic = buffer.long
                        if (magic == MAGIC_EPHEMERAL) {
                            ttl = buffer.int.toLong() and 0xFFFFFFFFL
                        } else {
                            buffer.position(mark)
                        }
                    }
                    DecodedPayload.TextMessage(
                        text = String(textBytes, Charsets.UTF_8),
                        ephemeralTtlSeconds = ttl,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum
                    )
                }
                TYPE_REKEY_OFFER -> {
                    require(buffer.remaining() >= 4 + T3_PUBLIC_KEY_SIZE) { "Malformed rekey offer payload" }
                    val epoch = buffer.int.toLong() and 0xFFFFFFFFL
                    val pk = ByteArray(T3_PUBLIC_KEY_SIZE)
                    buffer.get(pk)
                    DecodedPayload.RekeyOffer(epoch, pk)
                }
                TYPE_REKEY_RESPONSE -> {
                    require(buffer.remaining() >= 4 + T4_CIPHERTEXT_SIZE) { "Malformed rekey response payload" }
                    val epoch = buffer.int.toLong() and 0xFFFFFFFFL
                    val ct = ByteArray(T4_CIPHERTEXT_SIZE)
                    buffer.get(ct)
                    DecodedPayload.RekeyResponse(epoch, ct)
                }
                TYPE_CHUNK_DATA -> {
                    require(buffer.remaining() >= T5_TRANSFER_ID_SIZE + 6) { "Malformed chunk data header" }
                    val transferId = ByteArray(T5_TRANSFER_ID_SIZE)
                    buffer.get(transferId)
                    val chunkIndex = buffer.short.toInt() and 0xFFFF
                    val totalChunks = buffer.short.toInt() and 0xFFFF
                    val chunkLen = buffer.short.toInt() and 0xFFFF
                    require(chunkLen in 0..T5_MAX_CHUNK_SIZE && chunkLen <= buffer.remaining()) {
                        "Chunk length $chunkLen exceeds bounds (max $T5_MAX_CHUNK_SIZE, remaining ${buffer.remaining()})"
                    }
                    val data = ByteArray(chunkLen)
                    buffer.get(data)
                    var ttl = 0L
                    if (buffer.remaining() >= EPHEMERAL_HEADER_SIZE) {
                        val mark = buffer.position()
                        val magic = buffer.long
                        if (magic == MAGIC_EPHEMERAL) {
                            ttl = buffer.int.toLong() and 0xFFFFFFFFL
                        } else {
                            buffer.position(mark)
                        }
                    }
                    DecodedPayload.ChunkData(transferId, chunkIndex, totalChunks, data, ttl)
                }
                TYPE_GROUP_CONTROL -> {
                    require(buffer.remaining() >= 1 + 16 + 4 + 16 + 64 + 4 + 2) { "Malformed group control header" }
                    val subType = buffer.get()
                    val gId = ByteArray(16)
                    buffer.get(gId)
                    val epoch = buffer.int.toLong() and 0xFFFFFFFFL
                    val sMemberId = ByteArray(16)
                    buffer.get(sMemberId)
                    val sChainKey = ByteArray(64)
                    buffer.get(sChainKey)
                    val curCounter = buffer.int.toLong() and 0xFFFFFFFFL
                    val nameLen = buffer.short.toInt() and 0xFFFF
                    require(nameLen in 0..64 && nameLen <= buffer.remaining()) { "Invalid group name length: $nameLen" }
                    val nameBytes = ByteArray(nameLen)
                    buffer.get(nameBytes)
                    val gName = String(nameBytes, Charsets.UTF_8)
                    if (subType == GROUP_SUBTYPE_KEY_BUNDLE) {
                        require(buffer.remaining() >= 2) { "Malformed group key bundle: missing key count" }
                        val keyCount = buffer.short.toInt() and 0xFFFF
                        val memberKeysList = mutableListOf<DecodedPayload.GroupMemberKey>()
                        for (i in 0 until keyCount) {
                            if (buffer.remaining() < 16 + 4 + 64) break
                            val mId = ByteArray(16)
                            buffer.get(mId)
                            val cnt = buffer.int.toLong() and 0xFFFFFFFFL
                            val cKey = ByteArray(64)
                            buffer.get(cKey)
                            memberKeysList.add(DecodedPayload.GroupMemberKey(mId, cnt, cKey))
                        }
                        DecodedPayload.GroupControl(
                            controlSubType = subType,
                            groupId = gId,
                            groupEpoch = epoch,
                            senderMemberId = sMemberId,
                            senderGroupChainKey = sChainKey,
                            currentCounter = curCounter,
                            groupName = gName,
                            members = emptyList(),
                            memberKeys = memberKeysList
                        )
                    } else {
                        require(buffer.remaining() >= 2) { "Malformed group control: missing member count" }
                        val mCount = buffer.short.toInt() and 0xFFFF
                        require(mCount <= 64) { "Member count $mCount exceeds maximum allowed 64" }
                        val memberList = mutableListOf<DecodedPayload.GroupMemberSummary>()
                        for (i in 0 until mCount) {
                            if (buffer.remaining() < 17) break
                            val mId = ByteArray(16)
                            buffer.get(mId)
                            val mNameLen = buffer.get().toInt() and 0xFF
                            if (mNameLen > 32 || buffer.remaining() < mNameLen) break
                            val mNameBytes = ByteArray(mNameLen)
                            buffer.get(mNameBytes)
                            memberList.add(DecodedPayload.GroupMemberSummary(mId, String(mNameBytes, Charsets.UTF_8)))
                        }
                        DecodedPayload.GroupControl(
                            controlSubType = subType,
                            groupId = gId,
                            groupEpoch = epoch,
                            senderMemberId = sMemberId,
                            senderGroupChainKey = sChainKey,
                            currentCounter = curCounter,
                            groupName = gName,
                            members = memberList,
                            memberKeys = emptyList()
                        )
                    }
                }
                TYPE_REACTION -> {
                    require(buffer.remaining() >= 7) { "Malformed reaction payload: expected at least 7 bytes" }
                    val targetEpoch = buffer.int
                    val targetSeq = buffer.short.toInt() and 0xFFFF
                    val emojiLen = buffer.get().toInt() and 0xFF
                    require(emojiLen in 0..T7_MAX_EMOJI_SIZE && emojiLen <= buffer.remaining()) {
                        "Invalid emoji length: $emojiLen (remaining: ${buffer.remaining()})"
                    }
                    val emojiBytes = ByteArray(emojiLen)
                    buffer.get(emojiBytes)
                    DecodedPayload.Reaction(targetEpoch, targetSeq, String(emojiBytes, Charsets.UTF_8))
                }
                TYPE_LOCATION_PIN -> {
                    require(buffer.remaining() >= 30) { "Malformed location pin payload: expected at least 30 bytes" }
                    val lat = buffer.double
                    val lon = buffer.double
                    val alt = buffer.double
                    val acc = buffer.float
                    val noteLen = buffer.short.toInt() and 0xFFFF
                    require(noteLen in 0..T8_MAX_NOTE_SIZE && noteLen <= buffer.remaining()) {
                        "Invalid note length: $noteLen (remaining: ${buffer.remaining()})"
                    }
                    val noteBytes = ByteArray(noteLen)
                    buffer.get(noteBytes)
                    var ttl = 0L
                    if (buffer.remaining() >= EPHEMERAL_HEADER_SIZE) {
                        val mark = buffer.position()
                        val magic = buffer.long
                        if (magic == MAGIC_EPHEMERAL) {
                            ttl = buffer.int.toLong() and 0xFFFFFFFFL
                        } else {
                            buffer.position(mark)
                        }
                    }
                    DecodedPayload.LocationPin(lat, lon, alt, acc, String(noteBytes, Charsets.UTF_8), ttl)
                }
                TYPE_VOICE_NOTE -> {
                    require(buffer.remaining() >= T9_HEADER_SIZE) {
                        "Malformed voice note payload: expected at least $T9_HEADER_SIZE bytes"
                    }
                    val mark = buffer.position()
                    val firstShort = buffer.short
                    var replyToSeqEpoch: Int? = null
                    var replyToSeqNum: Int? = null
                    val maxVoiceLen: Int
                    if (firstShort == MAGIC_REPLY) {
                        require(buffer.remaining() >= (REPLY_HEADER_SIZE - 2) + T9_HEADER_SIZE) {
                            "Malformed voice note payload: truncated micro-reply header"
                        }
                        replyToSeqEpoch = buffer.short.toInt() and 0xFFFF
                        replyToSeqNum = buffer.int
                        require(replyToSeqNum >= 0) { "Negative replyToSeqNum: $replyToSeqNum" }
                        maxVoiceLen = T9_MAX_VOICE_SIZE_WITH_REPLY
                    } else {
                        buffer.position(mark)
                        maxVoiceLen = T9_MAX_VOICE_SIZE
                    }
                    val clipId = buffer.long
                    val segIdx = buffer.get().toInt() and 0xFF
                    val totSeg = buffer.get().toInt() and 0xFF
                    val durMs = buffer.short.toInt() and 0xFFFF
                    val mode = buffer.get()
                    val ttl = buffer.int.toLong() and 0xFFFFFFFFL
                    val dataLen = buffer.short.toInt() and 0xFFFF
                    require(dataLen in 0..maxVoiceLen && dataLen <= buffer.remaining()) {
                        "Invalid voice data length: $dataLen (max $maxVoiceLen, remaining: ${buffer.remaining()})"
                    }
                    val voiceBytes = ByteArray(dataLen)
                    buffer.get(voiceBytes)
                    DecodedPayload.VoiceNote(
                        voiceClipId = clipId,
                        segmentIndex = segIdx,
                        totalSegments = totSeg,
                        durationMs = durMs,
                        codecMode = mode,
                        voiceData = voiceBytes,
                        ephemeralTtlSeconds = ttl,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum
                    )
                }
                TYPE_GROUP_POLL -> {
                    require(buffer.remaining() >= 1) { "Malformed group poll payload: missing subtype" }
                    val subType = buffer.get()
                    when (subType) {
                        POLL_SUBTYPE_CREATE -> {
                            require(buffer.remaining() >= 16 + 8 + 1 + 2 + 1) {
                                "Malformed poll create payload: expected header bytes"
                            }
                            val pId = ByteArray(16)
                            buffer.get(pId)
                            val expiration = buffer.long
                            val flags = buffer.get()
                            val qLen = buffer.short.toInt() and 0xFFFF
                            require(qLen in 0..POLL_MAX_QUESTION_SIZE && qLen <= buffer.remaining()) {
                                "Invalid poll question length: $qLen"
                            }
                            val qBytes = ByteArray(qLen)
                            buffer.get(qBytes)
                            val questionStr = String(qBytes, Charsets.UTF_8)
                            require(buffer.remaining() >= 1) { "Malformed poll create: missing option count" }
                            val optCount = buffer.get().toInt() and 0xFF
                            require(optCount in POLL_MIN_OPTIONS..POLL_MAX_OPTIONS) {
                                "Invalid poll option count: $optCount"
                            }
                            val optionsList = mutableListOf<String>()
                            for (i in 0 until optCount) {
                                require(buffer.remaining() >= 1) { "Malformed poll option $i header" }
                                val optLen = buffer.get().toInt() and 0xFF
                                require(optLen in 0..POLL_MAX_OPTION_SIZE && optLen <= buffer.remaining()) {
                                    "Invalid poll option $i length: $optLen"
                                }
                                val optBytes = ByteArray(optLen)
                                buffer.get(optBytes)
                                optionsList.add(String(optBytes, Charsets.UTF_8))
                            }
                            DecodedPayload.GroupPollCreate(
                                pollId = pId,
                                expirationTimestamp = expiration,
                                flags = flags,
                                question = questionStr,
                                options = optionsList
                            )
                        }
                        POLL_SUBTYPE_VOTE -> {
                            require(buffer.remaining() >= 16 + 1 + 8) {
                                "Malformed poll vote payload: expected at least 25 bytes"
                            }
                            val pId = ByteArray(16)
                            buffer.get(pId)
                            val bitmask = buffer.get().toInt() and 0xFF
                            val voteTs = buffer.long
                            DecodedPayload.GroupPollVote(
                                pollId = pId,
                                selectedOptionsBitmask = bitmask,
                                voteTimestamp = voteTs
                            )
                        }
                        POLL_SUBTYPE_CLOSE -> {
                            require(buffer.remaining() >= 16 + 8) {
                                "Malformed poll close payload: expected at least 24 bytes"
                            }
                            val pId = ByteArray(16)
                            buffer.get(pId)
                            val closedTs = buffer.long
                            DecodedPayload.GroupPollClose(
                                pollId = pId,
                                closedTimestamp = closedTs
                            )
                        }
                        else -> throw IllegalArgumentException("Unknown group poll subtype: 0x%02X".format(subType))
                    }
                }
                TYPE_SAFETY_CANARY -> {
                    val minSize = 1 + 16 + 8 + 8 + 8 + 2
                    require(buffer.remaining() >= minSize) {
                        "Malformed safety canary payload: expected at least $minSize bytes"
                    }
                    val reason = buffer.get()
                    val cId = ByteArray(16)
                    buffer.get(cId)
                    val trigTs = buffer.long
                    val lat = buffer.double
                    val lon = buffer.double
                    val nLen = buffer.short.toInt() and 0xFFFF
                    require(nLen in 0..CANARY_MAX_NOTE_SIZE && nLen <= buffer.remaining()) {
                        "Invalid canary note length: $nLen"
                    }
                    val nBytes = ByteArray(nLen)
                    buffer.get(nBytes)
                    val noteStr = String(nBytes, Charsets.UTF_8)
                    DecodedPayload.SafetyCanary(
                        triggerReason = reason,
                        canaryId = cId,
                        triggerTimestamp = trigTs,
                        latitude = lat,
                        longitude = lon,
                        note = noteStr
                    )
                }
                TYPE_COMPRESSED_MICRO_DOC -> {
                    require(buffer.remaining() >= MICRO_DOC_INTRODUCER_HEADER_SIZE) {
                        "Malformed Type 0x0C micro-doc payload: missing header"
                    }
                    val subType = buffer.get()
                    when (subType) {
                        MICRO_DOC_SUBTYPE_MARKDOWN -> {
                            require(buffer.remaining() >= MICRO_DOC_MARKDOWN_HEADER_SIZE - 1) {
                                "Malformed compressed micro-doc header"
                            }
                            val alg = buffer.get()
                            val uncompressedLen = buffer.short.toInt() and 0xFFFF
                            val encodedLen = buffer.short.toInt() and 0xFFFF
                            val ttl = buffer.int.toLong() and 0xFFFFFFFFL
                            require(uncompressedLen in 1..MICRO_DOC_MAX_DECOMPRESSED_BYTES) {
                                "Declared uncompressed length $uncompressedLen exceeds hard cap $MICRO_DOC_MAX_DECOMPRESSED_BYTES"
                            }
                            require(encodedLen in 1..MICRO_DOC_MAX_ENCODED_BYTES && encodedLen <= buffer.remaining()) {
                                "Invalid encoded micro-doc length $encodedLen (remaining ${buffer.remaining()})"
                            }
                            val encodedBytes = ByteArray(encodedLen)
                            buffer.get(encodedBytes)
                            val rawStream = when (alg) {
                                MICRO_DOC_COMPRESSION_DEFLATE -> inflateBounded(
                                    compressed = encodedBytes,
                                    expectedUncompressedLen = uncompressedLen,
                                    maxBytes = MICRO_DOC_MAX_DECOMPRESSED_BYTES
                                )
                                MICRO_DOC_COMPRESSION_NONE -> {
                                    require(encodedBytes.size == uncompressedLen) {
                                        "Uncompressed length mismatch: header=$uncompressedLen actual=${encodedBytes.size}"
                                    }
                                    encodedBytes
                                }
                                else -> throw IllegalArgumentException("Unsupported micro-doc compression alg: 0x%02X".format(alg))
                            }
                            require(rawStream.size >= 2) { "Malformed micro-doc inner stream" }
                            val titleLen = ((rawStream[0].toInt() and 0xFF) shl 8) or (rawStream[1].toInt() and 0xFF)
                            require(titleLen in 0..MICRO_DOC_MAX_TITLE_BYTES && 2 + titleLen <= rawStream.size) {
                                "Invalid micro-doc title length $titleLen"
                            }
                            val title = String(rawStream, 2, titleLen, Charsets.UTF_8)
                            val body = String(rawStream, 2 + titleLen, rawStream.size - 2 - titleLen, Charsets.UTF_8)
                            DecodedPayload.CompressedMicroDoc(
                                title = title,
                                markdownBody = body,
                                ephemeralTtlSeconds = ttl,
                                compressionAlg = alg
                            )
                        }
                        MICRO_DOC_SUBTYPE_INTRODUCER -> {
                            val alg = buffer.get()
                            require(alg == MICRO_DOC_COMPRESSION_MLKEM512_BASE3329) {
                                "Unsupported contact introducer compression alg: 0x%02X".format(alg)
                            }
                            val nameLen = buffer.get().toInt() and 0xFF
                            require(nameLen in 0..MICRO_DOC_INTRODUCER_MAX_NAME_BYTES) {
                                "Introducer name length $nameLen exceeds maximum $MICRO_DOC_INTRODUCER_MAX_NAME_BYTES"
                            }
                            require(buffer.remaining() >= nameLen + MICRO_DOC_INTRODUCER_PACKED_QR_SIZE) {
                                "Truncated contact introducer payload"
                            }
                            val nameBytes = ByteArray(nameLen)
                            buffer.get(nameBytes)
                            val packedQr = ByteArray(MICRO_DOC_INTRODUCER_PACKED_QR_SIZE)
                            buffer.get(packedQr)
                            val restoredQr = unpackIntroducerQrPayload(packedQr)
                            DecodedPayload.ContactIntroducer(
                                introducedName = String(nameBytes, Charsets.UTF_8),
                                qrPayload = restoredQr
                            )
                        }
                        else -> throw IllegalArgumentException("Unknown Type 0x0C micro-doc subtype: 0x%02X".format(subType))
                    }
                }
                TYPE_SEALED_GROUP_INVITE -> {
                    require(buffer.remaining() >= SEALED_INVITE_FIXED_HEADER_SIZE) {
                        "Malformed Type 0x0D sealed group invite header"
                    }
                    val version = buffer.get()
                    require(version == SEALED_GROUP_INVITE_VERSION) {
                        "Unsupported Type 0x0D sealed group invite version: $version"
                    }
                    val flags = buffer.get()
                    val gId = ByteArray(16).also { buffer.get(it) }
                    val gEpoch = buffer.int.toLong() and 0xFFFFFFFFL
                    val inviterId = ByteArray(16).also { buffer.get(it) }
                    val recipientId = ByteArray(16).also { buffer.get(it) }
                    val counter = buffer.int.toLong() and 0xFFFFFFFFL
                    val salt = ByteArray(SEALED_INVITE_SALT_SIZE).also { buffer.get(it) }
                    val replK = buffer.get().toInt() and 0xFF
                    val ttlHours = buffer.short.toInt() and 0xFFFF
                    val transportFlags = buffer.get()
                    val nonce = ByteArray(SEALED_INVITE_NONCE_SIZE).also { buffer.get(it) }
                    val sealedKeyLen = buffer.short.toInt() and 0xFFFF
                    val nameLen = buffer.get().toInt() and 0xFF
                    val hintLen = buffer.short.toInt() and 0xFFFF

                    require(replK in 1..64) { "Invalid sealed invite replication K: $replK" }
                    require(ttlHours in 1..720) { "Invalid sealed invite TTL hours: $ttlHours" }
                    require(sealedKeyLen in SEALED_INVITE_MIN_SEALED_KEY_SIZE..SEALED_INVITE_MAX_SEALED_KEY_SIZE) {
                        "Invalid sealed group key length: $sealedKeyLen"
                    }
                    require(nameLen in 0..SEALED_INVITE_MAX_GROUP_NAME_BYTES) {
                        "Invalid sealed invite group name length: $nameLen"
                    }
                    require(hintLen in 0..SEALED_INVITE_MAX_DHT_HINT_BYTES) {
                        "Invalid sealed invite DHT hint length: $hintLen"
                    }
                    require(buffer.remaining() >= sealedKeyLen + nameLen + hintLen) {
                        "Truncated Type 0x0D sealed group invite payload"
                    }

                    val sealedKey = ByteArray(sealedKeyLen).also { buffer.get(it) }
                    val nameBytes = ByteArray(nameLen).also { buffer.get(it) }
                    val hintBytes = ByteArray(hintLen).also { buffer.get(it) }

                    DecodedPayload.SealedGroupInvite(
                        version = version,
                        flags = flags,
                        groupId = gId,
                        groupEpoch = gEpoch,
                        inviterMemberId = inviterId,
                        recipientMemberId = recipientId,
                        currentCounter = counter,
                        dhtChannelSalt = salt,
                        dhtReplicationK = replK,
                        dhtTtlHours = ttlHours,
                        dhtTransportFlags = transportFlags,
                        sealedKeyNonce = nonce,
                        sealedGroupKey = sealedKey,
                        groupName = String(nameBytes, Charsets.UTF_8),
                        dhtBootstrapHint = String(hintBytes, Charsets.UTF_8)
                    )
                }
                TYPE_RATCHET_RESYNC -> {
                    require(buffer.remaining() >= RATCHET_RESYNC_HEADER_SIZE) {
                        "Malformed Type 0x0E ratchet resync header"
                    }
                    val version = buffer.get()
                    require(version == RATCHET_RESYNC_VERSION) {
                        "Unsupported Type 0x0E ratchet resync version: $version"
                    }
                    val flags = buffer.get()
                    val resyncEpoch = buffer.int.toLong() and 0xFFFFFFFFL
                    val senderCounterOut = buffer.int
                    require(senderCounterOut >= 0) {
                        "Invalid negative senderCounterOut in Type 0x0E: $senderCounterOut"
                    }
                    val resyncTs = buffer.long
                    val pkLen = buffer.short.toInt() and 0xFFFF
                    val hasPkFlag = (flags.toInt() and RESYNC_FLAG_HAS_HYBRID_PK.toInt()) != 0
                    val hybridPk = if (hasPkFlag || pkLen > 0) {
                        require(hasPkFlag && pkLen == T3_PUBLIC_KEY_SIZE && buffer.remaining() >= pkLen) {
                            "Invalid Type 0x0E Hybrid KEM public key metadata: hasPkFlag=$hasPkFlag pkLen=$pkLen remaining=${buffer.remaining()}"
                        }
                        ByteArray(pkLen).also { buffer.get(it) }
                    } else {
                        null
                    }
                    DecodedPayload.RatchetResync(
                        version = version,
                        flags = flags,
                        resyncEpoch = resyncEpoch,
                        senderCounterOut = senderCounterOut,
                        resyncTimestampUtc = resyncTs,
                        hybridPublicKey = hybridPk
                    )
                }
                TYPE_KEY_REVOCATION -> {
                    require(buffer.remaining() >= KEY_REVOCATION_FIXED_HEADER_SIZE) {
                        "Truncated Type 0x0F key revocation header: ${buffer.remaining()} bytes"
                    }
                    val version = buffer.get()
                    val flags = buffer.get()
                    val reasonCode = buffer.get()
                    val revokedEpoch = buffer.long
                    val revokedAtTs = buffer.long
                    val groupId = ByteArray(16).also { buffer.get(it) }
                    val compromisedIdentityHash = ByteArray(32).also { buffer.get(it) }
                    val offlineMasterPublicKey = ByteArray(Ed25519Engine.PUBLIC_KEY_SIZE).also { buffer.get(it) }
                    val offlineMasterSignature = ByteArray(Ed25519Engine.SIGNATURE_SIZE).also { buffer.get(it) }
                    val idLen = buffer.get().toInt() and 0xFF
                    val noteLen = buffer.get().toInt() and 0xFF
                    require(idLen in 1..KEY_REVOCATION_MAX_ID_BYTES) {
                        "Invalid Type 0x0F revokedIdentifier length: $idLen"
                    }
                    require(noteLen <= KEY_REVOCATION_MAX_NOTE_BYTES) {
                        "Invalid Type 0x0F note length: $noteLen"
                    }
                    require(buffer.remaining() >= idLen + noteLen) {
                        "Truncated Type 0x0F variable body: idLen=$idLen noteLen=$noteLen remaining=${buffer.remaining()}"
                    }
                    val idBytes = ByteArray(idLen).also { buffer.get(it) }
                    val noteBytes = ByteArray(noteLen).also { buffer.get(it) }
                    DecodedPayload.KeyRevocation(
                        version = version,
                        flags = flags,
                        reasonCode = reasonCode,
                        revokedEpoch = revokedEpoch,
                        revokedAtTimestampUtc = revokedAtTs,
                        groupId = groupId,
                        compromisedIdentityHash = compromisedIdentityHash,
                        offlineMasterPublicKey = offlineMasterPublicKey,
                        offlineMasterSignature = offlineMasterSignature,
                        revokedIdentifier = String(idBytes, Charsets.UTF_8),
                        note = String(noteBytes, Charsets.UTF_8)
                    )
                }
                else -> throw IllegalArgumentException("Unknown message type: 0x%02X".format(msgType))
            }

            return FrameMessage(msgType, seqNum, ackNum, timestampUTC, payload)
        } finally {
            plaintext.fill(0)
            ciphertext.fill(0)
            iv.fill(0)
            tag.fill(0)
        }
    }

    fun unpackAeadFrame(
        key: ByteArray,
        frame: ByteArray,
        target: ByteArray,
        direction: String
    ): FrameMessage {
        val aad = buildAad(target, direction)
        return unpackAeadFrame(key, frame, aad)
    }

    fun buildGroupAad(target: ByteArray, groupId: ByteArray, senderMemberId: ByteArray): ByteArray {
        val aad = ByteArray(target.size + groupId.size + senderMemberId.size)
        System.arraycopy(target, 0, aad, 0, target.size)
        System.arraycopy(groupId, 0, aad, target.size, groupId.size)
        System.arraycopy(senderMemberId, 0, aad, target.size + groupId.size, senderMemberId.size)
        return aad
    }

    fun packGroupAeadFrame(
        key: ByteArray,
        plaintext: ByteArray,
        target: ByteArray,
        groupId: ByteArray,
        senderMemberId: ByteArray
    ): ByteArray {
        val aad = buildGroupAad(target, groupId, senderMemberId)
        return packAeadFrame(key, plaintext, aad)
    }

    fun unpackGroupAeadFrame(
        key: ByteArray,
        frame: ByteArray,
        target: ByteArray,
        groupId: ByteArray,
        senderMemberId: ByteArray
    ): FrameMessage {
        val aad = buildGroupAad(target, groupId, senderMemberId)
        return unpackAeadFrame(key, frame, aad)
    }

    /**
     * Creates a constant-size tombstone payload (exactly [MAX_FRAME_PAYLOAD_BYTES] of CSPRNG noise).
     * Overwriting the ephemeral transmission slot with an identical 900-byte frame under seq + 1
     * destroys the original ciphertext on DHT storage nodes while preventing traffic analysis:
     * outside observers cannot distinguish tombstone overwrites from normal PUT updates or chaffing.
     */
    fun createTombstonePayload(): ByteArray {
        return CryptoUtils.secureRandomBytes(MAX_FRAME_PAYLOAD_BYTES)
    }
}
