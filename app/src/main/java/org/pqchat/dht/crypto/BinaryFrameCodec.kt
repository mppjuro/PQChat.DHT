package org.pqchat.dht.crypto

import org.pqchat.dht.dht.bencode.Bencode
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater

/**
 * Binary wire-frame codec enforcing the rigid 900-byte BEP-44 payload invariant.
 *
 * Every outbound frame is packed into an 872-byte inner plaintext (`13` B header + `859` B body,
 * padded with CSPRNG noise) and encrypted with AES-256-GCM (`12` B IV + `16` B tag + `872` B ciphertext)
 * to produce an exact `900`-byte frame (`904` bytes Bencode-encoded, within the `1000`-byte BEP-44 cap).
 */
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

    /**
     * Total wire frame size in bytes (`900` bytes), alias of [MAX_FRAME_PAYLOAD_BYTES].
     */
    const val TOTAL_FRAME_SIZE = MAX_FRAME_PAYLOAD_BYTES
    /**
     * AES-GCM initialization vector size in bytes (`12` bytes).
     */
    const val IV_SIZE = 12
    /**
     * AES-GCM authentication tag size in bytes (`16` bytes).
     */
    const val TAG_SIZE = 16
    /**
     * AEAD ciphertext / padded inner plaintext size in bytes (`872` bytes).
     */
    const val CIPHERTEXT_SIZE = MAX_FRAME_PAYLOAD_BYTES - IV_SIZE - TAG_SIZE // 872
    /**
     * Fixed inner plaintext header size in bytes (`13` bytes: type + seqNum + ackNum + timestampUTC).
     */
    const val INNER_HEADER_SIZE = 13
    /**
     * Fixed inner payload body size in bytes (`859` bytes) after the 13-byte header.
     */
    const val INNER_PAYLOAD_SIZE = CIPHERTEXT_SIZE - INNER_HEADER_SIZE // 859

    /**
     * Message type `0x01`: Bob's handshake finalization carrying hybrid KEM ciphertext, salt, and confirmation tag.
     */
    const val TYPE_HANDSHAKE_FINALIZE: Byte = 0x01
    /**
     * Message type `0x02`: Direct or group UTF-8 text message (with optional reply and ephemeral TTL headers).
     */
    const val TYPE_TEXT_MESSAGE: Byte = 0x02
    /**
     * Message type `0x03`: Periodic post-quantum hybrid KEM rekey offer carrying an 832-byte public key.
     */
    const val TYPE_REKEY_OFFER: Byte = 0x03
    /**
     * Message type `0x04`: Periodic post-quantum hybrid KEM rekey response carrying an 800-byte ciphertext.
     */
    const val TYPE_REKEY_RESPONSE: Byte = 0x04
    /**
     * Message type `0x05`: Multi-chunk binary attachment/media transfer fragment.
     */
    const val TYPE_CHUNK_DATA: Byte = 0x05
    /**
     * Message type `0x06`: Group control plane message (invite, epoch rekey, leave, or key bundle).
     */
    const val TYPE_GROUP_CONTROL: Byte = 0x06
    /**
     * Message type `0x07`: Emoji reaction targeting a prior message sequence epoch and number.
     */
    const val TYPE_REACTION: Byte = 0x07
    /**
     * Message type `0x08`: Encrypted location pin with coordinates, accuracy, and optional note.
     */
    const val TYPE_LOCATION_PIN: Byte = 0x08
    /**
     * Message type `0x09`: Ultra-low-bitrate micro-voice note segment.
     */
    const val TYPE_VOICE_NOTE: Byte = 0x09
    /**
     * Message type `0x0A`: Decentralized group poll action (create, vote, or close).
     */
    const val TYPE_GROUP_POLL: Byte = 0x0A
    /**
     * Message type `0x0B`: Covert Safety Canary SOS / duress / dead-man alert frame.
     */
    const val TYPE_SAFETY_CANARY: Byte = 0x0B
    /**
     * Message type `0x0C`: Compressed micro-document or lossless-packed Trusted Contact Introducer card.
     */
    const val TYPE_COMPRESSED_MICRO_DOC: Byte = 0x0C
    /**
     * Message type `0x0D`: Single-frame zero-metadata sealed group invitation.
     */
    const val TYPE_SEALED_GROUP_INVITE: Byte = 0x0D
    /**
     * Message type `0x0E`: Rendezvous fallback / ratchet desync recovery beacon.
     */
    const val TYPE_RATCHET_RESYNC: Byte = 0x0E
    /**
     * Message type `0x0F`: Offline Master Key signed decentralized key revocation certificate.
     */
    const val TYPE_KEY_REVOCATION: Byte = 0x0F

    /**
     * Wire format version for legacy Type `0x0F` key revocation frames (`0x01`, Ed25519-only).
     */
    const val KEY_REVOCATION_VERSION: Byte = 0x01

    /**
     * Wire format version for hybrid Type `0x0F` key revocation frames (`0x02`, Ed25519 + SQIsign Level III).
     *
     * Experimental / non-production until a stable Bouncy Castle release ships SQIsign 3.0 (`129/306/417`).
     */
    const val KEY_REVOCATION_VERSION_V2: Byte = 0x02

    /**
     * Cryptographic parameter version (`0x01`): Ed25519-only revocation signature (`0x0F v1`).
     */
    const val CRYPTO_PARAM_ED25519_ONLY_V1: Byte = 0x01

    /**
     * Cryptographic parameter version (`0x02`): hybrid Ed25519 + SQIsign v2.0 Level III (`97/224`, BC 1.87).
     */
    const val CRYPTO_PARAM_HYBRID_ED25519_SQISIGN_V2_LVL3: Byte = 0x02

    /**
     * Cryptographic parameter version (`0x03`): hybrid Ed25519 + SQIsign v3.0 Level III (`129/306`, NIST Round 3).
     */
    const val CRYPTO_PARAM_HYBRID_ED25519_SQISIGN_V3_LVL3: Byte = 0x03

    /**
     * Revocation flag (`0x01`) requiring peers to establish a fresh QR handshake before resuming communication.
     */
    const val KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE: Byte = 0x01
    /**
     * Revocation flag (`0x02`) scoping the revocation certificate to a specific group ID.
     */
    const val KEY_REVOCATION_FLAG_GROUP_SCOPED: Byte = 0x02

    /**
     * Revocation reason code (`0x01`): device compromise suspected or confirmed.
     */
    const val REVOCATION_REASON_DEVICE_COMPROMISED: Byte = 0x01
    /**
     * Revocation reason code (`0x02`): device or identity key material lost.
     */
    const val REVOCATION_REASON_KEY_LOST: Byte = 0x02
    /**
     * Revocation reason code (`0x03`): duress PIN triggered or coerced unlock.
     */
    const val REVOCATION_REASON_DURESS_COMPROMISE: Byte = 0x03
    /**
     * Revocation reason code (`0x04`): member rejected or evicted from a group.
     */
    const val REVOCATION_REASON_GROUP_MEMBER_REJECTED: Byte = 0x04

    // Type 0x0F v1 fixed body layout:
    // version(1) + flags(1) + reasonCode(1) + revokedEpoch(8) + revokedAtTimestampUtc(8)
    // + groupId(16) + compromisedIdentityHash(32) + offlineMasterPublicKey(32)
    // + offlineMasterSignature(64) + idLen(1) + noteLen(1) = 165 bytes

    /**
     * Fixed header byte size of a Type `0x0F` v1 key revocation body before variable-length strings (`165` bytes).
     */
    const val KEY_REVOCATION_FIXED_HEADER_SIZE = 165

    // Type 0x0F v2 fixed base layout before SQIsign public key and signature:
    // version(1) + flags(1) + reasonCode(1) + cryptoParamVersion(1) + revokedEpoch(8) + newEpoch(8)
    // + revokedAtTimestampUtc(8) + groupId(16) + compromisedIdentityHash(32) + newHybridPkHash(32)
    // + ed25519Pk(32) + ed25519Sig(64) + idLen(1) + noteLen(1) = 206 bytes

    /**
     * Base fixed header size of a Type `0x0F` v2 body excluding the SQIsign public key and signature (`206` bytes).
     */
    const val KEY_REVOCATION_V2_BASE_FIXED_SIZE = 206
    /**
     * Maximum UTF-8 byte length of the revoked identifier field in Type `0x0F` frames (`64` bytes).
     */
    const val KEY_REVOCATION_MAX_ID_BYTES = 64
    /**
     * Maximum UTF-8 byte length of the optional note field in Type `0x0F` frames (`160` bytes).
     */
    const val KEY_REVOCATION_MAX_NOTE_BYTES = 160
    private val KEY_REVOCATION_TRANSCRIPT_DOMAIN =
        "PQCHAT_KEY_REVOCATION_FRAME_V1".toByteArray(Charsets.UTF_8)
    private val KEY_REVOCATION_V2_TRANSCRIPT_DOMAIN =
        "PQCHAT_KEY_REVOCATION_FRAME_V2".toByteArray(Charsets.UTF_8)

    /** Returns the total fixed byte size (excluding `id` and `note`) of a Type `0x0F` v2 payload for [paramSet]. */
    fun keyRevocationV2FixedSize(paramSet: SqiSignParamSet): Int = KEY_REVOCATION_V2_BASE_FIXED_SIZE + paramSet.publicKeySize + paramSet.signatureSize

    /** Returns the maximum UTF-8 note byte length fitting in an 859-byte Type `0x0F` v2 inner payload for [paramSet]. */
    fun keyRevocationV2MaxNoteBytes(paramSet: SqiSignParamSet): Int = minOf(
        KEY_REVOCATION_MAX_NOTE_BYTES,
        INNER_PAYLOAD_SIZE - keyRevocationV2FixedSize(paramSet) - KEY_REVOCATION_MAX_ID_BYTES
    )

    // Micro-Reply 8-byte embedded header: MAGIC_REPLY (2B) + replyToSeqEpoch (2B) + replyToSeqNum (4B)

    /**
     * Magic 16-bit prefix (`0x5250`, ASCII `"RP"`) indicating an embedded micro-reply header.
     */
    const val MAGIC_REPLY: Short = 0x5250
    /**
     * Embedded micro-reply header size in bytes (`8` bytes).
     */
    const val REPLY_HEADER_SIZE = 8

    // Type 0x0E (Ratchet Resync Beacon) constants

    /**
     * Wire format version for Type `0x0E` ratchet resync beacons (`0x01`).
     */
    const val RATCHET_RESYNC_VERSION: Byte = 0x01
    /**
     * Flag (`0x01`) indicating the Type `0x0E` beacon carries a fresh 832-byte hybrid KEM public key.
     */
    const val RESYNC_FLAG_HAS_HYBRID_PK: Byte = 0x01
    /**
     * Fixed header size in bytes of a Type `0x0E` ratchet resync payload (`20` bytes).
     */
    const val RATCHET_RESYNC_HEADER_SIZE = 20 // version(1) + flags(1) + epoch(4) + counterOut(4) + timestampUtc(8) + hybridPkLen(2)

    // Type 0x0D (Sealed Group Invite) constants: zero third-party member metadata in a single 900B frame

    /**
     * Wire format version for Type `0x0D` sealed group invites (`0x01`).
     */
    const val SEALED_GROUP_INVITE_VERSION: Byte = 0x01
    /**
     * Flag (`0x01`) indicating the group chain key is AES-256-GCM sealed inside the Type `0x0D` invite.
     */
    const val SEALED_INVITE_FLAG_ENCRYPTED_KEY: Byte = 0x01
    /**
     * Transport preference flag (`0x01`): Mainline Kademlia DHT only.
     */
    const val SEALED_INVITE_TRANSPORT_MAINLINE: Byte = 0x01
    /**
     * Transport preference flag (`0x02`): libp2p Kademlia DHT only.
     */
    const val SEALED_INVITE_TRANSPORT_LIBP2P: Byte = 0x02
    /**
     * Transport preference flag (`0x03`): dual-stack Mainline + libp2p DHT.
     */
    const val SEALED_INVITE_TRANSPORT_DUAL_STACK: Byte = 0x03
    /**
     * Byte length of the DHT channel salt in a Type `0x0D` sealed group invite (`16` bytes).
     */
    const val SEALED_INVITE_SALT_SIZE = 16
    /**
     * Byte length of the AES-GCM wrapping nonce in a Type `0x0D` sealed group invite (`12` bytes).
     */
    const val SEALED_INVITE_NONCE_SIZE = 12
    /**
     * Minimum valid byte length of the sealed group key ciphertext plus GCM tag (`48` bytes).
     */
    const val SEALED_INVITE_MIN_SEALED_KEY_SIZE = 48
    /**
     * Maximum permitted byte length of the sealed group key ciphertext plus GCM tag (`160` bytes).
     */
    const val SEALED_INVITE_MAX_SEALED_KEY_SIZE = 160
    /**
     * Maximum UTF-8 byte length of the group name inside a Type `0x0D` invite (`64` bytes).
     */
    const val SEALED_INVITE_MAX_GROUP_NAME_BYTES = 64
    /**
     * Maximum UTF-8 byte length of the optional DHT bootstrap hint inside a Type `0x0D` invite (`256` bytes).
     */
    const val SEALED_INVITE_MAX_DHT_HINT_BYTES = 256
    /**
     * Fixed header size in bytes of a Type `0x0D` sealed group invite before variable fields (`95` bytes).
     */
    const val SEALED_INVITE_FIXED_HEADER_SIZE = 95 // 1+1+16+4+16+16+4+16+1+2+1+12+2+1+2

    /**
     * Type `0x0C` subtype (`0x01`) for Deflate/uncompressed Markdown micro-documents.
     */
    const val MICRO_DOC_SUBTYPE_MARKDOWN: Byte = 0x01
    /**
     * Type `0x0C` subtype (`0x02`) for base-3329 packed Trusted Contact Introducer cards.
     */
    const val MICRO_DOC_SUBTYPE_INTRODUCER: Byte = 0x02
    /**
     * Micro-document compression algorithm ID (`0x00`): uncompressed raw UTF-8 stream.
     */
    const val MICRO_DOC_COMPRESSION_NONE: Byte = 0x00
    /**
     * Micro-document compression algorithm ID (`0x01`): raw zlib Deflate stream.
     */
    const val MICRO_DOC_COMPRESSION_DEFLATE: Byte = 0x01
    /**
     * Introducer compression algorithm ID (`0x02`): lossless base-3329 ML-KEM-512 coefficient packing.
     */
    const val MICRO_DOC_COMPRESSION_MLKEM512_BASE3329: Byte = 0x02
    /**
     * Hard Zip-bomb protection cap on decompressed Type `0x0C` Markdown micro-documents (`8192` bytes).
     */
    const val MICRO_DOC_MAX_DECOMPRESSED_BYTES = 8192
    /**
     * Fixed header size in bytes for Type `0x0C` Markdown micro-documents (`10` bytes).
     */
    const val MICRO_DOC_MARKDOWN_HEADER_SIZE = 10 // subType(1) + alg(1) + uncompressedLen(2) + encodedLen(2) + ttl(4)
    /**
     * Maximum encoded payload bytes available for a single-frame Type `0x0C` Markdown document (`849` bytes).
     */
    const val MICRO_DOC_MAX_ENCODED_BYTES = INNER_PAYLOAD_SIZE - MICRO_DOC_MARKDOWN_HEADER_SIZE // 849
    /**
     * Maximum UTF-8 byte length of a Type `0x0C` micro-document title (`128` bytes).
     */
    const val MICRO_DOC_MAX_TITLE_BYTES = 128

    // ML-KEM-512 public key = 768 bytes encoding 512 coefficients in [0, 3328] + 32B rho.
    // Packing all 512 mod-3329 coefficients in radix 3329 requires ceil(512 * log2(3329) / 8) = 749 bytes lossless.

    /**
     * ML-KEM prime modulus `q` (`3329`) used for radix packing of introducer public keys.
     */
    const val MICRO_DOC_INTRODUCER_MLKEM_Q = 3329
    /**
     * Number of 12-bit polynomial coefficients in an ML-KEM-512 public key (`512`).
     */
    const val MICRO_DOC_INTRODUCER_MLKEM_COEFFS = 512
    /**
     * Byte size of the raw polynomial `t` vector in an ML-KEM-512 public key (`768` bytes).
     */
    const val MICRO_DOC_INTRODUCER_RAW_T_SIZE = 768
    /**
     * Byte size of the lossless base-3329 packed polynomial `t` vector (`749` bytes).
     */
    const val MICRO_DOC_INTRODUCER_PACKED_T_SIZE = 749
    /**
     * High-entropy tail size in bytes appended after `t` (`32` B rho + `32` B X25519 pk + `32` B `Seed_init` = `96` bytes).
     */
    const val MICRO_DOC_INTRODUCER_TAIL_SIZE = 96 // 32B rho + 32B X25519 pk + 32B Seed_init
    /**
     * Unpacked raw introducer QR payload size in bytes (`864` bytes).
     */
    const val MICRO_DOC_INTRODUCER_RAW_QR_SIZE = MICRO_DOC_INTRODUCER_RAW_T_SIZE + MICRO_DOC_INTRODUCER_TAIL_SIZE // 864
    /**
     * Base-3329 packed introducer QR payload size in bytes (`845` bytes).
     */
    const val MICRO_DOC_INTRODUCER_PACKED_QR_SIZE = MICRO_DOC_INTRODUCER_PACKED_T_SIZE + MICRO_DOC_INTRODUCER_TAIL_SIZE // 845
    /**
     * Fixed header size in bytes for Type `0x0C` contact introducer frames (`3` bytes).
     */
    const val MICRO_DOC_INTRODUCER_HEADER_SIZE = 3 // subType(1) + alg(1) + nameLen(1)
    /**
     * Maximum UTF-8 byte length of the introduced contact display name (`11` bytes).
     */
    const val MICRO_DOC_INTRODUCER_MAX_NAME_BYTES = INNER_PAYLOAD_SIZE - MICRO_DOC_INTRODUCER_HEADER_SIZE - MICRO_DOC_INTRODUCER_PACKED_QR_SIZE // 11

    /**
     * Type `0x06` group control subtype (`0x01`): group invitation with member roster.
     */
    const val GROUP_SUBTYPE_INVITE: Byte = 0x01
    /**
     * Type `0x06` group control subtype (`0x02`): sender chain key rotation for a new group epoch.
     */
    const val GROUP_SUBTYPE_REKEY: Byte = 0x02
    /**
     * Type `0x06` group control subtype (`0x03`): voluntary member departure notification.
     */
    const val GROUP_SUBTYPE_LEAVE: Byte = 0x03
    /**
     * Type `0x06` group control subtype (`0x04`): bundle distributing peer group chain keys.
     */
    const val GROUP_SUBTYPE_KEY_BUNDLE: Byte = 0x04
    /**
     * Number of outbound group messages between automatic sender-key rotations (`50`).
     */
    const val GROUP_REKEY_MESSAGE_INTERVAL = 50

    /**
     * Type `0x0A` poll subtype (`0x01`): create a new group poll.
     */
    const val POLL_SUBTYPE_CREATE: Byte = 0x01
    /**
     * Type `0x0A` poll subtype (`0x02`): cast or update a vote bitmask on an existing poll.
     */
    const val POLL_SUBTYPE_VOTE: Byte = 0x02
    /**
     * Type `0x0A` poll subtype (`0x03`): close an active poll to further votes.
     */
    const val POLL_SUBTYPE_CLOSE: Byte = 0x03

    /**
     * Poll creation flag (`0x01`) permitting voters to select multiple options simultaneously.
     */
    const val POLL_FLAG_MULTI_CHOICE: Byte = 0x01
    /**
     * Maximum UTF-8 byte length of a poll question string (`200` bytes).
     */
    const val POLL_MAX_QUESTION_SIZE = 200
    /**
     * Maximum number of answer options allowed in a single poll (`8`).
     */
    const val POLL_MAX_OPTIONS = 8
    /**
     * Minimum number of answer options required to create a poll (`2`).
     */
    const val POLL_MIN_OPTIONS = 2
    /**
     * Maximum UTF-8 byte length of each poll option label (`64` bytes).
     */
    const val POLL_MAX_OPTION_SIZE = 64

    /**
     * Type `0x0B` Safety Canary trigger reason (`0x01`): dead-man inactivity timer expired.
     */
    const val CANARY_REASON_DEAD_MAN_TIMEOUT: Byte = 0x01
    /**
     * Type `0x0B` Safety Canary trigger reason (`0x02`): duress PIN entered at lock screen.
     */
    const val CANARY_REASON_DURESS_PIN: Byte = 0x02
    /**
     * Type `0x0B` Safety Canary trigger reason (`0x03`): manual user SOS trigger.
     */
    const val CANARY_REASON_MANUAL_SOS: Byte = 0x03
    /**
     * Maximum UTF-8 byte length of the emergency note in a Type `0x0B` Safety Canary frame (`300` bytes).
     */
    const val CANARY_MAX_NOTE_SIZE = 300

    /**
     * Maximum UTF-8 byte length of an emoji reaction string in Type `0x07` frames (`64` bytes).
     */
    const val T7_MAX_EMOJI_SIZE = 64
    private const val DIRECT_REACTION_SENDER_TARGET = Int.MIN_VALUE
    /**
     * Maximum UTF-8 byte length of the note string in Type `0x08` location pin frames (`829` bytes).
     */
    const val T8_MAX_NOTE_SIZE = 829 // 859 - 30 (lat:8, lon:8, alt:8, acc:4, len:2)

    // Type 0x09 limits: VoiceClipId (8 B) + SegIdx (1 B) + TotSeg (1 B) + DurMs (2 B) + Mode (1 B) + TTL (4 B) + DataLen (2 B) = 19 B header

    /**
     * Fixed header size in bytes of a Type `0x09` micro-voice note payload (`19` bytes).
     */
    const val T9_HEADER_SIZE = 19
    /**
     * Maximum compressed voice data bytes per Type `0x09` frame without a reply header (`840` bytes).
     */
    const val T9_MAX_VOICE_SIZE = INNER_PAYLOAD_SIZE - T9_HEADER_SIZE // 859 - 19 = 840
    /**
     * Maximum compressed voice data bytes per Type `0x09` frame when an 8-byte reply header is present (`832` bytes).
     */
    const val T9_MAX_VOICE_SIZE_WITH_REPLY = T9_MAX_VOICE_SIZE - REPLY_HEADER_SIZE // 832

    // Type 0x01 limits: Hybrid ct (800 B: 768 B ML-KEM + 32 B X25519) + Salt (24 B) + Tag (32 B) = 856 <= 859

    /**
     * Hybrid KEM ciphertext size in Type `0x01` handshake finalize frames (`800` bytes).
     */
    const val T1_CIPHERTEXT_SIZE = HybridKemEngine.HYBRID_CIPHERTEXT_SIZE // 800
    /**
     * Salt parameter size in Type `0x01` handshake finalize frames (`24` bytes).
     */
    const val T1_SALT_SIZE = 24
    /**
     * Key-confirmation MAC tag size in Type `0x01` handshake finalize frames (`32` bytes).
     */
    const val T1_CONFIRMATION_TAG_SIZE = 32
    /**
     * Random trailing padding size in Type `0x01` handshake finalize frames (`3` bytes).
     */
    const val T1_PADDING_SIZE = 3 // 859 - 856

    // Type 0x02 limits

    /**
     * Maximum UTF-8 byte length of a Type `0x02` text message without reply or ephemeral headers (`857` bytes).
     */
    const val T2_MAX_TEXT_SIZE = 857 // 859 - 2
    /**
     * Maximum UTF-8 byte length of a Type `0x02` text message when an 8-byte reply header is present (`849` bytes).
     */
    const val T2_MAX_TEXT_WITH_REPLY_SIZE = T2_MAX_TEXT_SIZE - REPLY_HEADER_SIZE // 849

    private const val MAGIC_SQISIGN_V1 = 0x5051535149533031L // PQSQIS01
    private const val MAGIC_SQISIGN_V2 = 0x5051535149533032L // PQSQIS02
    private const val T2_SQISIGN_SIZE = Long.SIZE_BYTES + SqiSignEngine.PUBLIC_KEY_SIZE + SqiSignEngine.SIGNATURE_SIZE

    /** Maximum UTF-8 bytes in a text frame with the selected metadata and signature. */
    fun maxTextBytes(hasReply: Boolean, hasTtl: Boolean, signed: Boolean): Int {
        val base = if (hasReply) T2_MAX_TEXT_WITH_REPLY_SIZE else T2_MAX_TEXT_SIZE
        val ttlBytes = if (hasTtl) EPHEMERAL_HEADER_SIZE else 0
        val signatureBytes = if (signed) T2_SQISIGN_SIZE else 0
        return base - ttlBytes - signatureBytes
    }

    // Type 0x03 limits: Combined pk (832 B: 800 B ML-KEM + 32 B X25519) + RekeyEpoch (4 B) = 836 <= 859

    /**
     * Hybrid KEM public key size in Type `0x03` rekey offer frames (`832` bytes).
     */
    const val T3_PUBLIC_KEY_SIZE = HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE // 832
    /**
     * Random trailing padding size in Type `0x03` rekey offer frames (`23` bytes).
     */
    const val T3_PADDING_SIZE = 23 // 859 - 836

    // Type 0x04 limits: Hybrid ct (800 B) + RekeyEpoch (4 B) + optional ConfirmBlock (40 B) = 844 <= 859

    /**
     * Hybrid KEM ciphertext size in Type `0x04` rekey response frames (`800` bytes).
     */
    const val T4_CIPHERTEXT_SIZE = HybridKemEngine.HYBRID_CIPHERTEXT_SIZE // 800

    /**
     * Magic 64-bit tag (`"PQC_RKC1"`) marking a transcript-bound key-confirmation block on Type `0x04`.
     */
    const val MAGIC_REKEY_CONFIRM_V1: Long = 0x5051435F524B4331L

    /**
     * Length of the HKDF-SHA512 key-confirmation tag carried inside Type `0x04` frames (`32` bytes).
     */
    const val T4_CONFIRM_TAG_SIZE = 32

    /**
     * Total size of the optional confirmation block (`MAGIC_REKEY_CONFIRM_V1` + 32-byte tag = `40` bytes).
     */
    const val T4_CONFIRM_BLOCK_SIZE = Long.SIZE_BYTES + T4_CONFIRM_TAG_SIZE

    /**
     * Random trailing padding size in legacy Type `0x04` rekey response frames without confirmation (`55` bytes).
     */
    const val T4_PADDING_SIZE = 55 // 859 - 804

    // Type 0x05 limits

    /**
     * Transfer identifier size in bytes for Type `0x05` chunked transfers (`16` bytes).
     */
    const val T5_TRANSFER_ID_SIZE = 16
    /**
     * Maximum payload data bytes per Type `0x05` chunk frame without an ephemeral header (`837` bytes).
     */
    const val T5_MAX_CHUNK_SIZE = 837 // 859 - 22

    /**
     * 8-byte magic marker (`0x5051435F4550484DL`, `"PQC_EPHM"`) denoting an embedded ephemeral TTL suffix.
     */
    const val MAGIC_EPHEMERAL: Long = 0x5051435F4550484DL // "PQC_EPHM"
    /**
     * Size in bytes of the embedded ephemeral TTL trailer (`8` B magic + `4` B TTL seconds = `12` bytes).
     */
    const val EPHEMERAL_HEADER_SIZE = 12 // 8 bytes magic + 4 bytes TTL seconds
    /**
     * Timestamp quantization quantum in milliseconds (`1000` ms = `1` second).
     */
    const val TIMESTAMP_QUANTUM_MS = 1_000L
    /**
     * Default symmetric timestamp obfuscation jitter half-range in seconds (`2` seconds).
     */
    const val DEFAULT_TIMESTAMP_JITTER_SECONDS = 2L

    /**
     * Quantizes [timestampUTC] to full seconds (removing sub-second clock-skew fingerprints)
     * and applies symmetric random jitter in `[-maxJitterSeconds, +maxJitterSeconds]` seconds (default ±2s).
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

    /**
     * Typed union of decoded inner payloads carried inside an authenticated 900-byte frame.
     */
    sealed class DecodedPayload {
        /**
         * Decoded Type `0x01` handshake finalization payload sent by the initiator.
         */
        data class HandshakeFinalize(
            /**
             * 800-byte hybrid KEM ciphertext (`768` B ML-KEM-512 + `32` B X25519 ephemeral public key).
             */
            val hybridCiphertext: ByteArray,
            /**
             * 24-byte salt mixed into the initial ratchet HKDF derivation.
             */
            val saltParameter: ByteArray,
            /**
             * 32-byte key-confirmation tag binding the handshake transcript.
             */
            val confirmationTag: ByteArray = ByteArray(T1_CONFIRMATION_TAG_SIZE)
        ) : DecodedPayload() {
            // Backward-compatible alias
            /**
             * Backward-compatible alias for [hybridCiphertext].
             */
            val mlKemCiphertext: ByteArray get() = hybridCiphertext

            /**
             * Compares two [HandshakeFinalize] payloads by byte-array content equality.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is HandshakeFinalize) return false
                return hybridCiphertext.contentEquals(other.hybridCiphertext) &&
                        saltParameter.contentEquals(other.saltParameter) &&
                        confirmationTag.contentEquals(other.confirmationTag)
            }
            /**
             * Computes a content-based hash code across all byte-array fields.
             */
            override fun hashCode(): Int {
                var result = hybridCiphertext.contentHashCode()
                result = 31 * result + saltParameter.contentHashCode()
                result = 31 * result + confirmationTag.contentHashCode()
                return result
            }
        }

        /**
         * Decoded Type `0x02` UTF-8 text message payload with optional reply and ephemeral TTL metadata.
         */
        data class TextMessage(
            /**
             * Decoded UTF-8 message body text.
             */
            val text: String,
            /**
             * Ephemeral burn-after-reading lifetime in seconds (`0` if persistent).
             */
            val ephemeralTtlSeconds: Long = 0L,
            /**
             * Referenced message ratchet epoch when this message is a micro-reply, or `null`.
             */
            val replyToSeqEpoch: Int? = null,
            /**
             * Referenced message sequence number when this message is a micro-reply, or `null`.
             */
            val replyToSeqNum: Int? = null,
            /** Public key of a valid SQIsign signature. The repository separately checks the contact binding. */
            val sqiSignPublicKey: ByteArray? = null
        ) : DecodedPayload()

        /**
         * Decoded Type `0x03` periodic post-quantum hybrid KEM rekey offer.
         */
        data class RekeyOffer(
            /**
             * Monotonically increasing rekey epoch identifier.
             */
            val rekeyEpoch: Long,
            /**
             * 832-byte hybrid KEM public key (`800` B ML-KEM-512 + `32` B X25519).
             */
            val hybridPublicKey: ByteArray
        ) : DecodedPayload() {
            // Backward-compatible alias
            /**
             * Backward-compatible alias for [hybridPublicKey].
             */
            val mlKemPublicKey: ByteArray get() = hybridPublicKey

            /**
             * Compares two [RekeyOffer] instances by [rekeyEpoch] and [hybridPublicKey] content equality.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RekeyOffer) return false
                return rekeyEpoch == other.rekeyEpoch &&
                        hybridPublicKey.contentEquals(other.hybridPublicKey)
            }
            /**
             * Computes a content-based hash code from [rekeyEpoch] and [hybridPublicKey].
             */
            override fun hashCode(): Int =
                31 * rekeyEpoch.hashCode() + hybridPublicKey.contentHashCode()
        }

        /**
         * Decoded Type `0x04` periodic post-quantum hybrid KEM rekey response.
         */
        data class RekeyResponse(
            /**
             * Rekey epoch identifier matching the acknowledged [RekeyOffer].
             */
            val rekeyEpoch: Long,
            /**
             * 800-byte hybrid KEM ciphertext encapsulated against the peer's offered public key.
             */
            val hybridCiphertext: ByteArray,
            /**
             * Optional 32-byte HKDF-SHA512 key-confirmation tag bound to `(epoch, pkNew, ctNew)`.
             */
            val keyConfirmationTag: ByteArray? = null
        ) : DecodedPayload() {
            // Backward-compatible alias
            /**
             * Backward-compatible alias for [hybridCiphertext].
             */
            val mlKemCiphertext: ByteArray get() = hybridCiphertext

            /**
             * Compares two [RekeyResponse] instances by [rekeyEpoch], [hybridCiphertext], and [keyConfirmationTag].
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RekeyResponse) return false
                val tagsEqual = if (keyConfirmationTag == null && other.keyConfirmationTag == null) {
                    true
                } else if (keyConfirmationTag != null && other.keyConfirmationTag != null) {
                    keyConfirmationTag.contentEquals(other.keyConfirmationTag)
                } else {
                    false
                }
                return rekeyEpoch == other.rekeyEpoch &&
                    hybridCiphertext.contentEquals(other.hybridCiphertext) &&
                    tagsEqual
            }

            /**
             * Computes a content-based hash code from [rekeyEpoch], [hybridCiphertext], and [keyConfirmationTag].
             */
            override fun hashCode(): Int {
                var result = 31 * rekeyEpoch.hashCode() + hybridCiphertext.contentHashCode()
                result = 31 * result + (keyConfirmationTag?.contentHashCode() ?: 0)
                return result
            }
        }

        /**
         * Decoded Type `0x05` chunked binary transfer fragment.
         */
        data class ChunkData(
            /**
             * 16-byte unique identifier for the multi-chunk transfer.
             */
            val transferId: ByteArray,
            /**
             * 0-based index of this chunk within the transfer.
             */
            val chunkIndex: Int,
            /**
             * Total number of chunks expected for the complete transfer.
             */
            val totalChunks: Int,
            /**
             * Raw slice bytes belonging to this chunk.
             */
            val data: ByteArray,
            /**
             * Ephemeral burn-after-reading lifetime in seconds (`0` if persistent).
             */
            val ephemeralTtlSeconds: Long = 0L
        ) : DecodedPayload() {
            /**
             * Compares two [ChunkData] payloads by metadata and byte-array content equality.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is ChunkData) return false
                return transferId.contentEquals(other.transferId) &&
                        chunkIndex == other.chunkIndex &&
                        totalChunks == other.totalChunks &&
                        data.contentEquals(other.data) &&
                        ephemeralTtlSeconds == other.ephemeralTtlSeconds
            }
            /**
             * Computes a content-based hash code across all chunk fields.
             */
            override fun hashCode(): Int {
                var result = transferId.contentHashCode()
                result = 31 * result + chunkIndex
                result = 31 * result + totalChunks
                result = 31 * result + data.contentHashCode()
                result = 31 * result + ephemeralTtlSeconds.hashCode()
                return result
            }
        }

        /**
         * Compact member descriptor embedded inside a group invite or control frame.
         */
        data class GroupMemberSummary(
            /**
             * 16-byte unique member identifier within the group.
             */
            val memberId: ByteArray,
            /**
             * Display name of the group member.
             */
            val memberName: String
        ) {
            /**
             * Compares two [GroupMemberSummary] instances by [memberId] bytes and [memberName].
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupMemberSummary) return false
                return memberId.contentEquals(other.memberId) && memberName == other.memberName
            }
            /**
             * Computes a content-based hash code from [memberId] and [memberName].
             */
            override fun hashCode(): Int = 31 * memberId.contentHashCode() + memberName.hashCode()
        }

        /**
         * Per-member group ratchet chain state distributed in a [GROUP_SUBTYPE_KEY_BUNDLE] frame.
         */
        data class GroupMemberKey(
            /**
             * 16-byte member identifier owning this sender chain key.
             */
            val memberId: ByteArray,
            /**
             * Current ratchet message counter associated with [chainKey].
             */
            val counter: Long,
            /**
             * 64-byte group sender chain key for the member.
             */
            val chainKey: ByteArray
        ) {
            /**
             * Compares two [GroupMemberKey] instances by [memberId], [counter], and [chainKey] content equality.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupMemberKey) return false
                return memberId.contentEquals(other.memberId) &&
                        counter == other.counter &&
                        chainKey.contentEquals(other.chainKey)
            }

            /**
             * Computes a content-based hash code across [memberId], [counter], and [chainKey].
             */
            override fun hashCode(): Int {
                var result = memberId.contentHashCode()
                result = 31 * result + counter.hashCode()
                result = 31 * result + chainKey.contentHashCode()
                return result
            }
        }

        /**
         * Decoded Type `0x06` group control plane payload (invite, rekey, leave, or key bundle).
         */
        data class GroupControl(
            /**
             * Group control subtype constant (`GROUP_SUBTYPE_*`).
             */
            val controlSubType: Byte,
            /**
             * 16-byte unique group identifier.
             */
            val groupId: ByteArray,
            /**
             * Group cryptographic epoch associated with this control event.
             */
            val groupEpoch: Long,
            /**
             * 16-byte member identifier of the sender issuing this control frame.
             */
            val senderMemberId: ByteArray,
            /**
             * 64-byte sender group chain key for the announced epoch.
             */
            val senderGroupChainKey: ByteArray,
            /**
             * Starting or current ratchet counter for [senderGroupChainKey].
             */
            val currentCounter: Long,
            /**
             * Human-readable group title.
             */
            val groupName: String,
            /**
             * Member roster summaries included in invite/roster control frames.
             */
            val members: List<GroupMemberSummary> = emptyList(),
            /**
             * Peer member chain keys included when [controlSubType] is [GROUP_SUBTYPE_KEY_BUNDLE].
             */
            val memberKeys: List<GroupMemberKey> = emptyList()
        ) : DecodedPayload() {
            /**
             * Compares two [GroupControl] payloads by all scalar, byte-array, and list fields.
             */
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
            /**
             * Computes a content-based hash code across all [GroupControl] fields.
             */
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

        /**
         * Decoded Type `0x07` emoji reaction targeting a specific message epoch and sequence number.
         */
        data class Reaction(
            /**
             * Encoded target epoch (high bit indicates whether the reaction target was authored by the sender).
             */
            val targetSeqEpoch: Int,
            /**
             * Sequence number of the target message within the target epoch.
             */
            val targetSeqNum: Int,
            /**
             * UTF-8 emoji string for the reaction (or empty string to clear a reaction).
             */
            val emoji: String
        ) : DecodedPayload() {
            /**
             * Whether the target message in a 1-on-1 chat was originally authored by the reaction sender.
             */
            val directTargetAuthoredBySender: Boolean
                get() = targetSeqEpoch and DIRECT_REACTION_SENDER_TARGET != 0

            /**
             * Unmasked non-negative target epoch for 1-on-1 message lookup.
             */
            val directTargetSeqEpoch: Int
                get() = targetSeqEpoch and Int.MAX_VALUE
        }

        /**
         * Decoded Type `0x08` encrypted location pin payload.
         */
        data class LocationPin(
            /**
             * WGS-84 latitude in decimal degrees.
             */
            val latitude: Double,
            /**
             * WGS-84 longitude in decimal degrees.
             */
            val longitude: Double,
            /**
             * Altitude in meters above sea level.
             */
            val altitude: Double,
            /**
             * Horizontal accuracy radius in meters.
             */
            val accuracy: Float,
            /**
             * Optional UTF-8 caption or address note attached to the pin.
             */
            val note: String,
            /**
             * Ephemeral burn-after-reading lifetime in seconds (`0` if persistent).
             */
            val ephemeralTtlSeconds: Long = 0L
        ) : DecodedPayload()

        /**
         * Decoded Type `0x09` segmented micro-voice note payload.
         */
        data class VoiceNote(
            /**
             * 64-bit identifier grouping segments of the same voice clip.
             */
            val voiceClipId: Long,
            /**
             * 0-based index of this segment (`0..2`).
             */
            val segmentIndex: Int,
            /**
             * Total number of segments comprising the voice clip (`1..3`).
             */
            val totalSegments: Int,
            /**
             * Audio duration of this segment in milliseconds.
             */
            val durationMs: Int,
            /**
             * Voice codec mode byte identifier.
             */
            val codecMode: Byte,
            /**
             * Compressed voice bitstream bytes for this segment.
             */
            val voiceData: ByteArray,
            /**
             * Ephemeral burn-after-reading lifetime in seconds (`0` if persistent).
             */
            val ephemeralTtlSeconds: Long = 0L,
            /**
             * Referenced message ratchet epoch when replying to a message, or `null`.
             */
            val replyToSeqEpoch: Int? = null,
            /**
             * Referenced message sequence number when replying to a message, or `null`.
             */
            val replyToSeqNum: Int? = null
        ) : DecodedPayload() {
            /**
             * Alias for [voiceData].
             */
            val voiceBytes: ByteArray get() = voiceData
            /**
             * Compares two [VoiceNote] payloads by metadata and [voiceData] content equality.
             */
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
            /**
             * Computes a content-based hash code across all [VoiceNote] fields.
             */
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

        /**
         * Decoded Type `0x0A` ([POLL_SUBTYPE_CREATE]) payload creating a new group poll.
         */
        data class GroupPollCreate(
            /**
             * 16-byte poll UUID.
             */
            val pollId: ByteArray, // 16 bytes UUID
            /**
             * UTC epoch millisecond timestamp when the poll expires (`0` if no expiration).
             */
            val expirationTimestamp: Long,
            /**
             * Poll option bitflags (e.g., [POLL_FLAG_MULTI_CHOICE]).
             */
            val flags: Byte,
            /**
             * Poll question prompt text.
             */
            val question: String,
            /**
             * Ordered list of answer option strings (`2..8` options).
             */
            val options: List<String>
        ) : DecodedPayload() {
            /**
             * Poll control subtype constant ([POLL_SUBTYPE_CREATE]).
             */
            val pollSubType: Byte get() = POLL_SUBTYPE_CREATE
            /**
             * Whether multiple options may be selected in a single vote.
             */
            val isMultiChoice: Boolean get() = (flags.toInt() and POLL_FLAG_MULTI_CHOICE.toInt()) != 0

            /**
             * Compares two [GroupPollCreate] payloads by poll UUID, flags, question, and options.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollCreate) return false
                return pollId.contentEquals(other.pollId) &&
                        expirationTimestamp == other.expirationTimestamp &&
                        flags == other.flags &&
                        question == other.question &&
                        options == other.options
            }

            /**
             * Computes a content-based hash code across all poll creation fields.
             */
            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + expirationTimestamp.hashCode()
                result = 31 * result + flags.toInt()
                result = 31 * result + question.hashCode()
                result = 31 * result + options.hashCode()
                return result
            }
        }

        /**
         * Decoded Type `0x0A` ([POLL_SUBTYPE_VOTE]) payload casting a vote on a group poll.
         */
        data class GroupPollVote(
            /**
             * 16-byte poll UUID being voted on.
             */
            val pollId: ByteArray, // 16 bytes UUID
            /**
             * 8-bit unsigned bitmask (`0..255`) indicating selected option indices `0..7`.
             */
            val selectedOptionsBitmask: Int, // 1 byte unsigned 0..255
            /**
             * UTC epoch millisecond timestamp when the vote was cast.
             */
            val voteTimestamp: Long
        ) : DecodedPayload() {
            /**
             * Poll control subtype constant ([POLL_SUBTYPE_VOTE]).
             */
            val pollSubType: Byte get() = POLL_SUBTYPE_VOTE

            /**
             * Returns `true` if option [index] (`0..7`) is selected in [selectedOptionsBitmask].
             */
            fun isOptionSelected(index: Int): Boolean {
                if (index !in 0..7) return false
                return (selectedOptionsBitmask and (1 shl index)) != 0
            }

            /**
             * Compares two [GroupPollVote] payloads by [pollId], [selectedOptionsBitmask], and [voteTimestamp].
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollVote) return false
                return pollId.contentEquals(other.pollId) &&
                        selectedOptionsBitmask == other.selectedOptionsBitmask &&
                        voteTimestamp == other.voteTimestamp
            }

            /**
             * Computes a content-based hash code across all poll vote fields.
             */
            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + selectedOptionsBitmask
                result = 31 * result + voteTimestamp.hashCode()
                return result
            }
        }

        /**
         * Decoded Type `0x0A` ([POLL_SUBTYPE_CLOSE]) payload closing an existing group poll.
         */
        data class GroupPollClose(
            /**
             * 16-byte poll UUID being closed.
             */
            val pollId: ByteArray, // 16 bytes UUID
            /**
             * UTC epoch millisecond timestamp when the poll was closed.
             */
            val closedTimestamp: Long
        ) : DecodedPayload() {
            /**
             * Poll control subtype constant ([POLL_SUBTYPE_CLOSE]).
             */
            val pollSubType: Byte get() = POLL_SUBTYPE_CLOSE

            /**
             * Compares two [GroupPollClose] payloads by [pollId] and [closedTimestamp].
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is GroupPollClose) return false
                return pollId.contentEquals(other.pollId) &&
                        closedTimestamp == other.closedTimestamp
            }

            /**
             * Computes a content-based hash code from [pollId] and [closedTimestamp].
             */
            override fun hashCode(): Int {
                var result = pollId.contentHashCode()
                result = 31 * result + closedTimestamp.hashCode()
                return result
            }
        }

        /**
         * Decoded Type `0x0B` Safety Canary emergency/duress alert payload.
         */
        data class SafetyCanary(
            /**
             * Trigger reason code (`CANARY_REASON_*`).
             */
            val triggerReason: Byte,
            /**
             * 16-byte unique UUID identifying this canary alert event.
             */
            val canaryId: ByteArray, // 16 bytes UUID
            /**
             * UTC epoch millisecond timestamp when the canary alert was triggered.
             */
            val triggerTimestamp: Long,
            /**
             * Last known WGS-84 latitude (`0.0` if unavailable).
             */
            val latitude: Double,
            /**
             * Last known WGS-84 longitude (`0.0` if unavailable).
             */
            val longitude: Double,
            /**
             * Optional short emergency message included in the alert.
             */
            val note: String
        ) : DecodedPayload() {
            /**
             * Compares two [SafetyCanary] payloads by all fields and [canaryId] byte content.
             */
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

            /**
             * Computes a content-based hash code across all [SafetyCanary] fields.
             */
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

        /**
         * Decoded Type `0x0C` ([MICRO_DOC_SUBTYPE_MARKDOWN]) compressed Markdown micro-document payload.
         */
        data class CompressedMicroDoc(
            /**
             * Document title string.
             */
            val title: String,
            /**
             * Decompressed UTF-8 Markdown document body.
             */
            val markdownBody: String,
            /**
             * Ephemeral burn-after-reading lifetime in seconds (`0` if persistent).
             */
            val ephemeralTtlSeconds: Long = 0L,
            /**
             * Compression algorithm identifier used on the wire (`MICRO_DOC_COMPRESSION_*`).
             */
            val compressionAlg: Byte = MICRO_DOC_COMPRESSION_DEFLATE
        ) : DecodedPayload()

        /**
         * Decoded Type `0x0C` ([MICRO_DOC_SUBTYPE_INTRODUCER]) Trusted Contact Introducer card payload.
         */
        data class ContactIntroducer(
            /**
             * Display name of the introduced contact.
             */
            val introducedName: String,
            /**
             * Unpacked 864-byte handshake QR payload (`800` B ML-KEM-512 pk + `32` B X25519 pk + `32` B `Seed_init`).
             */
            val qrPayload: ByteArray
        ) : DecodedPayload() {
            /**
             * Compares two [ContactIntroducer] payloads by [introducedName] and [qrPayload] byte content.
             */
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is ContactIntroducer) return false
                return introducedName == other.introducedName && qrPayload.contentEquals(other.qrPayload)
            }

            /**
             * Computes a content-based hash code from [introducedName] and [qrPayload].
             */
            override fun hashCode(): Int = 31 * introducedName.hashCode() + qrPayload.contentHashCode()
        }

        /**
         * Single-frame zero-metadata group invitation (`0x0D`): delivers an AES-256-GCM sealed group
         * key and DHT channel parameters strictly for [recipientMemberId] without disclosing any
         * other group member list or public keys.
         */
        data class SealedGroupInvite(
            /**
             * Wire format version (`SEALED_GROUP_INVITE_VERSION`).
             */
            val version: Byte,
            /**
             * Invite bitflags (e.g., [SEALED_INVITE_FLAG_ENCRYPTED_KEY]).
             */
            val flags: Byte,
            /**
             * 16-byte unique group identifier.
             */
            val groupId: ByteArray,
            /**
             * Group cryptographic epoch for this invitation.
             */
            val groupEpoch: Long,
            /**
             * 16-byte member identifier of the inviting peer.
             */
            val inviterMemberId: ByteArray,
            /**
             * 16-byte member identifier assigned to the invited recipient.
             */
            val recipientMemberId: ByteArray,
            /**
             * Starting group chain counter associated with the sealed group key.
             */
            val currentCounter: Long,
            /**
             * 16-byte DHT channel salt used for group slot derivation.
             */
            val dhtChannelSalt: ByteArray,
            /**
             * Target DHT replication factor `k` (`1..64`) for group records.
             */
            val dhtReplicationK: Int,
            /**
             * Requested DHT storage TTL in hours (`1..720`).
             */
            val dhtTtlHours: Int,
            /**
             * Preferred DHT transport bitmask (`SEALED_INVITE_TRANSPORT_*`).
             */
            val dhtTransportFlags: Byte,
            /**
             * 12-byte AES-GCM nonce used to seal [sealedGroupKey].
             */
            val sealedKeyNonce: ByteArray,
            /**
             * AES-256-GCM ciphertext plus 16-byte tag wrapping the inviter's group chain key.
             */
            val sealedGroupKey: ByteArray,
            /**
             * Human-readable group name.
             */
            val groupName: String,
            /**
             * Optional multiaddress/bootstrap hint string for peer discovery.
             */
            val dhtBootstrapHint: String = ""
        ) : DecodedPayload() {
            /**
             * Compares two [SealedGroupInvite] instances across all scalar, byte-array, and string fields.
             */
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

            /**
             * Computes a content-based hash code across all [SealedGroupInvite] fields.
             */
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
            /**
             * Wire format version ([RATCHET_RESYNC_VERSION]).
             */
            val version: Byte = RATCHET_RESYNC_VERSION,
            /**
             * Resync beacon bitflags (e.g., [RESYNC_FLAG_HAS_HYBRID_PK]).
             */
            val flags: Byte,
            /**
             * Sender's active ratchet epoch at the time of resync.
             */
            val resyncEpoch: Long,
            /**
             * Sender's current outbound chain counter.
             */
            val senderCounterOut: Int,
            /**
             * UTC epoch millisecond timestamp when the resync beacon was generated.
             */
            val resyncTimestampUtc: Long,
            /**
             * Optional 832-byte hybrid KEM public key to initiate an immediate rekey, or `null`.
             */
            val hybridPublicKey: ByteArray? = null
        ) : DecodedPayload() {
            /**
             * Compares two [RatchetResync] payloads across all fields and optional [hybridPublicKey] bytes.
             */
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

            /**
             * Computes a content-based hash code across all [RatchetResync] fields.
             */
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
            /**
             * Wire format version ([KEY_REVOCATION_VERSION]).
             */
            val version: Byte,
            /**
             * Revocation bitflags (`KEY_REVOCATION_FLAG_*`).
             */
            val flags: Byte,
            /**
             * Standardized revocation reason code (`REVOCATION_REASON_*`).
             */
            val reasonCode: Byte,
            /**
             * Highest epoch invalidated by this revocation certificate.
             */
            val revokedEpoch: Long,
            /**
             * UTC epoch millisecond timestamp when the revocation was issued.
             */
            val revokedAtTimestampUtc: Long,
            /**
             * 16-byte target group UUID if group-scoped, or 16 zero bytes for global identity revocation.
             */
            val groupId: ByteArray,
            /**
             * 32-byte SHA-256 hash of the compromised identity material being revoked.
             */
            val compromisedIdentityHash: ByteArray,
            /**
             * 32-byte Ed25519 public key of the Offline Master Key signing this certificate.
             */
            val offlineMasterPublicKey: ByteArray,
            /**
             * 64-byte Ed25519 signature over the canonical revocation transcript.
             */
            val offlineMasterSignature: ByteArray,
            /**
             * Human-readable identifier string for the revoked key or device.
             */
            val revokedIdentifier: String,
            /**
             * Optional explanatory note accompanying the revocation.
             */
            val note: String,
            /**
             * Cryptographic parameter version (`CRYPTO_PARAM_*`).
             */
            val cryptoParamVersion: Byte = CRYPTO_PARAM_ED25519_ONLY_V1,
            /**
             * Replacement epoch committed by a `0x0F v2` revocation (`0` for legacy v1 frames).
             */
            val newEpoch: Long = 0L,
            /**
             * 32-byte SHA-256 hash of the replacement 832-byte hybrid public key delivered separately (empty for v1).
             */
            val newHybridPkHash: ByteArray = ByteArray(0),
            /**
             * SQIsign Level III recovery public key bytes (`97 B` for v2.0, `129 B` for v3.0, empty for v1).
             */
            val sqiSignRecoveryPublicKey: ByteArray = ByteArray(0),
            /**
             * Detached SQIsign Level III signature bytes (`224 B` for v2.0, `306 B` for v3.0, empty for v1).
             */
            val sqiSignRecoverySignature: ByteArray = ByteArray(0)
        ) : DecodedPayload() {
            /**
             * Whether peers must complete a fresh QR handshake before accepting new sessions.
             */
            val requiresQrRehandshake: Boolean
                get() = (flags.toInt() and KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE.toInt()) != 0

            /**
             * Whether this revocation is scoped to the group identified by [groupId].
             */
            val isGroupScoped: Boolean
                get() = (flags.toInt() and KEY_REVOCATION_FLAG_GROUP_SCOPED.toInt()) != 0

            /**
             * Compares two [KeyRevocation] certificates across all scalar, byte-array, and string fields.
             */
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
                if (cryptoParamVersion != other.cryptoParamVersion) return false
                if (newEpoch != other.newEpoch) return false
                if (!newHybridPkHash.contentEquals(other.newHybridPkHash)) return false
                if (!sqiSignRecoveryPublicKey.contentEquals(other.sqiSignRecoveryPublicKey)) return false
                if (!sqiSignRecoverySignature.contentEquals(other.sqiSignRecoverySignature)) return false
                return true
            }

            /**
             * Computes a content-based hash code across all [KeyRevocation] fields.
             */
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
                result = 31 * result + cryptoParamVersion.toInt()
                result = 31 * result + newEpoch.hashCode()
                result = 31 * result + newHybridPkHash.contentHashCode()
                result = 31 * result + sqiSignRecoveryPublicKey.contentHashCode()
                result = 31 * result + sqiSignRecoverySignature.contentHashCode()
                return result
            }
        }
    }

    /**
     * Decoded 13-byte inner frame header combined with its typed [DecodedPayload].
     */
    data class FrameMessage(
        /**
         * Single-byte message type identifier (`TYPE_*`).
         */
        val msgType: Byte,
        /**
         * Unsigned 16-bit sender ratchet sequence number (`0..65535`).
         */
        val seqNum: Int,
        /**
         * Unsigned 16-bit cumulative acknowledgment sequence number (`0..65535`).
         */
        val ackNum: Int,
        /**
         * Frame timestamp in UTC epoch milliseconds (possibly quantized/jittered).
         */
        val timestampUTC: Long,
        /**
         * Decoded typed payload corresponding to [msgType].
         */
        val payload: DecodedPayload
    ) {
        /**
         * Snake-case alias for [ackNum].
         */
        val last_received_seq: Int get() = ackNum
        /**
         * Camel-case alias for [ackNum].
         */
        val lastReceivedSeq: Int get() = ackNum
    }

    // ==========================================
    // ENCODING / PACKING
    // ==========================================

    /**
     * Encodes a Type `0x01` ([TYPE_HANDSHAKE_FINALIZE]) frame into an 872-byte padded AEAD plaintext.
     */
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

    /**
     * Encodes a Type `0x02` ([TYPE_TEXT_MESSAGE]) UTF-8 text frame with optional micro-reply and ephemeral TTL headers.
     */
    fun encodeTextMessage(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        obfuscateTimestamp: Boolean = false,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null,
        signatureKeyPair: ByteArray? = null,
        signatureAad: ByteArray? = null
    ): ByteArray {
        require((signatureKeyPair == null) == (signatureAad == null))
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
        val maxText = maxTextBytes(hasReply, ephemeralTtlSeconds > 0, signatureKeyPair != null)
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

        val signatureStart = if (signatureKeyPair != null) {
            buffer.putLong(MAGIC_SQISIGN_V1)
            buffer.put(SqiSignEngine.publicKey(signatureKeyPair))
            buffer.position().also { buffer.position(it + SqiSignEngine.SIGNATURE_SIZE) }
        } else null
        buffer.put(CryptoUtils.secureRandomBytes(buffer.remaining()))

        val plaintext = packPlaintext(TYPE_TEXT_MESSAGE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
        textBytes.fill(0)
        buffer.array().fill(0)
        if (signatureStart == null || signatureKeyPair == null || signatureAad == null) return plaintext

        val end = CIPHERTEXT_SIZE - INNER_PAYLOAD_SIZE + signatureStart
        try {
            val transcript = sqiSignTranscript(plaintext, end, signatureAad)
            try {
                SqiSignEngine.sign(signatureKeyPair, transcript).copyInto(plaintext, end)
            } finally {
                transcript.fill(0)
            }
            return plaintext
        } catch (error: Exception) {
            plaintext.fill(0)
            throw error
        }
    }

    private fun sqiSignTranscript(plaintext: ByteArray, end: Int, aad: ByteArray): ByteArray {
        val prefix = plaintext.copyOf(end)
        return try {
            Bencode.encode(listOf("PQChat/direct-text/SQIsign/v1", aad, prefix))
        } finally {
            prefix.fill(0)
        }
    }

    private fun readTextSignature(buffer: ByteBuffer, plaintext: ByteArray, aad: ByteArray): ByteArray? {
        if (buffer.remaining() < Long.SIZE_BYTES) return null
        val mark = buffer.position()
        val magic = buffer.long
        val (paramSet, minRequired) = when (magic) {
            MAGIC_SQISIGN_V1 -> {
                SqiSignParamSet.V2_0_LVL3 to (T2_SQISIGN_SIZE - Long.SIZE_BYTES)
            }

            MAGIC_SQISIGN_V2 -> {
                require(buffer.remaining() >= 1) { "Truncated SQIsign v2 extension header" }
                val versionByte = buffer.get()
                val resolved = SqiSignParamSet.fromWireId(versionByte)
                    ?: throw IllegalArgumentException("Unsupported SQIsign parameter version: 0x%02X".format(versionByte))
                resolved to (resolved.publicKeySize + resolved.signatureSize)
            }

            else -> {
                buffer.position(mark)
                return null
            }
        }
        require(buffer.remaining() >= minRequired) { "Truncated SQIsign extension" }
        val publicKey = ByteArray(paramSet.publicKeySize)
        buffer.get(publicKey)
        val end = buffer.position()
        val signature = ByteArray(paramSet.signatureSize)
        buffer.get(signature)
        val transcript = sqiSignTranscript(plaintext, end, aad)
        try {
            require(SqiSignEngine.verify(paramSet, publicKey, transcript, signature)) { "Invalid SQIsign signature" }
        } finally {
            transcript.fill(0)
        }
        return publicKey
    }

    /**
     * Encodes a Type `0x03` ([TYPE_REKEY_OFFER]) frame carrying an 832-byte hybrid KEM public key for [rekeyEpoch].
     */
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

    /**
     * Encodes a Type `0x04` ([TYPE_REKEY_RESPONSE]) frame carrying an 800-byte hybrid KEM ciphertext
     * for [rekeyEpoch] and an optional 32-byte transcript-bound [keyConfirmationTag].
     */
    fun encodeRekeyResponse(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        rekeyEpoch: Long,
        hybridCiphertext: ByteArray,
        obfuscateTimestamp: Boolean = false,
        keyConfirmationTag: ByteArray? = null
    ): ByteArray {
        require(hybridCiphertext.size == T4_CIPHERTEXT_SIZE)

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.putInt(rekeyEpoch.toInt())
        buffer.put(hybridCiphertext)
        if (keyConfirmationTag != null) {
            require(keyConfirmationTag.size == T4_CONFIRM_TAG_SIZE) {
                "Invalid rekey confirmation tag size: ${keyConfirmationTag.size}, expected $T4_CONFIRM_TAG_SIZE"
            }
            buffer.putLong(MAGIC_REKEY_CONFIRM_V1)
            buffer.put(keyConfirmationTag)
            buffer.put(CryptoUtils.secureRandomBytes(T4_PADDING_SIZE - T4_CONFIRM_BLOCK_SIZE))
        } else {
            buffer.put(CryptoUtils.secureRandomBytes(T4_PADDING_SIZE))
        }

        return packPlaintext(TYPE_REKEY_RESPONSE, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
    }

    /**
     * Encodes a Type `0x05` ([TYPE_CHUNK_DATA]) fragment frame for multi-chunk attachment transfer.
     */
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

    /**
     * Encodes a Type `0x06` ([TYPE_GROUP_CONTROL]) frame with the specified [controlSubType] and member summaries.
     */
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

    /**
     * Encodes a Type `0x06` ([GROUP_SUBTYPE_REKEY]) frame announcing a new sender group chain key and epoch.
     */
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

    /**
     * Encodes a Type `0x06` ([GROUP_SUBTYPE_LEAVE]) frame signaling [senderMemberId]'s departure from [groupId].
     */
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

    /**
     * Encodes a Type `0x06` ([GROUP_SUBTYPE_KEY_BUNDLE]) frame distributing up to 9 [memberKeys].
     */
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

    /**
     * Encodes a Type `0x07` ([TYPE_REACTION]) emoji reaction frame targeting [targetSeqEpoch] and [targetSeqNum].
     */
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

    /**
     * Encodes a Type `0x08` ([TYPE_LOCATION_PIN]) coordinate and note frame with optional ephemeral TTL.
     */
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

    /**
     * Encodes a Type `0x09` ([TYPE_VOICE_NOTE]) voice segment frame with optional micro-reply and ephemeral TTL metadata.
     */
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

    /**
     * Encodes a Type `0x0A` ([POLL_SUBTYPE_CREATE]) frame creating a decentralized group poll.
     */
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

    /**
     * Encodes a Type `0x0A` ([POLL_SUBTYPE_VOTE]) frame recording [selectedOptionsBitmask] for [pollId].
     */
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

    /**
     * Encodes a Type `0x0B` ([TYPE_SAFETY_CANARY]) emergency alert frame for covert dispatch in Poisson slots.
     */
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
     * Builds the canonical domain-separated transcript signed by BOTH Ed25519 and SQIsign Level III
     * inside a Type `0x0F` v2 (`KEY_REVOCATION_VERSION_V2`) frame.
     */
    fun buildKeyRevocationV2Transcript(
        version: Byte,
        flags: Byte,
        reasonCode: Byte,
        cryptoParamVersion: Byte,
        revokedEpoch: Long,
        newEpoch: Long,
        revokedAtTimestampUtc: Long,
        groupId: ByteArray,
        compromisedIdentityHash: ByteArray,
        newHybridPkHash: ByteArray,
        offlineMasterPublicKey: ByteArray,
        sqiSignRecoveryPublicKey: ByteArray,
        idBytes: ByteArray,
        noteBytes: ByteArray
    ): ByteArray {
        val totalLen = KEY_REVOCATION_V2_TRANSCRIPT_DOMAIN.size +
            1 + 1 + 1 + 1 + 8 + 8 + 8 + 16 + 32 + 32 + 32 +
            sqiSignRecoveryPublicKey.size + 1 + idBytes.size + 1 + noteBytes.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(KEY_REVOCATION_V2_TRANSCRIPT_DOMAIN)
        buf.put(version)
        buf.put(flags)
        buf.put(reasonCode)
        buf.put(cryptoParamVersion)
        buf.putLong(revokedEpoch)
        buf.putLong(newEpoch)
        buf.putLong(revokedAtTimestampUtc)
        buf.put(groupId)
        buf.put(compromisedIdentityHash)
        buf.put(newHybridPkHash)
        buf.put(offlineMasterPublicKey)
        buf.put(sqiSignRecoveryPublicKey)
        buf.put(idBytes.size.toByte())
        buf.put(idBytes)
        buf.put(noteBytes.size.toByte())
        buf.put(noteBytes)
        return buf.array()
    }

    /**
     * Verifies the embedded signature(s) in a decoded Type `0x0F` payload.
     *
     * - For `version == 0x01`: verifies the Ed25519 Offline Master Key signature.
     * - For `version == 0x02`: requires **BOTH** the Ed25519 signature AND the SQIsign Level III
     *   signature (matching `cryptoParamVersion`) to verify. Fails closed if the parameter set
     *   is unavailable in the runtime Bouncy Castle library.
     */
    fun verifyKeyRevocationSignature(payload: DecodedPayload.KeyRevocation): Boolean {
        if (payload.groupId.size != 16) return false
        if (payload.compromisedIdentityHash.size != 32) return false
        if (payload.offlineMasterPublicKey.size != Ed25519Engine.PUBLIC_KEY_SIZE) return false
        if (payload.offlineMasterSignature.size != Ed25519Engine.SIGNATURE_SIZE) return false
        return when (payload.version) {
            KEY_REVOCATION_VERSION -> {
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
                Ed25519Engine.verify(
                    payload.offlineMasterPublicKey,
                    transcript,
                    payload.offlineMasterSignature
                )
            }

            KEY_REVOCATION_VERSION_V2 -> {
                val paramSet = SqiSignParamSet.fromWireId(payload.cryptoParamVersion) ?: return false
                if (payload.newHybridPkHash.size != 32) return false
                if (payload.sqiSignRecoveryPublicKey.size != paramSet.publicKeySize) return false
                if (payload.sqiSignRecoverySignature.size != paramSet.signatureSize) return false
                val idBytes = payload.revokedIdentifier.toByteArray(Charsets.UTF_8)
                val noteBytes = payload.note.toByteArray(Charsets.UTF_8)
                if (idBytes.size !in 1..KEY_REVOCATION_MAX_ID_BYTES) return false
                if (noteBytes.size > keyRevocationV2MaxNoteBytes(paramSet)) return false
                if (keyRevocationV2FixedSize(paramSet) + idBytes.size + noteBytes.size > INNER_PAYLOAD_SIZE) return false
                val transcript = buildKeyRevocationV2Transcript(
                    version = payload.version,
                    flags = payload.flags,
                    reasonCode = payload.reasonCode,
                    cryptoParamVersion = payload.cryptoParamVersion,
                    revokedEpoch = payload.revokedEpoch,
                    newEpoch = payload.newEpoch,
                    revokedAtTimestampUtc = payload.revokedAtTimestampUtc,
                    groupId = payload.groupId,
                    compromisedIdentityHash = payload.compromisedIdentityHash,
                    newHybridPkHash = payload.newHybridPkHash,
                    offlineMasterPublicKey = payload.offlineMasterPublicKey,
                    sqiSignRecoveryPublicKey = payload.sqiSignRecoveryPublicKey,
                    idBytes = idBytes,
                    noteBytes = noteBytes
                )
                val edValid = Ed25519Engine.verify(
                    payload.offlineMasterPublicKey,
                    transcript,
                    payload.offlineMasterSignature
                )
                if (!edValid) return false
                SqiSignEngine.verify(
                    paramSet = paramSet,
                    publicKey = payload.sqiSignRecoveryPublicKey,
                    message = transcript,
                    signature = payload.sqiSignRecoverySignature
                )
            }

            else -> false
        }
    }

    /**
     * Encodes and signs a legacy Type `0x0F` v1 (`Ed25519`-only) configuration frame into an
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

    /**
     * Encodes and dual-signs an experimental Type `0x0F` v2 (`Ed25519 + SQIsign Level III`)
     * revocation frame into an 872-byte padded plaintext block (exact 900-byte AEAD frame).
     *
     * Strictly rejects oversized fields instead of silently truncating them. Fails closed if
     * [paramSet] is unsupported by the runtime Bouncy Castle library.
     *
     * Note: SQIsign is an experimental NIST Round 3 candidate; this format is **not** activated
     * as production on Bouncy Castle 1.87 (which implements SQIsign v2.0 rather than v3.0).
     */
    fun encodeKeyRevocationV2(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        flags: Byte = KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
        reasonCode: Byte = REVOCATION_REASON_DEVICE_COMPROMISED,
        paramSet: SqiSignParamSet = SqiSignEngine.activeParamSet,
        revokedEpoch: Long,
        newEpoch: Long,
        revokedAtTimestampUtc: Long = timestampUTC,
        groupId: ByteArray = ByteArray(16),
        compromisedIdentityHash: ByteArray,
        newHybridPkHash: ByteArray = ByteArray(32),
        offlineMasterPrivateSeed: ByteArray,
        sqiSignRecoveryKeyPair: ByteArray,
        revokedIdentifier: String,
        note: String = "",
        obfuscateTimestamp: Boolean = true
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes, got ${groupId.size}" }
        require(compromisedIdentityHash.size == 32) {
            "compromisedIdentityHash must be 32 bytes, got ${compromisedIdentityHash.size}"
        }
        require(newHybridPkHash.size == 32) {
            "newHybridPkHash must be 32 bytes, got ${newHybridPkHash.size}"
        }
        require(offlineMasterPrivateSeed.size == Ed25519Engine.SEED_SIZE) {
            "offlineMasterPrivateSeed must be ${Ed25519Engine.SEED_SIZE} bytes"
        }
        require(revokedEpoch >= 0L) { "revokedEpoch must be non-negative" }
        require(newEpoch == 0L || newEpoch > revokedEpoch) {
            "newEpoch ($newEpoch) must be 0 or strictly greater than revokedEpoch ($revokedEpoch)"
        }

        val idBytes = revokedIdentifier.toByteArray(Charsets.UTF_8)
        val noteBytes = note.toByteArray(Charsets.UTF_8)
        require(idBytes.size in 1..KEY_REVOCATION_MAX_ID_BYTES) {
            "revokedIdentifier UTF-8 length ${idBytes.size} out of range 1..$KEY_REVOCATION_MAX_ID_BYTES"
        }
        val maxNote = keyRevocationV2MaxNoteBytes(paramSet)
        require(noteBytes.size <= maxNote) {
            "note UTF-8 length ${noteBytes.size} exceeds max $maxNote bytes for ${paramSet.specVersion}"
        }
        val totalRequired = keyRevocationV2FixedSize(paramSet) + idBytes.size + noteBytes.size
        require(totalRequired <= INNER_PAYLOAD_SIZE) {
            "Type 0x0F v2 payload ($totalRequired B) exceeds $INNER_PAYLOAD_SIZE bytes"
        }

        val offlineMasterKp = Ed25519Engine.generateKeyPairFromSeed(offlineMasterPrivateSeed)
        val sqiPk = SqiSignEngine.publicKey(paramSet, sqiSignRecoveryKeyPair)
        return try {
            val transcript = buildKeyRevocationV2Transcript(
                version = KEY_REVOCATION_VERSION_V2,
                flags = flags,
                reasonCode = reasonCode,
                cryptoParamVersion = paramSet.wireId,
                revokedEpoch = revokedEpoch,
                newEpoch = newEpoch,
                revokedAtTimestampUtc = revokedAtTimestampUtc,
                groupId = groupId,
                compromisedIdentityHash = compromisedIdentityHash,
                newHybridPkHash = newHybridPkHash,
                offlineMasterPublicKey = offlineMasterKp.publicKey,
                sqiSignRecoveryPublicKey = sqiPk,
                idBytes = idBytes,
                noteBytes = noteBytes
            )
            val edSignature = Ed25519Engine.sign(offlineMasterKp.seed, transcript)
            val sqiSignature = SqiSignEngine.sign(paramSet, sqiSignRecoveryKeyPair, transcript)
            encodeKeyRevocationV2WithRawSignatures(
                seqNum = seqNum,
                ackNum = ackNum,
                timestampUTC = timestampUTC,
                flags = flags,
                reasonCode = reasonCode,
                paramSet = paramSet,
                revokedEpoch = revokedEpoch,
                newEpoch = newEpoch,
                revokedAtTimestampUtc = revokedAtTimestampUtc,
                groupId = groupId,
                compromisedIdentityHash = compromisedIdentityHash,
                newHybridPkHash = newHybridPkHash,
                offlineMasterPublicKey = offlineMasterKp.publicKey,
                offlineMasterSignature = edSignature,
                sqiSignRecoveryPublicKey = sqiPk,
                sqiSignRecoverySignature = sqiSignature,
                idBytes = idBytes,
                noteBytes = noteBytes,
                obfuscateTimestamp = obfuscateTimestamp
            )
        } finally {
            offlineMasterKp.seed.fill(0)
        }
    }

    /**
     * Serializes a Type `0x0F` v2 frame from precomputed field bytes without invoking SQIsign signing.
     * Used strictly by boundary-size and fail-closed verification tests (e.g., validating `0x03` v3.0
     * `129/306`-byte wire layout on Bouncy Castle 1.87).
     */
    internal fun encodeKeyRevocationV2WithRawSignatures(
        seqNum: Int,
        ackNum: Int,
        timestampUTC: Long,
        flags: Byte,
        reasonCode: Byte,
        paramSet: SqiSignParamSet,
        revokedEpoch: Long,
        newEpoch: Long,
        revokedAtTimestampUtc: Long,
        groupId: ByteArray,
        compromisedIdentityHash: ByteArray,
        newHybridPkHash: ByteArray,
        offlineMasterPublicKey: ByteArray,
        offlineMasterSignature: ByteArray,
        sqiSignRecoveryPublicKey: ByteArray,
        sqiSignRecoverySignature: ByteArray,
        idBytes: ByteArray,
        noteBytes: ByteArray,
        obfuscateTimestamp: Boolean = true
    ): ByteArray {
        require(groupId.size == 16) { "groupId must be 16 bytes" }
        require(compromisedIdentityHash.size == 32) { "compromisedIdentityHash must be 32 bytes" }
        require(newHybridPkHash.size == 32) { "newHybridPkHash must be 32 bytes" }
        require(offlineMasterPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE) { "Invalid Ed25519 public key size" }
        require(offlineMasterSignature.size == Ed25519Engine.SIGNATURE_SIZE) { "Invalid Ed25519 signature size" }
        require(sqiSignRecoveryPublicKey.size == paramSet.publicKeySize) {
            "Invalid ${paramSet.specVersion} public key size: ${sqiSignRecoveryPublicKey.size}"
        }
        require(sqiSignRecoverySignature.size == paramSet.signatureSize) {
            "Invalid ${paramSet.specVersion} signature size: ${sqiSignRecoverySignature.size}"
        }
        require(idBytes.size in 1..KEY_REVOCATION_MAX_ID_BYTES) {
            "revokedIdentifier UTF-8 length ${idBytes.size} out of range 1..$KEY_REVOCATION_MAX_ID_BYTES"
        }
        val maxNote = keyRevocationV2MaxNoteBytes(paramSet)
        require(noteBytes.size <= maxNote) {
            "note UTF-8 length ${noteBytes.size} exceeds max $maxNote bytes for ${paramSet.specVersion}"
        }
        val totalRequired = keyRevocationV2FixedSize(paramSet) + idBytes.size + noteBytes.size
        require(totalRequired <= INNER_PAYLOAD_SIZE) {
            "Type 0x0F v2 payload ($totalRequired B) exceeds $INNER_PAYLOAD_SIZE bytes"
        }

        val buffer = ByteBuffer.allocate(INNER_PAYLOAD_SIZE).order(ByteOrder.BIG_ENDIAN)
        buffer.put(KEY_REVOCATION_VERSION_V2)
        buffer.put(flags)
        buffer.put(reasonCode)
        buffer.put(paramSet.wireId)
        buffer.putLong(revokedEpoch)
        buffer.putLong(newEpoch)
        buffer.putLong(revokedAtTimestampUtc)
        buffer.put(groupId)
        buffer.put(compromisedIdentityHash)
        buffer.put(newHybridPkHash)
        buffer.put(offlineMasterPublicKey)
        buffer.put(offlineMasterSignature)
        buffer.put(sqiSignRecoveryPublicKey)
        buffer.put(sqiSignRecoverySignature)
        buffer.put(idBytes.size.toByte())
        buffer.put(noteBytes.size.toByte())
        buffer.put(idBytes)
        buffer.put(noteBytes)

        val paddingNeeded = INNER_PAYLOAD_SIZE - buffer.position()
        if (paddingNeeded > 0) {
            buffer.put(CryptoUtils.secureRandomBytes(paddingNeeded))
        }
        return packPlaintext(TYPE_KEY_REVOCATION, seqNum, ackNum, timestampUTC, buffer.array(), obfuscateTimestamp)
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

    /**
     * Builds 1-on-1 AEAD Additional Authenticated Data (AAD) by concatenating [target] and UTF-8 [direction].
     */
    fun buildAad(target: ByteArray, direction: String): ByteArray {
        val dirBytes = direction.toByteArray(Charsets.UTF_8)
        val aad = ByteArray(target.size + dirBytes.size)
        System.arraycopy(target, 0, aad, 0, target.size)
        System.arraycopy(dirBytes, 0, aad, target.size, dirBytes.size)
        return aad
    }

    /**
     * Encrypts an 872-byte [plaintext] block under [key] and [aad] into an exact 900-byte wire frame.
     */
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

    /**
     * Encrypts an 872-byte [plaintext] block using AAD derived from [target] and [direction].
     */
    fun packAeadFrame(
        key: ByteArray,
        plaintext: ByteArray,
        target: ByteArray,
        direction: String
    ): ByteArray {
        val aad = buildAad(target, direction)
        return packAeadFrame(key, plaintext, aad)
    }

    /**
     * Decrypts and authenticates a 900-byte [frame] under [key] and [aad], returning its decoded [FrameMessage].
     */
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
                        replyToSeqNum = replyToSeqNum,
                        sqiSignPublicKey = readTextSignature(buffer, plaintext, aad)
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
                    val confirmTag = if (buffer.remaining() >= T4_CONFIRM_BLOCK_SIZE) {
                        val mark = buffer.position()
                        val magic = buffer.long
                        if (magic == MAGIC_REKEY_CONFIRM_V1) {
                            ByteArray(T4_CONFIRM_TAG_SIZE).also { buffer.get(it) }
                        } else {
                            buffer.position(mark)
                            null
                        }
                    } else {
                        null
                    }
                    DecodedPayload.RekeyResponse(epoch, ct, confirmTag)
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
                    require(buffer.remaining() >= 1) {
                        "Truncated Type 0x0F key revocation payload: ${buffer.remaining()} bytes"
                    }
                    when (val version = buffer.get()) {
                        KEY_REVOCATION_VERSION -> {
                            require(buffer.remaining() >= KEY_REVOCATION_FIXED_HEADER_SIZE - 1) {
                                "Truncated Type 0x0F v1 key revocation header: ${buffer.remaining()} bytes"
                            }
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

                        KEY_REVOCATION_VERSION_V2 -> {
                            require(buffer.remaining() >= 3) {
                                "Truncated Type 0x0F v2 key revocation prefix: ${buffer.remaining()} bytes"
                            }
                            val flags = buffer.get()
                            val reasonCode = buffer.get()
                            val cryptoParamVersion = buffer.get()
                            val paramSet = SqiSignParamSet.fromWireId(cryptoParamVersion)
                                ?: throw IllegalArgumentException(
                                    "Unsupported Type 0x0F v2 cryptoParamVersion: 0x%02X".format(cryptoParamVersion)
                                )
                            val remainingFixed = keyRevocationV2FixedSize(paramSet) - 4
                            require(buffer.remaining() >= remainingFixed) {
                                "Truncated Type 0x0F v2 key revocation header: ${buffer.remaining()} bytes, need $remainingFixed"
                            }
                            val revokedEpoch = buffer.long
                            val newEpoch = buffer.long
                            val revokedAtTs = buffer.long
                            val groupId = ByteArray(16).also { buffer.get(it) }
                            val compromisedIdentityHash = ByteArray(32).also { buffer.get(it) }
                            val newHybridPkHash = ByteArray(32).also { buffer.get(it) }
                            val offlineMasterPublicKey = ByteArray(Ed25519Engine.PUBLIC_KEY_SIZE).also { buffer.get(it) }
                            val offlineMasterSignature = ByteArray(Ed25519Engine.SIGNATURE_SIZE).also { buffer.get(it) }
                            val sqiSignRecoveryPublicKey = ByteArray(paramSet.publicKeySize).also { buffer.get(it) }
                            val sqiSignRecoverySignature = ByteArray(paramSet.signatureSize).also { buffer.get(it) }
                            val idLen = buffer.get().toInt() and 0xFF
                            val noteLen = buffer.get().toInt() and 0xFF
                            val maxNote = keyRevocationV2MaxNoteBytes(paramSet)
                            require(idLen in 1..KEY_REVOCATION_MAX_ID_BYTES) {
                                "Invalid Type 0x0F v2 revokedIdentifier length: $idLen"
                            }
                            require(noteLen <= maxNote) {
                                "Invalid Type 0x0F v2 note length: $noteLen (max $maxNote for ${paramSet.specVersion})"
                            }
                            require(buffer.remaining() >= idLen + noteLen) {
                                "Truncated Type 0x0F v2 variable body: idLen=$idLen noteLen=$noteLen remaining=${buffer.remaining()}"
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
                                note = String(noteBytes, Charsets.UTF_8),
                                cryptoParamVersion = cryptoParamVersion,
                                newEpoch = newEpoch,
                                newHybridPkHash = newHybridPkHash,
                                sqiSignRecoveryPublicKey = sqiSignRecoveryPublicKey,
                                sqiSignRecoverySignature = sqiSignRecoverySignature
                            )
                        }

                        else -> throw IllegalArgumentException("Unsupported Type 0x0F key revocation version: 0x%02X".format(version))
                    }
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

    /**
     * Decrypts and decodes a 900-byte [frame] using AAD derived from [target] and [direction].
     */
    fun unpackAeadFrame(
        key: ByteArray,
        frame: ByteArray,
        target: ByteArray,
        direction: String
    ): FrameMessage {
        val aad = buildAad(target, direction)
        return unpackAeadFrame(key, frame, aad)
    }

    /**
     * Decrypts a 900-byte [frame] authenticated with [originalTarget] and re-encrypts the exact
     * 872-byte plaintext with a fresh IV under [newTarget] and [direction].
     */
    fun repackAeadFrameForTarget(
        key: ByteArray,
        frame: ByteArray,
        originalTarget: ByteArray,
        newTarget: ByteArray,
        direction: String
    ): ByteArray {
        require(frame.size == MAX_FRAME_PAYLOAD_BYTES) {
            "Invalid frame size: ${frame.size}, expected $MAX_FRAME_PAYLOAD_BYTES"
        }
        val iv = frame.copyOfRange(0, IV_SIZE)
        val tag = frame.copyOfRange(IV_SIZE, IV_SIZE + TAG_SIZE)
        val ciphertext = frame.copyOfRange(IV_SIZE + TAG_SIZE, MAX_FRAME_PAYLOAD_BYTES)
        val plaintext = AesGcmEngine.decrypt(key, iv, tag, ciphertext, buildAad(originalTarget, direction))
        return try {
            packAeadFrame(key = key, plaintext = plaintext, target = newTarget, direction = direction)
        } finally {
            plaintext.fill(0)
        }
    }

    /**
     * Builds group AEAD Additional Authenticated Data (AAD) by concatenating `target || groupId || senderMemberId`.
     */
    fun buildGroupAad(target: ByteArray, groupId: ByteArray, senderMemberId: ByteArray): ByteArray {
        val aad = ByteArray(target.size + groupId.size + senderMemberId.size)
        System.arraycopy(target, 0, aad, 0, target.size)
        System.arraycopy(groupId, 0, aad, target.size, groupId.size)
        System.arraycopy(senderMemberId, 0, aad, target.size + groupId.size, senderMemberId.size)
        return aad
    }

    /**
     * Encrypts an 872-byte group [plaintext] into an exact 900-byte frame bound to [target], [groupId], and [senderMemberId].
     */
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

    /**
     * Decrypts and decodes a 900-byte group [frame] bound to [target], [groupId], and [senderMemberId].
     */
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
