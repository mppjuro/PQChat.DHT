package org.pqchat.dht.data.db

import androidx.room.*
import javax.crypto.AEADBadTagException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

/**
 * Persisted 1-on-1 conversation peer storing encrypted display metadata, hybrid ratchet chain keys,
 * sliding-window replay state, SAS verification status, and optional resynchronization root keys.
 */
@Entity(tableName = "contacts")
data class ContactEntity(
    /** Unique contact identifier (typically hex-encoded peer public key hash or loopback constant). */
    @PrimaryKey
    val id: String,
    /** Encrypted contact display name bound to `contacts.name`. */
    val name: EncryptedText,
    /** Encrypted 64-byte outbound ratchet chain key bound to `contacts.chainKeyOut`. */
    val chainKeyOut: EncryptedBlob, // 64 bytes
    /** Encrypted 64-byte inbound ratchet chain key bound to `contacts.chainKeyIn`. */
    val chainKeyIn: EncryptedBlob,  // 64 bytes
    /** Monotonic counter for the next outbound ratchet message slot. */
    val counterOut: Int,
    /** Highest contiguous inbound ratchet counter processed. */
    val counterIn: Int,
    /** Current hybrid post-quantum rekey epoch number. */
    val rekeyEpoch: Long = 0L,
    /** Base sequence counter for the 1024-bit inbound replay-protection sliding window. */
    val receivedBitmapBase: Int = 0,
    /** 128-byte (1024-bit) bitfield tracking received message sequence numbers relative to `receivedBitmapBase`. */
    val receivedBitmap: ByteArray = ByteArray(128), // 1024-bit sliding window
    /** Epoch millisecond timestamp of the most recent interaction with this contact. */
    val lastActive: Long = System.currentTimeMillis(),
    /** `true` if the local device initiated the 1-on-1 handshake (`Alice`), `false` if responder (`Bob`). */
    val isInitiator: Boolean = true,
    /** Encrypted Short Authentication String bound to `contacts.sas`. */
    val sas: EncryptedText = EncryptedText("", "contacts", id, "sas"),
    /** Encrypted peer cryptographic fingerprint bound to `contacts.fingerprint`. */
    val fingerprint: EncryptedText = EncryptedText("", "contacts", id, "fingerprint"),
    /** Whether the user has confirmed out-of-band SAS verification for this contact. */
    val isVerified: Boolean = false,
    /** Optional encrypted outbound resynchronization root key bound to `contacts.resyncRootKeyOut`. */
    val resyncRootKeyOut: EncryptedBlob? = null,
    /** Optional encrypted inbound resynchronization root key bound to `contacts.resyncRootKeyIn`. */
    val resyncRootKeyIn: EncryptedBlob? = null
) {
    /**
     * Convenience constructor accepting plaintext strings and raw `ByteArray` keys and wrapping them
     * with `MAGIC_ROW_BOUND_V2` table/row/column bindings for `contacts`.
     */
    @Ignore
    constructor(
        id: String,
        name: String,
        chainKeyOut: ByteArray,
        chainKeyIn: ByteArray,
        counterOut: Int,
        counterIn: Int,
        rekeyEpoch: Long = 0L,
        receivedBitmapBase: Int = 0,
        receivedBitmap: ByteArray = ByteArray(128),
        lastActive: Long = System.currentTimeMillis(),
        isInitiator: Boolean = true,
        sas: String = "",
        fingerprint: String = "",
        isVerified: Boolean = false,
        resyncRootKeyOut: ByteArray? = null,
        resyncRootKeyIn: ByteArray? = null
    ) : this(
        id = id,
        name = EncryptedText(name, "contacts", id, "name"),
        chainKeyOut = EncryptedBlob(chainKeyOut, "contacts", id, "chainKeyOut"),
        chainKeyIn = EncryptedBlob(chainKeyIn, "contacts", id, "chainKeyIn"),
        counterOut = counterOut,
        counterIn = counterIn,
        rekeyEpoch = rekeyEpoch,
        receivedBitmapBase = receivedBitmapBase,
        receivedBitmap = receivedBitmap,
        lastActive = lastActive,
        isInitiator = isInitiator,
        sas = EncryptedText(sas, "contacts", id, "sas"),
        fingerprint = EncryptedText(fingerprint, "contacts", id, "fingerprint"),
        isVerified = isVerified,
        resyncRootKeyOut = resyncRootKeyOut?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyOut") },
        resyncRootKeyIn = resyncRootKeyIn?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyIn") }
    )

    /**
     * Convenience constructor accepting pre-wrapped `EncryptedBlob` keys (normalizing unbound or
     * legacy columnless bindings to `contacts` row/column AAD) alongside plaintext metadata.
     */
    @Ignore
    constructor(
        id: String,
        name: String,
        chainKeyOut: EncryptedBlob,
        chainKeyIn: EncryptedBlob,
        counterOut: Int,
        counterIn: Int,
        rekeyEpoch: Long = 0L,
        receivedBitmapBase: Int = 0,
        receivedBitmap: ByteArray = ByteArray(128),
        lastActive: Long = System.currentTimeMillis(),
        isInitiator: Boolean = true,
        sas: String = "",
        fingerprint: String = "",
        isVerified: Boolean = false,
        resyncRootKeyOut: EncryptedBlob? = null,
        resyncRootKeyIn: EncryptedBlob? = null
    ) : this(
        id = id,
        name = EncryptedText(name, "contacts", id, "name"),
        chainKeyOut = if ((chainKeyOut.boundTable == null && chainKeyOut.boundId == null && chainKeyOut.boundColumn == null) ||
            (chainKeyOut.boundTable == "contacts" && chainKeyOut.boundId == id && chainKeyOut.boundColumn == null)
        ) EncryptedBlob(chainKeyOut.raw, "contacts", id, "chainKeyOut") else chainKeyOut,
        chainKeyIn = if ((chainKeyIn.boundTable == null && chainKeyIn.boundId == null && chainKeyIn.boundColumn == null) ||
            (chainKeyIn.boundTable == "contacts" && chainKeyIn.boundId == id && chainKeyIn.boundColumn == null)
        ) EncryptedBlob(chainKeyIn.raw, "contacts", id, "chainKeyIn") else chainKeyIn,
        counterOut = counterOut,
        counterIn = counterIn,
        rekeyEpoch = rekeyEpoch,
        receivedBitmapBase = receivedBitmapBase,
        receivedBitmap = receivedBitmap,
        lastActive = lastActive,
        isInitiator = isInitiator,
        sas = EncryptedText(sas, "contacts", id, "sas"),
        fingerprint = EncryptedText(fingerprint, "contacts", id, "fingerprint"),
        isVerified = isVerified,
        resyncRootKeyOut = resyncRootKeyOut?.let {
            if ((it.boundTable == null && it.boundId == null && it.boundColumn == null) ||
                (it.boundTable == "contacts" && it.boundId == id && it.boundColumn == null)
            ) EncryptedBlob(it.raw, "contacts", id, "resyncRootKeyOut") else it
        },
        resyncRootKeyIn = resyncRootKeyIn?.let {
            if ((it.boundTable == null && it.boundId == null && it.boundColumn == null) ||
                (it.boundTable == "contacts" && it.boundId == id && it.boundColumn == null)
            ) EncryptedBlob(it.raw, "contacts", id, "resyncRootKeyIn") else it
        }
    )

    init {
        validateRowBinding()
    }

    /**
     * Validates `MAGIC_ROW_BOUND_V2` table, row ID, and column bindings on all encrypted fields.
     */
    fun validateRowBinding() {
        chainKeyOut.validateRowBinding("contacts", id, "chainKeyOut", "chainKeyOut")
        chainKeyIn.validateRowBinding("contacts", id, "chainKeyIn", "chainKeyIn")
        name.validateRowBinding("contacts", id, "name", "name")
        sas.validateRowBinding("contacts", id, "sas", "sas")
        fingerprint.validateRowBinding("contacts", id, "fingerprint", "fingerprint")
        resyncRootKeyOut?.validateRowBinding("contacts", id, "resyncRootKeyOut", "resyncRootKeyOut")
        resyncRootKeyIn?.validateRowBinding("contacts", id, "resyncRootKeyIn", "resyncRootKeyIn")
    }

    /** Plaintext contact display name unwrapped from `name`. */
    val rawName: String get() = name.raw
    /** Plaintext Short Authentication String unwrapped from `sas`. */
    val rawSas: String get() = sas.raw
    /** Plaintext peer fingerprint unwrapped from `fingerprint`. */
    val rawFingerprint: String get() = fingerprint.raw
    /** Raw 64-byte outbound chain key unwrapped from `chainKeyOut`. */
    val rawChainKeyOut: ByteArray get() = chainKeyOut.raw
    /** Raw 64-byte inbound chain key unwrapped from `chainKeyIn`. */
    val rawChainKeyIn: ByteArray get() = chainKeyIn.raw
    /** Raw outbound resynchronization root key unwrapped from `resyncRootKeyOut`, or `null`. */
    val rawResyncRootKeyOut: ByteArray? get() = resyncRootKeyOut?.raw
    /** Raw inbound resynchronization root key unwrapped from `resyncRootKeyIn`, or `null`. */
    val rawResyncRootKeyIn: ByteArray? get() = resyncRootKeyIn?.raw

    /**
     * Zeroes all in-memory cryptographic ratchet key buffers held by this contact entity.
     */
    fun zeroSensitiveMemory() {
        chainKeyOut.zeroSensitiveMemory()
        chainKeyIn.zeroSensitiveMemory()
        resyncRootKeyOut?.zeroSensitiveMemory()
        resyncRootKeyIn?.zeroSensitiveMemory()
    }

    /** Ratchet domain-separation label for outbound messages (`"AliceToBob"` or `"BobToAlice"`). */
    val outboundDirection: String
        get() = if (isInitiator) "AliceToBob" else "BobToAlice"

    /** Ratchet domain-separation label for inbound messages (`"AliceToBob"` for loopback, otherwise inverse of `outboundDirection`). */
    val inboundDirection: String
        get() = if (id == "self_notes_loopback") {
            "AliceToBob"
        } else {
            if (isInitiator) "BobToAlice" else "AliceToBob"
        }

    /** Compares all contact fields including `receivedBitmap` byte contents. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ContactEntity) return false
        return id == other.id && name == other.name &&
                chainKeyOut == other.chainKeyOut &&
                chainKeyIn == other.chainKeyIn &&
                counterOut == other.counterOut &&
                counterIn == other.counterIn &&
                rekeyEpoch == other.rekeyEpoch &&
                receivedBitmapBase == other.receivedBitmapBase &&
                receivedBitmap.contentEquals(other.receivedBitmap) &&
                lastActive == other.lastActive &&
                isInitiator == other.isInitiator &&
                sas == other.sas &&
                fingerprint == other.fingerprint &&
                isVerified == other.isVerified &&
                resyncRootKeyOut == other.resyncRootKeyOut &&
                resyncRootKeyIn == other.resyncRootKeyIn
    }

    /** Returns the hash code of `id`. */
    override fun hashCode(): Int = id.hashCode()
}

/**
 * Persisted direct or group chat message with Keystore row- and column-bound encrypted content,
 * DHT delivery/ACK tracking metadata, ephemeral TTL expiration, voice/image/poll payloads, and replies.
 */
@Entity(
    tableName = "messages",
    indices = [
        Index(value = ["contactId", "seqEpoch", "seqNum"]),
        Index(value = ["timestamp"]),
        Index(value = ["expiresAtTimestamp"])
    ]
)
data class MessageEntity(
    /** Auto-generated SQLite primary key. */
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    /** Conversation identifier (1-on-1 contact ID or group ID). */
    val contactId: String,
    /** `true` if sent by the local user, `false` if received from a peer. */
    val isOutgoing: Boolean,
    /** Rekey epoch index under which this message was encrypted. */
    val seqEpoch: Int = 0,
    /** Per-epoch ratchet sequence number. */
    val seqNum: Int,
    /** Piggybacked acknowledgment sequence number carried in the message header. */
    val ackNum: Int = 0,
    /** UTC epoch millisecond timestamp associated with this message. */
    val timestamp: Long = System.currentTimeMillis(),
    /** Optional encrypted UTF-8 message body bound to `messages.textContent`. */
    val textContent: EncryptedText? = null,
    /** Optional encrypted PNG8 image attachment payload bound to `messages.imageBytes`. */
    val imageBytes: EncryptedBlob? = null,
    /** Delivery lifecycle status (`PENDING`, `QUEUED`, `SENDING`, `SENT_DHT`, `PENDING_DELIVERY`, `DELIVERED`, `CONFIRMED_DHT`). */
    val status: String = "PENDING", // QUEUED, SENDING, SENT_DHT, PENDING_DELIVERY, DELIVERED, CONFIRMED_DHT
    /** Number of DHT publish/retransmission attempts recorded for this message. */
    val retryCount: Int = 0,
    /** Epoch millisecond timestamp of the most recent send attempt. */
    val lastAttemptTimestamp: Long = 0L,
    /** Optional 20-byte DHT target address for sending or receiving a cover-traffic ACK. */
    val ackTarget: ByteArray? = null,
    /** Optional encrypted ratchet key used to encrypt or decrypt the cover-traffic ACK. */
    val ackRatchetKey: EncryptedBlob? = null,
    /** Optional 20-byte DHT target address where the message slot is stored for republishing. */
    val slotTarget: ByteArray? = null,
    /** Optional encrypted 32-byte Ed25519 seed for republishing/tombstoning `slotTarget`. */
    val slotEdSeed: EncryptedBlob? = null,
    /** Optional encrypted sender member ID for group chat messages. */
    val senderMemberId: EncryptedText? = null,
    /** Optional encrypted sender display name for group chat messages. */
    val senderName: EncryptedText? = null,
    /** Encrypted disappearing-message TTL in seconds (`0` if non-ephemeral). */
    val ephemeralTtlSeconds: EncryptedLong = EncryptedLong(0L, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "ephemeralTtlSeconds"),
    /** Optional encrypted epoch millisecond timestamp when this message expires and should be wiped. */
    val expiresAtTimestamp: EncryptedLong? = null,
    /** Optional encrypted emoji reaction string applied to this message. */
    val reaction: EncryptedText? = null,
    /** Optional encrypted LPC-10 micro-voice note payload. */
    val voiceBytes: EncryptedBlob? = null,
    /** Duration of the attached voice note in milliseconds (`0` when absent). */
    val voiceDurationMs: Int = 0,
    /** Optional identifier of an embedded group poll in `polls`. */
    val pollId: String? = null,
    /** Optional encrypted epoch of the target message being replied to. */
    val replyToSeqEpoch: EncryptedLong? = null,
    /** Optional encrypted sequence number of the target message being replied to. */
    val replyToSeqNum: EncryptedLong? = null,
    /** Whether an outgoing direct text must be signed when sent or retried. */
    @ColumnInfo(defaultValue = "0") val sqiSignRequested: Boolean = false,
    /** Whether an incoming direct text passed SQIsign verification with its contact key. */
    @ColumnInfo(defaultValue = "0") val sqiSignVerified: Boolean = false
) {
    /** Row-ID helpers for binding encrypted `messages` columns. */
    companion object {
        /** Computes the deterministic `MAGIC_ROW_BOUND_V2` row ID for a `messages` row. */
        fun computeMessageRowId(contactId: String, seqEpoch: Int, seqNum: Int, isOutgoing: Boolean): String =
            "${contactId}_${seqEpoch}_${seqNum}_${isOutgoing}"
    }

    /** Deterministic Keystore AAD row identifier computed from `contactId`, `seqEpoch`, `seqNum`, and `isOutgoing`. */
    val messageRowId: String
        get() = computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing)

    /**
     * Convenience constructor accepting plaintext and raw `ByteArray` payloads and binding them
     * to `messages` using `computeMessageRowId`.
     */
    @Ignore
    constructor(
        id: Long = 0,
        contactId: String,
        isOutgoing: Boolean,
        seqEpoch: Int = 0,
        seqNum: Int,
        ackNum: Int = 0,
        timestamp: Long = System.currentTimeMillis(),
        textContent: String?,
        imageBytes: ByteArray? = null,
        status: String = "PENDING",
        retryCount: Int = 0,
        lastAttemptTimestamp: Long = 0L,
        ackTarget: ByteArray? = null,
        ackRatchetKey: ByteArray? = null,
        slotTarget: ByteArray? = null,
        slotEdSeed: ByteArray? = null,
        senderMemberId: String? = null,
        senderName: String? = null,
        ephemeralTtlSeconds: Long = 0L,
        expiresAtTimestamp: Long? = null,
        reaction: String? = null,
        voiceBytes: ByteArray? = null,
        voiceDurationMs: Int = 0,
        pollId: String? = null,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null,
        sqiSignRequested: Boolean = false,
        sqiSignVerified: Boolean = false
    ) : this(
        id = id,
        contactId = contactId,
        isOutgoing = isOutgoing,
        seqEpoch = seqEpoch,
        seqNum = seqNum,
        ackNum = ackNum,
        timestamp = timestamp,
        textContent = textContent?.let {
            EncryptedText(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "textContent")
        },
        imageBytes = imageBytes?.let {
            EncryptedBlob(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "imageBytes")
        },
        status = status,
        retryCount = retryCount,
        lastAttemptTimestamp = lastAttemptTimestamp,
        ackTarget = ackTarget,
        ackRatchetKey = ackRatchetKey?.let {
            EncryptedBlob(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "ackRatchetKey")
        },
        slotTarget = slotTarget,
        slotEdSeed = slotEdSeed?.let {
            EncryptedBlob(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "slotEdSeed")
        },
        senderMemberId = senderMemberId?.let {
            EncryptedText(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "senderMemberId")
        },
        senderName = senderName?.let {
            EncryptedText(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "senderName")
        },
        ephemeralTtlSeconds = EncryptedLong(ephemeralTtlSeconds, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "ephemeralTtlSeconds"),
        expiresAtTimestamp = expiresAtTimestamp?.let {
            EncryptedLong(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "expiresAtTimestamp")
        },
        reaction = reaction?.let {
            EncryptedText(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "reaction")
        },
        voiceBytes = voiceBytes?.let {
            EncryptedBlob(it, "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "voiceBytes")
        },
        voiceDurationMs = voiceDurationMs,
        pollId = pollId,
        replyToSeqEpoch = replyToSeqEpoch?.let {
            EncryptedLong(it.toLong(), "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "replyToSeqEpoch")
        },
        replyToSeqNum = replyToSeqNum?.let {
            EncryptedLong(it.toLong(), "messages", computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing), "replyToSeqNum")
        },
        sqiSignRequested = sqiSignRequested,
        sqiSignVerified = sqiSignVerified
    )

    /**
     * Convenience constructor for image-only messages accepting raw `imageBytes`.
     */
    @Ignore
    constructor(
        id: Long = 0,
        contactId: String,
        isOutgoing: Boolean,
        seqEpoch: Int = 0,
        seqNum: Int,
        ackNum: Int = 0,
        timestamp: Long = System.currentTimeMillis(),
        imageBytes: ByteArray,
        status: String = "PENDING",
        retryCount: Int = 0,
        lastAttemptTimestamp: Long = 0L,
        ackTarget: ByteArray? = null,
        ackRatchetKey: ByteArray? = null,
        slotTarget: ByteArray? = null,
        slotEdSeed: ByteArray? = null,
        senderMemberId: String? = null,
        senderName: String? = null,
        ephemeralTtlSeconds: Long = 0L,
        expiresAtTimestamp: Long? = null,
        reaction: String? = null,
        pollId: String? = null,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ) : this(
        id = id,
        contactId = contactId,
        isOutgoing = isOutgoing,
        seqEpoch = seqEpoch,
        seqNum = seqNum,
        ackNum = ackNum,
        timestamp = timestamp,
        textContent = null as String?,
        imageBytes = imageBytes,
        status = status,
        retryCount = retryCount,
        lastAttemptTimestamp = lastAttemptTimestamp,
        ackTarget = ackTarget,
        ackRatchetKey = ackRatchetKey,
        slotTarget = slotTarget,
        slotEdSeed = slotEdSeed,
        senderMemberId = senderMemberId,
        senderName = senderName,
        ephemeralTtlSeconds = ephemeralTtlSeconds,
        expiresAtTimestamp = expiresAtTimestamp,
        reaction = reaction,
        voiceBytes = null,
        voiceDurationMs = 0,
        pollId = pollId,
        replyToSeqEpoch = replyToSeqEpoch,
        replyToSeqNum = replyToSeqNum
    )

    /**
     * Convenience constructor for voice-note messages accepting raw LPC-10 `voiceBytes` and duration.
     */
    @Ignore
    constructor(
        id: Long = 0,
        contactId: String,
        isOutgoing: Boolean,
        seqEpoch: Int = 0,
        seqNum: Int,
        ackNum: Int = 0,
        timestamp: Long = System.currentTimeMillis(),
        voiceBytes: ByteArray,
        voiceDurationMs: Int,
        status: String = "PENDING",
        retryCount: Int = 0,
        lastAttemptTimestamp: Long = 0L,
        ackTarget: ByteArray? = null,
        ackRatchetKey: ByteArray? = null,
        slotTarget: ByteArray? = null,
        slotEdSeed: ByteArray? = null,
        senderMemberId: String? = null,
        senderName: String? = null,
        ephemeralTtlSeconds: Long = 0L,
        expiresAtTimestamp: Long? = null,
        reaction: String? = null,
        pollId: String? = null,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ) : this(
        id = id,
        contactId = contactId,
        isOutgoing = isOutgoing,
        seqEpoch = seqEpoch,
        seqNum = seqNum,
        ackNum = ackNum,
        timestamp = timestamp,
        textContent = null as String?,
        imageBytes = null,
        status = status,
        retryCount = retryCount,
        lastAttemptTimestamp = lastAttemptTimestamp,
        ackTarget = ackTarget,
        ackRatchetKey = ackRatchetKey,
        slotTarget = slotTarget,
        slotEdSeed = slotEdSeed,
        senderMemberId = senderMemberId,
        senderName = senderName,
        ephemeralTtlSeconds = ephemeralTtlSeconds,
        expiresAtTimestamp = expiresAtTimestamp,
        reaction = reaction,
        voiceBytes = voiceBytes,
        voiceDurationMs = voiceDurationMs,
        pollId = pollId,
        replyToSeqEpoch = replyToSeqEpoch,
        replyToSeqNum = replyToSeqNum
    )

    init {
        validateRowBinding()
    }

    /**
     * Validates `MAGIC_ROW_BOUND_V2` table, row ID, and column bindings across all encrypted message fields.
     */
    fun validateRowBinding() {
        val expectedId = messageRowId

        fun checkBlob(blob: EncryptedBlob?, col: String) {
            blob?.validateRowBinding("messages", expectedId, col, col)
        }

        fun checkText(text: EncryptedText?, col: String) {
            text?.validateRowBinding("messages", expectedId, col, col)
        }

        fun checkLong(num: EncryptedLong?, col: String) {
            num?.validateRowBinding("messages", expectedId, col, col)
        }

        checkText(textContent, "textContent")
        checkBlob(imageBytes, "imageBytes")
        checkBlob(ackRatchetKey, "ackRatchetKey")
        checkBlob(slotEdSeed, "slotEdSeed")
        checkText(senderMemberId, "senderMemberId")
        checkText(senderName, "senderName")
        checkLong(ephemeralTtlSeconds, "ephemeralTtlSeconds")
        checkLong(expiresAtTimestamp, "expiresAtTimestamp")
        checkText(reaction, "reaction")
        checkBlob(voiceBytes, "voiceBytes")
        checkLong(replyToSeqEpoch, "replyToSeqEpoch")
        checkLong(replyToSeqNum, "replyToSeqNum")
    }

    /** Plaintext text body unwrapped from `textContent`, or `null`. */
    val rawTextContent: String? get() = textContent?.raw
    /** Raw PNG8 image bytes unwrapped from `imageBytes`, or `null`. */
    val rawImageBytes: ByteArray? get() = imageBytes?.raw
    /** Raw cover-ACK ratchet key bytes unwrapped from `ackRatchetKey`, or `null`. */
    val rawAckRatchetKey: ByteArray? get() = ackRatchetKey?.raw
    /** Raw Ed25519 slot seed bytes unwrapped from `slotEdSeed`, or `null`. */
    val rawSlotEdSeed: ByteArray? get() = slotEdSeed?.raw
    /** Plaintext sender member ID unwrapped from `senderMemberId`, or `null`. */
    val rawSenderMemberId: String? get() = senderMemberId?.raw
    /** Plaintext sender display name unwrapped from `senderName`, or `null`. */
    val rawSenderName: String? get() = senderName?.raw
    /** Disappearing-message TTL in seconds unwrapped from `ephemeralTtlSeconds`. */
    val rawEphemeralTtlSeconds: Long get() = ephemeralTtlSeconds.raw
    /** Expiration epoch millisecond timestamp unwrapped from `expiresAtTimestamp`, or `null`. */
    val rawExpiresAtTimestamp: Long? get() = expiresAtTimestamp?.raw
    /** Plaintext reaction emoji unwrapped from `reaction`, or `null`. */
    val rawReaction: String? get() = reaction?.raw
    /** Raw LPC-10 voice payload bytes unwrapped from `voiceBytes`, or `null`. */
    val rawVoiceBytes: ByteArray? get() = voiceBytes?.raw
    /** Target reply epoch unwrapped from `replyToSeqEpoch`, or `null`. */
    val rawReplyToSeqEpoch: Int? get() = replyToSeqEpoch?.raw?.toInt()
    /** Target reply sequence number unwrapped from `replyToSeqNum`, or `null`. */
    val rawReplyToSeqNum: Int? get() = replyToSeqNum?.raw?.toInt()

    /**
     * Zeroes all sensitive binary byte buffers held in RAM for this message entity.
     */
    fun zeroSensitiveMemory() {
        imageBytes?.zeroSensitiveMemory()
        ackRatchetKey?.zeroSensitiveMemory()
        slotEdSeed?.zeroSensitiveMemory()
        voiceBytes?.zeroSensitiveMemory()
    }
}

/**
 * Persisted skipped ratchet message key and slot seed retained for out-of-order DHT message decryption.
 */
@Entity(
    tableName = "skipped_keys",
    primaryKeys = ["contactId", "slotIndex"],
    indices = [
        Index(value = ["expiresAt"])
    ]
)
data class SkippedKeyEntity(
    /** Contact identifier owning this skipped ratchet slot. */
    val contactId: String,
    /** Ratchet sequence slot index whose key was skipped. */
    val slotIndex: Int,
    /** Encrypted 32-byte AES-256-GCM message key bound to `skipped_keys.msgKey`. */
    val msgKey: EncryptedBlob, // 32 bytes AES key (encrypted at rest)
    /** 20-byte SHA-1 DHT target routing address for this skipped slot. */
    val target: ByteArray, // 20 bytes DHT target (public routing address)
    /** Encrypted 32-byte Ed25519 private key seed bound to `skipped_keys.edPrivateKeySeed`. */
    val edPrivateKeySeed: EncryptedBlob, // 32 bytes (encrypted at rest)
    /** Epoch millisecond timestamp when this skipped key was stored. */
    val createdAt: Long = System.currentTimeMillis(),
    /** Epoch millisecond expiration timestamp (`72h` BEP-44 buffer window). */
    val expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L // 72h TTL per BEP 44 buffer
) {
    /**
     * Convenience constructor accepting raw key `ByteArray` values and wrapping them with
     * `MAGIC_ROW_BOUND_V2` row/column bindings for `skipped_keys`.
     */
    @Ignore
    constructor(
        contactId: String,
        slotIndex: Int,
        msgKey: ByteArray,
        target: ByteArray,
        edPrivateKeySeed: ByteArray,
        createdAt: Long = System.currentTimeMillis(),
        expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
    ) : this(
        contactId = contactId,
        slotIndex = slotIndex,
        msgKey = EncryptedBlob(msgKey, "skipped_keys", "${contactId}_${slotIndex}", "msgKey"),
        target = target,
        edPrivateKeySeed = EncryptedBlob(edPrivateKeySeed, "skipped_keys", "${contactId}_${slotIndex}", "edPrivateKeySeed"),
        createdAt = createdAt,
        expiresAt = expiresAt
    )

    init {
        validateRowBinding()
    }

    /** Verifies that `msgKey` and `edPrivateKeySeed` carry valid Keystore AAD bindings for this row. */
    fun validateRowBinding() {
        val expectedId = "${contactId}_${slotIndex}"
        msgKey.validateRowBinding("skipped_keys", expectedId, "msgKey", "msgKey")
        edPrivateKeySeed.validateRowBinding("skipped_keys", expectedId, "edPrivateKeySeed", "edPrivateKeySeed")
    }

    /** Raw 32-byte AES message key unwrapped from `msgKey`. */
    val rawMsgKey: ByteArray get() = msgKey.raw
    /** Raw 32-byte Ed25519 private seed unwrapped from `edPrivateKeySeed`. */
    val rawEdPrivateKeySeed: ByteArray get() = edPrivateKeySeed.raw

    /** Zeroes `msgKey` and `edPrivateKeySeed` buffers in memory. */
    fun destroy() {
        msgKey.raw.fill(0)
        edPrivateKeySeed.raw.fill(0)
    }

    /** Compares all skipped-key fields including `target` byte contents. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SkippedKeyEntity) return false
        return contactId == other.contactId && slotIndex == other.slotIndex &&
                msgKey == other.msgKey && target.contentEquals(other.target) &&
                edPrivateKeySeed == other.edPrivateKeySeed &&
                createdAt == other.createdAt && expiresAt == other.expiresAt
    }

    /** Returns a hash code derived from `contactId` and `slotIndex`. */
    override fun hashCode(): Int = 31 * contactId.hashCode() + slotIndex
}

/**
 * Room DAO for storing, querying, and expiring skipped out-of-order ratchet keys.
 */
@Dao
interface SkippedKeyDao {
    /** Returns all skipped keys for `contactId` ordered by ascending `slotIndex`. */
    @Query("SELECT * FROM skipped_keys WHERE contactId = :contactId ORDER BY slotIndex ASC")
    suspend fun getSkippedKeysForContact(contactId: String): List<SkippedKeyEntity>

    /** Returns the skipped key for `contactId` at `slotIndex`, or `null` if absent. */
    @Query("SELECT * FROM skipped_keys WHERE contactId = :contactId AND slotIndex = :slotIndex LIMIT 1")
    suspend fun getSkippedKey(contactId: String, slotIndex: Int): SkippedKeyEntity?

    /** Inserts or replaces a `SkippedKeyEntity` row. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(skippedKey: SkippedKeyEntity)

    /** Convenience overload wrapping raw key byte arrays into a row-bound `SkippedKeyEntity` and inserting it. */
    suspend fun insertOrUpdate(
        contactId: String,
        slotIndex: Int,
        msgKey: ByteArray,
        target: ByteArray,
        edPrivateKeySeed: ByteArray,
        createdAt: Long = System.currentTimeMillis(),
        expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
    ) {
        insertOrUpdate(
            SkippedKeyEntity(
                contactId = contactId,
                slotIndex = slotIndex,
                msgKey = msgKey,
                target = target,
                edPrivateKeySeed = edPrivateKeySeed,
                createdAt = createdAt,
                expiresAt = expiresAt
            )
        )
    }

    /** Deletes the skipped key for `contactId` at `slotIndex`. */
    @Query("DELETE FROM skipped_keys WHERE contactId = :contactId AND slotIndex = :slotIndex")
    suspend fun deleteSkippedKey(contactId: String, slotIndex: Int)

    /** Deletes all skipped keys whose `expiresAt` timestamp is earlier than `now`. */
    @Query("DELETE FROM skipped_keys WHERE expiresAt < :now")
    suspend fun deleteExpiredKeys(now: Long = System.currentTimeMillis())

    /** Returns the count of stored skipped keys for `contactId`. */
    @Query("SELECT COUNT(*) FROM skipped_keys WHERE contactId = :contactId")
    suspend fun countSkippedKeys(contactId: String): Int

    /** Deletes up to `count` oldest skipped keys for `contactId` to enforce per-contact storage bounds. */
    @Query("DELETE FROM skipped_keys WHERE contactId = :contactId AND slotIndex IN (SELECT slotIndex FROM skipped_keys WHERE contactId = :contactId ORDER BY createdAt ASC LIMIT :count)")
    suspend fun deleteOldestSkippedKeys(contactId: String, count: Int)

    /** Deletes all persisted skipped keys belonging to `contactId`. */
    @Query("DELETE FROM skipped_keys WHERE contactId = :contactId")
    suspend fun deleteSkippedKeysForContact(contactId: String)
}

/**
 * Persisted in-flight hybrid post-quantum rekey offer awaiting peer encapsulation response.
 */
@Entity(tableName = "pending_rekey_offers")
data class PendingRekeyOfferEntity(
    /** Primary key identifying the contact for whom a rekey offer is active. */
    @PrimaryKey
    val contactId: String,
    /** Target rekey epoch proposed by this offer. */
    val epoch: Long,
    /** Encrypted hybrid ML-KEM + X25519 secret key bound to `pending_rekey_offers.skNew`. */
    val skNew: EncryptedBlob, // ML-KEM private key (encrypted at rest)
    /** Hybrid ML-KEM + X25519 public key sent in the rekey offer frame. */
    val pkNew: ByteArray, // ML-KEM public key
    /** Outbound ratchet sequence number at which the rekey offer was transmitted. */
    val offerSeqNum: Int,
    /** Epoch millisecond timestamp when this pending offer was created. */
    val createdAt: Long = System.currentTimeMillis()
) {
    /**
     * Convenience constructor accepting raw `skNew` secret key bytes and binding them to `pending_rekey_offers`.
     */
    @Ignore
    constructor(
        contactId: String,
        epoch: Long,
        skNew: ByteArray,
        pkNew: ByteArray,
        offerSeqNum: Int,
        createdAt: Long = System.currentTimeMillis()
    ) : this(
        contactId = contactId,
        epoch = epoch,
        skNew = EncryptedBlob(skNew, "pending_rekey_offers", contactId, "skNew"),
        pkNew = pkNew,
        offerSeqNum = offerSeqNum,
        createdAt = createdAt
    )

    init {
        validateRowBinding()
    }

    /** Verifies that `skNew` carries valid Keystore AAD binding for `pending_rekey_offers`. */
    fun validateRowBinding() {
        skNew.validateRowBinding("pending_rekey_offers", contactId, "skNew", "skNew")
    }

    /** Raw hybrid secret key bytes unwrapped from `skNew`. */
    val rawSkNew: ByteArray get() = skNew.raw

    /** Zeroes the in-memory `skNew` secret key buffer. */
    fun destroy() {
        skNew.raw.fill(0)
    }

    /** Compares all offer fields including `pkNew` byte contents. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PendingRekeyOfferEntity) return false
        return contactId == other.contactId && epoch == other.epoch &&
                skNew == other.skNew && pkNew.contentEquals(other.pkNew) &&
                offerSeqNum == other.offerSeqNum
    }

    /** Returns the hash code of `contactId`. */
    override fun hashCode(): Int = contactId.hashCode()
}

/**
 * Room DAO for tracking active per-contact post-quantum rekey offers.
 */
@Dao
interface PendingRekeyOfferDao {
    /** Returns the pending rekey offer for `contactId`, or `null` if none exists. */
    @Query("SELECT * FROM pending_rekey_offers WHERE contactId = :contactId LIMIT 1")
    suspend fun getPendingOffer(contactId: String): PendingRekeyOfferEntity?

    /** Observes the pending rekey offer for `contactId` as a reactive `Flow`. */
    @Query("SELECT * FROM pending_rekey_offers WHERE contactId = :contactId LIMIT 1")
    fun getPendingOfferFlow(contactId: String): Flow<PendingRekeyOfferEntity?>

    /** Observes whether a rekey offer is currently pending for `contactId`. */
    fun isRekeyPendingFlow(contactId: String): Flow<Boolean> =
        getPendingOfferFlow(contactId).map { it != null }

    /** Inserts or replaces a `PendingRekeyOfferEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(offer: PendingRekeyOfferEntity)

    /** Convenience overload wrapping raw `skNew` bytes into a row-bound `PendingRekeyOfferEntity` and inserting it. */
    suspend fun insertOrUpdate(
        contactId: String,
        epoch: Long,
        skNew: ByteArray,
        pkNew: ByteArray,
        offerSeqNum: Int,
        createdAt: Long = System.currentTimeMillis()
    ) {
        insertOrUpdate(
            PendingRekeyOfferEntity(
                contactId = contactId,
                epoch = epoch,
                skNew = skNew,
                pkNew = pkNew,
                offerSeqNum = offerSeqNum,
                createdAt = createdAt
            )
        )
    }

    /** Deletes any pending rekey offer for `contactId`. */
    @Query("DELETE FROM pending_rekey_offers WHERE contactId = :contactId")
    suspend fun deletePendingOffer(contactId: String)
}

/**
 * Persisted binary chunk belonging to a multi-chunk DHT attachment transfer.
 */
@Entity(
    tableName = "chunks",
    primaryKeys = ["transferId", "chunkIndex"]
)
data class ChunkEntity(
    /** Unique identifier of the chunked transfer. */
    val transferId: String,
    /** Zero-based chunk index (or `-1` for an incoming attachment descriptor record). */
    val chunkIndex: Int,
    /** Total number of chunks expected for the transfer. */
    val totalChunks: Int,
    /** Encrypted chunk binary payload bound to `chunks.data`. */
    val data: EncryptedBlob // Chunk binary data (encrypted at rest)
) {
    /**
     * Convenience constructor accepting raw chunk `ByteArray` data and wrapping it with
     * `MAGIC_ROW_BOUND_V2` row/column bindings for `chunks`.
     */
    @Ignore
    constructor(
        transferId: String,
        chunkIndex: Int,
        totalChunks: Int,
        data: ByteArray
    ) : this(
        transferId = transferId,
        chunkIndex = chunkIndex,
        totalChunks = totalChunks,
        data = EncryptedBlob(data, "chunks", "${transferId}_${chunkIndex}", "data")
    )

    init {
        validateRowBinding()
    }

    /** Verifies that `data` carries valid Keystore AAD binding for this chunk row. */
    fun validateRowBinding() {
        val expectedId = "${transferId}_${chunkIndex}"
        data.validateRowBinding("chunks", expectedId, "data", "data")
    }

    /** Raw chunk payload bytes unwrapped from `data`. */
    val rawData: ByteArray get() = data.raw

    /**
     * Zeroes the in-memory decrypted chunk payload buffer.
     */
    fun zeroSensitiveMemory() {
        data.zeroSensitiveMemory()
    }

    /** Compares chunk identity, total count, and payload equality. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ChunkEntity) return false
        return transferId == other.transferId && chunkIndex == other.chunkIndex &&
                totalChunks == other.totalChunks && data == other.data
    }

    /** Returns a hash code derived from `transferId` and `chunkIndex`. */
    override fun hashCode(): Int = 31 * transferId.hashCode() + chunkIndex
}

/**
 * Persisted resumption state for an incomplete incoming multi-chunk attachment transfer.
 */
@Entity(
    tableName = "pending_chunk_transfers",
    indices = [
        Index("contactId"),
        Index("expiresAt")
    ]
)
data class PendingChunkTransferEntity(
    /** Primary key identifying the multi-chunk transfer. */
    @PrimaryKey val transferId: String,
    /** Contact identifier associated with the sender of this transfer. */
    val contactId: String,
    /** Ratchet sequence number of the base message initiating this chunked transfer. */
    val seqNum: Int,
    /** Total number of chunks required to reassemble the attachment. */
    val totalChunks: Int,
    /** Encrypted comma-separated list of missing chunk indices bound to `pending_chunk_transfers.missingIndices`. */
    val missingIndices: EncryptedText,
    /** Encrypted base Ed25519 seed used to derive per-chunk DHT slot targets. */
    val baseEdSeed: EncryptedBlob,
    /** Encrypted base AES message key used to derive per-chunk decryption keys. */
    val baseMsgKey: EncryptedBlob,
    /** Ratchet direction label (`"AliceToBob"` or `"BobToAlice"`). */
    val direction: String,
    /** Whether this transfer originated from the local user (`self_notes_loopback`). */
    val isSelf: Boolean = false,
    /** Acknowledgment sequence number carried by the transfer header. */
    val ackNum: Int = 0,
    /** Original UTC timestamp from the transfer's base frame header. */
    val timestampUTC: Long = System.currentTimeMillis(),
    /** Epoch millisecond timestamp when this pending transfer record was created. */
    val createdAt: Long = System.currentTimeMillis(),
    /** Epoch millisecond expiration timestamp after which incomplete chunks are purged (`72h`). */
    val expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
) {
    /**
     * Convenience constructor accepting a `List<Int>` of missing chunk indices and raw key byte arrays.
     */
    @Ignore
    constructor(
        transferId: String,
        contactId: String,
        seqNum: Int,
        totalChunks: Int,
        missingIndices: List<Int>,
        baseEdSeed: ByteArray,
        baseMsgKey: ByteArray,
        direction: String,
        isSelf: Boolean = false,
        ackNum: Int = 0,
        timestampUTC: Long = System.currentTimeMillis(),
        createdAt: Long = System.currentTimeMillis(),
        expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
    ) : this(
        transferId = transferId,
        contactId = contactId,
        seqNum = seqNum,
        totalChunks = totalChunks,
        missingIndices = EncryptedText(missingIndices.joinToString(","), "pending_chunk_transfers", transferId, "missingIndices"),
        baseEdSeed = EncryptedBlob(baseEdSeed, "pending_chunk_transfers", "${transferId}_seed", "baseEdSeed"),
        baseMsgKey = EncryptedBlob(baseMsgKey, "pending_chunk_transfers", "${transferId}_key", "baseMsgKey"),
        direction = direction,
        isSelf = isSelf,
        ackNum = ackNum,
        timestampUTC = timestampUTC,
        createdAt = createdAt,
        expiresAt = expiresAt
    )

    /**
     * Convenience constructor accepting a comma-separated `missingIndices` string and raw key byte arrays.
     */
    @Ignore
    constructor(
        transferId: String,
        contactId: String,
        seqNum: Int,
        totalChunks: Int,
        missingIndices: String,
        baseEdSeed: ByteArray,
        baseMsgKey: ByteArray,
        direction: String,
        isSelf: Boolean = false,
        ackNum: Int = 0,
        timestampUTC: Long = System.currentTimeMillis(),
        createdAt: Long = System.currentTimeMillis(),
        expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
    ) : this(
        transferId = transferId,
        contactId = contactId,
        seqNum = seqNum,
        totalChunks = totalChunks,
        missingIndices = EncryptedText(missingIndices, "pending_chunk_transfers", transferId, "missingIndices"),
        baseEdSeed = EncryptedBlob(baseEdSeed, "pending_chunk_transfers", "${transferId}_seed", "baseEdSeed"),
        baseMsgKey = EncryptedBlob(baseMsgKey, "pending_chunk_transfers", "${transferId}_key", "baseMsgKey"),
        direction = direction,
        isSelf = isSelf,
        ackNum = ackNum,
        timestampUTC = timestampUTC,
        createdAt = createdAt,
        expiresAt = expiresAt
    )

    /**
     * Convenience constructor accepting a `missingIndices` string and pre-wrapped `EncryptedBlob` keys
     * (normalizing unbound or legacy columnless bindings to `pending_chunk_transfers`).
     */
    @Ignore
    constructor(
        transferId: String,
        contactId: String,
        seqNum: Int,
        totalChunks: Int,
        missingIndices: String,
        baseEdSeed: EncryptedBlob,
        baseMsgKey: EncryptedBlob,
        direction: String,
        isSelf: Boolean = false,
        ackNum: Int = 0,
        timestampUTC: Long = System.currentTimeMillis(),
        createdAt: Long = System.currentTimeMillis(),
        expiresAt: Long = System.currentTimeMillis() + 72 * 3600 * 1000L
    ) : this(
        transferId = transferId,
        contactId = contactId,
        seqNum = seqNum,
        totalChunks = totalChunks,
        missingIndices = EncryptedText(missingIndices, "pending_chunk_transfers", transferId, "missingIndices"),
        baseEdSeed = if ((baseEdSeed.boundTable == null && baseEdSeed.boundId == null && baseEdSeed.boundColumn == null) ||
            (baseEdSeed.boundTable == "pending_chunk_transfers" && baseEdSeed.boundId == "${transferId}_seed" && baseEdSeed.boundColumn == null)
        ) EncryptedBlob(baseEdSeed.raw, "pending_chunk_transfers", "${transferId}_seed", "baseEdSeed") else baseEdSeed,
        baseMsgKey = if ((baseMsgKey.boundTable == null && baseMsgKey.boundId == null && baseMsgKey.boundColumn == null) ||
            (baseMsgKey.boundTable == "pending_chunk_transfers" && baseMsgKey.boundId == "${transferId}_key" && baseMsgKey.boundColumn == null)
        ) EncryptedBlob(baseMsgKey.raw, "pending_chunk_transfers", "${transferId}_key", "baseMsgKey") else baseMsgKey,
        direction = direction,
        isSelf = isSelf,
        ackNum = ackNum,
        timestampUTC = timestampUTC,
        createdAt = createdAt,
        expiresAt = expiresAt
    )

    init {
        validateRowBinding()
    }

    /** Verifies `MAGIC_ROW_BOUND_V2` bindings for `baseEdSeed`, `baseMsgKey`, and `missingIndices`. */
    fun validateRowBinding() {
        baseEdSeed.validateRowBinding("pending_chunk_transfers", "${transferId}_seed", "baseEdSeed", "baseEdSeed")
        baseMsgKey.validateRowBinding("pending_chunk_transfers", "${transferId}_key", "baseMsgKey", "baseMsgKey")
        missingIndices.validateRowBinding("pending_chunk_transfers", transferId, "missingIndices", "missingIndices")
    }

    /** Raw base Ed25519 seed bytes unwrapped from `baseEdSeed`. */
    val rawBaseEdSeed: ByteArray get() = baseEdSeed.raw
    /** Raw base AES message key bytes unwrapped from `baseMsgKey`. */
    val rawBaseMsgKey: ByteArray get() = baseMsgKey.raw
    /** Plaintext comma-separated missing chunk indices unwrapped from `missingIndices`. */
    val rawMissingIndices: String get() = missingIndices.raw

    /**
     * Zeroes in-memory Ed25519 seed and message key buffers after chunk transfer completion or abort.
     */
    fun zeroSensitiveMemory() {
        baseEdSeed.zeroSensitiveMemory()
        baseMsgKey.zeroSensitiveMemory()
    }

    /** Parses `missingIndices` into a list of integer chunk indices. */
    fun parseMissingIndices(): List<Int> {
        if (missingIndices.raw.isBlank()) return emptyList()
        return missingIndices.raw.split(",").mapNotNull { it.trim().toIntOrNull() }
    }
}

/**
 * Room DAO for managing stored attachment chunks and resumable chunk transfer descriptors.
 */
@Dao
interface ChunkDao {
    /** Inserts or replaces a `ChunkEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertChunk(chunk: ChunkEntity)

    /** Convenience overload wrapping raw chunk `data` into a row-bound `ChunkEntity` and inserting it. */
    suspend fun insertChunk(
        transferId: String,
        chunkIndex: Int,
        totalChunks: Int,
        data: ByteArray
    ) {
        insertChunk(
            ChunkEntity(
                transferId = transferId,
                chunkIndex = chunkIndex,
                totalChunks = totalChunks,
                data = data
            )
        )
    }

    /** Returns all chunks stored for `transferId` ordered by ascending `chunkIndex`. */
    @Query("SELECT * FROM chunks WHERE transferId = :transferId ORDER BY chunkIndex ASC")
    suspend fun getChunksForTransfer(transferId: String): List<ChunkEntity>

    /** Returns the number of chunks currently stored for `transferId`. */
    @Query("SELECT COUNT(*) FROM chunks WHERE transferId = :transferId")
    suspend fun countChunks(transferId: String): Int

    /** Deletes all stored chunks belonging to `transferId`. */
    @Query("DELETE FROM chunks WHERE transferId = :transferId")
    suspend fun deleteChunks(transferId: String)

    /** Returns the ordered list of `chunkIndex` values already present for `transferId`. */
    @Query("SELECT chunkIndex FROM chunks WHERE transferId = :transferId ORDER BY chunkIndex ASC")
    suspend fun getExistingChunkIndices(transferId: String): List<Int>

    /** Inserts or replaces a `PendingChunkTransferEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertPendingTransfer(transfer: PendingChunkTransferEntity)

    /** Returns the pending chunk transfer record for `transferId`, or `null` if absent. */
    @Query("SELECT * FROM pending_chunk_transfers WHERE transferId = :transferId LIMIT 1")
    suspend fun getPendingTransfer(transferId: String): PendingChunkTransferEntity?

    /** Returns all pending chunk transfers associated with `contactId` ordered by `createdAt`. */
    @Query("SELECT * FROM pending_chunk_transfers WHERE contactId = :contactId ORDER BY createdAt ASC")
    suspend fun getPendingTransfersForContact(contactId: String): List<PendingChunkTransferEntity>

    /** Returns all pending chunk transfers across all contacts ordered by `createdAt`. */
    @Query("SELECT * FROM pending_chunk_transfers ORDER BY createdAt ASC")
    suspend fun getAllPendingTransfers(): List<PendingChunkTransferEntity>

    /** Updates the encrypted `missingIndices` column for `transferId`. */
    @Query("UPDATE pending_chunk_transfers SET missingIndices = :missingIndices WHERE transferId = :transferId")
    suspend fun updateMissingIndices(transferId: String, missingIndices: EncryptedText)

    /** Convenience overload wrapping a plaintext `missingIndices` string with Keystore AAD and updating `transferId`. */
    suspend fun updateMissingIndices(transferId: String, missingIndices: String) {
        updateMissingIndices(transferId, EncryptedText(missingIndices, "pending_chunk_transfers", transferId, "missingIndices"))
    }

    /** Deletes the pending chunk transfer metadata row for `transferId`. */
    @Query("DELETE FROM pending_chunk_transfers WHERE transferId = :transferId")
    suspend fun deletePendingTransfer(transferId: String)

    /** Deletes chunks belonging to pending chunk transfers that expired before `now`. */
    @Query("DELETE FROM chunks WHERE transferId IN (SELECT transferId FROM pending_chunk_transfers WHERE expiresAt < :now)")
    suspend fun deleteExpiredChunks(now: Long = System.currentTimeMillis())

    /** Deletes pending chunk transfer rows whose `expiresAt` timestamp is earlier than `now`. */
    @Query("DELETE FROM pending_chunk_transfers WHERE expiresAt < :now")
    suspend fun deleteExpiredPendingTransfers(now: Long = System.currentTimeMillis())

    /** Purges both expired chunks and expired pending transfer records as of `now`. */
    suspend fun purgeExpiredTransfers(now: Long = System.currentTimeMillis()) {
        deleteExpiredChunks(now)
        deleteExpiredPendingTransfers(now)
    }
}

/**
 * Room DAO for managing 1-on-1 `ContactEntity` rows, ratchet counters, chain keys, and SAS state.
 */
@Dao
interface ContactDao {
    /** Observes all contacts ordered by most recent `lastActive` timestamp descending. */
    @Query("SELECT * FROM contacts ORDER BY lastActive DESC")
    fun getAllContactsFlow(): Flow<List<ContactEntity>>

    /** Returns the contact with `id`, or `null` if not found. */
    @Query("SELECT * FROM contacts WHERE id = :id LIMIT 1")
    suspend fun getContactById(id: String): ContactEntity?

    /** Inserts or replaces a `ContactEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(contact: ContactEntity)

    /** Updates outbound `counterOut` and encrypted `chainKeyOut` for `id`. */
    @Query("UPDATE contacts SET counterOut = :counterOut, chainKeyOut = :chainKeyOut WHERE id = :id")
    suspend fun updateOutgoingState(id: String, counterOut: Int, chainKeyOut: EncryptedBlob)

    /** Updates outbound `counterOut`, encrypted `chainKeyOut`, and `rekeyEpoch` for `id`. */
    @Query("UPDATE contacts SET counterOut = :counterOut, chainKeyOut = :chainKeyOut, rekeyEpoch = :rekeyEpoch WHERE id = :id")
    suspend fun updateOutgoingStateAndEpoch(id: String, counterOut: Int, chainKeyOut: EncryptedBlob, rekeyEpoch: Long)

    /** Updates inbound `counterIn` and encrypted `chainKeyIn` for `id`. */
    @Query("UPDATE contacts SET counterIn = :counterIn, chainKeyIn = :chainKeyIn WHERE id = :id")
    suspend fun updateIncomingState(id: String, counterIn: Int, chainKeyIn: EncryptedBlob)

    /** Updates inbound ratchet state and sliding-window replay bitmap (`bitmapBase`, `bitmap`) for `id`. */
    @Query("UPDATE contacts SET counterIn = :counterIn, chainKeyIn = :chainKeyIn, receivedBitmapBase = :bitmapBase, receivedBitmap = :bitmap WHERE id = :id")
    suspend fun updateIncomingStateWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, bitmapBase: Int, bitmap: ByteArray)

    /** Updates inbound `counterIn`, encrypted `chainKeyIn`, and `rekeyEpoch` for `id`. */
    @Query("UPDATE contacts SET counterIn = :counterIn, chainKeyIn = :chainKeyIn, rekeyEpoch = :rekeyEpoch WHERE id = :id")
    suspend fun updateIncomingStateAndEpoch(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long)

    /** Updates inbound ratchet state, `rekeyEpoch`, and sliding-window replay bitmap for `id`. */
    @Query("UPDATE contacts SET counterIn = :counterIn, chainKeyIn = :chainKeyIn, rekeyEpoch = :rekeyEpoch, receivedBitmapBase = :bitmapBase, receivedBitmap = :bitmap WHERE id = :id")
    suspend fun updateIncomingStateAndEpochWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long, bitmapBase: Int, bitmap: ByteArray)

    /** Convenience overload wrapping raw `chainKeyOut` bytes with Keystore AAD and updating outbound state for `id`. */
    suspend fun updateOutgoingState(id: String, counterOut: Int, chainKeyOut: ByteArray) {
        updateOutgoingState(id, counterOut, EncryptedBlob(chainKeyOut, "contacts", id, "chainKeyOut"))
    }

    /** Convenience overload wrapping raw `chainKeyOut` bytes with Keystore AAD and updating outbound state and epoch for `id`. */
    suspend fun updateOutgoingStateAndEpoch(id: String, counterOut: Int, chainKeyOut: ByteArray, rekeyEpoch: Long) {
        updateOutgoingStateAndEpoch(id, counterOut, EncryptedBlob(chainKeyOut, "contacts", id, "chainKeyOut"), rekeyEpoch)
    }

    /** Convenience overload wrapping raw `chainKeyIn` bytes with Keystore AAD and updating inbound state for `id`. */
    suspend fun updateIncomingState(id: String, counterIn: Int, chainKeyIn: ByteArray) {
        updateIncomingState(id, counterIn, EncryptedBlob(chainKeyIn, "contacts", id, "chainKeyIn"))
    }

    /** Convenience overload wrapping raw `chainKeyIn` bytes with Keystore AAD and updating inbound state with replay bitmap for `id`. */
    suspend fun updateIncomingStateWithBitmap(id: String, counterIn: Int, chainKeyIn: ByteArray, bitmapBase: Int, bitmap: ByteArray) {
        updateIncomingStateWithBitmap(id, counterIn, EncryptedBlob(chainKeyIn, "contacts", id, "chainKeyIn"), bitmapBase, bitmap)
    }

    /** Convenience overload wrapping raw `chainKeyIn` bytes with Keystore AAD and updating inbound state and epoch for `id`. */
    suspend fun updateIncomingStateAndEpoch(id: String, counterIn: Int, chainKeyIn: ByteArray, rekeyEpoch: Long) {
        updateIncomingStateAndEpoch(id, counterIn, EncryptedBlob(chainKeyIn, "contacts", id, "chainKeyIn"), rekeyEpoch)
    }

    /** Convenience overload wrapping raw `chainKeyIn` bytes with Keystore AAD and updating inbound state, epoch, and replay bitmap for `id`. */
    suspend fun updateIncomingStateAndEpochWithBitmap(id: String, counterIn: Int, chainKeyIn: ByteArray, rekeyEpoch: Long, bitmapBase: Int, bitmap: ByteArray) {
        updateIncomingStateAndEpochWithBitmap(id, counterIn, EncryptedBlob(chainKeyIn, "contacts", id, "chainKeyIn"), rekeyEpoch, bitmapBase, bitmap)
    }

    /** Updates `rekeyEpoch` for contact `id`. */
    @Query("UPDATE contacts SET rekeyEpoch = :rekeyEpoch WHERE id = :id")
    suspend fun updateRekeyEpoch(id: String, rekeyEpoch: Long)

    /** Updates both encrypted outbound and inbound resynchronization root keys for `id`. */
    @Query("UPDATE contacts SET resyncRootKeyOut = :resyncRootKeyOut, resyncRootKeyIn = :resyncRootKeyIn WHERE id = :id")
    suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?)

    /** Updates the encrypted outbound resynchronization root key for `id`. */
    @Query("UPDATE contacts SET resyncRootKeyOut = :resyncRootKeyOut WHERE id = :id")
    suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?)

    /** Updates the encrypted inbound resynchronization root key for `id`. */
    @Query("UPDATE contacts SET resyncRootKeyIn = :resyncRootKeyIn WHERE id = :id")
    suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?)

    /** Convenience overload wrapping raw resynchronization root keys with Keystore AAD and updating `id`. */
    suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: ByteArray?, resyncRootKeyIn: ByteArray?) {
        updateResyncRootKeys(
            id = id,
            resyncRootKeyOut = resyncRootKeyOut?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyOut") },
            resyncRootKeyIn = resyncRootKeyIn?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyIn") }
        )
    }

    /** Convenience overload wrapping raw `resyncRootKeyOut` bytes with Keystore AAD and updating `id`. */
    suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: ByteArray?) {
        updateResyncRootKeyOut(
            id = id,
            resyncRootKeyOut = resyncRootKeyOut?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyOut") }
        )
    }

    /** Convenience overload wrapping raw `resyncRootKeyIn` bytes with Keystore AAD and updating `id`. */
    suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: ByteArray?) {
        updateResyncRootKeyIn(
            id = id,
            resyncRootKeyIn = resyncRootKeyIn?.let { EncryptedBlob(it, "contacts", id, "resyncRootKeyIn") }
        )
    }

    /** Sets the out-of-band SAS verification status `isVerified` for contact `id`. */
    @Query("UPDATE contacts SET isVerified = :isVerified WHERE id = :id")
    suspend fun updateVerifiedStatus(id: String, isVerified: Boolean)

    /** Updates the encrypted display `name` for contact `id`. */
    @Query("UPDATE contacts SET name = :name WHERE id = :id")
    suspend fun updateContactName(id: String, name: EncryptedText)

    /** Convenience overload wrapping plaintext `name` with Keystore AAD and updating contact `id`. */
    suspend fun updateContactName(id: String, name: String) {
        updateContactName(id, EncryptedText(name, "contacts", id, "name"))
    }

    /** Deletes the contact row for `id`. */
    @Query("DELETE FROM contacts WHERE id = :id")
    suspend fun deleteContact(id: String)
}

/**
 * Room DAO for querying, inserting, updating delivery status, expiring, and reacting to `MessageEntity` rows.
 */
@Dao
interface MessageDao {
    /** Observes all messages for `contactId` ordered chronologically by ascending `timestamp`. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId ORDER BY timestamp ASC")
    fun getMessagesForContactFlow(contactId: String): Flow<List<MessageEntity>>

    /** Inserts or replaces a `MessageEntity` and returns its SQLite row ID. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMessage(message: MessageEntity): Long

    /** Updates the delivery `status` of message `id`. */
    @Query("UPDATE messages SET status = :status WHERE id = :id")
    suspend fun updateStatus(id: Long, status: String)

    /** Updates both `status` and `seqNum` for message `id`, re-binding all encrypted columns if `seqNum` changes. */
    @Transaction
    suspend fun updateMessageStatusAndSeq(id: Long, status: String, seqNum: Int) {
        val existing = getMessageById(id) ?: return
        if (existing.seqNum == seqNum) {
            updateStatus(id, status)
            return
        }
        insertMessage(
            MessageEntity(
                id = existing.id,
                contactId = existing.contactId,
                isOutgoing = existing.isOutgoing,
                seqEpoch = existing.seqEpoch,
                seqNum = seqNum,
                ackNum = existing.ackNum,
                timestamp = existing.timestamp,
                textContent = existing.rawTextContent,
                imageBytes = existing.rawImageBytes,
                status = status,
                retryCount = existing.retryCount,
                lastAttemptTimestamp = existing.lastAttemptTimestamp,
                ackTarget = existing.ackTarget,
                ackRatchetKey = existing.rawAckRatchetKey,
                slotTarget = existing.slotTarget,
                slotEdSeed = existing.rawSlotEdSeed,
                senderMemberId = existing.rawSenderMemberId,
                senderName = existing.rawSenderName,
                ephemeralTtlSeconds = existing.rawEphemeralTtlSeconds,
                expiresAtTimestamp = existing.rawExpiresAtTimestamp,
                reaction = existing.rawReaction,
                voiceBytes = existing.rawVoiceBytes,
                voiceDurationMs = existing.voiceDurationMs,
                pollId = existing.pollId,
                replyToSeqEpoch = existing.rawReplyToSeqEpoch,
                replyToSeqNum = existing.rawReplyToSeqNum,
                sqiSignRequested = existing.sqiSignRequested,
                sqiSignVerified = existing.sqiSignVerified
            )
        )
    }

    /** Updates `status`, `retryCount`, and `lastAttemptTimestamp` for message `id`. */
    @Query("UPDATE messages SET status = :status, retryCount = :retryCount, lastAttemptTimestamp = :timestamp WHERE id = :id")
    suspend fun updateMessageRetry(id: Long, status: String, retryCount: Int, timestamp: Long)

    /** Returns outgoing `QUEUED` messages for `contactId` in insertion order. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND isOutgoing = 1 AND status = 'QUEUED' ORDER BY id ASC")
    suspend fun getQueuedMessagesForContact(contactId: String): List<MessageEntity>

    /** Returns all outgoing `QUEUED` messages across all contacts in insertion order. */
    @Query("SELECT * FROM messages WHERE isOutgoing = 1 AND status = 'QUEUED' ORDER BY id ASC")
    suspend fun getAllQueuedMessages(): List<MessageEntity>

    /** Updates `status` for all messages matching `contactId`, `seqNum`, and `isOutgoing`. */
    @Query("UPDATE messages SET status = :status WHERE contactId = :contactId AND seqNum = :seqNum AND isOutgoing = :isOutgoing")
    suspend fun updateStatusForSeq(contactId: String, seqNum: Int, isOutgoing: Boolean, status: String)

    /** Updates `status` and `isOutgoing` direction for messages matching `contactId` and `seqNum`. */
    @Query("UPDATE messages SET status = :status, isOutgoing = :isOutgoing WHERE contactId = :contactId AND seqNum = :seqNum")
    suspend fun updateMessageStatusAndDirection(contactId: String, seqNum: Int, isOutgoing: Boolean, status: String)

    /** Marks confirmed self-notes entries for `contactId` as inbound (`isOutgoing = 0`) to prevent duplicate display. */
    @Query("UPDATE messages SET isOutgoing = 0 WHERE contactId = :contactId AND status = 'CONFIRMED_DHT'")
    suspend fun normalizeConfirmedSelfNotes(contactId: String)

    /** Deletes all messages belonging to `contactId`. */
    @Query("DELETE FROM messages WHERE contactId = :contactId")
    suspend fun deleteMessagesForContact(contactId: String)

    /** Returns `true` if a message exists for `(contactId, seqEpoch, seqNum, isOutgoing)`. */
    @Query("SELECT EXISTS(SELECT 1 FROM messages WHERE contactId = :contactId AND seqEpoch = :seqEpoch AND seqNum = :seqNum AND isOutgoing = :isOutgoing)")
    suspend fun existsMessageWithEpoch(contactId: String, seqEpoch: Int, seqNum: Int, isOutgoing: Boolean): Boolean

    /** Returns `true` if any stored message references the given 20-byte `slotTarget`. */
    @Query("SELECT EXISTS(SELECT 1 FROM messages WHERE slotTarget = :slotTarget)")
    suspend fun existsMessageWithSlotTarget(slotTarget: ByteArray): Boolean

    /** Returns `true` if a message exists for `(contactId, seqNum, isOutgoing)` regardless of epoch. */
    @Query("SELECT EXISTS(SELECT 1 FROM messages WHERE contactId = :contactId AND seqNum = :seqNum AND isOutgoing = :isOutgoing)")
    suspend fun existsMessage(contactId: String, seqNum: Int, isOutgoing: Boolean): Boolean

    /** Returns outgoing messages for `contactId` currently in `PENDING_DELIVERY` or `SENT_DHT` status. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND isOutgoing = 1 AND status IN ('PENDING_DELIVERY', 'SENT_DHT') ORDER BY id ASC")
    suspend fun getPendingDeliveryMessagesForContact(contactId: String): List<MessageEntity>

    /** Returns all outgoing messages across all contacts in `PENDING_DELIVERY` or `SENT_DHT` status. */
    @Query("SELECT * FROM messages WHERE isOutgoing = 1 AND status IN ('PENDING_DELIVERY', 'SENT_DHT') ORDER BY id ASC")
    suspend fun getAllPendingDeliveryMessages(): List<MessageEntity>

    /** Returns up to 64 most recent incoming messages for `contactId` ordered by descending `seqNum`. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND isOutgoing = 0 ORDER BY seqNum DESC LIMIT 64")
    suspend fun getRecentIncomingMessagesForContact(contactId: String): List<MessageEntity>

    /** Returns outgoing messages for `contactId` awaiting delivery ACK or read receipt. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND isOutgoing = 1 AND status IN ('PENDING_DELIVERY', 'SENT_DHT', 'DELIVERED') ORDER BY id ASC")
    suspend fun getAwaitingAckOrReadMessagesForContact(contactId: String): List<MessageEntity>

    /** Returns all outgoing messages awaiting delivery ACK or read receipt across all contacts. */
    @Query("SELECT * FROM messages WHERE isOutgoing = 1 AND status IN ('PENDING_DELIVERY', 'SENT_DHT', 'DELIVERED') ORDER BY id ASC")
    suspend fun getAllAwaitingAckOrReadMessages(): List<MessageEntity>

    /** Returns the message with SQLite row `id`, or `null` if absent. */
    @Query("SELECT * FROM messages WHERE id = :id LIMIT 1")
    suspend fun getMessageById(id: Long): MessageEntity?

    /** Updates sequence, slot/ACK cryptographic metadata, and rebound encrypted payloads when resending message `id`. */
    @Transaction
    suspend fun updateMessageForResend(
        id: Long,
        status: String,
        seqNum: Int,
        ackNum: Int,
        timestamp: Long,
        slotTarget: ByteArray?,
        slotEdSeed: EncryptedBlob?,
        ackTarget: ByteArray?,
        ackRatchetKey: EncryptedBlob?,
        retryCount: Int,
        textContent: EncryptedText? = null,
        imageBytes: EncryptedBlob? = null,
        replyToSeqEpoch: EncryptedLong? = null,
        replyToSeqNum: EncryptedLong? = null
    ) {
        val existing = getMessageById(id) ?: return
        insertMessage(
            MessageEntity(
                id = existing.id,
                contactId = existing.contactId,
                isOutgoing = existing.isOutgoing,
                seqEpoch = existing.seqEpoch,
                seqNum = seqNum,
                ackNum = ackNum,
                timestamp = timestamp,
                textContent = textContent?.raw ?: existing.rawTextContent,
                imageBytes = imageBytes?.raw ?: existing.rawImageBytes,
                status = status,
                retryCount = retryCount,
                lastAttemptTimestamp = existing.lastAttemptTimestamp,
                ackTarget = ackTarget,
                ackRatchetKey = ackRatchetKey?.raw ?: existing.rawAckRatchetKey,
                slotTarget = slotTarget,
                slotEdSeed = slotEdSeed?.raw ?: existing.rawSlotEdSeed,
                senderMemberId = existing.rawSenderMemberId,
                senderName = existing.rawSenderName,
                ephemeralTtlSeconds = existing.rawEphemeralTtlSeconds,
                expiresAtTimestamp = existing.rawExpiresAtTimestamp,
                reaction = existing.rawReaction,
                voiceBytes = existing.rawVoiceBytes,
                voiceDurationMs = existing.voiceDurationMs,
                pollId = existing.pollId,
                replyToSeqEpoch = replyToSeqEpoch?.raw?.toInt() ?: existing.rawReplyToSeqEpoch,
                replyToSeqNum = replyToSeqNum?.raw?.toInt() ?: existing.rawReplyToSeqNum,
                sqiSignRequested = existing.sqiSignRequested,
                sqiSignVerified = existing.sqiSignVerified
            )
        )
    }

    /** Returns all messages that have a non-null `expiresAtTimestamp`. */
    @Query("SELECT * FROM messages WHERE expiresAtTimestamp IS NOT NULL")
    suspend fun getMessagesWithExpiration(): List<MessageEntity>

    /** Returns all messages whose decrypted `expiresAtTimestamp` is at or before `now`. */
    suspend fun getExpiredMessages(now: Long = System.currentTimeMillis()): List<MessageEntity> {
        return getMessagesWithExpiration().filter { msg ->
            val exp = msg.rawExpiresAtTimestamp
            exp != null && exp <= now
        }
    }

    /** Sets `expiresAtTimestamp` for message `id` only if no expiration timestamp has been set yet. */
    @Query("UPDATE messages SET expiresAtTimestamp = :expiresAt WHERE id = :id AND expiresAtTimestamp IS NULL")
    suspend fun updateExpiresAtTimestampById(id: Long, expiresAt: EncryptedLong)

    /** Marks message `id` as read and starts its disappearing-message timer ending at `expiresAt`. */
    suspend fun markMessageReadAndStartTtl(id: Long, expiresAt: Long) {
        val msg = getMessageById(id) ?: return
        if (msg.expiresAtTimestamp != null) return
        val encryptedExpiresAt = EncryptedLong(expiresAt, "messages", msg.messageRowId, "expiresAtTimestamp")
        updateExpiresAtTimestampById(id, encryptedExpiresAt)
    }

    /** Returns messages for `contactId` that do not yet have an `expiresAtTimestamp` assigned. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND expiresAtTimestamp IS NULL")
    suspend fun getMessagesWithoutExpirationForContact(contactId: String): List<MessageEntity>

    /** Returns unread ephemeral messages for `contactId` whose TTL countdown has not started yet. */
    suspend fun getUnreadEphemeralMessagesForContact(contactId: String): List<MessageEntity> {
        return getMessagesWithoutExpirationForContact(contactId).filter { msg ->
            msg.rawEphemeralTtlSeconds > 0
        }
    }

    /** Overwrites message `id` content fields with wiped placeholder data and clears any reaction. */
    @Query("UPDATE messages SET textContent = :wipedText, imageBytes = :wipedImage, voiceBytes = :wipedVoice, reaction = NULL WHERE id = :id")
    suspend fun wipeMessageContent(id: Long, wipedText: EncryptedText?, wipedImage: EncryptedBlob?, wipedVoice: EncryptedBlob? = null)

    /** Updates the encrypted `reaction` column for message `id`. */
    @Query("UPDATE messages SET reaction = :reaction WHERE id = :id")
    suspend fun updateMessageReactionById(id: Long, reaction: EncryptedText?)

    /** Convenience overload encrypting plaintext `reaction` with row/column AAD and updating message `id`. */
    suspend fun updateMessageReactionById(id: Long, reaction: String?) {
        val msg = getMessageById(id) ?: return
        val encReaction = reaction?.let {
            EncryptedText(it, "messages", msg.messageRowId, "reaction")
        }
        updateMessageReactionById(id, encReaction)
    }

    /** Updates the encrypted `reaction` column for the message identified by `(contactId, seqEpoch, seqNum, isOutgoing)`. */
    @Query("UPDATE messages SET reaction = :reaction WHERE contactId = :contactId AND seqEpoch = :seqEpoch AND seqNum = :seqNum AND isOutgoing = :isOutgoing")
    suspend fun updateMessageReaction(contactId: String, seqEpoch: Int, seqNum: Int, isOutgoing: Boolean, reaction: EncryptedText?)

    /** Convenience overload encrypting plaintext `reaction` with row/column AAD and updating the matching message. */
    suspend fun updateMessageReaction(contactId: String, seqEpoch: Int, seqNum: Int, isOutgoing: Boolean, reaction: String?) {
        val rowId = MessageEntity.computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing)
        val encReaction = reaction?.let {
            EncryptedText(it, "messages", rowId, "reaction")
        }
        updateMessageReaction(contactId, seqEpoch, seqNum, isOutgoing, encReaction)
    }

    /** Returns the first message matching `contactId`, `seqEpoch`, and `seqNum`, or `null`. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND seqEpoch = :seqEpoch AND seqNum = :seqNum LIMIT 1")
    suspend fun getMessageByContactAndSeq(contactId: String, seqEpoch: Int, seqNum: Int): MessageEntity?

    /** Finds up to 2 candidate messages for applying a reaction matching `contactId` and `seqNum` with optional epoch/direction filters. */
    @Query("""
        SELECT * FROM messages WHERE contactId = :contactId AND seqNum = :seqNum
        AND (:seqEpoch IS NULL OR seqEpoch = :seqEpoch)
        AND (:isOutgoing IS NULL OR isOutgoing = :isOutgoing)
        LIMIT 2
    """)
    suspend fun findReactionTargets(
        contactId: String,
        seqNum: Int,
        seqEpoch: Int? = null,
        isOutgoing: Boolean? = null
    ): List<MessageEntity>

    /** Looks up a message by `(contactId, seqEpoch, seqNum)` regardless of direction and updates its encrypted reaction. */
    suspend fun updateMessageReactionAnyDirection(contactId: String, seqEpoch: Int, seqNum: Int, reaction: String?) {
        val msg = getMessageByContactAndSeq(contactId, seqEpoch, seqNum) ?: return
        val rowId = MessageEntity.computeMessageRowId(contactId, seqEpoch, seqNum, msg.isOutgoing)
        val encReaction = reaction?.let {
            EncryptedText(it, "messages", rowId, "reaction")
        }
        updateMessageReaction(contactId, seqEpoch, seqNum, msg.isOutgoing, encReaction)
    }

    /** Deletes the message row with SQLite `id`. */
    @Query("DELETE FROM messages WHERE id = :id")
    suspend fun deleteMessageById(id: Long)

    /** Clears the per-slot Ed25519 signing seed for message `id` once no longer needed for tombstoning. */
    @Query("UPDATE messages SET slotEdSeed = NULL WHERE id = :id")
    suspend fun clearSlotEdSeed(id: Long)

    /** Clears both `ackRatchetKey` and `slotEdSeed` for message `id` after delivery/read completion or expiry. */
    @Query("UPDATE messages SET ackRatchetKey = NULL, slotEdSeed = NULL WHERE id = :id")
    suspend fun clearMessageKeyMaterial(id: Long)

    /** Clears retained `ackRatchetKey` and `slotEdSeed` columns across all messages belonging to `contactId`. */
    @Query("UPDATE messages SET ackRatchetKey = NULL, slotEdSeed = NULL WHERE contactId = :contactId")
    suspend fun clearKeyMaterialForContact(contactId: String)

    /** Returns all messages that still retain either `ackRatchetKey` or `slotEdSeed`. */
    @Query("SELECT * FROM messages WHERE ackRatchetKey IS NOT NULL OR slotEdSeed IS NOT NULL")
    suspend fun getMessagesWithRetainedKeyMaterial(): List<MessageEntity>
}


/**
 * Cached Mainline Kademlia DHT peer endpoint persisted for fast warm bootstrap across restarts.
 */
@Entity(
    tableName = "dht_node_cache",
    primaryKeys = ["ip", "port"],
    indices = [
        Index(value = ["rttMs"]),
        Index(value = ["lastSeen"])
    ]
)
data class DhtNodeCacheEntity(
    /** IPv4 or IPv6 address of the cached DHT node. */
    val ip: String,
    /** UDP port of the cached DHT node. */
    val port: Int,
    /** Epoch millisecond timestamp when this node last responded. */
    val lastSeen: Long = System.currentTimeMillis(),
    /** Measured round-trip latency in milliseconds (`0` when unmeasured). */
    val rttMs: Long = 0L,
    /** Optional 40-character hex-encoded 20-byte Kademlia node ID. */
    val nodeIdHex: String? = null
)

/**
 * Room DAO for querying, inserting, and trimming cached DHT routing nodes.
 */
@Dao
interface DhtNodeCacheDao {
    /** Returns up to `limit` cached nodes ordered by lowest positive `rttMs` then newest `lastSeen`. */
    @Query("SELECT * FROM dht_node_cache ORDER BY CASE WHEN rttMs <= 0 THEN 999999 ELSE rttMs END ASC, lastSeen DESC LIMIT :limit")
    suspend fun getFastestNodes(limit: Int = 40): List<DhtNodeCacheEntity>

    /** Returns all cached nodes ordered by lowest positive `rttMs` then newest `lastSeen`. */
    @Query("SELECT * FROM dht_node_cache ORDER BY CASE WHEN rttMs <= 0 THEN 999999 ELSE rttMs END ASC, lastSeen DESC")
    suspend fun getAllNodes(): List<DhtNodeCacheEntity>

    /** Returns the cached node matching `ip` and `port`, or `null` if absent. */
    @Query("SELECT * FROM dht_node_cache WHERE ip = :ip AND port = :port LIMIT 1")
    suspend fun getNode(ip: String, port: Int): DhtNodeCacheEntity?

    /** Inserts or replaces a single `DhtNodeCacheEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(node: DhtNodeCacheEntity)

    /** Inserts or replaces a batch of `DhtNodeCacheEntity` rows. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdateAll(nodes: List<DhtNodeCacheEntity>)

    /** Deletes the cached node at `ip` and `port`. */
    @Query("DELETE FROM dht_node_cache WHERE ip = :ip AND port = :port")
    suspend fun deleteNode(ip: String, port: Int)

    /** Atomically inserts/updates `node` and trims the cache down to the `maxCount` fastest nodes. */
    @Transaction
    suspend fun upsertAndTrim(node: DhtNodeCacheEntity, maxCount: Int = 40) {
        insertOrUpdate(node)
        val all = getAllNodes()
        if (all.size > maxCount) {
            val toRemove = all.drop(maxCount)
            for (item in toRemove) {
                deleteNode(item.ip, item.port)
            }
        }
    }

    /** Atomically trims the cached node table to retain at most `maxCount` fastest nodes. */
    @Transaction
    suspend fun trimToFastest(maxCount: Int = 40) {
        val all = getAllNodes()
        if (all.size > maxCount) {
            val toRemove = all.drop(maxCount)
            for (item in toRemove) {
                deleteNode(item.ip, item.port)
            }
        }
    }

    /** Deletes all entries from `dht_node_cache`. */
    @Query("DELETE FROM dht_node_cache")
    suspend fun clearAll()

    /** Returns the total number of cached DHT nodes. */
    @Query("SELECT COUNT(*) FROM dht_node_cache")
    suspend fun count(): Int
}

/**
 * Persisted group chat metadata storing encrypted group name, local sender identity,
 * outbound sender ratchet key/counter, and current group rekey epoch.
 */
@Entity(tableName = "groups")
data class GroupEntity(
    /** Unique group identifier. */
    @PrimaryKey
    val groupId: String,
    /** Encrypted group display name bound to `groups.groupName`. */
    val groupName: EncryptedText,
    /** Local user's member identifier within this group. */
    val myMemberId: String,
    /** Encrypted outbound group sender chain key bound to `groups.myChainKeyOut`. */
    val myChainKeyOut: EncryptedBlob,
    /** Monotonic counter for the next outbound group sender ratchet message slot. */
    val myCounterOut: Int,
    /** Current group epoch incremented upon periodic rekeys or member departures. */
    val groupEpoch: Long = 0L,
    /** Epoch millisecond timestamp when this group was created or joined. */
    val createdAt: Long = System.currentTimeMillis(),
    /** Epoch millisecond timestamp of the most recent group activity. */
    val lastActive: Long = System.currentTimeMillis(),
    /** Whether the local user is still an active participant in this group. */
    val isActive: Boolean = true
) {
    /**
     * Convenience constructor accepting plaintext `groupName` and raw `myChainKeyOut` bytes
     * and binding them with `MAGIC_ROW_BOUND_V2` AAD for `groups`.
     */
    @Ignore
    constructor(
        groupId: String,
        groupName: String,
        myMemberId: String,
        myChainKeyOut: ByteArray,
        myCounterOut: Int,
        groupEpoch: Long = 0L,
        createdAt: Long = System.currentTimeMillis(),
        lastActive: Long = System.currentTimeMillis(),
        isActive: Boolean = true
    ) : this(
        groupId = groupId,
        groupName = EncryptedText(groupName, "groups", groupId, "groupName"),
        myMemberId = myMemberId,
        myChainKeyOut = EncryptedBlob(myChainKeyOut, "groups", groupId, "myChainKeyOut"),
        myCounterOut = myCounterOut,
        groupEpoch = groupEpoch,
        createdAt = createdAt,
        lastActive = lastActive,
        isActive = isActive
    )

    /**
     * Convenience constructor accepting plaintext `groupName` and a pre-wrapped `EncryptedBlob`
     * (normalizing unbound or legacy columnless bindings to `groups.myChainKeyOut`).
     */
    @Ignore
    constructor(
        groupId: String,
        groupName: String,
        myMemberId: String,
        myChainKeyOut: EncryptedBlob,
        myCounterOut: Int,
        groupEpoch: Long = 0L,
        createdAt: Long = System.currentTimeMillis(),
        lastActive: Long = System.currentTimeMillis(),
        isActive: Boolean = true
    ) : this(
        groupId = groupId,
        groupName = EncryptedText(groupName, "groups", groupId, "groupName"),
        myMemberId = myMemberId,
        myChainKeyOut = if ((myChainKeyOut.boundTable == null && myChainKeyOut.boundId == null && myChainKeyOut.boundColumn == null) ||
            (myChainKeyOut.boundTable == "groups" && myChainKeyOut.boundId == groupId && myChainKeyOut.boundColumn == null)
        ) EncryptedBlob(myChainKeyOut.raw, "groups", groupId, "myChainKeyOut") else myChainKeyOut,
        myCounterOut = myCounterOut,
        groupEpoch = groupEpoch,
        createdAt = createdAt,
        lastActive = lastActive,
        isActive = isActive
    )

    init {
        validateRowBinding()
    }

    /** Verifies `MAGIC_ROW_BOUND_V2` bindings for `myChainKeyOut` and `groupName`. */
    fun validateRowBinding() {
        myChainKeyOut.validateRowBinding("groups", groupId, "myChainKeyOut", "myChainKeyOut")
        groupName.validateRowBinding("groups", groupId, "groupName", "groupName")
    }

    /** Plaintext group display name unwrapped from `groupName`. */
    val rawGroupName: String get() = groupName.raw
    /** Raw outbound sender chain key bytes unwrapped from `myChainKeyOut`. */
    val rawMyChainKeyOut: ByteArray get() = myChainKeyOut.raw

    /**
     * Zeroes the in-memory outbound group sender chain key buffer.
     */
    fun zeroSensitiveMemory() {
        myChainKeyOut.zeroSensitiveMemory()
    }

    /** Compares all group entity fields. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GroupEntity) return false
        return groupId == other.groupId &&
                groupName == other.groupName &&
                myMemberId == other.myMemberId &&
                myChainKeyOut == other.myChainKeyOut &&
                myCounterOut == other.myCounterOut &&
                groupEpoch == other.groupEpoch &&
                createdAt == other.createdAt &&
                lastActive == other.lastActive &&
                isActive == other.isActive
    }

    /** Returns the hash code of `groupId`. */
    override fun hashCode(): Int = groupId.hashCode()
}

/**
 * Persisted member of a group chat storing their inbound sender ratchet state and replay bitmap.
 */
@Entity(
    tableName = "group_members",
    primaryKeys = ["groupId", "memberId"],
    indices = [
        Index(value = ["groupId"]),
        Index(value = ["contactId"])
    ]
)
data class GroupMemberEntity(
    /** Identifier of the parent group in `groups`. */
    val groupId: String,
    /** Member identifier within the group. */
    val memberId: String,
    /** Optional linked 1-on-1 contact ID in `contacts` for sending rekey/invite frames. */
    val contactId: String? = null,
    /** Encrypted member display name bound to `group_members.memberName`. */
    val memberName: EncryptedText,
    /** Encrypted inbound sender chain key for this member bound to `group_members.chainKeyIn`. */
    val chainKeyIn: EncryptedBlob,
    /** Highest contiguous inbound ratchet counter processed from this member. */
    val counterIn: Int,
    /** Base sequence number of the 1024-bit inbound replay-protection sliding window. */
    val receivedBitmapBase: Int = 0,
    /** 128-byte (1024-bit) sliding-window bitmap tracking received messages from this member. */
    val receivedBitmap: ByteArray = ByteArray(128),
    /** Epoch millisecond timestamp when this member joined the group. */
    val joinedAt: Long = System.currentTimeMillis(),
    /** Whether this member is currently active in the group. */
    val isActive: Boolean = true
) {
    /**
     * Convenience constructor accepting plaintext `memberName` and raw `chainKeyIn` bytes
     * and binding them with `MAGIC_ROW_BOUND_V2` AAD for `group_members`.
     */
    @Ignore
    constructor(
        groupId: String,
        memberId: String,
        contactId: String? = null,
        memberName: String,
        chainKeyIn: ByteArray,
        counterIn: Int,
        receivedBitmapBase: Int = 0,
        receivedBitmap: ByteArray = ByteArray(128),
        joinedAt: Long = System.currentTimeMillis(),
        isActive: Boolean = true
    ) : this(
        groupId = groupId,
        memberId = memberId,
        contactId = contactId,
        memberName = EncryptedText(memberName, "group_members", "${groupId}_${memberId}", "memberName"),
        chainKeyIn = EncryptedBlob(chainKeyIn, "group_members", "${groupId}_${memberId}", "chainKeyIn"),
        counterIn = counterIn,
        receivedBitmapBase = receivedBitmapBase,
        receivedBitmap = receivedBitmap,
        joinedAt = joinedAt,
        isActive = isActive
    )

    /**
     * Convenience constructor accepting plaintext `memberName` and a pre-wrapped `EncryptedBlob`
     * (normalizing unbound or legacy columnless bindings to `group_members.chainKeyIn`).
     */
    @Ignore
    constructor(
        groupId: String,
        memberId: String,
        contactId: String? = null,
        memberName: String,
        chainKeyIn: EncryptedBlob,
        counterIn: Int,
        receivedBitmapBase: Int = 0,
        receivedBitmap: ByteArray = ByteArray(128),
        joinedAt: Long = System.currentTimeMillis(),
        isActive: Boolean = true
    ) : this(
        groupId = groupId,
        memberId = memberId,
        contactId = contactId,
        memberName = EncryptedText(memberName, "group_members", "${groupId}_${memberId}", "memberName"),
        chainKeyIn = if ((chainKeyIn.boundTable == null && chainKeyIn.boundId == null && chainKeyIn.boundColumn == null) ||
            (chainKeyIn.boundTable == "group_members" && chainKeyIn.boundId == "${groupId}_${memberId}" && chainKeyIn.boundColumn == null)
        ) EncryptedBlob(chainKeyIn.raw, "group_members", "${groupId}_${memberId}", "chainKeyIn") else chainKeyIn,
        counterIn = counterIn,
        receivedBitmapBase = receivedBitmapBase,
        receivedBitmap = receivedBitmap,
        joinedAt = joinedAt,
        isActive = isActive
    )

    init {
        validateRowBinding()
    }

    /** Verifies `MAGIC_ROW_BOUND_V2` bindings for `chainKeyIn` and `memberName`. */
    fun validateRowBinding() {
        val expectedId = "${groupId}_${memberId}"
        chainKeyIn.validateRowBinding("group_members", expectedId, "chainKeyIn", "chainKeyIn")
        memberName.validateRowBinding("group_members", expectedId, "memberName", "memberName")
    }

    /** Plaintext member display name unwrapped from `memberName`. */
    val rawMemberName: String get() = memberName.raw
    /** Raw inbound sender chain key bytes unwrapped from `chainKeyIn`. */
    val rawChainKeyIn: ByteArray get() = chainKeyIn.raw

    /**
     * Zeroes the in-memory inbound group member ratchet chain key buffer.
     */
    fun zeroSensitiveMemory() {
        chainKeyIn.zeroSensitiveMemory()
    }

    /** Compares all group member fields including `receivedBitmap` byte contents. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GroupMemberEntity) return false
        return groupId == other.groupId &&
                memberId == other.memberId &&
                contactId == other.contactId &&
                memberName == other.memberName &&
                chainKeyIn == other.chainKeyIn &&
                counterIn == other.counterIn &&
                receivedBitmapBase == other.receivedBitmapBase &&
                receivedBitmap.contentEquals(other.receivedBitmap) &&
                joinedAt == other.joinedAt &&
                isActive == other.isActive
    }

    /** Returns a hash code derived from `groupId` and `memberId`. */
    override fun hashCode(): Int {
        var result = groupId.hashCode()
        result = 31 * result + memberId.hashCode()
        return result
    }
}

/**
 * Room DAO for managing `GroupEntity` records and outbound group ratchet state.
 */
@Dao
interface GroupDao {
    /** Inserts or replaces a `GroupEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(group: GroupEntity)

    /** Returns the group with `groupId`, or `null` if not found. */
    @Query("SELECT * FROM groups WHERE groupId = :groupId LIMIT 1")
    suspend fun getGroupById(groupId: String): GroupEntity?

    /** Observes all active groups ordered by `lastActive` descending. */
    @Query("SELECT * FROM groups WHERE isActive = 1 ORDER BY lastActive DESC")
    fun getAllGroupsFlow(): Flow<List<GroupEntity>>

    /** Returns a snapshot of all active groups ordered by `lastActive` descending. */
    @Query("SELECT * FROM groups WHERE isActive = 1 ORDER BY lastActive DESC")
    suspend fun getAllActiveGroups(): List<GroupEntity>

    /** Updates outbound sender counter, encrypted `chainKeyOut`, and `lastActive` for `groupId`. */
    @Query("UPDATE groups SET myCounterOut = :counterOut, myChainKeyOut = :chainKeyOut, lastActive = :lastActive WHERE groupId = :groupId")
    suspend fun updateOutgoingState(groupId: String, counterOut: Int, chainKeyOut: EncryptedBlob, lastActive: Long = System.currentTimeMillis())

    /** Updates `groupEpoch`, outbound counter, encrypted `chainKeyOut`, and `lastActive` after a group rekey. */
    @Query("UPDATE groups SET groupEpoch = :epoch, myCounterOut = :counterOut, myChainKeyOut = :chainKeyOut, lastActive = :lastActive WHERE groupId = :groupId")
    suspend fun updateRekeyedState(groupId: String, epoch: Long, counterOut: Int, chainKeyOut: EncryptedBlob, lastActive: Long = System.currentTimeMillis())

    /** Convenience overload wrapping raw `chainKeyOut` bytes with Keystore AAD and updating outbound state for `groupId`. */
    suspend fun updateOutgoingState(groupId: String, counterOut: Int, chainKeyOut: ByteArray, lastActive: Long = System.currentTimeMillis()) {
        updateOutgoingState(groupId, counterOut, EncryptedBlob(chainKeyOut, "groups", groupId, "myChainKeyOut"), lastActive)
    }

    /** Convenience overload wrapping raw `chainKeyOut` bytes with Keystore AAD and updating rekeyed state for `groupId`. */
    suspend fun updateRekeyedState(groupId: String, epoch: Long, counterOut: Int, chainKeyOut: ByteArray, lastActive: Long = System.currentTimeMillis()) {
        updateRekeyedState(groupId, epoch, counterOut, EncryptedBlob(chainKeyOut, "groups", groupId, "myChainKeyOut"), lastActive)
    }

    /** Updates the `isActive` membership status for `groupId`. */
    @Query("UPDATE groups SET isActive = :isActive WHERE groupId = :groupId")
    suspend fun updateActiveStatus(groupId: String, isActive: Boolean)

    /** Deletes the group row for `groupId`. */
    @Query("DELETE FROM groups WHERE groupId = :groupId")
    suspend fun deleteGroup(groupId: String)
}

/**
 * Room DAO for managing `GroupMemberEntity` records and per-member inbound ratchet states.
 */
@Dao
interface GroupMemberDao {
    /** Inserts or replaces a single `GroupMemberEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(member: GroupMemberEntity)

    /** Inserts or replaces a list of `GroupMemberEntity` rows. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdateAll(members: List<GroupMemberEntity>)

    /** Returns the member `(groupId, memberId)`, or `null` if absent. */
    @Query("SELECT * FROM group_members WHERE groupId = :groupId AND memberId = :memberId LIMIT 1")
    suspend fun getMember(groupId: String, memberId: String): GroupMemberEntity?

    /** Returns all active members of `groupId`. */
    @Query("SELECT * FROM group_members WHERE groupId = :groupId AND isActive = 1")
    suspend fun getMembersForGroup(groupId: String): List<GroupMemberEntity>

    /** Observes all active members of `groupId` as a reactive `Flow`. */
    @Query("SELECT * FROM group_members WHERE groupId = :groupId AND isActive = 1")
    fun getMembersForGroupFlow(groupId: String): Flow<List<GroupMemberEntity>>

    /** Updates inbound ratchet counter, encrypted `chainKeyIn`, and replay bitmap for `(groupId, memberId)`. */
    @Query("UPDATE group_members SET counterIn = :counterIn, chainKeyIn = :chainKeyIn, receivedBitmapBase = :bitmapBase, receivedBitmap = :bitmap WHERE groupId = :groupId AND memberId = :memberId")
    suspend fun updateMemberIncomingStateWithBitmap(
        groupId: String,
        memberId: String,
        counterIn: Int,
        chainKeyIn: EncryptedBlob,
        bitmapBase: Int,
        bitmap: ByteArray
    )

    /** Convenience overload wrapping raw `chainKeyIn` bytes with Keystore AAD and updating member inbound state. */
    suspend fun updateMemberIncomingStateWithBitmap(
        groupId: String,
        memberId: String,
        counterIn: Int,
        chainKeyIn: ByteArray,
        bitmapBase: Int,
        bitmap: ByteArray
    ) {
        updateMemberIncomingStateWithBitmap(
            groupId = groupId,
            memberId = memberId,
            counterIn = counterIn,
            chainKeyIn = EncryptedBlob(chainKeyIn, "group_members", "${groupId}_${memberId}", "chainKeyIn"),
            bitmapBase = bitmapBase,
            bitmap = bitmap
        )
    }

    /** Marks member `(groupId, memberId)` as inactive (`isActive = 0`). */
    @Query("UPDATE group_members SET isActive = 0 WHERE groupId = :groupId AND memberId = :memberId")
    suspend fun markMemberInactive(groupId: String, memberId: String)

    /** Deletes member `(groupId, memberId)` from `group_members`. */
    @Query("DELETE FROM group_members WHERE groupId = :groupId AND memberId = :memberId")
    suspend fun deleteMember(groupId: String, memberId: String)

    /** Deletes all member rows belonging to `groupId`. */
    @Query("DELETE FROM group_members WHERE groupId = :groupId")
    suspend fun deleteMembersForGroup(groupId: String)
}

/**
 * Persisted group chat poll definition with encrypted creator metadata, question, and option list.
 */
@Entity(
    tableName = "polls",
    indices = [
        Index(value = ["groupId"])
    ]
)
data class PollEntity(
    /** Unique poll identifier. */
    @PrimaryKey
    val pollId: String,
    /** Group identifier in which this poll was created. */
    val groupId: String,
    /** Encrypted member ID of the poll creator bound to `polls.creatorMemberId`. */
    val creatorMemberId: EncryptedText,
    /** Encrypted display name of the poll creator bound to `polls.creatorName`. */
    val creatorName: EncryptedText,
    /** Encrypted poll question text bound to `polls.question`. */
    val question: EncryptedText,
    /** Encrypted JSON array string of answer options bound to `polls.optionsJson`. */
    val optionsJson: EncryptedText,
    /** Whether voters can select multiple options (`true`) or a single option (`false`). */
    val isMultiChoice: Boolean,
    /** Epoch millisecond timestamp when voting closes (`0` or future timestamp). */
    val expirationTimestamp: Long,
    /** Epoch millisecond timestamp when the poll was created. */
    val createdAt: Long = System.currentTimeMillis(),
    /** Whether the poll has been explicitly closed. */
    val isClosed: Boolean = false
) {
    /**
     * Convenience constructor accepting plaintext strings and wrapping them with `MAGIC_ROW_BOUND_V2`
     * row/column bindings for `polls`.
     */
    @Ignore
    constructor(
        pollId: String,
        groupId: String,
        creatorMemberId: String,
        creatorName: String,
        question: String,
        optionsJson: String,
        isMultiChoice: Boolean,
        expirationTimestamp: Long,
        createdAt: Long = System.currentTimeMillis(),
        isClosed: Boolean = false
    ) : this(
        pollId = pollId,
        groupId = groupId,
        creatorMemberId = EncryptedText(creatorMemberId, "polls", pollId, "creatorMemberId"),
        creatorName = EncryptedText(creatorName, "polls", pollId, "creatorName"),
        question = EncryptedText(question, "polls", pollId, "question"),
        optionsJson = EncryptedText(optionsJson, "polls", pollId, "optionsJson"),
        isMultiChoice = isMultiChoice,
        expirationTimestamp = expirationTimestamp,
        createdAt = createdAt,
        isClosed = isClosed
    )

    init {
        validateRowBinding()
    }

    /** Verifies `MAGIC_ROW_BOUND_V2` bindings for `creatorMemberId`, `creatorName`, `question`, and `optionsJson`. */
    fun validateRowBinding() {
        creatorMemberId.validateRowBinding("polls", pollId, "creatorMemberId", "creatorMemberId")
        creatorName.validateRowBinding("polls", pollId, "creatorName", "creatorName")
        question.validateRowBinding("polls", pollId, "question", "question")
        optionsJson.validateRowBinding("polls", pollId, "optionsJson", "optionsJson")
    }

    /** Plaintext creator member ID unwrapped from `creatorMemberId`. */
    val rawCreatorMemberId: String get() = creatorMemberId.raw
    /** Plaintext creator display name unwrapped from `creatorName`. */
    val rawCreatorName: String get() = creatorName.raw
    /** Plaintext poll question unwrapped from `question`. */
    val rawQuestion: String get() = question.raw
    /** Plaintext JSON array of poll options unwrapped from `optionsJson`. */
    val rawOptionsJson: String get() = optionsJson.raw

    /** Parsed list of poll option strings decoded from `optionsJson` (or empty list on malformed JSON). */
    val optionsList: List<String>
        get() = try {
            val array = org.json.JSONArray(optionsJson.raw)
            val list = mutableListOf<String>()
            for (i in 0 until array.length()) {
                list.add(array.getString(i))
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
}

/**
 * Persisted member vote on a group poll with Keystore-encrypted voter name, selection bitmask, and timestamp.
 */
@Entity(
    tableName = "poll_votes",
    primaryKeys = ["pollId", "memberId"],
    indices = [
        Index(value = ["pollId"])
    ]
)
data class PollVoteEntity(
    /** Identifier of the parent poll in `polls`. */
    val pollId: String,
    /** Group member ID of the voter. */
    val memberId: String,
    /** Encrypted display name of the voter bound to `poll_votes.memberName`. */
    val memberName: EncryptedText,
    /** Encrypted bitmask of selected option indices bound to `poll_votes.selectedBitmask`. */
    val selectedBitmask: EncryptedLong,
    /** Encrypted UTC epoch millisecond timestamp of the vote bound to `poll_votes.voteTimestamp`. */
    val voteTimestamp: EncryptedLong
) {
    /** Row-ID helpers for binding encrypted `poll_votes` columns. */
    companion object {
        /** Computes the deterministic `MAGIC_ROW_BOUND_V2` row ID for `(pollId, memberId)`. */
        fun computeVoteRowId(pollId: String, memberId: String): String = "${pollId}_${memberId}"
    }

    /**
     * Convenience constructor accepting plaintext `memberName` and unencrypted vote primitives
     * and binding them with `MAGIC_ROW_BOUND_V2` AAD for `poll_votes`.
     */
    @Ignore
    constructor(
        pollId: String,
        memberId: String,
        memberName: String,
        selectedBitmask: Int,
        voteTimestamp: Long
    ) : this(
        pollId = pollId,
        memberId = memberId,
        memberName = EncryptedText(memberName, "poll_votes", computeVoteRowId(pollId, memberId), "memberName"),
        selectedBitmask = EncryptedLong(selectedBitmask.toLong(), "poll_votes", computeVoteRowId(pollId, memberId), "selectedBitmask"),
        voteTimestamp = EncryptedLong(voteTimestamp, "poll_votes", computeVoteRowId(pollId, memberId), "voteTimestamp")
    )

    init {
        validateRowBinding()
    }

    /** Verifies `MAGIC_ROW_BOUND_V2` bindings for `memberName`, `selectedBitmask`, and `voteTimestamp`. */
    fun validateRowBinding() {
        val expectedId = computeVoteRowId(pollId, memberId)
        memberName.validateRowBinding("poll_votes", expectedId, "memberName", "memberName")
        selectedBitmask.validateRowBinding("poll_votes", expectedId, "selectedBitmask", "selectedBitmask")
        voteTimestamp.validateRowBinding("poll_votes", expectedId, "voteTimestamp", "voteTimestamp")
    }

    /** Plaintext voter display name unwrapped from `memberName`. */
    val rawMemberName: String get() = memberName.raw
    /** Selected option bitmask unwrapped as an `Int` from `selectedBitmask`. */
    val rawSelectedBitmask: Int get() = selectedBitmask.toInt()
    /** Vote epoch millisecond timestamp unwrapped from `voteTimestamp`. */
    val rawVoteTimestamp: Long get() = voteTimestamp.raw
}

/**
 * Room DAO for creating, observing, voting on, and closing group polls.
 */
@Dao
interface PollDao {
    /** Inserts or replaces a `PollEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdatePoll(poll: PollEntity)

    /** Returns the poll matching `pollId`, or `null` if absent. */
    @Query("SELECT * FROM polls WHERE pollId = :pollId LIMIT 1")
    suspend fun getPoll(pollId: String): PollEntity?

    /** Observes the poll matching `pollId` as a reactive `Flow`. */
    @Query("SELECT * FROM polls WHERE pollId = :pollId LIMIT 1")
    fun getPollFlow(pollId: String): Flow<PollEntity?>

    /** Observes all polls belonging to `groupId` ordered by `createdAt` descending. */
    @Query("SELECT * FROM polls WHERE groupId = :groupId ORDER BY createdAt DESC")
    fun getPollsForGroupFlow(groupId: String): Flow<List<PollEntity>>

    /** Inserts or replaces a `PollVoteEntity`. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdateVote(vote: PollVoteEntity)

    /** Returns all recorded votes for `pollId`. */
    @Query("SELECT * FROM poll_votes WHERE pollId = :pollId")
    suspend fun getVotesForPoll(pollId: String): List<PollVoteEntity>

    /** Observes all recorded votes for `pollId` as a reactive `Flow`. */
    @Query("SELECT * FROM poll_votes WHERE pollId = :pollId")
    fun getVotesForPollFlow(pollId: String): Flow<List<PollVoteEntity>>

    /** Marks the poll matching `pollId` as closed (`isClosed = 1`). */
    @Query("UPDATE polls SET isClosed = 1 WHERE pollId = :pollId")
    suspend fun closePoll(pollId: String)
}

