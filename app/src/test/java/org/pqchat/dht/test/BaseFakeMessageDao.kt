package org.pqchat.dht.test

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import org.pqchat.dht.data.db.EncryptedBlob
import org.pqchat.dht.data.db.EncryptedLong
import org.pqchat.dht.data.db.EncryptedText
import org.pqchat.dht.data.db.MessageDao
import org.pqchat.dht.data.db.MessageEntity
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

open class BaseFakeMessageDao : MessageDao {
    val messages = CopyOnWriteArrayList<MessageEntity>()
    private val idCounter = AtomicLong(1L)

    override fun getMessagesForContactFlow(contactId: String): Flow<List<MessageEntity>> =
        MutableStateFlow(messages.filter { it.contactId == contactId })

    override suspend fun insertMessage(message: MessageEntity): Long {
        val id = if (message.id != 0L) message.id else idCounter.getAndIncrement()
        messages.add(message.copy(id = id).snapshot())
        return id
    }

    override suspend fun updateStatus(id: Long, status: String) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) messages[idx] = messages[idx].copy(status = status)
    }

    override suspend fun updateMessageStatusAndSeq(id: Long, status: String, seqNum: Int) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            val old = messages[idx]
            if (old.seqNum == seqNum) {
                messages[idx] = old.copy(status = status)
                return
            }
            messages[idx] = MessageEntity(
                id = old.id,
                contactId = old.contactId,
                isOutgoing = old.isOutgoing,
                seqEpoch = old.seqEpoch,
                seqNum = seqNum,
                ackNum = old.ackNum,
                timestamp = old.timestamp,
                textContent = old.rawTextContent,
                imageBytes = old.rawImageBytes,
                status = status,
                retryCount = old.retryCount,
                lastAttemptTimestamp = old.lastAttemptTimestamp,
                ackTarget = old.ackTarget,
                ackRatchetKey = old.rawAckRatchetKey,
                slotTarget = old.slotTarget,
                slotEdSeed = old.rawSlotEdSeed,
                senderMemberId = old.rawSenderMemberId,
                senderName = old.rawSenderName,
                ephemeralTtlSeconds = old.rawEphemeralTtlSeconds,
                expiresAtTimestamp = old.rawExpiresAtTimestamp,
                reaction = old.rawReaction,
                voiceBytes = old.rawVoiceBytes,
                voiceDurationMs = old.voiceDurationMs,
                pollId = old.pollId,
                replyToSeqEpoch = old.rawReplyToSeqEpoch,
                replyToSeqNum = old.rawReplyToSeqNum,
                sqiSignRequested = old.sqiSignRequested,
                sqiSignVerified = old.sqiSignVerified
            )
        }
    }

    override suspend fun updateMessageRetry(id: Long, status: String, retryCount: Int, timestamp: Long) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) messages[idx] =
            messages[idx].copy(status = status, retryCount = retryCount, lastAttemptTimestamp = timestamp)
    }

    override suspend fun getQueuedMessagesForContact(contactId: String): List<MessageEntity> =
        messages.filter { it.contactId == contactId && it.isOutgoing && it.status == "QUEUED" }.sortedBy { it.id }

    override suspend fun getAllQueuedMessages(): List<MessageEntity> =
        messages.filter { it.isOutgoing && it.status == "QUEUED" }.sortedBy { it.id }

    override suspend fun updateStatusForSeq(contactId: String, seqNum: Int, isOutgoing: Boolean, status: String) {
        val idx = messages.indexOfFirst { it.contactId == contactId && it.seqNum == seqNum && it.isOutgoing == isOutgoing }
        if (idx >= 0) messages[idx] = messages[idx].copy(status = status)
    }

    override suspend fun updateMessageStatusAndDirection(
        contactId: String,
        seqNum: Int,
        isOutgoing: Boolean,
        status: String
    ) {
        val idx = messages.indexOfFirst { it.contactId == contactId && it.seqNum == seqNum }
        if (idx >= 0) messages[idx] = messages[idx].copy(status = status, isOutgoing = isOutgoing)
    }

    override suspend fun normalizeConfirmedSelfNotes(contactId: String) {}

    override suspend fun deleteMessagesForContact(contactId: String) {
        messages.removeAll { it.contactId == contactId }
    }

    override suspend fun existsMessageWithEpoch(
        contactId: String,
        seqEpoch: Int,
        seqNum: Int,
        isOutgoing: Boolean
    ): Boolean =
        messages.any { it.contactId == contactId && it.seqEpoch == seqEpoch && it.seqNum == seqNum && it.isOutgoing == isOutgoing }

    override suspend fun existsMessageWithSlotTarget(slotTarget: ByteArray): Boolean =
        messages.any { it.slotTarget != null && it.slotTarget.contentEquals(slotTarget) }

    override suspend fun existsMessage(contactId: String, seqNum: Int, isOutgoing: Boolean): Boolean =
        messages.any { it.contactId == contactId && it.seqNum == seqNum && it.isOutgoing == isOutgoing }

    override suspend fun getPendingDeliveryMessagesForContact(contactId: String): List<MessageEntity> =
        messages.filter { it.contactId == contactId && it.isOutgoing && (it.status == "PENDING_DELIVERY" || it.status == "SENT_DHT") }
            .sortedBy { it.id }
            .map { it.snapshot() }

    override suspend fun getAllPendingDeliveryMessages(): List<MessageEntity> =
        messages.filter { it.isOutgoing && (it.status == "PENDING_DELIVERY" || it.status == "SENT_DHT") }
            .sortedBy { it.id }
            .map { it.snapshot() }

    override suspend fun getRecentIncomingMessagesForContact(contactId: String): List<MessageEntity> =
        messages.filter { it.contactId == contactId && !it.isOutgoing }
            .sortedByDescending { it.seqNum }
            .take(64)
            .map { it.snapshot() }

    override suspend fun getAwaitingAckOrReadMessagesForContact(contactId: String): List<MessageEntity> =
        messages.filter {
            it.contactId == contactId && it.isOutgoing &&
                (it.status == "PENDING_DELIVERY" || it.status == "SENT_DHT" || it.status == "DELIVERED")
        }.sortedBy { it.id }
            .map { it.snapshot() }

    override suspend fun getAllAwaitingAckOrReadMessages(): List<MessageEntity> =
        messages.filter {
            it.isOutgoing &&
                (it.status == "PENDING_DELIVERY" || it.status == "SENT_DHT" || it.status == "DELIVERED")
        }.sortedBy { it.id }
            .map { it.snapshot() }

    override suspend fun getMessageById(id: Long): MessageEntity? =
        messages.firstOrNull { it.id == id }?.snapshot()

    override suspend fun updateMessageForResend(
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
        textContent: EncryptedText?,
        imageBytes: EncryptedBlob?,
        replyToSeqEpoch: EncryptedLong?,
        replyToSeqNum: EncryptedLong?
    ) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            val old = messages[idx]
            val newRowId = MessageEntity.computeMessageRowId(old.contactId, old.seqEpoch, seqNum, old.isOutgoing)
            val updatedText = textContent ?: old.textContent?.raw?.let {
                EncryptedText(it, "messages", newRowId, "textContent")
            }
            val updatedImage = imageBytes ?: old.imageBytes?.raw?.let {
                EncryptedBlob(it, "messages", newRowId, "imageBytes")
            }
            val updatedEdSeed = slotEdSeed ?: old.slotEdSeed?.raw?.let {
                EncryptedBlob(it, "messages", newRowId, "slotEdSeed")
            }
            val updatedAckKey = ackRatchetKey ?: old.ackRatchetKey?.raw?.let {
                EncryptedBlob(it, "messages", newRowId, "ackRatchetKey")
            }
            val updatedSenderMemberId = old.senderMemberId?.raw?.let {
                EncryptedText(it, "messages", newRowId, "senderMemberId")
            }
            val updatedSenderName = old.senderName?.raw?.let {
                EncryptedText(it, "messages", newRowId, "senderName")
            }
            val updatedEphemeralTtl = EncryptedLong(old.rawEphemeralTtlSeconds, "messages", newRowId, "ephemeralTtlSeconds")
            val updatedExpiresAt = old.rawExpiresAtTimestamp?.let {
                EncryptedLong(it, "messages", newRowId, "expiresAtTimestamp")
            }
            val updatedReaction = old.rawReaction?.let {
                EncryptedText(it, "messages", newRowId, "reaction")
            }
            val updatedReplyEpoch = replyToSeqEpoch ?: old.rawReplyToSeqEpoch?.let {
                EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqEpoch")
            }
            val updatedReplyNum = replyToSeqNum ?: old.rawReplyToSeqNum?.let {
                EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqNum")
            }
            val updatedVoiceBytes = old.voiceBytes?.raw?.let {
                EncryptedBlob(it, "messages", newRowId, "voiceBytes")
            }
            messages[idx] = old.copy(
                status = status,
                seqNum = seqNum,
                ackNum = ackNum,
                timestamp = timestamp,
                slotTarget = slotTarget,
                slotEdSeed = updatedEdSeed,
                ackTarget = ackTarget,
                ackRatchetKey = updatedAckKey,
                retryCount = retryCount,
                textContent = updatedText,
                imageBytes = updatedImage,
                senderMemberId = updatedSenderMemberId,
                senderName = updatedSenderName,
                ephemeralTtlSeconds = updatedEphemeralTtl,
                expiresAtTimestamp = updatedExpiresAt,
                reaction = updatedReaction,
                voiceBytes = updatedVoiceBytes,
                replyToSeqEpoch = updatedReplyEpoch,
                replyToSeqNum = updatedReplyNum
            )
        }
    }

    override suspend fun getMessagesWithExpiration(): List<MessageEntity> =
        messages.filter { it.expiresAtTimestamp != null }.map { it.snapshot() }

    override suspend fun updateExpiresAtTimestampById(id: Long, expiresAt: EncryptedLong) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0 && messages[idx].expiresAtTimestamp == null) {
            messages[idx] = messages[idx].copy(expiresAtTimestamp = expiresAt)
        }
    }

    override suspend fun getMessagesWithoutExpirationForContact(contactId: String): List<MessageEntity> =
        messages.filter { it.contactId == contactId && it.expiresAtTimestamp == null }.map { it.snapshot() }

    override suspend fun getMessageByContactAndSeq(contactId: String, seqEpoch: Int, seqNum: Int): MessageEntity? =
        messages.firstOrNull { it.contactId == contactId && it.seqEpoch == seqEpoch && it.seqNum == seqNum }?.snapshot()

    override suspend fun findReactionTargets(
        contactId: String,
        seqNum: Int,
        seqEpoch: Int?,
        isOutgoing: Boolean?
    ): List<MessageEntity> = messages.asSequence().filter {
        it.contactId == contactId && it.seqNum == seqNum &&
            (seqEpoch == null || it.seqEpoch == seqEpoch) && (isOutgoing == null || it.isOutgoing == isOutgoing)
    }.take(2).map { it.snapshot() }.toList()

    override suspend fun getExpiredMessages(now: Long): List<MessageEntity> =
        messages.filter { it.expiresAtTimestamp != null && (it.rawExpiresAtTimestamp ?: Long.MAX_VALUE) <= now }

    override suspend fun markMessageReadAndStartTtl(id: Long, expiresAt: Long) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0 && messages[idx].expiresAtTimestamp == null) {
            val rowId = messages[idx].messageRowId
            messages[idx] = messages[idx].copy(
                expiresAtTimestamp = EncryptedLong(expiresAt, "messages", rowId, "expiresAtTimestamp")
            )
        }
    }

    override suspend fun getUnreadEphemeralMessagesForContact(contactId: String): List<MessageEntity> =
        messages.filter { it.contactId == contactId && it.rawEphemeralTtlSeconds > 0 && it.expiresAtTimestamp == null }

    override suspend fun wipeMessageContent(
        id: Long,
        wipedText: EncryptedText?,
        wipedImage: EncryptedBlob?,
        wipedVoice: EncryptedBlob?
    ) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            messages[idx] = messages[idx].copy(
                textContent = wipedText,
                imageBytes = wipedImage,
                voiceBytes = wipedVoice,
                reaction = null
            )
        }
    }

    private fun MessageEntity.snapshot(): MessageEntity = copy(
        imageBytes = imageBytes?.copy(raw = imageBytes.raw.copyOf()),
        ackRatchetKey = ackRatchetKey?.copy(raw = ackRatchetKey.raw.copyOf()),
        slotEdSeed = slotEdSeed?.copy(raw = slotEdSeed.raw.copyOf()),
        voiceBytes = voiceBytes?.copy(raw = voiceBytes.raw.copyOf())
    )

    override suspend fun deleteMessageById(id: Long) {
        messages.removeIf {
            val match = it.id == id
            if (match) it.zeroSensitiveMemory()
            match
        }
    }

    override suspend fun clearSlotEdSeed(id: Long) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            messages[idx].slotEdSeed?.zeroSensitiveMemory()
            messages[idx] = messages[idx].copy(slotEdSeed = null)
        }
    }

    override suspend fun clearMessageKeyMaterial(id: Long) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            messages[idx].ackRatchetKey?.zeroSensitiveMemory()
            messages[idx].slotEdSeed?.zeroSensitiveMemory()
            messages[idx] = messages[idx].copy(ackRatchetKey = null, slotEdSeed = null)
        }
    }

    override suspend fun clearKeyMaterialForContact(contactId: String) {
        for (idx in messages.indices) {
            val msg = messages[idx]
            if (msg.contactId == contactId) {
                msg.ackRatchetKey?.zeroSensitiveMemory()
                msg.slotEdSeed?.zeroSensitiveMemory()
                messages[idx] = msg.copy(ackRatchetKey = null, slotEdSeed = null)
            }
        }
    }

    override suspend fun getMessagesWithRetainedKeyMaterial(): List<MessageEntity> =
        messages.filter { it.ackRatchetKey != null || it.slotEdSeed != null }.map { it.snapshot() }

    override suspend fun updateMessageReactionById(id: Long, reaction: EncryptedText?) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            messages[idx] = messages[idx].copy(reaction = reaction)
        }
    }

    override suspend fun updateMessageReactionById(id: Long, reaction: String?) {
        val idx = messages.indexOfFirst { it.id == id }
        if (idx >= 0) {
            val enc = reaction?.let { EncryptedText(it, "messages", messages[idx].messageRowId, "reaction") }
            messages[idx] = messages[idx].copy(reaction = enc)
        }
    }

    override suspend fun updateMessageReaction(
        contactId: String,
        seqEpoch: Int,
        seqNum: Int,
        isOutgoing: Boolean,
        reaction: EncryptedText?
    ) {
        val idx = messages.indexOfFirst {
            it.contactId == contactId && it.seqEpoch == seqEpoch && it.seqNum == seqNum && it.isOutgoing == isOutgoing
        }
        if (idx >= 0) {
            messages[idx] = messages[idx].copy(reaction = reaction)
        }
    }

    override suspend fun updateMessageReaction(
        contactId: String,
        seqEpoch: Int,
        seqNum: Int,
        isOutgoing: Boolean,
        reaction: String?
    ) {
        val idx = messages.indexOfFirst {
            it.contactId == contactId && it.seqEpoch == seqEpoch && it.seqNum == seqNum && it.isOutgoing == isOutgoing
        }
        if (idx >= 0) {
            val enc = reaction?.let { EncryptedText(it, "messages", messages[idx].messageRowId, "reaction") }
            messages[idx] = messages[idx].copy(reaction = enc)
        }
    }

    override suspend fun updateMessageReactionAnyDirection(
        contactId: String,
        seqEpoch: Int,
        seqNum: Int,
        reaction: String?
    ) {
        val idx = messages.indexOfFirst {
            it.contactId == contactId && it.seqEpoch == seqEpoch && it.seqNum == seqNum
        }
        if (idx >= 0) {
            val enc = reaction?.let { EncryptedText(it, "messages", messages[idx].messageRowId, "reaction") }
            messages[idx] = messages[idx].copy(reaction = enc)
        }
    }
}

