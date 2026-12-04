package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.DirectSignatureKey
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.traffic.PacketClass

/**
 * Persists outgoing direct text messages and incoming text/ACK outbox writes atomically within a
 * Room database transaction before dispatching them to the DHT outbox publisher.
 */
internal class DurableDirectDelivery(private val ctx: ChatRepositoryContext) {
    /**
     * Atomically stores an outgoing text message in `PENDING_DELIVERY` status, enqueues its
     * coded DHT outbox records, and advances the contact's outgoing ratchet state.
     */
    suspend fun reserveText(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        frame: ByteArray,
        text: String,
        expiresAt: Long?,
        ephemeralTtlSeconds: Long,
        replyToSeqEpoch: Int?,
        replyToSeqNum: Int?,
        signed: Boolean,
        existing: MessageEntity? = null
    ) {
        val database = checkNotNull(ctx.database)
        val now = System.currentTimeMillis()
        val seq = slot.counter
        val contactId = contact.id
        database.withTransaction {
            val id = ctx.messageDao.insertMessage(MessageEntity(
                id = existing?.id ?: 0,
                contactId = contactId,
                isOutgoing = true,
                seqEpoch = seq / 65536,
                seqNum = seq,
                ackNum = contact.counterIn,
                timestamp = existing?.timestamp ?: now,
                textContent = text,
                status = "PENDING_DELIVERY",
                ackTarget = CoverAckProtocol.computeAckTarget(slot.msgKey, seq),
                ackRatchetKey = slot.msgKey,
                slotTarget = slot.target,
                slotEdSeed = slot.edPrivateKeySeed,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                expiresAtTimestamp = expiresAt,
                replyToSeqEpoch = replyToSeqEpoch,
                replyToSeqNum = replyToSeqNum,
                sqiSignRequested = signed
            ))
            val isVector = VectorSketchCodec.isVectorSketchWireText(text)
            val baseId = if (isVector) "direct-message/$contactId/$seq/vector" else "direct-message/$contactId/$seq"
            if (signed && existing != null) database.dhtOutboxDao().deleteForMessage(id)
            database.dhtOutboxDao().insertAll(
                ctx.buildCodedOutboxRecords(
                    baseId = baseId,
                    messageId = id,
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    packetClass = PacketClass.DIRECT_MESSAGE.name,
                    nextAttemptAt = now,
                    deadline = minOf(expiresAt ?: Long.MAX_VALUE, now + DELIVERY_WINDOW_MS),
                    remainingAttempts = MAX_ATTEMPTS,
                    coding = if (signed) AttachmentCoding.OFF else ctx.currentRecordCoding()
                )
            )
            ctx.contactDao.updateOutgoingState(contactId, seq + 1, slot.nextChainKey)
        }
        ctx.pendingAckQueue.removeForContact(contactId, contact.counterIn)
    }

    /**
     * Validates and atomically persists a decrypted incoming text frame, schedules its cover ACK
     * outbox records, updates the contact's incoming ratchet state and sliding-window bitmap, and
     * removes any consumed skipped-key entry.
     */
    suspend fun storeIncomingText(
        contact: ContactEntity,
        counter: Int,
        target: ByteArray,
        key: ByteArray,
        signingSeed: ByteArray,
        frame: BinaryFrameCodec.FrameMessage,
        bitmap: SlidingWindowBitmap,
        nextChainKey: ByteArray?,
        skipped: Boolean
    ): Boolean {
        val database = checkNotNull(ctx.database)
        if (frame.seqNum != (counter and 0xFFFF)) return false
        val decoded = frame.payload as BinaryFrameCodec.DecodedPayload.TextMessage
        val seqEpoch = counter / 65536
        val contactId = contact.id
        val inserted = database.withTransaction {
            val publicKey = decoded.sqiSignPublicKey
            var signatureVerified = false
            if (publicKey != null) {
                val dao = database.directSignatureKeyDao()
                val pinned = dao.get(contactId, inbound = true)
                if (pinned != null && !pinned.keyBytes.raw.contentEquals(publicKey)) return@withTransaction null
                signatureVerified = dao.isContactVerified(contactId) == true
                if (signatureVerified && pinned == null) {
                    check(dao.insert(DirectSignatureKey.bind(contactId, inbound = true, publicKey)) != -1L)
                }
            }
            val newMessage = !ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, counter, false)
            if (newMessage) {
                val targetAck = CoverAckProtocol.computeAckTarget(key, counter)
                val id = ctx.messageDao.insertMessage(MessageEntity(
                    contactId = contactId,
                    isOutgoing = false,
                    seqEpoch = seqEpoch,
                    seqNum = counter,
                    ackNum = frame.ackNum,
                    timestamp = frame.timestampUTC,
                    textContent = decoded.text,
                    status = "DELIVERED",
                    ackTarget = targetAck,
                    ackRatchetKey = key,
                    slotTarget = target,
                    slotEdSeed = signingSeed,
                    ephemeralTtlSeconds = decoded.ephemeralTtlSeconds,
                    replyToSeqEpoch = decoded.replyToSeqEpoch,
                    replyToSeqNum = decoded.replyToSeqNum,
                    sqiSignVerified = signatureVerified
                ))
                val now = System.currentTimeMillis()
                val ackSeed = CoverAckProtocol.deriveAckSeed(key, counter.toString())
                val ackPayload = CoverAckProtocol.createAckPayload(key, counter.toString(), counter)
                try {
                    database.dhtOutboxDao().insertAll(
                        ctx.buildCodedOutboxRecords(
                            baseId = "direct-ack/$contactId/$counter",
                            messageId = id,
                            target = targetAck,
                            frame = ackPayload,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            seed = ackSeed,
                            packetClass = PacketClass.BACKGROUND_COVER.name,
                            nextAttemptAt = now,
                            deadline = now + DELIVERY_WINDOW_MS,
                            remainingAttempts = MAX_ATTEMPTS
                        )
                    )
                } finally {
                    ackSeed.fill(0)
                    ackPayload.fill(0)
                }
            }
            bitmap.markReceived(counter)
            ctx.contactDao.updateIncomingStateWithBitmap(
                contactId,
                if (nextChainKey == null) contact.counterIn else counter + 1,
                nextChainKey ?: contact.rawChainKeyIn,
                bitmap.windowBase,
                bitmap.toByteArray()
            )
            if (skipped) ctx.skippedKeyDao?.deleteSkippedKey(contactId, counter)
            newMessage
        } ?: return false
        if (inserted) {
            ctx.onIncomingMessageDelivered?.invoke(contactId, decoded.text, false)
            ctx.repositoryScope.launch { ctx.outboxPublisher.pushDue() }
        }
        return true
    }

    private companion object {
        const val DELIVERY_WINDOW_MS = 48 * 60 * 60 * 1000L
        const val MAX_ATTEMPTS = 256
    }
}
