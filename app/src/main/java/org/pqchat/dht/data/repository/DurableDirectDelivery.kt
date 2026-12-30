package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import java.nio.ByteBuffer
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.DirectSignatureKey
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.PendingChunkTransferEntity
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.traffic.PacketClass

internal const val VOICE_TRANSFER_PREFIX = "voice/"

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
            val id = ctx.messageDao.insertMessage(
                MessageEntity(
                    id = existing?.id ?: 0,
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = seq / 65536,
                    seqNum = seq,
                    ackNum = contact.receivedBitmapBase,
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
                )
            )
            val isVector = VectorSketchCodec.isVectorSketchWireText(text)
            val baseId = if (isVector) "direct-message/$contactId/$seq/vector" else "direct-message/$contactId/$seq"
            if (signed && existing != null) database.dhtOutboxDao().deleteForMessage(id)
            val effectiveCoding = ctx.currentRecordCoding()
            val deadlineMs = minOf(expiresAt ?: Long.MAX_VALUE, now + DELIVERY_WINDOW_MS)
            val recordsToInsert = ctx.buildCodedOutboxRecords(
                baseId = baseId,
                messageId = id,
                target = slot.target,
                frame = frame,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                seed = slot.edPrivateKeySeed,
                packetClass = PacketClass.DIRECT_MESSAGE.name,
                nextAttemptAt = now,
                deadline = deadlineMs,
                remainingAttempts = MAX_ATTEMPTS,
                coding = effectiveCoding
            ).toMutableList()
            if (!signed && effectiveCoding == AttachmentCoding.OFF) {
                val fb1 = org.pqchat.dht.protocol.FallbackSlotDerivation.deriveFallbackSlot(
                    baseTarget = slot.target,
                    baseEdSeed = slot.edPrivateKeySeed,
                    attempt = 1
                )
                try {
                    val fbFrame = BinaryFrameCodec.repackAeadFrameForTarget(
                        key = slot.msgKey,
                        frame = frame,
                        originalTarget = slot.target,
                        newTarget = fb1.target,
                        direction = contact.outboundDirection
                    )
                    recordsToInsert.add(
                        DhtOutboxRecord.signed(
                            id = "$baseId/fallback-1",
                            messageId = id,
                            target = fb1.target,
                            value = fbFrame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            seed = fb1.edPrivateKeySeed,
                            packetClass = PacketClass.DIRECT_MESSAGE.name,
                            nextAttemptAt = Long.MAX_VALUE,
                            deadline = deadlineMs,
                            remainingAttempts = MAX_ATTEMPTS
                        )
                    )
                } finally {
                    fb1.zeroSensitiveMemory()
                }
            }
            database.dhtOutboxDao().insertAll(recordsToInsert)
            ctx.contactDao.updateOutgoingState(contactId, seq + 1, slot.nextChainKey)
        }
        ctx.clearPiggybackedAcks(contactId, contact.receivedBitmapBase)
    }

    /**
     * Reserves the clip and every segment in the same transaction as the outgoing ratchet.
     * DHT retries use the original signed records even after the app restarts.
     */
    suspend fun reserveVoice(contact: ContactEntity, message: MessageEntity) {
        val database = checkNotNull(ctx.database)
        val voice = checkNotNull(message.rawVoiceBytes)
        val duration = message.voiceDurationMs
        val replyEpoch = message.rawReplyToSeqEpoch
        val replySeq = message.rawReplyToSeqNum
        val segmentCapacity = if (replySeq == null) {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE
        } else {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY
        }
        val segmentCount = (voice.size + segmentCapacity - 1) / segmentCapacity
        require(segmentCount in 1..VoiceCodec.MAX_VOICE_NOTE_SEGMENTS)
        val now = System.currentTimeMillis()
        val clipId = CryptoUtils.secureRandom.nextLong()
        val coding = ctx.currentRecordCoding()
        val start = contact.counterOut
        var chain = contact.rawChainKeyOut.copyOf()
        try {
            database.withTransaction {
                var messageId = message.id
                for (index in 0 until segmentCount) {
                    val counter = start + index
                    val slot = RatchetChain.deriveSlot(chain, counter)
                    chain.fill(0)
                    chain = slot.nextChainKey
                    val offset = index * segmentCapacity
                    val end = minOf(voice.size, offset + segmentCapacity)
                    val segment = voice.copyOfRange(offset, end)
                    try {
                        if (index == 0) {
                            messageId = ctx.messageDao.insertMessage(
                                MessageEntity(
                                    id = message.id,
                                    contactId = contact.id,
                                    isOutgoing = true,
                                    seqEpoch = start / 65536,
                                    seqNum = start,
                                    ackNum = contact.receivedBitmapBase,
                                    timestamp = message.timestamp,
                                    voiceBytes = voice,
                                    voiceDurationMs = duration,
                                    status = "PENDING_DELIVERY",
                                    ackTarget = CoverAckProtocol.computeAckTarget(slot.msgKey, start),
                                    ackRatchetKey = slot.msgKey,
                                    slotTarget = slot.target,
                                    slotEdSeed = slot.edPrivateKeySeed,
                                    ephemeralTtlSeconds = message.rawEphemeralTtlSeconds,
                                    expiresAtTimestamp = message.rawExpiresAtTimestamp,
                                    replyToSeqEpoch = replyEpoch,
                                    replyToSeqNum = replySeq
                                )
                            )
                        }
                        val plaintext = BinaryFrameCodec.encodeVoiceNote(
                            seqNum = counter and 0xFFFF,
                            ackNum = contact.receivedBitmapBase and 0xFFFF,
                            timestampUTC = message.timestamp,
                            voiceClipId = clipId,
                            segmentIndex = index,
                            totalSegments = segmentCount,
                            durationMs = (
                                end.toLong() * duration / voice.size -
                                    offset.toLong() * duration / voice.size
                                ).toInt(),
                            codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
                            ephemeralTtlSeconds = message.rawEphemeralTtlSeconds,
                            voiceBytes = segment,
                            obfuscateTimestamp = true,
                            replyToSeqEpoch = replyEpoch,
                            replyToSeqNum = replySeq
                        )
                        val frame = try {
                            BinaryFrameCodec.packAeadFrame(
                                slot.msgKey,
                                plaintext,
                                slot.target,
                                contact.outboundDirection
                            )
                        } finally {
                            plaintext.fill(0)
                        }
                        database.dhtOutboxDao().insertAll(
                            ctx.buildCodedOutboxRecords(
                                baseId = "direct-message/${contact.id}/$counter/voice",
                                messageId = messageId,
                                target = slot.target,
                                frame = frame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                seed = slot.edPrivateKeySeed,
                                packetClass = PacketClass.DIRECT_MESSAGE.name,
                                nextAttemptAt = now,
                                deadline = minOf(message.rawExpiresAtTimestamp ?: Long.MAX_VALUE, now + DELIVERY_WINDOW_MS),
                                remainingAttempts = MAX_ATTEMPTS,
                                coding = coding
                            )
                        )
                    } finally {
                        segment.fill(0)
                        slot.msgKey.fill(0)
                        slot.edPrivateKeySeed.fill(0)
                    }
                }
                ctx.contactDao.updateOutgoingState(contact.id, start + segmentCount, chain)
            }
        } finally {
            chain.fill(0)
        }
        ctx.clearPiggybackedAcks(contact.id, contact.receivedBitmapBase)
    }

    /**
     * Persists a received segment before committing its ratchet slot. A complete clip is
     * confirmed using its first slot even when the segments arrive out of order.
     */
    suspend fun storeVoiceSegment(
        contact: ContactEntity,
        counter: Int,
        target: ByteArray,
        key: ByteArray,
        signingSeed: ByteArray,
        frame: BinaryFrameCodec.FrameMessage,
        bitmap: SlidingWindowBitmap,
        nextChainKey: ByteArray?
    ): Boolean {
        val database = checkNotNull(ctx.database)
        val voice = frame.payload as BinaryFrameCodec.DecodedPayload.VoiceNote
        val index = voice.segmentIndex
        val count = voice.totalSegments
        val start = counter - index
        if (frame.seqNum != (counter and 0xFFFF) || count !in 1..VoiceCodec.MAX_VOICE_NOTE_SEGMENTS ||
            index !in 0 until count || start < 0 || voice.voiceBytes.isEmpty()
        ) {
            return false
        }
        val contactId = contact.id
        val transferId = "$VOICE_TRANSFER_PREFIX$contactId/$start/${voice.voiceClipId}"
        val now = System.currentTimeMillis()
        var deliveredDuration: Int? = null
        val accepted = database.withTransaction {
            if (bitmap.isReceived(counter)) return@withTransaction true
            ctx.chunkDao.purgeExpiredTransfers(now)
            val stored = ctx.chunkDao.getPendingTransfer(transferId)
            try {
                if (stored != null && stored.totalChunks != count) return@withTransaction false
                bitmap.markReceived(counter)
                if (count == 1) {
                    persistIncomingVoice(
                        contactId, start, target, key, signingSeed, frame.ackNum,
                        frame.timestampUTC, voice, voice.voiceBytes, voice.durationMs,
                        selectiveAck = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                    )
                    deliveredDuration = voice.durationMs
                } else {
                    val bytes = ByteBuffer.allocate(Int.SIZE_BYTES + voice.voiceBytes.size)
                        .putInt(voice.durationMs).put(voice.voiceBytes).array()
                    try {
                        ctx.chunkDao.insertChunk(transferId, index, count, bytes)
                    } finally {
                        bytes.fill(0)
                    }
                    val indices = ctx.chunkDao.getExistingChunkIndices(transferId).toSet()
                    val missing = (0 until count).filterNot(indices::contains)
                    if (index == 0 || stored == null) {
                        ctx.chunkDao.insertPendingTransfer(
                            PendingChunkTransferEntity(
                                transferId = transferId,
                                contactId = contactId,
                                seqNum = start,
                                totalChunks = count,
                                missingIndices = missing,
                                baseEdSeed = if (index == 0) signingSeed else ByteArray(0),
                                baseMsgKey = if (index == 0) key else ByteArray(0),
                                direction = contact.inboundDirection,
                                ackNum = frame.ackNum,
                                timestampUTC = frame.timestampUTC,
                                expiresAt = now + DELIVERY_WINDOW_MS
                            )
                        )
                    } else {
                        ctx.chunkDao.updateMissingIndices(transferId, missing.joinToString(","))
                    }
                    if (missing.isEmpty()) {
                        val head = checkNotNull(ctx.chunkDao.getPendingTransfer(transferId))
                        val chunks = ctx.chunkDao.getChunksForTransfer(transferId)
                        val clip = ByteBuffer.allocate(chunks.sumOf { it.rawData.size - Int.SIZE_BYTES })
                        try {
                            val duration = chunks.sumOf { chunk ->
                                val data = chunk.rawData
                                clip.put(data, Int.SIZE_BYTES, data.size - Int.SIZE_BYTES)
                                ByteBuffer.wrap(data).int
                            }
                            val pair = Ed25519Engine.generateKeyPairFromSeed(head.rawBaseEdSeed)
                            try {
                                persistIncomingVoice(
                                    contactId, start, Ed25519Engine.computeTarget(pair.publicKey),
                                    head.rawBaseMsgKey, head.rawBaseEdSeed, head.ackNum, head.timestampUTC,
                                    voice, clip.array(), duration,
                                    selectiveAck = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                                )
                            } finally {
                                pair.seed.fill(0)
                            }
                            deliveredDuration = duration
                            ctx.chunkDao.deleteChunks(transferId)
                            ctx.chunkDao.deletePendingTransfer(transferId)
                        } finally {
                            clip.array().fill(0)
                            chunks.forEach { it.zeroSensitiveMemory() }
                            head.zeroSensitiveMemory()
                        }
                    }
                }
                ctx.contactDao.updateIncomingStateWithBitmap(
                    contactId,
                    if (nextChainKey == null) contact.counterIn else counter + 1,
                    nextChainKey ?: contact.rawChainKeyIn,
                    bitmap.windowBase,
                    bitmap.toByteArray()
                )
                if (nextChainKey == null) ctx.skippedKeyDao?.deleteSkippedKey(contactId, counter)
                true
            } finally {
                stored?.zeroSensitiveMemory()
            }
        }
        if (accepted && nextChainKey != null) ctx.preWarmNextIncomingTarget(nextChainKey, counter + 1)
        deliveredDuration?.let { duration ->
            ctx.onIncomingMessageDelivered?.invoke(contactId, "Voice Note (${duration / 1000}s)", false)
            ctx.repositoryScope.launch { ctx.outboxPublisher.pushDue() }
        }
        return accepted
    }

    private suspend fun persistIncomingVoice(
        contactId: String,
        counter: Int,
        target: ByteArray,
        key: ByteArray,
        signingSeed: ByteArray,
        ackNum: Int,
        timestamp: Long,
        voice: BinaryFrameCodec.DecodedPayload.VoiceNote,
        bytes: ByteArray,
        duration: Int,
        selectiveAck: Pair<Int, Long>? = null
    ) {
        val epoch = counter / 65536
        if (ctx.messageDao.existsMessageWithEpoch(contactId, epoch, counter, false)) return
        val ackTarget = CoverAckProtocol.computeAckTarget(key, counter)
        val id = ctx.messageDao.insertMessage(
            MessageEntity(
                contactId = contactId,
                isOutgoing = false,
                seqEpoch = epoch,
                seqNum = counter,
                ackNum = ackNum,
                timestamp = timestamp,
                voiceBytes = bytes,
                voiceDurationMs = duration,
                status = "DELIVERED",
                ackTarget = ackTarget,
                ackRatchetKey = key,
                slotTarget = target,
                slotEdSeed = signingSeed,
                ephemeralTtlSeconds = voice.ephemeralTtlSeconds,
                replyToSeqEpoch = voice.replyToSeqEpoch,
                replyToSeqNum = voice.replyToSeqNum
            )
        )
        reserveAck(contactId, counter, id, key, ackTarget, selectiveAck)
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
            bitmap.markReceived(counter)
            if (newMessage) {
                val targetAck = CoverAckProtocol.computeAckTarget(key, counter)
                val id = ctx.messageDao.insertMessage(
                    MessageEntity(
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
                    )
                )
                reserveAck(
                    contactId = contactId,
                    counter = counter,
                    id = id,
                    key = key,
                    target = targetAck,
                    selectiveAck = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                )
            }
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

    private suspend fun reserveAck(
        contactId: String,
        counter: Int,
        id: Long,
        key: ByteArray,
        target: ByteArray,
        selectiveAck: Pair<Int, Long>? = null
    ) {
        val now = System.currentTimeMillis()
        var seed: ByteArray? = null
        var payload: ByteArray? = null
        try {
            val ackSeed = CoverAckProtocol.deriveAckSeed(key, counter.toString()).also { seed = it }
            val ackPayload = CoverAckProtocol.createAckPayload(
                ratchetKey = key,
                messageId = counter.toString(),
                seqNum = counter,
                selectiveAckBaseSeq = selectiveAck?.first,
                selectiveAckBitmap = selectiveAck?.second ?: 0L
            ).also { payload = it }
            checkNotNull(ctx.database).dhtOutboxDao().insertAll(
                ctx.buildCodedOutboxRecords(
                    baseId = "direct-ack/$contactId/$counter",
                    messageId = id,
                    target = target,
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
            seed?.fill(0)
            payload?.fill(0)
        }
    }

    private companion object {
        const val DELIVERY_WINDOW_MS = 48 * 60 * 60 * 1000L
        const val MAX_ATTEMPTS = 256
    }
}
