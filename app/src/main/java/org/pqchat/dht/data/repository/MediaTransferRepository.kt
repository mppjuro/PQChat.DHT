package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import kotlinx.coroutines.launch

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.ChunkEntity
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.PendingChunkTransferEntity
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.SignedFrameUnit
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.data.db.AttachmentBudgetReservation
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.RekeyCoordinator
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PendingAck
import org.pqchat.dht.traffic.PollingWorker
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Manages chunked image transfers (`0x05`), partial transfer resumption, download progress
 * tracking, and compact micro-voice notes (`0x09`) for 1-on-1 chats.
 */
internal class MediaTransferRepository(
    private val ctx: ChatRepositoryContext
) {
    /**
     * Loads persisted pending chunk transfers from the database and populates
     * `ctx.imageDownloadProgressFlow` with their current completion counts.
     */
    suspend fun loadPendingTransfersProgress() {
        try {
            val pending = ctx.chunkDao.getAllPendingTransfers()
            val map = mutableMapOf<String, ChatRepository.ImageDownloadProgress>()
            for (p in pending) {
                val count = ctx.chunkDao.countChunks(p.transferId)
                map[p.transferId] = ChatRepository.ImageDownloadProgress(
                    transferId = p.transferId,
                    contactId = p.contactId,
                    seqNum = p.seqNum,
                    receivedChunks = count,
                    totalChunks = p.totalChunks
                )
            }
            ctx.imageDownloadProgressFlow.value = map
        } catch (_: Exception) {}
    }

    /**
     * Encodes `pcm16Samples` with the LPC-10 voice codec and sends the resulting micro-voice note
     * to `contactId` with optional ephemeral TTL and reply metadata.
     */
    suspend fun sendVoiceNote(
        contactId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = withContext(Dispatchers.IO) {
        val durationMs = (pcm16Samples.size * 1000L / VoiceCodec.SAMPLE_RATE).toInt()
        val voiceBytes = VoiceCodec.encode(pcm16Samples)
        sendVoiceNote(contactId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    }

    /**
     * Splits pre-encoded `voiceBytes` into 1-3 Type `0x09` voice segments and dispatches them to
     * `contactId` via Poisson shaping, batch dual-stack transport, or coded DHT puts.
     */
    suspend fun sendVoiceNote(
        contactId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        if (voiceBytes.isEmpty()) return@withContext false
        val hasReply = replyToSeqEpoch != null && replyToSeqNum != null
        val maxSegmentSize = if (hasReply) {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY
        } else {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE
        }
        val totalSegments = ((voiceBytes.size + maxSegmentSize - 1) / maxSegmentSize).coerceIn(1, 3)
        val voiceClipId = CryptoUtils.secureRandom.nextLong()

        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null
            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID

            val initialCounter = contact.counterOut
            val seqEpoch = initialCounter / 65536
            val slot0 = RatchetChain.deriveSlot(contact.chainKeyOut, initialCounter)
            val targetAck0 = CoverAckProtocol.computeAckTarget(slot0.msgKey, "$initialCounter")

            val msgId = ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = seqEpoch,
                    seqNum = initialCounter,
                    ackNum = contact.counterIn,
                    timestamp = System.currentTimeMillis(),
                    voiceBytes = voiceBytes,
                    voiceDurationMs = durationMs,
                    status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                    ackTarget = targetAck0,
                    ackRatchetKey = slot0.msgKey,
                    slotTarget = slot0.target,
                    slotEdSeed = slot0.edPrivateKeySeed,
                    ephemeralTtlSeconds = ephemeralTtlSeconds,
                    expiresAtTimestamp = expiresAt,
                    replyToSeqEpoch = replyToSeqEpoch,
                    replyToSeqNum = replyToSeqNum
                )
            )

            var currentCounter = initialCounter
            var currentChainKey: ByteArray = contact.rawChainKeyOut
            var allSucceeded = true
            val segmentDurationMs = (durationMs / totalSegments).coerceAtLeast(1)
            val dualClient = ctx.dhtLeafNode as? DualStackDhtClient
            val useBatchDirectDispatch = dualClient != null && (!ctx.isStrictPoissonShaping() || isSelf) && !ctx.isRecordCodingEnabled()
            val preparedBatch = if (useBatchDirectDispatch) ArrayList<SignedFrameUnit>(totalSegments) else null
            val seedsToZero = if (useBatchDirectDispatch) ArrayList<ByteArray>(totalSegments) else null

            for (segIdx in 0 until totalSegments) {
                val offset = segIdx * maxSegmentSize
                val len = (voiceBytes.size - offset).coerceAtMost(maxSegmentSize)
                val segBytes = voiceBytes.copyOfRange(offset, offset + len)
                val thisSegDuration = if (segIdx == totalSegments - 1) {
                    durationMs - segmentDurationMs * (totalSegments - 1)
                } else {
                    segmentDurationMs
                }

                val slot = RatchetChain.deriveSlot(currentChainKey, currentCounter)
                val plaintext = BinaryFrameCodec.encodeVoiceNote(
                    seqNum = currentCounter and 0xFFFF,
                    ackNum = contact.counterIn and 0xFFFF,
                    timestampUTC = System.currentTimeMillis(),
                    voiceClipId = voiceClipId,
                    segmentIndex = segIdx,
                    totalSegments = totalSegments,
                    durationMs = thisSegDuration,
                    codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
                    ephemeralTtlSeconds = ephemeralTtlSeconds,
                    voiceBytes = segBytes,
                    obfuscateTimestamp = true,
                    replyToSeqEpoch = replyToSeqEpoch,
                    replyToSeqNum = replyToSeqNum
                )
                val frame = BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )

                currentCounter++
                currentChainKey = slot.nextChainKey

                if (ctx.isStrictPoissonShaping() && !isSelf) {
                    ctx.enqueueCodedFrame(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true,
                        seqNum = currentCounter - 1,
                        messageId = msgId,
                        contactId = contactId,
                        transportPacketType = TransportPacketType.VOICE_NOTE_LPC10,
                        onSent = { success ->
                            if (success) {
                                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                                val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                                ctx.messageDao.updateStatus(msgId, newStatus)
                            } else {
                                ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                            }
                        }
                    )
                } else if (preparedBatch != null) {
                    val kp = Ed25519Engine.generateKeyPairFromSeed(slot.edPrivateKeySeed)
                    val signData = Bencode.encodeBep44SignData(frame, DhtClient.DEFAULT_MUTABLE_SEQ, null)
                    val sig = Ed25519Engine.sign(slot.edPrivateKeySeed, signData)
                    preparedBatch.add(
                        SignedFrameUnit(
                            target = slot.target,
                            payload = frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            publicKey = kp.publicKey,
                            signature = sig
                        )
                    )
                    kp.seed.fill(0)
                    seedsToZero?.add(slot.edPrivateKeySeed)
                } else {
                    val ok = ctx.putCodedRecord(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true,
                        packetType = TransportPacketType.VOICE_NOTE_LPC10
                    )
                    if (!ok) allSucceeded = false
                }
            }

            if (preparedBatch != null && dualClient != null) {
                try {
                    val sendRes = dualClient.putFramesForPacketType(
                        frames = preparedBatch,
                        packetType = TransportPacketType.VOICE_NOTE_LPC10,
                        skipLocalStore = true
                    )
                    allSucceeded = sendRes.success
                } finally {
                    seedsToZero?.forEach { it.fill(0) }
                }
            }

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = currentCounter,
                chainKeyOut = currentChainKey
            )

            if (!ctx.isStrictPoissonShaping() || isSelf) {
                if (allSucceeded) {
                    ctx.messageDao.updateStatus(msgId, if (isSelf) "SENT_DHT" else "PENDING_DELIVERY")
                } else {
                    ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                }
            }

            allSucceeded
        }
    }

    /**
     * Transmits an image attachment `rawBytes` to `contactId` using either Reed-Solomon erasure
     * `coding` or legacy Type `0x05` chunking, queuing or triggering a PQC rekey when required.
     */
    suspend fun sendImagePayload(
        contactId: String,
        rawBytes: ByteArray,
        coding: org.pqchat.dht.data.settings.AttachmentCoding
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        if (coding != org.pqchat.dht.data.settings.AttachmentCoding.OFF) {
            val plan = AttachmentCodingPlan.create(rawBytes.size, coding.dataShards, coding.totalShards)
                ?: return@withContext false
            return@withContext sendCodedImage(contactId, rawBytes, plan)
        }
        if (rawBytes.isEmpty() || rawBytes.size > ChunkingEngine.MAX_LEGACY_ATTACHMENT_BYTES) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false

            // 1. Drain existing outbox first
            val queued = ctx.messageDao.getQueuedMessagesForContact(contactId)
            if (queued.isNotEmpty()) {
                ctx.directMessageRepo.drainOutboxInternal(contactId, force = false)
                val remaining = ctx.messageDao.getQueuedMessagesForContact(contactId)
                if (remaining.isNotEmpty()) {
                    val fullSeq = contact.counterOut + remaining.size
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = contactId,
                            isOutgoing = true,
                            seqEpoch = fullSeq / 65536,
                            seqNum = fullSeq,
                            ackNum = contact.counterIn,
                            timestamp = System.currentTimeMillis(),
                            textContent = "[Image: ${rawBytes.size / 1024} KB]",
                            imageBytes = rawBytes,
                            status = "QUEUED"
                        )
                    )
                    return@withLock false
                }
            }

            // 2. Check if a PQC rekey offer is currently pending
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = contact.counterOut / 65536,
                        seqNum = contact.counterOut,
                        ackNum = contact.counterIn,
                        timestamp = System.currentTimeMillis(),
                        textContent = "[Image: ${rawBytes.size / 1024} KB]",
                        imageBytes = rawBytes,
                        status = "QUEUED"
                    )
                )
                return@withLock false
            }

            // 3. Check if PQC rekey offer is due
            if (RekeyCoordinator.shouldOfferRekey(contact.counterOut)) {
                ctx.handshakeRepo.sendRekeyOfferInternal(contact)
                val updatedContact = ctx.contactDao.getContactById(contactId) ?: contact
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = updatedContact.counterOut / 65536,
                        seqNum = updatedContact.counterOut,
                        ackNum = updatedContact.counterIn,
                        timestamp = System.currentTimeMillis(),
                        textContent = "[Image: ${rawBytes.size / 1024} KB]",
                        imageBytes = rawBytes,
                        status = "QUEUED"
                    )
                )
                return@withLock false
            }

            if (ctx.database != null && contact.id != ChatRepository.SELF_CONTACT_ID) {
                val accepted = reservePersistedImage(contact, rawBytes, plan = null)
                if (accepted) ctx.outboxPublisher.pushDue()
                return@withLock accepted
            }

            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val chunks = ChunkingEngine.splitData(
                data = rawBytes,
                currentEdSeed = slot.edPrivateKeySeed,
                currentMsgKey = slot.msgKey,
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.counterIn and 0xFFFF,
                direction = contact.outboundDirection
            )

            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")
            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID

            if (ctx.isStrictPoissonShaping()) {
                val msgId = ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = contact.counterOut / 65536,
                        seqNum = contact.counterOut,
                        ackNum = contact.counterIn,
                        timestamp = System.currentTimeMillis(),
                        textContent = "[Image: ${rawBytes.size / 1024} KB (${chunks.size} chunks)]",
                        imageBytes = rawBytes,
                        status = "QUEUED_POISSON",
                        ackTarget = targetAck,
                        ackRatchetKey = slot.msgKey,
                        slotTarget = slot.target,
                        slotEdSeed = slot.edPrivateKeySeed
                    )
                )

                ctx.pendingAckQueue.removeForContact(contactId, contact.counterIn)
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )

                val chunksRemaining = AtomicInteger(chunks.size)
                val anyFailed = AtomicBoolean(false)
                for (c in chunks) {
                    ctx.outboundPoissonQueue.enqueue(
                        OutboundPoissonFrame(
                            target = c.target,
                            payload = c.frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            sk = c.edPrivateKeySeed.copyOf(),
                            skipLocalStore = true,
                            seqNum = contact.counterOut,
                            messageId = msgId,
                            contactId = contactId,
                            packetClass = PacketClass.IMAGE_CHUNK,
                            onSent = { success ->
                                ctx.decoyTargetPool.registerPopulatedTarget(c.target)
                                if (!success) {
                                    anyFailed.set(true)
                                }
                                if (chunksRemaining.decrementAndGet() == 0) {
                                    if (!anyFailed.get()) {
                                        val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                                        ctx.messageDao.updateStatus(msgId, newStatus)
                                        if (!isSelf && chunks.isNotEmpty()) {
                                            val firstChunk = chunks[0]
                                            PollingWorker.registerRepublishTask(
                                                PollingWorker.RepublishTask(
                                                    messageId = msgId,
                                                    contactId = contactId,
                                                    target = firstChunk.target,
                                                    payload = firstChunk.frame,
                                                    edPrivateKeySeed = firstChunk.edPrivateKeySeed,
                                                    initialSentTimestamp = System.currentTimeMillis()
                                                )
                                            )
                                            ctx.onRepublishTaskUpdated?.invoke()
                                        }
                                    } else {
                                        ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                                    }
                                }
                            }
                        )
                    )
                }
                return@withLock true
            }

            val msgId = ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = contact.counterOut / 65536,
                    seqNum = contact.counterOut,
                    ackNum = contact.counterIn,
                    timestamp = System.currentTimeMillis(),
                    textContent = "[Image: ${rawBytes.size / 1024} KB (${chunks.size} chunks)]",
                    imageBytes = rawBytes,
                    status = "SENDING",
                    ackTarget = targetAck,
                    ackRatchetKey = slot.msgKey,
                    slotTarget = slot.target,
                    slotEdSeed = slot.edPrivateKeySeed
                )
            )

            ctx.pendingAckQueue.removeForContact(contactId, contact.counterIn)

            if (ctx.delayedPutMaxMs > 0L && !isSelf) {
                val delayMs = (CryptoUtils.secureRandom.nextDouble() * ctx.delayedPutMaxMs).toLong().coerceAtLeast(0L)
                if (delayMs > 0L) {
                    delay(delayMs)
                }
            }

            if (ctx.decoyPutSlotsCount > 0 && !isSelf) {
                ctx.pollingCoordinator.publishDecoyPutSlots(ctx.decoyPutSlotsCount)
            }

            var allSuccess = true
            val dualClient = ctx.dhtLeafNode as? DualStackDhtClient
            if (dualClient != null) {
                val units = chunks.map { c ->
                    MessageDebugLogger.logOutgoingChunkData(
                        contactId = contactId,
                        transferId = c.transferId,
                        chunkIndex = c.chunkIndex,
                        totalChunks = c.totalChunks,
                        dataSize = c.frame.size,
                        target = c.target,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        frame = c.frame
                    )
                    val kp = Ed25519Engine.generateKeyPairFromSeed(c.edPrivateKeySeed)
                    val signData = Bencode.encodeBep44SignData(c.frame, DhtClient.DEFAULT_MUTABLE_SEQ, null)
                    val sig = Ed25519Engine.sign(c.edPrivateKeySeed, signData)
                    kp.seed.fill(0)
                    SignedFrameUnit(
                        target = c.target,
                        payload = c.frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        publicKey = kp.publicKey,
                        signature = sig
                    )
                }
                allSuccess = dualClient.putFramesForPacketType(
                    frames = units,
                    packetType = TransportPacketType.VECTOR_GRAPHIC,
                    skipLocalStore = true
                ).success
            } else {
                for (c in chunks) {
                    MessageDebugLogger.logOutgoingChunkData(
                        contactId = contactId,
                        transferId = c.transferId,
                        chunkIndex = c.chunkIndex,
                        totalChunks = c.totalChunks,
                        dataSize = c.frame.size,
                        target = c.target,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        frame = c.frame
                    )
                    val ok = ctx.dhtLeafNode.putMutable(
                        target = c.target,
                        v = c.frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        sk = c.edPrivateKeySeed,
                        skipLocalStore = true
                    )
                    if (!ok) {
                        allSuccess = false
                        break
                    }
                }
            }

            if (allSuccess) {
                for (c in chunks) {
                    ctx.decoyTargetPool.registerPopulatedTarget(c.target)
                }
                val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                ctx.messageDao.updateStatus(msgId, newStatus)
                if (!isSelf && chunks.isNotEmpty()) {
                    val firstChunk = chunks[0]
                    PollingWorker.registerRepublishTask(
                        PollingWorker.RepublishTask(
                            messageId = msgId,
                            contactId = contactId,
                            target = firstChunk.target,
                            payload = firstChunk.frame,
                            edPrivateKeySeed = firstChunk.edPrivateKeySeed,
                            initialSentTimestamp = System.currentTimeMillis()
                        )
                    )
                    ctx.onRepublishTaskUpdated?.invoke()
                }
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
                if (isSelf) {
                    delay(1500L)
                    ctx.directMessageRepo.pollContactIncomingInternal(contactId)
                }
                true
            } else {
                ctx.messageDao.updateMessageRetry(msgId, "QUEUED", retryCount = 1, timestamp = System.currentTimeMillis())
                false
            }
        }
    }

    private suspend fun sendCodedImage(
        contactId: String,
        bytes: ByteArray,
        plan: AttachmentCodingPlan
    ): Boolean {
        if (ctx.database == null) return false
        val accepted = ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null ||
                ctx.messageDao.getQueuedMessagesForContact(contactId).isNotEmpty()
            ) return@withLock false
            if (RekeyCoordinator.shouldOfferRekey(contact.counterOut)) {
                ctx.handshakeRepo.sendRekeyOfferInternal(contact)
                return@withLock false
            }
            reservePersistedImage(contact, bytes, plan)
        }
        if (accepted) ctx.repositoryScope.launch { ctx.outboxPublisher.pushDue() }
        return accepted
    }

    private suspend fun reservePersistedImage(
        contact: ContactEntity,
        bytes: ByteArray,
        plan: AttachmentCodingPlan?,
        existing: MessageEntity? = null
    ): Boolean {
        val database = checkNotNull(ctx.database)
        if (bytes.isEmpty() || bytes.size > ChunkingEngine.MAX_LEGACY_ATTACHMENT_BYTES) return false
        val initialRecords = plan?.initialRecords ?: (1 + (bytes.size - 1) / ChunkingEngine.CHUNK_SIZE)
        val reserved = initialRecords * AttachmentCodingPlan.PUBLISH_ROUNDS
        if (reserved > AttachmentCodingPlan.MAX_RECORDS_PER_ATTACHMENT) return false
        val now = System.currentTimeMillis()
        val contactId = contact.id
        val seq = contact.counterOut
        val reservationId = "out/$contactId/$seq"
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, seq)
        try {
            return database.withTransaction {
                val budget = database.attachmentBudgetDao()
                budget.purgeExpired(now)
                if (budget.find(reservationId) != null ||
                    budget.getReservedRecords(contactId, true, now) >
                    AttachmentCodingPlan.MAX_RECORDS_PER_RECIPIENT - reserved
                ) return@withTransaction false
                val id = ctx.messageDao.insertMessage(MessageEntity(
                    id = existing?.id ?: 0,
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = seq / 65536,
                    seqNum = seq,
                    ackNum = contact.counterIn,
                    timestamp = existing?.timestamp ?: now,
                    textContent = "[Image: ${bytes.size} B]",
                    imageBytes = bytes,
                    status = "PENDING_DELIVERY",
                    ackTarget = CoverAckProtocol.computeAckTarget(slot.msgKey, seq),
                    ackRatchetKey = slot.msgKey
                ))
                val shards = if (plan != null) {
                    ChunkingEngine.splitCoded(bytes, plan, slot, contact.counterIn, contact.outboundDirection)
                } else {
                    ChunkingEngine.splitData(
                        bytes, slot.edPrivateKeySeed, slot.msgKey,
                        seq and 0xFFFF, contact.counterIn and 0xFFFF, contact.outboundDirection
                    )
                }
                val deadline = now + if (ctx.isStrictPoissonShaping()) {
                    48 * 60 * 60 * 1000L
                } else {
                    AttachmentCodingPlan.LAST_WRITE_AFTER_MS
                }
                val records = try {
                    shards.flatMap { shard ->
                        List(AttachmentCodingPlan.PUBLISH_ROUNDS) { round ->
                            DhtOutboxRecord.signed(
                                id = "$reservationId/${shard.chunkIndex}/$round",
                                messageId = id,
                                target = shard.target,
                                value = shard.frame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                seed = shard.edPrivateKeySeed,
                                packetClass = PacketClass.IMAGE_CHUNK.name,
                                nextAttemptAt = now + round * AttachmentCodingPlan.REFRESH_AFTER_MS,
                                deadline = deadline
                            )
                        }
                    }
                } finally {
                    shards.forEach { it.edPrivateKeySeed.fill(0) }
                }
                database.dhtOutboxDao().insertAll(records)
                budget.insert(AttachmentBudgetReservation(
                    reservationId, contactId, true, reserved, deadline + AttachmentCodingPlan.BUDGET_WINDOW_MS
                ))
                ctx.contactDao.updateOutgoingState(contactId, seq + 1, slot.nextChainKey)
                true
            }
        } finally {
            slot.msgKey.fill(0)
            slot.edPrivateKeySeed.fill(0)
            slot.nextChainKey.fill(0)
        }
    }

    internal suspend fun drainQueuedImageMessage(
        contactId: String,
        currentContact: ContactEntity,
        msg: MessageEntity,
        isSelf: Boolean
    ): Boolean {
        val rawBytes = msg.imageBytes?.raw ?: return false
        if (ctx.database != null && !isSelf) {
            val accepted = reservePersistedImage(currentContact, rawBytes, plan = null, existing = msg)
            if (accepted) ctx.outboxPublisher.pushDue()
            return accepted
        }
        val slot = RatchetChain.deriveSlot(currentContact.chainKeyOut, currentContact.counterOut)
        val chunks = ChunkingEngine.splitData(
            data = rawBytes,
            currentEdSeed = slot.edPrivateKeySeed,
            currentMsgKey = slot.msgKey,
            seqNum = currentContact.counterOut and 0xFFFF,
            ackNum = currentContact.counterIn and 0xFFFF,
            direction = currentContact.outboundDirection
        )
        if (ctx.isStrictPoissonShaping()) {
            ctx.messageDao.updateMessageStatusAndSeq(msg.id, "QUEUED_POISSON", currentContact.counterOut)
            ctx.pendingAckQueue.removeForContact(contactId, currentContact.counterIn)
            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = currentContact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )
            val chunksRemaining = AtomicInteger(chunks.size)
            val anyFailed = AtomicBoolean(false)
            for (c in chunks) {
                ctx.outboundPoissonQueue.enqueue(
                    OutboundPoissonFrame(
                        target = c.target,
                        payload = c.frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        sk = c.edPrivateKeySeed.copyOf(),
                        skipLocalStore = true,
                        seqNum = currentContact.counterOut,
                        messageId = msg.id,
                        contactId = contactId,
                        packetClass = PacketClass.IMAGE_CHUNK,
                        onSent = { success ->
                            ctx.decoyTargetPool.registerPopulatedTarget(c.target)
                            if (!success) {
                                anyFailed.set(true)
                            }
                            if (chunksRemaining.decrementAndGet() == 0) {
                                if (!anyFailed.get()) {
                                    val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                                    ctx.messageDao.updateStatus(msg.id, newStatus)
                                    if (!isSelf && chunks.isNotEmpty()) {
                                        val firstChunk = chunks[0]
                                        PollingWorker.registerRepublishTask(
                                            PollingWorker.RepublishTask(
                                                messageId = msg.id,
                                                contactId = contactId,
                                                target = firstChunk.target,
                                                payload = firstChunk.frame,
                                                edPrivateKeySeed = firstChunk.edPrivateKeySeed,
                                                initialSentTimestamp = msg.timestamp
                                            )
                                        )
                                        ctx.onRepublishTaskUpdated?.invoke()
                                    }
                                } else {
                                    ctx.messageDao.updateMessageRetry(msg.id, "QUEUED", msg.retryCount + 1, System.currentTimeMillis())
                                }
                            }
                        }
                    )
                )
            }
            return true
        }

        var allSuccess = true
        val dualClient = ctx.dhtLeafNode as? DualStackDhtClient
        if (dualClient != null) {
            val units = chunks.map { c ->
                val kp = Ed25519Engine.generateKeyPairFromSeed(c.edPrivateKeySeed)
                val signData = Bencode.encodeBep44SignData(c.frame, DhtClient.DEFAULT_MUTABLE_SEQ, null)
                val sig = Ed25519Engine.sign(c.edPrivateKeySeed, signData)
                kp.seed.fill(0)
                SignedFrameUnit(
                    target = c.target,
                    payload = c.frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    publicKey = kp.publicKey,
                    signature = sig
                )
            }
            val tStart = System.currentTimeMillis()
            val sendRes = dualClient.putFramesForPacketType(
                frames = units,
                packetType = TransportPacketType.VECTOR_GRAPHIC,
                skipLocalStore = true
            )
            allSuccess = sendRes.success
            val rttMs = System.currentTimeMillis() - tStart
            chunks.firstOrNull()?.let { first ->
                ctx.researchTelemetry?.recordPacketEvent(
                    role = PacketRole.FIRST_SEND,
                    target = first.target,
                    seqNum = currentContact.counterOut.toLong(),
                    payloadBytes = first.frame.size,
                    rttMs = rttMs,
                    nodesQueried = ctx.dhtLeafNode.lastNodesQueried,
                    nodesResponded = ctx.dhtLeafNode.lastNodesResponded,
                    lookupHops = ctx.dhtLeafNode.lastLookupHops,
                    success = allSuccess,
                    republishAttempt = 0
                )
            }
        } else {
            for (c in chunks) {
                val tStart = System.currentTimeMillis()
                val ok = ctx.dhtLeafNode.putMutable(
                    target = c.target,
                    v = c.frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    sk = c.edPrivateKeySeed,
                    skipLocalStore = true
                )
                val rttMs = System.currentTimeMillis() - tStart
                ctx.researchTelemetry?.recordPacketEvent(
                    role = PacketRole.FIRST_SEND,
                    target = c.target,
                    seqNum = currentContact.counterOut.toLong(),
                    payloadBytes = c.frame.size,
                    rttMs = rttMs,
                    nodesQueried = ctx.dhtLeafNode.lastNodesQueried,
                    nodesResponded = ctx.dhtLeafNode.lastNodesResponded,
                    lookupHops = ctx.dhtLeafNode.lastLookupHops,
                    success = ok,
                    republishAttempt = 0
                )
                if (!ok) {
                    allSuccess = false
                    break
                }
            }
        }
        return if (allSuccess) {
            ctx.pendingAckQueue.removeForContact(contactId, currentContact.counterIn)
            val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
            ctx.messageDao.updateMessageStatusAndSeq(msg.id, newStatus, currentContact.counterOut)
            if (!isSelf && chunks.isNotEmpty()) {
                val firstChunk = chunks[0]
                PollingWorker.registerRepublishTask(
                    PollingWorker.RepublishTask(
                        messageId = msg.id,
                        contactId = contactId,
                        target = firstChunk.target,
                        payload = firstChunk.frame,
                        edPrivateKeySeed = firstChunk.edPrivateKeySeed,
                        initialSentTimestamp = msg.timestamp
                    )
                )
                ctx.onRepublishTaskUpdated?.invoke()
            }
            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = currentContact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )
            true
        } else {
            ctx.messageDao.updateMessageRetry(msg.id, "QUEUED", msg.retryCount + 1, System.currentTimeMillis())
            false
        }
    }

    internal suspend fun processIncomingChunkTransfer(
        contactId: String,
        slot: RatchetChain.SlotParameters,
        chunkPayload: BinaryFrameCodec.DecodedPayload.ChunkData,
        initialChunkIndex: Int,
        frameMsg: BinaryFrameCodec.FrameMessage,
        isSelf: Boolean,
        contact: ContactEntity
    ): Boolean {
        if (chunkPayload.totalChunks !in 1..ChunkingEngine.MAX_LEGACY_CHUNKS ||
            chunkPayload.chunkIndex !in 0 until chunkPayload.totalChunks ||
            chunkPayload.chunkIndex != initialChunkIndex
        ) return false
        val transferIdHex = CryptoUtils.toHex(chunkPayload.transferId)
        val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)

        ctx.chunkDao.insertChunk(
            transferId = transferIdHex,
            chunkIndex = chunkPayload.chunkIndex,
            totalChunks = chunkPayload.totalChunks,
            data = chunkPayload.data
        )

        for (j in 0 until chunkPayload.totalChunks) {
            if (j == initialChunkIndex) continue
            val subTarget = ChunkingEngine.deriveChunkTarget(slot.edPrivateKeySeed, j)
            val subMsgKey = ChunkingEngine.deriveChunkMsgKey(slot.msgKey, j)

            val dhtClient = ctx.dhtLeafNode
            val subItem = if (dhtClient is DualStackDhtClient) {
                dhtClient.getMutableForPacketType(
                    target = subTarget,
                    skipLocalStore = isSelf,
                    packetType = TransportPacketType.VECTOR_GRAPHIC
                )
            } else {
                dhtClient.getMutable(subTarget, skipLocalStore = isSelf)
            }
            if (subItem != null) {
                try {
                    val subFrame = BinaryFrameCodec.unpackAeadFrame(
                        key = subMsgKey,
                        frame = subItem.v,
                        target = subTarget,
                        direction = contact.inboundDirection
                    )
                    val subChunk = subFrame.payload as? BinaryFrameCodec.DecodedPayload.ChunkData
                    if (subChunk != null && subChunk.chunkIndex == j &&
                        subChunk.totalChunks == chunkPayload.totalChunks &&
                        subChunk.transferId.contentEquals(chunkPayload.transferId)
                    ) {
                        ctx.chunkDao.insertChunk(
                            transferId = transferIdHex,
                            chunkIndex = subChunk.chunkIndex,
                            totalChunks = subChunk.totalChunks,
                            data = subChunk.data
                        )
                    }
                } catch (error: kotlinx.coroutines.CancellationException) {
                    throw error
                } catch (_: Exception) {
                } finally {
                    subMsgKey.fill(0)
                }
            } else {
                subMsgKey.fill(0)
            }
        }

        val count = ctx.chunkDao.countChunks(transferIdHex)
        if (count == chunkPayload.totalChunks) {
            val allChunks = ctx.chunkDao.getChunksForTransfer(transferIdHex)
            val decodedList = allChunks.map {
                BinaryFrameCodec.DecodedPayload.ChunkData(
                    transferId = chunkPayload.transferId,
                    chunkIndex = it.chunkIndex,
                    totalChunks = it.totalChunks,
                    data = it.rawData
                )
            }
            val fullData = ChunkingEngine.assembleChunks(decodedList)
            ctx.chunkDao.deleteChunks(transferIdHex)
            ctx.chunkDao.deletePendingTransfer(transferIdHex)
            ctx.imageDownloadProgressFlow.update { it - transferIdHex }

            bitmap.markReceived(slot.counter)

            if (isSelf) {
                ctx.messageDao.updateMessageStatusAndDirection(
                    contactId = contactId,
                    seqNum = slot.counter,
                    isOutgoing = false,
                    status = "CONFIRMED_DHT"
                )
                ctx.contactDao.updateIncomingStateWithBitmap(
                    id = contactId,
                    counterIn = slot.counter + 1,
                    chainKeyIn = slot.nextChainKey,
                    bitmapBase = bitmap.windowBase,
                    bitmap = bitmap.toByteArray()
                )
                ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
            } else {
                val seqEpoch = slot.counter / 65536
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = false,
                        seqEpoch = seqEpoch,
                        seqNum = slot.counter,
                        ackNum = frameMsg.ackNum,
                        timestamp = frameMsg.timestampUTC,
                        textContent = "[Image File - ${fullData.size} bytes]",
                        imageBytes = fullData,
                        status = "DELIVERED"
                    )
                )

                ctx.contactDao.updateIncomingStateWithBitmap(
                    id = contactId,
                    counterIn = slot.counter + 1,
                    chainKeyIn = slot.nextChainKey,
                    bitmapBase = bitmap.windowBase,
                    bitmap = bitmap.toByteArray()
                )
                ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                ctx.onIncomingMessageDelivered?.invoke(contactId, "[Image File - ${fullData.size} bytes]", true)

                ctx.pendingAckQueue.enqueue(
                    PendingAck(
                        contactId = contactId,
                        messageId = "${slot.counter}",
                        ratchetKey = slot.msgKey,
                        seqNum = slot.counter
                    )
                )
            }
            return true
        } else {
            val existingIndices = ctx.chunkDao.getExistingChunkIndices(transferIdHex).toSet()
            val missingIndices = (0 until chunkPayload.totalChunks).filter { it !in existingIndices }

            val pendingTransfer = PendingChunkTransferEntity(
                transferId = transferIdHex,
                contactId = contactId,
                seqNum = slot.counter,
                totalChunks = chunkPayload.totalChunks,
                missingIndices = missingIndices,
                baseEdSeed = slot.edPrivateKeySeed,
                baseMsgKey = slot.msgKey,
                direction = contact.inboundDirection,
                isSelf = isSelf,
                ackNum = frameMsg.ackNum,
                timestampUTC = frameMsg.timestampUTC,
                createdAt = System.currentTimeMillis(),
                expiresAt = System.currentTimeMillis() + 72 * 3600 * 1000L
            )
            ctx.chunkDao.insertPendingTransfer(pendingTransfer)

            ctx.imageDownloadProgressFlow.update {
                it + (transferIdHex to ChatRepository.ImageDownloadProgress(
                    transferId = transferIdHex,
                    contactId = contactId,
                    seqNum = slot.counter,
                    receivedChunks = count,
                    totalChunks = chunkPayload.totalChunks
                ))
            }
            return false
        }
    }

    /**
     * Fetches missing chunks for any persisted pending transfers belonging to `contactId` and
     * assembles completed attachments into delivered messages.
     */
    suspend fun resumePendingChunkTransfers(contactId: String): Boolean = withContext(Dispatchers.IO) {
        ctx.chunkDao.purgeExpiredTransfers()
        val pendingList = ctx.chunkDao.getPendingTransfersForContact(contactId)
        if (pendingList.isEmpty()) return@withContext false

        var anyCompleted = false
        val contact = ctx.contactDao.getContactById(contactId) ?: return@withContext false
        val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)

        for (pending in pendingList) {
            if (pending.totalChunks !in 1..ChunkingEngine.MAX_LEGACY_CHUNKS ||
                pending.rawMissingIndices.length > ChunkingEngine.MAX_LEGACY_CHUNKS * 4
            ) continue
            val transferId = runCatching { CryptoUtils.fromHex(pending.transferId) }.getOrNull() ?: continue
            val missing = pending.parseMissingIndices().filter { it in 0 until pending.totalChunks }
            if (missing.isEmpty()) continue

            for (chunkIdx in missing) {
                val subTarget = ChunkingEngine.deriveChunkTarget(pending.rawBaseEdSeed, chunkIdx)
                val dhtClient = ctx.dhtLeafNode
                val subItem = (if (dhtClient is DualStackDhtClient) {
                    dhtClient.getMutableForPacketType(
                        target = subTarget,
                        skipLocalStore = pending.isSelf,
                        packetType = TransportPacketType.VECTOR_GRAPHIC
                    )
                } else {
                    dhtClient.getMutable(subTarget, skipLocalStore = pending.isSelf)
                }) ?: continue
                val subKey = ChunkingEngine.deriveChunkMsgKey(pending.rawBaseMsgKey, chunkIdx)
                try {
                    val subFrame = BinaryFrameCodec.unpackAeadFrame(
                        key = subKey,
                        frame = subItem.v,
                        target = subTarget,
                        direction = pending.direction
                    )
                    val subChunk = subFrame.payload as? BinaryFrameCodec.DecodedPayload.ChunkData
                    if (subChunk != null && subChunk.chunkIndex == chunkIdx &&
                        subChunk.totalChunks == pending.totalChunks && subChunk.transferId.contentEquals(transferId)
                    ) {
                        ctx.chunkDao.insertChunk(
                            transferId = pending.transferId,
                            chunkIndex = subChunk.chunkIndex,
                            totalChunks = pending.totalChunks,
                            data = subChunk.data
                        )
                    }
                } catch (error: kotlinx.coroutines.CancellationException) {
                    throw error
                } catch (_: Exception) {
                } finally {
                    subKey.fill(0)
                }
            }

            val count = ctx.chunkDao.countChunks(pending.transferId)
            if (count == pending.totalChunks) {
                val allChunks = ctx.chunkDao.getChunksForTransfer(pending.transferId)
                val decodedList = allChunks.map {
                    BinaryFrameCodec.DecodedPayload.ChunkData(
                        transferId = transferId,
                        chunkIndex = it.chunkIndex,
                        totalChunks = it.totalChunks,
                        data = it.rawData
                    )
                }
                val fullData = ChunkingEngine.assembleChunks(decodedList)
                ctx.chunkDao.deleteChunks(pending.transferId)
                ctx.chunkDao.deletePendingTransfer(pending.transferId)
                ctx.imageDownloadProgressFlow.update { it - pending.transferId }

                bitmap.markReceived(pending.seqNum)

                if (pending.isSelf) {
                    ctx.messageDao.updateMessageStatusAndDirection(
                        contactId = contactId,
                        seqNum = pending.seqNum,
                        isOutgoing = false,
                        status = "CONFIRMED_DHT"
                    )
                } else {
                    val seqEpoch = pending.seqNum / 65536
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = contactId,
                            isOutgoing = false,
                            seqEpoch = seqEpoch,
                            seqNum = pending.seqNum,
                            ackNum = pending.ackNum,
                            timestamp = pending.timestampUTC,
                            textContent = "[Image File - ${fullData.size} bytes]",
                            imageBytes = fullData,
                            status = "DELIVERED"
                        )
                    )
                    ctx.onIncomingMessageDelivered?.invoke(contactId, "[Image File - ${fullData.size} bytes]", true)
                    ctx.pendingAckQueue.enqueue(
                        PendingAck(
                            contactId = contactId,
                            messageId = "${pending.seqNum}",
                            ratchetKey = pending.rawBaseMsgKey.copyOf(),
                            seqNum = pending.seqNum
                        )
                    )
                }
                allChunks.forEach { it.zeroSensitiveMemory() }
                pending.zeroSensitiveMemory()

                val currentContact = ctx.contactDao.getContactById(contactId) ?: contact
                if (pending.seqNum == currentContact.counterIn) {
                    val completedSlot = RatchetChain.deriveSlot(currentContact.chainKeyIn, currentContact.counterIn)
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = completedSlot.counter + 1,
                        chainKeyIn = completedSlot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(completedSlot.nextChainKey, completedSlot.counter + 1)
                } else {
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = currentContact.counterIn,
                        chainKeyIn = currentContact.chainKeyIn,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                }
                anyCompleted = true
            } else {
                val existing = ctx.chunkDao.getExistingChunkIndices(pending.transferId).toSet()
                val remaining = (0 until pending.totalChunks).filter { it !in existing }
                ctx.chunkDao.updateMissingIndices(pending.transferId, remaining.joinToString(","))
                ctx.imageDownloadProgressFlow.update {
                    it + (pending.transferId to ChatRepository.ImageDownloadProgress(
                        transferId = pending.transferId,
                        contactId = contactId,
                        seqNum = pending.seqNum,
                        receivedChunks = count,
                        totalChunks = pending.totalChunks
                    ))
                }
            }
        }
        return@withContext anyCompleted
    }
}
