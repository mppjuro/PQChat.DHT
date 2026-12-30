package org.pqchat.dht.data.repository

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.firstOrNull
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.SkippedKeyEntity
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.protocol.CompressedMicroDocData
import org.pqchat.dht.protocol.ContactIntroducerData
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.LocationPinData
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.protocol.WholeRecordShardCache
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PollingWorker
import org.pqchat.dht.traffic.RepublishPolicy
import org.pqchat.dht.traffic.putScheduledFrame

/**
 * Coordinates cover-traffic ACKs, cyclic BEP-44 message republishing, decoy GET/PUT traffic,
 * pre-warming batches, Poisson queue flushing, and constant-size stratified polling.
 */
internal class RepublishAndPollingCoordinator(
    private val ctx: ChatRepositoryContext
) {
    private val poissonFlushMutex = Mutex()
    private val consecutiveEmptyPollsByContact = ConcurrentHashMap<String, Int>()
    private val isPreWarming = AtomicBoolean(false)
    private val lastKeyMaterialPurgeMs = AtomicLong(0L)

    /** Clears per-contact transient polling counters when a contact is deleted. */
    fun clearContactState(contactId: String) {
        consecutiveEmptyPollsByContact.remove(contactId)
    }

    /**
     * Enforces bounded Room retention for `ackRatchetKey`, `slotEdSeed`, expired `skipped_keys`,
     * and stale `pendingAckQueue` entries.
     */
    internal suspend fun purgeStaleKeyMaterial(
        now: Long = System.currentTimeMillis(),
        ackRetentionWindowMs: Long = ACK_KEY_RETENTION_MS
    ): Int = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext 0
        var scrubbed = 0
        ctx.skippedKeyDao?.deleteExpiredKeys(now)
        ctx.pendingAckQueue.purgeExpired(now, ackRetentionWindowMs)
        val readReceiptsEnabled = ctx.areReadReceiptsEnabled()
        val retained = ctx.messageDao.getMessagesWithRetainedKeyMaterial()
        val latestIncomingAnchorByContact = retained
            .filter { !it.isOutgoing && it.ackRatchetKey != null }
            .groupBy { it.contactId }
            .mapValues { (_, list) -> list.maxByOrNull { it.seqNum }?.id }
        try {
            for (msg in retained) {
                val isEphemeral = msg.rawEphemeralTtlSeconds > 0L
                val ageMs = (now - msg.timestamp).coerceAtLeast(0L)
                if (msg.isOutgoing) {
                    when (msg.status) {
                        "READ", "EXPIRED_OFFLINE" -> {
                            if (!isEphemeral) {
                                ctx.messageDao.clearMessageKeyMaterial(msg.id)
                                scrubbed++
                            }
                        }

                        "DELIVERED" -> {
                            if (!isEphemeral) {
                                if (!readReceiptsEnabled || ageMs >= ackRetentionWindowMs) {
                                    ctx.messageDao.clearMessageKeyMaterial(msg.id)
                                    scrubbed++
                                } else if (msg.slotEdSeed != null) {
                                    ctx.messageDao.clearSlotEdSeed(msg.id)
                                    scrubbed++
                                }
                            }
                        }
                    }
                } else if (!isEphemeral) {
                    val isAnchor = readReceiptsEnabled &&
                        latestIncomingAnchorByContact[msg.contactId] == msg.id &&
                        ageMs < ackRetentionWindowMs
                    if (!isAnchor && msg.ackRatchetKey != null) {
                        ctx.messageDao.clearMessageKeyMaterial(msg.id)
                        scrubbed++
                    } else if (msg.slotEdSeed != null) {
                        ctx.messageDao.clearSlotEdSeed(msg.id)
                        scrubbed++
                    }
                }
            }
        } finally {
            retained.forEach {
                it.ackRatchetKey?.zeroSensitiveMemory()
                it.slotEdSeed?.zeroSensitiveMemory()
            }
        }
        scrubbed
    }

    /** Marks `messageId` as `EXPIRED_OFFLINE`, scrubs non-ephemeral key columns, and unregisters any active republish task. */
    suspend fun markMessageExpiredOffline(messageId: Long) = withContext(Dispatchers.IO) {
        val msg = ctx.messageDao.getMessageById(messageId)
        try {
            ctx.messageDao.updateStatus(messageId, "EXPIRED_OFFLINE")
            if (msg == null || msg.rawEphemeralTtlSeconds == 0L) {
                ctx.messageDao.clearMessageKeyMaterial(messageId)
            }
        } finally {
            msg?.ackRatchetKey?.zeroSensitiveMemory()
            msg?.slotEdSeed?.zeroSensitiveMemory()
        }
        PollingWorker.unregisterRepublishTask(messageId)?.zeroSensitiveMemory()
        ctx.onRepublishTaskUpdated?.invoke()
    }

    /**
     * Marks all pending-delivery messages older than `maxTtlMs` relative to `currentTimeMs` as
     * `EXPIRED_OFFLINE`, scrubs non-ephemeral key columns, and returns the list of expired message IDs.
     */
    suspend fun expireOutdatedPendingMessages(
        maxTtlMs: Long,
        currentTimeMs: Long = System.currentTimeMillis()
    ): List<Long> = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext emptyList()
        val pending = ctx.messageDao.getAllPendingDeliveryMessages()
        val expiredIds = mutableListOf<Long>()
        try {
            for (msg in pending) {
                val age = (currentTimeMs - msg.timestamp).coerceAtLeast(0L)
                if (age >= maxTtlMs) {
                    ctx.messageDao.updateStatus(msg.id, "EXPIRED_OFFLINE")
                    if (msg.rawEphemeralTtlSeconds == 0L) {
                        ctx.messageDao.clearMessageKeyMaterial(msg.id)
                    }
                    PollingWorker.unregisterRepublishTask(msg.id)?.zeroSensitiveMemory()
                    expiredIds.add(msg.id)
                }
            }
        } finally {
            pending.forEach {
                it.ackRatchetKey?.zeroSensitiveMemory()
                it.slotEdSeed?.zeroSensitiveMemory()
            }
        }
        if (expiredIds.isNotEmpty()) {
            ctx.onRepublishTaskUpdated?.invoke()
        }
        expiredIds
    }

    /** Key-material retention and sweep interval constants for [RepublishAndPollingCoordinator]. */
    companion object {
        /** Maximum window (48 hours) to retain `ackRatchetKey` awaiting read receipts for non-ephemeral messages. */
        const val ACK_KEY_RETENTION_MS = 48L * 60L * 60L * 1000L

        /** Minimum interval (5 minutes) between periodic key-material retention sweeps inside polling batches. */
        const val KEY_MATERIAL_PURGE_INTERVAL_MS = 5L * 60L * 1000L
    }

    internal suspend fun publishDecoyPutSlots(count: Int) {
        if (ctx.isFastTestMode || ctx.isStrictPoissonShaping() || count <= 0) return
        for (i in 0 until count) {
            val dummySeed = CryptoUtils.secureRandomBytes(32)
            val dummyKeyPair = Ed25519Engine.generateKeyPairFromSeed(dummySeed)
            val decoyTarget = Ed25519Engine.computeTarget(dummyKeyPair.publicKey)
            val dummyPayload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

            val ok = try {
                ctx.dhtLeafNode.putMutable(
                    target = decoyTarget,
                    v = dummyPayload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = dummySeed,
                    skipLocalStore = true
                )
            } finally {
                dummySeed.fill(0)
                dummyKeyPair.seed.fill(0)
            }
            if (ok) {
                ctx.decoyTargetPool.registerPopulatedTarget(decoyTarget)
            }
        }
    }

    internal fun computeDecoyGetCount(ratio: Double): Int {
        if (ratio <= 0.0) return 0
        val base = ratio.toInt()
        val remainder = ratio - base
        val extra = if (CryptoUtils.secureRandom.nextDouble() < remainder) 1 else 0
        return base + extra
    }

    internal suspend fun collectExpiringAndPastTargets(contactId: String?): List<ByteArray> {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return emptyList()
        val targets = mutableListOf<ByteArray>()
        val contacts = if (contactId != null) {
            val c = ctx.contactDao.getContactById(contactId)
            if (c != null) listOf(c) else emptyList()
        } else {
            ctx.contactDao.getAllContactsFlow().firstOrNull() ?: emptyList()
        }

        for (c in contacts) {
            if (c.counterIn > 0) {
                val pastSlot1 = RatchetChain.deriveSlot(c.chainKeyIn, c.counterIn - 1)
                targets.add(pastSlot1.target)
            }
            if (c.counterIn > 1) {
                val pastSlot2 = RatchetChain.deriveSlot(c.chainKeyIn, c.counterIn - 2)
                targets.add(pastSlot2.target)
            }
            val lookahead = RatchetChain.computeLookaheadSlots(c.chainKeyIn, c.counterIn, windowSize = 2)
            for (s in lookahead) {
                targets.add(s.target)
            }
        }
        return targets
    }

    /**
     * Executes decoy DHT `get` operations drawn from the decoy target pool (optionally scoped to
     * `contactId`) to obscure real polling patterns, harvesting any valid signed items encountered.
     */
    suspend fun executeDecoyGets(contactId: String? = null): Int = withContext(Dispatchers.IO) {
        if (ctx.isFastTestMode || !ctx.enableDecoyGets) return@withContext 0
        val count = computeDecoyGetCount(ctx.decoyGetRatio)
        if (count <= 0) return@withContext 0

        val targets = ctx.decoyTargetPool.getDecoyTargets(count) {
            runBlocking { collectExpiringAndPastTargets(contactId) }
        }

        var queried = 0
        for (target in targets) {
            try {
                val item = ctx.dhtLeafNode.getMutable(target, skipLocalStore = true)
                if (item != null) {
                    harvestUndecryptableItem(target, item)
                }
                queried++
            } catch (_: Exception) {}
        }
        queried
    }

    /**
     * Verifies the Ed25519 signature of an undecryptable DHT mutable `item` at `target` and
     * adds it to `BlindRepublishPool` if valid.
     */
    fun harvestUndecryptableItem(target: ByteArray, item: DhtLeafNode.MutableItem) {
        if (item.v.size != org.pqchat.dht.crypto.BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) return
        if (item.k.size != 32 || item.sig.size != 64) return
        ctx.blindRepublishPool.verifyAndAdd(
            target = target,
            publicKey = item.k,
            seq = item.seq,
            v = item.v,
            sig = item.sig,
            salt = item.salt
        )
    }

    internal suspend fun putGroupFrameWithRetries(
        target: ByteArray,
        frame: ByteArray,
        signingKey: ByteArray,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        coding: AttachmentCoding = ctx.currentRecordCoding()
    ): Boolean {
        val attempts = if (ctx.isFastTestMode) 5 else ChatRepository.GROUP_PUT_MAX_ATTEMPTS
        repeat(attempts) { attempt ->
            if (ctx.putCodedRecord(
                    target = target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = signingKey,
                    skipLocalStore = true,
                    coding = coding,
                    packetType = packetType
                )
            ) {
                return true
            }
            if (attempt < attempts - 1) {
                delay((if (ctx.isFastTestMode) 50L else ChatRepository.GROUP_PUT_RETRY_DELAY_MS) * (attempt + 1))
            }
        }
        return false
    }

    /** Returns a snapshot of all unacknowledged pending group control records. */
    fun getPendingGroupControls(): List<ChatRepository.PendingGroupControlRecord> = ctx.pendingGroupControls.values.toList()

    /** Returns the number of unacknowledged pending group control records. */
    fun getPendingGroupControlCount(): Int = ctx.pendingGroupControls.size

    /** Clears and zeroes all tracked pending group control records from memory. */
    fun clearPendingGroupControls() {
        val iter = ctx.pendingGroupControls.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            iter.remove()
            entry.value.zeroSensitiveMemory()
        }
    }

    /**
     * Polls DHT ACK targets for pending group control records (filtered by `contactId` when
     * provided), removing confirmed records and writing 900-byte tombstones to their original slots.
     */
    suspend fun checkPendingGroupControlAcks(contactId: String? = null): Int = withContext(Dispatchers.IO) {
        val targets = if (contactId != null) {
            ctx.pendingGroupControls.values.filter { it.contactId == contactId }
        } else {
            ctx.pendingGroupControls.values.toList()
        }
        if (targets.isEmpty()) return@withContext 0

        var acksFound = 0
        val checkBatch = targets.takeLast(3)
        val liveTimeoutMs = if (ctx.isLiveMainlineDht) 15_000L else 60_000L
        val fetched = coroutineScope {
            checkBatch.map { record ->
                async {
                    val isSelf = record.contactId == ChatRepository.SELF_CONTACT_ID
                    val ackSeed = CoverAckProtocol.deriveAckSeed(record.ackRatchetKey, "${record.seqNum}")
                    val ackItem = try {
                        withTimeoutOrNull(liveTimeoutMs) {
                            ctx.getCodedRecord(record.targetAck, ackSeed, skipLocalStore = isSelf)
                        }
                    } finally {
                        ackSeed.fill(0)
                    }
                    record to ackItem
                }
            }.awaitAll()
        }
        for ((record, ackItem) in fetched) {
            if (ackItem == null) continue
            val isValid = CoverAckProtocol.verifyAckPayload(
                ratchetKey = record.ackRatchetKey,
                frame = ackItem.v,
                expectedMessageId = "${record.seqNum}",
                expectedSeqNum = record.seqNum
            )
            if (isValid) {
                PollingWorker.unregisterRepublishTask(record.taskId)?.zeroSensitiveMemory()
                ctx.pendingGroupControls.remove(record.taskId)
                ctx.onRepublishTaskUpdated?.invoke()

                ctx.researchTelemetry?.recordDeliveryAck(record.slotTarget)

                try {
                    val tombSeq = maxOf(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, record.maxPublishedSeq + 1L)
                    ctx.putCodedTombstones(
                        target = record.slotTarget,
                        seq = tombSeq,
                        seed = record.slotEdSeed,
                        skipLocalStore = true,
                        recordTelemetry = true
                    )
                } catch (_: Exception) {
                } finally {
                    record.zeroSensitiveMemory()
                }
                acksFound++
            }
        }
        acksFound
    }

    /**
     * Polls DHT cover-ACK targets for pending outgoing messages and read-receipt updates
     * (optionally filtered to `contactId`), updating message statuses and writing tombstones.
     */
    suspend fun checkPendingAcks(contactId: String? = null): Int = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext 0
        val candidates = if (contactId != null) {
            ctx.messageDao.getAwaitingAckOrReadMessagesForContact(contactId)
        } else {
            ctx.messageDao.getAllAwaitingAckOrReadMessages()
        }
        val controlAcks = checkPendingGroupControlAcks(contactId)
        if (candidates.isEmpty()) return@withContext controlAcks

        var acksFound = controlAcks
        try {
            val pendingDelivery = candidates.filter { it.status == "PENDING_DELIVERY" || it.status == "SENT_DHT" }.takeLast(3)
            val awaitingRead = candidates.filter { it.status == "DELIVERED" }.takeLast(2)
            val checkBatch = (pendingDelivery + awaitingRead).distinctBy { it.id }

            val liveTimeoutMs = if (ctx.isLiveMainlineDht) 15_000L else 60_000L
            val semaphore = Semaphore(3)
            val fetched = coroutineScope {
                checkBatch.map { msg ->
                    async {
                        val targetAck = msg.ackTarget ?: return@async null
                        val ratchetKey = msg.ackRatchetKey?.raw ?: return@async null
                        val msgIdStr = "${msg.seqNum}"
                        val isSelf = msg.contactId == ChatRepository.SELF_CONTACT_ID
                        val ackItem = semaphore.withPermit {
                            val ackSeed = CoverAckProtocol.deriveAckSeed(ratchetKey, msgIdStr)
                            try {
                                withTimeoutOrNull(liveTimeoutMs) {
                                    ctx.getCodedRecord(targetAck, ackSeed, skipLocalStore = isSelf)
                                }
                            } finally {
                                ackSeed.fill(0)
                            }
                        } ?: return@async null
                        Triple(msg, ratchetKey, ackItem)
                    }
                }.awaitAll()
            }

            for (entry in fetched) {
                val (msg, ratchetKey, ackItem) = entry ?: continue
                val parsedAck = CoverAckProtocol.parseAckPayload(
                    ratchetKey = ratchetKey,
                    frame = ackItem.v,
                    expectedMessageId = "${msg.seqNum}",
                    expectedSeqNum = msg.seqNum
                ) ?: continue

                if (applyParsedAckUpdate(msg, parsedAck)) {
                    acksFound++
                }
            }
        } finally {
            candidates.forEach {
                it.ackRatchetKey?.zeroSensitiveMemory()
                it.slotEdSeed?.zeroSensitiveMemory()
            }
        }
        acksFound
    }

    private suspend fun markOutgoingMessageDeliveredAndTombstone(msg: MessageEntity) {
        val outboxDao = ctx.database?.dhtOutboxDao()
        val minTotalShards = outboxDao?.getMaxTotalShardsForMessage(msg.id) ?: 1
        ctx.messageDao.updateStatus(msg.id, "DELIVERED")
        outboxDao?.deleteForMessage(msg.id)
        if (ctx.database == null) {
            ctx.outboundPoissonQueue.removeForMessageId(msg.id)
        }
        PollingWorker.unregisterRepublishTask(msg.id)?.zeroSensitiveMemory()
        ctx.onRepublishTaskUpdated?.invoke()

        val slotTarget = msg.slotTarget
        if (slotTarget != null) {
            ctx.researchTelemetry?.recordDeliveryAck(slotTarget)
        }

        val slotEdSeed = msg.slotEdSeed?.raw
        if (slotTarget != null && slotEdSeed != null) {
            try {
                ctx.putCodedTombstones(
                    target = slotTarget,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ + 1,
                    seed = slotEdSeed,
                    skipLocalStore = true,
                    recordTelemetry = true,
                    minTotalShards = minTotalShards
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {}
        }
        if (msg.rawEphemeralTtlSeconds == 0L) {
            if (ctx.areReadReceiptsEnabled()) {
                ctx.messageDao.clearSlotEdSeed(msg.id)
            } else {
                ctx.messageDao.clearMessageKeyMaterial(msg.id)
            }
        }
    }

    private suspend fun applyParsedAckUpdate(
        msg: MessageEntity,
        parsedAck: CoverAckProtocol.ParsedAck
    ): Boolean {
        var changed = false
        val wasUndelivered = msg.status != "DELIVERED" && msg.status != "READ"
        val primaryRead = parsedAck.isSeqRead(msg.seqNum)

        if (wasUndelivered) {
            val outboxDao = ctx.database?.dhtOutboxDao()
            val minTotalShards = outboxDao?.getMaxTotalShardsForMessage(msg.id) ?: 1
            val targetStatus = if (primaryRead) "READ" else "DELIVERED"
            ctx.messageDao.updateStatus(msg.id, targetStatus)
            outboxDao?.deleteForMessage(msg.id)
            if (ctx.database == null) {
                ctx.outboundPoissonQueue.removeForMessageId(msg.id)
            }
            PollingWorker.unregisterRepublishTask(msg.id)?.zeroSensitiveMemory()
            ctx.onRepublishTaskUpdated?.invoke()

            val slotTarget = msg.slotTarget
            if (slotTarget != null) {
                ctx.researchTelemetry?.recordDeliveryAck(slotTarget)
            }

            val slotEdSeed = msg.slotEdSeed?.raw
            if (slotTarget != null && slotEdSeed != null) {
                try {
                    ctx.putCodedTombstones(
                        target = slotTarget,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ + 1,
                        seed = slotEdSeed,
                        skipLocalStore = true,
                        recordTelemetry = true,
                        minTotalShards = minTotalShards
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {}
            }
            if (msg.rawEphemeralTtlSeconds == 0L) {
                if (primaryRead || !ctx.areReadReceiptsEnabled()) {
                    ctx.messageDao.clearMessageKeyMaterial(msg.id)
                } else {
                    ctx.messageDao.clearSlotEdSeed(msg.id)
                }
            }
            changed = true
        } else if (primaryRead && msg.status != "READ") {
            ctx.messageDao.updateStatus(msg.id, "READ")
            if (msg.rawEphemeralTtlSeconds == 0L) {
                ctx.messageDao.clearMessageKeyMaterial(msg.id)
            }
            changed = true
        }

        if (parsedAck.hasSelectiveAck) {
            val deliveredSeqs = parsedAck.extractDeliveredSequenceNumbers().toSet()
            if (deliveredSeqs.isNotEmpty()) {
                val pending = ctx.messageDao.getPendingDeliveryMessagesForContact(msg.contactId)
                try {
                    for (candidate in pending) {
                        if (candidate.id != msg.id &&
                            candidate.seqNum in deliveredSeqs &&
                            candidate.voiceBytes == null &&
                            candidate.imageBytes == null
                        ) {
                            markOutgoingMessageDeliveredAndTombstone(candidate)
                            changed = true
                        }
                    }
                } finally {
                    pending.forEach {
                        it.ackRatchetKey?.zeroSensitiveMemory()
                        it.slotEdSeed?.zeroSensitiveMemory()
                    }
                }
            }
        }

        if (parsedAck.hasReadReceipt) {
            val readSeqs = parsedAck.extractReadSequenceNumbers().toSet()
            if (readSeqs.isNotEmpty()) {
                val awaiting = ctx.messageDao.getAwaitingAckOrReadMessagesForContact(msg.contactId)
                try {
                    for (candidate in awaiting) {
                        if (candidate.seqNum in readSeqs && candidate.status != "READ") {
                            ctx.messageDao.updateStatus(candidate.id, "READ")
                            if (candidate.rawEphemeralTtlSeconds == 0L) {
                                ctx.messageDao.clearMessageKeyMaterial(candidate.id)
                            }
                            ctx.database?.dhtOutboxDao()?.deleteForMessage(candidate.id)
                            PollingWorker.unregisterRepublishTask(candidate.id)?.zeroSensitiveMemory()
                            changed = true
                        }
                    }
                } finally {
                    awaiting.forEach {
                        it.ackRatchetKey?.zeroSensitiveMemory()
                        it.slotEdSeed?.zeroSensitiveMemory()
                    }
                }
            }
        }
        return changed
    }

    /**
     * Marks pending outgoing messages for `contactId` with sequence numbers strictly below the
     * resolved contiguous cumulative ACK frontier (`lastReceivedSeq`, modular 16-bit safe) as
     * `DELIVERED` and overwrites their DHT slots with tombstones.
     */
    suspend fun processPiggybackedAck(contactId: String, lastReceivedSeq: Int) = withContext(Dispatchers.IO) {
        if (contactId == ChatRepository.SELF_CONTACT_ID) return@withContext
        if (lastReceivedSeq < 0) return@withContext
        val contact = ctx.contactDao.getContactById(contactId) ?: return@withContext
        val pending = ctx.messageDao.getPendingDeliveryMessagesForContact(contactId)
        if (pending.isEmpty()) return@withContext
        val oldestPendingSeq = pending.minOf { it.seqNum }
        val resolvedFrontier = CoverAckProtocol.resolveCumulativeAckFrontier(
            wireAck = lastReceivedSeq,
            senderCounterOut = contact.counterOut,
            oldestPendingSeq = oldestPendingSeq
        ) ?: return@withContext
        if (resolvedFrontier <= 0) return@withContext
        for (msg in pending) {
            // Media and sketches wait for their own ACK because multi-part transfers or lookahead
            // can advance the base window independently of completion.
            if (msg.seqNum < resolvedFrontier && msg.voiceBytes == null && msg.imageBytes == null &&
                !VectorSketchCodec.isVectorSketchWireText(msg.rawTextContent)
            ) {
                markOutgoingMessageDeliveredAndTombstone(msg)
            }
        }
    }

    /**
     * Registers `task` and launches a coroutine loop that periodically republishes its payload
     * according to `policy` until acknowledged, expired, or maximum retries are reached.
     */
    fun startRepublishLoopForMessage(
        task: PollingWorker.RepublishTask,
        policy: RepublishPolicy? = null
    ): Job {
        PollingWorker.registerRepublishTask(task)
        ctx.onRepublishTaskUpdated?.invoke()
        val inFlight = AtomicBoolean(false)
        return ctx.repositoryScope.launch {
            while (isActive && PollingWorker.isRepublishTaskRegistered(task.messageId)) {
                val effectivePolicy = policy ?: RepublishPolicy()
                val now = System.currentTimeMillis()
                val age = (now - task.initialSentTimestamp).coerceAtLeast(0L)
                if (effectivePolicy.isExpired(age)) {
                    markMessageExpiredOffline(task.messageId)
                    break
                }

                val interval = if (policy != null) {
                    effectivePolicy.getIntervalForAge(age)
                } else {
                    task.intervalMs
                }
                delay(interval)
                if (!isActive || !PollingWorker.isRepublishTaskRegistered(task.messageId)) break

                val republishNow = System.currentTimeMillis()
                val republishAge = (republishNow - task.initialSentTimestamp).coerceAtLeast(0L)
                if (effectivePolicy.isExpired(republishAge)) {
                    markMessageExpiredOffline(task.messageId)
                    break
                }

                if (ctx.isStrictPoissonShaping()) {
                    if (inFlight.compareAndSet(false, true)) {
                        ctx.enqueueCodedFrame(
                            target = task.target,
                            frame = task.payload.copyOf(),
                            seq = task.seq,
                            seed = task.edPrivateKeySeed,
                            skipLocalStore = true,
                            messageId = task.messageId,
                            contactId = task.contactId,
                            packetClass = PacketClass.BACKGROUND_COVER,
                            beforeSend = { PollingWorker.isRepublishTaskRegistered(task.messageId) },
                            onSent = { ok ->
                                inFlight.set(false)
                                if (ok) {
                                    task.lastRepublishedTimestamp = System.currentTimeMillis()
                                    task.currentAttempts++
                                    if (task.currentAttempts >= task.maxRetries) {
                                        PollingWorker.unregisterRepublishTask(task.messageId)?.zeroSensitiveMemory()
                                        ctx.onRepublishTaskUpdated?.invoke()
                                    }
                                }
                            }
                        )
                    }
                    continue
                }

                ctx.dhtLeafNode.putMutable(
                    target = task.target,
                    v = task.payload,
                    seq = task.seq,
                    salt = null,
                    sk = task.edPrivateKeySeed
                )
                task.lastRepublishedTimestamp = republishNow
                task.currentAttempts++
                if (task.currentAttempts >= task.maxRetries) {
                    PollingWorker.unregisterRepublishTask(task.messageId)?.zeroSensitiveMemory()
                    ctx.onRepublishTaskUpdated?.invoke()
                    break
                }
            }
        }
    }

    /**
     * Executes a single republishing pass over all registered unacknowledged messages using `policy`
     * and `currentTimeMs`, returning the count of republished items.
     */
    suspend fun republishUnacknowledgedMessages(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = withContext(Dispatchers.IO) {
        val effectivePolicy = if (ctx.isFastTestMode && policy == RepublishPolicy()) {
            RepublishPolicy(
                tier1IntervalMs = 10_000L,
                tier1ThresholdMs = 60_000L,
                tier2IntervalMs = 20_000L,
                tier2ThresholdMs = 120_000L,
                tier3IntervalMs = 40_000L,
                maxTtlMs = 600_000L
            )
        } else {
            policy
        }
        val strict = ctx.isStrictPoissonShaping()
        PollingWorker.executeRepublishPass(
            dhtClient = ctx.dhtLeafNode,
            policy = effectivePolicy,
            currentTimeMs = currentTimeMs,
            onMessageExpired = { messageId -> markMessageExpiredOffline(messageId) },
            strictPoissonShaping = strict,
            outboundQueue = if (strict) ctx.outboundPoissonQueue else null,
            onEnqueueRepublish = if (strict) {
                { task, age ->
                    ctx.enqueueCodedFrame(
                        target = task.target,
                        frame = task.payload.copyOf(),
                        seq = task.seq,
                        seed = task.edPrivateKeySeed,
                        skipLocalStore = true,
                        messageId = task.messageId,
                        contactId = task.contactId,
                        packetClass = PacketClass.BACKGROUND_COVER,
                        beforeSend = { PollingWorker.isRepublishTaskRegistered(task.messageId) },
                        onSent = { ok ->
                            PollingWorker.markStrictRepublishCompleted(task, ok, age, ctx.dhtLeafNode)
                        }
                    )
                    true
                }
            } else {
                null
            }
        )
    }

    /**
     * Enqueues a 20-byte DHT `target` into the bounded FIFO pre-warm queue, deduplicating any
     * identical target already present.
     */
    fun enqueuePreWarmTarget(target: ByteArray) {
        if (target.size != 20) return
        val copy = target.copyOf()
        ctx.pendingPreWarmQueue.removeIf { it.contentEquals(copy) }
        ctx.pendingPreWarmQueue.addLast(copy)
        while (ctx.pendingPreWarmQueue.size > 128) {
            ctx.pendingPreWarmQueue.pollFirst()
        }
    }

    /**
     * Pre-warms up to `budget` DHT routing-table lookup paths, prioritizing `focusContactId`,
     * queued pre-warm targets, remaining contacts, and decoy addresses with intra-batch jitter.
     */
    suspend fun executePreWarmBatch(
        focusContactId: String? = null,
        budget: Int = ctx.pollBatchSize
    ): Int = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext 0
        if (ctx.isFastTestMode || DhtLeafNode.isFastTestMode || budget <= 0) {
            return@withContext 0
        }
        if (!isPreWarming.compareAndSet(false, true)) {
            return@withContext 0
        }
        try {
            val selectedTargets = mutableListOf<ByteArray>()
            fun addUniqueTarget(target: ByteArray) {
                if (selectedTargets.size < budget && target.size == 20 && selectedTargets.none { it.contentEquals(target) }) {
                    selectedTargets.add(target.copyOf())
                }
            }

            if (focusContactId != null && focusContactId != ChatRepository.SELF_CONTACT_ID) {
                ctx.contactDao.getContactById(focusContactId)?.let { focusContact ->
                    addUniqueTarget(RatchetChain.getNextExpectedTarget(focusContact.chainKeyIn, focusContact.counterIn))
                }
            }

            while (selectedTargets.size < budget) {
                val queued = ctx.pendingPreWarmQueue.pollFirst() ?: break
                addUniqueTarget(queued)
            }

            if (selectedTargets.size < budget) {
                val contacts = ctx.contactDao.getAllContactsFlow().firstOrNull() ?: emptyList()
                for (contact in contacts) {
                    if (selectedTargets.size >= budget) break
                    if (contact.id == ChatRepository.SELF_CONTACT_ID) continue
                    addUniqueTarget(RatchetChain.getNextExpectedTarget(contact.chainKeyIn, contact.counterIn))
                }
            }

            val countNeeded = (budget - selectedTargets.size).coerceAtLeast(0)
            if (countNeeded > 0) {
                val decoyTargets = ctx.decoyTargetPool.getDecoyTargets(countNeeded) {
                    runBlocking { collectExpiringAndPastTargets(focusContactId) }
                }
                for (decoy in decoyTargets) {
                    addUniqueTarget(decoy)
                }
                while (selectedTargets.size < budget) {
                    addUniqueTarget(CryptoUtils.sha1(CryptoUtils.secureRandomBytes(32)))
                }
            }

            val shuffled = selectedTargets.take(budget).shuffled(ctx.pollBatchRandom)
            for (i in shuffled.indices) {
                try {
                    ctx.dhtLeafNode.preWarmTarget(shuffled[i])
                } catch (_: Exception) {}
                if (i < shuffled.size - 1 && ctx.intraBatchJitterMaxMs > 0L) {
                    val span = (ctx.intraBatchJitterMaxMs - ctx.intraBatchJitterMinMs).coerceAtLeast(1L)
                    val jitter = ctx.intraBatchJitterMinMs + (ctx.pollBatchRandom.nextDouble() * span).toLong()
                    if (jitter > 0L) {
                        delay(jitter)
                    }
                }
            }
            shuffled.size
        } finally {
            isPreWarming.set(false)
        }
    }

    /** Pre-warms the next expected incoming targets across all contacts within the default batch budget. */
    suspend fun preWarmAllContactsNextTargets() {
        executePreWarmBatch(focusContactId = null, budget = ctx.pollBatchSize)
    }

    /** Pre-warms the next expected incoming target prioritizing `contactId`. */
    suspend fun preWarmContactNextTarget(contactId: String) {
        executePreWarmBatch(focusContactId = contactId, budget = ctx.pollBatchSize)
    }

    /**
     * Drains real frames from `OutboundPoissonQueue` directly onto the DHT when strict Poisson
     * shaping is disabled and Tor transport is not blocked, discarding dummy cover frames.
     */
    suspend fun flushOutboundPoissonQueue(): Int = withContext(Dispatchers.IO) {
        poissonFlushMutex.withLock {
            var count = 0
            while (!ctx.isStrictPoissonShaping() && ctx.dhtLeafNode.torTransportMode != TorTransportMode.BLOCKED_ERROR) {
                val frame = ctx.outboundPoissonQueue.pollImmediate() ?: break
                if (frame.isDummyCover) {
                    frame.zeroSensitiveMemory()
                    continue
                }

                var requeued = false
                val ok = try {
                    val sent = try {
                        ctx.dhtLeafNode.putScheduledFrame(frame)
                    } catch (e: CancellationException) {
                        ctx.outboundPoissonQueue.pushFront(frame)
                        requeued = true
                        throw e
                    } catch (_: Exception) {
                        false
                    }
                    if (!sent && frame.beforeSend == null && ctx.dhtLeafNode.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
                        ctx.outboundPoissonQueue.pushFront(frame)
                        requeued = true
                    }
                    sent
                } finally {
                    if (!requeued) frame.sk.fill(0)
                }
                if (requeued) break

                count++
                if (ok) {
                    ctx.decoyTargetPool.registerPopulatedTarget(frame.target)
                }
                try {
                    frame.onSent?.invoke(ok)
                } catch (_: Throwable) {}
            }
            count
        }
    }

    private sealed interface PollTask {
        val target: ByteArray
        val isSelf: Boolean
        val seqNum: Long
        val entityId: String
        val isFocused: Boolean
        val priorityWeight: Double
        val packetType: TransportPacketType get() = TransportPacketType.SMALL_TEXT
        val signingSeed: ByteArray? get() = null
        fun deriveSigningSeed(): ByteArray? = signingSeed?.copyOf()
        suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean
    }

    private inner class DecoyPollTask(
        override val target: ByteArray
    ) : PollTask {
        override val isSelf: Boolean = true
        override val seqNum: Long = 0L
        override val entityId: String = "decoy"
        override val isFocused: Boolean = false
        override val priorityWeight: Double = 1.0
        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item != null) {
                harvestUndecryptableItem(target, item)
            }
            return false
        }
    }

    private inner class CodedAttachmentPollTask(
        private val contactId: String,
        private val probe: CodedAttachmentReceiver.Probe,
        override val isFocused: Boolean
    ) : PollTask {
        override val target: ByteArray get() = probe.target
        override val isSelf: Boolean get() = contactId == ChatRepository.SELF_CONTACT_ID
        override val seqNum: Long get() = probe.counter.toLong()
        override val entityId: String get() = contactId
        override val priorityWeight: Double = 1.0

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean = item != null && ctx.codedAttachmentReceiver.acceptProbe(contactId, probe, item) != CodedAttachmentReceiver.Result.NONE
    }

    private inner class WholeRecordShardPollTask(
        val baseTask: PollTask,
        val shardIndex: Int,
        override val target: ByteArray,
        val baseSeedCopy: ByteArray,
        val isKnownCoded: Boolean
    ) : PollTask {
        override val isSelf: Boolean get() = baseTask.isSelf
        override val seqNum: Long get() = baseTask.seqNum
        override val entityId: String get() = baseTask.entityId
        override val isFocused: Boolean get() = baseTask.isFocused
        override val packetType: TransportPacketType get() = baseTask.packetType
        override val priorityWeight: Double get() = if (isKnownCoded) 14.0 else 2.0

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean = false
    }

    private inner class LegacyAttachmentPollTask(
        override val entityId: String,
        private val probe: MediaTransferRepository.LegacyChunkProbe,
        override val isFocused: Boolean
    ) : PollTask {
        override val target: ByteArray get() = probe.target
        override val isSelf: Boolean = false
        override val seqNum: Long get() = probe.counter.toLong()
        override val priorityWeight: Double get() = if (probe.transferId == null) 1.0 else 4.0
        override val packetType: TransportPacketType = TransportPacketType.VECTOR_GRAPHIC

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean = item != null && ctx.mediaTransferRepo.acceptLegacyChunkProbe(entityId, probe, item)
    }

    private inner class ContactSlotPollTask(
        override val target: ByteArray,
        val contactId: String,
        val slot: RatchetChain.SlotParameters,
        override val isSelf: Boolean,
        override val seqNum: Long,
        override val isFocused: Boolean = false,
        val lookaheadDistance: Int = 0,
        val expectedRekeyEpoch: Long = 0L
    ) : PollTask {
        override val entityId: String get() = contactId
        override val priorityWeight: Double
            get() = if (lookaheadDistance == 0) 10.0 else 10.0 / (1.0 + lookaheadDistance)
        override val signingSeed: ByteArray get() = slot.edPrivateKeySeed

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item == null) return false
            val result = ctx.getContactMutex(contactId).withLock {
                val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
                if (contact.rekeyEpoch != expectedRekeyEpoch || slot.counter < contact.counterIn) {
                    return@withLock false
                }
                if (slot.counter > contact.counterIn) {
                    val intermediateSlots = RatchetChain.computeLookaheadSlots(
                        startChainKey = contact.chainKeyIn,
                        startCounter = contact.counterIn,
                        windowSize = slot.counter - contact.counterIn
                    )
                    for (interSlot in intermediateSlots) {
                        if (interSlot.counter < slot.counter) {
                            val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
                            if (!bitmap.isReceived(interSlot.counter)) {
                                if (ctx.skippedKeyDao != null) {
                                    val count = ctx.skippedKeyDao.countSkippedKeys(contactId)
                                    if (count >= ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT) {
                                        ctx.skippedKeyDao.deleteOldestSkippedKeys(contactId, count - ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT + 1)
                                    }
                                    ctx.skippedKeyDao.insertOrUpdate(
                                        SkippedKeyEntity(
                                            contactId = contactId,
                                            slotIndex = interSlot.counter,
                                            msgKey = interSlot.msgKey,
                                            target = interSlot.target,
                                            edPrivateKeySeed = interSlot.edPrivateKeySeed
                                        )
                                    )
                                }
                            }
                        }
                    }
                }
                val processed = ctx.directMessageRepo.processIncomingItem(contactId, slot, item, isSelf)
                if (!processed) {
                    harvestUndecryptableItem(slot.target, item)
                    false
                } else {
                    consecutiveEmptyPollsByContact.remove(contactId)
                    ctx.directMessageRepo.drainOutboxInternal(contactId, force = true)
                    ctx.groupChatRepo.drainDeferredGroupControlsInternal(contactId)
                    true
                }
            }
            ctx.groupChatRepo.drainPostUnlockGroupActions(contactId)
            return result
        }
    }

    private inner class DirectFallbackPollTask(
        override val target: ByteArray,
        val contactId: String,
        val primarySlot: RatchetChain.SlotParameters,
        val fallbackSeed: ByteArray,
        override val isSelf: Boolean,
        override val seqNum: Long,
        override val isFocused: Boolean = false,
        val expectedRekeyEpoch: Long = 0L
    ) : PollTask {
        override val entityId: String get() = contactId
        override val priorityWeight: Double = 1.5
        override val signingSeed: ByteArray get() = fallbackSeed

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            try {
                if (item == null) return false
                val result = ctx.getContactMutex(contactId).withLock {
                    val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
                    if (contact.rekeyEpoch != expectedRekeyEpoch || primarySlot.counter != contact.counterIn) {
                        return@withLock false
                    }
                    val effectiveSlot = primarySlot.copy(
                        target = target,
                        edPrivateKeySeed = fallbackSeed
                    )
                    val processed = ctx.directMessageRepo.processIncomingItem(contactId, effectiveSlot, item, isSelf)
                    if (!processed) {
                        harvestUndecryptableItem(target, item)
                        false
                    } else {
                        consecutiveEmptyPollsByContact.remove(contactId)
                        ctx.directMessageRepo.drainOutboxInternal(contactId, force = true)
                        ctx.groupChatRepo.drainDeferredGroupControlsInternal(contactId)
                        true
                    }
                }
                ctx.groupChatRepo.drainPostUnlockGroupActions(contactId)
                return result
            } finally {
                fallbackSeed.fill(0)
            }
        }
    }

    private inner class SkippedKeyPollTask(
        override val target: ByteArray,
        val contactId: String,
        val skippedKey: SkippedKeyEntity,
        override val isSelf: Boolean,
        override val seqNum: Long,
        override val isFocused: Boolean = false
    ) : PollTask {
        override val entityId: String get() = contactId
        override val priorityWeight: Double = 12.0
        override val signingSeed: ByteArray get() = skippedKey.rawEdPrivateKeySeed

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item == null) return false
            val result = ctx.getContactMutex(contactId).withLock {
                try {
                    val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
                    val frameMsg = BinaryFrameCodec.unpackAeadFrame(
                        key = skippedKey.rawMsgKey,
                        frame = item.v,
                        target = skippedKey.target,
                        direction = contact.inboundDirection
                    )
                    if (frameMsg.seqNum != (skippedKey.slotIndex and 0xFFFF)) {
                        return@withLock false
                    }
                    val signedText = (frameMsg.payload as? BinaryFrameCodec.DecodedPayload.TextMessage)?.sqiSignPublicKey != null
                    val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
                    val handled = when (frameMsg.msgType) {
                        BinaryFrameCodec.TYPE_TEXT_MESSAGE -> {
                            if (ctx.database != null && !isSelf) {
                                val processed = ctx.durableDirectDelivery.storeIncomingText(
                                    contact, skippedKey.slotIndex, skippedKey.target, skippedKey.rawMsgKey,
                                    skippedKey.rawEdPrivateKeySeed, frameMsg, bitmap,
                                    nextChainKey = null, skipped = true
                                )
                                if (processed) {
                                    processPiggybackedAck(contactId, frameMsg.last_received_seq)
                                    skippedKey.destroy()
                                }
                                return@withLock processed
                            }
                            val textPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.TextMessage
                            val seqEpoch = skippedKey.slotIndex / 65536
                            if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, skippedKey.slotIndex, false)) {
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = skippedKey.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = textPayload.text,
                                        status = "DELIVERED",
                                        replyToSeqEpoch = textPayload.replyToSeqEpoch,
                                        replyToSeqNum = textPayload.replyToSeqNum
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, textPayload.text, false)
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                val sack = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                                try {
                                    ctx.enqueueCoverAck(
                                        contactId = contactId,
                                        messageId = "${skippedKey.slotIndex}",
                                        ratchetKey = rawRatchetKey,
                                        seqNum = skippedKey.slotIndex,
                                        selectiveAckBaseSeq = sack?.first,
                                        selectiveAckBitmap = sack?.second ?: 0L
                                    )
                                } finally {
                                    rawRatchetKey.fill(0)
                                }
                            } else {
                                rawRatchetKey.fill(0)
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_REACTION -> {
                            val reactionPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.Reaction
                            ctx.directMessageRepo.applyIncomingReaction(contactId, reactionPayload)
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_LOCATION_PIN -> {
                            val locPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.LocationPin
                            val seqEpoch = skippedKey.slotIndex / 65536
                            if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, skippedKey.slotIndex, false)) {
                                val locText = LocationPinData(
                                    locPayload.latitude,
                                    locPayload.longitude,
                                    locPayload.altitude,
                                    locPayload.accuracy,
                                    locPayload.note
                                ).toPayloadText()
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = skippedKey.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = locText,
                                        status = "DELIVERED"
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, locText, false)
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_VOICE_NOTE -> {
                            if (ctx.database != null && !isSelf) {
                                val processed = ctx.durableDirectDelivery.storeVoiceSegment(
                                    contact,
                                    skippedKey.slotIndex,
                                    skippedKey.target,
                                    skippedKey.rawMsgKey,
                                    skippedKey.rawEdPrivateKeySeed,
                                    frameMsg,
                                    bitmap,
                                    nextChainKey = null
                                )
                                if (processed) skippedKey.destroy()
                                return@withLock processed
                            }
                            val voicePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.VoiceNote
                            val assembled = ctx.voiceSegmentAssembler.ingest(voicePayload)
                            if (assembled != null) {
                                val seqEpoch = skippedKey.slotIndex / 65536
                                if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, skippedKey.slotIndex, false)) {
                                    ctx.messageDao.insertMessage(
                                        MessageEntity(
                                            contactId = contactId,
                                            isOutgoing = false,
                                            seqEpoch = seqEpoch,
                                            seqNum = skippedKey.slotIndex,
                                            ackNum = frameMsg.ackNum,
                                            timestamp = frameMsg.timestampUTC,
                                            voiceBytes = assembled.voiceBytes,
                                            voiceDurationMs = assembled.totalDurationMs,
                                            status = "DELIVERED",
                                            replyToSeqEpoch = assembled.replyToSeqEpoch,
                                            replyToSeqNum = assembled.replyToSeqNum
                                        )
                                    )
                                    ctx.onIncomingMessageDelivered?.invoke(contactId, "Voice Note (${assembled.totalDurationMs / 1000}s)", false)
                                }
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_GROUP_CONTROL -> {
                            val controlPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.GroupControl
                            ctx.groupChatRepo.processIncomingGroupControl(
                                contactId = contactId,
                                control = controlPayload,
                                deferCrossContactActions = true
                            )
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                ctx.pendingAckQueue.enqueue(
                                    org.pqchat.dht.traffic.PendingAck(
                                        contactId = contactId,
                                        messageId = "${skippedKey.slotIndex}",
                                        ratchetKey = rawRatchetKey,
                                        seqNum = skippedKey.slotIndex
                                    )
                                )
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE -> {
                            val invitePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SealedGroupInvite
                            ctx.groupChatRepo.processIncomingSealedGroupInvite(contactId, invitePayload, skippedKey.rawMsgKey)
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                ctx.pendingAckQueue.enqueue(
                                    org.pqchat.dht.traffic.PendingAck(
                                        contactId = contactId,
                                        messageId = "${skippedKey.slotIndex}",
                                        ratchetKey = rawRatchetKey,
                                        seqNum = skippedKey.slotIndex
                                    )
                                )
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_SAFETY_CANARY -> {
                            val canaryPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SafetyCanary
                            val seqEpoch = skippedKey.slotIndex / 65536
                            if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, skippedKey.slotIndex, false)) {
                                val reasonStr = when (canaryPayload.triggerReason) {
                                    BinaryFrameCodec.CANARY_REASON_DEAD_MAN_TIMEOUT -> "Dead Man's Switch timeout"
                                    BinaryFrameCodec.CANARY_REASON_DURESS_PIN -> "Duress PIN emergency"
                                    BinaryFrameCodec.CANARY_REASON_MANUAL_SOS -> "Manual SOS trigger"
                                    else -> "Emergency trigger"
                                }
                                val locPart = if (canaryPayload.latitude != 0.0 || canaryPayload.longitude != 0.0) {
                                    " Location: %.5f, %.5f.".format(java.util.Locale.US, canaryPayload.latitude, canaryPayload.longitude)
                                } else {
                                    ""
                                }
                                val alertText = "[SAFETY CANARY ALERT] Reason: $reasonStr.$locPart Note: ${canaryPayload.note}"
                                val targetAck = CoverAckProtocol.computeAckTarget(skippedKey.rawMsgKey, "${skippedKey.slotIndex}")
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = skippedKey.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = alertText,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = skippedKey.rawMsgKey,
                                        slotTarget = skippedKey.target,
                                        slotEdSeed = skippedKey.rawEdPrivateKeySeed
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, alertText, true)
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                ctx.enqueueCoverAck(
                                    contactId = contactId,
                                    messageId = "${skippedKey.slotIndex}",
                                    ratchetKey = rawRatchetKey,
                                    seqNum = skippedKey.slotIndex
                                )
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_COMPRESSED_MICRO_DOC -> {
                            val payloadText = when (val docPayload = frameMsg.payload) {
                                is BinaryFrameCodec.DecodedPayload.CompressedMicroDoc ->
                                    CompressedMicroDocData(docPayload.title, docPayload.markdownBody).toPayloadText()

                                is BinaryFrameCodec.DecodedPayload.ContactIntroducer ->
                                    ContactIntroducerData(docPayload.introducedName, docPayload.qrPayload).toPayloadText()

                                else -> null
                            }
                            val ttl = (frameMsg.payload as? BinaryFrameCodec.DecodedPayload.CompressedMicroDoc)?.ephemeralTtlSeconds ?: 0L
                            val preview = when (val docPayload = frameMsg.payload) {
                                is BinaryFrameCodec.DecodedPayload.CompressedMicroDoc -> "[Micro-Doc] ${docPayload.title}"
                                is BinaryFrameCodec.DecodedPayload.ContactIntroducer -> "[Contact Introducer] ${docPayload.introducedName}"
                                else -> "[Micro-Doc]"
                            }
                            val seqEpoch = skippedKey.slotIndex / 65536
                            if (payloadText != null && !ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, skippedKey.slotIndex, false)) {
                                val targetAck = CoverAckProtocol.computeAckTarget(skippedKey.rawMsgKey, "${skippedKey.slotIndex}")
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = skippedKey.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = payloadText,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = skippedKey.rawMsgKey,
                                        slotTarget = skippedKey.target,
                                        slotEdSeed = skippedKey.rawEdPrivateKeySeed,
                                        ephemeralTtlSeconds = ttl,
                                        expiresAtTimestamp = null
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, preview, false)
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                ctx.enqueueCoverAck(
                                    contactId = contactId,
                                    messageId = "${skippedKey.slotIndex}",
                                    ratchetKey = rawRatchetKey,
                                    seqNum = skippedKey.slotIndex
                                )
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_KEY_REVOCATION -> {
                            val revPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
                            val deferredRotations = mutableListOf<String>()
                            ctx.directMessageRepo.handleIncomingKeyRevocation(
                                contactId = contactId,
                                payload = revPayload,
                                groupId = null,
                                seqNum = skippedKey.slotIndex,
                                ackNum = frameMsg.ackNum,
                                timestampUtc = frameMsg.timestampUTC,
                                deferredGroupRotations = deferredRotations
                            )
                            if (deferredRotations.isNotEmpty()) {
                                ctx.pendingPostUnlockGroupLeaveRotations
                                    .computeIfAbsent(contactId) { ConcurrentHashMap.newKeySet() }
                                    .addAll(deferredRotations)
                            }
                            bitmap.markReceived(skippedKey.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = skippedKey.rawMsgKey.copyOf()
                            skippedKey.destroy()
                            ctx.skippedKeyDao?.deleteSkippedKey(contactId, skippedKey.slotIndex)
                            if (!isSelf) {
                                ctx.enqueueCoverAck(
                                    contactId = contactId,
                                    messageId = "${skippedKey.slotIndex}",
                                    ratchetKey = rawRatchetKey,
                                    seqNum = skippedKey.slotIndex
                                )
                            }
                            true
                        }

                        else -> {
                            harvestUndecryptableItem(skippedKey.target, item)
                            false
                        }
                    }
                    if (handled && !signedText && !isSelf) {
                        processPiggybackedAck(contactId, frameMsg.last_received_seq)
                    }
                    handled
                } catch (_: Exception) {
                    harvestUndecryptableItem(skippedKey.target, item)
                    false
                }
            }
            ctx.groupChatRepo.drainPostUnlockGroupActions(contactId)
            return result
        }
    }

    private inner class GroupMemberSlotPollTask(
        override val target: ByteArray,
        val groupId: String,
        val member: GroupMemberEntity,
        val slot: RatchetChain.SlotParameters,
        val baseSlot: RatchetChain.SlotParameters,
        val isIndividualSlot: Boolean,
        val groupIdBytes: ByteArray,
        val memberIdBytes: ByteArray,
        override val seqNum: Long,
        override val isFocused: Boolean = false,
        val lookaheadDistance: Int = 0,
        val expectedEpoch: Long = 0L,
        val expectedChainKey: ByteArray = member.rawChainKeyIn.copyOf()
    ) : PollTask {
        override val isSelf: Boolean = false
        override val entityId: String get() = "${groupId}_${member.memberId}"
        override val priorityWeight: Double
            get() = if (lookaheadDistance == 0) 10.0 else 10.0 / (1.0 + lookaheadDistance)
        override val signingSeed: ByteArray get() = slot.edPrivateKeySeed

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item == null) return false
            val preValid = ctx.getGroupMemberStateLock(groupId).withLock {
                val preMember = ctx.groupMemberDao?.getMember(groupId, member.memberId)
                if (!ctx.groupChatRepo.isGroupMemberSlotValidForState(
                        groupId = groupId,
                        capturedCounter = member.counterIn,
                        expectedEpoch = expectedEpoch,
                        expectedChainKey = expectedChainKey,
                        slotCounter = slot.counter,
                        freshMember = preMember
                    )
                ) {
                    return@withLock false
                }
                val preBitmap = SlidingWindowBitmap(preMember!!.receivedBitmapBase, 1024, preMember.receivedBitmap)
                !preBitmap.isReceived(slot.counter)
            }
            if (!preValid) return false

            var deliveryNotification: Pair<String, Boolean>? = null
            val postUnlockRotations = mutableListOf<String>()
            val committed = ctx.getGroupMutex(groupId).withLock {
                try {
                    val frameMsg = BinaryFrameCodec.unpackGroupAeadFrame(
                        key = slot.msgKey,
                        frame = item.v,
                        target = slot.target,
                        groupId = groupIdBytes,
                        senderMemberId = memberIdBytes
                    )
                    MessageDebugLogger.logIncomingMessage(
                        contactId = groupId,
                        target = slot.target,
                        seq = item.seq,
                        senderEdPublicKey = item.k,
                        senderSignature = item.sig,
                        frame = item.v,
                        frameMsg = frameMsg
                    )

                    val saved = ctx.getGroupMemberStateLock(groupId).withLock {
                        val freshMember = ctx.groupMemberDao?.getMember(groupId, member.memberId)
                        if (!ctx.groupChatRepo.isGroupMemberSlotValidForState(
                                groupId = groupId,
                                capturedCounter = member.counterIn,
                                expectedEpoch = expectedEpoch,
                                expectedChainKey = expectedChainKey,
                                slotCounter = slot.counter,
                                freshMember = freshMember
                            )
                        ) {
                            return@withLock false
                        }

                        val bitmap = SlidingWindowBitmap(freshMember!!.receivedBitmapBase, 1024, freshMember.receivedBitmap)
                        if (!bitmap.isReceived(slot.counter)) {
                            deliveryNotification = ctx.groupChatRepo.ingestGroupMemberFramePayload(
                                groupId = groupId,
                                senderMember = freshMember,
                                slot = slot,
                                frameMsg = frameMsg,
                                deferredGroupRotations = postUnlockRotations
                            )
                        }
                        ctx.groupChatRepo.advanceGroupMemberIncomingState(
                            groupId = groupId,
                            member = freshMember,
                            bitmap = bitmap,
                            receivedSlotCounter = slot.counter
                        )
                        true
                    }
                    if (!saved) return@withLock false
                    true
                } catch (_: Exception) {
                    harvestUndecryptableItem(slot.target, item)
                    false
                }
            }
            if (committed) {
                for (rotateGroupId in postUnlockRotations.distinct()) {
                    try {
                        ctx.groupChatRepo.rotateGroupSenderKey(rotateGroupId)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {}
                }
                deliveryNotification?.let { (text, isImage) ->
                    ctx.onIncomingMessageDelivered?.invoke(groupId, text, isImage)
                }
                if (isIndividualSlot) {
                    val tombSeq = item.seq + 1
                    val slotHex = CryptoUtils.toHex(slot.target)
                    ctx.targetLastSeenSeq[slotHex] = maxOf(ctx.targetLastSeenSeq[slotHex] ?: 0L, tombSeq)
                    val targetCopy = slot.target.copyOf()
                    val edSeedCopy = slot.edPrivateKeySeed.copyOf()
                    if (ctx.isNetworkBackedDht && !ctx.isStrictPoissonShaping()) {
                        ctx.repositoryScope.launch {
                            try {
                                ctx.putCodedTombstones(
                                    target = targetCopy,
                                    seq = tombSeq,
                                    seed = edSeedCopy,
                                    skipLocalStore = true
                                )
                            } catch (_: Exception) {
                            } finally {
                                edSeedCopy.fill(0)
                            }
                        }
                    } else {
                        try {
                            ctx.putCodedTombstones(
                                target = targetCopy,
                                seq = tombSeq,
                                seed = edSeedCopy,
                                skipLocalStore = true
                            )
                        } catch (_: Exception) {
                        } finally {
                            edSeedCopy.fill(0)
                        }
                    }
                }
            }
            return committed
        }
    }

    private inner class PendingAckPollTask(
        override val target: ByteArray,
        val messageId: Long,
        val contactId: String,
        val ratchetKey: ByteArray,
        val seqNumInt: Int,
        val slotTarget: ByteArray?,
        val slotEdSeed: ByteArray?,
        override val isSelf: Boolean,
        override val isFocused: Boolean = false
    ) : PollTask {
        override val entityId: String get() = contactId
        override val seqNum: Long = seqNumInt.toLong()
        override val priorityWeight: Double = 8.0
        override fun deriveSigningSeed(): ByteArray = CoverAckProtocol.deriveAckSeed(ratchetKey, "$seqNumInt")

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item == null) return false
            val parsedAck = CoverAckProtocol.parseAckPayload(
                ratchetKey = ratchetKey,
                frame = item.v,
                expectedMessageId = "$seqNumInt",
                expectedSeqNum = seqNumInt
            )
            if (parsedAck != null) {
                val msg = ctx.messageDao.getMessageById(messageId)
                if (msg != null) {
                    applyParsedAckUpdate(msg, parsedAck)
                } else {
                    ctx.messageDao.updateStatus(messageId, if (parsedAck.isSeqRead(seqNumInt)) "READ" else "DELIVERED")
                    PollingWorker.unregisterRepublishTask(messageId)?.zeroSensitiveMemory()
                    ctx.onRepublishTaskUpdated?.invoke()
                }
                return true
            }
            return false
        }
    }

    private inner class PendingGroupControlAckPollTask(
        override val target: ByteArray,
        val record: ChatRepository.PendingGroupControlRecord,
        override val isFocused: Boolean = false
    ) : PollTask {
        override val entityId: String get() = record.contactId
        override val isSelf: Boolean = record.contactId == ChatRepository.SELF_CONTACT_ID
        override val seqNum: Long = record.seqNum.toLong()
        override val priorityWeight: Double = 8.0
        override fun deriveSigningSeed(): ByteArray = CoverAckProtocol.deriveAckSeed(record.ackRatchetKey, "${record.seqNum}")

        override suspend fun execute(item: DhtLeafNode.MutableItem?): Boolean {
            if (item == null) return false
            val isValid = CoverAckProtocol.verifyAckPayload(
                ratchetKey = record.ackRatchetKey,
                frame = item.v,
                expectedMessageId = "${record.seqNum}",
                expectedSeqNum = record.seqNum
            )
            if (isValid) {
                PollingWorker.unregisterRepublishTask(record.taskId)?.zeroSensitiveMemory()
                ctx.pendingGroupControls.remove(record.taskId)
                ctx.onRepublishTaskUpdated?.invoke()
                ctx.researchTelemetry?.recordDeliveryAck(record.slotTarget)
                try {
                    val tombSeq = maxOf(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, record.maxPublishedSeq + 1L)
                    ctx.putCodedTombstones(
                        target = record.slotTarget,
                        seq = tombSeq,
                        seed = record.slotEdSeed,
                        skipLocalStore = true,
                        recordTelemetry = true
                    )
                } catch (_: Exception) {
                } finally {
                    record.zeroSensitiveMemory()
                }
                return true
            }
            return false
        }
    }

    private fun sampleWeightedFairStratified(
        candidateTasks: List<PollTask>,
        batchSize: Int,
        focusContactId: String?
    ): List<PollTask> {
        if (candidateTasks.isEmpty() || batchSize <= 0) return emptyList()

        val uniqueByTarget = LinkedHashMap<String, PollTask>()
        for (task in candidateTasks) {
            val hex = CryptoUtils.toHex(task.target)
            val existing = uniqueByTarget[hex]
            if (existing == null || task.priorityWeight > existing.priorityWeight) {
                uniqueByTarget[hex] = task
            }
        }
        val candidates = uniqueByTarget.values.toList()

        if (candidates.size <= batchSize) {
            return candidates
        }

        fun sampleWithoutReplacement(pool: List<PollTask>, k: Int): List<PollTask> {
            if (pool.size <= k) return pool
            if (k <= 0) return emptyList()

            val entityCounts = pool.groupingBy { it.entityId }.eachCount()
            val scored = pool.map { task ->
                val entityCount = entityCounts[task.entityId] ?: 1
                val fairnessDamping = Math.sqrt(entityCount.toDouble()).coerceAtLeast(1.0)
                val effectiveWeight = (task.priorityWeight / fairnessDamping).coerceAtLeast(1e-4)

                val u = ctx.pollBatchRandom.nextDouble().coerceIn(1e-12, 1.0 - 1e-12)
                val key = Math.pow(u, 1.0 / effectiveWeight)
                Pair(task, key)
            }

            return scored.sortedByDescending { it.second }.take(k).map { it.first }
        }

        fun selectCurrentFairly(pool: List<PollTask>, k: Int): List<PollTask> {
            if (pool.size <= k) return pool
            if (k <= 0) return emptyList()

            val byEntity = pool.groupBy { it.entityId }.values.toMutableList()
            byEntity.shuffle(ctx.pollBatchRandom)
            val guaranteed = byEntity.take(k).map { entityTasks ->
                entityTasks[ctx.pollBatchRandom.nextInt(entityTasks.size)]
            }.toMutableList()

            if (guaranteed.size < k) {
                val selectedTargets = guaranteed.map { CryptoUtils.toHex(it.target) }.toSet()
                val remaining = pool.filter { CryptoUtils.toHex(it.target) !in selectedTargets }
                guaranteed += sampleWithoutReplacement(remaining, k - guaranteed.size)
            }
            return guaranteed.take(k)
        }

        if (focusContactId != null) {
            val focusedPool = candidates.filter { it.isFocused }
            val backgroundPool = candidates.filter { !it.isFocused }

            if (focusedPool.isNotEmpty() && backgroundPool.isNotEmpty()) {
                val bgQuotaDesired = minOf(backgroundPool.size, maxOf(1, batchSize / 4))
                val focusQuota = minOf(focusedPool.size, batchSize - bgQuotaDesired)
                val bgQuota = batchSize - focusQuota

                val focusedCurrent = focusedPool.filter {
                    (it is WholeRecordShardPollTask && it.isKnownCoded) ||
                        (it is ContactSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is GroupMemberSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is SkippedKeyPollTask)
                }.sortedBy {
                    when (it) {
                        is WholeRecordShardPollTask -> 0
                        is GroupMemberSlotPollTask -> 1
                        is ContactSlotPollTask -> 2
                        is SkippedKeyPollTask -> 3
                        else -> 4
                    }
                }
                val result = mutableListOf<PollTask>()
                if (focusedCurrent.isNotEmpty() && focusQuota > 0) {
                    val guaranteed = if (ctx.isFastTestMode || focusedCurrent.size <= focusQuota) {
                        focusedCurrent
                    } else {
                        selectCurrentFairly(focusedCurrent, focusQuota)
                    }
                    result.addAll(guaranteed)
                    val remainingFocusPool = focusedPool.filter { t -> guaranteed.none { it.target.contentEquals(t.target) } }
                    val remainingFocusQuota = focusQuota - guaranteed.size
                    if (remainingFocusQuota > 0 && remainingFocusPool.isNotEmpty()) {
                        result.addAll(sampleWithoutReplacement(remainingFocusPool, remainingFocusQuota))
                    }
                } else {
                    result.addAll(sampleWithoutReplacement(focusedPool, focusQuota))
                }

                val bgCurrent = backgroundPool.filter {
                    (it is WholeRecordShardPollTask && it.isKnownCoded) ||
                        (it is ContactSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is GroupMemberSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is SkippedKeyPollTask)
                }
                if (bgCurrent.isNotEmpty() && bgQuota > 0) {
                    val guaranteedBg = selectCurrentFairly(bgCurrent, bgQuota)
                    result.addAll(guaranteedBg)
                    val remainingBgPool = backgroundPool.filter { t -> guaranteedBg.none { it.target.contentEquals(t.target) } }
                    val remainingBgQuota = bgQuota - guaranteedBg.size
                    if (remainingBgQuota > 0 && remainingBgPool.isNotEmpty()) {
                        result.addAll(sampleWithoutReplacement(remainingBgPool, remainingBgQuota))
                    }
                } else {
                    result.addAll(sampleWithoutReplacement(backgroundPool, bgQuota))
                }

                return result.take(batchSize)
            } else if (focusedPool.isNotEmpty()) {
                val focusedCurrent = focusedPool.filter {
                    (it is WholeRecordShardPollTask && it.isKnownCoded) ||
                        (it is ContactSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is GroupMemberSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is SkippedKeyPollTask)
                }.sortedBy {
                    when (it) {
                        is WholeRecordShardPollTask -> 0
                        is GroupMemberSlotPollTask -> 1
                        is ContactSlotPollTask -> 2
                        is SkippedKeyPollTask -> 3
                        else -> 4
                    }
                }
                val result = mutableListOf<PollTask>()
                if (focusedCurrent.isNotEmpty()) {
                    val guaranteed = focusedCurrent.take(batchSize)
                    result.addAll(guaranteed)
                    val remaining = focusedPool.filter { t -> guaranteed.none { it.target.contentEquals(t.target) } }
                    val remainingQuota = batchSize - guaranteed.size
                    if (remainingQuota > 0 && remaining.isNotEmpty()) {
                        result.addAll(sampleWithoutReplacement(remaining, remainingQuota))
                    }
                    return result.take(batchSize)
                } else {
                    return sampleWithoutReplacement(focusedPool, batchSize)
                }
            } else {
                val bgCurrent = backgroundPool.filter {
                    (it is WholeRecordShardPollTask && it.isKnownCoded) ||
                        (it is ContactSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is GroupMemberSlotPollTask && it.lookaheadDistance == 0) ||
                        (it is SkippedKeyPollTask)
                }
                if (bgCurrent.isNotEmpty()) {
                    val guaranteed = selectCurrentFairly(bgCurrent, batchSize)
                    val result = mutableListOf<PollTask>()
                    result.addAll(guaranteed)
                    val remaining = backgroundPool.filter { t -> guaranteed.none { it.target.contentEquals(t.target) } }
                    val remainingQuota = batchSize - guaranteed.size
                    if (remainingQuota > 0 && remaining.isNotEmpty()) {
                        result.addAll(sampleWithoutReplacement(remaining, remainingQuota))
                    }
                    return result.take(batchSize)
                } else {
                    return sampleWithoutReplacement(backgroundPool, batchSize)
                }
            }
        } else {
            val currentTasks = candidates.filter {
                (it is WholeRecordShardPollTask && it.isKnownCoded) ||
                    (it is ContactSlotPollTask && it.lookaheadDistance == 0) ||
                    (it is GroupMemberSlotPollTask && it.lookaheadDistance == 0) ||
                    (it is SkippedKeyPollTask)
            }
            if (currentTasks.isNotEmpty()) {
                val guaranteed = selectCurrentFairly(currentTasks, batchSize)
                val result = mutableListOf<PollTask>()
                result.addAll(guaranteed)
                val remaining = candidates.filter { t -> guaranteed.none { it.target.contentEquals(t.target) } }
                val remainingQuota = batchSize - guaranteed.size
                if (remainingQuota > 0 && remaining.isNotEmpty()) {
                    result.addAll(sampleWithoutReplacement(remaining, remainingQuota))
                }
                return result.take(batchSize)
            } else {
                return sampleWithoutReplacement(candidates, batchSize)
            }
        }
    }

    /**
     * Executes a single constant-size (`batchSize`) stratified polling cycle across 1-on-1 contacts,
     * group member slots, pending ACK targets, coded attachment probes, and decoy targets.
     */
    suspend fun pollConstantBatch(
        focusContactId: String? = null,
        batchSize: Int = ctx.pollBatchSize,
        intraBatchJitterMinMs: Long = ctx.intraBatchJitterMinMs,
        intraBatchJitterMaxMs: Long = ctx.intraBatchJitterMaxMs
    ): Boolean = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
            return@withContext false
        }
        if (!ctx.isPollingBatch.compareAndSet(false, true)) {
            if (ctx.isFastTestMode) {
                delay(80L)
                if (!ctx.isPollingBatch.compareAndSet(false, true)) {
                    return@withContext false
                }
            } else {
                return@withContext false
            }
        }
        val loadedSkippedKeys = mutableListOf<SkippedKeyEntity>()
        val loadedPendingMsgs = mutableListOf<MessageEntity>()
        try {
            val sweepNow = System.currentTimeMillis()
            val lastSweep = lastKeyMaterialPurgeMs.get()
            if (sweepNow - lastSweep >= KEY_MATERIAL_PURGE_INTERVAL_MS &&
                lastKeyMaterialPurgeMs.compareAndSet(lastSweep, sweepNow)
            ) {
                try {
                    purgeStaleKeyMaterial(sweepNow)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {}
            }
            val tasks = mutableListOf<PollTask>()
            val attachmentTasks = mutableListOf<PollTask>()
            val attachmentBudget = maxOf(1, batchSize / 4)
            if (ctx.database != null) ctx.repositoryScope.launch { ctx.outboxPublisher.pushDue() }

            val contacts = ctx.contactDao.getAllContactsFlow().firstOrNull() ?: emptyList()
            val focusedGroup = if (focusContactId != null) ctx.groupDao?.getGroupById(focusContactId) else null
            val focusedMemberContactIds = if (focusedGroup != null) {
                val focusedGroupMembers = ctx.groupMemberDao?.getMembersForGroup(focusedGroup.groupId) ?: emptyList()
                val pendingControlContactIds = ctx.pendingGroupControls.values
                    .filter { it.groupId == focusedGroup.groupId }
                    .map { it.contactId }
                    .toSet()
                val activeMemberContactIds = focusedGroupMembers
                    .filter { it.isActive }
                    .mapNotNull { it.contactId }
                    .toSet()
                activeMemberContactIds + pendingControlContactIds
            } else {
                emptySet()
            }
            for (contact in contacts) {
                val isSelf = contact.id == ChatRepository.SELF_CONTACT_ID
                val isFocusedContact = (contact.id == focusContactId) || (contact.id in focusedMemberContactIds)

                val skipped = ctx.skippedKeyDao?.getSkippedKeysForContact(contact.id) ?: emptyList()
                loadedSkippedKeys.addAll(skipped)
                for (sk in skipped) {
                    tasks.add(
                        SkippedKeyPollTask(
                            target = sk.target,
                            contactId = contact.id,
                            skippedKey = sk,
                            isSelf = isSelf,
                            seqNum = sk.slotIndex.toLong(),
                            isFocused = isFocusedContact
                        )
                    )
                }

                val currentSlot = RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
                if (batchSize > 1) {
                    ctx.codedAttachmentReceiver.nextProbe(contact, currentSlot, skipped)?.let { probe ->
                        attachmentTasks.add(CodedAttachmentPollTask(contact.id, probe, isFocusedContact))
                    }
                    for (probe in ctx.mediaTransferRepo.legacyChunkProbes(contact, currentSlot, skipped, attachmentBudget)) {
                        attachmentTasks.add(LegacyAttachmentPollTask(contact.id, probe, isFocusedContact))
                    }
                }
                tasks.add(
                    ContactSlotPollTask(
                        target = currentSlot.target,
                        contactId = contact.id,
                        slot = currentSlot,
                        isSelf = isSelf,
                        seqNum = contact.counterIn.toLong(),
                        isFocused = isFocusedContact,
                        lookaheadDistance = 0,
                        expectedRekeyEpoch = contact.rekeyEpoch
                    )
                )

                if (!isSelf && (consecutiveEmptyPollsByContact[contact.id] ?: 0) >= 1) {
                    val fb1 = org.pqchat.dht.protocol.FallbackSlotDerivation.deriveFallbackSlot(
                        baseTarget = currentSlot.target,
                        baseEdSeed = currentSlot.edPrivateKeySeed,
                        attempt = 1
                    )
                    tasks.add(
                        DirectFallbackPollTask(
                            target = fb1.target,
                            contactId = contact.id,
                            primarySlot = currentSlot,
                            fallbackSeed = fb1.edPrivateKeySeed,
                            isSelf = false,
                            seqNum = contact.counterIn.toLong(),
                            isFocused = isFocusedContact,
                            expectedRekeyEpoch = contact.rekeyEpoch
                        )
                    )
                }

                if (ctx.pollLookaheadWindowSize > 0) {
                    val contactBitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
                    val laSlots = RatchetChain.computeLookaheadSlots(
                        startChainKey = contact.chainKeyIn,
                        startCounter = contact.counterIn,
                        windowSize = ctx.pollLookaheadWindowSize
                    )
                    for (k in 1 until laSlots.size) {
                        val laSlot = laSlots[k]
                        // Skip already-received lookahead slots so tombstoned items do not consume polling budget.
                        if (contactBitmap.isReceived(laSlot.counter)) continue
                        tasks.add(
                            ContactSlotPollTask(
                                target = laSlot.target,
                                contactId = contact.id,
                                slot = laSlot,
                                isSelf = isSelf,
                                seqNum = laSlot.counter.toLong(),
                                isFocused = (contact.id == focusContactId),
                                lookaheadDistance = k,
                                expectedRekeyEpoch = contact.rekeyEpoch
                            )
                        )
                    }
                }
            }

            val groups = ctx.groupDao?.getAllActiveGroups() ?: emptyList()
            for (group in groups) {
                val isFocusedGroup = (group.groupId == focusContactId)
                val (members, memberEpochs) = ctx.getGroupMemberStateLock(group.groupId).withLock {
                    val list = ctx.groupMemberDao?.getMembersForGroup(group.groupId) ?: emptyList()
                    val epochs = list.associate { it.memberId to (ctx.groupMemberLastRekeyEpoch["${group.groupId}_${it.memberId}"] ?: 0L) }
                    Pair(list, epochs)
                }
                val groupIdBytes = ctx.uuidStringToBytes(group.groupId)
                val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)

                for (member in members) {
                    if (member.memberId == group.myMemberId) continue
                    if (member.rawChainKeyIn.all { it == 0.toByte() }) continue

                    val expectedEpoch = memberEpochs[member.memberId] ?: 0L
                    val expectedChainKey = member.rawChainKeyIn.copyOf()
                    val memberIdBytes = ctx.uuidStringToBytes(member.memberId)
                    val baseSlot = RatchetChain.deriveSlot(expectedChainKey, member.counterIn)
                    val individualSlot = RatchetChain.deriveGroupRecipientSlot(
                        chainKey = expectedChainKey,
                        counter = member.counterIn,
                        groupId = groupIdBytes,
                        senderMemberId = memberIdBytes,
                        recipientMemberId = myMemberIdBytes
                    )

                    tasks.add(
                        GroupMemberSlotPollTask(
                            target = individualSlot.target,
                            groupId = group.groupId,
                            member = member,
                            slot = individualSlot,
                            baseSlot = baseSlot,
                            isIndividualSlot = true,
                            groupIdBytes = groupIdBytes,
                            memberIdBytes = memberIdBytes,
                            seqNum = member.counterIn.toLong(),
                            isFocused = isFocusedGroup,
                            lookaheadDistance = 0,
                            expectedEpoch = expectedEpoch,
                            expectedChainKey = expectedChainKey
                        )
                    )

                    if (ctx.pollLookaheadWindowSize > 0) {
                        val memberBitmap = SlidingWindowBitmap(member.receivedBitmapBase, 1024, member.receivedBitmap)
                        val groupLaSlots = RatchetChain.computeGroupLookaheadSlots(
                            startChainKey = expectedChainKey,
                            startCounter = member.counterIn,
                            groupId = groupIdBytes,
                            senderMemberId = memberIdBytes,
                            recipientMemberId = myMemberIdBytes,
                            windowSize = ctx.pollLookaheadWindowSize
                        )
                        for (k in 1 until groupLaSlots.size) {
                            val laSlot = groupLaSlots[k]
                            // Skip already-received lookahead slots so tombstoned items do not consume polling budget.
                            if (memberBitmap.isReceived(laSlot.counter)) continue
                            tasks.add(
                                GroupMemberSlotPollTask(
                                    target = laSlot.target,
                                    groupId = group.groupId,
                                    member = member,
                                    slot = laSlot,
                                    baseSlot = laSlot,
                                    isIndividualSlot = true,
                                    groupIdBytes = groupIdBytes,
                                    memberIdBytes = memberIdBytes,
                                    seqNum = laSlot.counter.toLong(),
                                    isFocused = isFocusedGroup,
                                    lookaheadDistance = k,
                                    expectedEpoch = expectedEpoch,
                                    expectedChainKey = expectedChainKey
                                )
                            )
                        }
                    }
                }
            }

            val pendingMsgs = if (focusContactId != null) {
                ctx.messageDao.getAwaitingAckOrReadMessagesForContact(focusContactId)
            } else {
                ctx.messageDao.getAllAwaitingAckOrReadMessages()
            }
            loadedPendingMsgs.addAll(pendingMsgs)
            for (msg in pendingMsgs) {
                val targetAck = msg.ackTarget ?: continue
                val ratchetKey = msg.ackRatchetKey?.raw ?: continue
                tasks.add(
                    PendingAckPollTask(
                        target = targetAck,
                        messageId = msg.id,
                        contactId = msg.contactId,
                        ratchetKey = ratchetKey,
                        seqNumInt = msg.seqNum,
                        slotTarget = msg.slotTarget,
                        slotEdSeed = msg.slotEdSeed?.raw,
                        isSelf = msg.contactId == ChatRepository.SELF_CONTACT_ID,
                        isFocused = msg.contactId == focusContactId
                    )
                )
            }

            val controlRecords = if (focusContactId != null) {
                ctx.pendingGroupControls.values.filter { it.contactId == focusContactId || it.groupId == focusContactId }
            } else {
                ctx.pendingGroupControls.values.toList()
            }
            for (rec in controlRecords) {
                tasks.add(
                    PendingGroupControlAckPollTask(
                        target = rec.targetAck,
                        record = rec,
                        isFocused = (rec.contactId == focusContactId || rec.groupId == focusContactId)
                    )
                )
            }

            // Schedule single-GET RS alias shard probes without exceeding batchSize.
            val receiverCoding = ctx.currentRecordCoding()
            val shardTasks = mutableListOf<WholeRecordShardPollTask>()
            for (baseTask in tasks) {
                if (baseTask is DirectFallbackPollTask) continue
                val includeBlindDiscovery = when (baseTask) {
                    is ContactSlotPollTask -> baseTask.lookaheadDistance == 0
                    is GroupMemberSlotPollTask -> baseTask.lookaheadDistance == 0
                    is SkippedKeyPollTask, is PendingAckPollTask, is PendingGroupControlAckPollTask -> true
                    else -> false
                }
                val seed = baseTask.deriveSigningSeed() ?: continue
                try {
                    if (seed.size != 32) continue
                    val plan = ctx.wholeRecordShardCache.nextProbePlan(
                        baseTarget = baseTask.target,
                        receiverCoding = receiverCoding,
                        includeBlindDiscovery = includeBlindDiscovery
                    )
                    for (shardIdx in plan.indices) {
                        if (shardIdx == 0) continue // base task already queries index 0
                        val shardTarget = WholeRecordCoding.target(baseTask.target, seed, shardIdx)
                        shardTasks.add(
                            WholeRecordShardPollTask(
                                baseTask = baseTask,
                                shardIndex = shardIdx,
                                target = shardTarget,
                                baseSeedCopy = seed.copyOf(),
                                isKnownCoded = plan.isKnownCoded
                            )
                        )
                    }
                } finally {
                    seed.fill(0)
                }
            }
            tasks.addAll(shardTasks)

            val attachmentQuota = minOf(attachmentTasks.size, attachmentBudget)
            val sampledTasks = sampleWeightedFairStratified(tasks, batchSize - attachmentQuota, focusContactId).toMutableList()
            sampledTasks += sampleWeightedFairStratified(attachmentTasks, attachmentQuota, focusContactId)

            val countNeeded = if (ctx.isFastTestMode) 0 else (batchSize - sampledTasks.size)
            if (countNeeded > 0) {
                if (ctx.blindRepublishPool.isEnabled) {
                    try {
                        val discovered = withTimeoutOrNull(if (ctx.isFastLocalTestbedMode) 3_000L else 5_000L) {
                            ctx.dhtLeafNode.samplePopulatedTargets(countNeeded)
                        }.orEmpty()
                        if (discovered.isNotEmpty()) {
                            ctx.decoyTargetPool.registerPopulatedTargets(discovered)
                        }
                    } catch (_: Exception) {}
                }
                val decoyTargets = ctx.decoyTargetPool.getDecoyTargets(countNeeded) {
                    runBlocking { collectExpiringAndPastTargets(focusContactId) }
                }.toMutableList()

                while (decoyTargets.size < countNeeded) {
                    decoyTargets.add(CryptoUtils.sha1(CryptoUtils.secureRandomBytes(32)))
                }

                for (target in decoyTargets.take(countNeeded)) {
                    sampledTasks.add(DecoyPollTask(target))
                }
            }

            val finalTasks = if (ctx.isFastTestMode && focusContactId != null) {
                val (focused, other) = sampledTasks.partition { it.isFocused }
                focused + other
            } else {
                sampledTasks.take(batchSize).shuffled(ctx.pollBatchRandom)
            }
            for (t in tasks) {
                if (t is DirectFallbackPollTask && t !in finalTasks) {
                    t.fallbackSeed.fill(0)
                }
                if (t is WholeRecordShardPollTask && t !in finalTasks) {
                    t.baseSeedCopy.fill(0)
                }
            }

            var anyReceived = false
            val taskTimeout = if (ctx.isFastLocalTestbedMode) 6_000L else 25_000L
            val staggerOffsetsMs = LongArray(finalTasks.size)
            if (!ctx.isFastTestMode && finalTasks.size > 1 && intraBatchJitterMaxMs > 0L) {
                val span = (intraBatchJitterMaxMs - intraBatchJitterMinMs).coerceAtLeast(1L)
                var cumulative = 0L
                for (i in 1 until finalTasks.size) {
                    val jitter = intraBatchJitterMinMs + (ctx.pollBatchRandom.nextDouble() * span).toLong()
                    if (jitter > 0L) cumulative += jitter
                    staggerOffsetsMs[i] = cumulative
                }
            }

            val pollConcurrency = 4
            val semaphore = Semaphore(pollConcurrency)
            val fetchedResults = coroutineScope {
                finalTasks.indices.map { i ->
                    async {
                        val task = finalTasks[i]
                        val staggerMs = staggerOffsetsMs[i]
                        if (staggerMs > 0L) {
                            delay(staggerMs)
                        }
                        semaphore.withPermit {
                            val tStart = System.currentTimeMillis()
                            val taskTargetHex = CryptoUtils.toHex(task.target)
                            val minExpectedSeq = ctx.targetLastSeenSeq[taskTargetHex] ?: -1L
                            val dht = ctx.dhtLeafNode
                            val item = try {
                                withTimeoutOrNull(taskTimeout) {
                                    // Strict 1 physical GET per task preserves constant N_poll = 8 under every RS config.
                                    if (dht is DualStackDhtClient) {
                                        dht.getMutableForPacketType(
                                            task.target,
                                            skipLocalStore = task.isSelf,
                                            minSeq = minExpectedSeq,
                                            packetType = task.packetType
                                        )
                                    } else {
                                        dht.getMutable(task.target, skipLocalStore = task.isSelf, minSeq = minExpectedSeq)
                                    }
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                                null
                            }
                            val rttMs = System.currentTimeMillis() - tStart
                            if (item != null) {
                                ctx.researchTelemetry?.recordPacketEvent(
                                    role = PacketRole.PACKET_RECEIVED,
                                    target = task.target,
                                    seqNum = task.seqNum,
                                    payloadBytes = item.v.size,
                                    rttMs = rttMs,
                                    nodesQueried = item.nodesQueried.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesQueried,
                                    nodesResponded = item.nodesResponded.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesResponded,
                                    lookupHops = item.lookupHops.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastLookupHops,
                                    success = true
                                )
                            }
                            Triple(i, task, item)
                        }
                    }
                }.awaitAll()
            }

            // Execute fetched results in deterministic ratchet sequence order per entity.
            val orderedResults = fetchedResults.sortedWith(
                compareBy<Triple<Int, PollTask, DhtLeafNode.MutableItem?>>(
                    { it.third == null },
                    { it.second.seqNum },
                    { it.first }
                )
            )
            for ((_, task, item) in orderedResults) {
                try {
                    if (task is WholeRecordShardPollTask) {
                        try {
                            if (item != null) {
                                when (
                                    val res = ctx.wholeRecordShardCache.ingestShard(
                                        baseTarget = task.baseTask.target,
                                        baseSeed = task.baseSeedCopy,
                                        shardIndex = task.shardIndex,
                                        physicalTarget = task.target,
                                        item = item
                                    )
                                ) {
                                    is WholeRecordShardCache.IngestResult.Ready -> {
                                        if (res.isCoded) {
                                            ctx.researchTelemetry?.recordAttachmentRecovery(
                                                res.dataShards,
                                                res.totalShards,
                                                res.receivedShards,
                                                res.usedParity
                                            )
                                        }
                                        val baseHex = CryptoUtils.toHex(task.baseTask.target)
                                        if (task.baseTask.execute(res.item)) {
                                            ctx.targetLastSeenSeq[baseHex] = maxOf(ctx.targetLastSeenSeq[baseHex] ?: 0L, res.item.seq)
                                            anyReceived = true
                                        }
                                    }

                                    WholeRecordShardCache.IngestResult.NotCoded -> {
                                        ctx.wholeRecordShardCache.recordShardMiss(task.baseTask.target, task.shardIndex)
                                        harvestUndecryptableItem(task.target, item)
                                    }

                                    is WholeRecordShardCache.IngestResult.Partial,
                                    WholeRecordShardCache.IngestResult.AlreadyCompleted -> Unit
                                }
                            } else {
                                ctx.wholeRecordShardCache.recordShardMiss(task.baseTask.target, task.shardIndex)
                            }
                        } finally {
                            task.baseSeedCopy.fill(0)
                        }
                    } else if (task is ContactSlotPollTask ||
                        task is GroupMemberSlotPollTask ||
                        task is SkippedKeyPollTask ||
                        task is PendingAckPollTask ||
                        task is PendingGroupControlAckPollTask
                    ) {
                        if (item == null) {
                            ctx.wholeRecordShardCache.recordBaseMiss(task.target)
                            if (task is ContactSlotPollTask && task.lookaheadDistance == 0) {
                                consecutiveEmptyPollsByContact.merge(task.contactId, 1, Int::plus)
                            }
                            task.execute(null)
                        } else {
                            val seed = task.deriveSigningSeed()
                            val ingestResult = if (seed != null && seed.size == 32) {
                                try {
                                    ctx.wholeRecordShardCache.ingestBase(task.target, seed, item)
                                } finally {
                                    seed.fill(0)
                                }
                            } else {
                                seed?.fill(0)
                                WholeRecordShardCache.IngestResult.Ready(item = item, isCoded = false)
                            }
                            when (ingestResult) {
                                is WholeRecordShardCache.IngestResult.Ready -> {
                                    if (ingestResult.isCoded) {
                                        ctx.researchTelemetry?.recordAttachmentRecovery(
                                            ingestResult.dataShards,
                                            ingestResult.totalShards,
                                            ingestResult.receivedShards,
                                            ingestResult.usedParity
                                        )
                                    }
                                    val taskTargetHex = CryptoUtils.toHex(task.target)
                                    if (task.execute(ingestResult.item)) {
                                        ctx.targetLastSeenSeq[taskTargetHex] = maxOf(ctx.targetLastSeenSeq[taskTargetHex] ?: 0L, ingestResult.item.seq)
                                        anyReceived = true
                                    }
                                }

                                is WholeRecordShardCache.IngestResult.Partial,
                                WholeRecordShardCache.IngestResult.AlreadyCompleted,
                                WholeRecordShardCache.IngestResult.NotCoded -> Unit
                            }
                        }
                    } else {
                        val taskTargetHex = CryptoUtils.toHex(task.target)
                        if (task.execute(item)) {
                            if (item != null) {
                                ctx.targetLastSeenSeq[taskTargetHex] = maxOf(ctx.targetLastSeenSeq[taskTargetHex] ?: 0L, item.seq)
                            }
                            anyReceived = true
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {}
            }

            for (group in groups) {
                try {
                    ctx.groupChatRepo.relayMissingGroupKeys(group.groupId, force = false)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {}
            }

            anyReceived
        } finally {
            loadedSkippedKeys.forEach { it.destroy() }
            loadedPendingMsgs.forEach {
                it.ackRatchetKey?.zeroSensitiveMemory()
                it.slotEdSeed?.zeroSensitiveMemory()
            }
            ctx.isPollingBatch.set(false)
        }
    }

    /**
     * Checks pending ACKs and polls incoming DHT slots concurrently for all persisted contacts,
     * falling back to decoy GETs when no contacts exist.
     */
    suspend fun pollAllContactsIncoming(): List<Boolean> = coroutineScope {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@coroutineScope emptyList()
        checkPendingAcks(null)
        val contacts = ctx.contactDao.getAllContactsFlow().firstOrNull() ?: emptyList()
        if (contacts.isEmpty()) {
            executeDecoyGets(null)
            return@coroutineScope emptyList()
        }
        contacts.map { contact ->
            async {
                ctx.directMessageRepo.pollContactIncoming(contact.id, skipAckCheck = true)
            }
        }.awaitAll()
    }

    /**
     * Checks pending ACKs and polls incoming DHT slots concurrently for the specified `contactIds`.
     */
    suspend fun pollContactsIncoming(contactIds: List<String>): List<Boolean> = coroutineScope {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@coroutineScope emptyList()
        contactIds.forEach { checkPendingAcks(it) }
        contactIds.map { contactId ->
            async {
                ctx.directMessageRepo.pollContactIncoming(contactId, skipAckCheck = true)
            }
        }.awaitAll()
    }
}
