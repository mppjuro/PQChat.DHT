package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.AttachmentBudgetReservation
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.SkippedKeyEntity
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** Processes authenticated shards without issuing additional GETs from an adaptive poll task. */
internal class CodedAttachmentReceiver(private val ctx: ChatRepositoryContext) {
    /**
     * Describes a single coded attachment shard target selected for probing during adaptive polling.
     */
    data class Probe(
        /** 20-byte DHT target address derived for this coded shard. */
        val target: ByteArray,
        /** Zero-based shard index within the erasure-coded attachment transfer. */
        val index: Int,
        /** Ratchet message counter associated with this coded attachment transfer. */
        val counter: Int,
        /** Contact rekey epoch expected when validating the probed shard. */
        val expectedEpoch: Long,
        /** Whether this probe targets a persisted skipped-key slot rather than the current slot. */
        val skipped: Boolean
    )

    /**
     * Outcome of probing or accepting a coded attachment shard.
     */
    enum class Result {
        /** No valid shard was found or the shard could not be accepted. */
        NONE,
        /** At least one valid shard was stored, but more shards are needed for recovery. */
        PARTIAL,
        /** Enough shards were collected to recover and persist the full attachment payload. */
        COMPLETE
    }

    private data class Descriptor(
        val plan: AttachmentCodingPlan,
        val transferId: ByteArray,
        val ackNum: Int,
        val timestamp: Long
    )

    private data class StoredShard(val result: Result, val received: Int = 0, val usedParity: Boolean = false)

    private val probeOffsets = ConcurrentHashMap<String, AtomicInteger>()

    /**
     * Selects the next missing coded attachment shard `Probe` for `contact` across `currentSlot`
     * or periodically from `skippedKeys`, returning `null` if no database or missing shard exists.
     */
    suspend fun nextProbe(
        contact: ContactEntity,
        currentSlot: RatchetChain.SlotParameters,
        skippedKeys: List<SkippedKeyEntity>
    ): Probe? {
        if (ctx.database == null) return null
        val offset = probeOffsets.computeIfAbsent(contact.id) { AtomicInteger() }.getAndIncrement() and Int.MAX_VALUE
        if (skippedKeys.isNotEmpty() && offset % SKIPPED_PROBE_INTERVAL == SKIPPED_PROBE_INTERVAL - 1) {
            val skippedRound = offset / SKIPPED_PROBE_INTERVAL
            val skipped = skippedKeys[skippedRound % skippedKeys.size]
            if (skipped.expiresAt > System.currentTimeMillis()) {
                val slot = skipped.toRatchetSlot()
                try {
                    return nextProbe(contact, slot, skippedRound / skippedKeys.size, skipped = true)
                } finally {
                    slot.zeroKeys()
                }
            }
        }
        return nextProbe(contact, currentSlot, offset - offset / SKIPPED_PROBE_INTERVAL, skipped = false)
    }

    private suspend fun nextProbe(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        offset: Int,
        skipped: Boolean
    ): Probe? {
        val missing = probeIndexes(storageId(contact.id, slot))
        if (missing.isEmpty()) return null
        val index = missing[offset % missing.size]
        return Probe(
            ChunkingEngine.deriveCodedTarget(slot.edPrivateKeySeed, slot.target, index),
            index, slot.counter, contact.rekeyEpoch, skipped
        )
    }

    /** Manual sync performs a bounded number of GETs and runs under the contact lock. */
    suspend fun probeCurrent(contact: ContactEntity, slot: RatchetChain.SlotParameters): Result {
        if (ctx.database == null) return Result.NONE
        val attempted = HashSet<Int>(MANUAL_PROBES)
        val id = storageId(contact.id, slot)
        val isSelf = contact.id == ChatRepository.SELF_CONTACT_ID
        var status = if (readDescriptor(id) == null) Result.NONE else Result.PARTIAL
        repeat(MANUAL_PROBES) {
            val index = probeIndexes(id).firstOrNull { attempted.add(it) } ?: return status
            val target = ChunkingEngine.deriveCodedTarget(slot.edPrivateKeySeed, slot.target, index)
            val item = ctx.dhtLeafNode.getMutable(target, skipLocalStore = isSelf) ?: return@repeat
            when (accept(contact, slot, target, index, item, skipped = false)) {
                Result.COMPLETE -> return Result.COMPLETE
                Result.PARTIAL -> status = Result.PARTIAL
                Result.NONE -> Unit
            }
        }
        return status
    }

    /**
     * Acquires the contact lock for `contactId`, validates the epoch and ratchet state for `probe`,
     * and decrypts, stores, and attempts Reed-Solomon recovery for `item`.
     */
    suspend fun acceptProbe(contactId: String, probe: Probe, item: DhtLeafNode.MutableItem): Result =
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock Result.NONE
            if (contact.rekeyEpoch != probe.expectedEpoch) return@withLock Result.NONE
            val slot = if (probe.skipped) {
                if (probe.counter >= contact.counterIn) return@withLock Result.NONE
                val skipped = ctx.skippedKeyDao?.getSkippedKey(contactId, probe.counter) ?: return@withLock Result.NONE
                try {
                    if (skipped.expiresAt <= System.currentTimeMillis()) return@withLock Result.NONE
                    skipped.toRatchetSlot()
                } finally {
                    skipped.destroy()
                }
            } else {
                if (contact.counterIn != probe.counter) return@withLock Result.NONE
                RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
            }
            try {
                accept(contact, slot, probe.target, probe.index, item, probe.skipped)
            } finally {
                slot.zeroKeys()
            }
        }

    private suspend fun probeIndexes(id: String): List<Int> {
        val budget = ctx.database?.attachmentBudgetDao() ?: return emptyList()
        val reservation = budget.find(id)
        if (reservation == null || reservation.expiresAt <= System.currentTimeMillis()) {
            return (0 until AttachmentCodingPlan.MAX_DISCOVERY_SHARDS).toList()
        }
        val descriptor = readDescriptor(id) ?: return emptyList()
        val plan = descriptor.plan
        val existing = ctx.chunkDao.getExistingChunkIndices(id).toSet()
        return (0 until plan.initialRecords).chunked(plan.totalShards).flatMap { stripe ->
            if (stripe.count { it in existing } >= plan.dataShards) emptyList() else stripe.filter { it !in existing }
        }
    }

    private fun storageId(contactId: String, slot: RatchetChain.SlotParameters): String {
        val digest = CryptoUtils.hmacSha512(slot.msgKey, "attachment-receive:$contactId".toByteArray(Charsets.UTF_8))
        return try {
            "coded/" + CryptoUtils.toHex(digest).take(32)
        } finally {
            digest.fill(0)
        }
    }

    private suspend fun readDescriptor(id: String): Descriptor? {
        val stored = ctx.database?.attachmentBudgetDao()?.findIncomingDescriptor(id) ?: return null
        try {
            if (stored.rawData.size != DESCRIPTOR_BYTES) return null
            val bytes = ByteBuffer.wrap(stored.rawData)
            val k = bytes.get().toInt() and 0xff
            val n = bytes.get().toInt() and 0xff
            val plan = AttachmentCodingPlan.create(bytes.int, k, n) ?: return null
            if (stored.totalChunks != plan.initialRecords) return null
            val transferId = ByteArray(BinaryFrameCodec.T5_TRANSFER_ID_SIZE).also { bytes.get(it) }
            return Descriptor(plan, transferId, bytes.int, bytes.long)
        } finally {
            stored.zeroSensitiveMemory()
        }
    }

    private fun openShard(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        target: ByteArray,
        index: Int,
        item: DhtLeafNode.MutableItem
    ): BinaryFrameCodec.FrameMessage? {
        val key = ChunkingEngine.deriveCodedKey(slot.msgKey, index)
        return try {
            BinaryFrameCodec.unpackAeadFrame(key, item.v, target, contact.inboundDirection)
        } catch (_: Exception) {
            null
        } finally {
            key.fill(0)
        }
    }

    private suspend fun accept(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        target: ByteArray,
        index: Int,
        item: DhtLeafNode.MutableItem,
        skipped: Boolean
    ): Result {
        val frame = openShard(contact, slot, target, index, item) ?: return Result.NONE
        val chunk = frame.payload as? BinaryFrameCodec.DecodedPayload.ChunkData ?: return Result.NONE
        try {
            if (frame.seqNum != (slot.counter and 0xffff) || chunk.chunkIndex != index) return Result.NONE
            val shard = ChunkingEngine.decodeCodedShard(chunk) ?: return Result.NONE
            val id = storageId(contact.id, slot)
            val descriptor = Descriptor(shard.plan, chunk.transferId, frame.ackNum, frame.timestampUTC)
            return try {
                persistShard(contact, slot, skipped, id, descriptor, index, shard.bytes)
            } finally {
                shard.bytes.fill(0)
            }
        } finally {
            chunk.data.fill(0)
        }
    }

    private suspend fun persistShard(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        skipped: Boolean,
        id: String,
        descriptor: Descriptor,
        index: Int,
        shard: ByteArray
    ): Result = withContext(NonCancellable) {
        val database = ctx.database ?: return@withContext Result.NONE
        val plan = descriptor.plan
        val isSelf = contact.id == ChatRepository.SELF_CONTACT_ID
        val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
        if (bitmap.isReceived(slot.counter)) return@withContext Result.NONE
        val stored = database.withTransaction {
            val budget = database.attachmentBudgetDao()
            val now = System.currentTimeMillis()
            budget.purgeExpired(now)
            val reservation = budget.find(id)
            val canonical = if (reservation == null) {
                if (budget.getReservedRecords(contact.id, false, now) >
                    AttachmentCodingPlan.MAX_RECORDS_PER_RECIPIENT - plan.budgetedRecords
                ) return@withTransaction StoredShard(Result.NONE)
                budget.insert(AttachmentBudgetReservation(
                    id, contact.id, false, plan.budgetedRecords, now + AttachmentCodingPlan.BUDGET_WINDOW_MS
                ))
                val bytes = ByteBuffer.allocate(DESCRIPTOR_BYTES)
                    .put(plan.dataShards.toByte()).put(plan.totalShards.toByte()).putInt(plan.payloadBytes)
                    .put(descriptor.transferId).putInt(descriptor.ackNum).putLong(descriptor.timestamp).array()
                try {
                    ctx.chunkDao.insertChunk(id, DESCRIPTOR_INDEX, plan.initialRecords, bytes)
                } finally {
                    bytes.fill(0)
                }
                descriptor
            } else {
                val existing = readDescriptor(id) ?: return@withTransaction StoredShard(Result.NONE)
                if (reservation.outgoing || reservation.contactId != contact.id || reservation.records != plan.budgetedRecords ||
                    existing.plan != plan || !existing.transferId.contentEquals(descriptor.transferId)
                ) return@withTransaction StoredShard(Result.NONE)
                existing
            }
            val before = ctx.chunkDao.getExistingChunkIndices(id).filter { it >= 0 }.toSet()
            if (index in before) return@withTransaction StoredShard(Result.PARTIAL, before.size)
            ctx.chunkDao.insertChunk(id, index, plan.initialRecords, shard)
            val existing = before + index
            if ((0 until plan.initialRecords).chunked(plan.totalShards).any { stripe ->
                    stripe.count { it in existing } < plan.dataShards
                }
            ) return@withTransaction StoredShard(Result.PARTIAL, existing.size)

            val chunks = ctx.chunkDao.getChunksForTransfer(id)
            try {
                val shards = chunks.filter { it.chunkIndex >= 0 }.associate { it.chunkIndex to it.rawData }
                val data = ChunkingEngine.recoverCoded(plan, shards) ?: return@withTransaction StoredShard(Result.PARTIAL, existing.size)
                try {
                    if (isSelf) {
                        ctx.messageDao.updateMessageStatusAndDirection(contact.id, slot.counter, true, "CONFIRMED_DHT")
                        database.dhtOutboxDao().deleteForMessage(
                            ctx.messageDao.getMessageByContactAndSeq(contact.id, slot.counter / 65536, slot.counter)?.id ?: 0L
                        )
                    } else {
                        ctx.messageDao.insertMessage(MessageEntity(
                            contactId = contact.id,
                            isOutgoing = false,
                            seqEpoch = slot.counter / 65536,
                            seqNum = slot.counter,
                            ackNum = canonical.ackNum,
                            timestamp = canonical.timestamp,
                            textContent = "[Image File - ${data.size} bytes]",
                            imageBytes = data,
                            status = "DELIVERED"
                        ))
                    }
                    bitmap.markReceived(slot.counter)
                    if (skipped) {
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            contact.id, contact.counterIn, contact.chainKeyIn, bitmap.windowBase, bitmap.toByteArray()
                        )
                        ctx.skippedKeyDao?.deleteSkippedKey(contact.id, slot.counter)
                    } else {
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            contact.id, slot.counter + 1, slot.nextChainKey, bitmap.windowBase, bitmap.toByteArray()
                        )
                    }
                    ctx.chunkDao.deleteChunks(id)
                    val missingData = (0 until plan.initialRecords).any { it % plan.totalShards < plan.dataShards && it !in existing }
                    StoredShard(Result.COMPLETE, existing.size, missingData)
                } finally {
                    data.fill(0)
                }
            } finally {
                chunks.forEach { it.zeroSensitiveMemory() }
            }
        }
        when (stored.result) {
            Result.PARTIAL -> ctx.imageDownloadProgressFlow.update {
                it + (id to ChatRepository.ImageDownloadProgress(
                    transferId = id,
                    contactId = contact.id,
                    seqNum = slot.counter,
                    receivedChunks = stored.received,
                    totalChunks = plan.dataShards * plan.stripeCount
                ))
            }

            Result.COMPLETE -> {
                ctx.imageDownloadProgressFlow.update { it - id }
                if (!skipped) ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                if (!isSelf) {
                    ctx.enqueueCoverAck(contact.id, "${slot.counter}", slot.msgKey, slot.counter)
                    ctx.onIncomingMessageDelivered?.invoke(contact.id, "[Image File - ${plan.payloadBytes} bytes]", true)
                }
                ctx.researchTelemetry?.recordAttachmentRecovery(plan.dataShards, plan.totalShards, stored.received, stored.usedParity)
            }

            Result.NONE -> Unit
        }
        stored.result
    }

    private fun RatchetChain.SlotParameters.zeroKeys() {
        msgKey.fill(0)
        edPrivateKeySeed.fill(0)
        nextChainKey.fill(0)
    }

    private companion object {
        const val DESCRIPTOR_INDEX = -1
        const val DESCRIPTOR_BYTES = 2 + 4 + BinaryFrameCodec.T5_TRANSFER_ID_SIZE + 4 + 8
        const val MANUAL_PROBES = 8
        const val SKIPPED_PROBE_INTERVAL = 4
    }
}

/** Creates a slot for a skipped frame with no further chain advancement. */
internal fun SkippedKeyEntity.toRatchetSlot() = RatchetChain.SlotParameters(
    slotIndex, rawMsgKey.copyOf(), rawEdPrivateKeySeed.copyOf(), ByteArray(0), target, ByteArray(0)
)
