package org.pqchat.dht.data.repository

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.pqchat.dht.data.db.DhtOutboxDao
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.putScheduledFrame
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Claims due records from the persistent DHT outbox and dispatches them either into the strict
 * Poisson cover-traffic queue or concurrently via bounded direct DHT puts.
 */
internal class DhtOutboxPublisher(private val ctx: ChatRepositoryContext) {
    private val lock = Mutex()
    private val directSendSemaphore = Semaphore(DIRECT_SEND_CONCURRENCY)
    private val activeAttachmentSends = AtomicInteger(0)
    private val queuedIds = ConcurrentHashMap.newKeySet<String>()

    private fun buildFrame(
        dao: DhtOutboxDao,
        record: DhtOutboxRecord,
        synchronizeDbAccess: Boolean,
        preClaimed: Boolean = false
    ): OutboundPoissonFrame {
        val retryGapMs = if (ctx.isFastTestMode) FAST_RETRY_GAP_MS else RETRY_GAP_MS
        val packetClass = PacketClass.valueOf(record.packetClass)
        val isDhtFallback = record.id.contains("/dht-fallback/")
        val telemetry = ctx.researchTelemetry
        val messageId = record.messageId
        var claimed = preClaimed
        val inferredPacketType = when {
            record.id.contains("/vector") || record.id.startsWith("out/") -> TransportPacketType.VECTOR_GRAPHIC
            record.id.contains("/voice") -> TransportPacketType.VOICE_NOTE_LPC10
            record.id.startsWith("direct-ack/") || record.id.startsWith("tombstone/") -> TransportPacketType.COVER_AND_BACKGROUND
            else -> TransportPacketType.fromPacketClass(packetClass)
        }
        return OutboundPoissonFrame(
            target = record.target,
            payload = record.value.raw,
            seq = record.seq,
            sk = ByteArray(0),
            messageId = record.messageId,
            packetClass = packetClass,
            isCoverAck = record.id.startsWith("direct-ack/"),
            preSignedPublicKey = record.publicKey,
            preSignedSig = record.signature,
            transportPacketType = inferredPacketType,
            forceDhtFallback = isDhtFallback,
            requirePoissonTick = record.id.startsWith("out/") && record.id.contains("/poisson/"),
            onDhtFallbackStarted = if (isDhtFallback && messageId != null && telemetry?.isExactMeasurementEnabled == true) {
                { telemetry.mediaFallbackTiming(messageId, System.nanoTime()) }
            } else null,
            onDhtFallbackCompleted = telemetry?.let { it::recordFallbackTiming },
            beforeSend = if (preClaimed) null else {
                suspend {
                    suspend fun claimRecord(): Boolean {
                        val attemptAt = System.currentTimeMillis()
                        claimed = dao.claim(record.id, attemptAt, attemptAt + retryGapMs) == 1
                        return claimed
                    }
                    if (synchronizeDbAccess) lock.withLock { claimRecord() } else claimRecord()
                }
            },
            onSent = { sent ->
                try {
                    if (claimed) {
                        if (record.id.startsWith("tombstone/")) {
                            telemetry?.recordPacketEvent(
                                role = org.pqchat.dht.research.PacketRole.TOMBSTONE_SENT,
                                target = record.target,
                                payloadBytes = record.value.raw.size,
                                success = sent
                            )
                        }
                        suspend fun finalizeRecord() {
                            val now = System.currentTimeMillis()
                            val isPrimaryDirectMessage = record.id.startsWith("direct-message/") &&
                                !record.id.contains("/fallback-") &&
                                !record.id.contains("/s")
                            val putMetrics = ctx.dhtLeafNode.lastPutMetricsForTarget(record.target)
                            if (!sent) {
                                if (record.id.startsWith("out/") && record.id.endsWith("/0")) {
                                    // Spend the reserved second attempt soon after an initial failure.
                                    dao.defer(
                                        record.id.removeSuffix("/0") + "/1",
                                        now + retryGapMs
                                    )
                                } else if (isPrimaryDirectMessage) {
                                    // Activate dormant disjoint-bucket fallback slot immediately on primary PUT failure.
                                    dao.activateFallbackIfDormant("${record.id}/fallback-1", now)
                                }
                                return
                            }
                            val groupData = record.id.startsWith("group-data/")
                            dao.markPublished(record.id, now)
                            if (groupData) record.messageId?.let { updateGroupPublishStatus(dao, it, now) }
                            val isWeakLivePut = putMetrics.isLiveNetwork &&
                                putMetrics.putNodesSucceeded < MIN_HEALTHY_LIVE_PUT_ACKS
                            if (groupData || record.id.startsWith("direct-message/")) {
                                val nextRefreshMs = when {
                                    isWeakLivePut -> {
                                        if (isPrimaryDirectMessage) {
                                            dao.activateFallbackIfDormant("${record.id}/fallback-1", now)
                                        }
                                        if (ctx.isFastTestMode) FAST_RETRY_GAP_MS else WEAK_PUT_RETRY_GAP_MS
                                    }

                                    !ctx.isStrictPoissonShaping() &&
                                        putMetrics.isLiveNetwork &&
                                        record.remainingAttempts >= INITIAL_OUTBOX_ATTEMPTS -> INITIAL_LIVE_REFRESH_MS

                                    else -> MESSAGE_REFRESH_MS
                                }
                                dao.defer(record.id, now + nextRefreshMs)
                            } else {
                                dao.delete(record.id)
                            }
                        }
                        if (synchronizeDbAccess) lock.withLock { finalizeRecord() } else finalizeRecord()
                    }
                } finally {
                    queuedIds.remove(record.id)
                    record.value.zeroSensitiveMemory()
                }
            }
        )
    }

    private suspend fun claimNextDirectRecord(
        dao: DhtOutboxDao,
        retryGapMs: Long
    ): DhtOutboxRecord? = lock.withLock {
        if (ctx.isStrictPoissonShaping() || ctx.dhtLeafNode.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
            return@withLock null
        }
        val now = System.currentTimeMillis()
        dao.purgeUnavailable(now)
        val fetchLimit = minOf(MAX_PER_PASS, DIRECT_SEND_CONCURRENCY + queuedIds.size + 4)
        val due = dao.getDue(now, fetchLimit, poissonOnly = false)
        var selected: DhtOutboxRecord? = null
        try {
            for (record in due) {
                if (record.id in queuedIds) continue
                val isAttachment = record.packetClass == PacketClass.IMAGE_CHUNK.name
                if (isAttachment && activeAttachmentSends.get() >= DIRECT_SEND_CONCURRENCY - 1) {
                    // Higher-priority classes precede IMAGE_CHUNK in getDue; keep 1 permit free for chat.
                    break
                }
                if (dao.claim(record.id, now, now + retryGapMs) != 1) continue
                queuedIds.add(record.id)
                if (isAttachment) activeAttachmentSends.incrementAndGet()
                selected = record
                break
            }
            selected
        } finally {
            for (record in due) {
                if (record !== selected) {
                    record.value.zeroSensitiveMemory()
                }
            }
        }
    }

    /**
     * Purges expired outbox records and publishes due records either by enqueueing them into
     * `OutboundPoissonQueue` (when strict Poisson shaping is active) or by executing bounded
     * concurrent DHT puts in direct mode.
     */
    suspend fun pushDue() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        val dao = ctx.database?.dhtOutboxDao() ?: return
        val strict = ctx.isStrictPoissonShaping()
        lock.withLock {
            if (ctx.dhtLeafNode.torTransportMode == TorTransportMode.BLOCKED_ERROR) return
            val now = System.currentTimeMillis()
            dao.purgeUnavailable(now)
            for (record in dao.getDue(now, MAX_PER_PASS, poissonOnly = if (strict) null else true)) {
                if (!queuedIds.add(record.id)) {
                    record.value.zeroSensitiveMemory()
                    continue
                }
                ctx.outboundPoissonQueue.enqueue(buildFrame(dao, record, synchronizeDbAccess = true))
            }
        }
        if (strict) return

        val retryGapMs = if (ctx.isFastTestMode) FAST_RETRY_GAP_MS else RETRY_GAP_MS
        coroutineScope {
            List(DIRECT_SEND_CONCURRENCY) {
                launch {
                    for (processed in 0 until MAX_DIRECT_RECORDS_PER_WORKER) {
                        val continueLoop = directSendSemaphore.withPermit {
                            val record = claimNextDirectRecord(dao, retryGapMs) ?: return@withPermit false
                            val isAttachment = record.packetClass == PacketClass.IMAGE_CHUNK.name
                            val frame = buildFrame(dao, record, synchronizeDbAccess = true, preClaimed = true)
                            var sent = false
                            try {
                                if (!ctx.isStrictPoissonShaping() &&
                                    ctx.dhtLeafNode.torTransportMode != TorTransportMode.BLOCKED_ERROR
                                ) {
                                    sent = ctx.dhtLeafNode.putScheduledFrame(frame)
                                }
                                if (sent) ctx.decoyTargetPool.registerPopulatedTarget(frame.target)
                            } catch (error: CancellationException) {
                                throw error
                            } catch (e: Exception) {
                                org.pqchat.dht.debug.SecureLog.w("DhtOutboxPublisher", "Outbox publish failed (${e.javaClass.simpleName}: ${e.message})")
                            } finally {
                                if (isAttachment) activeAttachmentSends.decrementAndGet()
                                withContext(NonCancellable) {
                                    frame.onSent?.invoke(sent)
                                }
                            }
                            true
                        }
                        if (!continueLoop) break
                    }
                }
            }.joinAll()
        }
    }

    private suspend fun updateGroupPublishStatus(
        dao: DhtOutboxDao,
        messageId: Long,
        now: Long
    ) {
        val progress = dao.getGroupPublishProgressForMessage(messageId)
        if (progress.isEmpty()) return
        val byLogicalFrame = progress.groupBy { it.id.replace(SHARD_SUFFIX_REGEX, "") }
        val totalFrames = byLogicalFrame.size
        var publishedFrames = 0
        val recipientFrameResults = HashMap<String, MutableList<Boolean>>()
        for ((_, rows) in byLogicalFrame) {
            val required = rows.maxOf { it.requiredShards }.coerceAtLeast(1)
            val publishedCount = rows.count { it.publishedAt > 0L }
            val framePublished = publishedCount >= required
            if (framePublished) publishedFrames++
            val recipientId = rows.firstOrNull { it.recipientId != null }?.recipientId
            if (recipientId != null) {
                recipientFrameResults.getOrPut(recipientId) { mutableListOf() }.add(framePublished)
            }
        }
        val deliveryDao = ctx.database?.groupRecipientDeliveryDao()
        if (deliveryDao != null) {
            for ((recipientId, results) in recipientFrameResults) {
                if (results.isNotEmpty() && results.all { it }) {
                    deliveryDao.markRecipientPublished(messageId, recipientId, now)
                }
            }
        }
        val hasUnreachedOtherRecipient = deliveryDao?.getForMessage(messageId)?.any { row ->
            row.publishStatus != "SENT_DHT" &&
                row.deliveryStatus != "DELIVERED" &&
                !recipientFrameResults.containsKey(row.recipientMemberId)
        } == true
        when {
            publishedFrames == totalFrames && totalFrames > 0 && !hasUnreachedOtherRecipient -> dao.markGroupPublished(messageId)
            publishedFrames > 0 -> dao.markGroupPartiallyPublished(messageId)
        }
    }

    /** Batching, concurrency, retry backoff, and refresh interval constants for outbox publishing. */
    companion object {
        private val SHARD_SUFFIX_REGEX = Regex("/s\\d+$")
        private const val MAX_PER_PASS = 128
        private const val MAX_DIRECT_RECORDS_PER_WORKER = 128
        private const val DIRECT_SEND_CONCURRENCY = 6
        private const val RETRY_GAP_MS = 15_000L
        private const val FAST_RETRY_GAP_MS = 2_000L
        private const val WEAK_PUT_RETRY_GAP_MS = 25_000L
        private const val INITIAL_LIVE_REFRESH_MS = 45_000L
        private const val MIN_HEALTHY_LIVE_PUT_ACKS = 3
        private const val INITIAL_OUTBOX_ATTEMPTS = 256
        private const val MESSAGE_REFRESH_MS = 90 * 60 * 1000L
    }
}
