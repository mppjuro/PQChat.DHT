package org.pqchat.dht.data.repository

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import org.pqchat.dht.data.db.DhtOutboxDao
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.putScheduledFrame
import java.util.concurrent.ConcurrentHashMap

/**
 * Claims due records from the persistent DHT outbox and dispatches them either into the strict
 * Poisson cover-traffic queue or concurrently via bounded direct DHT puts.
 */
internal class DhtOutboxPublisher(private val ctx: ChatRepositoryContext) {
    private val lock = Mutex()
    private val directSendSemaphore = Semaphore(DIRECT_SEND_CONCURRENCY)
    private val attachmentSendSemaphore = Semaphore(DIRECT_SEND_CONCURRENCY - 1)
    private val queuedIds = ConcurrentHashMap.newKeySet<String>()

    private fun buildFrame(
        dao: DhtOutboxDao,
        record: DhtOutboxRecord,
        synchronizeDbAccess: Boolean
    ): OutboundPoissonFrame {
        val retryGapMs = if (ctx.isFastTestMode) FAST_RETRY_GAP_MS else RETRY_GAP_MS
        val packetClass = PacketClass.valueOf(record.packetClass)
        val isDhtFallback = record.id.contains("/dht-fallback/")
        val telemetry = ctx.researchTelemetry
        val messageId = record.messageId
        var claimed = false
        val inferredPacketType = when {
            record.id.contains("/vector") || record.id.startsWith("out/") -> TransportPacketType.VECTOR_GRAPHIC
            record.id.contains("/voice") -> TransportPacketType.VOICE_NOTE_LPC10
            record.id.startsWith("direct-ack/") -> TransportPacketType.COVER_AND_BACKGROUND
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
            beforeSend = {
                suspend fun claimRecord(): Boolean {
                    val attemptAt = System.currentTimeMillis()
                    claimed = dao.claim(record.id, attemptAt, attemptAt + retryGapMs) == 1
                    return claimed
                }
                if (synchronizeDbAccess) lock.withLock { claimRecord() } else claimRecord()
            },
            onSent = { sent ->
                try {
                    if (claimed) {
                        suspend fun finalizeRecord() {
                            if (!sent) {
                                if (record.id.startsWith("out/") && record.id.endsWith("/0")) {
                                    // Spend the reserved second attempt soon after an initial failure.
                                    dao.defer(record.id.removeSuffix("/0") + "/1",
                                        System.currentTimeMillis() + retryGapMs)
                                }
                                return
                            }
                            val groupData = record.id.startsWith("group-data/")
                            if (groupData) record.messageId?.let { dao.markGroupPublished(it) }
                            if (groupData || record.id.startsWith("direct-message/")) {
                                dao.defer(record.id, System.currentTimeMillis() + MESSAGE_REFRESH_MS)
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

    /**
     * Purges expired outbox records and publishes due records either by enqueueing them into
     * `OutboundPoissonQueue` (when strict Poisson shaping is active) or by executing bounded
     * concurrent DHT puts in direct mode.
     */
    suspend fun pushDue() {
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
                ctx.outboundPoissonQueue.enqueue(buildFrame(dao, record, synchronizeDbAccess = false))
            }
        }
        if (strict) return

        for (pass in 0 until MAX_DIRECT_PASSES) {
            var dueCount = 0
            val batch = lock.withLock {
                if (ctx.isStrictPoissonShaping() || ctx.dhtLeafNode.torTransportMode == TorTransportMode.BLOCKED_ERROR) {
                    return@withLock emptyList()
                }
                val now = System.currentTimeMillis()
                dao.purgeUnavailable(now)
                val due = dao.getDue(now, DIRECT_BATCH_SIZE, poissonOnly = false)
                dueCount = due.size
                due.filter { record ->
                    val queued = queuedIds.add(record.id)
                    if (!queued) {
                        record.value.zeroSensitiveMemory()
                    }
                    queued
                }
            }
            if (batch.isEmpty()) break

            coroutineScope {
                batch.map { record ->
                    launch {
                        val frame = buildFrame(dao, record, synchronizeDbAccess = true)
                        var sent = false
                        try {
                            suspend fun publish() {
                                directSendSemaphore.withPermit {
                                    if (!ctx.isStrictPoissonShaping() &&
                                        ctx.dhtLeafNode.torTransportMode != TorTransportMode.BLOCKED_ERROR
                                    ) {
                                        // The claim checks the current schedule after waiting for a send permit.
                                        sent = ctx.dhtLeafNode.putScheduledFrame(frame)
                                    }
                                    if (sent) ctx.decoyTargetPool.registerPopulatedTarget(frame.target)
                                }
                            }
                            if (frame.packetClass == PacketClass.IMAGE_CHUNK) {
                                attachmentSendSemaphore.withPermit { publish() }
                            } else {
                                publish()
                            }
                        } catch (error: CancellationException) {
                            throw error
                        } catch (e: Exception) {
                            org.pqchat.dht.debug.SecureLog.w("DhtOutboxPublisher", "Outbox publish failed (${e.javaClass.simpleName}: ${e.message})")
                        } finally {
                            frame.onSent?.invoke(sent)
                        }
                    }
                }.joinAll()
            }
            if (dueCount < DIRECT_BATCH_SIZE) break
        }
    }

    /** Batching, concurrency, retry backoff, and refresh interval constants for outbox publishing. */
    companion object {
        private const val MAX_PER_PASS = 128
        private const val DIRECT_BATCH_SIZE = 24
        private const val MAX_DIRECT_PASSES = 32
        private const val DIRECT_SEND_CONCURRENCY = 6
        private const val RETRY_GAP_MS = 15_000L
        private const val FAST_RETRY_GAP_MS = 2_000L
        private const val MESSAGE_REFRESH_MS = 90 * 60 * 1000L
    }
}
