package org.pqchat.dht.data.repository

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.putScheduledFrame
import java.util.concurrent.ConcurrentHashMap

internal class DhtOutboxPublisher(private val ctx: ChatRepositoryContext) {
    private val lock = Mutex()
    private val queuedIds = ConcurrentHashMap.newKeySet<String>()

    suspend fun pushDue() {
        val dao = ctx.database?.dhtOutboxDao() ?: return
        lock.withLock {
            if (ctx.dhtLeafNode.torTransportMode == TorTransportMode.BLOCKED_ERROR) return
            val now = System.currentTimeMillis()
            dao.purgeUnavailable(now)
            for (record in dao.getDue(now, MAX_PER_PASS)) {
                if (!queuedIds.add(record.id)) {
                    record.value.zeroSensitiveMemory()
                    continue
                }
                val frame = OutboundPoissonFrame(
                    target = record.target,
                    payload = record.value.raw,
                    seq = record.seq,
                    sk = ByteArray(0),
                    messageId = record.messageId,
                    packetClass = PacketClass.valueOf(record.packetClass),
                    preSignedPublicKey = record.publicKey,
                    preSignedSig = record.signature,
                    beforeSend = {
                        val attemptAt = System.currentTimeMillis()
                        dao.claim(record.id, attemptAt, attemptAt + RETRY_GAP_MS) == 1
                    },
                    onSent = { sent ->
                        try {
                            if (sent) dao.delete(record.id)
                        } finally {
                            queuedIds.remove(record.id)
                            record.value.zeroSensitiveMemory()
                        }
                    }
                )
                if (ctx.isStrictPoissonShaping()) {
                    ctx.outboundPoissonQueue.enqueue(frame)
                } else {
                    var sent = false
                    try {
                        if (ctx.dhtLeafNode.torTransportMode != TorTransportMode.BLOCKED_ERROR) {
                            sent = ctx.dhtLeafNode.putScheduledFrame(frame)
                        }
                        if (sent) ctx.decoyTargetPool.registerPopulatedTarget(frame.target)
                    } catch (error: CancellationException) {
                        throw error
                    } catch (_: Exception) {
                    } finally {
                        frame.onSent?.invoke(sent)
                    }
                }
            }
        }
    }

    companion object {
        private const val MAX_PER_PASS = 128
        private const val RETRY_GAP_MS = 15_000L
    }
}
