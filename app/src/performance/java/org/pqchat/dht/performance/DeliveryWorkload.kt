package org.pqchat.dht.performance

import kotlinx.coroutines.*
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.traffic.*
import java.net.InetSocketAddress
import java.util.Random
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.TimeSource

/** Sign each immutable record once so refreshing it cannot advance its BEP-44 sequence. */
internal class ReplayRecord(shard: WholeRecordCoding.WriteShard) : AutoCloseable {
    private val target = shard.target
    private val value = shard.value
    private val seq = shard.seq
    private val publicKey: ByteArray
    private val signature: ByteArray

    init {
        val pair = Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
        try {
            publicKey = pair.publicKey
            signature = Ed25519Engine.sign(shard.signingSeed, Bencode.encodeBep44SignData(value, seq, null))
        } finally {
            pair.seed.fill(0)
        }
    }

    fun frame(number: Int, direct: Boolean, onSent: suspend (Boolean) -> Unit) = OutboundPoissonFrame(
        target = target.copyOf(),
        payload = value.copyOf(),
        seq = seq,
        sk = ByteArray(0),
        preSignedPublicKey = publicKey.copyOf(),
        preSignedSig = signature.copyOf(),
        seqNum = number,
        packetClass = if (direct) PacketClass.DIRECT_MESSAGE else PacketClass.GROUP_MESSAGE,
        onSent = onSent
    )

    override fun close() {
        value.fill(0)
    }
}

/** Synthetic burst on independent loopback KRPC endpoints. Only aggregate counters leave the process. */
class DeliveryWorkload(
    private val coding: AttachmentCoding,
    private val lambda: Double,
    private val constant: Boolean,
    private val refresh: Boolean,
    private val seed: Long,
    private val durationMs: Long = 120_000L,
    private val bursts: Int = 3
) {
    private val group = CryptoUtils.secureRandomBytes(16)
    private val author = CryptoUtils.secureRandomBytes(16)
    private val queue = OutboundPoissonQueue()
    private val records = mutableListOf<Record>()
    private val refreshCount = AtomicInteger()

    private inner class Record(val number: Int, val recipient: Int, chain: ByteArray) : AutoCloseable {
        val direct = recipient == 0
        private val member = ByteArray(16) { recipient.toByte() }
        private val text = "sample-$number"
        private fun derive(chainKey: ByteArray) = if (direct) {
            RatchetChain.deriveSlot(chainKey, number)
        } else {
            RatchetChain.deriveGroupRecipientSlot(chainKey, number, group, author, member)
        }
        private val receiver = derive(chain)
        private val shards: List<ReplayRecord>
        var latency: Long? = null

        init {
            val slot = derive(chain)
            try {
                val plain = BinaryFrameCodec.encodeTextMessage(number, 0, System.currentTimeMillis(), text)
                val frame = try {
                    if (direct) BinaryFrameCodec.packAeadFrame(slot.msgKey, plain, slot.target, "AliceToBob")
                    else BinaryFrameCodec.packGroupAeadFrame(slot.msgKey, plain, slot.target, group, author)
                } finally {
                    plain.fill(0)
                }
                val encoded = try {
                    WholeRecordCoding.encode(
                        frame, slot.target, slot.edPrivateKeySeed,
                        DhtClient.DEFAULT_MUTABLE_SEQ, coding.dataShards, coding.totalShards
                    )
                } finally {
                    frame.fill(0)
                }
                shards = try {
                    encoded.map(::ReplayRecord)
                } finally {
                    encoded.forEach { it.close() }
                }
            } catch (error: Throwable) {
                receiver.zeroSensitiveMemory()
                throw error
            } finally {
                slot.zeroSensitiveMemory()
            }
        }

        fun enqueue(repeat: Boolean) {
            for (shard in shards) {
                queue.enqueue(shard.frame(number, direct) { sent ->
                    if (repeat && sent) refreshCount.incrementAndGet()
                })
            }
        }

        suspend fun receive(node: DhtClient): Boolean {
            val result = WholeRecordCoding.get(
                node, receiver.target, receiver.edPrivateKeySeed, coding.totalShards > 1, 1000L,
                maxMissingProbesBeforeHit = coding.totalShards - 1
            ) ?: return false
            val decoded = if (direct) {
                BinaryFrameCodec.unpackAeadFrame(receiver.msgKey, result.v, receiver.target, "AliceToBob")
            } else {
                BinaryFrameCodec.unpackGroupAeadFrame(receiver.msgKey, result.v, receiver.target, group, author)
            }
            check((decoded.payload as BinaryFrameCodec.DecodedPayload.TextMessage).text == text)
            return true
        }

        override fun close() {
            receiver.zeroSensitiveMemory()
            shards.forEach { it.close() }
        }
    }

    /** Per-message latency is null for a deadline miss. A group requires both recipients. */
    data class Result(
        val direct: List<Long?>, val groups: List<Long?>, val elapsedMs: Long, val bytes: Long,
        val peakDepth: Int, val finalDepth: Int, val polls: Int, val writes: Long, val refreshes: Int, val timerResumes: Int
    )

    suspend fun run(): Result = withContext(Dispatchers.IO) {
        require(durationMs > 0 && bursts > 0 && lambda > 0 && records.isEmpty())
        val previous = DhtLeafNode.isLocalTestbedMode
        DhtLeafNode.isLocalTestbedMode = true
        val storage = DhtLeafNode(port = 0, autoBootstrap = false)
        val sender = DhtLeafNode(port = 0, autoBootstrap = false)
        val readers = List(3) { DhtLeafNode(port = 0, autoBootstrap = false) }
        val endpoints = readers + sender
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = sender, lambda = lambda, outboundPoissonQueue = queue,
            strictShapingEnabled = { true }, random = Random(seed), researchTelemetryProvider = { null },
            isCrowdsourcedRepublishEnabled = false
        )
        try {
            val address = InetSocketAddress("127.0.0.1", storage.initSocket().localPort)
            storage.start()
            for (node in endpoints) {
                node.initSocket()
                node.start()
                node.addPeer(storage.myNodeId, address)
            }
            val clock = TimeSource.Monotonic.markNow()
            fun elapsed() = clock.elapsedNow().inWholeMilliseconds
            val before = endpoints.sumOf { it.totalBytesReceived + it.totalBytesSent }
            repeat(bursts) { number ->
                for (recipients in listOf(0..0, 1..2)) {
                    val chain = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
                    try {
                        for (recipient in recipients) records.add(Record(number, recipient, chain))
                    } finally {
                        chain.fill(0)
                    }
                }
            }
            records.forEach { it.enqueue(false) }
            var peak = queue.size
            val polls = AtomicInteger()
            val timerResumes = AtomicInteger()
            coroutineScope {
                if (refresh) launch {
                    delay(durationMs / 2)
                    timerResumes.incrementAndGet()
                    // No ACK source in this workload. Replay the immutable batch once.
                    records.forEach { it.enqueue(true) }
                    peak = maxOf(peak, queue.size)
                }
                launch {
                    while (isActive) {
                        val interval = generator.computeNextIntervalMs()
                        delay(interval)
                        timerResumes.incrementAndGet()
                        generator.processCoverTrafficTick(interval)
                    }
                }
                readers.forEachIndexed { index, node ->
                    launch {
                        val own = records.filter { it.recipient == index }
                        val rng = Random(seed + 100 + index)
                        val adaptive = AdaptivePollingManager { }.apply { random = rng }
                        var cursor = 0
                        try {
                            while (isActive) {
                                // Script a foreground-to-idle transition independently of delivery.
                                val interval = if (constant) {
                                    (-(kotlin.math.ln(1.0 - rng.nextDouble())) * 4000).toLong().coerceAtLeast(1000)
                                } else {
                                    adaptive.computeJitteredInterval(if (elapsed() < durationMs / 2) 2000L else 8000L)
                                }
                                delay(interval)
                                timerResumes.incrementAndGet()
                                val record = own[cursor++ % own.size]
                                val initial = node.totalGetCalls
                                if (record.latency == null && record.receive(node)) {
                                    val time = elapsed()
                                    if (time <= durationMs) record.latency = time
                                }
                                val needed = AdaptivePollingManager.N_POLL_TARGETS - (node.totalGetCalls - initial).toInt()
                                check(needed in 0..AdaptivePollingManager.N_POLL_TARGETS)
                                coroutineScope {
                                    repeat(needed) {
                                        launch { node.getMutable(CryptoUtils.secureRandomBytes(20), skipLocalStore = true, timeoutMs = 1000L) }
                                    }
                                }
                                polls.incrementAndGet()
                            }
                        } finally {
                            adaptive.stop()
                        }
                    }
                }
                while (elapsed() < durationMs) delay((durationMs - elapsed()).coerceAtLeast(1))
                coroutineContext.cancelChildren()
            }
            val bytes = endpoints.sumOf { it.totalBytesReceived + it.totalBytesSent } - before
            check(sender.totalPutCalls > 0 && polls.get() > 0 && bytes > 0)
            Result(
                records.filter { it.direct }.map { it.latency },
                List(bursts) { number ->
                    val times = records.filter { !it.direct && it.number == number }.mapNotNull { it.latency }
                    if (times.size == 2) times.maxOrNull() else null
                },
                elapsed(), bytes, peak, queue.size, polls.get(), sender.totalPutCalls, refreshCount.get(), timerResumes.get()
            )
        } finally {
            generator.close()
            queue.clear()
            records.forEach { it.close() }
            endpoints.forEach { it.stop() }
            storage.stop()
            DhtLeafNode.isLocalTestbedMode = previous
        }
    }
}
