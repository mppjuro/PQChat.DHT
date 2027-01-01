package org.pqchat.dht.dht

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.WholeRecordCoding
import java.net.InetSocketAddress
import java.util.concurrent.TimeUnit
import kotlin.time.TimeSource

class ReedSolomonDeliveryLatencyTest {
    private val profiles = listOf(
        AttachmentCoding.OFF,
        AttachmentCoding.TWO_OF_THREE,
        AttachmentCoding.THREE_OF_FOUR,
        AttachmentCoding.THREE_OF_FIVE
    )

    @Test
    fun deliveryLatencyAcrossProfilesOnLoopbackDht() = runBlocking {
        val previousMode = DhtLeafNode.isLocalTestbedMode
        DhtLeafNode.isLocalTestbedMode = true
        val sender = DhtLeafNode(port = 0, autoBootstrap = false)
        val receiver = DhtLeafNode(port = 0, autoBootstrap = false)
        val storage = DhtLeafNode(port = 0, autoBootstrap = false)
        try {
            val storageAddress = InetSocketAddress("127.0.0.1", storage.initSocket().localPort)
            storage.start()
            for (endpoint in listOf(sender, receiver)) {
                endpoint.initSocket()
                endpoint.start()
                endpoint.addPeer(storage.myNodeId, storageAddress)
            }
            val intact = profiles.associateWith { mutableListOf<Long?>() }
            repeat(3) { round ->
                // Rotate the order to share the warm-up cost across profiles.
                for (offset in profiles.indices) {
                    val coding = profiles[(round + offset) % profiles.size]
                    intact.getValue(coding).add(deliver(sender, receiver, coding))
                    delay(LOCAL_TRIAL_GAP_MS)
                }
            }
            for ((coding, samples) in intact) {
                report(coding, "Intact", samples)
                assertTrue(samples.all { it != null }, "Delivery failed for ${coding.label}")
            }
            for (coding in profiles) {
                val latency = deliver(sender, receiver, coding) { target ->
                    storage.localMutableStore.remove(CryptoUtils.toHex(target))
                }
                report(coding, "Base record missing", listOf(latency))
                assertEquals(coding != AttachmentCoding.OFF, latency != null, coding.label)
                delay(LOCAL_TRIAL_GAP_MS)
            }
        } finally {
            sender.stop()
            receiver.stop()
            storage.stop()
            DhtLeafNode.isLocalTestbedMode = previousMode
        }
    }

    @Test
    @Tag("real-dht")
    @Timeout(value = 25, unit = TimeUnit.MINUTES)
    fun pacedDeliveryAcrossProfilesOnPublicDht() = runBlocking {
        val sender = DhtLeafNode(port = 0)
        val receiver = DhtLeafNode(port = 0)
        try {
            sender.start()
            receiver.start()
            withTimeoutOrNull(35_000) {
                while (minOf(sender.getActivePeerCount(), receiver.getActivePeerCount()) < 8) delay(500)
            }
            val senderPeers = sender.getActivePeerCount()
            val receiverPeers = receiver.getActivePeerCount()
            println("RS_LATENCY | Bootstrap | senderPeers=$senderPeers receiverPeers=$receiverPeers")
            assertTrue(minOf(senderPeers, receiverPeers) > 0, "Could not bootstrap two peers on the public DHT")
            val missing = mutableListOf<String>()
            profiles.forEachIndexed { index, coding ->
                if (index > 0) delay(PUBLIC_TRIAL_GAP_MS)
                val latency = withTimeoutOrNull(300_000) {
                    deliver(sender, receiver, coding, getTimeoutMs = 8_000, rounds = 4, retryDelayMs = 10_000)
                }
                report(coding, "Public DHT", listOf(latency))
                if (latency == null) missing.add(coding.label)
            }
            assertTrue(missing.isEmpty(), "Public DHT delivery failed for: ${missing.joinToString()}")
        } finally {
            sender.stop()
            receiver.stop()
        }
    }

    @Test
    fun lostReplicasRequireTheSameCiphertextOnRefresh() = runBlocking {
        for (coding in profiles) {
            FakeDht().use { dht ->
                val first = mutableMapOf<String, ByteArray>()
                val latency = deliver(dht, dht, coding, rounds = 3) {
                    first.putAll(dht.storage.mapValues { it.value.item.v.copyOf() })
                    dht.storage.clear()
                }
                assertTrue(latency != null)
                assertEquals(2 * coding.totalShards, dht.putCalls.get())
                assertEquals(first.keys, dht.storage.keys)
                first.forEach { (target, bytes) ->
                    val item = dht.storage.getValue(target).item
                    assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ, item.seq)
                    assertTrue(bytes.contentEquals(item.v))
                }
            }
        }
        FakeDht().use { sender ->
            FakeDht().use { unreachable ->
                assertEquals(null, deliver(sender, unreachable, AttachmentCoding.OFF, rounds = 4))
                assertEquals(4, unreachable.getCalls.get())
            }
        }
    }

    @Test
    fun signedShardRefreshPreservesAuthenticatedSequenceOnUdpDht() = runBlocking {
        val previousLocalMode = DhtLeafNode.isLocalTestbedMode
        val previousLoopbackMode = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isLocalTestbedMode = true
        DhtLeafNode.isTestLoopbackMode = false
        val sender = DhtLeafNode(port = 0, autoBootstrap = false)
        val receiver = DhtLeafNode(port = 0, autoBootstrap = false)
        val storage = DhtLeafNode(port = 0, autoBootstrap = false)
        val seed = CryptoUtils.secureRandomBytes(32)
        val keyPair = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(seed)
        val target = org.pqchat.dht.crypto.Ed25519Engine.computeTarget(keyPair.publicKey)
        keyPair.seed.fill(0)
        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val seq = DhtClient.DEFAULT_MUTABLE_SEQ
        try {
            val storageAddress = InetSocketAddress("127.0.0.1", storage.initSocket().localPort)
            storage.start()
            for (endpoint in listOf(sender, receiver)) {
                endpoint.initSocket()
                endpoint.start()
                endpoint.addPeer(storage.myNodeId, storageAddress)
            }
            val shards = WholeRecordCoding.encode(frame, target, seed, seq, 2, 3)
            try {
                repeat(2) {
                    for (shard in shards) {
                        assertTrue(WholeRecordCoding.publishShard(sender, shard).success)
                        val stored = checkNotNull(storage.localMutableStore[CryptoUtils.toHex(shard.target)])
                        assertEquals(seq, stored.seq)
                        assertTrue(shard.value.contentEquals(stored.v))
                    }
                }
                val record = checkNotNull(
                    WholeRecordCoding.get(receiver, target, seed, true, 2_000, maxMissingProbesBeforeHit = 2)
                )
                assertEquals(seq, record.seq)
                assertEquals(2, record.dataShards)
                assertEquals(3, record.totalShards)
                assertTrue(frame.contentEquals(record.v))
            } finally {
                shards.forEach { it.close() }
            }
        } finally {
            seed.fill(0)
            frame.fill(0)
            sender.stop()
            receiver.stop()
            storage.stop()
            DhtLeafNode.isLocalTestbedMode = previousLocalMode
            DhtLeafNode.isTestLoopbackMode = previousLoopbackMode
        }
    }

    private suspend fun deliver(
        sender: DhtClient,
        receiver: DhtClient,
        coding: AttachmentCoding,
        getTimeoutMs: Long = 1_000,
        rounds: Int = 1,
        retryDelayMs: Long = 0,
        afterPublish: (ByteArray) -> Unit = {}
    ): Long? {
        val chain = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        val slot = try {
            RatchetChain.deriveSlot(chain, 0)
        } finally {
            chain.fill(0)
        }
        val direction = "AliceToBob"
        val message = "Reed-Solomon delivery timing"
        val seq = DhtClient.DEFAULT_MUTABLE_SEQ
        val start = TimeSource.Monotonic.markNow()
        try {
            val plain = BinaryFrameCodec.encodeTextMessage(0, 0, System.currentTimeMillis(), message)
            val frame = try {
                BinaryFrameCodec.packAeadFrame(slot.msgKey, plain, slot.target, direction)
            } finally {
                plain.fill(0)
            }
            // A retry is still the same delivery. Randomized shard padding must not change at seq=1.
            val shards = WholeRecordCoding.encode(frame, slot.target, slot.edPrivateKeySeed, seq, coding.dataShards, coding.totalShards)
            try {
                var published = false
                for (round in 1..rounds) {
                    if (round > 1) delay(retryDelayMs)
                    val refresh = !published || round == 3
                    if (refresh) {
                        val accepted = coroutineScope {
                            shards.map { shard ->
                                async {
                                    WholeRecordCoding.publishShard(sender, shard).success
                                }
                            }.awaitAll().count { it }
                        }
                        published = published || accepted >= coding.dataShards
                        if (round == 1) afterPublish(slot.target)
                    }
                    val result = if (published) {
                        WholeRecordCoding.get(
                            receiver, slot.target, slot.edPrivateKeySeed, coding != AttachmentCoding.OFF, getTimeoutMs,
                            skipLocalStore = true, maxMissingProbesBeforeHit = coding.totalShards - 1
                        )
                    } else {
                        null
                    }
                    if (retryDelayMs > 0) {
                        val outcome = when {
                            !published -> "below threshold"
                            result == null -> "lookup miss"
                            else -> "record found"
                        }
                        println("RS_ROUND | ${coding.label} | $round | refresh=$refresh | $outcome |")
                    }
                    if (result == null) continue
                    val decoded = BinaryFrameCodec.unpackAeadFrame(slot.msgKey, result.v, slot.target, direction)
                        .payload as BinaryFrameCodec.DecodedPayload.TextMessage
                    assertEquals(message, decoded.text)
                    return start.elapsedNow().inWholeMilliseconds
                }
                return null
            } finally {
                shards.forEach { it.close() }
            }
        } finally {
            slot.msgKey.fill(0)
            slot.edPrivateKeySeed.fill(0)
            slot.nextChainKey.fill(0)
        }
    }

    private fun report(coding: AttachmentCoding, condition: String, samples: List<Long?>) {
        val delivered = samples.filterNotNull().sorted()
        val median = delivered.getOrNull(delivered.size / 2)
        val timing = median?.toString() ?: "–"
        println("RS_LATENCY | ${coding.label} | $condition | ${delivered.size}/${samples.size} | $timing |")
    }

    private companion object {
        const val LOCAL_TRIAL_GAP_MS = 1_000L
        const val PUBLIC_TRIAL_GAP_MS = 20_000L
    }
}
