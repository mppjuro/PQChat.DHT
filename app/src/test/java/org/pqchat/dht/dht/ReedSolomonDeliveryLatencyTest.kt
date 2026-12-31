package org.pqchat.dht.dht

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
    @Timeout(value = 10, unit = TimeUnit.MINUTES)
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
                val latency = withTimeoutOrNull(120_000) {
                    deliver(sender, receiver, coding, getTimeoutMs = 25_000)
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

    private suspend fun deliver(
        sender: DhtClient,
        receiver: DhtClient,
        coding: AttachmentCoding,
        getTimeoutMs: Long = 1_000,
        afterPublish: (ByteArray) -> Unit = {}
    ): Long? {
        val chain = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        val slot = RatchetChain.deriveSlot(chain, 0)
        chain.fill(0)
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
            if (!WholeRecordCoding.put(
                    sender, frame, slot.target, slot.edPrivateKeySeed, seq, coding.dataShards, coding.totalShards
                )) return null
            afterPublish(slot.target)
            val result = WholeRecordCoding.get(
                receiver, slot.target, slot.edPrivateKeySeed, coding != AttachmentCoding.OFF, getTimeoutMs
            ) ?: return null
            val decoded = BinaryFrameCodec.unpackAeadFrame(slot.msgKey, result.v, slot.target, direction)
                .payload as BinaryFrameCodec.DecodedPayload.TextMessage
            assertEquals(message, decoded.text)
            return start.elapsedNow().inWholeMilliseconds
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
