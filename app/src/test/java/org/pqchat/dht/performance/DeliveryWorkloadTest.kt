package org.pqchat.dht.performance

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.traffic.PacketClass

class DeliveryWorkloadTest {
    @Test
    fun refreshReusesSignedRecordWithoutRetainingSigningSeed() {
        val seed = ByteArray(32) { it.toByte() }
        val pair = try {
            Ed25519Engine.generateKeyPairFromSeed(seed)
        } finally {
            seed.fill(0)
        }
        val target = Ed25519Engine.computeTarget(pair.publicKey)
        val frame = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { it.toByte() }
        try {
            for (profile in listOf(AttachmentCoding.OFF, AttachmentCoding.TWO_OF_THREE, AttachmentCoding.THREE_OF_FIVE)) {
                val shards = WholeRecordCoding.encode(
                    frame, target, pair.seed, DhtClient.DEFAULT_MUTABLE_SEQ, profile.dataShards, profile.totalShards
                )
                try {
                    for (shard in shards) {
                        ReplayRecord(shard).use { replay ->
                            shard.close()
                            val initial = replay.frame(2, true) {}
                            val expected = initial.payload.copyOf()
                            initial.zeroSensitiveMemory()
                            val retry = replay.frame(2, true) {}
                            assertTrue(initial.sk.isEmpty() && retry.sk.isEmpty())
                            assertEquals(PacketClass.DIRECT_MESSAGE, retry.packetClass)
                            val group = replay.frame(2, false) {}
                            assertEquals(PacketClass.GROUP_MESSAGE, group.packetClass)
                            assertTrue(group.sk.isEmpty())
                            assertArrayEquals(retry.payload, group.payload)
                            assertEquals(shard.seq, retry.seq)
                            assertArrayEquals(expected, retry.payload)
                            assertArrayEquals(shard.target, retry.target)
                            assertArrayEquals(initial.preSignedSig, retry.preSignedSig)
                            val key = requireNotNull(retry.preSignedPublicKey)
                            assertArrayEquals(retry.target, Ed25519Engine.computeTarget(key))
                            val data = Bencode.encodeBep44SignData(retry.payload, retry.seq, retry.salt)
                            assertTrue(Ed25519Engine.verify(key, data, requireNotNull(retry.preSignedSig)))
                        }
                    }
                } finally {
                    shards.forEach { it.close() }
                }
            }
        } finally {
            pair.seed.fill(0)
        }
    }

    @Test
    @Tag("slow")
    fun measuresAuthenticatedDirectAndGroupDelivery() = runBlocking {
        val result = DeliveryWorkload(AttachmentCoding.OFF, 1.0, false, true, 5, 28_000L, 1).run()
        assertTrue(result.direct.single() != null)
        assertTrue(result.groups.single() != null)
        assertTrue(result.refreshes > 0)
        assertTrue(result.peakDepth >= 3)
        assertTrue(result.bytes > 900 * 3)
    }

    @Test
    @Tag("slow")
    fun measuresCodedDeliveryWithConstantRatePolling() = runBlocking {
        for (coding in listOf(AttachmentCoding.TWO_OF_THREE, AttachmentCoding.THREE_OF_FIVE)) {
            val result = DeliveryWorkload(coding, 1.0, true, false, 5, 50_000L, 1).run()
            assertTrue(result.direct.single() != null, "direct $coding")
            assertTrue(result.groups.single() != null, "group $coding")
            assertEquals(0, result.refreshes)
            assertEquals(3 * coding.totalShards, result.peakDepth)
            assertTrue(result.timerResumes > result.polls)
        }
    }
}
