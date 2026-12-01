package org.pqchat.dht.protocol

import kotlin.random.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ErasureCodingEngineTest {
    @Test
    fun `every three of five shards recover the original bytes`() {
        val payload = Random(23).nextBytes(1711)
        val shards = ErasureCodingEngine.encode(payload, dataShards = 3, totalShards = 5)
        assertEquals(5, shards.size)
        assertEquals(setOf(571), shards.map { it.size }.toSet())
        for (first in shards.indices) {
            for (second in first + 1 until shards.size) {
                val survivors = shards.mapIndexed { index, shard ->
                    shard.takeUnless { index == first || index == second }
                }
                assertArrayEquals(payload, ErasureCodingEngine.recover(survivors, 3, 5, payload.size))
            }
        }
    }

    @Test
    fun `encoding is systematic and uses stable Cauchy parity`() {
        val payload = byteArrayOf(1, 0, 0, 1, 0)
        val shards = ErasureCodingEngine.encode(payload, 2, 3)
        assertArrayEquals(byteArrayOf(1, 0, 0), shards[0])
        assertArrayEquals(byteArrayOf(1, 0, 0), shards[1])
        // The inverse of 2 XOR the inverse of 3 in GF(256) with polynomial 0x11d is 0x7a.
        assertArrayEquals(byteArrayOf(0x7a, 0, 0), shards[2])
    }

    @Test
    fun `a maximum sized block recovers after four mixed losses`() {
        val payload = Random(83).nextBytes(ErasureCodingEngine.MAX_DATA_SHARDS * ErasureCodingEngine.MAX_SHARD_BYTES)
        val shards = ErasureCodingEngine.encode(payload, 8, 12)
        val survivors = shards.mapIndexed { index, shard -> shard.takeUnless { index in setOf(0, 3, 7, 9) } }
        assertArrayEquals(payload, ErasureCodingEngine.recover(survivors, 8, 12, payload.size))
    }

    @Test
    fun `missing malformed and excessive shards are rejected`() {
        val payload = ByteArray(19) { it.toByte() }
        val shards = ErasureCodingEngine.encode(payload, 3, 5)
        assertNull(ErasureCodingEngine.recover(shards.take(4), 3, 5, payload.size))
        assertNull(ErasureCodingEngine.recover(shards.take(2) + listOf(null, null, null), 3, 5, payload.size))
        assertNull(ErasureCodingEngine.recover(shards.take(4) + listOf(ByteArray(8)), 3, 5, payload.size))
        assertNull(ErasureCodingEngine.recover(shards, 0, 5, payload.size))
        assertNull(ErasureCodingEngine.recover(shards, 3, Int.MAX_VALUE, payload.size))
        assertNull(ErasureCodingEngine.recover(shards, 3, 5, Int.MAX_VALUE))
        assertThrows(IllegalArgumentException::class.java) { ErasureCodingEngine.encode(ByteArray(0), 3, 5) }
        assertThrows(IllegalArgumentException::class.java) { ErasureCodingEngine.encode(ByteArray(2401), 3, 5) }
        assertThrows(IllegalArgumentException::class.java) { ErasureCodingEngine.encode(payload, 3, 2) }
    }
}
