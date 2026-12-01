package org.pqchat.dht.protocol

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtLeafNode
import kotlin.random.Random

class WholeRecordCodingTest {
    private val secret = Random(63).nextBytes(32)
    private val base = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(secret).publicKey)
    private val ciphertext = Random(49).nextBytes(900)

    @Test
    fun `authenticated aliases recover the exact logical value without shard zero`() {
        val writes = WholeRecordCoding.encode(ciphertext, base, secret, 7L, 3, 5)
        try {
            assertArrayEquals(base, writes.first().target)
            assertEquals(5, writes.map { (it.target[0].toInt() and 0xff) ushr 5 }.toSet().size)
            assertTrue(writes.all { it.value.size == 900 && !ciphertext.contentEquals(it.value) })
            for (write in writes) {
                assertArrayEquals(write.target, WholeRecordCoding.target(base, secret, write.index))
            }
            val shards = writes.drop(2).map {
                checkNotNull(WholeRecordCoding.decode(base, secret, it.index, signed(it)))
            }
            try {
                val record = checkNotNull(WholeRecordCoding.recover(shards))
                assertArrayEquals(ciphertext, record.v)
                assertEquals(7L, record.seq)
                assertNull(record.originalItem)
                assertEquals(3, record.dataShards)
                assertEquals(5, record.totalShards)
                assertEquals(3, record.receivedShards)
                assertTrue(record.usedParity)
                assertNull(WholeRecordCoding.recover(listOf(shards[0], shards[0], shards[1])))
            } finally {
                shards.forEach { it.close() }
            }
        } finally {
            writes.forEach { it.close() }
        }
        assertTrue(writes.all { write -> write.signingSeed.all { it == 0.toByte() } })
    }

    @Test
    fun `wrong signatures and mixed publications are rejected`() {
        val old = WholeRecordCoding.encode(ciphertext, base, secret, 7L, 3, 5)
        val replacement = WholeRecordCoding.encode(Random(8).nextBytes(900), base, secret, 8L, 3, 5)
        try {
            val zero = signed(old[0])
            assertNull(WholeRecordCoding.decode(base, secret, 1, zero))
            assertNull(WholeRecordCoding.decode(base, secret, 0, zero.copy(sig = ByteArray(64))))
            assertNull(WholeRecordCoding.decode(base, secret, 0, zero.copy(seq = 8L)))
            val available = listOf(old[0], old[1], replacement[2], replacement[3]).map {
                checkNotNull(WholeRecordCoding.decode(base, secret, it.index, signed(it)))
            }
            try {
                assertNull(WholeRecordCoding.recover(available))
            } finally {
                available.forEach { it.close() }
            }
        } finally {
            (old + replacement).forEach { it.close() }
        }
    }

    @Test
    fun `ordinary mode has one PUT and one GET and protected discovery is bounded`() = runBlocking {
        FakeDht().use { dht ->
            dht.start()
            assertTrue(WholeRecordCoding.put(dht, ciphertext, base, secret, 1, 1, 1))
            assertEquals(1, dht.putCalls.get())
            val ordinary = checkNotNull(WholeRecordCoding.get(dht, base, secret, false, 1_000))
            assertNotNull(ordinary.originalItem)
            assertArrayEquals(ciphertext, ordinary.v)
            assertEquals(1, dht.getCalls.get())

            assertTrue(WholeRecordCoding.put(dht, ciphertext, base, secret, 2, 3, 5))
            dht.storage.remove(CryptoUtils.toHex(base))
            dht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(base, secret, 1)))
            assertNull(WholeRecordCoding.get(dht, base, secret, false, 1_000))
            assertEquals(2, dht.getCalls.get())
            val protected = checkNotNull(WholeRecordCoding.get(dht, base, secret, true, 1_000))
            assertArrayEquals(ciphertext, protected.v)
            assertNull(protected.originalItem)
            assertTrue(protected.usedParity)
            assertEquals(2 + WholeRecordCoding.MAX_SHARDS, dht.getCalls.get())
        }
    }

    @Test
    fun `supports expanded slider dimensions and independent shard tombstones`() = runBlocking {
        for ((k, n) in listOf(2 to 3, 3 to 5, 4 to 6, 7 to 8)) {
            val writes = WholeRecordCoding.encode(ciphertext, base, secret, 11L, k, n)
            try {
                assertEquals(n, writes.size)
                assertEquals(n, writes.map { CryptoUtils.toHex(it.target) }.toSet().size)
                val subset = writes.drop(n - k).map {
                    checkNotNull(WholeRecordCoding.decode(base, secret, it.index, signed(it)))
                }
                try {
                    val record = checkNotNull(WholeRecordCoding.recover(subset))
                    assertArrayEquals(ciphertext, record.v)
                    assertEquals(k, record.dataShards)
                    assertEquals(n, record.totalShards)
                    assertEquals(k, record.receivedShards)
                    assertEquals(n > k, record.usedParity)
                } finally {
                    subset.forEach { it.close() }
                }
            } finally {
                writes.forEach { it.close() }
            }
        }

        val tombs = WholeRecordCoding.tombstones(base, secret, 12L, 5)
        try {
            assertEquals(5, tombs.size)
            assertTrue(tombs.all { it.value.size == 900 && it.seq == 12L })
            assertEquals(5, tombs.map { CryptoUtils.toHex(it.value) }.toSet().size)
            for (shard in tombs) {
                assertArrayEquals(WholeRecordCoding.target(base, secret, shard.index), shard.target)
            }
        } finally {
            tombs.forEach { it.close() }
        }
        assertTrue(tombs.all { tomb -> tomb.signingSeed.all { it == 0.toByte() } })
    }

    private fun signed(write: WholeRecordCoding.WriteShard): DhtLeafNode.MutableItem {
        val pair = Ed25519Engine.generateKeyPairFromSeed(write.signingSeed)
        val data = Bencode.encodeBep44SignData(write.value, write.seq, null)
        return try {
            DhtLeafNode.MutableItem(write.value, write.seq, pair.publicKey, Ed25519Engine.sign(pair.seed, data), null, null)
        } finally {
            pair.seed.fill(0)
        }
    }
}
