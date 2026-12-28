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
            assertEquals(2 + 5, dht.getCalls.get())
        }
    }

    @Test
    fun `staged discovery uses minimal GETs across profiles and respects maxMissingProbesBeforeHit`() = runBlocking {
        FakeDht().use { dht ->
            dht.start()

            // 2/3 missing shard 0 -> root miss + wave1 (1, 2) = 3 GETs.
            val seed23 = Random(101).nextBytes(32)
            val base23 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed23).publicKey)
            assertTrue(WholeRecordCoding.put(dht, ciphertext, base23, seed23, 1L, 2, 3))
            dht.storage.remove(CryptoUtils.toHex(base23))
            val before23 = dht.getCalls.get()
            val rec23 = checkNotNull(WholeRecordCoding.get(dht, base23, seed23, true, 1_000, maxMissingProbesBeforeHit = 2))
            assertArrayEquals(ciphertext, rec23.v)
            assertTrue(rec23.usedParity)
            assertEquals(3, dht.getCalls.get() - before23)

            // 3/4 missing shard 0 -> root miss + wave1 (1, 2) + remaining (3) = 4 GETs.
            val seed34 = Random(102).nextBytes(32)
            val base34 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed34).publicKey)
            assertTrue(WholeRecordCoding.put(dht, ciphertext, base34, seed34, 1L, 3, 4))
            dht.storage.remove(CryptoUtils.toHex(base34))
            val before34 = dht.getCalls.get()
            val rec34 = checkNotNull(WholeRecordCoding.get(dht, base34, seed34, true, 1_000, maxMissingProbesBeforeHit = 2))
            assertArrayEquals(ciphertext, rec34.v)
            assertTrue(rec34.usedParity)
            assertEquals(4, dht.getCalls.get() - before34)

            // 3/5 intact -> root (0) + systematic (1, 2) = 3 GETs (never fetches parity 3, 4).
            val seed35 = Random(103).nextBytes(32)
            val base35 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed35).publicKey)
            assertTrue(WholeRecordCoding.put(dht, ciphertext, base35, seed35, 1L, 3, 5))
            val before35 = dht.getCalls.get()
            val rec35 = checkNotNull(WholeRecordCoding.get(dht, base35, seed35, true, 1_000))
            assertArrayEquals(ciphertext, rec35.v)
            assertFalse(rec35.usedParity)
            assertEquals(3, dht.getCalls.get() - before35)

            // Empty slot with maxMissingProbesBeforeHit = 2 -> root + wave1 (1, 2) = 3 GETs.
            val seedEmpty = Random(104).nextBytes(32)
            val baseEmpty = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seedEmpty).publicKey)
            val beforeEmpty = dht.getCalls.get()
            assertNull(WholeRecordCoding.get(dht, baseEmpty, seedEmpty, true, 1_000, maxMissingProbesBeforeHit = 2))
            assertEquals(3, dht.getCalls.get() - beforeEmpty)

            // Custom 2/8 missing shards 0..5 -> recovers via wave 2 when maxMissingProbesBeforeHit = 7.
            val seed28 = Random(105).nextBytes(32)
            val base28 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed28).publicKey)
            assertTrue(WholeRecordCoding.put(dht, ciphertext, base28, seed28, 1L, 2, 8))
            for (idx in 0..5) {
                dht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(base28, seed28, idx)))
            }
            val rec28 = checkNotNull(WholeRecordCoding.get(dht, base28, seed28, true, 1_000, maxMissingProbesBeforeHit = 7))
            assertArrayEquals(ciphertext, rec28.v)
            assertTrue(rec28.usedParity)
        }
    }

    @Test
    fun `skipBase never queries shard zero and recovers 2-of-3 and 3-of-5 from alias shards only`() = runBlocking {
        FakeDht().use { fakeDht ->
            fakeDht.start()
            val queriedTargets = java.util.Collections.synchronizedList(mutableListOf<String>())
            val trackingDht = object : org.pqchat.dht.dht.leaf.DhtClient by fakeDht {
                override suspend fun getMutable(
                    target: ByteArray,
                    salt: ByteArray?,
                    skipLocalStore: Boolean,
                    timeoutMs: Long,
                    probeAllReplicas: Boolean,
                    minSeq: Long
                ): DhtLeafNode.MutableItem? {
                    queriedTargets.add(CryptoUtils.toHex(target))
                    return fakeDht.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
                }
            }

            // 2/3 with shard 0 removed -> wave1 (1, 2) only = 2 GETs, never queries baseTarget.
            val seed23 = Random(201).nextBytes(32)
            val base23 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed23).publicKey)
            val base23Hex = CryptoUtils.toHex(base23)
            assertTrue(WholeRecordCoding.put(fakeDht, ciphertext, base23, seed23, 1L, 2, 3))
            fakeDht.storage.remove(base23Hex)
            queriedTargets.clear()
            val rec23 = checkNotNull(
                WholeRecordCoding.get(
                    dht = trackingDht,
                    baseTarget = base23,
                    baseSeed = seed23,
                    discoveryEnabled = true,
                    timeoutMs = 1_000L,
                    maxMissingProbesBeforeHit = 2,
                    skipBase = true
                )
            )
            assertArrayEquals(ciphertext, rec23.v)
            assertTrue(rec23.usedParity)
            assertFalse("skipBase must not query shard 0", queriedTargets.contains(base23Hex))
            assertEquals(2, queriedTargets.size)

            // 3/5 with shards 0 and 1 removed -> wave1 (1, 2) + remaining (3, 4) = 4 GETs, never queries baseTarget.
            val seed35 = Random(202).nextBytes(32)
            val base35 = Ed25519Engine.computeTarget(Ed25519Engine.generateKeyPairFromSeed(seed35).publicKey)
            val base35Hex = CryptoUtils.toHex(base35)
            assertTrue(WholeRecordCoding.put(fakeDht, ciphertext, base35, seed35, 1L, 3, 5))
            fakeDht.storage.remove(base35Hex)
            fakeDht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(base35, seed35, 1)))
            queriedTargets.clear()
            val rec35 = checkNotNull(
                WholeRecordCoding.get(
                    dht = trackingDht,
                    baseTarget = base35,
                    baseSeed = seed35,
                    discoveryEnabled = true,
                    timeoutMs = 1_000L,
                    maxMissingProbesBeforeHit = 2,
                    skipBase = true
                )
            )
            assertArrayEquals(ciphertext, rec35.v)
            assertTrue(rec35.usedParity)
            assertFalse("skipBase must not query shard 0", queriedTargets.contains(base35Hex))
            assertEquals(4, queriedTargets.size)
        }
    }

    @Test
    fun `shard cache assembles incrementally, suppresses completed seq, rotates on miss, and clears safely`() {
        val cache = WholeRecordShardCache()
        val writesSeq1 = WholeRecordCoding.encode(ciphertext, base, secret, 1L, 2, 3)
        val writesSeq2 = WholeRecordCoding.encode(Random(77).nextBytes(900), base, secret, 2L, 2, 3)
        try {
            cache.recordBaseMiss(base)
            // Peeking nextProbePlan repeatedly without recordShardMiss must not advance blindProbeCursor.
            val planPeek1 = cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, includeBlindDiscovery = true)
            val planPeek2 = cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, includeBlindDiscovery = true)
            assertEquals(listOf(1), planPeek1.indices)
            assertEquals(listOf(1), planPeek2.indices)
            assertFalse(planPeek1.isKnownCoded)

            cache.recordShardMiss(base, 1)
            assertEquals(listOf(2), cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, true).indices)
            // Unmatched shard miss does not skip ahead.
            cache.recordShardMiss(base, 1)
            assertEquals(listOf(2), cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, true).indices)

            // Rotate through 7 and wrap back to 1.
            for (idx in 2..7) {
                cache.recordShardMiss(base, idx)
            }
            assertEquals(listOf(1), cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, true).indices)

            // Incremental partial -> ready recovery without shard 0.
            val p1 = cache.ingestShard(base, secret, 1, writesSeq1[1].target, signed(writesSeq1[1]))
            assertTrue(p1 is WholeRecordShardCache.IngestResult.Partial)
            val knownPlan = cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, false)
            assertTrue(knownPlan.isKnownCoded)
            assertEquals(listOf(2), knownPlan.indices)
            assertEquals(3, cache.knownTotalShards(base))

            val ready = cache.ingestShard(base, secret, 2, writesSeq1[2].target, signed(writesSeq1[2]))
            assertTrue(ready is WholeRecordShardCache.IngestResult.Ready)
            assertArrayEquals(ciphertext, (ready as WholeRecordShardCache.IngestResult.Ready).item.v)
            assertTrue(ready.isCoded)
            assertTrue(ready.usedParity)

            // Completed seq=1 shard is suppressed; newer seq=2 shard is accepted.
            assertSame(
                WholeRecordShardCache.IngestResult.AlreadyCompleted,
                cache.ingestShard(base, secret, 1, writesSeq1[1].target, signed(writesSeq1[1]))
            )
            val seq2Partial = cache.ingestShard(base, secret, 1, writesSeq2[1].target, signed(writesSeq2[1]))
            assertTrue(seq2Partial is WholeRecordShardCache.IngestResult.Partial)

            cache.clearAll()
            assertNull(cache.knownTotalShards(base))
            assertTrue(cache.nextProbePlan(base, org.pqchat.dht.data.settings.AttachmentCoding.OFF, true).indices.isEmpty())
        } finally {
            (writesSeq1 + writesSeq2).forEach { it.close() }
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
