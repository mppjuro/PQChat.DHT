package org.pqchat.dht.traffic

import kotlinx.coroutines.async
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeContactDao
import org.pqchat.dht.test.BaseFakeMessageDao
import java.security.Security
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

class RepublishMaskingTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupCrypto() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private lateinit var fakeDht: FakeDht

    @Before
    fun setUp() {
        fakeDht = FakeDht().apply { enableTargetSampling = true }
        fakeDht.start()
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
    }

    @After
    fun tearDown() {
        fakeDht.stop()
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
    }

    private fun expectedPoissonDelayMs(rng: java.util.Random, lambda: Double): Long {
        val u = rng.nextDouble().coerceIn(1e-10, 1.0 - 1e-10)
        val deltaSeconds = -(1.0 / lambda) * ln(u)
        return (deltaSeconds * 1000.0).toLong().coerceAtLeast(1000L)
    }

    private fun createSignedForeignPacket(
        seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        payloadSeedByte: Byte = 0x5A
    ): BlindRepublishEntry {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { idx ->
            (payloadSeedByte.toInt() xor (idx and 0xFF)).toByte()
        }
        val signData = Bencode.encodeBep44SignData(payload, seq, null)
        val sig = Ed25519Engine.sign(kp.seed, signData)
        kp.seed.fill(0)
        return BlindRepublishEntry(
            target = target,
            publicKey = kp.publicKey,
            seq = seq,
            v = payload,
            sig = sig,
            salt = null,
            addedAt = 0L
        )
    }

    private fun computeOneSampleKsStatistic(sampleMs: DoubleArray, lambdaPerSecond: Double): Double {
        val n = sampleMs.size
        val sorted = sampleMs.sortedArray()
        var maxDiff = 0.0
        for (i in 0 until n) {
            val xSec = sorted[i] / 1000.0
            val theoreticalCdf = 1.0 - exp(-lambdaPerSecond * xSec)
            val empiricalPlus = (i + 1).toDouble() / n
            val empiricalMinus = i.toDouble() / n
            val diffPlus = abs(empiricalPlus - theoreticalCdf)
            val diffMinus = abs(theoreticalCdf - empiricalMinus)
            if (diffPlus > maxDiff) maxDiff = diffPlus
            if (diffMinus > maxDiff) maxDiff = diffMinus
        }
        return maxDiff
    }

    @Test
    fun testMixnetLiteEndToEnd_UnrelatedNodeCHarvestsDelaysAndRepublishesWithoutPayloadModification() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)

        // 1. Alice -> Bob secret session (completely unknown to relay Node C)
        val sharedChainKeyAB = CryptoUtils.secureRandomBytes(64)
        val slot = RatchetChain.deriveSlot(sharedChainKeyAB, 0)
        val secretText = "Mixnet-lite A->B confidential payload"
        val plaintext = BinaryFrameCodec.encodeTextMessage(
            seqNum = 0,
            ackNum = 0,
            timestampUTC = 1_700_000_000_000L,
            text = secretText
        )
        val originalFrame = BinaryFrameCodec.packAeadFrame(
            key = slot.msgKey,
            plaintext = plaintext,
            target = slot.target,
            direction = "A_TO_B"
        )
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, originalFrame.size)
        val originalSig = Ed25519Engine.sign(
            slot.edPrivateKeySeed,
            Bencode.encodeBep44SignData(originalFrame, DhtClient.DEFAULT_MUTABLE_SEQ, null)
        )

        assertTrue(
            "Alice must publish 900B AEAD record to FakeDht",
            fakeDht.putMutable(
                target = slot.target,
                v = originalFrame,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = slot.edPrivateKeySeed
            )
        )
        assertNotNull(fakeDht.getMutable(slot.target))

        // 2. Initialize unrelated Node C with empty DAOs (no contact A or B)
        val nodeCContacts = BaseFakeContactDao()
        val nodeCMessages = BaseFakeMessageDao()
        val nodeCChunks = BaseFakeChunkDao()
        val nodeCPool = BlindRepublishPool(maxCapacity = 50, ttlMs = BlindRepublishPool.DEFAULT_TTL_MS)
        val nodeCDecoys = DecoyTargetPool(maxCapacity = 50)
        val nodeCOutboundQueue = OutboundPoissonQueue()
        val nodeCAckQueue = PendingAckQueue()

        val nodeCRepo = ChatRepository(
            contactDao = nodeCContacts,
            messageDao = nodeCMessages,
            chunkDao = nodeCChunks,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = fakeDht,
            pendingAckQueue = nodeCAckQueue,
            decoyTargetPool = nodeCDecoys,
            blindRepublishPool = nodeCPool,
            outboundPoissonQueue = nodeCOutboundQueue
        )

        val lambda = 1.0 / 30.0
        val seed = 42L
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            lambda = lambda,
            pendingAckQueue = nodeCAckQueue,
            outboundPoissonQueue = nodeCOutboundQueue,
            decoyTargetPool = nodeCDecoys,
            blindRepublishPool = nodeCPool,
            isCrowdsourcedRepublishEnabled = true,
            random = java.util.Random(seed),
            dispatcher = testDispatcher,
            clock = { testScheduler.currentTime }
        )

        try {
            // 3. Node C polls DHT (decoy/sampling path) and receives the foreign blob
            nodeCRepo.pollConstantBatch(
                focusContactId = null,
                batchSize = 8,
                intraBatchJitterMinMs = 0L,
                intraBatchJitterMaxMs = 0L
            )

            assertTrue("Node C has no contacts", nodeCContacts.contacts.isEmpty())
            assertTrue("Node C cannot decrypt foreign message into Room", nodeCMessages.messages.isEmpty())
            assertEquals("Foreign packet must be cached in Node C BlindRepublishPool", 1, nodeCPool.size())

            val cached = nodeCPool.getEntry(slot.target)
            assertNotNull("Cached entry must exist under A->B target", cached)
            assertArrayEquals(slot.target, cached!!.target)
            assertArrayEquals(slot.edPublicKey, cached.publicKey)
            assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ, cached.seq)
            assertArrayEquals(originalFrame, cached.v)
            assertArrayEquals(originalSig, cached.sig)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, cached.v.size)

            // 4. Simulate DHT record eviction (2h TTL expiry) before Node C republishes
            val evictedCount = fakeDht.evictUnrefreshedRecords(
                olderThanMs = 0L,
                currentTimeMs = System.currentTimeMillis() + 1_000L
            )
            assertEquals("Eviction must remove unrefreshed record from FakeDht", 1, evictedCount)
            assertNull("Record must be absent from FakeDht after eviction", fakeDht.getMutable(slot.target))

            val putCallsBefore = fakeDht.putCalls.get()
            val expectedDelayMs = expectedPoissonDelayMs(java.util.Random(seed), lambda)
            assertTrue("Expected Poisson delay must exceed minimum floor", expectedDelayMs > 1000L)

            // 5. Schedule blind republish pass via RepublishWorker under virtual clock
            val republishJob = async {
                RepublishWorker.executeBlindRepublishPass(
                    dhtClient = fakeDht,
                    blindRepublishPool = nodeCPool,
                    trafficGenerator = generator,
                    isCrowdsourcedEnabled = true,
                    delayBeforeEmit = true,
                    currentTimeMs = testScheduler.currentTime
                )
            }

            // At t = 0: must NOT emit early
            runCurrent()
            assertTrue("Republish job must remain suspended at t=0", republishJob.isActive)
            assertEquals("No PUT may occur before Poisson delay elapses", putCallsBefore, fakeDht.putCalls.get())
            assertNull(fakeDht.getMutable(slot.target))
            assertTrue("Own outbound queue remains empty", nodeCOutboundQueue.isEmpty())
            assertEquals(1, nodeCPool.size(testScheduler.currentTime))

            // At t = expectedDelayMs - 1 ms: STILL must NOT emit
            advanceTimeBy(expectedDelayMs - 1L)
            runCurrent()
            assertTrue("Republish job must remain suspended 1ms before scheduled delay", republishJob.isActive)
            assertEquals("No PUT may occur at expectedDelayMs - 1", putCallsBefore, fakeDht.putCalls.get())
            assertNull(fakeDht.getMutable(slot.target))

            // At t = expectedDelayMs: exact emission occurs via RepublishWorker -> PoissonTrafficGenerator -> FakeDht
            advanceTimeBy(1L)
            runCurrent()
            assertFalse("Republish job must complete at exact Poisson delay", republishJob.isActive)
            assertTrue("executeBlindRepublishPass must report true", republishJob.await())
            assertEquals(expectedDelayMs, testScheduler.currentTime)
            assertEquals("Exactly one PUT must be emitted", putCallsBefore + 1, fakeDht.putCalls.get())
            assertEquals("Blind republish must substitute synthetic dummy", 0, fakeDht.coverTrafficCalls.get())

            val emittedEvent = generator.eventFlow.replayCache.lastOrNull()
            assertNotNull("CoverEvent must be emitted to eventFlow", emittedEvent)
            assertTrue(emittedEvent!!.isBlindRepublish)
            assertFalse(emittedEvent.isFirstSend)
            assertFalse(emittedEvent.isAck)
            assertTrue(emittedEvent.success)
            assertEquals(expectedDelayMs, emittedEvent.timestamp)
            assertEquals(expectedDelayMs / 1000.0, emittedEvent.intervalSeconds, 1e-6)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, emittedEvent.payloadSize)
            assertEquals(CryptoUtils.toHex(slot.target), emittedEvent.targetHex)

            // 6. Verify bit-for-bit cryptographic integrity & Bob decryption after Node C relay
            val republished = fakeDht.getMutable(slot.target)
            assertNotNull("Republished item must be restored in FakeDht", republished)
            assertArrayEquals("Payload bytes must be unmodified", originalFrame, republished!!.v)
            assertArrayEquals("Ed25519 public key must be unmodified", slot.edPublicKey, republished.k)
            assertArrayEquals("Ed25519 signature must be unmodified", originalSig, republished.sig)
            assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ, republished.seq)
            assertTrue(
                "BEP-44 Ed25519 signature must still verify",
                Ed25519Engine.verify(republished.k, Bencode.encodeBep44SignData(republished.v, republished.seq, republished.salt), republished.sig)
            )

            val decrypted = BinaryFrameCodec.unpackAeadFrame(slot.msgKey, republished.v, slot.target, "A_TO_B")
            assertEquals(BinaryFrameCodec.TYPE_TEXT_MESSAGE, decrypted.msgType)
            val textPayload = decrypted.payload as BinaryFrameCodec.DecodedPayload.TextMessage
            assertEquals(secretText, textPayload.text)
        } finally {
            generator.close()
            nodeCRepo.close()
        }
    }

    @Test
    fun testPoissonTrafficGeneratorStartLoop_ExactVirtualClockCadenceAndExponentialLaw() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)

        for ((lambda, seed) in listOf((1.0 / 20.0) to 1337L, (1.0 / 60.0) to 7331L)) {
            fakeDht.clear()
            val pool = BlindRepublishPool(maxCapacity = 16, ttlMs = BlindRepublishPool.DEFAULT_TTL_MS)
            val foreign = createSignedForeignPacket(payloadSeedByte = 0x33)
            assertTrue(pool.verifyAndAdd(foreign, now = testScheduler.currentTime))

            val expectedRng = java.util.Random(seed)
            val generator = PoissonTrafficGenerator(
                dhtLeafNode = fakeDht,
                lambda = lambda,
                pendingAckQueue = PendingAckQueue(),
                outboundPoissonQueue = OutboundPoissonQueue(),
                decoyTargetPool = DecoyTargetPool(),
                blindRepublishPool = pool,
                isCrowdsourcedRepublishEnabled = true,
                random = java.util.Random(seed),
                dispatcher = testDispatcher,
                clock = { testScheduler.currentTime }
            )

            try {
                generator.start()
                runCurrent()
                assertEquals("No PUT may fire before first Poisson interval", 0, fakeDht.putCalls.get())

                for (step in 1..5) {
                    val deltaMs = expectedPoissonDelayMs(expectedRng, lambda)
                    advanceTimeBy(deltaMs - 1L)
                    runCurrent()
                    assertEquals(
                        "Step $step (lambda=$lambda): PUT must not fire 1ms before scheduled delay",
                        step - 1,
                        fakeDht.putCalls.get()
                    )

                    advanceTimeBy(1L)
                    runCurrent()
                    assertEquals(
                        "Step $step (lambda=$lambda): PUT must fire at exact virtual clock tick",
                        step,
                        fakeDht.putCalls.get()
                    )

                    val lastEvent = generator.eventFlow.replayCache.last()
                    assertTrue(lastEvent.isBlindRepublish)
                    assertEquals(deltaMs / 1000.0, lastEvent.intervalSeconds, 1e-6)
                    assertEquals(testScheduler.currentTime, lastEvent.timestamp)
                }
            } finally {
                generator.close()
            }
        }

        // Statistical goodness-of-fit verification across N = 2000 samples for lambda = 1/45 s^-1
        val statLambda = 1.0 / 45.0
        val statGenerator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            lambda = statLambda,
            random = java.util.Random(9001L),
            dispatcher = testDispatcher,
            clock = { testScheduler.currentTime }
        )
        try {
            val n = 2000
            val samples = DoubleArray(n) { statGenerator.computeNextIntervalMs(statLambda).toDouble() }
            val meanMs = samples.average()
            val expectedMeanMs = 1000.0 / statLambda
            val varianceMs2 = samples.map { (it - meanMs) * (it - meanMs) }.average()
            val stddevMs = sqrt(varianceMs2)

            assertTrue(
                "Sample mean ($meanMs ms) must be within 5% of theoretical 1/lambda ($expectedMeanMs ms)",
                abs(meanMs - expectedMeanMs) / expectedMeanMs < 0.05
            )
            assertTrue(
                "Sample stddev ($stddevMs ms) must be within 8% of theoretical 1/lambda ($expectedMeanMs ms)",
                abs(stddevMs - expectedMeanMs) / expectedMeanMs < 0.08
            )
            val ksD = computeOneSampleKsStatistic(samples, statLambda)
            val ksCrit = 1.36 / sqrt(n.toDouble())
            assertTrue("One-sample KS D ($ksD) must be < $ksCrit at alpha=0.05", ksD < ksCrit)
        } finally {
            statGenerator.close()
        }
    }

    @Test
    fun testFastModeChangeReschedulesAlreadyWaitingPoissonTick() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)
        val pendingAcks = PendingAckQueue()
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            pendingAckQueue = pendingAcks,
            random = object : java.util.Random() {
                override fun nextDouble(): Double = 1e-10
            },
            dispatcher = testDispatcher,
            clock = { testScheduler.currentTime }
        )

        try {
            generator.start()
            runCurrent()
            assertEquals(0, fakeDht.putCalls.get())

            generator.isFastMode = true
            pendingAcks.enqueue(PendingAck("bob", "0", ByteArray(32) { 0x42 }, 0))
            runCurrent()
            advanceTimeBy(49L)
            runCurrent()
            assertEquals("The accelerated tick must still respect its 50 ms interval", 0, fakeDht.putCalls.get())

            advanceTimeBy(1L)
            runCurrent()
            assertTrue("The queued ACK must be emitted after the mode change", generator.eventFlow.replayCache.last().isAck)
            assertTrue(generator.eventFlow.replayCache.last().success)
            assertTrue(pendingAcks.isEmpty())
        } finally {
            generator.close()
        }
    }

    @Test
    fun testMixnetLiteTemporalOriginErasure_BurstArrivalDecoupledFromEmission() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)
        val pool = BlindRepublishPool(maxCapacity = 50, ttlMs = BlindRepublishPool.DEFAULT_TTL_MS)
        val expectedPackets = LinkedHashMap<String, BlindRepublishEntry>()

        // Simulate 12 foreign packets arriving in a tight 10 ms burst (0..110 ms)
        for (i in 0 until 12) {
            val entry = createSignedForeignPacket(seq = 1L, payloadSeedByte = (0x10 + i).toByte())
            val arrivalTimeMs = i * 10L
            assertTrue(pool.verifyAndAdd(entry.copy(addedAt = arrivalTimeMs), now = arrivalTimeMs))
            expectedPackets[CryptoUtils.toHex(entry.target)] = entry
        }
        assertEquals(12, pool.size(now = 110L))

        val lambda = 1.0 / 30.0
        val seed = 2026L
        val expectedRng = java.util.Random(seed)
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            lambda = lambda,
            pendingAckQueue = PendingAckQueue(),
            outboundPoissonQueue = OutboundPoissonQueue(),
            decoyTargetPool = DecoyTargetPool(),
            blindRepublishPool = pool,
            isCrowdsourcedRepublishEnabled = true,
            random = java.util.Random(seed),
            dispatcher = testDispatcher,
            clock = { testScheduler.currentTime }
        )

        val emissionTimestamps = mutableListOf<Long>()
        try {
            generator.start()
            runCurrent()

            repeat(20) {
                val nextDelay = expectedPoissonDelayMs(expectedRng, lambda)
                advanceTimeBy(nextDelay)
                runCurrent()
                val event = generator.eventFlow.replayCache.last()
                assertTrue("Every emission must be a blind republish", event.isBlindRepublish)
                assertTrue("Emission must succeed", event.success)
                emissionTimestamps.add(event.timestamp)
            }
        } finally {
            generator.close()
        }

        assertEquals(20, emissionTimestamps.size)
        assertTrue(
            "First emission (${emissionTimestamps.first()} ms) must be detached from 110ms burst arrival",
            emissionTimestamps.first() >= 1000L
        )

        val interEmissionGaps = DoubleArray(emissionTimestamps.size - 1) { idx ->
            (emissionTimestamps[idx + 1] - emissionTimestamps[idx]).toDouble()
        }
        val meanGap = interEmissionGaps.average()
        val stdGap = sqrt(interEmissionGaps.map { (it - meanGap) * (it - meanGap) }.average())
        val cv = stdGap / meanGap

        assertTrue("Mean inter-emission gap ($meanGap ms) must dwarf 10ms arrival spacing", meanGap > 10_000.0)
        assertTrue("Poisson inter-emission CV ($cv) must exhibit exponential variance (> 0.3)", cv > 0.3)

        // Verify stored records in FakeDht preserve exact cryptographic bytes and expose no addedAt timestamp
        assertTrue("Multiple distinct foreign targets must be republished", fakeDht.storage.size >= 5)
        for ((targetHex, stored) in fakeDht.storage) {
            val original = expectedPackets[targetHex]
            assertNotNull("Stored target $targetHex must belong to original foreign packets", original)
            assertArrayEquals(original!!.v, stored.item.v)
            assertArrayEquals(original.publicKey, stored.item.k)
            assertArrayEquals(original.sig, stored.item.sig)
            assertEquals(original.seq, stored.item.seq)
        }
    }

    @Test
    fun testQueuePriorityTamperRejectionAndVirtualClockTtlEviction() = runTest {
        val testDispatcher = StandardTestDispatcher(testScheduler)
        val ttlMs = 60_000L
        val pool = BlindRepublishPool(maxCapacity = 10, ttlMs = ttlMs)
        val outboundQueue = OutboundPoissonQueue()
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            lambda = 1.0 / 15.0,
            pendingAckQueue = PendingAckQueue(),
            outboundPoissonQueue = outboundQueue,
            decoyTargetPool = DecoyTargetPool(),
            blindRepublishPool = pool,
            isCrowdsourcedRepublishEnabled = true,
            random = java.util.Random(77L),
            dispatcher = testDispatcher,
            clock = { testScheduler.currentTime }
        )

        try {
            val validForeign = createSignedForeignPacket(payloadSeedByte = 0x7E)

            // 1. Tampered payload or signature must be rejected before entering pool
            val tamperedPayload = validForeign.v.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
            assertFalse(
                "Tampered foreign payload must be rejected by BlindRepublishPool",
                pool.verifyAndAdd(
                    validForeign.target,
                    validForeign.publicKey,
                    validForeign.seq,
                    tamperedPayload,
                    validForeign.sig,
                    now = testScheduler.currentTime
                )
            )
            val tamperedSig = validForeign.sig.copyOf().also { it[10] = (it[10].toInt() xor 0xFF).toByte() }
            assertFalse(
                "Tampered foreign signature must be rejected by BlindRepublishPool",
                pool.verifyAndAdd(
                    validForeign.target,
                    validForeign.publicKey,
                    validForeign.seq,
                    validForeign.v,
                    tamperedSig,
                    now = testScheduler.currentTime
                )
            )
            assertEquals(0, pool.size(testScheduler.currentTime))

            // 2. Cache authentic foreign packet alongside 1 own frame in OutboundPoissonQueue
            assertTrue(pool.verifyAndAdd(validForeign, now = testScheduler.currentTime))
            val ownTarget = CryptoUtils.secureRandomBytes(20)
            outboundQueue.enqueue(
                OutboundPoissonFrame(
                    target = ownTarget,
                    payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x11 },
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = CryptoUtils.secureRandomBytes(32),
                    seqNum = 1,
                    messageId = 9001L,
                    contactId = "own_peer",
                    packetClass = PacketClass.DIRECT_MESSAGE
                )
            )
            assertEquals(1, outboundQueue.size)
            assertEquals(1, pool.size(testScheduler.currentTime))

            // Tick 1: own OutboundPoissonQueue frame takes strict priority over BlindRepublishPool
            val tick1 = generator.processCoverTrafficTick(delayMs = 1000L)
            assertTrue(tick1.isFirstSend)
            assertFalse(tick1.isBlindRepublish)
            assertEquals(0, outboundQueue.size)
            assertEquals(1, pool.size(testScheduler.currentTime))
            assertNull("Foreign target must not be emitted while own queue had priority", fakeDht.getMutable(validForeign.target))

            // Tick 2: BlindRepublishPool entry is emitted when own & ACK queues are empty
            val tick2 = generator.processCoverTrafficTick(delayMs = 1000L)
            assertTrue(tick2.isBlindRepublish)
            assertFalse(tick2.isFirstSend)
            assertNotNull(fakeDht.getMutable(validForeign.target))

            // 3. Advance virtual clock past pool TTL -> entry expires and falls back to synthetic dummy cover
            advanceTimeBy(ttlMs + 1L)
            assertEquals("Pool entry must expire once virtual clock exceeds TTL", 0, pool.size(testScheduler.currentTime))

            val passAfterExpiry = RepublishWorker.executeBlindRepublishPass(
                dhtClient = fakeDht,
                blindRepublishPool = pool,
                trafficGenerator = generator,
                isCrowdsourcedEnabled = true,
                delayBeforeEmit = false,
                currentTimeMs = testScheduler.currentTime
            )
            assertFalse("Expired pool must not execute blind republish", passAfterExpiry)

            val dummyTick = generator.processCoverTrafficTick(delayMs = 1000L)
            assertFalse("Fallback tick after TTL expiry must not be blind republish", dummyTick.isBlindRepublish)
            assertFalse(dummyTick.isFirstSend)
            assertFalse(dummyTick.isAck)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, dummyTick.payloadSize)
            assertEquals(1, fakeDht.coverTrafficCalls.get())
        } finally {
            generator.close()
        }
    }
}
