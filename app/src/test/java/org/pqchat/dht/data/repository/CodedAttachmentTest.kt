package org.pqchat.dht.data.repository

import android.app.Application
import androidx.room.Room
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.AttachmentBudgetReservation
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.Libp2pKademliaTransport
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class CodedAttachmentTest {
    private lateinit var aliceDb: AppDatabase
    private lateinit var bobDb: AppDatabase
    private lateinit var dht: FakeDht
    private lateinit var alice: ChatRepository
    private lateinit var bob: ChatRepository

    @Before
    fun setup() {
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 17).toByte() }, "AES"))
        val context = RuntimeEnvironment.getApplication()
        aliceDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        bobDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        dht = FakeDht(minDelayMs = 0L, maxDelayMs = 0L).apply { start() }
        alice = ChatRepository(aliceDb, dht).apply { enableDecoyGets = false }
        bob = ChatRepository(bobDb, dht).apply { enableDecoyGets = false }
    }

    @After
    fun cleanup() = runBlocking {
        alice.closeAndJoin()
        bob.closeAndJoin()
        aliceDb.close()
        bobDb.close()
        dht.close()
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun receivesAnAttachmentAfterTwoFirstStripeShardTargetsDisappear() = runBlocking {
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val senderSlot = RatchetChain.deriveSlot(aToB, 0)
        alice.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))
        val payload = kotlin.random.Random(214).nextBytes(3_200)
        ChunkingEngine.PNG_MAGIC.copyInto(payload)
        val plan = AttachmentCodingPlan.create(payload.size, 3, 5)!!
        assertTrue(alice.sendImagePayload("bob", payload, AttachmentCoding.THREE_OF_FIVE))
        withTimeout(10_000) {
            while (dht.storage.size < plan.initialRecords) delay(10)
        }
        assertEquals(plan.initialRecords, dht.storage.size)
        assertTrue(dht.storage.values.all { it.item.v.size == 900 })
        val firstStripeTargets = (0 until plan.totalShards).map { index ->
            ChunkingEngine.deriveCodedTarget(senderSlot.edPrivateKeySeed, senderSlot.target, index)
        }
        assertEquals(plan.totalShards, firstStripeTargets.map { (it[0].toInt() and 0xFF) ushr 5 }.toSet().size)
        dht.storage.remove(CryptoUtils.toHex(firstStripeTargets[0]))
        dht.storage.remove(CryptoUtils.toHex(firstStripeTargets[1]))
        repeat(3) { bob.pollContactIncoming("alice") }
        val received = bobDb.messageDao().getMessagesForContactFlow("alice").first().single()
        assertArrayEquals(payload, received.rawImageBytes)
        assertEquals(1, bob.getContact("alice")!!.counterIn)
        assertEquals(1, alice.getContact("bob")!!.counterOut)
        assertEquals(plan.budgetedRecords, aliceDb.attachmentBudgetDao().getReservedRecords("bob", true, System.currentTimeMillis()))
        senderSlot.msgKey.fill(0)
        senderSlot.edPrivateKeySeed.fill(0)
        senderSlot.nextChainKey.fill(0)
    }

    @Test
    fun refusesOversizedOrOverBudgetAttachmentsBeforeMovingTheRatchet() = runBlocking {
        alice.addContact(ContactEntity("bob", "Bob", CryptoUtils.secureRandomBytes(64), CryptoUtils.secureRandomBytes(64), 0, 0))
        assertNull(AttachmentCodingPlan.create(Int.MAX_VALUE, 3, 5))
        assertFalse(alice.sendImagePayload("bob", ByteArray(100_000), AttachmentCoding.THREE_OF_FIVE))
        val now = System.currentTimeMillis()
        aliceDb.attachmentBudgetDao().insert(AttachmentBudgetReservation(
            id = "test-budget", contactId = "bob", outgoing = true,
            records = AttachmentCodingPlan.MAX_RECORDS_PER_RECIPIENT,
            expiresAt = now + AttachmentCodingPlan.BUDGET_WINDOW_MS
        ))
        assertFalse(alice.sendImagePayload("bob", byteArrayOf(1, 2, 3), AttachmentCoding.THREE_OF_FIVE))
        assertEquals(0, alice.getContact("bob")!!.counterOut)
        assertTrue(aliceDb.messageDao().getMessagesForContactFlow("bob").first().isEmpty())
        assertTrue(dht.storage.isEmpty())
    }

    @Test
    fun supportsSliderCodingPresetsAndStoredValueRoundTrips() = runBlocking {
        assertEquals("Off (1:1)", AttachmentCoding.OFF.label)
        assertEquals(AttachmentCoding.OFF, AttachmentCoding.fromStoredValue(null))
        assertEquals(AttachmentCoding.OFF, AttachmentCoding.fromStoredValue("OFF"))
        assertEquals(AttachmentCoding.THREE_OF_FIVE, AttachmentCoding.fromStoredValue("THREE_OF_FIVE"))
        assertEquals(AttachmentCoding(5, 8), AttachmentCoding.fromStoredValue("5:8"))
        assertEquals(AttachmentCoding.OFF, AttachmentCoding.fromStoredValue("8:8"))

        for (coding in listOf(AttachmentCoding(4, 6), AttachmentCoding(5, 8), AttachmentCoding(7, 8))) {
            assertEquals("${coding.dataShards} of ${coding.totalShards}", coding.label)
            val plan = checkNotNull(AttachmentCodingPlan.create(4_000, coding.dataShards, coding.totalShards))
            assertTrue(plan.budgetedRecords <= AttachmentCodingPlan.MAX_RECORDS_PER_ATTACHMENT)
        }
    }

    @Test
    fun oneLargeAttachmentWaitsForPoissonTicksAfterRestartWhileTextSendsNormally() = runBlocking {
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        alice.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        val image = kotlin.random.Random(91).nextBytes(ChunkingEngine.CHUNK_SIZE * 4 + 1)
        assertTrue(alice.sendImagePayload("bob", image, AttachmentCoding.OFF, requirePoisson = true))
        alice.closeAndJoin()
        alice = ChatRepository(aliceDb, dht).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0
        }

        assertFalse(alice.isStrictPoissonShaping())
        alice.publishPendingDhtWrites()
        assertEquals(5, alice.outboundPoissonQueue.size)
        assertEquals(0, alice.flushOutboundPoissonQueue())
        assertTrue(dht.storage.isEmpty())

        assertTrue(alice.sendTextMessage("bob", "After the image"))
        assertEquals(1, dht.storage.size)
        PoissonTrafficGenerator(
            dhtLeafNode = dht,
            outboundPoissonQueue = alice.outboundPoissonQueue,
            strictShapingEnabled = alice::isStrictPoissonShaping,
            researchTelemetryProvider = { null }
        ).use { generator ->
            generator.isFastMode = true
            assertTrue(generator.processCoverTrafficTick().isFirstSend)
        }
        assertEquals(4, alice.outboundPoissonQueue.size)
        assertEquals(2, dht.storage.size)
        assertTrue(dht.storage.values.all { it.item.v.size == 900 })
    }

    @Test
    fun roomDbBackedMediaUsesDirectLibp2pFirstAndFallsBackToChunkedDhtOutbox() = runBlocking {
        val savedLoopback = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = false
        val aliceLib = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false, connectTimeoutMs = 400, readTimeoutMs = 400).apply {
            allowClearnetDirectStream = true
            start()
        }
        val bobLib = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false, connectTimeoutMs = 400, readTimeoutMs = 400).apply {
            allowClearnetDirectStream = true
            start()
        }
        aliceLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(bobLib.myNodeId, "127.0.0.1", bobLib.localPort))
        bobLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(aliceLib.myNodeId, "127.0.0.1", aliceLib.localPort))

        val aliceDual = DualStackDhtClient(primaryDht = dht, secondaryLibp2p = aliceLib, initialMode = TransportMode.PRIORITY_ROUTED)
        val bobDual = DualStackDhtClient(primaryDht = dht, secondaryLibp2p = bobLib, initialMode = TransportMode.PRIORITY_ROUTED)
        val aliceDualRepo = ChatRepository(aliceDb, aliceDual).apply {
            enableDecoyGets = false; delayedPutMaxMs = 0L; decoyPutSlotsCount = 0
        }
        val bobDualRepo = ChatRepository(bobDb, bobDual).apply {
            enableDecoyGets = false; delayedPutMaxMs = 0L; decoyPutSlotsCount = 0
        }

        try {
            val aToB = CryptoUtils.secureRandomBytes(64)
            val bToA = CryptoUtils.secureRandomBytes(64)
            aliceDualRepo.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0, isInitiator = true))
            bobDualRepo.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))

            // 1. Direct libp2p primary: zero DHT writes, zero DhtOutboxRecord chunk rows
            val directPayload = kotlin.random.Random(901).nextBytes(10_240)
            ChunkingEngine.PNG_MAGIC.copyInto(directPayload)
            assertTrue(aliceDualRepo.sendImagePayload("bob", directPayload, AttachmentCoding.OFF))
            val directRes = aliceDual.lastSendResult.value
            assertNotNull(directRes)
            assertTrue(directRes!!.usedDirectLibp2p)
            assertFalse(directRes.usedFallback)
            assertTrue(dht.storage.isEmpty())
            assertTrue(aliceDb.dhtOutboxDao().getDue(Long.MAX_VALUE, 100).isEmpty())

            assertTrue(bobDualRepo.pollContactIncoming("alice"))
            val bobMsgsAfterDirect = bobDb.messageDao().getMessagesForContactFlow("alice").first()
            assertEquals(1, bobMsgsAfterDirect.size)
            assertArrayEquals(directPayload, bobMsgsAfterDirect[0].rawImageBytes)

            // 2. Unregister direct peer -> fallback to ChunkingEngine + DhtOutboxDao + FakeDht (strict 900B chunks)
            aliceLib.unregisterDirectPeer(bobLib.myNodeId)
            val fallbackPayload = kotlin.random.Random(902).nextBytes(ChunkingEngine.CHUNK_SIZE * 3 + 42)
            ChunkingEngine.PNG_MAGIC.copyInto(fallbackPayload)
            assertTrue(aliceDualRepo.sendImagePayload("bob", fallbackPayload, AttachmentCoding.OFF))
            withTimeout(10_000) {
                while (dht.storage.size < 4) delay(10)
            }
            assertTrue(dht.storage.size >= 4)
            assertTrue(dht.storage.values.all { it.item.v.size == 900 })

            assertTrue(bobDualRepo.pollContactIncoming("alice"))
            val bobMsgsAfterFallback = bobDb.messageDao().getMessagesForContactFlow("alice").first()
            assertEquals(2, bobMsgsAfterFallback.size)
            assertTrue(bobMsgsAfterFallback.any { it.rawImageBytes?.contentEquals(fallbackPayload) == true })
        } finally {
            aliceDualRepo.closeAndJoin()
            bobDualRepo.closeAndJoin()
            aliceDual.stop()
            bobDual.stop()
            DhtLeafNode.isTestLoopbackMode = savedLoopback
        }
    }
}
