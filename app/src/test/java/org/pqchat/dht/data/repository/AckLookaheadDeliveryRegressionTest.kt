package org.pqchat.dht.data.repository

import android.app.Application
import android.content.Context
import androidx.room.Room
import java.nio.file.Files
import java.util.UUID
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.research.NoOpResearchSync
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.traffic.PollingWorker
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Regression and property-based tests proving that out-of-order lookahead reception never causes
 * false `DELIVERED` confirmations or premature tombstoning of unreceived earlier messages.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class AckLookaheadDeliveryRegressionTest {
    private lateinit var context: Context
    private lateinit var dht: FakeDht
    private lateinit var aliceDbName: String
    private lateinit var bobDbName: String
    private lateinit var aliceDb: AppDatabase
    private lateinit var bobDb: AppDatabase
    private lateinit var aliceRepo: ChatRepository
    private lateinit var bobRepo: ChatRepository

    private val testKey = SecretKeySpec(ByteArray(32) { (it * 7 + 19).toByte() }, "AES")

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        KeystoreCrypto.setTestSecretKey(testKey)
        PollingWorker.clearRepublishTasks()
        dht = FakeDht(minDelayMs = 0, maxDelayMs = 0).also { it.start() }
        aliceDbName = "ack-alice-${UUID.randomUUID()}.db"
        bobDbName = "ack-bob-${UUID.randomUUID()}.db"
        aliceDb = openDatabase(aliceDbName)
        bobDb = openDatabase(bobDbName)
        aliceRepo = buildRepository(aliceDb)
        bobRepo = buildRepository(bobDb)
    }

    @After
    fun tearDown() = runBlocking {
        aliceRepo.closeAndJoin()
        bobRepo.closeAndJoin()
        aliceDb.close()
        bobDb.close()
        context.deleteDatabase(aliceDbName)
        context.deleteDatabase(bobDbName)
        dht.close()
        PollingWorker.clearRepublishTasks()
        KeystoreCrypto.resetForTesting()
    }

    private fun openDatabase(name: String): AppDatabase =
        Room.databaseBuilder(context, AppDatabase::class.java, name)
            .allowMainThreadQueries()
            .build()

    private fun buildRepository(db: AppDatabase): ChatRepository = ChatRepository(
        contactDao = db.contactDao(),
        messageDao = db.messageDao(),
        chunkDao = db.chunkDao(),
        pendingRekeyOfferDao = db.pendingRekeyOfferDao(),
        skippedKeyDao = db.skippedKeyDao(),
        dhtLeafNode = dht,
        database = db
    ).also { it.isFastTestMode = true }

    private suspend fun seedContactPair(
        startCounterA2B: Int = 0,
        startCounterB2A: Int = 0,
        rekeyEpoch: Long = 0L
    ): Pair<ByteArray, ByteArray> {
        val aToB = Random(101 + startCounterA2B).nextBytes(64)
        val bToA = Random(202 + startCounterB2A).nextBytes(64)
        aliceRepo.addContact(
            ContactEntity(
                id = "bob",
                name = "Bob",
                chainKeyOut = aToB,
                chainKeyIn = bToA,
                counterOut = startCounterA2B,
                counterIn = startCounterB2A,
                rekeyEpoch = rekeyEpoch,
                receivedBitmapBase = startCounterB2A,
                isInitiator = true,
                isVerified = true
            )
        )
        bobRepo.addContact(
            ContactEntity(
                id = "alice",
                name = "Alice",
                chainKeyOut = bToA,
                chainKeyIn = aToB,
                counterOut = startCounterB2A,
                counterIn = startCounterA2B,
                rekeyEpoch = rekeyEpoch,
                receivedBitmapBase = startCounterA2B,
                isInitiator = false,
                isVerified = true
            )
        )
        return aToB to bToA
    }

    private fun outboxCount(db: AppDatabase, messageId: Long): Int =
        db.openHelper.readableDatabase.query(
            "SELECT COUNT(*) FROM dht_outbox WHERE messageId = ?",
            arrayOf(messageId.toString())
        ).use { cursor -> if (cursor.moveToFirst()) cursor.getInt(0) else 0 }

    private suspend fun getMessageBySeq(db: AppDatabase, contactId: String, seq: Int, outgoing: Boolean) =
        db.messageDao().getMessagesForContactFlow(contactId).first()
            .firstOrNull { it.isOutgoing == outgoing && it.seqNum == seq }

    @Test
    fun `unreceived message 0 remains pending and untombstoned after lookahead message 1 and reply`() = runBlocking {
        seedContactPair()

        assertTrue(aliceRepo.sendTextMessage("bob", "Message zero"))
        val msg0 = getMessageBySeq(aliceDb, "bob", 0, outgoing = true)!!
        val slot0Hex = CryptoUtils.toHex(msg0.slotTarget!!)
        val savedSlot0Entry = dht.storage.remove(slot0Hex)
        assertNotNull("Message 0 must have been written to DHT before simulated drop", savedSlot0Entry)

        assertTrue(aliceRepo.sendTextMessage("bob", "Message one"))
        val msg1 = getMessageBySeq(aliceDb, "bob", 1, outgoing = true)!!

        // Bob polls lookahead and receives only message 1; slot 0 stays missing.
        bobRepo.checkLookaheadWindow("alice")
        assertNull(getMessageBySeq(bobDb, "alice", 0, outgoing = false))
        assertEquals("Message one", getMessageBySeq(bobDb, "alice", 1, outgoing = false)?.rawTextContent)
        assertEquals(0, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertEquals(2, bobRepo.getContact("alice")!!.counterIn)

        // Bob replies; piggybacked ackNum must be 0 (contiguous receivedBitmapBase), not 2.
        assertTrue(bobRepo.sendTextMessage("alice", "Reply after lookahead"))
        val bobReply = getMessageBySeq(bobDb, "alice", 0, outgoing = true)!!
        assertEquals(0, bobReply.ackNum)

        // Alice polls Bob's reply and Cover ACKs.
        aliceRepo.pollContactIncoming("bob")
        aliceRepo.checkPendingAcks("bob")

        val msg0AfterReply = getMessageBySeq(aliceDb, "bob", 0, outgoing = true)!!
        val msg1AfterAck = getMessageBySeq(aliceDb, "bob", 1, outgoing = true)!!
        assertEquals(
            "Unreceived first text must remain pending (not falsely DELIVERED)",
            "PENDING_DELIVERY",
            msg0AfterReply.status
        )
        assertEquals("Message 1 must be confirmed via its Cover ACK / PQSA", "DELIVERED", msg1AfterAck.status)
        assertTrue(
            "Outbox records for unreceived message 0 must remain intact",
            outboxCount(aliceDb, msg0.id) > 0
        )
        assertNull("Slot 0 must NOT be tombstoned before Bob receives message 0", dht.storage[slot0Hex])

        // Republish message 0 and let Bob recover it via skipped key.
        dht.storage[slot0Hex] = savedSlot0Entry!!
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals("Message zero", getMessageBySeq(bobDb, "alice", 0, outgoing = false)?.rawTextContent)
        assertEquals(2, bobRepo.getContact("alice")!!.receivedBitmapBase)

        // Bob sends a new reply (now carrying ackNum = 2) and Alice confirms message 0.
        assertTrue(bobRepo.sendTextMessage("alice", "Reply after gap fill"))
        aliceRepo.pollContactIncoming("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertTrue(outboxCount(aliceDb, msg0.id) == 0)
    }

    @Test
    fun `multiple gaps use selective PQSA and advance cumulative ack only as gaps fill`() = runBlocking {
        seedContactPair()

        repeat(4) { i -> assertTrue(aliceRepo.sendTextMessage("bob", "msg-$i")) }
        val sent = (0..3).map { getMessageBySeq(aliceDb, "bob", it, outgoing = true)!! }
        val saved0 = dht.storage.remove(CryptoUtils.toHex(sent[0].slotTarget!!))!!
        val saved2 = dht.storage.remove(CryptoUtils.toHex(sent[2].slotTarget!!))!!

        bobRepo.checkLookaheadWindow("alice")
        assertEquals(0, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertNotNull(getMessageBySeq(bobDb, "alice", 1, outgoing = false))
        assertNotNull(getMessageBySeq(bobDb, "alice", 3, outgoing = false))
        assertNull(getMessageBySeq(bobDb, "alice", 0, outgoing = false))
        assertNull(getMessageBySeq(bobDb, "alice", 2, outgoing = false))

        // Reply carries ackNum = 0; neither 0 nor 2 may be marked delivered.
        assertTrue(bobRepo.sendTextMessage("alice", "reply-0"))
        aliceRepo.pollContactIncoming("bob")
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 2, outgoing = true)?.status)

        // Verify PQSA on slot 3's Cover ACK marks 1 and 3 delivered without touching 0 or 2.
        val ack3Item = dht.getMutable(sent[3].ackTarget!!, skipLocalStore = true)!!
        val parsed3 = CoverAckProtocol.parseAckPayload(
            ratchetKey = sent[3].ackRatchetKey!!.raw,
            frame = ack3Item.v,
            expectedMessageId = "3",
            expectedSeqNum = 3
        )!!
        assertTrue(parsed3.hasSelectiveAck)
        assertTrue(parsed3.isSeqDelivered(1))
        assertTrue(parsed3.isSeqDelivered(3))
        assertFalse(parsed3.isSeqDelivered(0))
        assertFalse(parsed3.isSeqDelivered(2))

        aliceRepo.checkPendingAcks("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 1, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 3, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 2, outgoing = true)?.status)

        // Fill slot 0 -> contiguous frontier advances to 2 (msg 2 still missing).
        dht.storage[CryptoUtils.toHex(sent[0].slotTarget!!)] = saved0
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals(2, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertTrue(bobRepo.sendTextMessage("alice", "reply-2"))
        aliceRepo.pollContactIncoming("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 2, outgoing = true)?.status)

        // Fill slot 2 -> contiguous frontier advances to 4.
        dht.storage[CryptoUtils.toHex(sent[2].slotTarget!!)] = saved2
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals(4, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertTrue(bobRepo.sendTextMessage("alice", "reply-4"))
        aliceRepo.pollContactIncoming("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 2, outgoing = true)?.status)
    }

    @Test
    fun `rekey response across gap reports contiguous windowBase and preserves skipped message`() = runBlocking {
        seedContactPair(startCounterA2B = 49, startCounterB2A = 0, rekeyEpoch = 0L)

        // Alice sends msg 49, drop it from DHT so Bob skips it when receiving Rekey Offer at slot 50.
        assertTrue(aliceRepo.sendTextMessage("bob", "Message 49 before rekey"))
        val msg49 = getMessageBySeq(aliceDb, "bob", 49, outgoing = true)!!
        val slot49Hex = CryptoUtils.toHex(msg49.slotTarget!!)
        val saved49 = dht.storage.remove(slot49Hex)!!

        // Message 50 triggers Rekey Offer (0x03) at slot 50 and queues message 50.
        aliceRepo.sendTextMessage("bob", "Message 50 queued during rekey")
        val offerSlot = RatchetChain.deriveSlot(
            RatchetChain.deriveSlot(Random(101 + 49).nextBytes(64), 49).nextChainKey,
            50
        )
        assertNotNull("Rekey offer must be published at slot 50", dht.storage[CryptoUtils.toHex(offerSlot.target)])

        // Capture Bob's Rekey Response frame (0x04) sent on Bob->Alice slot 0.
        val bobOutSlot0 = RatchetChain.deriveSlot(Random(202).nextBytes(64), 0)
        bobRepo.checkLookaheadWindow("alice")

        val respItem = dht.storage[CryptoUtils.toHex(bobOutSlot0.target)]!!.item
        val respFrame = BinaryFrameCodec.unpackAeadFrame(
            key = bobOutSlot0.msgKey,
            frame = respItem.v,
            target = bobOutSlot0.target,
            direction = "BobToAlice"
        )
        assertEquals(BinaryFrameCodec.TYPE_REKEY_RESPONSE, respFrame.msgType)
        assertEquals("Rekey response ackNum must be 49 (contiguous windowBase), not 50", 49, respFrame.ackNum)
        assertEquals(1L, bobRepo.getContact("alice")!!.rekeyEpoch)

        // Alice consumes Rekey Response -> msg 49 must remain pending and untombstoned.
        aliceRepo.pollContactIncoming("bob")
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 49, outgoing = true)?.status)
        assertNull(dht.storage[slot49Hex])

        // Republish msg 49 -> Bob recovers it via skipped key after rekey.
        dht.storage[slot49Hex] = saved49
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals("Message 49 before rekey", getMessageBySeq(bobDb, "alice", 49, outgoing = false)?.rawTextContent)
    }

    @Test
    fun `gap state and unconfirmed outbox survive full database reopen`() = runBlocking {
        seedContactPair()
        assertTrue(aliceRepo.sendTextMessage("bob", "Durable zero"))
        val msg0 = getMessageBySeq(aliceDb, "bob", 0, outgoing = true)!!
        val slot0Hex = CryptoUtils.toHex(msg0.slotTarget!!)
        val saved0 = dht.storage.remove(slot0Hex)!!
        assertTrue(aliceRepo.sendTextMessage("bob", "Durable one"))

        bobRepo.checkLookaheadWindow("alice")
        assertTrue(bobRepo.sendTextMessage("alice", "Reply before restart"))
        aliceRepo.pollContactIncoming("bob")

        // Simulate full process restart for both peers.
        aliceRepo.closeAndJoin()
        bobRepo.closeAndJoin()
        aliceDb.close()
        bobDb.close()
        aliceDb = openDatabase(aliceDbName)
        bobDb = openDatabase(bobDbName)
        aliceRepo = buildRepository(aliceDb)
        bobRepo = buildRepository(bobDb)

        assertEquals(0, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertEquals(1, bobDb.skippedKeyDao().countSkippedKeys("alice"))
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertTrue(outboxCount(aliceDb, msg0.id) > 0)

        dht.storage[slot0Hex] = saved0
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals("Durable zero", getMessageBySeq(bobDb, "alice", 0, outgoing = false)?.rawTextContent)
    }

    @Test
    fun `stale duplicate piggybacked acks are idempotent and never downgrade delivered state`() = runBlocking {
        seedContactPair()
        assertTrue(aliceRepo.sendTextMessage("bob", "First"))
        assertTrue(aliceRepo.sendTextMessage("bob", "Second"))
        bobRepo.pollContactIncoming("alice")

        aliceRepo.processPiggybackedAck("bob", 2)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 1, outgoing = true)?.status)

        // Replaying older ackNum = 0 or 1 must not downgrade delivered messages.
        aliceRepo.processPiggybackedAck("bob", 0)
        aliceRepo.processPiggybackedAck("bob", 1)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 0, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 1, outgoing = true)?.status)
    }

    @Test
    fun `16-bit ackNum wrap-around across 65535 handles contiguous ACKs and gaps safely`() = runBlocking {
        seedContactPair(startCounterA2B = 65534, startCounterB2A = 10, rekeyEpoch = 1L)

        // Send 65534..65537 (spans 16-bit wrap 65535 -> 0 -> 1).
        for (seq in 65534..65537) {
            assertTrue(aliceRepo.sendTextMessage("bob", "wrap-$seq"))
        }
        val m65534 = getMessageBySeq(aliceDb, "bob", 65534, outgoing = true)!!
        val m65535 = getMessageBySeq(aliceDb, "bob", 65535, outgoing = true)!!
        val m65536 = getMessageBySeq(aliceDb, "bob", 65536, outgoing = true)!!
        val m65537 = getMessageBySeq(aliceDb, "bob", 65537, outgoing = true)!!

        // Drop 65535 while Bob receives 65534, 65536, and 65537.
        val saved65535 = dht.storage.remove(CryptoUtils.toHex(m65535.slotTarget!!))!!
        bobRepo.pollContactIncoming("alice")
        bobRepo.checkLookaheadWindow("alice")

        assertEquals(65535, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertTrue(bobRepo.sendTextMessage("alice", "Wrap gap reply"))
        val wrapReply = getMessageBySeq(bobDb, "alice", 10, outgoing = true)!!
        assertEquals(65535, wrapReply.ackNum)

        // Pure cumulative piggybacked ackNum=65535 must confirm only 65534, keeping 65535..65537 pending.
        aliceRepo.processPiggybackedAck("bob", wrapReply.ackNum)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 65534, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 65535, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 65536, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 65537, outgoing = true)?.status)

        // Polling incoming also processes Bob's Cover ACK / PQSA for 65536 and 65537 while keeping 65535 pending.
        aliceRepo.pollContactIncoming("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 65534, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, "bob", 65535, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 65536, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", 65537, outgoing = true)?.status)

        // Restore 65535; Bob recovers it and wire wrap ackNum=2 (65538 mod 65536) confirms 65535.
        dht.storage[CryptoUtils.toHex(m65535.slotTarget)] = saved65535
        assertTrue(bobRepo.pollContactIncoming("alice"))
        assertEquals(65538, bobRepo.getContact("alice")!!.receivedBitmapBase)
        assertTrue(bobRepo.sendTextMessage("alice", "Wrap complete reply"))
        val completeReply = getMessageBySeq(bobDb, "alice", 11, outgoing = true)!!
        assertEquals(65538, completeReply.ackNum)
        assertEquals(2, completeReply.ackNum and 0xFFFF) // 16-bit wire header wraps to 2

        aliceRepo.pollContactIncoming("bob")
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", m65534.seqNum, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", m65535.seqNum, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", m65536.seqNum, outgoing = true)?.status)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, "bob", m65537.seqNum, outgoing = true)?.status)

        // Explicitly verify wire ackNum=0 resolves to 65536 (confirming 65535, keeping 65536..65537 pending).
        val wrapZeroContact = "wrap-zero-peer"
        val keyMat = Random(777).nextBytes(64)
        aliceRepo.addContact(
            ContactEntity(
                id = wrapZeroContact,
                name = "Wrap Zero",
                chainKeyOut = keyMat,
                chainKeyIn = keyMat,
                counterOut = 65538,
                counterIn = 0,
                receivedBitmapBase = 0,
                isInitiator = true,
                isVerified = true
            )
        )
        for (seq in 65535..65537) {
            aliceDb.messageDao().insertMessage(
                org.pqchat.dht.data.db.MessageEntity(
                    contactId = wrapZeroContact,
                    isOutgoing = true,
                    seqEpoch = seq / 65536,
                    seqNum = seq,
                    ackNum = 0,
                    timestamp = System.currentTimeMillis(),
                    textContent = "wz-$seq",
                    status = "PENDING_DELIVERY",
                    slotTarget = Random(seq).nextBytes(20),
                    slotEdSeed = Random(seq + 100).nextBytes(32)
                )
            )
        }
        aliceRepo.processPiggybackedAck(wrapZeroContact, 0)
        assertEquals("DELIVERED", getMessageBySeq(aliceDb, wrapZeroContact, 65535, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, wrapZeroContact, 65536, outgoing = true)?.status)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, wrapZeroContact, 65537, outgoing = true)?.status)

        // Ambiguous wire ackNum=0 when an unacked msg 0 exists at counterOut=65536 must be rejected.
        val ambigContact = "wrap-ambig-peer"
        aliceRepo.addContact(
            ContactEntity(
                id = ambigContact,
                name = "Wrap Ambig",
                chainKeyOut = keyMat,
                chainKeyIn = keyMat,
                counterOut = 65536,
                counterIn = 0,
                receivedBitmapBase = 0,
                isInitiator = true,
                isVerified = true
            )
        )
        aliceDb.messageDao().insertMessage(
            org.pqchat.dht.data.db.MessageEntity(
                contactId = ambigContact,
                isOutgoing = true,
                seqEpoch = 0,
                seqNum = 0,
                ackNum = 0,
                timestamp = System.currentTimeMillis(),
                textContent = "ambig-0",
                status = "PENDING_DELIVERY",
                slotTarget = Random(5).nextBytes(20),
                slotEdSeed = Random(6).nextBytes(32)
            )
        )
        aliceRepo.processPiggybackedAck(ambigContact, 0)
        assertEquals("PENDING_DELIVERY", getMessageBySeq(aliceDb, ambigContact, 0, outgoing = true)?.status)
    }

    @Test
    fun `property test guarantees zero false DELIVERED confirmations across 100 randomized runs`() = runBlocking {
        val rng = Random(20261227)
        repeat(100) { runIdx ->
            val useWrap = runIdx % 5 == 0
            val baseSeq = if (useWrap) 65532 else runIdx * 16
            val count = rng.nextInt(3, 9)
            val contactId = "prop-$runIdx"
            val aToB = rng.nextBytes(64)
            val bToA = rng.nextBytes(64)
            val aliceContact = ContactEntity(
                id = contactId,
                name = "Peer",
                chainKeyOut = aToB,
                chainKeyIn = bToA,
                counterOut = baseSeq + count,
                counterIn = 0,
                receivedBitmapBase = 0,
                isInitiator = true,
                isVerified = true
            )
            aliceRepo.addContact(aliceContact)

            val receivedByBob = mutableSetOf<Int>()
            val bitmap = SlidingWindowBitmap(windowBase = baseSeq)
            val sentMsgIds = mutableMapOf<Int, Long>()
            for (i in 0 until count) {
                val seq = baseSeq + i
                val msgId = aliceDb.messageDao().insertMessage(
                    org.pqchat.dht.data.db.MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = seq / 65536,
                        seqNum = seq,
                        ackNum = 0,
                        timestamp = System.currentTimeMillis(),
                        textContent = "p-$seq",
                        status = "PENDING_DELIVERY",
                        slotTarget = rng.nextBytes(20),
                        slotEdSeed = rng.nextBytes(32)
                    )
                )
                sentMsgIds[seq] = msgId
            }

            // Randomly receive a subset in random order, emitting contiguous ackNum and PQSA Cover ACKs.
            val shuffled = (0 until count).shuffled(rng)
            for (offset in shuffled) {
                if (rng.nextDouble() < 0.65) {
                    val seq = baseSeq + offset
                    receivedByBob.add(seq)
                    bitmap.markReceived(seq)
                    val wireAck = bitmap.windowBase and 0xFFFF
                    aliceRepo.processPiggybackedAck(contactId, wireAck)

                    if (rng.nextBoolean()) {
                        val sack = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                        val ratchetKey = rng.nextBytes(32)
                        val ackFrame = CoverAckProtocol.createAckPayload(
                            ratchetKey = ratchetKey,
                            messageId = "$seq",
                            seqNum = seq,
                            selectiveAckBaseSeq = sack?.first,
                            selectiveAckBitmap = sack?.second ?: 0L
                        )
                        val parsed = CoverAckProtocol.parseAckPayload(ratchetKey, ackFrame, "$seq", seq)!!
                        val deliveredBySack = parsed.extractDeliveredSequenceNumbers().toSet()
                        for (s in deliveredBySack) {
                            assertTrue("PQSA bit for $s must correspond to actual reception (run=$runIdx)", s in receivedByBob)
                        }
                    }

                    // Invariant: sender status == DELIVERED implies receiver actually received seq.
                    val msgs = aliceDb.messageDao().getMessagesForContactFlow(contactId).first()
                    for (m in msgs) {
                        if (m.status == "DELIVERED") {
                            assertTrue(
                                "False DELIVERED confirmation for seq=${m.seqNum} in run=$runIdx (received=$receivedByBob, base=${bitmap.windowBase})",
                                m.seqNum in receivedByBob
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    fun `incoming text persists before piggybacked ACK tombstone cancellation and CancellationException propagates`() = runBlocking {
        seedContactPair()
        val tempDir = Files.createTempDirectory("ack-cancel-telemetry").toFile()
        val telemetry = ResearchTelemetryManager(
            context = context,
            dhtClient = dht,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        val cancellingTombstoneDht = object : DhtClient by dht {
            override suspend fun putMutable(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                sk: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                if (seq > DhtClient.DEFAULT_MUTABLE_SEQ) {
                    throw CancellationException("Simulated poll timeout during tombstone write")
                }
                return dht.putMutable(target, v, seq, salt, sk, skipLocalStore)
            }
        }
        val cancellingAliceRepo = ChatRepository(
            contactDao = aliceDb.contactDao(),
            messageDao = aliceDb.messageDao(),
            chunkDao = aliceDb.chunkDao(),
            pendingRekeyOfferDao = aliceDb.pendingRekeyOfferDao(),
            skippedKeyDao = aliceDb.skippedKeyDao(),
            dhtLeafNode = cancellingTombstoneDht,
            database = aliceDb,
            researchTelemetryProvider = { telemetry }
        ).also { it.isFastTestMode = true }

        try {
            assertTrue(aliceRepo.sendTextMessage("bob", "Initial ping"))
            assertTrue(bobRepo.pollContactIncoming("alice"))

            // Bob's reply carries piggybacked ackNum = 1, triggering Alice's tombstone write.
            assertTrue(bobRepo.sendTextMessage("alice", "Reply during poll timeout"))
            val aliceContact = aliceRepo.getContact("bob")!!
            val replySlot = RatchetChain.deriveSlot(aliceContact.chainKeyIn, aliceContact.counterIn)
            val replyItem = dht.getMutable(replySlot.target, skipLocalStore = true)!!

            var caughtCancellation: CancellationException? = null
            try {
                cancellingAliceRepo.processIncomingItem("bob", replySlot, replyItem, isSelf = false)
            } catch (e: CancellationException) {
                caughtCancellation = e
            }

            assertNotNull("CancellationException must propagate out of processIncomingItem", caughtCancellation)
            assertEquals(
                "Incoming text must already be persisted before tombstone cancellation",
                "Reply during poll timeout",
                getMessageBySeq(aliceDb, "bob", 0, outgoing = false)?.rawTextContent
            )
            assertEquals(
                "CancellationException must NOT be recorded as BAD_AEAD_TAG",
                0,
                telemetry.computeAdversarialStats().badAeadTagCount
            )
        } finally {
            cancellingAliceRepo.closeAndJoin()
            tempDir.deleteRecursively()
        }
    }
}
