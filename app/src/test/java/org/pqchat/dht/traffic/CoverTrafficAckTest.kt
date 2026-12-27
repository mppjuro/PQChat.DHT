package org.pqchat.dht.traffic

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.*
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.data.repository.ChatRepository
import java.security.Security

class CoverTrafficAckTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupBouncyCastle() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private lateinit var fakeDht: FakeDht

    /* 
    @Before
    fun setUp() {
        fakeDht = FakeDht()
        fakeDht.start()
        PollingWorker.clearRepublishTasks()
    }

    @After
    fun tearDown() {
        fakeDht.stop()
        PollingWorker.clearRepublishTasks()
    }
    */
    @Before
    fun setUp() {
        fakeDht = FakeDht()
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

    // --- Fake DAOs for ChatRepository tests ---

    private class FakeContactDao : ContactDao {
        val contacts = mutableMapOf<String, ContactEntity>()
        val flow = MutableStateFlow<List<ContactEntity>>(emptyList())

        override fun getAllContactsFlow(): Flow<List<ContactEntity>> = flow
        override suspend fun getContactById(id: String): ContactEntity? = contacts[id]

        override suspend fun insertOrUpdate(contact: ContactEntity) {
            contacts[contact.id] = contact
            flow.value = contacts.values.toList()
        }

        override suspend fun updateOutgoingState(id: String, counterOut: Int, chainKeyOut: EncryptedBlob) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateOutgoingStateAndEpoch(
            id: String,
            counterOut: Int,
            chainKeyOut: EncryptedBlob,
            rekeyEpoch: Long
        ) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut, rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateIncomingState(id: String, counterIn: Int, chainKeyIn: EncryptedBlob) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateIncomingStateAndEpoch(
            id: String,
            counterIn: Int,
            chainKeyIn: EncryptedBlob,
            rekeyEpoch: Long
        ) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateIncomingStateWithBitmap(
            id: String,
            counterIn: Int,
            chainKeyIn: EncryptedBlob,
            bitmapBase: Int,
            bitmap: ByteArray
        ) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(
                counterIn = counterIn,
                chainKeyIn = chainKeyIn,
                receivedBitmapBase = bitmapBase,
                receivedBitmap = bitmap
            )
            flow.value = contacts.values.toList()
        }

        override suspend fun updateIncomingStateAndEpochWithBitmap(
            id: String,
            counterIn: Int,
            chainKeyIn: EncryptedBlob,
            rekeyEpoch: Long,
            bitmapBase: Int,
            bitmap: ByteArray
        ) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(
                counterIn = counterIn,
                chainKeyIn = chainKeyIn,
                rekeyEpoch = rekeyEpoch,
                receivedBitmapBase = bitmapBase,
                receivedBitmap = bitmap
            )
            flow.value = contacts.values.toList()
        }

        override suspend fun updateRekeyEpoch(id: String, rekeyEpoch: Long) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyOut = resyncRootKeyOut, resyncRootKeyIn = resyncRootKeyIn)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyOut = resyncRootKeyOut)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyIn = resyncRootKeyIn)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateVerifiedStatus(id: String, isVerified: Boolean) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(isVerified = isVerified)
            flow.value = contacts.values.toList()
        }

        override suspend fun updateContactName(id: String, name: EncryptedText) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(name = name)
            flow.value = contacts.values.toList()
        }

        override suspend fun deleteContact(id: String) {
            contacts.remove(id)
            flow.value = contacts.values.toList()
        }
    }

    private class FakeMessageDao : org.pqchat.dht.test.BaseFakeMessageDao()

    private class FakeChunkDao : org.pqchat.dht.test.BaseFakeChunkDao()

    @Test
    fun testCoverAckProtocol_PayloadCreationAndVerification() {
        val ratchetKey = CryptoUtils.secureRandomBytes(32)
        val messageId = "msg_42"
        val seqNum = 42

        val ackTarget = CoverAckProtocol.computeAckTarget(ratchetKey, messageId)
        assertNotNull(ackTarget)
        assertEquals(20, ackTarget.size)

        val payload = CoverAckProtocol.createAckPayload(ratchetKey, messageId, seqNum)
        assertEquals(
            "Payload must be exactly MAX_FRAME_PAYLOAD_BYTES (900 bytes)",
            BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, payload.size
        )

        // Valid verification
        val isValid = CoverAckProtocol.verifyAckPayload(ratchetKey, payload, messageId, seqNum)
        assertTrue("Valid ACK payload must verify successfully", isValid)

        // Verification with wrong ratchet key
        val wrongKey = CryptoUtils.secureRandomBytes(32)
        val isWrongKeyValid = CoverAckProtocol.verifyAckPayload(wrongKey, payload, messageId, seqNum)
        assertFalse("Wrong ratchet key must fail verification", isWrongKeyValid)

        // Verification with wrong message ID
        val isWrongMsgValid = CoverAckProtocol.verifyAckPayload(ratchetKey, payload, "msg_999", seqNum)
        assertFalse("Wrong message ID must fail verification", isWrongMsgValid)

        // Verification with wrong sequence number
        val isWrongSeqValid = CoverAckProtocol.verifyAckPayload(ratchetKey, payload, messageId, 999)
        assertFalse("Wrong sequence number must fail verification", isWrongSeqValid)

        // Tampered payload
        val tampered = payload.copyOf()
        tampered[30] = (tampered[30].toInt() xor 0xFF).toByte()
        val isTamperedValid = CoverAckProtocol.verifyAckPayload(ratchetKey, tampered, messageId, seqNum)
        assertFalse("Tampered payload must fail AEAD authentication tag check", isTamperedValid)
    }

    @Test
    fun testPendingAckQueue_EnqueuePollAndRemoveForContact() {
        val queue = PendingAckQueue()
        val key = CryptoUtils.secureRandomBytes(32)

        queue.enqueue(PendingAck("alice", "1", key, 1))
        queue.enqueue(PendingAck("alice", "2", key, 2))
        queue.enqueue(PendingAck("bob", "10", key, 10))

        assertEquals(3, queue.size)

        // Piggybacked ACK removes Alice's ACKs up to seq 1
        queue.removeForContact("alice", upToSeqNum = 1)
        assertEquals(2, queue.size)

        val first = queue.poll()
        assertNotNull(first)
        assertEquals("alice", first!!.contactId)
        assertEquals("2", first.messageId)

        val second = queue.poll()
        assertNotNull(second)
        assertEquals("bob", second!!.contactId)
        assertEquals("10", second.messageId)

        assertNull(queue.poll())
    }

    @Test
    fun testPoissonTrafficGenerator_ReplacesDummyWithAckToken() = runBlocking {
        val queue = PendingAckQueue()
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            pendingAckQueue = queue,
            blindRepublishPool = BlindRepublishPool(),
            decoyTargetPool = DecoyTargetPool()
        )

        // 1. Tick when queue is empty -> sends dummy packet
        val dummyEvent = generator.processCoverTrafficTick(delayMs = 5000L)
        assertFalse("Tick with empty queue must NOT be an ACK", dummyEvent.isAck)
        assertEquals(1, fakeDht.coverTrafficCalls.get())
        assertEquals(0, fakeDht.putCalls.get())

        // 2. Enqueue an ACK token
        val ratchetKey = CryptoUtils.secureRandomBytes(32)
        val pendingAck = PendingAck(
            contactId = "alice",
            messageId = "100",
            ratchetKey = ratchetKey,
            seqNum = 100
        )
        queue.enqueue(pendingAck)

        // 3. Tick with pending ACK -> sends encrypted ACK token replacing dummy
        val ackEvent = generator.processCoverTrafficTick(delayMs = 6000L)
        assertTrue("Tick with pending item must be an ACK", ackEvent.isAck)
        assertEquals(1, fakeDht.putCalls.get())
        assertEquals(0, queue.size)

        val expectedTarget = CoverAckProtocol.computeAckTarget(ratchetKey, "100")
        assertEquals(CryptoUtils.toHex(expectedTarget), ackEvent.targetHex)

        // The stored payload in DHT must be valid CoverAckProtocol payload
        val stored = fakeDht.getMutable(expectedTarget)
        assertNotNull("ACK payload must be stored in fake DHT under Target_ACK", stored)
        val verified = CoverAckProtocol.verifyAckPayload(
            ratchetKey = ratchetKey,
            frame = stored!!.v,
            expectedMessageId = "100",
            expectedSeqNum = 100
        )
        assertTrue("Payload stored by Poisson generator must verify as valid ACK", verified)
    }

    @Test
    fun testDisabledShapingSkipsIdleCoverAndKeepsStandaloneAcks() = runBlocking {
        val queue = PendingAckQueue()
        val outboundQueue = OutboundPoissonQueue()
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            pendingAckQueue = queue,
            outboundPoissonQueue = outboundQueue,
            blindRepublishPool = BlindRepublishPool(),
            strictShapingEnabled = { false }
        )
        val queuedDummy = OutboundPoissonQueue.createDummyFrame()
        try {
            outboundQueue.enqueue(queuedDummy)
            assertEquals(0, generator.processCoverTrafficTick().payloadSize)
            assertTrue(generator.eventFlow.replayCache.isEmpty())
            assertEquals(1, outboundQueue.size)
            assertEquals(0, fakeDht.coverTrafficCalls.get())
            assertEquals(0, fakeDht.putCalls.get())

            val ratchetKey = CryptoUtils.secureRandomBytes(32)
            val target = CoverAckProtocol.computeAckTarget(ratchetKey, "100")
            queue.enqueue(PendingAck("alice", "100", ratchetKey, 100))
            ratchetKey.fill(0)
            val ack = generator.processCoverTrafficTick()
            assertTrue(ack.isAck)
            assertEquals(900, ack.payloadSize)
            assertNotNull(fakeDht.getMutable(target))
            assertEquals(0, fakeDht.coverTrafficCalls.get())
            assertEquals(1, fakeDht.putCalls.get())
        } finally {
            queuedDummy.zeroSensitiveMemory()
            generator.close()
        }
    }

    @Test
    fun testPoissonTrafficGenerator_BlindRepublishingSubstitutesDummy() = runBlocking {
        val pool = BlindRepublishPool(maxCapacity = 10)
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            pendingAckQueue = PendingAckQueue(),
            blindRepublishPool = pool,
            isCrowdsourcedRepublishEnabled = true
        )

        // Generate a valid BEP 44 packet and add to pool
        val seed = CryptoUtils.secureRandomBytes(32)
        val keyPair = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(seed)
        val target = org.pqchat.dht.crypto.Ed25519Engine.computeTarget(keyPair.publicKey)
        val v = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val signData = org.pqchat.dht.dht.bencode.Bencode.encodeBep44SignData(v, 42L, null)
        val sig = org.pqchat.dht.crypto.Ed25519Engine.sign(seed, signData)
        val entry = BlindRepublishEntry(target, keyPair.publicKey, 42L, v, sig)
        assertTrue(pool.verifyAndAdd(entry))

        // Tick when pool is populated -> republishes packet instead of synthetic dummy
        val event = generator.processCoverTrafficTick(delayMs = 4000L)
        assertFalse("Must not be ACK", event.isAck)
        assertTrue("Must be blind republish", event.isBlindRepublish)
        assertEquals(CryptoUtils.toHex(target), event.targetHex)
        assertEquals(1, fakeDht.putCalls.get())
        assertEquals(0, fakeDht.coverTrafficCalls.get())

        // Verify record exists in fake DHT
        val stored = fakeDht.getMutable(target)
        assertNotNull(stored)
        assertEquals(42L, stored!!.seq)
        assertArrayEquals(v, stored.v)
    }

    @Test
    fun testPoissonTrafficGenerator_DisabledCrowdsourcedRepublish_RevertsToSyntheticDecoy() = runBlocking {
        val pool = BlindRepublishPool(maxCapacity = 10)
        var crowdsourcedSetting = false
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            pendingAckQueue = PendingAckQueue(),
            blindRepublishPool = pool,
            crowdsourcedRepublishEnabledProvider = { crowdsourcedSetting }
        )

        // Add valid packet to pool
        val seed = CryptoUtils.secureRandomBytes(32)
        val keyPair = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(seed)
        val target = org.pqchat.dht.crypto.Ed25519Engine.computeTarget(keyPair.publicKey)
        val v = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val signData = org.pqchat.dht.dht.bencode.Bencode.encodeBep44SignData(v, 1L, null)
        val sig = org.pqchat.dht.crypto.Ed25519Engine.sign(seed, signData)
        val entry = BlindRepublishEntry(target, keyPair.publicKey, 1L, v, sig)
        assertTrue(pool.verifyAndAdd(entry))
        assertEquals(1, pool.size())

        // 1. When setting is disabled (false), tick must ignore pool and emit synthetic dummy decoy
        val dummyEvent = generator.processCoverTrafficTick(delayMs = 5000L)
        assertFalse("Disabled crowdsourcing must NOT emit blind republish", dummyEvent.isBlindRepublish)
        assertFalse("Must NOT be an ACK", dummyEvent.isAck)
        assertEquals("Must call sendCoverTrafficDummy on fake DHT", 1, fakeDht.coverTrafficCalls.get())
        assertEquals("Must NOT perform putCalls when disabled", 0, fakeDht.putCalls.get())

        // 2. Enable setting (true) in runtime settings -> subsequent tick now uses blind republishing
        crowdsourcedSetting = true
        val republishEvent = generator.processCoverTrafficTick(delayMs = 5000L)
        assertTrue("Enabled crowdsourcing must emit blind republish", republishEvent.isBlindRepublish)
        assertEquals(1, fakeDht.coverTrafficCalls.get()) // Unchanged
        assertEquals(1, fakeDht.putCalls.get()) // Incremented by republish put
        assertEquals(CryptoUtils.toHex(target), republishEvent.targetHex)

        // 3. Disable setting again (false) -> reverts back to synthetic decoy
        crowdsourcedSetting = false
        val secondDummyEvent = generator.processCoverTrafficTick(delayMs = 5000L)
        assertFalse("Disabled crowdsourcing must revert to synthetic decoy", secondDummyEvent.isBlindRepublish)
        assertEquals(2, fakeDht.coverTrafficCalls.get())
        assertEquals(1, fakeDht.putCalls.get()) // Unchanged
    }

    @Test
    fun testRepublishLoopTermination_OnCoverAckDetection() = runBlocking {
        val contactDao = FakeContactDao()
        val messageDao = FakeMessageDao()
        val chunkDao = FakeChunkDao()
        val queue = PendingAckQueue()

        val repo = ChatRepository(
            contactDao = contactDao,
            messageDao = messageDao,
            chunkDao = chunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = fakeDht,
            pendingAckQueue = queue
        )

        val seed = CryptoUtils.secureRandomBytes(64)
        val contactId = "bob"
        repo.addContact(
            ContactEntity(
                id = contactId,
                name = "Bob",
                chainKeyOut = seed,
                chainKeyIn = seed,
                counterOut = 0,
                counterIn = 0
            )
        )

        // 1. Send message to Bob
        val sent = repo.sendTextMessage(contactId, "Hello Bob with Cover ACK!")
        assertTrue("sendTextMessage should succeed", sent)

        val pendingMsgs = messageDao.getPendingDeliveryMessagesForContact(contactId)
        assertEquals(1, pendingMsgs.size)
        val sentMsg = pendingMsgs[0]
        assertEquals("PENDING_DELIVERY", sentMsg.status)
        assertNotNull("ackTarget must be computed", sentMsg.ackTarget)
        assertNotNull("ackRatchetKey must be stored", sentMsg.ackRatchetKey)

        // Verify republish task registered in PollingWorker
        assertTrue("Republish task must be registered", PollingWorker.isRepublishTaskRegistered(sentMsg.id))

        // Start republish loop with fast interval
        val republishTask = PollingWorker.RepublishTask(
            messageId = sentMsg.id,
            contactId = contactId,
            target = sentMsg.slotTarget!!,
            payload = ByteArray(900),
            edPrivateKeySeed = sentMsg.slotEdSeed!!.raw,
            intervalMs = 50L,
            maxRetries = 10
        )
        val loopJob = repo.startRepublishLoopForMessage(republishTask)

        // 2. Simulate receiver publishing Cover-Traffic ACK into Target_ACK
        val ackSeed = CoverAckProtocol.deriveAckSeed(sentMsg.ackRatchetKey!!.raw, "${sentMsg.seqNum}")
        val ackPayload =
            CoverAckProtocol.createAckPayload(sentMsg.ackRatchetKey.raw, "${sentMsg.seqNum}", sentMsg.seqNum)
        fakeDht.putMutable(
            target = sentMsg.ackTarget!!,
            v = ackPayload,
            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
            salt = null,
            sk = ackSeed
        )

        // 3. Sender performs checkPendingAcks (as during routine polling)
        val acksFound = repo.checkPendingAcks(contactId)
        assertEquals(1, acksFound)

        // 4. Verify message status updated to DELIVERED
        val updatedMsg = messageDao.messages.first { it.id == sentMsg.id }
        assertEquals("DELIVERED", updatedMsg.status)

        // 5. Verify republish task was unregistered and loop terminates
        assertFalse(
            "Republish task must be unregistered after ACK detection",
            PollingWorker.isRepublishTaskRegistered(sentMsg.id)
        )

        // Wait briefly to confirm loop finishes
        delay(100L)
        assertFalse("Republish loop job should be completed or cancelled", loopJob.isActive)

        // 6. Verify tombstone was placed on slotTarget (uniform constant 900B payload, seq incremented)
        val tombstone = requireNotNull(fakeDht.getMutable(sentMsg.slotTarget)) { "Tombstone must be published on slotTarget" }
        assertEquals("Tombstone payload must match constant 900B frame size", BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, tombstone.v.size)
        assertEquals("Tombstone seq must be incremented by 1 according to BEP 44", DhtClient.DEFAULT_MUTABLE_SEQ + 1, tombstone.seq)
    }

    @Test
    fun testPiggybackedAck_Integration() = runBlocking {
        val contactDao = FakeContactDao()
        val messageDao = FakeMessageDao()
        val chunkDao = FakeChunkDao()
        val queue = PendingAckQueue()

        val repo = ChatRepository(
            contactDao = contactDao,
            messageDao = messageDao,
            chunkDao = chunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = fakeDht,
            pendingAckQueue = queue
        )

        val seed = CryptoUtils.secureRandomBytes(64)
        val contactId = "charlie"
        repo.addContact(
            ContactEntity(
                id = contactId,
                name = "Charlie",
                chainKeyOut = seed,
                chainKeyIn = seed,
                counterOut = 5,
                counterIn = 3,
                receivedBitmapBase = 3
            )
        )

        // Pre-insert an outgoing message waiting for ACK (seqNum = 2)
        val msgId = messageDao.insertMessage(
            MessageEntity(
                contactId = contactId,
                isOutgoing = true,
                seqEpoch = 0,
                seqNum = 2,
                ackNum = 0,
                timestamp = System.currentTimeMillis(),
                textContent = "Outgoing msg awaiting ACK",
                status = "PENDING_DELIVERY",
                slotTarget = CryptoUtils.secureRandomBytes(20),
                slotEdSeed = CryptoUtils.secureRandomBytes(32)
            )
        )
        PollingWorker.registerRepublishTask(
            PollingWorker.RepublishTask(
                messageId = msgId,
                contactId = contactId,
                target = ByteArray(20),
                payload = ByteArray(900),
                edPrivateKeySeed = ByteArray(32)
            )
        )
        assertTrue(PollingWorker.isRepublishTaskRegistered(msgId))

        // Enqueue an ACK in the receiver queue to test clearing on outgoing reply
        queue.enqueue(PendingAck(contactId, "2", CryptoUtils.secureRandomBytes(32), 2))
        assertEquals(1, queue.size)

        // When sending an outgoing message, receiver's pendingAckQueue is cleared for contiguous seqs < receivedBitmapBase
        repo.sendTextMessage(contactId, "Reply from us")
        assertEquals("Outgoing message must clear pending ACK queue for contiguous received seqs", 0, queue.size)

        // When a frame with piggybacked last_received_seq (e.g. 3) arrives from Charlie,
        // any pending messages with seqNum < 3 are acknowledged!
        repo.processPiggybackedAck(contactId, lastReceivedSeq = 3)

        val msgAfterAck = messageDao.messages.first { it.id == msgId }
        assertEquals("Message must transition to DELIVERED via piggybacked ACK", "DELIVERED", msgAfterAck.status)
        assertFalse(
            "Republish task must be unregistered on piggybacked ACK",
            PollingWorker.isRepublishTaskRegistered(msgId)
        )
    }

    @Test
    fun testOutgoingReplyDoesNotCancelCoverAckAfterGap() = runBlocking {
        val contactDao = FakeContactDao()
        val messageDao = FakeMessageDao()
        val chunkDao = FakeChunkDao()
        val queue = PendingAckQueue()
        val repo = ChatRepository(
            contactDao = contactDao,
            messageDao = messageDao,
            chunkDao = chunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = fakeDht,
            pendingAckQueue = queue
        )

        val seed = CryptoUtils.secureRandomBytes(64)
        val contactId = "gap_peer"
        repo.addContact(
            ContactEntity(
                id = contactId,
                name = "Gap Peer",
                chainKeyOut = seed,
                chainKeyIn = seed,
                counterOut = 0,
                counterIn = 3,
                receivedBitmapBase = 0
            )
        )

        // Simulate msg 1 and msg 2 received out-of-order while msg 0 is still missing.
        queue.enqueue(PendingAck(contactId, "1", CryptoUtils.secureRandomBytes(32), 1))
        queue.enqueue(PendingAck(contactId, "2", CryptoUtils.secureRandomBytes(32), 2))
        assertEquals(2, queue.size)

        assertTrue(repo.sendTextMessage(contactId, "Reply while slot 0 is missing"))
        assertEquals(
            "Cover ACKs for messages received after a gap must NOT be cancelled by outgoing reply",
            2,
            queue.size
        )
    }

    @Test
    fun testCoverAckSelectiveAckPqsaRoundTripAndCombinedReadReceipt() {
        val ratchetKey = CryptoUtils.secureRandomBytes(32)
        val bitmap = org.pqchat.dht.protocol.SlidingWindowBitmap(windowBase = 10)
        assertTrue(bitmap.markReceived(11))
        assertTrue(bitmap.markReceived(13))
        val sack = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
        assertNotNull(sack)

        val frame = CoverAckProtocol.createAckPayload(
            ratchetKey = ratchetKey,
            messageId = "13",
            seqNum = 13,
            readBaseSeq = 10,
            readSeqBitmap = (1L shl 1) or (1L shl 3),
            selectiveAckBaseSeq = sack!!.first,
            selectiveAckBitmap = sack.second
        )
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, frame.size)

        val parsed = CoverAckProtocol.parseAckPayload(ratchetKey, frame, expectedMessageId = "13", expectedSeqNum = 13)
        assertNotNull(parsed)
        assertTrue(parsed!!.hasReadReceipt)
        assertTrue(parsed.isSeqRead(11))
        assertTrue(parsed.isSeqRead(13))
        assertFalse(parsed.isSeqRead(10))

        assertTrue(parsed.hasSelectiveAck)
        assertEquals(10, parsed.selectiveAckBaseSeq)
        assertTrue(parsed.isSeqDelivered(11))
        assertTrue(parsed.isSeqDelivered(13))
        assertFalse(parsed.isSeqDelivered(10))
        assertFalse(parsed.isSeqDelivered(12))
        assertEquals(listOf(11, 13), parsed.extractDeliveredSequenceNumbers())
    }

    @Test
    fun testResolveCumulativeAckFrontierModular16WrapAndAmbiguityRejection() {
        assertNull(CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = -1, senderCounterOut = 5))
        assertNull(CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 1, senderCounterOut = 0))
        assertEquals(3, CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 3, senderCounterOut = 5, oldestPendingSeq = 0))
        assertNull(CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 6, senderCounterOut = 5, oldestPendingSeq = 0))

        // Wrap-around across 65535 -> 65536 -> 65538
        assertEquals(
            65535,
            CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 65535, senderCounterOut = 65538, oldestPendingSeq = 65534)
        )
        assertEquals(
            65536,
            CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 0, senderCounterOut = 65538, oldestPendingSeq = 65534)
        )
        assertEquals(
            65537,
            CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 1, senderCounterOut = 65538, oldestPendingSeq = 65534)
        )
        assertEquals(
            65534,
            CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 65534, senderCounterOut = 65538, oldestPendingSeq = 65534)
        )

        // Ambiguous >32768 unacked gap must reject 16-bit wire ackNum
        assertNull(
            CoverAckProtocol.resolveCumulativeAckFrontier(wireAck = 10, senderCounterOut = 40000, oldestPendingSeq = 500)
        )
    }
}
