package org.pqchat.dht.crypto

import java.security.SecureRandom
import java.security.Security
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.PendingChunkTransferEntity
import org.pqchat.dht.data.db.PendingRekeyOfferDao
import org.pqchat.dht.data.db.PendingRekeyOfferEntity
import org.pqchat.dht.data.db.SkippedKeyDao
import org.pqchat.dht.data.db.SkippedKeyEntity
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.repository.RepublishAndPollingCoordinator
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeContactDao
import org.pqchat.dht.test.BaseFakeMessageDao
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PendingAck
import org.pqchat.dht.traffic.PendingAckQueue
import org.pqchat.dht.traffic.PollingWorker

class KeyLifecycleAndZeroingTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupBouncyCastle() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private lateinit var fakeDht: FakeDht

    @Before
    fun setUp() {
        fakeDht = FakeDht()
        fakeDht.start()
        PollingWorker.clearRepublishTasks()
    }

    @After
    fun tearDown() {
        PollingWorker.clearRepublishTasks()
        fakeDht.stop()
    }

    private class FakeSkippedKeyDao : SkippedKeyDao {
        val keys = ConcurrentHashMap<String, MutableMap<Int, SkippedKeyEntity>>()
        private fun SkippedKeyEntity.snapshot() = copy(
            msgKey = msgKey.copy(raw = msgKey.raw.copyOf()),
            edPrivateKeySeed = edPrivateKeySeed.copy(raw = edPrivateKeySeed.raw.copyOf())
        )

        override suspend fun getSkippedKeysForContact(contactId: String): List<SkippedKeyEntity> =
            keys[contactId]?.values?.sortedBy { it.slotIndex }?.map { it.snapshot() } ?: emptyList()

        override suspend fun getSkippedKey(contactId: String, slotIndex: Int): SkippedKeyEntity? =
            keys[contactId]?.get(slotIndex)?.snapshot()

        override suspend fun insertOrUpdate(skippedKey: SkippedKeyEntity) {
            keys.computeIfAbsent(skippedKey.contactId) { ConcurrentHashMap() }[skippedKey.slotIndex] = skippedKey.snapshot()
        }

        override suspend fun deleteSkippedKey(contactId: String, slotIndex: Int) {
            keys[contactId]?.remove(slotIndex)?.destroy()
        }

        override suspend fun deleteExpiredKeys(now: Long) {
            keys.values.forEach { map ->
                val expired = map.entries.filter { it.value.expiresAt < now }.map { it.key }
                expired.forEach { map.remove(it)?.destroy() }
            }
        }

        override suspend fun countSkippedKeys(contactId: String): Int = keys[contactId]?.size ?: 0

        override suspend fun deleteOldestSkippedKeys(contactId: String, count: Int) {
            val map = keys[contactId] ?: return
            map.values.sortedBy { it.createdAt }.take(count).forEach { map.remove(it.slotIndex)?.destroy() }
        }

        override suspend fun deleteSkippedKeysForContact(contactId: String) {
            keys.remove(contactId)?.values?.forEach { it.destroy() }
        }
    }

    private class FakePendingRekeyOfferDao : PendingRekeyOfferDao {
        val offers = ConcurrentHashMap<String, PendingRekeyOfferEntity>()
        private val flows = ConcurrentHashMap<String, MutableStateFlow<PendingRekeyOfferEntity?>>()

        override suspend fun getPendingOffer(contactId: String): PendingRekeyOfferEntity? = offers[contactId]

        override fun getPendingOfferFlow(contactId: String): Flow<PendingRekeyOfferEntity?> =
            flows.computeIfAbsent(contactId) { MutableStateFlow(offers[contactId]) }

        override suspend fun insertOrUpdate(offer: PendingRekeyOfferEntity) {
            offers[offer.contactId] = offer
            flows.computeIfAbsent(offer.contactId) { MutableStateFlow(null) }.value = offer
        }

        override suspend fun deletePendingOffer(contactId: String) {
            offers.remove(contactId)
            flows[contactId]?.value = null
        }
    }

    private fun createRepo(
        contactDao: BaseFakeContactDao = BaseFakeContactDao(),
        messageDao: BaseFakeMessageDao = BaseFakeMessageDao(),
        chunkDao: BaseFakeChunkDao = BaseFakeChunkDao(),
        rekeyOfferDao: FakePendingRekeyOfferDao = FakePendingRekeyOfferDao(),
        skippedKeyDao: FakeSkippedKeyDao = FakeSkippedKeyDao(),
        readReceiptsEnabled: Boolean = true
    ): ChatRepository = ChatRepository(
        contactDao = contactDao,
        messageDao = messageDao,
        chunkDao = chunkDao,
        pendingRekeyOfferDao = rekeyOfferDao,
        skippedKeyDao = skippedKeyDao,
        dhtLeafNode = fakeDht,
        isReadReceiptsEnabled = readReceiptsEnabled
    ).also {
        it.isFastTestMode = true
        it.enableDecoyGets = false
    }

    private fun makeContact(id: String): ContactEntity = ContactEntity(
        id = id,
        name = "Peer-$id",
        chainKeyOut = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE),
        chainKeyIn = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE),
        counterOut = 0,
        counterIn = 0
    )

    private fun allZero(bytes: ByteArray): Boolean = bytes.all { it == 0.toByte() }

    private fun injectPendingGroupControl(repo: ChatRepository, record: ChatRepository.PendingGroupControlRecord) {
        val ctxField = ChatRepository::class.java.getDeclaredField("ctx").apply { isAccessible = true }
        val ctx = ctxField.get(repo)
        val mapField = ctx.javaClass.getDeclaredField("pendingGroupControls").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val map = mapField.get(ctx) as ConcurrentHashMap<Long, ChatRepository.PendingGroupControlRecord>
        map[record.taskId] = record
    }

    private fun makeGroupControlRecord(taskId: Long, contactId: String): ChatRepository.PendingGroupControlRecord =
        ChatRepository.PendingGroupControlRecord(
            taskId = taskId,
            groupId = "group-1",
            contactId = contactId,
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupEpoch = 1L,
            targetAck = ByteArray(20) { 0x11 },
            ackRatchetKey = ByteArray(32) { 0x22 },
            seqNum = 1,
            slotTarget = ByteArray(20) { 0x33 },
            slotEdSeed = ByteArray(32) { 0x44 },
            payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x55 }
        )

    @Test
    fun kemWipeAndHybridFailureCleanup() {
        val kemPair = MLKemEngine.generateKeyPair()
        val enc = MLKemEngine.encapsulate(kemPair.publicKey)
        assertTrue(!allZero(kemPair.privateKey))
        assertTrue(!allZero(enc.sharedSecret))
        kemPair.wipe()
        enc.wipe()
        assertTrue(allZero(kemPair.privateKey))
        assertTrue(allZero(enc.sharedSecret))

        val hybridPair = HybridKemEngine.generateKeyPair()
        val hybridEnc = HybridKemEngine.encapsulate(hybridPair.combinedPublicKey)
        hybridPair.wipe()
        hybridEnc.wipe()
        assertTrue(allZero(hybridPair.mlKemPrivateKey))
        assertTrue(allZero(hybridPair.x25519PrivateKey))
        assertTrue(allZero(hybridEnc.sharedSecret))

        val failingRandom = object : SecureRandom() {
            private var calls = 0
            override fun nextBytes(bytes: ByteArray) {
                calls++
                if (calls >= 3) {
                    throw IllegalStateException("Injected X25519 RNG failure")
                }
                bytes.fill(calls.toByte())
            }
        }
        try {
            HybridKemEngine.generateKeyPair(failingRandom)
            fail("Expected IllegalStateException from injected RNG failure")
        } catch (e: IllegalStateException) {
            assertEquals("Injected X25519 RNG failure", e.message)
        }
    }

    @Test
    fun ratchetChainZeroingAndStringOverloadParity() {
        val chainKey = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        val slot = RatchetChain.deriveSlot(chainKey, 0)
        slot.zeroSensitiveMemory()
        assertTrue(allZero(slot.msgKey))
        assertTrue(allZero(slot.edPrivateKeySeed))
        assertTrue(allZero(slot.nextChainKey))

        val resyncRoot = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
        val resyncSlot = RatchetChain.deriveResyncSlot(resyncRoot, "AliceToBob", 1L)
        resyncSlot.zeroSensitiveMemory()
        assertTrue(allZero(resyncSlot.msgKey))
        assertTrue(allZero(resyncSlot.edPrivateKeySeed))

        val steppedManual = RatchetChain.deriveSlot(
            RatchetChain.deriveSlot(chainKey, 0).nextChainKey,
            1
        ).nextChainKey
        val fastForwarded = RatchetChain.fastForwardChain(chainKey, 0, 2)
        assertArrayEquals(steppedManual, fastForwarded)

        try {
            RatchetChain.fastForwardChain(chainKey, 0, RatchetChain.MAX_RESYNC_FAST_FORWARD_STEPS + 1)
            fail("Expected IllegalArgumentException for excessive fast-forward")
        } catch (_: IllegalArgumentException) {
        }

        val groupId = "11111111-1111-1111-1111-111111111111"
        val memberId = "22222222-2222-2222-2222-222222222222"
        val targetFromStrings = RatchetChain.deriveGroupMemberTarget(chainKey, 3, groupId, memberId)
        val targetFromBytes = RatchetChain.deriveGroupMemberTarget(
            chainKey,
            3,
            RatchetChain.uuidStringToBytes(groupId),
            RatchetChain.uuidStringToBytes(memberId)
        )
        assertArrayEquals(targetFromBytes, targetFromStrings)
    }

    @Test
    fun pendingAckQueueZeroesOnClearRemovePurgeAndUpgrade() {
        val queue = PendingAckQueue()
        val now = 1_000_000L
        val ack1 = PendingAck("c1", "m1", ByteArray(32) { 0x01 }, 1, timestamp = now - 5_000L)
        val ack2 = PendingAck("c2", "m2", ByteArray(32) { 0x02 }, 2, timestamp = now)
        queue.enqueue(ack1)
        queue.enqueue(ack2)

        assertEquals(1, queue.attachReadReceiptForContact("c1", 1, 1L))
        assertTrue(allZero(ack1.ratchetKey))
        assertTrue(!allZero(ack2.ratchetKey))

        val upgraded = queue.getAll().first { it.contactId == "c1" }
        assertEquals(1, queue.purgeExpired(now = now, maxAgeMs = 4_000L))
        assertTrue(allZero(upgraded.ratchetKey))
        assertEquals(1, queue.size)

        val ack3 = PendingAck("c2", "m3", ByteArray(32) { 0x03 }, 3, timestamp = now)
        queue.enqueue(ack3)
        assertEquals(2, queue.removeForContact("c2"))
        assertTrue(allZero(ack2.ratchetKey))
        assertTrue(allZero(ack3.ratchetKey))
        assertTrue(queue.isEmpty())

        val ack4 = PendingAck("c3", "m4", ByteArray(32) { 0x04 }, 4, timestamp = now)
        queue.enqueue(ack4)
        queue.clear()
        assertTrue(allZero(ack4.ratchetKey))
    }

    @Test
    fun outboundPoissonQueueZeroesOnRemoveAndClear() {
        val queue = OutboundPoissonQueue()
        val f1 = OutboundPoissonFrame(
            target = ByteArray(20) { 0x01 },
            payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x11 },
            sk = ByteArray(32) { 0x21 },
            messageId = 10L,
            contactId = "c1",
            packetClass = PacketClass.DIRECT_MESSAGE
        )
        val f2 = OutboundPoissonFrame(
            target = ByteArray(20) { 0x02 },
            payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x12 },
            sk = ByteArray(32) { 0x22 },
            messageId = 11L,
            contactId = "c1",
            packetClass = PacketClass.DIRECT_MESSAGE
        )
        val f3 = OutboundPoissonFrame(
            target = ByteArray(20) { 0x03 },
            payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x13 },
            sk = ByteArray(32) { 0x23 },
            messageId = 12L,
            contactId = "c2",
            packetClass = PacketClass.DIRECT_MESSAGE
        )
        queue.enqueue(f1)
        queue.enqueue(f2)
        queue.enqueue(f3)

        assertTrue(queue.removeForMessageId(10L))
        assertTrue(allZero(f1.sk))
        assertTrue(allZero(f1.payload))

        assertEquals(1, queue.removeForContact("c1"))
        assertTrue(allZero(f2.sk))
        assertTrue(allZero(f2.payload))
        assertTrue(!allZero(f3.sk))

        queue.clear()
        assertTrue(allZero(f3.sk))
        assertTrue(allZero(f3.payload))
        assertTrue(queue.isEmpty())
    }

    @Test
    fun pollingWorkerZeroesOnReplaceContactRemoveAndClear() {
        val targetA = ByteArray(20) { 0xAA.toByte() }
        val t1 = PollingWorker.RepublishTask(1L, "c1", targetA, ByteArray(900) { 1 }, ByteArray(32) { 2 })
        val t2 = PollingWorker.RepublishTask(2L, "c1", targetA, ByteArray(900) { 3 }, ByteArray(32) { 4 })
        PollingWorker.registerRepublishTask(t1)
        PollingWorker.registerRepublishTask(t2)
        assertTrue(allZero(t1.edPrivateKeySeed))
        assertTrue(allZero(t1.payload))

        val t3 = PollingWorker.RepublishTask(3L, "c2", ByteArray(20) { 0xBB.toByte() }, ByteArray(900) { 5 }, ByteArray(32) { 6 })
        PollingWorker.registerRepublishTask(t3)
        assertEquals(1, PollingWorker.unregisterRepublishTasksForContact("c1"))
        assertTrue(allZero(t2.edPrivateKeySeed))
        assertTrue(allZero(t2.payload))
        assertTrue(!allZero(t3.edPrivateKeySeed))

        PollingWorker.clearRepublishTasks()
        assertTrue(allZero(t3.edPrivateKeySeed))
        assertTrue(allZero(t3.payload))
    }

    @Test
    fun boundedRetentionScrubsKeysOnDeliveryReadExpiryAndSweep() = runBlocking {
        val now = System.currentTimeMillis()
        val oldTs = now - RepublishAndPollingCoordinator.ACK_KEY_RETENTION_MS - 1_000L

        // Case 1: Read receipts ON -> DELIVERED clears slotEdSeed immediately, retains ackRatchetKey until READ or 48h.
        val msgDaoOn = BaseFakeMessageDao()
        val skippedDaoOn = FakeSkippedKeyDao()
        val repoOn = createRepo(messageDao = msgDaoOn, skippedKeyDao = skippedDaoOn, readReceiptsEnabled = true)
        val outAckKey = CryptoUtils.secureRandomBytes(32)
        val outSlotSeed = CryptoUtils.secureRandomBytes(32)
        val outSlotKp = Ed25519Engine.generateKeyPairFromSeed(outSlotSeed)
        val outSlotTarget = Ed25519Engine.computeTarget(outSlotKp.publicKey)
        outSlotKp.seed.fill(0)
        val outAckTarget = CoverAckProtocol.computeAckTarget(outAckKey, "0")
        val outId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = true,
                seqNum = 0,
                timestamp = now,
                textContent = "hello",
                status = "PENDING_DELIVERY",
                ackTarget = outAckTarget,
                ackRatchetKey = outAckKey,
                slotTarget = outSlotTarget,
                slotEdSeed = outSlotSeed
            )
        )
        val ackSeed = CoverAckProtocol.deriveAckSeed(outAckKey, "0")
        val deliveredPayload = CoverAckProtocol.createAckPayload(outAckKey, "0", 0)
        fakeDht.putMutable(outAckTarget, deliveredPayload, DhtClient.DEFAULT_MUTABLE_SEQ, null, ackSeed)

        assertEquals(1, repoOn.checkPendingAcks("c1"))
        val afterDelivered = msgDaoOn.getMessageById(outId)!!
        assertEquals("DELIVERED", afterDelivered.status)
        assertNull(afterDelivered.slotEdSeed)
        assertNotNull(afterDelivered.ackRatchetKey)

        // Read receipt clears ackRatchetKey immediately.
        val readPayload = CoverAckProtocol.createAckPayload(outAckKey, "0", 0, readBaseSeq = 0, readSeqBitmap = 1L)
        fakeDht.putMutable(outAckTarget, readPayload, DhtClient.DEFAULT_MUTABLE_SEQ + 1L, null, ackSeed)
        assertEquals(1, repoOn.checkPendingAcks("c1"))
        val afterRead = msgDaoOn.getMessageById(outId)!!
        assertEquals("READ", afterRead.status)
        assertNull(afterRead.slotEdSeed)
        assertNull(afterRead.ackRatchetKey)

        // Offline expiry clears both key columns for non-ephemeral messages.
        val expId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = true,
                seqNum = 1,
                timestamp = oldTs,
                textContent = "stale",
                status = "PENDING_DELIVERY",
                ackRatchetKey = CryptoUtils.secureRandomBytes(32),
                slotEdSeed = CryptoUtils.secureRandomBytes(32)
            )
        )
        val offlineId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = true,
                seqNum = 2,
                timestamp = now,
                textContent = "offline",
                status = "PENDING_DELIVERY",
                ackRatchetKey = CryptoUtils.secureRandomBytes(32),
                slotEdSeed = CryptoUtils.secureRandomBytes(32)
            )
        )
        repoOn.markMessageExpiredOffline(offlineId)
        assertNull(msgDaoOn.getMessageById(offlineId)!!.ackRatchetKey)
        assertNull(msgDaoOn.getMessageById(offlineId)!!.slotEdSeed)
        assertEquals(listOf(expId), repoOn.expireOutdatedPendingMessages(RepublishAndPollingCoordinator.ACK_KEY_RETENTION_MS, now))
        assertNull(msgDaoOn.getMessageById(expId)!!.ackRatchetKey)
        assertNull(msgDaoOn.getMessageById(expId)!!.slotEdSeed)

        // Incoming non-ephemeral: keep only latest anchor within 48h, clear slotEdSeed and older messages.
        val inOldId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = false,
                seqNum = 10,
                timestamp = now,
                textContent = "in-old",
                status = "DELIVERED",
                ackRatchetKey = CryptoUtils.secureRandomBytes(32),
                slotEdSeed = CryptoUtils.secureRandomBytes(32)
            )
        )
        val inLatestId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = false,
                seqNum = 11,
                timestamp = now,
                textContent = "in-latest",
                status = "DELIVERED",
                ackRatchetKey = CryptoUtils.secureRandomBytes(32),
                slotEdSeed = CryptoUtils.secureRandomBytes(32)
            )
        )
        // Ephemeral message retains keys across sweep until TTL expires.
        val ephId = msgDaoOn.insertMessage(
            MessageEntity(
                contactId = "c1",
                isOutgoing = false,
                seqNum = 9,
                timestamp = oldTs,
                textContent = "ephemeral",
                status = "DELIVERED",
                ackRatchetKey = CryptoUtils.secureRandomBytes(32),
                slotEdSeed = CryptoUtils.secureRandomBytes(32),
                ephemeralTtlSeconds = 60L,
                expiresAtTimestamp = now + 60_000L
            )
        )
        // Expired skipped key is removed by sweep.
        skippedDaoOn.insertOrUpdate(
            "c1",
            99,
            CryptoUtils.secureRandomBytes(32),
            ByteArray(20) { 0x55 },
            CryptoUtils.secureRandomBytes(32),
            createdAt = oldTs,
            expiresAt = now - 1L
        )

        repoOn.purgeStaleKeyMaterial(now = now)
        assertNull(msgDaoOn.getMessageById(inOldId)!!.ackRatchetKey)
        assertNull(msgDaoOn.getMessageById(inOldId)!!.slotEdSeed)
        assertNotNull(msgDaoOn.getMessageById(inLatestId)!!.ackRatchetKey)
        assertNull(msgDaoOn.getMessageById(inLatestId)!!.slotEdSeed)
        assertNotNull(msgDaoOn.getMessageById(ephId)!!.ackRatchetKey)
        assertNotNull(msgDaoOn.getMessageById(ephId)!!.slotEdSeed)
        assertEquals(0, skippedDaoOn.countSkippedKeys("c1"))

        // After 48h, the latest incoming anchor is also scrubbed.
        repoOn.purgeStaleKeyMaterial(now = now + RepublishAndPollingCoordinator.ACK_KEY_RETENTION_MS + 1L)
        assertNull(msgDaoOn.getMessageById(inLatestId)!!.ackRatchetKey)
        assertNotNull(msgDaoOn.getMessageById(ephId)!!.ackRatchetKey)

        // Ephemeral TTL firing wipes and deletes the ephemeral row.
        assertEquals(1, repoOn.purgeExpiredMessages(now = now + 60_001L))
        assertNull(msgDaoOn.getMessageById(ephId))

        // Case 2: Read receipts OFF -> DELIVERED clears both slotEdSeed and ackRatchetKey immediately.
        val msgDaoOff = BaseFakeMessageDao()
        val repoOff = createRepo(messageDao = msgDaoOff, readReceiptsEnabled = false)
        val offAckKey = CryptoUtils.secureRandomBytes(32)
        val offSlotSeed = CryptoUtils.secureRandomBytes(32)
        val offSlotKp = Ed25519Engine.generateKeyPairFromSeed(offSlotSeed)
        val offSlotTarget = Ed25519Engine.computeTarget(offSlotKp.publicKey)
        offSlotKp.seed.fill(0)
        val offAckTarget = CoverAckProtocol.computeAckTarget(offAckKey, "5")
        val offId = msgDaoOff.insertMessage(
            MessageEntity(
                contactId = "c2",
                isOutgoing = true,
                seqNum = 5,
                timestamp = now,
                textContent = "no-rr",
                status = "PENDING_DELIVERY",
                ackTarget = offAckTarget,
                ackRatchetKey = offAckKey,
                slotTarget = offSlotTarget,
                slotEdSeed = offSlotSeed
            )
        )
        val offAckSeed = CoverAckProtocol.deriveAckSeed(offAckKey, "5")
        fakeDht.putMutable(offAckTarget, CoverAckProtocol.createAckPayload(offAckKey, "5", 5), DhtClient.DEFAULT_MUTABLE_SEQ, null, offAckSeed)
        assertEquals(1, repoOff.checkPendingAcks("c2"))
        assertNull(msgDaoOff.getMessageById(offId)!!.slotEdSeed)
        assertNull(msgDaoOff.getMessageById(offId)!!.ackRatchetKey)
        repoOn.close()
        repoOff.close()
    }

    @Test
    fun deleteContactPurgesPersistedRowsAndInMemoryQueues() = runBlocking {
        val contactDao = BaseFakeContactDao()
        val messageDao = BaseFakeMessageDao()
        val chunkDao = BaseFakeChunkDao()
        val rekeyDao = FakePendingRekeyOfferDao()
        val skippedDao = FakeSkippedKeyDao()
        val repo = createRepo(contactDao, messageDao, chunkDao, rekeyDao, skippedDao)

        contactDao.insertOrUpdate(makeContact("target"))
        contactDao.insertOrUpdate(makeContact("keep"))
        messageDao.insertMessage(MessageEntity(contactId = "target", isOutgoing = true, seqNum = 0, textContent = "bye", ackRatchetKey = ByteArray(32) { 1 }, slotEdSeed = ByteArray(32) { 2 }))
        messageDao.insertMessage(MessageEntity(contactId = "keep", isOutgoing = true, seqNum = 0, textContent = "stay", ackRatchetKey = ByteArray(32) { 3 }, slotEdSeed = ByteArray(32) { 4 }))
        skippedDao.insertOrUpdate("target", 1, ByteArray(32) { 5 }, ByteArray(20) { 6 }, ByteArray(32) { 7 })
        skippedDao.insertOrUpdate("keep", 1, ByteArray(32) { 8 }, ByteArray(20) { 9 }, ByteArray(32) { 10 })
        rekeyDao.insertOrUpdate("target", 1L, ByteArray(32) { 11 }, ByteArray(32) { 12 }, 50)
        rekeyDao.insertOrUpdate("keep", 1L, ByteArray(32) { 13 }, ByteArray(32) { 14 }, 50)
        chunkDao.insertPendingTransfer(
            PendingChunkTransferEntity(
                transferId = "tx-target",
                contactId = "target",
                seqNum = 2,
                totalChunks = 1,
                missingIndices = listOf(0),
                baseEdSeed = ByteArray(32) { 15 },
                baseMsgKey = ByteArray(32) { 16 },
                direction = "AliceToBob",
                ackNum = 0,
                timestampUTC = 1L
            )
        )
        chunkDao.insertChunk("tx-target", 0, 1, ByteArray(10) { 17 })

        val targetAck = PendingAck("target", "m1", ByteArray(32) { 0x31 }, 1)
        val keepAck = PendingAck("keep", "m2", ByteArray(32) { 0x32 }, 1)
        repo.pendingAckQueue.enqueue(targetAck)
        repo.pendingAckQueue.enqueue(keepAck)

        val targetFrame = OutboundPoissonFrame(ByteArray(20) { 1 }, ByteArray(900) { 2 }, sk = ByteArray(32) { 3 }, contactId = "target")
        val keepFrame = OutboundPoissonFrame(ByteArray(20) { 4 }, ByteArray(900) { 5 }, sk = ByteArray(32) { 6 }, contactId = "keep")
        repo.outboundPoissonQueue.enqueue(targetFrame)
        repo.outboundPoissonQueue.enqueue(keepFrame)

        val targetTask = PollingWorker.RepublishTask(100L, "target", ByteArray(20) { 7 }, ByteArray(900) { 8 }, ByteArray(32) { 9 })
        val keepTask = PollingWorker.RepublishTask(101L, "keep", ByteArray(20) { 10 }, ByteArray(900) { 11 }, ByteArray(32) { 12 })
        PollingWorker.registerRepublishTask(targetTask)
        PollingWorker.registerRepublishTask(keepTask)

        val targetControl = makeGroupControlRecord(-2001L, "target")
        val keepControl = makeGroupControlRecord(-2002L, "keep")
        injectPendingGroupControl(repo, targetControl)
        injectPendingGroupControl(repo, keepControl)

        repo.deleteContact("target")

        assertNull(contactDao.getContactById("target"))
        assertNotNull(contactDao.getContactById("keep"))
        assertTrue(messageDao.messages.none { it.contactId == "target" })
        assertTrue(messageDao.messages.any { it.contactId == "keep" })
        assertEquals(0, skippedDao.countSkippedKeys("target"))
        assertEquals(1, skippedDao.countSkippedKeys("keep"))
        assertNull(rekeyDao.getPendingOffer("target"))
        assertNotNull(rekeyDao.getPendingOffer("keep"))
        assertTrue(chunkDao.getPendingTransfersForContact("target").isEmpty())
        assertTrue(chunkDao.getChunksForTransfer("tx-target").isEmpty())
        assertTrue(allZero(targetAck.ratchetKey))
        assertTrue(!allZero(keepAck.ratchetKey))
        assertTrue(allZero(targetFrame.sk))
        assertTrue(allZero(targetFrame.payload))
        assertTrue(!allZero(keepFrame.sk))
        assertTrue(allZero(targetTask.edPrivateKeySeed))
        assertTrue(allZero(targetTask.payload))
        assertTrue(!allZero(keepTask.edPrivateKeySeed))
        assertTrue(allZero(targetControl.ackRatchetKey))
        assertTrue(allZero(targetControl.slotEdSeed))
        assertTrue(allZero(targetControl.payload))
        assertTrue(!allZero(keepControl.ackRatchetKey))
        assertEquals(1, repo.getPendingGroupControlCount())
        repo.close()
    }

    @Test
    fun wipeForDuressZeroesQueuesControlsAndRepublishTasks() {
        val repo = createRepo()
        val ack = PendingAck("c1", "m1", ByteArray(32) { 0x41 }, 1)
        val frame = OutboundPoissonFrame(ByteArray(20) { 1 }, ByteArray(900) { 2 }, sk = ByteArray(32) { 3 }, contactId = "c1")
        val task = PollingWorker.RepublishTask(200L, "c1", ByteArray(20) { 4 }, ByteArray(900) { 5 }, ByteArray(32) { 6 })
        val control = makeGroupControlRecord(-3001L, "c1")

        repo.pendingAckQueue.enqueue(ack)
        repo.outboundPoissonQueue.enqueue(frame)
        PollingWorker.registerRepublishTask(task)
        injectPendingGroupControl(repo, control)

        repo.wipeForDuress()

        assertTrue(repo.pendingAckQueue.isEmpty())
        assertTrue(repo.outboundPoissonQueue.isEmpty())
        assertTrue(PollingWorker.getRegisteredRepublishTasks().isEmpty())
        assertEquals(0, repo.getPendingGroupControlCount())
        assertTrue(allZero(ack.ratchetKey))
        assertTrue(allZero(frame.sk))
        assertTrue(allZero(frame.payload))
        assertTrue(allZero(task.edPrivateKeySeed))
        assertTrue(allZero(task.payload))
        assertTrue(allZero(control.ackRatchetKey))
        assertTrue(allZero(control.slotEdSeed))
        assertTrue(allZero(control.payload))
        repo.close()
    }

    @Test
    fun republishTaskOwnsDefensiveCopiesOfCallerBuffers() {
        val target = ByteArray(20) { 1 }
        val payload = ByteArray(900) { 2 }
        val seed = ByteArray(32) { 3 }
        val first = PollingWorker.RepublishTask(-5001L, "c1", target, payload, seed)
        val replacement = PollingWorker.RepublishTask(-5001L, "c1", target, payload, seed)
        PollingWorker.registerRepublishTask(first)
        PollingWorker.registerRepublishTask(replacement)
        PollingWorker.unregisterRepublishTask(-5001L)?.zeroSensitiveMemory()
        assertTrue(allZero(first.payload) || !allZero(payload))
        assertTrue(payload.all { it == 2.toByte() })
        assertTrue(target.all { it == 1.toByte() })
        assertTrue(seed.all { it == 3.toByte() })
        PollingWorker.clearRepublishTasks()
    }
}
