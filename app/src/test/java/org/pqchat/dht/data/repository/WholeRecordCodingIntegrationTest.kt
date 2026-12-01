package org.pqchat.dht.data.repository

import android.app.Application
import androidx.room.Room
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.WholeRecordCoding
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.Security
import java.util.UUID
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class WholeRecordCodingIntegrationTest {
    private lateinit var aliceDb: AppDatabase
    private lateinit var bobDb: AppDatabase
    private lateinit var dht: FakeDht
    private lateinit var aliceSettings: AppSettingsManager
    private lateinit var bobSettings: AppSettingsManager
    private lateinit var alice: ChatRepository
    private lateinit var bob: ChatRepository

    @Before
    fun setUp() {
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 29).toByte() }, "AES"))
        val context = RuntimeEnvironment.getApplication()
        aliceSettings = AppSettingsManager(context = null)
        bobSettings = AppSettingsManager(context = null)
        aliceDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        bobDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        dht = FakeDht(minDelayMs = 0L, maxDelayMs = 0L).apply { start() }
        alice = ChatRepository(aliceDb, dht, settingsManager = aliceSettings).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0L
        }
        bob = ChatRepository(bobDb, dht, settingsManager = bobSettings).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0L
        }
    }

    @After
    fun tearDown() = runBlocking {
        alice.closeAndJoin()
        bob.closeAndJoin()
        aliceDb.close()
        bobDb.close()
        dht.close()
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun `handshake recovers via parity when base target and shard one are lost`() = runBlocking {
        val aliceInit = HandshakeManager.aliceCreateHandshake()
        val bobResult = HandshakeManager.bobProcessQr(aliceInit.qrBytes)
        val target0Seed = HandshakeManager.computeTarget0Seed(aliceInit.seedInit)
        try {
            assertTrue(
                WholeRecordCoding.put(
                    dht = dht,
                    frame = bobResult.frame,
                    baseTarget = bobResult.target0,
                    baseSeed = bobResult.edPrivateKeySeed,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    dataShards = 3,
                    totalShards = 5
                )
            )
            assertEquals(5, dht.storage.size)
            dht.storage.remove(CryptoUtils.toHex(bobResult.target0))
            dht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(bobResult.target0, target0Seed, 1)))

            val recovered = checkNotNull(
                WholeRecordCoding.get(
                    dht = dht,
                    baseTarget = aliceInit.target0,
                    baseSeed = target0Seed,
                    discoveryEnabled = true,
                    timeoutMs = 1_000L
                )
            )
            assertTrue(recovered.usedParity)
            val session = HandshakeManager.aliceFinalize(aliceInit.skA, aliceInit.pkA, aliceInit.seedInit, recovered.v)
            assertEquals(bobResult.sas, session.sas)
            assertArrayEquals(bobResult.chainKeyAtoB, session.chainKeyOut)
            assertArrayEquals(bobResult.chainKeyBtoA, session.chainKeyIn)
        } finally {
            aliceInit.destroySensitiveKeys()
            bobResult.destroySensitiveKeys()
            target0Seed.fill(0)
        }
    }

    @Test
    fun `direct message and cover ack recover via parity under shard loss`() = runBlocking {
        aliceSettings.setAttachmentCoding(AttachmentCoding(3, 5))
        bobSettings.setAttachmentCoding(AttachmentCoding(3, 5))

        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val slot0 = RatchetChain.deriveSlot(aToB, 0)
        alice.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))

        assertTrue(alice.sendTextMessage("bob", "Coded direct delivery"))
        alice.publishPendingDhtWrites()
        assertEquals(5, dht.storage.size)

        dht.storage.remove(CryptoUtils.toHex(slot0.target))
        dht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(slot0.target, slot0.edPrivateKeySeed, 1)))

        assertTrue(bob.pollContactIncoming("alice"))
        val delivered = bobDb.messageDao().getMessagesForContactFlow("alice").first().single()
        assertEquals("Coded direct delivery", delivered.rawTextContent)
        assertEquals(1, bob.getContact("alice")?.counterIn)

        // Drain Bob's coded ACK shards from outbox and drop shard 0 before Alice checks ACKs.
        bob.publishPendingDhtWrites()
        val ackSeed = CoverAckProtocol.deriveAckSeed(slot0.msgKey, "0")
        val ackTarget = CoverAckProtocol.computeAckTarget(slot0.msgKey, "0")
        try {
            dht.storage.remove(CryptoUtils.toHex(ackTarget))
            dht.storage.remove(CryptoUtils.toHex(WholeRecordCoding.target(ackTarget, ackSeed, 1)))
        } finally {
            ackSeed.fill(0)
            slot0.msgKey.fill(0)
            slot0.edPrivateKeySeed.fill(0)
            slot0.nextChainKey.fill(0)
        }

        assertEquals(1, alice.checkPendingAcks("bob"))
        assertEquals("DELIVERED", aliceDb.messageDao().getMessagesForContactFlow("bob").first().single().status)
    }

    @Test
    fun `group message and ratchet resync recover when shard zero is lost`() = runBlocking {
        aliceSettings.setAttachmentCoding(AttachmentCoding(2, 3))
        bobSettings.setAttachmentCoding(AttachmentCoding(2, 3))

        val groupId = UUID.randomUUID().toString()
        val aliceMemberId = UUID.randomUUID().toString()
        val bobMemberId = UUID.randomUUID().toString()
        val senderChain = CryptoUtils.secureRandomBytes(64)
        val groupIdBytes = UUID.fromString(groupId).let {
            java.nio.ByteBuffer.allocate(16).putLong(it.mostSignificantBits).putLong(it.leastSignificantBits).array()
        }
        val aliceIdBytes = UUID.fromString(aliceMemberId).let {
            java.nio.ByteBuffer.allocate(16).putLong(it.mostSignificantBits).putLong(it.leastSignificantBits).array()
        }
        val bobIdBytes = UUID.fromString(bobMemberId).let {
            java.nio.ByteBuffer.allocate(16).putLong(it.mostSignificantBits).putLong(it.leastSignificantBits).array()
        }

        aliceDb.groupDao().insertOrUpdate(
            org.pqchat.dht.data.db.GroupEntity(
                groupId = groupId,
                groupName = "RS Group",
                myMemberId = aliceMemberId,
                myChainKeyOut = senderChain,
                myCounterOut = 0,
                groupEpoch = 1L
            )
        )
        aliceDb.groupMemberDao().insertOrUpdate(
            org.pqchat.dht.data.db.GroupMemberEntity(
                groupId = groupId,
                memberId = bobMemberId,
                memberName = "Bob",
                chainKeyIn = CryptoUtils.secureRandomBytes(64),
                counterIn = 0
            )
        )
        bobDb.groupDao().insertOrUpdate(
            org.pqchat.dht.data.db.GroupEntity(
                groupId = groupId,
                groupName = "RS Group",
                myMemberId = bobMemberId,
                myChainKeyOut = CryptoUtils.secureRandomBytes(64),
                myCounterOut = 0,
                groupEpoch = 1L
            )
        )
        bobDb.groupMemberDao().insertOrUpdate(
            org.pqchat.dht.data.db.GroupMemberEntity(
                groupId = groupId,
                memberId = aliceMemberId,
                memberName = "Alice",
                chainKeyIn = senderChain,
                counterIn = 0
            )
        )

        val expectedSlot = RatchetChain.deriveGroupRecipientSlot(senderChain, 0, groupIdBytes, aliceIdBytes, bobIdBytes)
        try {
            assertTrue(alice.sendGroupMessage(groupId, "Group coded message"))
            alice.publishPendingDhtWrites()
            dht.storage.remove(CryptoUtils.toHex(expectedSlot.target))

            assertTrue(bob.pollGroupIncoming(groupId))
            val groupMsg = bobDb.messageDao().getMessagesForContactFlow(groupId).first().single()
            assertEquals("Group coded message", groupMsg.rawTextContent)
        } finally {
            expectedSlot.msgKey.fill(0)
            expectedSlot.edPrivateKeySeed.fill(0)
            expectedSlot.nextChainKey.fill(0)
        }

        // Ratchet Resync 0x0E coded under 2:3 with shard 0 removed.
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val resyncOut = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
        val resyncIn = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
        alice.addContact(
            ContactEntity("bob-resync", "Bob", aToB, bToA, counterOut = 4, counterIn = 0, resyncRootKeyOut = resyncOut, resyncRootKeyIn = resyncIn)
        )
        bob.addContact(
            ContactEntity("alice-resync", "Alice", bToA, aToB, counterOut = 0, counterIn = 0, isInitiator = false, resyncRootKeyOut = resyncIn, resyncRootKeyIn = resyncOut)
        )
        val resyncSlot = RatchetChain.deriveResyncSlot(resyncOut, "AliceToBob", 0L)
        try {
            assertTrue(alice.publishRatchetResyncBeacon("bob-resync"))
            dht.storage.remove(CryptoUtils.toHex(resyncSlot.target))
            assertTrue(bob.pollRatchetResyncFallback("alice-resync"))
            assertEquals(4, bob.getContact("alice-resync")?.counterIn)
        } finally {
            resyncSlot.msgKey.fill(0)
            resyncSlot.edPrivateKeySeed.fill(0)
        }
    }

    @Test
    fun `ordinary default 1 to 1 mode writes and reads one record for short text`() = runBlocking {
        assertEquals(AttachmentCoding.OFF, aliceSettings.attachmentCoding.value)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        alice.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))

        assertTrue(alice.sendTextMessage("bob", "Short text"))
        alice.publishPendingDhtWrites()
        assertEquals(1, dht.putCalls.get())
        assertEquals(1, dht.storage.size)

        assertTrue(bob.pollContactIncoming("alice"))
        assertEquals("Short text", bobDb.messageDao().getMessagesForContactFlow("alice").first().single().rawTextContent)

        bob.publishPendingDhtWrites()
        assertEquals(2, dht.putCalls.get())
        assertEquals(1, alice.checkPendingAcks("bob"))
        assertEquals("DELIVERED", aliceDb.messageDao().getMessagesForContactFlow("bob").first().single().status)
    }

    private companion object {
        @JvmStatic
        @BeforeClass
        fun setupCrypto() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.addProvider(BouncyCastleProvider())
            }
        }
    }
}
