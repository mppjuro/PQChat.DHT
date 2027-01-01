package org.pqchat.dht.data.repository

import android.app.Application
import android.content.Context
import androidx.room.Room
import androidx.sqlite.db.SimpleSQLiteQuery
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
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberEntity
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
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class ReedSolomonInteropAndGroupThresholdTest {
    private lateinit var context: Context
    private lateinit var dht: FakeDht
    private lateinit var gatedDht: GatedDht
    private val openDbs = mutableListOf<Pair<String, AppDatabase>>()
    private val openRepos = mutableListOf<ChatRepository>()

    private class GatedDht(private val delegate: FakeDht) : DhtClient by delegate {
        val blockPuts = AtomicBoolean(false)

        override suspend fun putMutable(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            sk: ByteArray,
            skipLocalStore: Boolean
        ): Boolean {
            if (blockPuts.get()) return false
            return delegate.putMutable(target, v, seq, salt, sk, skipLocalStore)
        }

        override suspend fun putMutablePreSigned(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            pk: ByteArray,
            sig: ByteArray,
            skipLocalStore: Boolean
        ): Boolean {
            if (blockPuts.get()) return false
            return delegate.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
        }
    }

    private data class Peer(
        val name: String,
        val db: AppDatabase,
        val settings: AppSettingsManager,
        val repo: ChatRepository,
        val transport: DhtClient
    )

    private val profiles = listOf(
        AttachmentCoding.OFF,
        AttachmentCoding.TWO_OF_THREE,
        AttachmentCoding.THREE_OF_FOUR,
        AttachmentCoding.THREE_OF_FIVE
    )

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it * 13 + 7).toByte() }, "AES"))
        dht = FakeDht(minDelayMs = 0L, maxDelayMs = 0L).apply { start() }
        gatedDht = GatedDht(dht)
    }

    @After
    fun tearDown() = runBlocking {
        for (repo in openRepos.asReversed()) {
            try {
                repo.closeAndJoin()
            } catch (_: Exception) {}
        }
        openRepos.clear()
        for ((name, db) in openDbs.asReversed()) {
            try {
                db.close()
            } catch (_: Exception) {}
            if (name != ":memory:") context.deleteDatabase(name)
        }
        openDbs.clear()
        dht.close()
        KeystoreCrypto.resetForTesting()
    }

    private fun openInMemoryPeer(coding: AttachmentCoding, strictPoisson: Boolean = false, transport: DhtClient = dht): Peer {
        val settings = AppSettingsManager(context = null).apply {
            setAttachmentCoding(coding)
            setStrictPoissonShapingEnabled(strictPoisson)
        }
        val db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
        val repo = ChatRepository(db, transport, settingsManager = settings, isStrictPoissonShapingEnabled = strictPoisson).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0L
            researchTelemetryProvider = { null }
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }
        openDbs.add(":memory:" to db)
        openRepos.add(repo)
        return Peer(":memory:", db, settings, repo, transport)
    }

    private fun openFilePeer(
        name: String,
        coding: AttachmentCoding,
        strictPoisson: Boolean = false,
        transport: DhtClient = dht
    ): Peer {
        val settings = AppSettingsManager(context = null).apply {
            setAttachmentCoding(coding)
            setStrictPoissonShapingEnabled(strictPoisson)
        }
        val db = Room.databaseBuilder(context, AppDatabase::class.java, name).build()
        val repo = ChatRepository(db, transport, settingsManager = settings, isStrictPoissonShapingEnabled = strictPoisson).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0L
            researchTelemetryProvider = { null }
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }
        openDbs.add(name to db)
        openRepos.add(repo)
        return Peer(name, db, settings, repo, transport)
    }

    private suspend fun restartFilePeer(peer: Peer, coding: AttachmentCoding = peer.settings.attachmentCoding.value): Peer {
        peer.repo.closeAndJoin()
        peer.db.close()
        openRepos.remove(peer.repo)
        openDbs.removeAll { it.second === peer.db }
        return openFilePeer(peer.name, coding, peer.settings.isStrictPoissonShapingEnabled.value, peer.transport)
    }

    private fun uuidBytes(id: String): ByteArray {
        val u = UUID.fromString(id)
        return ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array()
    }

    private suspend fun awaitPublishedShards(target: ByteArray, seed: ByteArray, count: Int) {
        // Startup can claim records concurrently with the foreground publish pass.
        // Never inject loss until every expected shard is actually in storage.
        val expected = (0 until count).map { index ->
            CryptoUtils.toHex(if (index == 0) target else WholeRecordCoding.target(target, seed, index))
        }.toSet()
        assertEquals(count, expected.size)
        withTimeout(5_000L) {
            while (!dht.storage.keys.containsAll(expected)) delay(10L)
        }
        assertEquals(expected, dht.storage.keys.toSet())
    }

    private fun dropShards(target: ByteArray, seed: ByteArray, indices: IntRange) {
        for (idx in indices) {
            val t = if (idx == 0) target else WholeRecordCoding.target(target, seed, idx)
            dht.storage.remove(CryptoUtils.toHex(t))
        }
    }

    private fun clearDhtStorage() {
        dht.storage.clear()
        dht.getCalls.set(0)
        dht.putCalls.set(0)
    }

    private fun outboxIds(peer: Peer, messageId: Long): List<String> =
        peer.db.openHelper.readableDatabase.query(
            SimpleSQLiteQuery("SELECT id FROM dht_outbox WHERE messageId = ? ORDER BY id ASC", arrayOf(messageId))
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.getString(0))
            }
        }

    private fun setOutboxDueOnly(peer: Peer, allowedIds: Set<String>) {
        val farFuture = System.currentTimeMillis() + 6 * 60 * 60 * 1_000L
        val db = peer.db.openHelper.writableDatabase
        db.execSQL("UPDATE dht_outbox SET nextAttemptAt = ?", arrayOf(farFuture))
        for (id in allowedIds) {
            db.execSQL("UPDATE dht_outbox SET nextAttemptAt = 0 WHERE id = ?", arrayOf(id))
        }
    }

    @Test
    fun `default attachment coding remains OFF`() {
        assertEquals(AttachmentCoding.OFF, AttachmentCoding.DEFAULT)
    }

    @Test
    fun `full 4x4 sender receiver coding matrix delivers under shard loss via direct poll and constant batch`() = runBlocking {
        for (senderProfile in profiles) {
            for (receiverProfile in profiles) {
                val dropped = when (senderProfile) {
                    AttachmentCoding.OFF -> null
                    AttachmentCoding.THREE_OF_FIVE -> 0..1
                    else -> 0..0
                }
                // 1) Direct pollContactIncoming path
                clearDhtStorage()
                val alice1 = openInMemoryPeer(senderProfile)
                val bob1 = openInMemoryPeer(receiverProfile)
                val aToB1 = CryptoUtils.secureRandomBytes(64)
                val bToA1 = CryptoUtils.secureRandomBytes(64)
                alice1.repo.addContact(ContactEntity("bob", "Bob", aToB1, bToA1, 0, 0))
                bob1.repo.addContact(ContactEntity("alice", "Alice", bToA1, aToB1, 0, 0, isInitiator = false))
                val text1 = "direct ${senderProfile.label} -> ${receiverProfile.label}"
                val slot1 = RatchetChain.deriveSlot(aToB1, 0)
                try {
                    assertTrue(alice1.repo.sendTextMessage("bob", text1))
                    alice1.repo.publishPendingDhtWrites()
                    awaitPublishedShards(slot1.target, slot1.edPrivateKeySeed, senderProfile.totalShards)
                    if (dropped != null) dropShards(slot1.target, slot1.edPrivateKeySeed, dropped)

                    assertTrue(
                        "pollContactIncoming failed for $senderProfile -> $receiverProfile",
                        bob1.repo.pollContactIncoming("alice")
                    )
                    val got1 = bob1.db.messageDao().getMessagesForContactFlow("alice").first().single()
                    assertEquals(text1, got1.rawTextContent)
                } finally {
                    slot1.msgKey.fill(0)
                    slot1.edPrivateKeySeed.fill(0)
                    slot1.nextChainKey.fill(0)
                    bob1.repo.closeAndJoin()
                    alice1.repo.closeAndJoin()
                    bob1.db.close()
                    alice1.db.close()
                    openRepos.remove(bob1.repo)
                    openRepos.remove(alice1.repo)
                    openDbs.removeAll { it.second === bob1.db || it.second === alice1.db }
                }

                // 2) Multi-cycle constant-budget pollConstantBatch path (strict 1 GET per task)
                clearDhtStorage()
                val alice2 = openInMemoryPeer(senderProfile)
                val bob2 = openInMemoryPeer(receiverProfile)
                val aToB2 = CryptoUtils.secureRandomBytes(64)
                val bToA2 = CryptoUtils.secureRandomBytes(64)
                alice2.repo.addContact(ContactEntity("bob", "Bob", aToB2, bToA2, 0, 0))
                bob2.repo.addContact(ContactEntity("alice", "Alice", bToA2, aToB2, 0, 0, isInitiator = false))
                val text2 = "batch ${senderProfile.label} -> ${receiverProfile.label}"
                val slot2 = RatchetChain.deriveSlot(aToB2, 0)
                try {
                    assertTrue(alice2.repo.sendTextMessage("bob", text2))
                    alice2.repo.publishPendingDhtWrites()
                    awaitPublishedShards(slot2.target, slot2.edPrivateKeySeed, senderProfile.totalShards)
                    if (dropped != null) dropShards(slot2.target, slot2.edPrivateKeySeed, dropped)

                    var delivered = false
                    for (cycle in 0 until 24) {
                        val before = dht.getCalls.get()
                        bob2.repo.pollConstantBatch(focusContactId = "alice", batchSize = 8)
                        assertEquals(
                            "pollConstantBatch exceeded N_poll=8 for $senderProfile -> $receiverProfile cycle=$cycle",
                            8,
                            dht.getCalls.get() - before
                        )
                        val msgs = bob2.db.messageDao().getMessagesForContactFlow("alice").first()
                        if (msgs.isNotEmpty()) {
                            assertEquals(text2, msgs.single().rawTextContent)
                            delivered = true
                            break
                        }
                    }
                    assertTrue("pollConstantBatch failed for $senderProfile -> $receiverProfile", delivered)
                } finally {
                    slot2.msgKey.fill(0)
                    slot2.edPrivateKeySeed.fill(0)
                    slot2.nextChainKey.fill(0)
                    bob2.repo.closeAndJoin()
                    alice2.repo.closeAndJoin()
                    bob2.db.close()
                    alice2.db.close()
                    openRepos.remove(bob2.repo)
                    openRepos.remove(alice2.repo)
                    openDbs.removeAll { it.second === bob2.db || it.second === alice2.db }
                }
            }
        }
    }

    @Test
    fun `pollConstantBatch preserves exact N_poll=8 budget with zero variance across all receiver RS settings`() = runBlocking {
        for (receiverProfile in profiles) {
            // Empty slots
            clearDhtStorage()
            val emptyBob = openInMemoryPeer(receiverProfile)
            emptyBob.repo.addContact(
                ContactEntity("alice", "Alice", CryptoUtils.secureRandomBytes(64), CryptoUtils.secureRandomBytes(64), 0, 0, isInitiator = false)
            )
            val emptyCounts = (0 until 6).map {
                val before = dht.getCalls.get()
                emptyBob.repo.pollConstantBatch(focusContactId = "alice", batchSize = 8)
                dht.getCalls.get() - before
            }
            assertTrue("Empty poll counts must all be 8 for $receiverProfile: $emptyCounts", emptyCounts.all { it == 8 })
            assertEquals(0.0, variance(emptyCounts), 0.0)

            // Active recovery with shard 0 missing (3/5 sender)
            clearDhtStorage()
            val alice = openInMemoryPeer(AttachmentCoding.THREE_OF_FIVE)
            val bob = openInMemoryPeer(receiverProfile)
            val aToB = CryptoUtils.secureRandomBytes(64)
            val bToA = CryptoUtils.secureRandomBytes(64)
            alice.repo.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
            bob.repo.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))
            val slot0 = RatchetChain.deriveSlot(aToB, 0)
            try {
                assertTrue(alice.repo.sendTextMessage("bob", "Budget invariance test"))
                alice.repo.publishPendingDhtWrites()
                dropShards(slot0.target, slot0.edPrivateKeySeed, 0..1)
                val activeCounts = mutableListOf<Int>()
                var recovered = false
                for (cycle in 0 until 20) {
                    val before = dht.getCalls.get()
                    bob.repo.pollConstantBatch(focusContactId = "alice", batchSize = 8)
                    activeCounts.add(dht.getCalls.get() - before)
                    if (bob.db.messageDao().getMessagesForContactFlow("alice").first().isNotEmpty()) {
                        recovered = true
                        break
                    }
                }
                assertTrue("Recovery must finish under $receiverProfile", recovered)
                assertTrue("Active recovery counts must all be 8 for $receiverProfile: $activeCounts", activeCounts.all { it == 8 })
                assertEquals(0.0, variance(activeCounts), 0.0)
            } finally {
                slot0.msgKey.fill(0)
                slot0.edPrivateKeySeed.fill(0)
                slot0.nextChainKey.fill(0)
            }
        }
    }

    @Test
    fun `mid-transfer coding switch and restart preserve shards and tombstone all 5 shards on ACK`() = runBlocking {
        clearDhtStorage()
        var alice = openFilePeer("mid-alice-${UUID.randomUUID()}.db", AttachmentCoding.THREE_OF_FIVE, transport = gatedDht)
        val bob = openInMemoryPeer(AttachmentCoding.OFF)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val slot0 = RatchetChain.deriveSlot(aToB, 0)
        val ackSeed = CoverAckProtocol.deriveAckSeed(slot0.msgKey, "0")
        val ackTarget = CoverAckProtocol.computeAckTarget(slot0.msgKey, "0")
        try {
            alice.repo.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
            bob.repo.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))

            gatedDht.blockPuts.set(true)
            try {
                assertTrue(alice.repo.sendTextMessage("bob", "Mid-transfer coded text"))
            } finally {
                gatedDht.blockPuts.set(false)
            }
            assertTrue(dht.storage.isEmpty())
            val msgId = alice.db.messageDao().getMessagesForContactFlow("bob").first().single().id
            val allIds = outboxIds(alice, msgId)
            assertEquals(5, allIds.size)

            // Publish only first 2 shards under 3/5.
            setOutboxDueOnly(alice, allIds.take(2).toSet())
            alice.repo.publishPendingDhtWrites()
            assertEquals(2, dht.storage.size)

            // Switch Alice to OFF and restart DB before publishing remaining 3 shards.
            alice = restartFilePeer(alice, AttachmentCoding.OFF)
            setOutboxDueOnly(alice, allIds.drop(2).toSet())
            alice.repo.publishPendingDhtWrites()
            assertEquals(5, dht.storage.size)

            // Drop shards 0 & 1; OFF Bob still recovers.
            dropShards(slot0.target, slot0.edPrivateKeySeed, 0..1)
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertEquals("Mid-transfer coded text", bob.db.messageDao().getMessagesForContactFlow("alice").first().single().rawTextContent)

            // Bob switches to 2/3 to publish ACK and shard 0 of ACK is dropped.
            bob.settings.setAttachmentCoding(AttachmentCoding.TWO_OF_THREE)
            val ackFrame = CoverAckProtocol.createAckPayload(slot0.msgKey, "0", 0)
            assertTrue(
                WholeRecordCoding.put(
                    dht = dht,
                    frame = ackFrame,
                    baseTarget = ackTarget,
                    baseSeed = ackSeed,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    dataShards = 2,
                    totalShards = 3
                )
            )
            dropShards(ackTarget, ackSeed, 0..0)

            assertEquals(1, alice.repo.checkPendingAcks("bob"))
            assertEquals("DELIVERED", alice.db.messageDao().getMessagesForContactFlow("bob").first().single().status)

            // Verify all 5 original shards were tombstoned at seq = DEFAULT_MUTABLE_SEQ + 1 (2).
            for (idx in 0 until 5) {
                val shardTarget = if (idx == 0) slot0.target else WholeRecordCoding.target(slot0.target, slot0.edPrivateKeySeed, idx)
                val stored = checkNotNull(dht.storage[CryptoUtils.toHex(shardTarget)]) { "Missing tombstone on shard $idx" }
                assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, stored.item.seq)
            }
        } finally {
            ackSeed.fill(0)
            slot0.msgKey.fill(0)
            slot0.edPrivateKeySeed.fill(0)
            slot0.nextChainKey.fill(0)
        }
    }

    @Test
    fun `handshake and PQC rekey interoperate across coded sender and OFF receiver missing shard 0`() = runBlocking {
        // Handshake under 2/3 and 3/5 with shard 0 removed, recovered by OFF Alice (maxMissingProbesBeforeHit = 2).
        for (profile in listOf(AttachmentCoding.TWO_OF_THREE, AttachmentCoding.THREE_OF_FIVE)) {
            clearDhtStorage()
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
                        dataShards = profile.dataShards,
                        totalShards = profile.totalShards
                    )
                )
                dropShards(bobResult.target0, target0Seed, 0..0)
                val recovered = checkNotNull(
                    WholeRecordCoding.get(
                        dht = dht,
                        baseTarget = aliceInit.target0,
                        baseSeed = target0Seed,
                        discoveryEnabled = true,
                        timeoutMs = 1_000L,
                        maxMissingProbesBeforeHit = 2
                    )
                )
                val session = HandshakeManager.aliceFinalize(aliceInit.skA, aliceInit.pkA, aliceInit.seedInit, recovered.v)
                assertEquals(bobResult.sas, session.sas)
            } finally {
                aliceInit.destroySensitiveKeys()
                bobResult.destroySensitiveKeys()
                target0Seed.fill(0)
            }
        }

        // PQC rekey (0x03/0x04) between 2/3 sender and OFF receiver missing shard 0.
        clearDhtStorage()
        val alice = openInMemoryPeer(AttachmentCoding.TWO_OF_THREE)
        val bob = openInMemoryPeer(AttachmentCoding.OFF)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val slot0 = RatchetChain.deriveSlot(aToB, 0)
        try {
            alice.repo.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0, rekeyEpoch = 0))
            bob.repo.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, rekeyEpoch = 0, isInitiator = false))

            assertTrue(alice.repo.initiateRekey("bob"))
            dropShards(slot0.target, slot0.edPrivateKeySeed, 0..0)
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertEquals(1L, bob.repo.getContact("alice")?.rekeyEpoch)
            assertTrue(alice.repo.pollContactIncoming("bob"))
            assertEquals(1L, alice.repo.getContact("bob")?.rekeyEpoch)
        } finally {
            slot0.msgKey.fill(0)
            slot0.edPrivateKeySeed.fill(0)
            slot0.nextChainKey.fill(0)
        }
    }

    @Test
    fun `group RS enforces SENT_DHT threshold and separates publish from per-recipient delivery across restart`() = runBlocking {
        clearDhtStorage()
        val groupId = UUID.randomUUID().toString()
        val aliceMemberId = UUID.randomUUID().toString()
        val bobMemberId = UUID.randomUUID().toString()
        val charlieMemberId = UUID.randomUUID().toString()
        val aliceChain = CryptoUtils.secureRandomBytes(64)
        val bobChain = CryptoUtils.secureRandomBytes(64)
        val charlieChain = CryptoUtils.secureRandomBytes(64)

        // 1) Single-recipient 2/3 threshold check.
        var alice1 = openFilePeer("grp1-alice-${UUID.randomUUID()}.db", AttachmentCoding.TWO_OF_THREE, transport = gatedDht)
        alice1.db.groupDao().insertOrUpdate(GroupEntity(groupId, "Solo RS", aliceMemberId, aliceChain.copyOf(), 0, 1L))
        alice1.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(groupId, bobMemberId, memberName = "Bob", chainKeyIn = bobChain.copyOf(), counterIn = 0))
        gatedDht.blockPuts.set(true)
        try {
            assertTrue(alice1.repo.sendGroupMessage(groupId, "One recipient 2/3"))
        } finally {
            gatedDht.blockPuts.set(false)
        }
        assertTrue(dht.storage.isEmpty())
        val soloMsgId = alice1.db.messageDao().getMessagesForContactFlow(groupId).first().single().id
        val soloIds = outboxIds(alice1, soloMsgId)
        assertEquals(3, soloIds.size)

        setOutboxDueOnly(alice1, setOf(soloIds[0]))
        alice1.repo.publishPendingDhtWrites()
        assertNotEquals("SENT_DHT", alice1.db.messageDao().getMessagesForContactFlow(groupId).first().single().status)
        assertEquals("SENDING", alice1.db.messageDao().getMessagesForContactFlow(groupId).first().single().status)
        val soloAfter1 = alice1.repo.getGroupRecipientDeliveries(soloMsgId).single()
        assertEquals("PENDING", soloAfter1.publishStatus)
        assertEquals("UNCONFIRMED", soloAfter1.deliveryStatus)

        setOutboxDueOnly(alice1, setOf(soloIds[1]))
        alice1.repo.publishPendingDhtWrites()
        assertEquals("SENT_DHT", alice1.db.messageDao().getMessagesForContactFlow(groupId).first().single().status)
        val soloAfter2 = alice1.repo.getGroupRecipientDeliveries(soloMsgId).single()
        assertEquals("SENT_DHT", soloAfter2.publishStatus)
        assertEquals("UNCONFIRMED", soloAfter2.deliveryStatus)

        // 2) Two-recipient (Bob + Charlie) 2/3 publish + restart + independent signed-tombstone confirmations.
        clearDhtStorage()
        val group2Id = UUID.randomUUID().toString()
        val g2Bytes = uuidBytes(group2Id)
        val aliceIdBytes = uuidBytes(aliceMemberId)
        val bobIdBytes = uuidBytes(bobMemberId)
        val charlieIdBytes = uuidBytes(charlieMemberId)
        var alice2 = openFilePeer("grp2-alice-${UUID.randomUUID()}.db", AttachmentCoding.TWO_OF_THREE, transport = gatedDht)
        val bob = openInMemoryPeer(AttachmentCoding.OFF)
        val charlie = openInMemoryPeer(AttachmentCoding.THREE_OF_FOUR)

        alice2.db.groupDao().insertOrUpdate(GroupEntity(group2Id, "Team RS", aliceMemberId, aliceChain.copyOf(), 0, 1L))
        alice2.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, bobMemberId, memberName = "Bob", chainKeyIn = bobChain.copyOf(), counterIn = 0))
        alice2.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, charlieMemberId, memberName = "Charlie", chainKeyIn = charlieChain.copyOf(), counterIn = 0))

        bob.db.groupDao().insertOrUpdate(GroupEntity(group2Id, "Team RS", bobMemberId, bobChain.copyOf(), 0, 1L))
        bob.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, aliceMemberId, memberName = "Alice", chainKeyIn = aliceChain.copyOf(), counterIn = 0))

        charlie.db.groupDao().insertOrUpdate(GroupEntity(group2Id, "Team RS", charlieMemberId, charlieChain.copyOf(), 0, 1L))
        charlie.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, aliceMemberId, memberName = "Alice", chainKeyIn = aliceChain.copyOf(), counterIn = 0))

        val bobSlot = RatchetChain.deriveGroupRecipientSlot(aliceChain, 0, g2Bytes, aliceIdBytes, bobIdBytes)
        val charlieSlot = RatchetChain.deriveGroupRecipientSlot(aliceChain, 0, g2Bytes, aliceIdBytes, charlieIdBytes)
        try {
            gatedDht.blockPuts.set(true)
            try {
                assertTrue(alice2.repo.sendGroupMessage(group2Id, "Two recipient 2/3"))
            } finally {
                gatedDht.blockPuts.set(false)
            }
            assertTrue(dht.storage.isEmpty())
            val msgId = alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().id
            val bobOutbox = alice2.db.dhtOutboxDao().getOutboxRecordsForMessageRecipient(msgId, bobMemberId).map { it.id }.sorted()
            val charlieOutbox = alice2.db.dhtOutboxDao().getOutboxRecordsForMessageRecipient(msgId, charlieMemberId).map { it.id }.sorted()
            assertEquals(3, bobOutbox.size)
            assertEquals(3, charlieOutbox.size)

            // 1/3 Bob -> SENDING
            setOutboxDueOnly(alice2, setOf(bobOutbox[0]))
            alice2.repo.publishPendingDhtWrites()
            assertEquals("SENDING", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)

            // 2/3 Bob -> PARTIALLY_PUBLISHED (Bob SENT_DHT/UNCONFIRMED, Charlie PENDING/UNCONFIRMED)
            setOutboxDueOnly(alice2, setOf(bobOutbox[1]))
            alice2.repo.publishPendingDhtWrites()
            assertEquals("PARTIALLY_PUBLISHED", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)
            val afterBob2 = alice2.repo.getGroupRecipientDeliveries(msgId).associateBy { it.recipientMemberId }
            assertEquals("SENT_DHT", afterBob2.getValue(bobMemberId).publishStatus)
            assertEquals("UNCONFIRMED", afterBob2.getValue(bobMemberId).deliveryStatus)
            assertEquals("PENDING", afterBob2.getValue(charlieMemberId).publishStatus)
            assertEquals("UNCONFIRMED", afterBob2.getValue(charlieMemberId).deliveryStatus)

            // Restart Alice and publish remaining Bob shard + 1/3 Charlie -> still PARTIALLY_PUBLISHED.
            alice2 = restartFilePeer(alice2, AttachmentCoding.TWO_OF_THREE)
            setOutboxDueOnly(alice2, setOf(bobOutbox[2], charlieOutbox[0]))
            alice2.repo.publishPendingDhtWrites()
            assertEquals("PARTIALLY_PUBLISHED", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)

            // 2/3 Charlie (plus 3/3) -> SENT_DHT, both UNCONFIRMED.
            setOutboxDueOnly(alice2, setOf(charlieOutbox[1], charlieOutbox[2]))
            alice2.repo.publishPendingDhtWrites()
            assertEquals("SENT_DHT", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)
            val afterBothPublished = alice2.repo.getGroupRecipientDeliveries(msgId).associateBy { it.recipientMemberId }
            assertEquals("UNCONFIRMED", afterBothPublished.getValue(bobMemberId).deliveryStatus)
            assertEquals("UNCONFIRMED", afterBothPublished.getValue(charlieMemberId).deliveryStatus)

            // Bob (OFF) loses shard 0, recovers via RS, and tombstones all 3 shards.
            dropShards(bobSlot.target, bobSlot.edPrivateKeySeed, 0..0)
            assertTrue(bob.repo.pollGroupIncoming(group2Id))
            assertEquals("Two recipient 2/3", bob.db.messageDao().getMessagesForContactFlow(group2Id).first().single().rawTextContent)
            assertEquals(1, alice2.repo.checkGroupRecipientDeliveries(group2Id))
            val afterBobConfirm = alice2.repo.getGroupRecipientDeliveries(msgId).associateBy { it.recipientMemberId }
            assertEquals("DELIVERED", afterBobConfirm.getValue(bobMemberId).deliveryStatus)
            assertEquals("UNCONFIRMED", afterBobConfirm.getValue(charlieMemberId).deliveryStatus)
            assertEquals("SENT_DHT", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)

            // Charlie (3/4) loses shard 0, recovers via RS, and tombstones -> both DELIVERED & message DELIVERED.
            dropShards(charlieSlot.target, charlieSlot.edPrivateKeySeed, 0..0)
            assertTrue(charlie.repo.pollGroupIncoming(group2Id))
            assertEquals("Two recipient 2/3", charlie.db.messageDao().getMessagesForContactFlow(group2Id).first().single().rawTextContent)
            assertEquals(1, alice2.repo.checkGroupRecipientDeliveries(group2Id))
            val afterCharlieConfirm = alice2.repo.getGroupRecipientDeliveries(msgId).associateBy { it.recipientMemberId }
            assertEquals("DELIVERED", afterCharlieConfirm.getValue(bobMemberId).deliveryStatus)
            assertEquals("DELIVERED", afterCharlieConfirm.getValue(charlieMemberId).deliveryStatus)
            assertEquals("DELIVERED", alice2.db.messageDao().getMessagesForContactFlow(group2Id).first().single().status)
        } finally {
            bobSlot.msgKey.fill(0)
            bobSlot.edPrivateKeySeed.fill(0)
            bobSlot.nextChainKey.fill(0)
            charlieSlot.msgKey.fill(0)
            charlieSlot.edPrivateKeySeed.fill(0)
            charlieSlot.nextChainKey.fill(0)
        }
    }

    @Test
    fun `group polling bounds OFF lookahead GETs and recovers missing-shard-0 plus lookahead in one poll`() = runBlocking {
        // 1) Empty 2-remote-member group on OFF receiver: 1 base + 2 skipBase aliases + 6 lookahead (0..6 drop 1) = 9 GETs/member (18 total, down from 42).
        clearDhtStorage()
        val groupId = UUID.randomUUID().toString()
        val aliceMemberId = UUID.randomUUID().toString()
        val bobMemberId = UUID.randomUUID().toString()
        val charlieMemberId = UUID.randomUUID().toString()
        val aliceChain = CryptoUtils.secureRandomBytes(64)
        val bobChain = CryptoUtils.secureRandomBytes(64)
        val charlieChain = CryptoUtils.secureRandomBytes(64)

        val alice = openInMemoryPeer(AttachmentCoding.OFF)
        alice.db.groupDao().insertOrUpdate(GroupEntity(groupId, "Bounded Poll", aliceMemberId, aliceChain.copyOf(), 0, 1L))
        alice.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(groupId, bobMemberId, memberName = "Bob", chainKeyIn = bobChain.copyOf(), counterIn = 0))
        alice.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(groupId, charlieMemberId, memberName = "Charlie", chainKeyIn = charlieChain.copyOf(), counterIn = 0))

        val beforeEmptyPoll = dht.getCalls.get()
        assertFalse(alice.repo.pollGroupIncoming(groupId))
        val emptyPollGets = dht.getCalls.get() - beforeEmptyPoll
        assertEquals(
            "Expected 18 GETs (1 base + 2 aliases + 6 lookahead per member) for 2 empty remote members on OFF receiver",
            18,
            emptyPollGets
        )

        // 2) Single pollGroupIncoming on OFF receiver recovers RS 3/5 msg 0 (missing shards 0..1) AND OFF lookahead msg 1.
        clearDhtStorage()
        val group2Id = UUID.randomUUID().toString()
        val g2Bytes = uuidBytes(group2Id)
        val a2Id = UUID.randomUUID().toString()
        val b2Id = UUID.randomUUID().toString()
        val a2Chain = CryptoUtils.secureRandomBytes(64)
        val b2Chain = CryptoUtils.secureRandomBytes(64)

        val receiver = openInMemoryPeer(AttachmentCoding.OFF)
        val sender = openInMemoryPeer(AttachmentCoding.THREE_OF_FIVE)
        receiver.db.groupDao().insertOrUpdate(GroupEntity(group2Id, "Parallel Wave 2", a2Id, a2Chain.copyOf(), 0, 1L))
        receiver.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, b2Id, memberName = "Sender", chainKeyIn = b2Chain.copyOf(), counterIn = 0))
        sender.db.groupDao().insertOrUpdate(GroupEntity(group2Id, "Parallel Wave 2", b2Id, b2Chain.copyOf(), 0, 1L))
        sender.db.groupMemberDao().insertOrUpdate(GroupMemberEntity(group2Id, a2Id, memberName = "Receiver", chainKeyIn = a2Chain.copyOf(), counterIn = 0))

        val slot0 = RatchetChain.deriveGroupRecipientSlot(b2Chain, 0, g2Bytes, uuidBytes(b2Id), uuidBytes(a2Id))
        try {
            assertTrue(sender.repo.sendGroupMessage(group2Id, "RS 3/5 slot 0"))
            sender.repo.publishPendingDhtWrites()
            dropShards(slot0.target, slot0.edPrivateKeySeed, 0..1)

            sender.settings.setAttachmentCoding(AttachmentCoding.OFF)
            assertTrue(sender.repo.sendGroupMessage(group2Id, "OFF lookahead slot 1"))
            sender.repo.publishPendingDhtWrites()

            assertTrue(receiver.repo.pollGroupIncoming(group2Id))
            val received = receiver.db.messageDao().getMessagesForContactFlow(group2Id).first().map { it.rawTextContent }
            assertTrue("Expected slot 0 RS 3/5 message, got $received", received.contains("RS 3/5 slot 0"))
            assertTrue("Expected slot 1 OFF lookahead message, got $received", received.contains("OFF lookahead slot 1"))
        } finally {
            slot0.msgKey.fill(0)
            slot0.edPrivateKeySeed.fill(0)
            slot0.nextChainKey.fill(0)
        }
    }

    private fun variance(values: List<Int>): Double {
        val mean = values.average()
        return values.sumOf { (it - mean).pow(2) } / values.size
    }
}
