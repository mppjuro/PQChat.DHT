package org.pqchat.dht.data.repository

import android.app.Application
import android.content.Context
import androidx.room.Room
import androidx.sqlite.db.SimpleSQLiteQuery
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.crypto.SqiSignEngine
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.DirectSignatureKey
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.Collections
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class DirectDhtOutboxRestartTest {
    private lateinit var context: Context
    private lateinit var dht: FakeDht
    private lateinit var alice: Peer
    private lateinit var bob: Peer

    private data class Peer(
        val name: String,
        val db: AppDatabase,
        val repository: ChatRepository,
        val transport: InterruptibleDht
    )

    private class InterruptibleDht(private val remote: FakeDht) : DhtClient by remote {
        private val pause = AtomicReference<CompletableDeferred<Unit>?>(null)

        fun pauseAfterNextAcceptedWrite(): CompletableDeferred<Unit> = CompletableDeferred<Unit>().also {
            check(pause.compareAndSet(null, it))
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
            val stored = remote.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            val interrupted = if (stored) pause.getAndSet(null) else null
            if (interrupted != null) {
                interrupted.complete(Unit)
                awaitCancellation()
            }
            return stored
        }
    }

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 37).toByte() }, "AES"))
        dht = FakeDht().also { it.start() }
        alice = openPeer("alice-${UUID.randomUUID()}.db")
        bob = openPeer("bob-${UUID.randomUUID()}.db")
    }

    @After
    fun tearDown() = runBlocking {
        if (::alice.isInitialized) {
            closePeer(alice)
            context.deleteDatabase(alice.name)
        }
        if (::bob.isInitialized) {
            closePeer(bob)
            context.deleteDatabase(bob.name)
        }
        if (::dht.isInitialized) dht.close()
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun `four simulated hours offline and a lost ACK preserve exactly one delivery`() = runBlocking {
        val outbound = Random(53).nextBytes(64)
        val inbound = Random(54).nextBytes(64)
        alice.repository.addContact(ContactEntity("bob", "Bob", outbound, inbound, 0, 0))
        bob.repository.addContact(ContactEntity("alice", "Alice", inbound, outbound, 0, 0, isInitiator = false))
        assertTrue(alice.repository.sendTextMessage("bob", "Offline delivery"))
        val record = checkNotNull(outboxRecord(alice, "direct-message/bob/0"))
        tick(alice)
        val target = CryptoUtils.toHex(record.target)
        // Age the stored replica without sleeping or changing the host clock.
        dht.storage.compute(target) { _, entry ->
            checkNotNull(entry).copy(storedAt = System.currentTimeMillis() - 4 * 3_600_000L, ttlMs = 3_600_000L)
        }
        bob = restart(bob)
        assertFalse(bob.repository.pollContactIncoming("alice"))
        assertNull(dht.storage[target])
        assertTrue(hasOutboxRow(alice, record.id))
        alice = restart(alice)
        retryNow(alice, record.id)
        tick(alice)
        assertStoredBytes(record)
        assertTrue(bob.repository.pollContactIncoming("alice"))
        val ack = checkNotNull(outboxRecord(bob, "direct-ack/alice/0"))
        interruptAfterPut(bob)
        assertNotNull(dht.storage.remove(CryptoUtils.toHex(ack.target)))
        assertEquals(0, alice.repository.checkPendingAcks("bob"))
        assertTrue(hasOutboxRow(alice, record.id))
        bob = restart(bob)
        retryNow(bob, ack.id)
        tick(bob)
        assertEquals(1, alice.repository.checkPendingAcks("bob"))
        assertFalse(hasOutboxRow(alice, record.id))
        assertEquals("Offline delivery", bob.db.messageDao().getMessagesForContactFlow("alice").first().single().rawTextContent)
    }

    @Test
    fun `SQIsign text and ACK survive restarts before and after the network PUT`() = runBlocking {
        val aToB = Random(21).nextBytes(64)
        val bToA = Random(39).nextBytes(64)
        alice.repository.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.repository.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false, isVerified = true))
        alice.repository.settingsManager = AppSettingsManager().apply {
            setSignDirectText(true)
            setStrictPoissonShapingEnabled(true)
            setAttachmentCoding(AttachmentCoding.OFF)
        }

        assertTrue(alice.repository.sendTextMessage("bob", "A single durable message"))
        val original = checkNotNull(outboxRecord(alice, "direct-message/bob/0"))
        assertEquals(904, Bencode.encode(original.value.raw).size)
        assertEquals(1, alice.repository.getContact("bob")?.counterOut)
        assertTrue(dht.storage.isEmpty())
        alice = restart(alice)

        interruptAfterPut(alice)
        assertStoredBytes(original)
        alice = restart(alice)
        retryNow(alice, original.id)
        assertEquals(900, tick(alice).payloadSize)
        assertStoredBytes(original)
        assertTrue(hasOutboxRow(alice, original.id))
        assertEquals(1, alice.repository.getContact("bob")?.counterOut)

        assertTrue(bob.repository.pollContactIncoming("alice"))
        assertSingleDelivery()
        val ack = checkNotNull(outboxRecord(bob, "direct-ack/alice/0"))
        assertNull(dht.storage[CryptoUtils.toHex(ack.target)])
        bob = restart(bob)

        interruptAfterPut(bob)
        assertStoredBytes(ack)
        bob = restart(bob)
        retryNow(bob, ack.id)
        assertEquals(900, tick(bob).payloadSize)
        assertStoredBytes(ack)
        bob.repository.pollContactIncoming("alice")
        assertSingleDelivery()

        assertEquals(1, alice.repository.checkPendingAcks("bob"))
        assertFalse(hasOutboxRow(alice, original.id))
        val sent = alice.db.messageDao().getMessagesForContactFlow("bob").first().single()
        assertEquals(0, sent.seqNum)
        assertEquals("DELIVERED", sent.status)
        assertEquals(1, alice.repository.getContact("bob")?.counterOut)
    }

    @Test
    fun `SQIsign text with Reed-Solomon 3-of-5 survives restarts and recovers without shard 0 on default OFF receiver`() = runBlocking {
        val aToB = Random(27).nextBytes(64)
        val bToA = Random(43).nextBytes(64)
        alice.repository.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.repository.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false, isVerified = true))
        alice.repository.settingsManager = AppSettingsManager().apply {
            setSignDirectText(true)
            setStrictPoissonShapingEnabled(true)
            setAttachmentCoding(AttachmentCoding.THREE_OF_FIVE)
        }
        bob.repository.settingsManager = AppSettingsManager().apply {
            setStrictPoissonShapingEnabled(true)
            setAttachmentCoding(AttachmentCoding.OFF)
        }

        val slot0 = org.pqchat.dht.protocol.RatchetChain.deriveSlot(aToB, 0)
        try {
            assertTrue(alice.repository.sendTextMessage("bob", "Signed RS 3-of-5 message"))
            val shards = (0 until 5).map { idx ->
                checkNotNull(outboxRecord(alice, "direct-message/bob/0/s$idx"))
            }
            assertTrue(shards.all { it.requiredShards == 3 && it.totalShards == 5 })
            alice = restart(alice)
            alice.repository.settingsManager = AppSettingsManager().apply {
                setSignDirectText(true)
                setStrictPoissonShapingEnabled(true)
                setAttachmentCoding(AttachmentCoding.THREE_OF_FIVE)
            }
            repeat(5) { tick(alice) }
            assertEquals(5, dht.storage.size)

            // Drop shard 0 and shard 1 so receiver must recover via RS parity under default OFF setting.
            dht.storage.remove(CryptoUtils.toHex(slot0.target))
            dht.storage.remove(
                CryptoUtils.toHex(
                    org.pqchat.dht.protocol.WholeRecordCoding.target(slot0.target, slot0.edPrivateKeySeed, 1)
                )
            )
            assertTrue(bob.repository.pollContactIncoming("alice"))
            val received = bob.db.messageDao().getMessagesForContactFlow("alice").first().single()
            assertEquals("Signed RS 3-of-5 message", received.rawTextContent)
            assertTrue(received.sqiSignVerified)

            assertEquals(900, tick(bob).payloadSize)
            assertEquals(1, alice.repository.checkPendingAcks("bob"))
            val sent = alice.db.messageDao().getMessagesForContactFlow("bob").first().single()
            assertEquals("DELIVERED", sent.status)
            for (idx in 0 until 5) {
                assertFalse(hasOutboxRow(alice, "direct-message/bob/0/s$idx"))
            }
        } finally {
            slot0.msgKey.fill(0)
            slot0.edPrivateKeySeed.fill(0)
            slot0.nextChainKey.fill(0)
        }
    }

    @Test
    fun `SAS gates the badge and a changed signing key cannot replace the persisted pin`() = runBlocking {
        val aToB = Random(21).nextBytes(64)
        val bToA = Random(39).nextBytes(64)
        alice.repository.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.repository.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false))
        alice.repository.settingsManager = AppSettingsManager().apply {
            setSignDirectText(true)
            setStrictPoissonShapingEnabled(true)
        }

        assertTrue(alice.repository.sendTextMessage("bob", "Before SAS"))
        tick(alice)
        assertTrue(bob.repository.pollContactIncoming("alice"))
        assertFalse(bob.db.messageDao().getMessagesForContactFlow("alice").first().single().sqiSignVerified)
        assertNull(bob.db.directSignatureKeyDao().get("alice", inbound = true))

        bob.repository.setContactVerified("alice", true)
        assertTrue(alice.repository.sendTextMessage("bob", "After SAS"))
        tick(alice)
        assertTrue(bob.repository.pollContactIncoming("alice"))
        val pin = checkNotNull(bob.db.directSignatureKeyDao().get("alice", inbound = true)).keyBytes.raw
        bob = restart(bob)
        assertTrue(bob.db.messageDao().getMessagesForContactFlow("alice").first()
            .single { it.seqNum == 1 }.sqiSignVerified)

        // Simulate the peer installing a different local signing key for the same ratchet.
        alice.db.openHelper.writableDatabase.execSQL("DELETE FROM direct_signature_keys WHERE contactId = 'bob' AND inbound = 0")
        val replacement = SqiSignEngine.generateKeyPair()
        try {
            assertNotEquals(-1L, alice.db.directSignatureKeyDao().insert(DirectSignatureKey.bind("bob", false, replacement)))
        } finally {
            replacement.fill(0)
        }
        assertTrue(alice.repository.sendTextMessage("bob", "Different signer"))
        tick(alice)
        assertFalse(bob.repository.pollContactIncoming("alice"))
        assertEquals(2, bob.repository.getContact("alice")?.counterIn)
        assertEquals(2, bob.db.messageDao().getMessagesForContactFlow("alice").first().size)
        assertArrayEquals(pin, checkNotNull(bob.db.directSignatureKeyDao().get("alice", inbound = true)).keyBytes.raw)
    }

    @Test
    fun `SQIsign preferences independently authenticate sketches and text`() = runBlocking {
        val aToB = Random(21).nextBytes(64)
        val bToA = Random(39).nextBytes(64)
        alice.repository.addContact(ContactEntity("bob", "Bob", aToB, bToA, 0, 0))
        bob.repository.addContact(ContactEntity("alice", "Alice", bToA, aToB, 0, 0, isInitiator = false, isVerified = true))
        val settings = AppSettingsManager().apply {
            setSignDirectSketch(true)
            setStrictPoissonShapingEnabled(true)
        }
        alice.repository.settingsManager = settings
        val sketch = org.pqchat.dht.media.VectorSketchCodec.VectorSketch(strokes = List(25) { stroke ->
            org.pqchat.dht.media.VectorSketchCodec.SketchStroke(stroke % 6, 1, List(20) { index ->
                org.pqchat.dht.media.VectorSketchCodec.SketchPoint(index / 20f, ((index * 17 + stroke * 13) % 97) / 97f)
            })
        })

        assertTrue(alice.repository.sendTextMessage("bob", "Unsigned text"))
        tick(alice)
        assertTrue(alice.repository.sendVectorSketch("bob", sketch, 60L, 0, 0))
        tick(alice)
        settings.setSignDirectSketch(false)
        settings.setSignDirectText(true)
        assertTrue(alice.repository.sendVectorSketch("bob", sketch))
        tick(alice)
        assertTrue(alice.repository.sendTextMessage("bob", "Signed text"))
        tick(alice)

        assertTrue(bob.repository.pollContactIncoming("alice"))
        val received = bob.db.messageDao().getMessagesForContactFlow("alice").first().sortedBy { it.seqNum }
        assertEquals(4, received.size)
        assertEquals(listOf(false, true, false, true), received.map { it.sqiSignVerified })
        val signedSketch = received[1]
        assertNotNull(org.pqchat.dht.media.VectorSketchCodec.parseWireText(signedSketch.rawTextContent))
        assertEquals(60L, signedSketch.rawEphemeralTtlSeconds)
        assertEquals(0, signedSketch.rawReplyToSeqNum)
    }

    @Test
    fun `direct outbox drains concurrently with priority`() = runBlocking {
        val dbName = "p.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, dbName).build()
        val putOrder = Collections.synchronizedList(mutableListOf<String>())
        val inFlight = AtomicInteger(0)
        val maxConcurrent = AtomicInteger(0)
        val recordingTransport = object : DhtClient by dht {
            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                val active = inFlight.incrementAndGet()
                maxConcurrent.updateAndGet { prev -> maxOf(prev, active) }
                putOrder.add(CryptoUtils.toHex(target))
                try {
                    delay(20)
                    return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
                } finally {
                    inFlight.decrementAndGet()
                }
            }
        }
        val repo = ChatRepository(db, recordingTransport, isStrictPoissonShapingEnabled = false).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        try {
            // Allow repository init's initial empty pushDue() to finish before seeding the outbox.
            delay(100)
            val payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x42 }
            val records = mutableListOf<DhtOutboxRecord>()
            for (i in 0 until 140) {
                val seed = CryptoUtils.secureRandomBytes(32)
                val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                records.add(
                    DhtOutboxRecord.signed(
                        id = "group-data/g1/1/$i/0",
                        messageId = null,
                        target = target,
                        value = payload,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = seed,
                        packetClass = PacketClass.GROUP_MESSAGE.name,
                        nextAttemptAt = 0L,
                        deadline = System.currentTimeMillis() + 60_000L,
                        remainingAttempts = 4
                    )
                )
            }
            val directSeed = CryptoUtils.secureRandomBytes(32)
            val directKp = Ed25519Engine.generateKeyPairFromSeed(directSeed)
            val directTarget = Ed25519Engine.computeTarget(directKp.publicKey)
            val directTargetHex = CryptoUtils.toHex(directTarget)
            records.add(
                DhtOutboxRecord.signed(
                    id = "direct-message/bob/999",
                    messageId = null,
                    target = directTarget,
                    value = payload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = directSeed,
                    packetClass = PacketClass.DIRECT_MESSAGE.name,
                    nextAttemptAt = 10L,
                    deadline = System.currentTimeMillis() + 60_000L,
                    remainingAttempts = 4
                )
            )
            db.dhtOutboxDao().insertAll(records)

            repo.publishPendingDhtWrites()

            assertEquals(141, putOrder.size)
            assertEquals(directTargetHex, putOrder.first())
            assertTrue("Expected concurrent direct outbox dispatch, got maxConcurrent=${maxConcurrent.get()}", maxConcurrent.get() > 1)
            assertTrue("Direct outbox concurrency should remain bounded", maxConcurrent.get() <= 6)
        } finally {
            repo.closeAndJoin()
            db.close()
            context.deleteDatabase(dbName)
        }
    }

    @Test
    fun `epoch rotation defers old epoch outbox and drains new epoch without starvation`() = runBlocking {
        val dbName = "epoch-defer.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, dbName).build()
        val now = System.currentTimeMillis()
        val payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x42 }
        fun groupRecord(epoch: Int, counter: Int, nextAttemptAt: Long): DhtOutboxRecord {
            val seed = CryptoUtils.secureRandomBytes(32)
            val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
            try {
                return DhtOutboxRecord.signed(
                    id = "group-data/g1/$epoch/$counter/0",
                    messageId = null,
                    target = Ed25519Engine.computeTarget(pair.publicKey),
                    value = payload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = seed,
                    packetClass = PacketClass.GROUP_MESSAGE.name,
                    nextAttemptAt = nextAttemptAt,
                    deadline = now + 60_000L,
                    remainingAttempts = 4
                )
            } finally {
                pair.seed.fill(0)
                seed.fill(0)
            }
        }

        val epoch1Records = List(140) { counter ->
            groupRecord(1, counter, if (counter % 2 == 0) now - 1_000L else now + 2_000L)
        }
        val epoch1Targets = epoch1Records.map { CryptoUtils.toHex(it.target) }.toSet()
        val epoch2Records = List(3) { groupRecord(2, it, now) }
        val epoch2Targets = epoch2Records.map { CryptoUtils.toHex(it.target) }.toSet()
        val oldEpochSends = AtomicInteger()
        val oldEpochInFlight = CompletableDeferred<Unit>()
        val releaseWrites = CompletableDeferred<Unit>()
        val putOrder = Collections.synchronizedList(mutableListOf<String>())
        val recordingTransport = object : DhtClient by dht {
            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                val targetHex = CryptoUtils.toHex(target)
                if (targetHex in epoch1Targets) {
                    if (oldEpochSends.incrementAndGet() == 6) oldEpochInFlight.complete(Unit)
                    releaseWrites.await()
                }
                putOrder.add(targetHex)
                return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }
        val repo = ChatRepository(db, recordingTransport, isStrictPoissonShapingEnabled = false).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        try {
            val outbox = db.dhtOutboxDao()
            outbox.insertAll(epoch1Records)
            coroutineScope {
                launch { repo.publishPendingDhtWrites() }
                try {
                    withTimeout(10_000L) { oldEpochInFlight.await() }
                    val rotationTime = System.currentTimeMillis()
                    val retryAt = rotationTime + 15_000L
                    outbox.deferByIdPrefix("group-data/g1/1/%", retryAt)
                    assertTrue(outbox.getDue(rotationTime + 10_000L, 200).isEmpty())
                    val resumed = outbox.getDue(retryAt, 200)
                    assertEquals(epoch1Records.size - 6, resumed.count { it.remainingAttempts == 4 })
                    outbox.insertAll(epoch2Records)
                    launch { repo.publishPendingDhtWrites() }
                } finally {
                    releaseWrites.complete(Unit)
                }
            }

            assertEquals("Only writes underway at rotation may finish for the old epoch", 6, oldEpochSends.get())
            assertEquals(epoch2Targets, putOrder.filter { it in epoch2Targets }.toSet())
            assertEquals(9, putOrder.size)
        } finally {
            repo.closeAndJoin()
            db.close()
            context.deleteDatabase(dbName)
        }
    }

    @Test
    fun `superseded epoch records sort below active epoch even after defer expires`() = runBlocking {
        val dbName = "epoch-sort.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, dbName).build()
        val now = System.currentTimeMillis()
        val groupId = "g-sort"
        val payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x42 }
        fun groupRecord(epoch: Int, counter: Int, nextAttemptAt: Long): DhtOutboxRecord {
            val seed = CryptoUtils.secureRandomBytes(32)
            val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
            try {
                return DhtOutboxRecord.signed(
                    id = "group-data/$groupId/$epoch/$counter/0",
                    messageId = null,
                    target = Ed25519Engine.computeTarget(pair.publicKey),
                    value = payload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = seed,
                    packetClass = PacketClass.GROUP_MESSAGE.name,
                    nextAttemptAt = nextAttemptAt,
                    deadline = now + 120_000L,
                    remainingAttempts = 4
                )
            } finally {
                pair.seed.fill(0)
                seed.fill(0)
            }
        }

        val putOrder = Collections.synchronizedList(mutableListOf<String>())
        val recordingTransport = object : DhtClient by dht {
            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                putOrder.add(CryptoUtils.toHex(target))
                return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }
        val repo = ChatRepository(db, recordingTransport, isStrictPoissonShapingEnabled = false).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        try {
            delay(100)
            db.groupDao().insertOrUpdate(
                GroupEntity(
                    groupId = groupId,
                    groupName = "Epoch Sort Group",
                    myMemberId = UUID.randomUUID().toString(),
                    myChainKeyOut = CryptoUtils.secureRandomBytes(64),
                    myCounterOut = 0,
                    groupEpoch = 2L,
                    createdAt = now,
                    lastActive = now,
                    isActive = true
                )
            )
            // Epoch 1 records have older nextAttemptAt and lexicographically smaller IDs than Epoch 2,
            // simulating an expired defer window after rekey.
            val epoch1Records = List(60) { counter -> groupRecord(1, counter, now - 10_000L) }
            val epoch2Records = List(3) { counter -> groupRecord(2, counter, now) }
            val epoch2Targets = epoch2Records.map { CryptoUtils.toHex(it.target) }.toSet()
            db.dhtOutboxDao().insertAll(epoch1Records + epoch2Records)

            repo.publishPendingDhtWrites()

            assertEquals(63, putOrder.size)
            assertEquals(
                "Active epoch 2 records must drain before superseded epoch 1 records",
                epoch2Targets,
                putOrder.take(3).toSet()
            )
        } finally {
            repo.closeAndJoin()
            db.close()
            context.deleteDatabase(dbName)
        }
    }

    @Test
    fun `durable group poll close retries transient put failure`() = runBlocking {
        val dbAliceName = "poll-retry-alice.db"
        val dbBobName = "poll-retry-bob.db"
        val aliceDb = Room.databaseBuilder(context, AppDatabase::class.java, dbAliceName).build()
        val bobDb = Room.databaseBuilder(context, AppDatabase::class.java, dbBobName).build()

        val failNextPut = AtomicBoolean(false)
        val flakyAliceDht = object : DhtClient by dht {
            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                if (failNextPut.compareAndSet(true, false)) {
                    return false
                }
                return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }
        val aliceRepo = ChatRepository(aliceDb, flakyAliceDht, isStrictPoissonShapingEnabled = false).apply {
            isFastTestMode = true
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        val bobRepo = ChatRepository(bobDb, dht, isStrictPoissonShapingEnabled = false).apply {
            isFastTestMode = true
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        try {
            val now = System.currentTimeMillis()
            val groupId = UUID.randomUUID().toString()
            val aliceMemberId = UUID.randomUUID().toString()
            val bobMemberId = UUID.randomUUID().toString()
            val aliceKey = CryptoUtils.secureRandomBytes(64)
            val bobKey = CryptoUtils.secureRandomBytes(64)

            aliceDb.groupDao().insertOrUpdate(
                GroupEntity(groupId, "Poll Retry Group", aliceMemberId, aliceKey.copyOf(), 0, 1L, now, now, true)
            )
            aliceDb.groupMemberDao().insertOrUpdate(
                GroupMemberEntity(groupId, bobMemberId, null, "Bob", bobKey.copyOf(), 0, joinedAt = now, isActive = true)
            )
            bobDb.groupDao().insertOrUpdate(
                GroupEntity(groupId, "Poll Retry Group", bobMemberId, bobKey.copyOf(), 0, 1L, now, now, true)
            )
            bobDb.groupMemberDao().insertOrUpdate(
                GroupMemberEntity(groupId, aliceMemberId, null, "Alice", aliceKey.copyOf(), 0, joinedAt = now, isActive = true)
            )

            val pollId = aliceRepo.createGroupPoll(groupId, "Ship fix?", listOf("Yes", "No"), isMultiChoice = false)
            assertNotNull(pollId)
            bobRepo.pollGroupIncoming(groupId)
            val createdPoll = bobDb.pollDao().getPoll(pollId!!)
            assertNotNull("Bob must receive initial GroupPollCreate", createdPoll)
            assertFalse(createdPoll!!.isClosed)

            failNextPut.set(true)
            assertTrue(aliceRepo.closeGroupPoll(groupId, pollId))

            bobRepo.pollGroupIncoming(groupId)
            assertFalse("Poll close has not yet reached DHT after transient failure", bobDb.pollDao().getPoll(pollId)!!.isClosed)

            aliceDb.openHelper.writableDatabase.execSQL(
                "UPDATE dht_outbox SET nextAttemptAt = 0 WHERE id LIKE ?",
                arrayOf("group-data/$groupId/%/poll-close")
            )
            aliceRepo.publishPendingDhtWrites()
            bobRepo.pollGroupIncoming(groupId)
            assertTrue("Bob must observe Closed poll after durable outbox retry", bobDb.pollDao().getPoll(pollId)!!.isClosed)
        } finally {
            aliceRepo.closeAndJoin()
            bobRepo.closeAndJoin()
            aliceDb.close()
            bobDb.close()
            context.deleteDatabase(dbAliceName)
            context.deleteDatabase(dbBobName)
        }
    }

    private fun openPeer(name: String): Peer {
        val database = Room.databaseBuilder(context, AppDatabase::class.java, name).build()
        val transport = InterruptibleDht(dht)
        val repository = ChatRepository(database, transport, isStrictPoissonShapingEnabled = true).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        return Peer(name, database, repository, transport)
    }

    private suspend fun closePeer(peer: Peer) {
        peer.repository.closeAndJoin()
        peer.db.close()
    }

    private suspend fun restart(peer: Peer): Peer {
        closePeer(peer)
        return openPeer(peer.name)
    }

    private suspend fun outboxRecord(peer: Peer, id: String): DhtOutboxRecord? =
        peer.db.dhtOutboxDao().getDue(System.currentTimeMillis() + 2 * 60 * 60 * 1000L, 10).singleOrNull { it.id == id }

    private fun hasOutboxRow(peer: Peer, id: String): Boolean =
        peer.db.openHelper.readableDatabase.query(
            SimpleSQLiteQuery("SELECT 1 FROM dht_outbox WHERE id = ?", arrayOf(id))
        ).use { it.moveToFirst() }

    private suspend fun retryNow(peer: Peer, id: String) {
        assertNotNull(outboxRecord(peer, id))
        peer.db.openHelper.writableDatabase.execSQL("UPDATE dht_outbox SET nextAttemptAt = 0 WHERE id = ?", arrayOf(id))
    }

    private fun generator(peer: Peer) = PoissonTrafficGenerator(
        dhtLeafNode = peer.transport,
        outboundPoissonQueue = peer.repository.outboundPoissonQueue,
        researchTelemetryProvider = { null },
        strictShapingEnabled = { true }
    ).apply { isFastMode = true }

    private suspend fun tick(peer: Peer): PoissonTrafficGenerator.CoverEvent {
        peer.repository.publishPendingDhtWrites()
        val before = dht.putCalls.get()
        val event = generator(peer).use { it.processCoverTrafficTick() }
        assertEquals(before + 1, dht.putCalls.get())
        return event
    }

    private suspend fun interruptAfterPut(peer: Peer) = coroutineScope {
        peer.repository.publishPendingDhtWrites()
        val accepted = peer.transport.pauseAfterNextAcceptedWrite()
        generator(peer).use { generator ->
            val publication = launch { generator.processCoverTrafficTick() }
            try {
                withTimeout(5_000) { accepted.await() }
            } finally {
                publication.cancelAndJoin()
            }
        }
    }

    private fun assertStoredBytes(record: DhtOutboxRecord) {
        val stored = checkNotNull(dht.storage[CryptoUtils.toHex(record.target)]?.item)
        assertEquals(record.seq, stored.seq)
        assertArrayEquals(record.value.raw, stored.v)
        assertArrayEquals(record.publicKey, stored.k)
        assertArrayEquals(record.signature, stored.sig)
    }

    private suspend fun assertSingleDelivery() {
        val received = bob.db.messageDao().getMessagesForContactFlow("alice").first().single()
        assertEquals("A single durable message", received.rawTextContent)
        assertTrue(received.sqiSignVerified)
        assertEquals(0, received.seqNum)
        assertEquals(1, bob.repository.getContact("alice")?.counterIn)
    }

    private data class OutboxRowSnapshot(
        val id: String,
        val targetHex: String,
        val nextAttemptAt: Long,
        val remainingAttempts: Int
    )

    private fun readOutboxRows(db: AppDatabase): List<OutboxRowSnapshot> =
        db.openHelper.readableDatabase.query(
            SimpleSQLiteQuery("SELECT id, target, nextAttemptAt, remainingAttempts FROM dht_outbox ORDER BY id")
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) {
                    add(
                        OutboxRowSnapshot(
                            id = cursor.getString(0),
                            targetHex = CryptoUtils.toHex(cursor.getBlob(1)),
                            nextAttemptAt = cursor.getLong(2),
                            remainingAttempts = cursor.getInt(3)
                        )
                    )
                }
            }
        }

    @Test
    fun `weak live PUT activates disjoint fallback immediately and schedules short retry`() = runBlocking {
        val dbName = "weak-live-put-${UUID.randomUUID()}.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, dbName).build()
        val putTargets = Collections.synchronizedList(mutableListOf<String>())
        val liveTransport = object : DhtClient by dht {
            private val perTarget = java.util.concurrent.ConcurrentHashMap<String, DhtOpMetrics>()
            override fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics =
                perTarget[CryptoUtils.toHex(target)] ?: dht.lastOperationMetrics

            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                val hex = CryptoUtils.toHex(target)
                putTargets.add(hex)
                perTarget[hex] = DhtOpMetrics(
                    nodesQueried = 64,
                    nodesResponded = 14,
                    lookupHops = 6,
                    tokensReceived = 14,
                    putNodesAttempted = 14,
                    putNodesSucceeded = 2,
                    isLiveNetwork = true
                )
                return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }
        val repo = ChatRepository(db, liveTransport, isStrictPoissonShapingEnabled = false).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
        }
        try {
            val aToB = Random(91).nextBytes(64)
            val bToA = Random(92).nextBytes(64)
            repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))

            val beforeSend = System.currentTimeMillis()
            assertTrue(repo.sendTextMessage("bob", "Weak live replica test"))
            delay(150L)

            val rows = readOutboxRows(db)
            val primary = rows.single { it.id == "direct-message/bob/0" }
            val fallback = rows.single { it.id == "direct-message/bob/0/fallback-1" }

            assertTrue(
                "Both primary and disjoint fallback-1 slots must be published in the same pass",
                putTargets.contains(primary.targetHex) &&
                    putTargets.contains(fallback.targetHex)
            )
            assertNotEquals(primary.targetHex, fallback.targetHex)
            assertTrue(
                "Weak live PUT must schedule a short retry (<= 30s), not 90m; got ${primary.nextAttemptAt - beforeSend}ms",
                primary.nextAttemptAt <= beforeSend + 30_000L
            )
        } finally {
            repo.closeAndJoin()
            db.close()
            context.deleteDatabase(dbName)
        }
    }

    @Test
    fun `healthy initial live PUT skips fallback and schedules single early refresh before 90m`() = runBlocking {
        val dbName = "healthy-live-put-${UUID.randomUUID()}.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, dbName).build()
        val putTargets = Collections.synchronizedList(mutableListOf<String>())
        val liveTransport = object : DhtClient by dht {
            private val perTarget = java.util.concurrent.ConcurrentHashMap<String, DhtOpMetrics>()
            override fun lastPutMetricsForTarget(target: ByteArray): DhtOpMetrics =
                perTarget[CryptoUtils.toHex(target)] ?: dht.lastOperationMetrics

            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                val hex = CryptoUtils.toHex(target)
                putTargets.add(hex)
                perTarget[hex] = DhtOpMetrics(
                    nodesQueried = 64,
                    nodesResponded = 18,
                    lookupHops = 5,
                    tokensReceived = 16,
                    putNodesAttempted = 14,
                    putNodesSucceeded = 6,
                    isLiveNetwork = true
                )
                return dht.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }
        val repo = ChatRepository(db, liveTransport, isStrictPoissonShapingEnabled = false).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
        }
        try {
            val aToB = Random(93).nextBytes(64)
            val bToA = Random(94).nextBytes(64)
            repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))

            val t1 = System.currentTimeMillis()
            assertTrue(repo.sendTextMessage("bob", "Healthy live replica test"))
            delay(150L)

            val allRows = readOutboxRows(db)
            val primaryAfterFirst = allRows.single { it.id == "direct-message/bob/0" }
            val fallbackAfterFirst = allRows.single { it.id == "direct-message/bob/0/fallback-1" }
            assertEquals(1, putTargets.size)
            assertEquals(primaryAfterFirst.targetHex, putTargets.single())
            assertEquals("Dormant fallback-1 must remain unactivated on healthy PUT", Long.MAX_VALUE, fallbackAfterFirst.nextAttemptAt)
            assertEquals(255, primaryAfterFirst.remainingAttempts)
            assertTrue(
                "First healthy non-strict live PUT should schedule ~45s early refresh; got ${primaryAfterFirst.nextAttemptAt - t1}ms",
                primaryAfterFirst.nextAttemptAt in (t1 + 35_000L)..(t1 + 60_000L)
            )

            // Trigger second publish -> should transition to 90m refresh interval
            val t2 = System.currentTimeMillis()
            db.openHelper.writableDatabase.execSQL(
                "UPDATE dht_outbox SET nextAttemptAt = 0 WHERE id = 'direct-message/bob/0'"
            )
            repo.publishPendingDhtWrites()
            val primaryAfterSecond = readOutboxRows(db)
                .single { it.id == "direct-message/bob/0" }
            assertEquals(254, primaryAfterSecond.remainingAttempts)
            assertTrue(
                "Second healthy live PUT should schedule ~90m refresh; got ${primaryAfterSecond.nextAttemptAt - t2}ms",
                primaryAfterSecond.nextAttemptAt >= t2 + 85 * 60 * 1000L
            )
        } finally {
            repo.closeAndJoin()
            db.close()
            context.deleteDatabase(dbName)
        }
    }
}
