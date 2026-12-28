package org.pqchat.dht.traffic

import android.app.Application
import android.content.Context
import androidx.room.Room
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.RecordingDhtClient
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.service.PollingScheduler
import org.pqchat.dht.ui.util.BatteryOptimizationHelper
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.Security
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class StrictPoissonEnforcementTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupBouncyCastle() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private lateinit var context: Context
    private lateinit var fakeDht: FakeDht
    private val openDbs = mutableListOf<Pair<String, AppDatabase>>()
    private val openRepos = mutableListOf<ChatRepository>()

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it * 7 + 19).toByte() }, "AES"))
        fakeDht = FakeDht().also { it.start() }
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
    }

    @After
    fun tearDown() = runBlocking {
        for (repo in openRepos.asReversed()) {
            repo.close()
        }
        openRepos.clear()
        for ((name, db) in openDbs.asReversed()) {
            db.close()
            context.deleteDatabase(name)
        }
        openDbs.clear()
        fakeDht.stop()
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
        KeystoreCrypto.resetForTesting()
    }

    private fun openDb(prefix: String): Pair<String, AppDatabase> {
        val name = "$prefix-${UUID.randomUUID()}.db"
        val db = Room.databaseBuilder(context, AppDatabase::class.java, name).build()
        return (name to db).also { openDbs.add(it) }
    }

    private fun openRepo(
        db: AppDatabase,
        transport: DhtClient,
        ackQueue: PendingAckQueue = PendingAckQueue(),
        outboundQueue: OutboundPoissonQueue = OutboundPoissonQueue(),
        blindPool: BlindRepublishPool = BlindRepublishPool(),
        strict: Boolean = true,
        settingsManager: AppSettingsManager = AppSettingsManager().apply {
            setStrictPoissonShapingEnabled(strict)
        }
    ): ChatRepository = ChatRepository(
        database = db,
        dhtLeafNode = transport,
        pendingAckQueue = ackQueue,
        blindRepublishPool = blindPool,
        outboundPoissonQueue = outboundQueue,
        isStrictPoissonShapingEnabled = strict,
        settingsManager = settingsManager
    ).apply {
        enableDecoyGets = false
        researchTelemetryProvider = { null }
    }.also { openRepos.add(it) }

    private fun newGenerator(
        transport: DhtClient,
        repo: ChatRepository,
        ackQueue: PendingAckQueue,
        outboundQueue: OutboundPoissonQueue,
        blindPool: BlindRepublishPool = repo.blindRepublishPool,
        clockMs: () -> Long = { System.currentTimeMillis() },
        fastMode: Boolean = true
    ): PoissonTrafficGenerator = PoissonTrafficGenerator(
        dhtLeafNode = transport,
        lambda = 1.0 / 60.0,
        pendingAckQueue = ackQueue,
        outboundPoissonQueue = outboundQueue,
        blindRepublishPool = blindPool,
        strictShapingEnabled = repo::isStrictPoissonShaping,
        researchTelemetryProvider = { null },
        clock = clockMs,
        onBeforeTickRefill = { repo.publishPendingDhtWrites() }
    ).apply {
        isFastMode = fastMode
    }

    private suspend fun addPair(
        aliceRepo: ChatRepository,
        bobRepo: ChatRepository,
        aliceId: String = "alice",
        bobId: String = "bob"
    ) {
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        aliceRepo.addContact(ContactEntity(bobId, "Peer B", aToB.copyOf(), bToA.copyOf(), 0, 0, isInitiator = true, isVerified = true))
        bobRepo.addContact(ContactEntity(aliceId, "Peer A", bToA.copyOf(), aToB.copyOf(), 0, 0, isInitiator = false, isVerified = true))
    }

    @Test
    fun `ack receipt and tombstone emit zero writes between two Poisson ticks`() = runBlocking {
        val clock = AtomicLong(1_000_000L)
        val aliceRec = RecordingDhtClient(fakeDht, clockMs = { clock.get() })
        val bobRec = RecordingDhtClient(fakeDht, clockMs = { clock.get() })
        val (_, aliceDb) = openDb("alice-ack")
        val (_, bobDb) = openDb("bob-ack")
        val aliceAck = PendingAckQueue()
        val aliceOut = OutboundPoissonQueue()
        val bobAck = PendingAckQueue()
        val bobOut = OutboundPoissonQueue()
        val aliceRepo = openRepo(aliceDb, aliceRec, aliceAck, aliceOut)
        val bobRepo = openRepo(bobDb, bobRec, bobAck, bobOut)
        addPair(aliceRepo, bobRepo)

        val aliceGen = newGenerator(aliceRec, aliceRepo, aliceAck, aliceOut, clockMs = { clock.get() })
        val bobGen = newGenerator(bobRec, bobRepo, bobAck, bobOut, clockMs = { clock.get() })
        try {
            assertTrue(aliceRepo.sendTextMessage("bob", "Strict tick message"))
            assertEquals("No write before tick 1", 0, aliceRec.writeCount)

            // Tick 1: Alice emits message 0 (write #1)
            val tick1 = aliceGen.processCoverTrafficTick()
            assertTrue(tick1.isFirstSend)
            assertEquals(1, aliceRec.writeCount)

            // Bob polls and receives -> ACK must NOT be written immediately
            assertTrue(bobRepo.pollContactIncoming("alice"))
            assertEquals("Receiving must not write outside ticks", 0, bobRec.writeCount)

            // Bob tick 1 emits Cover ACK
            val bobTick1 = bobGen.processCoverTrafficTick()
            assertTrue(bobTick1.isAck)
            assertEquals(1, bobRec.writeCount)

            val writesBeforeCheck = aliceRec.writeCount
            assertEquals(1, aliceRepo.checkPendingAcks("bob"))
            assertEquals(
                "Unexpected DHT write between two Poisson ticks after checkPendingAcks",
                writesBeforeCheck,
                aliceRec.writeCount
            )

            // Also verify piggybacked ACK queues tombstone instead of immediate PUT
            val sentMsg = aliceDb.messageDao().getMessagesForContactFlow("bob").first().single()
            assertEquals("DELIVERED", sentMsg.status)
            assertNotNull(sentMsg.slotTarget)

            // Tick 2: Alice emits the queued 900-byte tombstone (write #2)
            val tick2 = aliceGen.processCoverTrafficTick()
            assertEquals(900, tick2.payloadSize)
            assertEquals(2, aliceRec.writeCount)

            val tombstone = requireNotNull(fakeDht.getMutable(sentMsg.slotTarget!!))
            assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, tombstone.seq)
            assertEquals(900, tombstone.v.size)
            aliceRec.assertAllPayloads900Bytes()
            bobRec.assertAllPayloads900Bytes()
        } finally {
            aliceGen.close()
            bobGen.close()
        }
    }

    @Test
    fun `piggybacked ack queues tombstone with zero immediate DHT write`() = runBlocking {
        val aliceRec = RecordingDhtClient(fakeDht)
        val (_, aliceDb) = openDb("alice-piggy")
        val aliceAck = PendingAckQueue()
        val aliceOut = OutboundPoissonQueue()
        val aliceRepo = openRepo(aliceDb, aliceRec, aliceAck, aliceOut)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        aliceRepo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))
        val aliceGen = newGenerator(aliceRec, aliceRepo, aliceAck, aliceOut)
        try {
            assertTrue(aliceRepo.sendTextMessage("bob", "Hello piggy"))
            aliceGen.processCoverTrafficTick()
            assertEquals(1, aliceRec.writeCount)

            aliceRepo.processPiggybackedAck("bob", lastReceivedSeq = 1)
            assertEquals("Piggybacked ACK must not write tombstone immediately", 1, aliceRec.writeCount)

            val msg = aliceDb.messageDao().getMessagesForContactFlow("bob").first().single()
            assertEquals("DELIVERED", msg.status)

            aliceGen.processCoverTrafficTick()
            assertEquals(2, aliceRec.writeCount)
            val tomb = requireNotNull(fakeDht.getMutable(msg.slotTarget!!))
            assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, tomb.seq)
            assertEquals(900, tomb.v.size)
        } finally {
            aliceGen.close()
        }
    }

    @Test
    fun `all direct group media control and expiry paths emit zero writes before Poisson ticks`() = runBlocking {
        val rec = RecordingDhtClient(fakeDht)
        val (_, db) = openDb("alice-all")
        val settings = AppSettingsManager().apply {
            setStrictPoissonShapingEnabled(true)
            setAttachmentCoding(AttachmentCoding.TWO_OF_THREE)
        }
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val repo = openRepo(db, rec, ackQueue, outQueue, settingsManager = settings)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        val cToA = CryptoUtils.secureRandomBytes(64)
        val aToC = CryptoUtils.secureRandomBytes(64)
        repo.addContact(
            ContactEntity(
                "bob",
                "Peer B",
                aToB,
                bToA,
                0,
                0,
                isInitiator = true,
                isVerified = true,
                resyncRootKeyOut = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
            )
        )
        repo.addContact(
            ContactEntity(
                "charlie",
                "Peer C",
                aToC,
                cToA,
                0,
                0,
                isInitiator = true,
                isVerified = true,
                resyncRootKeyOut = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
            )
        )

        // Direct text, reaction, location pin, micro-doc, voice note, RS image
        assertTrue(repo.sendTextMessage("bob", "Text under strict Poisson", ephemeralTtlSeconds = 1L))
        val msg0 = db.messageDao().getMessagesForContactFlow("bob").first().first()
        assertTrue(repo.sendReaction("bob", msg0, "👍"))
        assertTrue(repo.sendLocationPin("bob", 53.01, 18.60, note = "UMK"))
        assertTrue(repo.sendCompressedMicroDoc("bob", "Doc", "Body"))
        assertTrue(repo.sendVoiceNote("bob", ShortArray(4000) { 100 }))
        val image = kotlin.random.Random(7).nextBytes(2048)
        ChunkingEngine.PNG_MAGIC.copyInto(image)
        assertTrue(repo.sendImagePayload("bob", image, AttachmentCoding.TWO_OF_THREE))

        // Rekey offer + resync beacon
        assertTrue(repo.initiateRekey("bob"))
        assertTrue(repo.publishRatchetResyncBeacon("charlie", includeRekeyOffer = false))

        // Group lifecycle: create/invite, message, voice, poll, rotate, revocation, leave, republish
        val group = repo.createGroup("Audit Group", listOf("bob", "charlie"))
        assertTrue(repo.sendGroupMessage(group.groupId, "Group text"))
        assertTrue(repo.sendGroupVoiceNote(group.groupId, ShortArray(4000) { 50 }))
        val pollId = requireNotNull(repo.createGroupPoll(group.groupId, "Ready?", listOf("Yes", "No"), isMultiChoice = false))
        assertTrue(repo.voteGroupPoll(group.groupId, pollId, 1))
        assertTrue(repo.closeGroupPoll(group.groupId, pollId))
        assertTrue(repo.rotateGroupSenderKey(group.groupId))
        val masterSeed = CryptoUtils.secureRandomBytes(32)
        val masterKp = Ed25519Engine.generateKeyPairFromSeed(masterSeed)
        masterKp.seed.fill(0)
        repo.registerContactOfflineMasterKey("charlie", masterKp.publicKey)
        assertTrue(repo.broadcastGroupKeyRevocation(group.groupId, "charlie", "charlie", offlineMasterSeed = masterSeed))
        repo.republishRecentGroupMessages(group.groupId, force = true)
        assertTrue(repo.leaveGroup(group.groupId))

        // Ephemeral expiry tombstones
        val expiredCount = repo.purgeExpiredMessages(now = System.currentTimeMillis() + 60_000L)
        assertTrue(expiredCount >= 1)

        assertEquals("Zero DHT writes may occur before scheduled Poisson ticks", 0, rec.writeCount)
        assertTrue("Outbound queue must hold WFQ-shaped frames", outQueue.size > 0)

        // Drain first 10 ticks and confirm WFQ prioritizes URGENT_CONTROL and emits strictly 900B frames
        val gen = newGenerator(rec, repo, ackQueue, outQueue)
        try {
            val firstPolled = outQueue.peek()
            assertEquals(PacketClass.URGENT_CONTROL, firstPolled?.packetClass)
            repeat(10) {
                val event = gen.processCoverTrafficTick()
                assertEquals(900, event.payloadSize)
            }
            assertEquals(10, rec.writeCount)
            rec.assertAllPayloads900Bytes()
        } finally {
            gen.close()
        }
    }

    @Test
    fun `background workers alarms and reconnect triggers emit zero writes between scheduled ticks`() = runBlocking {
        val clock = AtomicLong(10_000L)
        val rec = RecordingDhtClient(fakeDht, clockMs = { clock.get() })
        val (_, db) = openDb("worker-audit")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val blindPool = BlindRepublishPool()
        val repo = openRepo(db, rec, ackQueue, outQueue, blindPool)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))

        // Seed blind republish entry
        val blindKp = Ed25519Engine.generateEphemeralKeyPair()
        val blindTarget = Ed25519Engine.computeTarget(blindKp.publicKey)
        val blindPayload = CryptoUtils.secureRandomBytes(900)
        val blindSig = Ed25519Engine.sign(blindKp.seed, Bencode.encodeBep44SignData(blindPayload, 1L, null))
        assertTrue(blindPool.verifyAndAdd(blindTarget, blindKp.publicKey, 1L, blindPayload, blindSig))

        // Seed due republish task & pending rekey offer
        val msgKp = Ed25519Engine.generateEphemeralKeyPair()
        PollingWorker.registerRepublishTask(
            PollingWorker.RepublishTask(
                messageId = 999L,
                contactId = "bob",
                target = Ed25519Engine.computeTarget(msgKp.publicKey),
                payload = CryptoUtils.secureRandomBytes(900),
                edPrivateKeySeed = msgKp.seed,
                initialSentTimestamp = clock.get() - 3_600_000L,
                lastRepublishedTimestamp = clock.get() - 3_600_000L
            )
        )
        assertTrue(repo.initiateRekey("bob"))

        val gen = newGenerator(rec, repo, ackQueue, outQueue, blindPool, clockMs = { clock.get() }, fastMode = false)
        try {
            gen.start()
            // Wait until start() has computed nextScheduledTickAtMs (> clock)
            var wait = 0
            while (gen.nextScheduledTickAtMs == 0L && wait++ < 50) delay(10L)
            assertTrue("Expected scheduled future deadline", gen.nextScheduledTickAtMs > clock.get())

            val profile = BatteryOptimizationHelper.PowerProfile(
                isIgnoringBatteryOptimizations = false,
                isPowerSaveMode = true,
                isDeviceIdleMode = true,
                allowForegroundDataSyncPromotion = false,
                coalescePoissonTicks = true,
                recommendedPollIntervalMinutes = 15L
            )
            val apm = AdaptivePollingManager { }.apply { trafficGenerator = gen }
            try {
                repo.republishUnacknowledgedMessages(currentTimeMs = clock.get())
                repo.retransmitUnconfirmedGroupControls(currentTimeMs = clock.get())
                repo.republishRecentGroupMessages("missing", force = true, currentTimeMs = clock.get())
                repo.publishDecoyPutSlots(3)
                assertEquals(0, repo.flushOutboundPoissonQueue())
                repo.publishPendingDhtWrites()
                assertFalse(
                    RepublishWorker.executeBlindRepublishPass(
                        dhtClient = rec,
                        blindRepublishPool = blindPool,
                        trafficGenerator = gen,
                        isCrowdsourcedEnabled = true,
                        delayBeforeEmit = false,
                        currentTimeMs = clock.get()
                    )
                )
                assertEquals(0, PollingWorker.executeDozePoissonPass(gen, profile))
                apm.executeCoverTrafficTick(rec)
                gen.triggerImmediateTick()
                delay(50L)

                assertEquals("Zero out-of-schedule writes permitted between ticks", 0, rec.writeCount)
            } finally {
                apm.stop()
            }
        } finally {
            gen.close()
        }
    }

    @Test
    fun `concurrent workers during Doze serialize to exactly one write when deadline is due`() = runBlocking {
        val clock = AtomicLong(50_000L)
        val rec = RecordingDhtClient(fakeDht, clockMs = { clock.get() })
        val (_, db) = openDb("doze-race")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val repo = openRepo(db, rec, ackQueue, outQueue)
        val gen = newGenerator(rec, repo, ackQueue, outQueue, clockMs = { clock.get() }, fastMode = false)
        try {
            gen.start()
            var wait = 0
            while (gen.nextScheduledTickAtMs == 0L && wait++ < 50) delay(10L)
            val firstDeadline = gen.nextScheduledTickAtMs
            assertTrue(firstDeadline > clock.get())

            // Advance virtual clock just past deadline and race 8 concurrent worker calls
            clock.set(firstDeadline + 1L)
            val profile = BatteryOptimizationHelper.PowerProfile(
                isIgnoringBatteryOptimizations = false,
                isPowerSaveMode = true,
                isDeviceIdleMode = true,
                allowForegroundDataSyncPromotion = false,
                coalescePoissonTicks = true,
                recommendedPollIntervalMinutes = 15L
            )
            val results = coroutineScope {
                List(8) { idx ->
                    async {
                        if (idx % 2 == 0) {
                            PollingWorker.executeDozePoissonPass(gen, profile)
                        } else {
                            if (gen.processScheduledTickIfDue(clock.get()) != null) 1 else 0
                        }
                    }
                }.awaitAll()
            }
            assertEquals("Exactly 1 worker must emit on the due deadline", 1, results.sum())
            assertEquals(1, rec.writeCount)
            assertTrue("Deadline must advance after emission", gen.nextScheduledTickAtMs > clock.get())
        } finally {
            gen.close()
        }
    }

    @Test
    fun `Tor fail closed blocks writes and reconnect does not burst before next Poisson tick`() = runBlocking {
        val clock = AtomicLong(System.currentTimeMillis())
        val rec = RecordingDhtClient(fakeDht, clockMs = { clock.get() })
        val (_, db) = openDb("tor-strict")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val repo = openRepo(db, rec, ackQueue, outQueue)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))
        val gen = newGenerator(rec, repo, ackQueue, outQueue, clockMs = { clock.get() }, fastMode = false).apply {
            random = java.util.Random(42L)
        }
        try {
            rec.torModeOverride = TorTransportMode.BLOCKED_ERROR
            assertTrue(repo.sendTextMessage("bob", "Held while Tor blocked"))
            assertNull(gen.processScheduledTickIfDue(clock.get()))
            assertEquals(0, rec.writeCount)
            assertEquals(1, db.dhtOutboxDao().getDue(clock.get() + 86_400_000L, 10).size)

            // Reconnect Tor while loop is scheduled far in the future
            gen.start()
            var wait = 0
            while (gen.nextScheduledTickAtMs == 0L && wait++ < 50) delay(10L)
            rec.torModeOverride = TorTransportMode.SOCKS5_TCP
            repo.publishPendingDhtWrites()
            assertEquals(0, repo.flushOutboundPoissonQueue())
            gen.triggerImmediateTick()
            delay(50L)
            assertEquals("Tor reconnect must not emit outside scheduled Poisson tick", 0, rec.writeCount)

            // Advance past deadline -> emits exactly the queued 900-byte record
            clock.set(gen.nextScheduledTickAtMs + 1L)
            val event = requireNotNull(gen.processScheduledTickIfDue(clock.get()))
            assertTrue(event.isFirstSend)
            assertEquals(1, rec.writeCount)
            rec.assertAllPayloads900Bytes()
        } finally {
            gen.close()
        }
    }

    @Test
    fun `unemitted message cover ack and tombstone survive restart with zero cold start writes`() = runBlocking {
        val rec = RecordingDhtClient(fakeDht)
        val (aliceName, aliceDb1) = openDb("restart-alice")
        val (bobName, bobDb1) = openDb("restart-bob")
        val aliceOut1 = OutboundPoissonQueue()
        val aliceAck1 = PendingAckQueue()
        val bobOut1 = OutboundPoissonQueue()
        val bobAck1 = PendingAckQueue()
        val aliceRepo1 = openRepo(aliceDb1, rec, aliceAck1, aliceOut1)
        val bobRepo1 = openRepo(bobDb1, rec, bobAck1, bobOut1)
        addPair(aliceRepo1, bobRepo1)

        assertTrue(aliceRepo1.sendTextMessage("bob", "Survives restart"))
        assertEquals(0, rec.writeCount)

        // Emit message 0 so Bob can receive it and persist an ACK
        val genA1 = newGenerator(rec, aliceRepo1, aliceAck1, aliceOut1)
        genA1.processCoverTrafficTick()
        genA1.close()
        assertEquals(1, rec.writeCount)

        assertTrue(bobRepo1.pollContactIncoming("alice"))
        assertEquals("Bob ACK must remain persisted, not emitted immediately", 1, rec.writeCount)

        // Restart both peers (closing repos and Room DBs)
        aliceRepo1.close()
        bobRepo1.close()
        aliceDb1.close()
        bobDb1.close()
        openRepos.clear()
        openDbs.clear()

        val aliceDb2 = Room.databaseBuilder(context, AppDatabase::class.java, aliceName).build()
        val bobDb2 = Room.databaseBuilder(context, AppDatabase::class.java, bobName).build()
        openDbs.add(aliceName to aliceDb2)
        openDbs.add(bobName to bobDb2)
        val aliceAck2 = PendingAckQueue()
        val aliceOut2 = OutboundPoissonQueue()
        val bobAck2 = PendingAckQueue()
        val bobOut2 = OutboundPoissonQueue()
        val aliceRepo2 = openRepo(aliceDb2, rec, aliceAck2, aliceOut2)
        val bobRepo2 = openRepo(bobDb2, rec, bobAck2, bobOut2)
        delay(50L)
        assertEquals("Cold start must emit zero immediate writes", 1, rec.writeCount)

        val genB2 = newGenerator(rec, bobRepo2, bobAck2, bobOut2)
        val genA2 = newGenerator(rec, aliceRepo2, aliceAck2, aliceOut2)
        try {
            // Bob emits persisted ACK after restart
            val bobTick = genB2.processCoverTrafficTick()
            assertTrue(bobTick.isAck)
            assertEquals(2, rec.writeCount)

            // Alice detects ACK -> persists tombstone without immediate write
            assertEquals(1, aliceRepo2.checkPendingAcks("bob"))
            assertEquals(2, rec.writeCount)

            // Restart Alice again before tombstone tick fires
            genA2.close()
            aliceRepo2.close()
            aliceDb2.close()
            val aliceDb3 = Room.databaseBuilder(context, AppDatabase::class.java, aliceName).build()
            openDbs.add(aliceName to aliceDb3)
            val aliceAck3 = PendingAckQueue()
            val aliceOut3 = OutboundPoissonQueue()
            val aliceRepo3 = openRepo(aliceDb3, rec, aliceAck3, aliceOut3)
            val genA3 = newGenerator(rec, aliceRepo3, aliceAck3, aliceOut3)
            try {
                val tombTick = genA3.processCoverTrafficTick()
                assertEquals(900, tombTick.payloadSize)
                assertEquals(3, rec.writeCount)
                val msg = aliceDb3.messageDao().getMessagesForContactFlow("bob").first().single()
                val tomb = requireNotNull(fakeDht.getMutable(msg.slotTarget!!))
                assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, tomb.seq)
                assertEquals(900, tomb.v.size)
            } finally {
                genA3.close()
            }
        } finally {
            genB2.close()
            genA2.close()
        }
    }

    @Test
    fun `dual stack PRIORITY_ROUTED routes all strict Poisson frames uniformly over cover backend`() = runBlocking {
        val primaryRec = RecordingDhtClient(fakeDht)
        val libp2pDht = FakeDht().also { it.start() }
        val secondaryRec = RecordingDhtClient(libp2pDht)
        val dual = DualStackDhtClient(
            primaryDht = primaryRec,
            secondaryLibp2p = secondaryRec,
            initialMode = TransportMode.PRIORITY_ROUTED
        )
        val (_, db) = openDb("dual-uniform")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val repo = openRepo(db, dual, ackQueue, outQueue)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))
        val gen = newGenerator(dual, repo, ackQueue, outQueue)
        try {
            assertTrue(repo.sendVoiceNote("bob", ShortArray(4000) { 80 }))
            val image = kotlin.random.Random(3).nextBytes(1200)
            ChunkingEngine.PNG_MAGIC.copyInto(image)
            assertTrue(repo.sendImagePayload("bob", image, AttachmentCoding.OFF))
            assertEquals(0, primaryRec.writeCount)
            assertEquals(0, secondaryRec.writeCount)

            while (!outQueue.isEmpty()) {
                val event = gen.processCoverTrafficTick()
                assertEquals(900, event.payloadSize)
            }
            assertTrue("Expected frames routed via cover primary backend", primaryRec.writeCount > 0)
            assertEquals("Strict Poisson must not bypass cover backend via direct libp2p", 0, secondaryRec.writeCount)
            primaryRec.assertAllPayloads900Bytes()
        } finally {
            gen.close()
            libp2pDht.stop()
        }
    }

    @Test
    fun `group control retransmit keeps DEFAULT_MUTABLE_SEQ and cancels once ACKed`() = runBlocking {
        // Part A: Non-strict multiple retransmits keep seq = DEFAULT_MUTABLE_SEQ so tombstone seq+1 wins
        val (_, aliceDb1) = openDb("grp-seq-a1")
        val (_, bobDb1) = openDb("grp-seq-b1")
        val aliceRepo1 = openRepo(aliceDb1, fakeDht, strict = false)
        val bobRepo1 = openRepo(bobDb1, fakeDht, strict = false)
        addPair(aliceRepo1, bobRepo1)
        val group1 = aliceRepo1.createGroup("Seq Collision Group", listOf("bob"))
        val pending1 = aliceRepo1.getPendingGroupControls().single()
        val policy = RepublishPolicy(tier1IntervalMs = 1L)
        val now = System.currentTimeMillis()
        assertEquals(1, aliceRepo1.retransmitUnconfirmedGroupControls(policy, now + 10_000L))
        assertEquals(1, aliceRepo1.retransmitUnconfirmedGroupControls(policy, now + 20_000L))
        val storedAfterRetransmits = requireNotNull(fakeDht.getMutable(pending1.slotTarget))
        assertEquals(
            "Group control retransmissions must keep DEFAULT_MUTABLE_SEQ",
            DhtClient.DEFAULT_MUTABLE_SEQ,
            storedAfterRetransmits.seq
        )

        // Simulate ACK -> tombstone at DEFAULT_MUTABLE_SEQ + 1 must supersede payload
        val ackSeed = CoverAckProtocol.deriveAckSeed(pending1.ackRatchetKey, "${pending1.seqNum}")
        val ackPayload = CoverAckProtocol.createAckPayload(pending1.ackRatchetKey, "${pending1.seqNum}", pending1.seqNum)
        fakeDht.putMutable(pending1.targetAck, ackPayload, DhtClient.DEFAULT_MUTABLE_SEQ, null, ackSeed)
        assertEquals(1, aliceRepo1.checkPendingGroupControlAcks("bob"))
        val tomb = requireNotNull(fakeDht.getMutable(pending1.slotTarget))
        assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, tomb.seq)
        assertFalse(tomb.v.contentEquals(storedAfterRetransmits.v))
        assertTrue(aliceRepo1.getPendingGroupControls().isEmpty())

        // Part B: Strict Poisson queued retransmit is aborted by beforeSend once ACK arrives
        val rec = RecordingDhtClient(fakeDht)
        val (_, aliceDb2) = openDb("grp-seq-a2")
        val aliceAck2 = PendingAckQueue()
        val aliceOut2 = OutboundPoissonQueue()
        val aliceRepo2 = openRepo(aliceDb2, rec, aliceAck2, aliceOut2, strict = true)
        aliceRepo2.addContact(
            ContactEntity("bob", "Peer B", CryptoUtils.secureRandomBytes(64), CryptoUtils.secureRandomBytes(64), 0, 0)
        )
        aliceRepo2.createGroup("Strict Cancel Group", listOf("bob"))
        val pending2 = aliceRepo2.getPendingGroupControls().single()
        val gen = newGenerator(rec, aliceRepo2, aliceAck2, aliceOut2)
        try {
            // Emit initial invite
            gen.processCoverTrafficTick()
            assertEquals(1, rec.writeCount)
            // Enqueue retransmit
            assertEquals(1, aliceRepo2.retransmitUnconfirmedGroupControls(policy, System.currentTimeMillis() + 10_000L))
            // Duplicate retransmit request must not double-enqueue
            assertEquals(0, aliceRepo2.retransmitUnconfirmedGroupControls(policy, System.currentTimeMillis() + 20_000L))
            assertEquals(1, aliceOut2.size)

            // Deliver ACK before retransmit tick fires
            val ackSeed2 = CoverAckProtocol.deriveAckSeed(pending2.ackRatchetKey, "${pending2.seqNum}")
            val ackPayload2 = CoverAckProtocol.createAckPayload(pending2.ackRatchetKey, "${pending2.seqNum}", pending2.seqNum)
            fakeDht.putMutable(pending2.targetAck, ackPayload2, DhtClient.DEFAULT_MUTABLE_SEQ, null, ackSeed2)
            assertEquals(1, aliceRepo2.checkPendingGroupControlAcks("bob"))
            assertEquals("No immediate write after ACK", 1, rec.writeCount)

            // Next tick skips canceled retransmit and emits the tombstone directly
            val tick = gen.processCoverTrafficTick()
            assertEquals(2, rec.writeCount)
            assertEquals(900, tick.payloadSize)
            val afterTick = requireNotNull(fakeDht.getMutable(pending2.slotTarget))
            assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ + 1L, afterTick.seq)
        } finally {
            gen.close()
        }
        assertNotNull(group1)
    }

    @Test
    fun `microdoc and image reserve encode receivedBitmapBase instead of counterIn when gap exists`() = runBlocking {
        val rec = RecordingDhtClient(fakeDht)
        val (_, db) = openDb("acknum-gap")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val repo = openRepo(db, rec, ackQueue, outQueue, strict = true)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        // Gap scenario: counterIn=5 (lookahead advanced), receivedBitmapBase=2 (slot 2 still missing!)
        repo.addContact(
            ContactEntity(
                id = "bob",
                name = "Peer B",
                chainKeyOut = aToB,
                chainKeyIn = bToA,
                counterOut = 0,
                counterIn = 5,
                receivedBitmapBase = 2
            )
        )

        assertTrue(repo.sendCompressedMicroDoc("bob", "Title", "Body"))
        val docFrame = requireNotNull(outQueue.poll())
        val slot0 = RatchetChain.deriveSlot(aToB, 0)
        val decodedDoc = BinaryFrameCodec.unpackAeadFrame(slot0.msgKey, docFrame.payload, slot0.target, "AliceToBob")
        assertEquals("Micro-doc ackNum must use receivedBitmapBase (2), not counterIn (5)", 2, decodedDoc.ackNum)

        val image = kotlin.random.Random(11).nextBytes(512)
        ChunkingEngine.PNG_MAGIC.copyInto(image)
        assertTrue(repo.sendImagePayload("bob", image, AttachmentCoding.OFF))
        val imageRecords = db.dhtOutboxDao().getDue(System.currentTimeMillis() + 86_400_000L, 10)
            .filter { it.id.startsWith("out/bob/1/") }
        assertEquals(AttachmentCodingPlan.PUBLISH_ROUNDS, imageRecords.size)
        val slot1 = RatchetChain.deriveSlot(slot0.nextChainKey, 1)
        val chunk0Key = ChunkingEngine.deriveChunkMsgKey(slot1.msgKey, 0)
        try {
            for (imageRecord in imageRecords) {
                val decodedImg = BinaryFrameCodec.unpackAeadFrame(chunk0Key, imageRecord.value.raw, imageRecord.target, "AliceToBob")
                assertEquals("Image chunk ackNum must use receivedBitmapBase (2), not counterIn (5)", 2, decodedImg.ackNum)
            }
        } finally {
            chunk0Key.fill(0)
        }
    }

    @Test
    fun `PollingScheduler poll cycle emits zero outbox writes under strict Poisson`() = runBlocking {
        val rec = RecordingDhtClient(fakeDht)
        val (_, db) = openDb("poll-sched-strict")
        val ackQueue = PendingAckQueue()
        val outQueue = OutboundPoissonQueue()
        val settings = AppSettingsManager().apply { setStrictPoissonShapingEnabled(true) }
        val repo = openRepo(db, rec, ackQueue, outQueue, strict = true, settingsManager = settings)
        val aToB = CryptoUtils.secureRandomBytes(64)
        val bToA = CryptoUtils.secureRandomBytes(64)
        repo.addContact(ContactEntity("bob", "Peer B", aToB, bToA, 0, 0, isInitiator = true, isVerified = true))

        assertTrue(repo.sendTextMessage("bob", "Must wait for Poisson tick"))
        val scheduler = PollingScheduler(
            context = null,
            repository = repo,
            dhtLeafNode = rec,
            settingsManager = settings
        )
        try {
            scheduler.onAppForegrounded()
            delay(150L)
            assertEquals("PollingScheduler must emit zero DHT writes under strict Poisson", 0, rec.writeCount)
        } finally {
            scheduler.stop()
        }
    }
}
