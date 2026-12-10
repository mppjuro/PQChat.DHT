package org.pqchat.dht.protocol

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
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.HybridKemEngine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.MigrationResyncKeys
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.media.voice.VoiceSegmentAssembler
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.Security
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RatchetResyncAndMicroReplyTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupBouncyCastle() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private val testMasterKey = SecretKeySpec(ByteArray(32) { (it * 19 + 7).toByte() }, "AES")
    private lateinit var aliceDb: AppDatabase
    private lateinit var bobDb: AppDatabase
    private lateinit var sharedDht: FakeDht
    private lateinit var aliceRepo: ChatRepository
    private lateinit var bobRepo: ChatRepository

    @Before
    fun setUp() {
        KeystoreCrypto.setTestSecretKey(testMasterKey)
        val context = RuntimeEnvironment.getApplication()
        aliceDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        bobDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        sharedDht = FakeDht(minDelayMs = 0L, maxDelayMs = 0L).apply { start() }
        aliceRepo = ChatRepository(database = aliceDb, dhtLeafNode = sharedDht).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        bobRepo = ChatRepository(database = bobDb, dhtLeafNode = sharedDht).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
    }

    @After
    fun tearDown() = runBlocking {
        if (::aliceRepo.isInitialized) aliceRepo.closeAndJoin()
        if (::bobRepo.isInitialized) bobRepo.closeAndJoin()
        if (::aliceDb.isInitialized) aliceDb.close()
        if (::bobDb.isInitialized) bobDb.close()
        if (::sharedDht.isInitialized) sharedDht.stop()
        KeystoreCrypto.resetForTesting()
    }

    private suspend fun setupPairedContacts(
        chainKeyAB: ByteArray = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE),
        chainKeyBA: ByteArray = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE),
        rootAB: ByteArray? = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE),
        rootBA: ByteArray? = CryptoUtils.secureRandomBytes(RatchetChain.RESYNC_ROOT_SIZE)
    ) {
        aliceDb.contactDao().insertOrUpdate(
            ContactEntity(
                id = "bob",
                name = "Bob",
                chainKeyOut = chainKeyAB.copyOf(),
                counterOut = 0,
                chainKeyIn = chainKeyBA.copyOf(),
                counterIn = 0,
                rekeyEpoch = 0L,
                isInitiator = true,
                sas = "123456",
                fingerprint = "FP_BOB",
                isVerified = true,
                resyncRootKeyOut = rootAB?.copyOf(),
                resyncRootKeyIn = rootBA?.copyOf()
            )
        )
        bobDb.contactDao().insertOrUpdate(
            ContactEntity(
                id = "alice",
                name = "Alice",
                chainKeyOut = chainKeyBA.copyOf(),
                counterOut = 0,
                chainKeyIn = chainKeyAB.copyOf(),
                counterIn = 0,
                rekeyEpoch = 0L,
                isInitiator = false,
                sas = "123456",
                fingerprint = "FP_ALICE",
                isVerified = true,
                resyncRootKeyOut = rootBA?.copyOf(),
                resyncRootKeyIn = rootAB?.copyOf()
            )
        )
    }

    @Test
    fun testDeriveResyncSlotDeterminismAndEpochSeparation() {
        val rootA = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        val rootB = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)

        val slot0First = RatchetChain.deriveResyncSlot(rootA, "AliceToBob", 0L)
        val slot0Second = RatchetChain.deriveResyncSlot(rootA, "AliceToBob", 0L)
        val slot1 = RatchetChain.deriveResyncSlot(rootA, "AliceToBob", 1L)
        val slotOtherRoot = RatchetChain.deriveResyncSlot(rootB, "AliceToBob", 0L)
        val slotOtherDirection = RatchetChain.deriveResyncSlot(rootA, "BobToAlice", 0L)
        val handshakeRoot = RatchetChain.deriveHandshakeResyncRoot(rootA, "AliceToBob")
        val migratedRoot = RatchetChain.migrateLegacyResyncRoot(rootA, "AliceToBob", 0L)

        assertEquals(20, slot0First.target.size)
        assertEquals(32, slot0First.msgKey.size)
        assertEquals(32, slot0First.edPrivateKeySeed.size)
        assertArrayEquals(slot0First.target, slot0Second.target)
        assertArrayEquals(slot0First.msgKey, slot0Second.msgKey)
        assertFalse(slot0First.target.contentEquals(slot1.target))
        assertFalse(slot0First.msgKey.contentEquals(slot1.msgKey))
        assertFalse(slot0First.target.contentEquals(slotOtherRoot.target))
        assertFalse(slot0First.target.contentEquals(slotOtherDirection.target))
        assertFalse(handshakeRoot.contentEquals(migratedRoot))
        assertFalse(handshakeRoot.contentEquals(org.pqchat.dht.crypto.HkdfSha512.expand(rootA, "AliceToBob".toByteArray(), 64)))

        var manualCk = rootA.copyOf()
        for (c in 0 until 15) {
            manualCk = RatchetChain.deriveSlot(manualCk, c).nextChainKey
        }
        val fastForwarded = RatchetChain.fastForwardChain(rootA, 0, 15)
        assertArrayEquals(manualCk, fastForwarded)

        assertThrows(IllegalArgumentException::class.java) {
            RatchetChain.fastForwardChain(rootA, 5, 4)
        }
        assertThrows(IllegalArgumentException::class.java) {
            RatchetChain.fastForwardChain(rootA, 0, RatchetChain.MAX_RESYNC_FAST_FORWARD_STEPS + 1)
        }
    }

    @Test
    fun testRatchetResyncFrameRoundTripWithoutAndWithHybridPublicKey() {
        val key = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)

        // 1. Minimal resync beacon without Hybrid KEM public key
        val plainMinimal = BinaryFrameCodec.encodeRatchetResync(
            seqNum = 42,
            ackNum = 7,
            timestampUTC = 1_700_000_000_000L,
            resyncEpoch = 3L,
            senderCounterOut = 128,
            resyncTimestampUtc = 1_700_000_000_123L,
            hybridPublicKey = null
        )
        val wireMinimal = BinaryFrameCodec.packAeadFrame(key, plainMinimal, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, wireMinimal.size)

        val decodedMinimal = BinaryFrameCodec.unpackAeadFrame(key, wireMinimal, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.TYPE_RATCHET_RESYNC, decodedMinimal.msgType)
        val payloadMinimal = decodedMinimal.payload as BinaryFrameCodec.DecodedPayload.RatchetResync
        assertEquals(BinaryFrameCodec.RATCHET_RESYNC_VERSION, payloadMinimal.version)
        assertEquals(0.toByte(), payloadMinimal.flags)
        assertEquals(3L, payloadMinimal.resyncEpoch)
        assertEquals(128, payloadMinimal.senderCounterOut)
        assertEquals(1_700_000_000_123L, payloadMinimal.resyncTimestampUtc)
        assertNull(payloadMinimal.hybridPublicKey)

        // 2. Resync beacon carrying 832B Hybrid KEM public key
        val hybridPair = HybridKemEngine.generateKeyPair()
        val pkBytes = hybridPair.combinedPublicKey.copyOf()
        hybridPair.wipe()

        val plainWithPk = BinaryFrameCodec.encodeRatchetResync(
            seqNum = 43,
            ackNum = 8,
            timestampUTC = 1_700_000_001_000L,
            resyncEpoch = 4L,
            senderCounterOut = 250,
            resyncTimestampUtc = 1_700_000_001_456L,
            hybridPublicKey = pkBytes
        )
        val wireWithPk = BinaryFrameCodec.packAeadFrame(key, plainWithPk, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, wireWithPk.size)

        val decodedWithPk = BinaryFrameCodec.unpackAeadFrame(key, wireWithPk, target, "AliceToBob")
        val payloadWithPk = decodedWithPk.payload as BinaryFrameCodec.DecodedPayload.RatchetResync
        assertEquals(BinaryFrameCodec.RESYNC_FLAG_HAS_HYBRID_PK, payloadWithPk.flags)
        assertEquals(4L, payloadWithPk.resyncEpoch)
        assertEquals(250, payloadWithPk.senderCounterOut)
        assertArrayEquals(pkBytes, payloadWithPk.hybridPublicKey)

        // 3. Tampered ciphertext fails AEAD authentication
        val tampered = wireWithPk.copyOf()
        tampered[BinaryFrameCodec.IV_SIZE + BinaryFrameCodec.TAG_SIZE + 5] =
            (tampered[BinaryFrameCodec.IV_SIZE + BinaryFrameCodec.TAG_SIZE + 5].toInt() xor 0xFF).toByte()
        assertThrows(Exception::class.java) {
            BinaryFrameCodec.unpackAeadFrame(key, tampered, target, "AliceToBob")
        }

        // 4. Malformed version in Type 0x0E plaintext fails validation on unpack
        val badVerPlain = plainMinimal.copyOf()
        badVerPlain[BinaryFrameCodec.INNER_HEADER_SIZE] = 0x7F.toByte()
        val badVerWire = BinaryFrameCodec.packAeadFrame(key, badVerPlain, target, "AliceToBob")
        assertThrows(IllegalArgumentException::class.java) {
            BinaryFrameCodec.unpackAeadFrame(key, badVerWire, target, "AliceToBob")
        }
    }

    @Test
    fun testMicroReplyTextAndVoiceRoundTripWithCollisionGuardAndAssembler() {
        val key = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)

        // 1. Max-length text reply without and with ephemeral TTL
        val maxReplyText = "A".repeat(BinaryFrameCodec.T2_MAX_TEXT_WITH_REPLY_SIZE)
        val replyPlain = BinaryFrameCodec.encodeTextMessage(
            seqNum = 10,
            ackNum = 2,
            timestampUTC = 1_700_000_010_000L,
            text = maxReplyText,
            replyToSeqEpoch = 2,
            replyToSeqNum = 17
        )
        val replyWire = BinaryFrameCodec.packAeadFrame(key, replyPlain, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, replyWire.size)
        val decodedText = BinaryFrameCodec.unpackAeadFrame(key, replyWire, target, "AliceToBob")
            .payload as BinaryFrameCodec.DecodedPayload.TextMessage
        assertEquals(maxReplyText, decodedText.text)
        assertEquals(0L, decodedText.ephemeralTtlSeconds)
        assertEquals(2, decodedText.replyToSeqEpoch)
        assertEquals(17, decodedText.replyToSeqNum)

        assertThrows(IllegalArgumentException::class.java) {
            BinaryFrameCodec.encodeTextMessage(
                seqNum = 11,
                ackNum = 2,
                timestampUTC = 1_700_000_010_000L,
                text = "B".repeat(BinaryFrameCodec.T2_MAX_TEXT_WITH_REPLY_SIZE + 1),
                replyToSeqEpoch = 0,
                replyToSeqNum = 1
            )
        }

        val maxEphemeralReply = "E".repeat(BinaryFrameCodec.T2_MAX_TEXT_WITH_REPLY_SIZE - BinaryFrameCodec.EPHEMERAL_HEADER_SIZE)
        val ephReplyPlain = BinaryFrameCodec.encodeTextMessage(
            seqNum = 12,
            ackNum = 2,
            timestampUTC = 1_700_000_010_000L,
            text = maxEphemeralReply,
            ephemeralTtlSeconds = 300L,
            replyToSeqEpoch = 1,
            replyToSeqNum = 99
        )
        val ephReplyWire = BinaryFrameCodec.packAeadFrame(key, ephReplyPlain, target, "AliceToBob")
        val decodedEphText = BinaryFrameCodec.unpackAeadFrame(key, ephReplyWire, target, "AliceToBob")
            .payload as BinaryFrameCodec.DecodedPayload.TextMessage
        assertEquals(maxEphemeralReply, decodedEphText.text)
        assertEquals(300L, decodedEphText.ephemeralTtlSeconds)
        assertEquals(1, decodedEphText.replyToSeqEpoch)
        assertEquals(99, decodedEphText.replyToSeqNum)

        // 2. Non-reply text remains completely unchanged
        val plainNoReply = BinaryFrameCodec.encodeTextMessage(13, 2, 1_700_000_010_000L, "Hello world")
        val noReplyWire = BinaryFrameCodec.packAeadFrame(key, plainNoReply, target, "AliceToBob")
        val decodedNoReply = BinaryFrameCodec.unpackAeadFrame(key, noReplyWire, target, "AliceToBob")
            .payload as BinaryFrameCodec.DecodedPayload.TextMessage
        assertEquals("Hello world", decodedNoReply.text)
        assertNull(decodedNoReply.replyToSeqEpoch)
        assertNull(decodedNoReply.replyToSeqNum)

        // 3. Voice note reply + out-of-order multi-segment VoiceSegmentAssembler propagation
        val maxVoiceSeg = ByteArray(BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY) { (it and 0x7F).toByte() }
        val seg1Extra = ByteArray(120) { ((it + 10) and 0x7F).toByte() }
        val clipId = 0x1122334455667788L

        val seg1Plain = BinaryFrameCodec.encodeVoiceNote(
            seqNum = 21,
            ackNum = 0,
            timestampUTC = 1_700_000_020_000L,
            voiceClipId = clipId,
            segmentIndex = 1,
            totalSegments = 2,
            durationMs = 400,
            codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
            voiceBytes = seg1Extra,
            replyToSeqEpoch = 3,
            replyToSeqNum = 55
        )
        val seg0Plain = BinaryFrameCodec.encodeVoiceNote(
            seqNum = 20,
            ackNum = 0,
            timestampUTC = 1_700_000_020_000L,
            voiceClipId = clipId,
            segmentIndex = 0,
            totalSegments = 2,
            durationMs = 800,
            codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
            voiceBytes = maxVoiceSeg,
            replyToSeqEpoch = 3,
            replyToSeqNum = 55
        )

        val decodedSeg1 = BinaryFrameCodec.unpackAeadFrame(
            key,
            BinaryFrameCodec.packAeadFrame(key, seg1Plain, target, "AliceToBob"),
            target,
            "AliceToBob"
        ).payload as BinaryFrameCodec.DecodedPayload.VoiceNote
        val decodedSeg0 = BinaryFrameCodec.unpackAeadFrame(
            key,
            BinaryFrameCodec.packAeadFrame(key, seg0Plain, target, "AliceToBob"),
            target,
            "AliceToBob"
        ).payload as BinaryFrameCodec.DecodedPayload.VoiceNote

        val assembler = VoiceSegmentAssembler()
        assertNull(assembler.ingest(decodedSeg1))
        val assembled = assembler.ingest(decodedSeg0)
        assertNotNull(assembled)
        assertEquals(3, assembled!!.replyToSeqEpoch)
        assertEquals(55, assembled.replyToSeqNum)
        assertEquals(maxVoiceSeg.size + seg1Extra.size, assembled.voiceBytes.size)
        assertArrayEquals(maxVoiceSeg + seg1Extra, assembled.voiceBytes)

        assertThrows(IllegalArgumentException::class.java) {
            BinaryFrameCodec.encodeVoiceNote(
                seqNum = 22,
                ackNum = 0,
                timestampUTC = 1_700_000_020_000L,
                voiceClipId = clipId,
                segmentIndex = 0,
                totalSegments = 1,
                durationMs = 500,
                codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
                voiceBytes = ByteArray(BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY + 1),
                replyToSeqEpoch = 0,
                replyToSeqNum = 1
            )
        }

        // 4. Non-reply voiceClipId whose top 16 bits equal 0x5250 is sanitized to avoid MAGIC_REPLY collision
        val collidingClipId = 0x5250112233445566L
        val safePlain = BinaryFrameCodec.encodeVoiceNote(
            seqNum = 23,
            ackNum = 0,
            timestampUTC = 1_700_000_025_000L,
            voiceClipId = collidingClipId,
            segmentIndex = 0,
            totalSegments = 1,
            durationMs = 300,
            codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
            voiceBytes = ByteArray(48) { 0x2A }
        )
        val decodedSafe = BinaryFrameCodec.unpackAeadFrame(
            key,
            BinaryFrameCodec.packAeadFrame(key, safePlain, target, "AliceToBob"),
            target,
            "AliceToBob"
        ).payload as BinaryFrameCodec.DecodedPayload.VoiceNote
        assertNull(decodedSafe.replyToSeqEpoch)
        assertNull(decodedSafe.replyToSeqNum)
        assertNotEquals(collidingClipId, decodedSafe.voiceClipId)
        assertEquals(48, decodedSafe.voiceData.size)
    }

    @Test
    fun testRatchetResyncAutomaticDesyncRecoveryBeyondLookahead() = runBlocking {
        val chainAB = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        val chainBA = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
        setupPairedContacts(chainAB, chainBA, rootAB = chainAB, rootBA = chainBA)

        // Alice sends 20 messages whose DHT slots are dropped (far beyond 4-slot lookahead)
        for (i in 0 until 20) {
            assertTrue(aliceRepo.sendTextMessage("bob", "Dropped message $i"))
        }
        sharedDht.storage.clear()

        // The peers have unequal rolling counters when their persisted legacy roots migrate.
        MigrationResyncKeys.migrate(aliceDb.openHelper.writableDatabase)
        MigrationResyncKeys.migrate(bobDb.openHelper.writableDatabase)
        val aliceAfterMigration = aliceDb.contactDao().getContactById("bob")!!
        val bobAfterMigration = bobDb.contactDao().getContactById("alice")!!
        assertEquals(20, aliceAfterMigration.counterOut)
        assertEquals(0, bobAfterMigration.counterIn)
        assertArrayEquals(aliceAfterMigration.rawResyncRootKeyOut, bobAfterMigration.rawResyncRootKeyIn)
        assertFalse(chainAB.contentEquals(aliceAfterMigration.rawResyncRootKeyOut!!))

        // Alice publishes a 0x0E resync beacon at Target_resync(0), then sends message #20
        assertTrue(aliceRepo.publishRatchetResyncBeacon("bob", includeRekeyOffer = false))
        assertTrue(aliceRepo.sendTextMessage("bob", "Recovered message after 20-step gap"))

        val recovered = bobRepo.pollContactIncoming("alice")
        assertTrue("Bob must recover automatically via Type 0x0E on stalled poll", recovered)

        val bobMessages = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals(1, bobMessages.size)
        assertEquals("Recovered message after 20-step gap", bobMessages[0].rawTextContent)
        assertEquals(20, bobMessages[0].seqNum)

        val bobAlice = bobDb.contactDao().getContactById("alice")!!
        assertEquals(21, bobAlice.counterIn)

        val skippedKeys = bobDb.skippedKeyDao().getSkippedKeysForContact("alice")
        assertEquals(20, skippedKeys.size)
    }

    @Test
    fun testLegacyContactsWithoutStoredResyncRootsKeepNormalConversations() = runBlocking {
        setupPairedContacts(rootAB = null, rootBA = null)
        MigrationResyncKeys.migrate(aliceDb.openHelper.writableDatabase)
        MigrationResyncKeys.migrate(bobDb.openHelper.writableDatabase)

        val aliceContact = aliceDb.contactDao().getContactById("bob")!!
        val bobContact = bobDb.contactDao().getContactById("alice")!!
        assertNull(aliceContact.rawResyncRootKeyOut)
        assertNull(bobContact.rawResyncRootKeyIn)
        assertFalse(aliceRepo.publishRatchetResyncBeacon("bob"))
        assertFalse(bobRepo.pollRatchetResyncFallback("alice"))

        assertTrue(aliceRepo.sendTextMessage("bob", "Normal chat after migration"))
        assertTrue(bobRepo.pollContactIncoming("alice"))
        val messages = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals("Normal chat after migration", messages.single().rawTextContent)
    }

    @Test
    fun testRatchetResyncWithEmbeddedHybridKemRekeyRecovery() = runBlocking {
        setupPairedContacts()

        // Desynchronize Alice by 12 steps and drop intermediate DHT slots
        for (i in 0 until 12) {
            assertTrue(aliceRepo.sendTextMessage("bob", "Missed before KEM resync $i"))
        }
        sharedDht.storage.clear()

        // Alice embeds a fresh 832B Hybrid KEM public key inside the 0x0E resync beacon
        assertTrue(aliceRepo.publishRatchetResyncBeacon("bob", includeRekeyOffer = true))

        // Bob polls -> triggers 0x0E recovery, fast-forwards to 12, sends 0x04 RekeyResponse, enters epoch 1
        assertTrue(bobRepo.pollContactIncoming("alice"))
        val bobAliceAfterResync = bobDb.contactDao().getContactById("alice")!!
        assertEquals(1L, bobAliceAfterResync.rekeyEpoch)
        assertEquals(12, bobAliceAfterResync.counterIn)
        assertEquals(1, bobAliceAfterResync.counterOut)
        assertFalse(bobAliceAfterResync.rawChainKeyIn.contentEquals(bobAliceAfterResync.rawResyncRootKeyIn!!))

        // Alice polls -> receives Bob's 0x04 RekeyResponse and advances to epoch 1
        assertTrue(aliceRepo.pollContactIncoming("bob"))
        val aliceBobAfterRekey = aliceDb.contactDao().getContactById("bob")!!
        assertEquals(1L, aliceBobAfterRekey.rekeyEpoch)
        assertEquals(12, aliceBobAfterRekey.counterOut)
        assertFalse(aliceBobAfterRekey.rawChainKeyOut.contentEquals(aliceBobAfterRekey.rawResyncRootKeyOut!!))
        assertArrayEquals(aliceBobAfterRekey.rawResyncRootKeyOut, bobAliceAfterResync.rawResyncRootKeyIn)
        assertNull(aliceDb.pendingRekeyOfferDao().getPendingOffer("bob"))

        // Subsequent message under post-rekey chain succeeds cleanly
        assertTrue(aliceRepo.sendTextMessage("bob", "Post-0x0E-rekey secret message"))
        assertTrue(bobRepo.pollContactIncoming("alice"))

        val bobMessages = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals(1, bobMessages.size)
        assertEquals("Post-0x0E-rekey secret message", bobMessages[0].rawTextContent)
    }

    @Test
    fun testVoiceReassemblesAfterRestartWithoutBlockingFollowingText() = runBlocking {
        setupPairedContacts()
        val clip = ByteArray(1_900) { (it * 31).toByte() }
        val bobContact = checkNotNull(bobRepo.getContact("alice"))
        val slots = RatchetChain.computeLookaheadSlots(bobContact.chainKeyIn, 0, 3)
        val missingTarget = CryptoUtils.toHex(slots[1].target)
        slots.forEach {
            it.msgKey.fill(0)
            it.edPrivateKeySeed.fill(0)
            it.nextChainKey.fill(0)
        }

        assertTrue(aliceRepo.sendVoiceNote("bob", clip, 11_875))
        val dropped = checkNotNull(sharedDht.storage.remove(missingTarget))
        assertTrue(aliceRepo.sendTextMessage("bob", "After the voice note"))
        bobRepo.checkLookaheadWindow("alice")
        val partial = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals("After the voice note", partial.single().rawTextContent)
        assertEquals(4, bobRepo.getContact("alice")?.counterIn)
        assertTrue(bobRepo.sendTextMessage("alice", "Received the following text"))
        assertTrue(aliceRepo.pollContactIncoming("bob"))
        val outgoing = aliceDb.messageDao().getMessagesForContactFlow("bob").first()
        assertEquals("PENDING_DELIVERY", outgoing.single { it.voiceBytes != null }.status)

        bobRepo.closeAndJoin()
        bobRepo = ChatRepository(database = bobDb, dhtLeafNode = sharedDht).apply {
            isFastTestMode = true
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        sharedDht.storage[missingTarget] = dropped
        assertTrue(bobRepo.pollContactIncoming("alice"))
        val received = bobDb.messageDao().getMessagesForContactFlow("alice").first()
            .single { it.voiceBytes != null }
        assertArrayEquals(clip, received.rawVoiceBytes)
        assertEquals(11_875, received.voiceDurationMs)
        assertEquals(0, received.seqNum)
        bobRepo.publishPendingDhtWrites()
        aliceRepo.checkPendingAcks("bob")
        val confirmed = aliceDb.messageDao().getMessagesForContactFlow("bob").first()
            .single { it.voiceBytes != null }
        assertEquals("DELIVERED", confirmed.status)
    }

    @Test
    fun testMicroReplyDirectAndGroupEndToEndWithRowBoundPersistence() = runBlocking {
        setupPairedContacts()

        // 1-on-1 root text message (seqEpoch = 0, seqNum = 0)
        assertTrue(aliceRepo.sendTextMessage("bob", "Original 1-on-1 message"))
        assertTrue(bobRepo.pollContactIncoming("alice"))

        val bobDirectMsgs0 = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals(1, bobDirectMsgs0.size)
        val rootDirect = bobDirectMsgs0[0]

        // 1-on-1 text reply + 1-on-1 voice reply referencing rootDirect
        assertTrue(
            bobRepo.sendTextMessage(
                contactId = "alice",
                text = "Text reply in 1-on-1",
                replyToSeqEpoch = rootDirect.seqEpoch,
                replyToSeqNum = rootDirect.seqNum
            )
        )
        val directVoicePayload = ByteArray(160) { ((it * 5 + 3) and 0x7F).toByte() }
        assertTrue(
            bobRepo.sendVoiceNote(
                contactId = "alice",
                voiceBytes = directVoicePayload,
                durationMs = 500,
                replyToSeqEpoch = rootDirect.seqEpoch,
                replyToSeqNum = rootDirect.seqNum
            )
        )

        assertTrue(aliceRepo.pollContactIncoming("bob"))
        val aliceDirectMsgs = aliceDb.messageDao().getMessagesForContactFlow("bob").first()
        assertEquals(3, aliceDirectMsgs.size)

        val aliceTextReply = aliceDirectMsgs.first { it.rawTextContent == "Text reply in 1-on-1" }
        val aliceVoiceReply = aliceDirectMsgs.first { it.rawVoiceBytes != null }
        assertEquals(rootDirect.seqEpoch, aliceTextReply.rawReplyToSeqEpoch)
        assertEquals(rootDirect.seqNum, aliceTextReply.rawReplyToSeqNum)
        assertEquals(rootDirect.seqEpoch, aliceVoiceReply.rawReplyToSeqEpoch)
        assertEquals(rootDirect.seqNum, aliceVoiceReply.rawReplyToSeqNum)
        assertArrayEquals(directVoicePayload, aliceVoiceReply.rawVoiceBytes)
        aliceDirectMsgs.forEach { it.validateRowBinding() }

        val bobDirectMsgsAfter = bobDb.messageDao().getMessagesForContactFlow("alice").first()
        assertEquals(3, bobDirectMsgsAfter.size)
        val bobTextReply = bobDirectMsgsAfter.first { it.isOutgoing && it.rawTextContent == "Text reply in 1-on-1" }
        val bobVoiceReply = bobDirectMsgsAfter.first { it.isOutgoing && it.rawVoiceBytes != null }
        assertEquals(rootDirect.seqEpoch, bobTextReply.rawReplyToSeqEpoch)
        assertEquals(rootDirect.seqNum, bobTextReply.rawReplyToSeqNum)
        assertEquals(rootDirect.seqEpoch, bobVoiceReply.rawReplyToSeqEpoch)
        assertEquals(rootDirect.seqNum, bobVoiceReply.rawReplyToSeqNum)
        bobDirectMsgsAfter.forEach { it.validateRowBinding() }

        // Group chat micro-reply round-trip (text + voice)
        val group = aliceRepo.createGroup("Reply Test Group", listOf("bob"))
        assertTrue(bobRepo.pollContactIncoming("alice"))

        assertTrue(aliceRepo.sendGroupMessage(group.groupId, "Group root message"))
        assertTrue(aliceRepo.sendGroupMessage(group.groupId, "Group text reply", replyToSeqEpoch = 0, replyToSeqNum = 0))
        val groupVoicePayload = ByteArray(140) { ((it * 7 + 1) and 0x7F).toByte() }
        assertTrue(
            aliceRepo.sendGroupVoiceNote(
                groupId = group.groupId,
                voiceBytes = groupVoicePayload,
                durationMs = 450,
                replyToSeqEpoch = 0,
                replyToSeqNum = 0
            )
        )

        assertTrue(bobRepo.pollGroupIncoming(group.groupId))
        val bobGroupMsgs = bobDb.messageDao().getMessagesForContactFlow(group.groupId).first()
        assertEquals(3, bobGroupMsgs.size)

        val bobGroupTextReply = bobGroupMsgs.first { it.rawTextContent == "Group text reply" }
        val bobGroupVoiceReply = bobGroupMsgs.first { it.rawVoiceBytes != null }
        assertEquals(0, bobGroupTextReply.rawReplyToSeqEpoch)
        assertEquals(0, bobGroupTextReply.rawReplyToSeqNum)
        assertEquals(0, bobGroupVoiceReply.rawReplyToSeqEpoch)
        assertEquals(0, bobGroupVoiceReply.rawReplyToSeqNum)
        assertArrayEquals(groupVoicePayload, bobGroupVoiceReply.rawVoiceBytes)
        bobGroupMsgs.forEach { it.validateRowBinding() }
    }
}
