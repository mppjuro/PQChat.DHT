package org.pqchat.dht.data.repository

import android.app.Application
import android.content.Context
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HybridKemEngine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.crypto.SqiSignEngine
import org.pqchat.dht.crypto.SqiSignParamSet
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.DirectSignatureKey
import org.pqchat.dht.data.db.LocalRevocationKeyEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.WholeRecordCoding
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.UUID
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class KeyRevocationV2PersistenceAndRsTest {

    private lateinit var context: Context
    private lateinit var dht: FakeDht
    private val openDbs = mutableListOf<Pair<String, AppDatabase>>()
    private val openRepos = mutableListOf<ChatRepository>()

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it * 19 + 3).toByte() }, "AES"))
        dht = FakeDht(minDelayMs = 0L, maxDelayMs = 0L).apply { start() }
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

    private fun openFilePeer(
        name: String,
        coding: AttachmentCoding
    ): Triple<AppDatabase, AppSettingsManager, ChatRepository> {
        val settings = AppSettingsManager(context = null).apply {
            setAttachmentCoding(coding)
            setStrictPoissonShapingEnabled(false)
        }
        val db = Room.databaseBuilder(context, AppDatabase::class.java, name).build()
        val repo = ChatRepository(
            database = db,
            dhtLeafNode = dht,
            settingsManager = settings,
            isStrictPoissonShapingEnabled = false
        ).apply {
            enableDecoyGets = false
            decoyPutSlotsCount = 0
            delayedPutMaxMs = 0L
            researchTelemetryProvider = { null }
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }
        openDbs.add(name to db)
        openRepos.add(repo)
        return Triple(db, settings, repo)
    }

    private suspend fun restartPeer(
        name: String,
        db: AppDatabase,
        repo: ChatRepository,
        coding: AttachmentCoding
    ): Triple<AppDatabase, AppSettingsManager, ChatRepository> {
        repo.closeAndJoin()
        db.close()
        openRepos.remove(repo)
        openDbs.removeAll { it.second === db }
        return openFilePeer(name, coding)
    }

    @Test
    fun `hybrid binding watermark and separated 832B transition survive Room restart and preserve anti-downgrade`() = runBlocking {
        val aliceName = "alice-rev-${UUID.randomUUID()}.db"
        val bobName = "bob-rev-${UUID.randomUUID()}.db"
        val (aliceDb, _, aliceRepo) = openFilePeer(aliceName, AttachmentCoding.OFF)
        var (bobDb, _, bobRepo) = openFilePeer(bobName, AttachmentCoding.OFF)

        val ckAtoB = CryptoUtils.secureRandomBytes(64)
        val ckBtoA = CryptoUtils.secureRandomBytes(64)
        val aliceInitKp = HybridKemEngine.generateKeyPair()
        val aliceNewKp = HybridKemEngine.generateKeyPair()
        val aliceEdSeed = CryptoUtils.secureRandomBytes(32)
        val aliceEdKp = Ed25519Engine.generateKeyPairFromSeed(aliceEdSeed)
        val aliceRevSqiKp = SqiSignEngine.generateKeyPair()
        val aliceDirectSqiKp = SqiSignEngine.generateKeyPair()
        val newPkHash = CryptoUtils.sha256(aliceNewKp.combinedPublicKey)

        try {
            aliceRepo.addContact(ContactEntity("bob", "Bob", ckAtoB, ckBtoA, 0, 0, isInitiator = true, isVerified = true))
            bobRepo.addContact(ContactEntity("alice", "Alice", ckBtoA, ckAtoB, 0, 0, isInitiator = false, isVerified = true))

            // Preserve historical signed message and direct_signature_keys row strictly separate from revocation key
            val historicalMsgId = bobDb.messageDao().insertMessage(
                MessageEntity(
                    contactId = "alice",
                    isOutgoing = false,
                    seqEpoch = 0,
                    seqNum = 999,
                    ackNum = 0,
                    timestamp = 1_700_000_000_000L,
                    textContent = "Historical signed direct text",
                    status = "DELIVERED",
                    sqiSignVerified = true
                )
            )
            bobDb.directSignatureKeyDao().insert(
                DirectSignatureKey.bind("alice", inbound = true, SqiSignEngine.publicKey(aliceDirectSqiKp))
            )

            // Production gate must block activating v2 as production on Bouncy Castle 1.87
            assertThrows(IllegalStateException::class.java) {
                runBlocking {
                    aliceRepo.sendHybridKeyRevocationFrameExperimental(
                        contactId = "bob",
                        revokedIdentifier = "alice",
                        offlineMasterSeed = aliceEdSeed,
                        sqiSignRecoveryKeyPair = aliceRevSqiKp,
                        requireProductionReady = true
                    )
                }
            }

            // Bind Alice's hybrid recovery key on Bob (different from direct-text SQIsign key)
            bobRepo.bindHybridRecoveryKeyForContact(
                contactId = "alice",
                initialHybridPublicKey = aliceInitKp.combinedPublicKey,
                ed25519RecoveryPublicKey = aliceEdKp.publicKey,
                sqiSignRecoveryPublicKey = SqiSignEngine.publicKey(aliceRevSqiKp),
                paramSet = SqiSignParamSet.V2_0_LVL3,
                sasVerified = true
            )

            // Store Alice's local revocation key strictly in local_revocation_keys (separate table)
            aliceDb.revocationRecoveryBindingDao().upsertLocalRecoveryKey(
                LocalRevocationKeyEntity.bind(
                    purpose = LocalRevocationKeyEntity.PURPOSE_REVOCATION_RECOVERY,
                    cryptoParamVersion = SqiSignParamSet.V2_0_LVL3.wireId.toInt(),
                    bytes = aliceRevSqiKp
                )
            )
            assertNull(aliceDb.directSignatureKeyDao().get("bob", inbound = false))

            // Alice sends experimental 0x0F v2 revocation over DHT committing newPkHash
            assertTrue(
                aliceRepo.sendHybridKeyRevocationFrameExperimental(
                    contactId = "bob",
                    revokedIdentifier = "alice",
                    offlineMasterSeed = aliceEdSeed,
                    sqiSignRecoveryKeyPair = null,
                    revokedEpochOverride = 1L,
                    newEpoch = 2L,
                    newHybridPkHash = newPkHash,
                    note = "Device rotation"
                )
            )
            assertTrue(bobRepo.pollContactIncoming("alice"))
            assertTrue(bobRepo.isIdentifierRevoked("alice"))
            assertEquals(1L, bobDb.revocationRecoveryBindingDao().getBinding("alice")?.lastVerifiedRevokedEpoch)

            // Restart Bob completely (fresh Room instance + empty in-memory KeyRevocationManager)
            val restarted = restartPeer(bobName, bobDb, bobRepo, AttachmentCoding.OFF)
            bobDb = restarted.first
            bobRepo = restarted.third
            bobRepo.hydrateRevocationBindingsFromDb()

            // Historical signed message and direct-text pin remain intact
            val historical = bobDb.messageDao().getMessageById(historicalMsgId)
            assertNotNull(historical)
            assertTrue(historical!!.sqiSignVerified)
            assertArrayEquals(
                SqiSignEngine.publicKey(aliceDirectSqiKp),
                bobDb.directSignatureKeyDao().get("alice", inbound = true)?.keyBytes?.raw
            )

            // After restart: v1 downgrade frame MUST still be rejected (even via full DHT polling path)
            val alertCountBefore = bobDb.messageDao().getMessagesForContactFlow("alice").first()
                .count { it.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true }
            assertEquals(1, alertCountBefore)
            val slot1 = RatchetChain.deriveSlot(ckAtoB, 1)
            val v1DowngradePlain = BinaryFrameCodec.encodeKeyRevocation(
                seqNum = 1, ackNum = 0, timestampUTC = System.currentTimeMillis(),
                revokedEpoch = 5L,
                compromisedIdentityHash = CryptoUtils.sha256("alice".toByteArray()),
                offlineMasterPrivateSeed = aliceEdSeed,
                revokedIdentifier = "alice",
                note = "Downgrade after restart"
            )
            val v1Frame = BinaryFrameCodec.packAeadFrame(slot1.msgKey, v1DowngradePlain, slot1.target, "AliceToBob")
            assertTrue(dht.putMutable(slot1.target, v1Frame, 1L, null, slot1.edPrivateKeySeed, false))
            bobRepo.pollContactIncoming("alice")
            assertEquals(1L, bobDb.revocationRecoveryBindingDao().getBinding("alice")?.lastVerifiedRevokedEpoch)
            val alertCountAfterDowngrade = bobDb.messageDao().getMessagesForContactFlow("alice").first()
                .count { it.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true }
            assertEquals("v1 downgrade must not record a revocation alert", 1, alertCountAfterDowngrade)

            // After restart: replay of epoch 1 MUST still be rejected
            val slot2 = RatchetChain.deriveSlot(ckAtoB, 2)
            val replayPlain = BinaryFrameCodec.encodeKeyRevocationV2(
                seqNum = 2, ackNum = 0, timestampUTC = System.currentTimeMillis(),
                paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                compromisedIdentityHash = CryptoUtils.sha256("alice".toByteArray()),
                newHybridPkHash = newPkHash, offlineMasterPrivateSeed = aliceEdSeed,
                sqiSignRecoveryKeyPair = aliceRevSqiKp, revokedIdentifier = "alice", note = "Replay"
            )
            val replayFrame = BinaryFrameCodec.packAeadFrame(slot2.msgKey, replayPlain, slot2.target, "AliceToBob")
            assertTrue(dht.putMutable(slot2.target, replayFrame, 1L, null, slot2.edPrivateKeySeed, false))
            bobRepo.pollContactIncoming("alice")
            assertEquals(1L, bobDb.revocationRecoveryBindingDao().getBinding("alice")?.lastVerifiedRevokedEpoch)
            val alertCountAfterReplay = bobDb.messageDao().getMessagesForContactFlow("alice").first()
                .count { it.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true }
            assertEquals("Replayed epoch 1 must not record a revocation alert", 1, alertCountAfterReplay)

            // After restart: separated 832 B replacement key completes transition once QR/SAS is re-verified
            val done = bobRepo.completePendingEpochTransition(
                contactId = "alice",
                newHybridPublicKey = aliceNewKp.combinedPublicKey,
                qrSasReverified = true
            )
            assertTrue(done is KeyRevocationManager.TransitionCompletionResult.Completed)
            assertEquals(2L, bobDb.revocationRecoveryBindingDao().getBinding("alice")?.currentEpoch)
            assertNull(bobDb.revocationRecoveryBindingDao().getBinding("alice")?.pendingNewHybridPkHash)
        } finally {
            aliceInitKp.wipe()
            aliceNewKp.wipe()
            aliceEdKp.seed.fill(0)
            aliceEdSeed.fill(0)
            aliceRevSqiKp.fill(0)
            aliceDirectSqiKp.fill(0)
        }
    }

    @Test
    fun `0x0F v2 delivers reliably under RS 2_of_3 even when shard 0 is lost`() = runBlocking {
        val aliceName = "alice-rs-${UUID.randomUUID()}.db"
        val bobName = "bob-rs-${UUID.randomUUID()}.db"
        val (_, _, aliceRepo) = openFilePeer(aliceName, AttachmentCoding.TWO_OF_THREE)
        val (_, _, bobRepo) = openFilePeer(bobName, AttachmentCoding.TWO_OF_THREE)

        val ckAtoB = CryptoUtils.secureRandomBytes(64)
        val ckBtoA = CryptoUtils.secureRandomBytes(64)
        val aliceInitKp = HybridKemEngine.generateKeyPair()
        val aliceEdSeed = CryptoUtils.secureRandomBytes(32)
        val aliceEdKp = Ed25519Engine.generateKeyPairFromSeed(aliceEdSeed)
        val aliceRevSqiKp = SqiSignEngine.generateKeyPair()

        try {
            aliceRepo.addContact(ContactEntity("bob", "Bob", ckAtoB, ckBtoA, 0, 0, isInitiator = true, isVerified = true))
            bobRepo.addContact(ContactEntity("alice", "Alice", ckBtoA, ckAtoB, 0, 0, isInitiator = false, isVerified = true))
            bobRepo.bindHybridRecoveryKeyForContact(
                contactId = "alice",
                initialHybridPublicKey = aliceInitKp.combinedPublicKey,
                ed25519RecoveryPublicKey = aliceEdKp.publicKey,
                sqiSignRecoveryPublicKey = SqiSignEngine.publicKey(aliceRevSqiKp),
                paramSet = SqiSignParamSet.V2_0_LVL3,
                sasVerified = true
            )

            val slot0 = RatchetChain.deriveSlot(ckAtoB, 0)
            assertTrue(
                aliceRepo.sendHybridKeyRevocationFrameExperimental(
                    contactId = "bob",
                    revokedIdentifier = "alice",
                    offlineMasterSeed = aliceEdSeed,
                    sqiSignRecoveryKeyPair = aliceRevSqiKp,
                    revokedEpochOverride = 1L,
                    note = "RS 2/3 revocation test"
                )
            )
            // Delete shard 0 so Bob MUST reconstruct the 0x0F v2 frame from shards 1 & 2
            val shard0Target = slot0.target
            dht.storage.remove(CryptoUtils.toHex(shard0Target))
            // Sanity check shards 1 and 2 exist
            val shard1Target = WholeRecordCoding.target(slot0.target, slot0.edPrivateKeySeed, 1)
            val shard2Target = WholeRecordCoding.target(slot0.target, slot0.edPrivateKeySeed, 2)
            assertNotNull(dht.storage[CryptoUtils.toHex(shard1Target)])
            assertNotNull(dht.storage[CryptoUtils.toHex(shard2Target)])

            assertTrue("Bob must recover 0x0F v2 from RS shards 1 & 2", bobRepo.pollContactIncoming("alice"))
            assertTrue(bobRepo.isIdentifierRevoked("alice"))
            val msgs = bobRepo.getMessagesFlow("alice").first()
            assertTrue(msgs.any { it.rawTextContent?.contains("Hybrid Ed25519 + SQIsign") == true })
        } finally {
            aliceInitKp.wipe()
            aliceEdKp.seed.fill(0)
            aliceEdSeed.fill(0)
            aliceRevSqiKp.fill(0)
        }
    }

    @Test
    fun `real SQLite MIGRATION_23_24 creates tables with foreign key cascade and preserves existing rows`() {
        val dbName = "mig23-24-${UUID.randomUUID()}.db"
        val factory = FrameworkSQLiteOpenHelperFactory()
        val helper = factory.create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbName)
                .callback(object : SupportSQLiteOpenHelper.Callback(23) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        db.execSQL("PRAGMA foreign_keys=ON")
                        db.execSQL("CREATE TABLE `contacts` (`id` TEXT NOT NULL, PRIMARY KEY(`id`))")
                        db.execSQL("CREATE TABLE `direct_signature_keys` (`contactId` TEXT NOT NULL, `inbound` INTEGER NOT NULL, `keyBytes` BLOB NOT NULL, PRIMARY KEY(`contactId`, `inbound`))")
                        db.execSQL("INSERT INTO `contacts` (`id`) VALUES ('peer-a')")
                        db.execSQL("INSERT INTO `direct_signature_keys` (`contactId`, `inbound`, `keyBytes`) VALUES ('peer-a', 1, X'0102')")
                    }

                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
                })
                .build()
        )
        try {
            val db = helper.writableDatabase
            db.execSQL("PRAGMA foreign_keys=ON")
            AppDatabase.MIGRATION_23_24.migrate(db)

            db.execSQL(
                """
                INSERT INTO `revocation_recovery_bindings`
                (`contactId`, `cryptoParamVersion`, `minAcceptedRevocationVersion`, `sasVerified`,
                 `initialHybridPkHash`, `ed25519RecoveryPublicKey`, `sqiSignRecoveryPublicKey`,
                 `currentEpoch`, `lastVerifiedRevokedEpoch`, `pendingNewEpoch`, `pendingNewHybridPkHash`,
                 `requiresQrRehandshake`, `boundAtTimestampUtc`)
                VALUES ('peer-a', 2, 2, 1, X'01', X'02', X'03', 1, 0, NULL, NULL, 1, 1000)
                """.trimIndent()
            )
            db.query("SELECT COUNT(*) FROM `direct_signature_keys` WHERE `contactId` = 'peer-a'").use {
                assertTrue(it.moveToFirst())
                assertEquals(1, it.getInt(0))
            }
            db.execSQL("DELETE FROM `contacts` WHERE `id` = 'peer-a'")
            db.query("SELECT COUNT(*) FROM `revocation_recovery_bindings` WHERE `contactId` = 'peer-a'").use {
                assertTrue(it.moveToFirst())
                assertEquals(0, it.getInt(0))
            }
        } finally {
            helper.close()
            context.deleteDatabase(dbName)
        }
    }
}
