package org.pqchat.dht.crypto

import android.content.SharedPreferences
import android.util.Log
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.data.db.EncryptedBlob
import org.pqchat.dht.data.db.EncryptedLong
import org.pqchat.dht.data.db.EncryptedText
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.PinAuthResult
import org.pqchat.dht.debug.LogTree
import org.pqchat.dht.debug.SecureLog
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeContactDao
import org.pqchat.dht.test.BaseFakeMessageDao
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec

class DuressPinKeystoreTest {

    private val testMasterKey = SecretKeySpec(ByteArray(32) { (it * 17 + 23).toByte() }, "AES")
    private lateinit var fakePrefs: FakeSharedPreferences
    private lateinit var settingsManager: AppSettingsManager

    @Before
    fun setUp() {
        KeystoreCrypto.resetForTesting()
        KeystoreCrypto.setTestSecretKey(testMasterKey)

        fakePrefs = FakeSharedPreferences()
        settingsManager = AppSettingsManager(sharedPreferences = fakePrefs)
    }

    @After
    fun tearDown() {
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun testKeystoreMasterKeyPermanentWipe() {
        assertTrue("Master key must be present initially", KeystoreCrypto.hasMasterKey())
        assertFalse("Master key must not be marked wiped initially", KeystoreCrypto.isMasterKeyWiped())

        val secretMessage = "Top secret ratchet state before duress wipe"
        val cipherText = KeystoreCrypto.encryptString(secretMessage)
        assertNotNull(cipherText)
        assertEquals(secretMessage, KeystoreCrypto.decryptString(cipherText))

        // Trigger permanent destruction of Keystore master key
        val deleted = KeystoreCrypto.deleteMasterKey()
        assertTrue("deleteMasterKey must return true", deleted)

        assertFalse("hasMasterKey must be false after wipe", KeystoreCrypto.hasMasterKey())
        assertTrue("isMasterKeyWiped must be true after wipe", KeystoreCrypto.isMasterKeyWiped())

        // Encrypt attempt must fail closed immediately
        val exEncrypt = assertThrows(IllegalStateException::class.java) {
            KeystoreCrypto.encryptString("New attempt after panic wipe")
        }
        assertTrue(
            "Exception message must mention wiped master key",
            exEncrypt.message!!.contains("wipe", ignoreCase = true) || exEncrypt.message!!.contains("destroy", ignoreCase = true)
        )

        // Decrypt attempt must fail closed immediately
        val exDecrypt = assertThrows(IllegalStateException::class.java) {
            KeystoreCrypto.decryptString(cipherText)
        }
        assertTrue(
            "Exception message must mention wiped master key",
            exDecrypt.message!!.contains("wipe", ignoreCase = true) || exDecrypt.message!!.contains("destroy", ignoreCase = true)
        )
    }

    @Test
    fun testDuressPinVerificationAndState() = runBlocking {
        // Initially no PIN set
        assertFalse(settingsManager.isAppLockPinSet.value)
        assertFalse(settingsManager.isDuressPinSet.value)
        assertFalse(settingsManager.isDuressActive.value)
        assertEquals(PinAuthResult.NO_PIN_SET, settingsManager.verifyPin("1234"))

        // Set App Lock PIN
        settingsManager.setAppLockPin("1234")
        assertTrue(settingsManager.isAppLockPinSet.value)
        assertEquals(PinAuthResult.NORMAL_UNLOCK, settingsManager.verifyPin("1234"))
        assertEquals(PinAuthResult.INVALID, settingsManager.verifyPin("0000"))

        // Set Duress PIN
        settingsManager.setDuressPin("9999")
        assertTrue(settingsManager.isDuressPinSet.value)

        // Verify normal unlock still works
        assertEquals(PinAuthResult.NORMAL_UNLOCK, settingsManager.verifyPin("1234"))

        // Verify duress trigger
        assertEquals(PinAuthResult.DURESS_TRIGGERED, settingsManager.verifyPin("9999"))

        // Verify wrong PIN is still invalid
        assertEquals(PinAuthResult.INVALID, settingsManager.verifyPin("1111"))
    }

    @Test
    fun testDuressModeWorkflowIntegration() = runBlocking {
        settingsManager.setAppLockPin("1234")
        settingsManager.setDuressPin("9999")

        // User enters duress PIN
        val authResult = settingsManager.verifyPin("9999")
        assertEquals(PinAuthResult.DURESS_TRIGGERED, authResult)

        // Simulate ViewModel duress trigger action
        KeystoreCrypto.deleteMasterKey()
        settingsManager.setDuressActive(true)

        // Verify Keystore is permanently destroyed and decoy mode is activated
        assertTrue(KeystoreCrypto.isMasterKeyWiped())
        assertTrue(settingsManager.isDuressActive.value)

        // Verify that clearing duress state resets the active flag
        settingsManager.clearDuressActive()
        assertFalse(settingsManager.isDuressActive.value)
    }

    @Test
    fun testRemovePins() = runBlocking {
        settingsManager.setAppLockPin("1234")
        settingsManager.setDuressPin("9999")
        assertTrue(settingsManager.isAppLockPinSet.value)
        assertTrue(settingsManager.isDuressPinSet.value)

        // Remove duress PIN
        settingsManager.setDuressPin(null)
        assertFalse(settingsManager.isDuressPinSet.value)
        assertEquals(PinAuthResult.INVALID, settingsManager.verifyPin("9999"))
        assertEquals(PinAuthResult.NORMAL_UNLOCK, settingsManager.verifyPin("1234"))

        // Remove normal PIN
        settingsManager.setAppLockPin(null)
        assertFalse(settingsManager.isAppLockPinSet.value)
        assertEquals(PinAuthResult.NO_PIN_SET, settingsManager.verifyPin("1234"))
    }

    @Test
    fun testPbkdf2PinHashing120kIterationsAndLegacySha256Migration() = runBlocking {
        settingsManager.setAppLockPin("4321")
        val storedSaltHex = fakePrefs.getString("app_lock_pin_salt", null)!!
        val storedHashHex = fakePrefs.getString("app_lock_pin_hash", null)!!

        // Verify PBKDF2WithHmacSHA256 (120,000 iterations) was used instead of single SHA-256
        val saltBytes = hexToBytes(storedSaltHex)
        val factory = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = javax.crypto.spec.PBEKeySpec("4321".toCharArray(), saltBytes, 120_000, 256)
        val expectedPbkdf2Hex = CryptoUtils.toHex(factory.generateSecret(spec).encoded)
        assertEquals(expectedPbkdf2Hex, storedHashHex)

        // Simulate legacy single SHA-256 PIN entry in SharedPreferences and verify transparent migration
        val legacySalt = ByteArray(16) { (it + 1).toByte() }
        val legacyPin = "7788"
        val legacyDigest = java.security.MessageDigest.getInstance("SHA-256")
        legacyDigest.update(legacySalt)
        legacyDigest.update(legacyPin.toByteArray(Charsets.UTF_8))
        val legacyHashHex = CryptoUtils.toHex(legacyDigest.digest())

        fakePrefs.edit()
            .putString("app_lock_pin_salt", CryptoUtils.toHex(legacySalt))
            .putString("app_lock_pin_hash", legacyHashHex)
            .apply()

        assertEquals(PinAuthResult.NORMAL_UNLOCK, settingsManager.verifyPin(legacyPin))
        val migratedHashHex = fakePrefs.getString("app_lock_pin_hash", null)
        assertNotNull(migratedHashHex)
        assertNotEquals("Legacy SHA-256 hash must be migrated to PBKDF2", legacyHashHex, migratedHashHex)
        assertEquals(PinAuthResult.NORMAL_UNLOCK, settingsManager.verifyPin(legacyPin))
    }

    @Test
    fun testDuressActivationOverwritesPinHashesAndSaltsWithNoise() = runBlocking {
        settingsManager.setAppLockPin("1234")
        settingsManager.setDuressPin("9999")
        fakePrefs.edit().putBoolean("canary_triggered", true).apply()

        val origAppHash = fakePrefs.getString("app_lock_pin_hash", null)
        val origAppSalt = fakePrefs.getString("app_lock_pin_salt", null)
        val origDuressHash = fakePrefs.getString("duress_pin_hash", null)
        val origDuressSalt = fakePrefs.getString("duress_pin_salt", null)

        assertEquals(PinAuthResult.DURESS_TRIGGERED, settingsManager.verifyPin("9999"))
        settingsManager.setDuressActive(true)

        assertTrue(settingsManager.isDuressActive.value)
        assertFalse("Persisted duress flag must not remain on disk", fakePrefs.contains("is_duress_active"))
        assertFalse("Persisted canary flag must not remain on disk", fakePrefs.contains("canary_triggered"))

        val wipedAppHash = fakePrefs.getString("app_lock_pin_hash", null)
        val wipedAppSalt = fakePrefs.getString("app_lock_pin_salt", null)
        val wipedDuressHash = fakePrefs.getString("duress_pin_hash", null)
        val wipedDuressSalt = fakePrefs.getString("duress_pin_salt", null)

        assertNotNull(wipedAppHash)
        assertNotNull(wipedAppSalt)
        assertNotNull(wipedDuressHash)
        assertNotNull(wipedDuressSalt)
        assertNotEquals(origAppHash, wipedAppHash)
        assertNotEquals(origAppSalt, wipedAppSalt)
        assertNotEquals(origDuressHash, wipedDuressHash)
        assertNotEquals(origDuressSalt, wipedDuressSalt)

        // Original PINs must no longer validate after duress overwrite
        assertEquals(PinAuthResult.INVALID, settingsManager.verifyPin("1234"))
        assertEquals(PinAuthResult.INVALID, settingsManager.verifyPin("9999"))
    }

    @Test
    fun testConcurrentDecryptAndDeleteMasterKeyNeverThrowsAeadBadTag() {
        val ciphertext = KeystoreCrypto.encrypt(
            plaintext = "Concurrent duress race payload".toByteArray(Charsets.UTF_8),
            table = "contacts",
            id = "peer-1",
            column = "chainKeyIn"
        )!!

        val workers = 6
        val pool = Executors.newFixedThreadPool(workers)
        val startGate = CountDownLatch(1)
        val stopFlag = AtomicBoolean(false)
        val unexpectedErrors = CopyOnWriteArrayList<Throwable>()

        try {
            val futures = (0 until workers).map {
                pool.submit {
                    startGate.await()
                    while (!stopFlag.get()) {
                        try {
                            val row = KeystoreCrypto.decryptRowBoundV2(ciphertext, "contacts", "peer-1", "chainKeyIn")
                            assertEquals("Concurrent duress race payload", String(row.plaintext!!, Charsets.UTF_8))
                        } catch (ise: IllegalStateException) {
                            assertTrue(
                                "Post-wipe failure must be fail-closed IllegalStateException: ${ise.message}",
                                ise.message?.contains("wipe", ignoreCase = true) == true ||
                                    ise.message?.contains("destroy", ignoreCase = true) == true ||
                                    ise.message?.contains("Fail-closed", ignoreCase = true) == true
                            )
                            break
                        } catch (badTag: AEADBadTagException) {
                            unexpectedErrors.add(badTag)
                            break
                        } catch (t: Throwable) {
                            unexpectedErrors.add(t)
                            break
                        }
                    }
                }
            }

            startGate.countDown()
            Thread.sleep(15L)
            assertTrue(KeystoreCrypto.deleteMasterKey())
            Thread.sleep(20L)
            stopFlag.set(true)
            futures.forEach { it.get(5, TimeUnit.SECONDS) }

            assertTrue("Concurrent decrypt + deleteMasterKey threw unexpected errors: $unexpectedErrors", unexpectedErrors.isEmpty())
        } finally {
            stopFlag.set(true)
            pool.shutdownNow()
        }
    }

    @Test
    fun testPollingAndOutboxShortCircuitCleanlyAfterDuressWipe() = runBlocking {
        val fakeDht = FakeDht()
        val contactDao = BaseFakeContactDao()
        val messageDao = BaseFakeMessageDao()
        val chunkDao = BaseFakeChunkDao()
        val repository = ChatRepository(
            contactDao = contactDao,
            messageDao = messageDao,
            chunkDao = chunkDao,
            pendingRekeyOfferDao = null,
            dhtLeafNode = fakeDht,
            settingsManager = settingsManager
        )

        val logEvents = CopyOnWriteArrayList<Triple<Int, String, Throwable?>>()
        val captureTree = object : LogTree() {
            override fun emit(priority: Int, tag: String, sanitizedMessage: String, sanitizedThrowable: Throwable?) {
                logEvents.add(Triple(priority, sanitizedMessage, sanitizedThrowable))
            }
        }

        SecureLog.uprootAll()
        SecureLog.plant(captureTree)
        try {
            KeystoreCrypto.deleteMasterKey()

            val polled = repository.pollConstantBatch(null)
            val dmsTriggered = repository.checkAndTriggerDeadManSwitch()
            repository.preWarmAllContactsNextTargets()
            val expired = repository.expireOutdatedPendingMessages(60_000L)
            val acks = repository.checkPendingAcks(null)
            val purged = repository.purgeExpiredMessages()
            val retransmitted = repository.retransmitUnconfirmedGroupControls()
            repository.ensureSelfNotesContactExists()
            val polledAll = repository.pollAllContactsIncoming()
            repository.wipeForDuress()

            assertFalse("pollConstantBatch must short-circuit to false after duress wipe", polled)
            assertFalse("checkAndTriggerDeadManSwitch must short-circuit to false after duress wipe", dmsTriggered)
            assertTrue("expireOutdatedPendingMessages must return empty after duress wipe", expired.isEmpty())
            assertEquals("checkPendingAcks must return 0 after duress wipe", 0, acks)
            assertEquals("purgeExpiredMessages must return 0 after duress wipe", 0, purged)
            assertEquals("retransmitUnconfirmedGroupControls must return 0 after duress wipe", 0, retransmitted)
            assertTrue("pollAllContactsIncoming must return empty after duress wipe", polledAll.isEmpty())
            assertFalse(
                "No AEADBadTagException may be logged after duress wipe",
                logEvents.any { (_, msg, tr) ->
                    msg.contains("AEADBadTagException") || tr is AEADBadTagException ||
                        tr?.message?.contains("AEADBadTagException") == true
                }
            )
            assertFalse("No ERROR log may be emitted after duress wipe", logEvents.any { it.first >= Log.ERROR })
        } finally {
            SecureLog.resetToDefaultTree()
            repository.close()
            fakeDht.close()
        }
    }

    @Test
    fun testPausedSingletonsInertWhileWipedAndRestartableForTests() = runBlocking {
        val fakeDht = FakeDht()
        val repository = ChatRepository(
            contactDao = BaseFakeContactDao(),
            messageDao = BaseFakeMessageDao(),
            chunkDao = BaseFakeChunkDao(),
            pendingRekeyOfferDao = null,
            dhtLeafNode = fakeDht,
            settingsManager = settingsManager
        )
        val pollingScheduler = org.pqchat.dht.service.PollingScheduler(
            context = null,
            repository = repository,
            dhtLeafNode = fakeDht,
            settingsManager = settingsManager
        )
        val trafficGenerator = org.pqchat.dht.traffic.PoissonTrafficGenerator(
            dhtLeafNode = fakeDht
        )
        try {
            pollingScheduler.pollingManager.isFastMode = true
            trafficGenerator.isFastMode = true
            pollingScheduler.start()
            trafficGenerator.start()

            KeystoreCrypto.deleteMasterKey()
            pollingScheduler.pause()
            trafficGenerator.pause()
            repository.wipeForDuress()

            // Calls while master key is wiped must remain fail-closed no-ops
            pollingScheduler.start()
            pollingScheduler.onAppForegrounded()
            pollingScheduler.onChatOpened("peer-1")
            trafficGenerator.start()
            trafficGenerator.triggerImmediateTick()
            val coverEvent = trafficGenerator.processCoverTrafficTick()
            assertEquals("Cover tick must emit 0 bytes while wiped", 0, coverEvent.payloadSize)
            assertFalse("Cover tick must fail closed while wiped", coverEvent.success)

            // Restore test key (allowed only in test environments) and verify paused singletons restart cleanly
            KeystoreCrypto.setTestSecretKey(testMasterKey)
            trafficGenerator.start()
            pollingScheduler.start()
            pollingScheduler.onChatOpened("peer-1")
            assertEquals(
                org.pqchat.dht.traffic.AdaptivePollingManager.PollingState.FOREGROUND_CHAT,
                pollingScheduler.pollingManager.currentState.value
            )
            pollingScheduler.onAppMinimized()
            assertEquals(
                org.pqchat.dht.traffic.AdaptivePollingManager.PollingState.BACKGROUND_IDLE,
                pollingScheduler.pollingManager.currentState.value
            )
            pollingScheduler.onDeviceScreenOff()
            assertEquals(
                org.pqchat.dht.traffic.AdaptivePollingManager.PollingState.DOZE_SLEEP,
                pollingScheduler.pollingManager.currentState.value
            )
        } finally {
            trafficGenerator.stop()
            pollingScheduler.stop()
            repository.close()
            fakeDht.close()
        }
    }

    @Test
    fun testMessageDaoRebindsAllEncryptedColumnsOnSeqNumChange() = runBlocking {
        val fakeDao = BaseFakeMessageDao()
        val initialMsg = MessageEntity(
            id = 42L,
            contactId = "peer-rebind",
            isOutgoing = true,
            seqEpoch = 0,
            seqNum = 1,
            ackNum = 0,
            timestamp = 1_000L,
            textContent = "Original message body",
            status = "QUEUED",
            ackRatchetKey = ByteArray(32) { 0x11 },
            slotEdSeed = ByteArray(32) { 0x22 },
            senderMemberId = "member-1",
            senderName = "Bob",
            ephemeralTtlSeconds = 60L,
            expiresAtTimestamp = 99_000L,
            reaction = "👍",
            voiceBytes = byteArrayOf(1, 2, 3, 4),
            voiceDurationMs = 1500,
            replyToSeqEpoch = 0,
            replyToSeqNum = 0
        )
        fakeDao.insertMessage(initialMsg)

        fakeDao.updateMessageStatusAndSeq(42L, "PENDING_DELIVERY", 2)
        val afterSeqUpdate = fakeDao.getMessageById(42L)!!
        afterSeqUpdate.validateRowBinding()
        assertEquals(2, afterSeqUpdate.seqNum)
        assertEquals("peer-rebind_0_2_true", afterSeqUpdate.messageRowId)
        assertEquals(60L, afterSeqUpdate.rawEphemeralTtlSeconds)
        assertEquals(99_000L, afterSeqUpdate.rawExpiresAtTimestamp)
        assertEquals("👍", afterSeqUpdate.rawReaction)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), afterSeqUpdate.rawVoiceBytes)

        val newRowId = MessageEntity.computeMessageRowId("peer-rebind", 0, 3, true)
        fakeDao.updateMessageForResend(
            id = 42L,
            status = "SENT_DHT",
            seqNum = 3,
            ackNum = 1,
            timestamp = 2_000L,
            slotTarget = ByteArray(20) { 0x33 },
            slotEdSeed = EncryptedBlob(ByteArray(32) { 0x44 }, "messages", newRowId, "slotEdSeed"),
            ackTarget = ByteArray(20) { 0x55 },
            ackRatchetKey = EncryptedBlob(ByteArray(32) { 0x66 }, "messages", newRowId, "ackRatchetKey"),
            retryCount = 1,
            textContent = EncryptedText("Resent message body", "messages", newRowId, "textContent"),
            imageBytes = null,
            replyToSeqEpoch = EncryptedLong(0L, "messages", newRowId, "replyToSeqEpoch"),
            replyToSeqNum = EncryptedLong(1L, "messages", newRowId, "replyToSeqNum")
        )
        val afterResend = fakeDao.getMessageById(42L)!!
        afterResend.validateRowBinding()
        assertEquals(3, afterResend.seqNum)
        assertEquals("peer-rebind_0_3_true", afterResend.messageRowId)
        assertEquals("Resent message body", afterResend.rawTextContent)
        assertEquals(60L, afterResend.rawEphemeralTtlSeconds)
        assertEquals(99_000L, afterResend.rawExpiresAtTimestamp)
        assertEquals("👍", afterResend.rawReaction)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), afterResend.rawVoiceBytes)
    }

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length / 2
        return ByteArray(len) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    /**
     * Lightweight in-memory implementation of SharedPreferences for hermetic JVM tests.
     */
    private class FakeSharedPreferences : SharedPreferences {
        private val data = mutableMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = HashMap(data)
        override fun getString(key: String?, defValue: String?): String? = (data[key] as? String) ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            @Suppress("UNCHECKED_CAST") (data[key] as? MutableSet<String>) ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun edit(): SharedPreferences.Editor = Editor(this)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private class Editor(private val prefs: FakeSharedPreferences) : SharedPreferences.Editor {
            private val changes = mutableMapOf<String, Any?>()
            private var clearRequested = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor {
                if (key != null) changes[key] = value
                return this
            }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor {
                if (key != null) changes[key] = values
                return this
            }
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor {
                if (key != null) changes[key] = value
                return this
            }
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor {
                if (key != null) changes[key] = value
                return this
            }
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor {
                if (key != null) changes[key] = value
                return this
            }
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor {
                if (key != null) changes[key] = value
                return this
            }
            override fun remove(key: String?): SharedPreferences.Editor {
                if (key != null) changes[key] = null
                return this
            }
            override fun clear(): SharedPreferences.Editor {
                clearRequested = true
                return this
            }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                if (clearRequested) {
                    prefs.data.clear()
                }
                for ((k, v) in changes) {
                    if (v == null) prefs.data.remove(k) else prefs.data[k] = v
                }
            }
        }
    }
}
