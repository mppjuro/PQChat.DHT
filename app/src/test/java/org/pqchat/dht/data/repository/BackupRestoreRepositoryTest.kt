package org.pqchat.dht.data.repository

import android.app.Application
import androidx.room.Room
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.RestoredPeer
import org.pqchat.dht.data.db.RestoredPeerDao
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.media.StegoIdentityBackup
import org.pqchat.dht.media.StegoIdentityBackup.ContactBackupRecord
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.protocol.RatchetChain
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class BackupRestoreRepositoryTest {
    @Before
    fun installTestKey() {
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 3).toByte() }, "AES"))
    }

    @After
    fun resetTestKey() {
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun legacyCopyDoesNotRewindAnActiveContact() = runBlocking {
        val saved = legacyContact("peer")
        val legacyUsedSlot = RatchetChain.deriveSlot(saved.chainKeyOut, saved.counterOut)
        val nextTarget = RatchetChain.deriveSlot(legacyUsedSlot.nextChainKey, saved.counterOut + 1).target
        val backup = encodeLegacyPng(saved)
        FakeDht().use { dht ->
            dht.start()
            withRepository(dht) { _, repository ->
                repository.addContact(ContactEntity(
                    id = saved.id, name = "Current name", chainKeyOut = legacyUsedSlot.nextChainKey,
                    chainKeyIn = CryptoUtils.secureRandomBytes(64), counterOut = saved.counterOut + 1,
                    counterIn = 12, rekeyEpoch = 5, isVerified = false
                ))
                repeat(2) { assertEquals(0, importLegacyPng(repository, backup)) }
                val active = requireNotNull(repository.getContact(saved.id))
                assertEquals("Current name", active.rawName)
                assertEquals(saved.counterOut + 1, active.counterOut)
                assertEquals(12, active.counterIn)
                assertEquals(5L, active.rekeyEpoch)
                assertFalse(active.isVerified)
                assertTrue(repository.getRestoredPeersFlow().first().isEmpty())
                assertTrue(repository.sendTextMessage(saved.id, "New message"))
                assertNull(dht.getMutable(legacyUsedSlot.target))
                assertTrue(dht.getMutable(nextTarget) != null)
            }
        }
        saved.zero()
        legacyUsedSlot.msgKey.fill(0)
        legacyUsedSlot.edPrivateKeySeed.fill(0)
        legacyUsedSlot.nextChainKey.fill(0)
    }

    @Test
    fun twoDevicesFromTheSameCopyStayOfflineUntilFreshPairings() = runBlocking {
        val saved = legacyContact("peer")
        val backup = encodeLegacyPng(saved)
        val usedSlot = RatchetChain.deriveSlot(saved.chainKeyOut, saved.counterOut)
        FakeDht().use { dht ->
            dht.start()
            withRepository(dht) { _, first ->
                withRepository(dht) { _, second ->
                    for (repository in listOf(first, second)) {
                        assertEquals(1, importLegacyPng(repository, backup))
                        assertEquals(0, importLegacyPng(repository, backup))
                        assertEquals(saved.name, repository.getRestoredPeersFlow().first().single().displayName)
                        assertNull(repository.getContact(saved.id))
                        assertFalse(repository.sendTextMessage(saved.id, "Must not be sent"))
                    }
                    assertEquals(0L, dht.totalPutCalls)

                    val firstTarget = verifyAndSend(first, saved.id)
                    val secondTarget = verifyAndSend(second, saved.id)
                    assertFalse(firstTarget.contentEquals(secondTarget))
                    assertFalse(firstTarget.contentEquals(usedSlot.target))
                    assertFalse(secondTarget.contentEquals(usedSlot.target))
                    assertNull(dht.getMutable(usedSlot.target))
                    assertTrue(dht.getMutable(firstTarget) != null)
                    assertTrue(dht.getMutable(secondTarget) != null)
                    assertEquals(0, importLegacyPng(first, backup))
                    assertEquals(0, importLegacyPng(second, backup))
                }
            }
        }
        saved.zero()
        usedSlot.msgKey.fill(0)
        usedSlot.edPrivateKeySeed.fill(0)
        usedSlot.nextChainKey.fill(0)
    }

    @Test
    fun cancelledImportRollsBackAlreadyInsertedPeers() = runBlocking {
        val saved = listOf(legacyContact("peer-a"), legacyContact("peer-b"))
        try {
            FakeDht().use { dht ->
                withRepository(dht) { database, repository ->
                    val inserted = CompletableDeferred<Unit>()
                    val persisted = database.restoredPeerDao()
                    val interrupted = object : RestoredPeerDao by persisted {
                        override suspend fun insert(peers: List<RestoredPeer>): List<Long> {
                            persisted.insert(peers.take(1))
                            inserted.complete(Unit)
                            awaitCancellation()
                        }
                    }
                    coroutineScope {
                        val importing = launch { BackupContactImporter(database, interrupted).importContacts(saved) }
                        withTimeout(5_000L) { inserted.await() }
                        importing.cancelAndJoin()
                    }
                    assertTrue(repository.getRestoredPeersFlow().first().isEmpty())
                    for (peer in saved) {
                        assertNull(repository.getContact(peer.id))
                        assertFalse(repository.sendTextMessage(peer.id, "Must not be sent"))
                    }
                    assertEquals(0L, dht.totalPutCalls)
                    assertEquals(2, repository.importBackupContacts(saved))
                    assertEquals(2, repository.getRestoredPeersFlow().first().size)
                }
            }
        } finally {
            saved.forEach { it.zero() }
        }
    }

    private suspend fun verifyAndSend(repository: ChatRepository, id: String): ByteArray {
        val initiator = HandshakeManager.aliceCreateHandshake()
        val responder = HandshakeManager.bobProcessQr(initiator.qrBytes)
        try {
            val fresh = HandshakeManager.aliceFinalize(initiator.skA, initiator.pkA, initiator.seedInit, responder.frame)
            assertEquals(responder.sas, fresh.sas)
            assertArrayEquals(responder.chainKeyAtoB, fresh.chainKeyOut)
            val contact = ContactEntity(
                id = id, name = "Peer", chainKeyOut = fresh.chainKeyOut, chainKeyIn = fresh.chainKeyIn,
                counterOut = 0, counterIn = 0, sas = fresh.sas, fingerprint = fresh.fingerprint,
                isVerified = true, resyncRootKeyOut = fresh.resyncRootKeyOut, resyncRootKeyIn = fresh.resyncRootKeyIn
            )
            try {
                assertTrue(repository.completeRestoredPeerPairing(contact))
                assertTrue(repository.getRestoredPeersFlow().first().isEmpty())
                assertTrue(repository.sendTextMessage(id, "First message in fresh session"))
                return requireNotNull(repository.messageDao.getMessagesForContactFlow(id).first().single().slotTarget)
            } finally {
                contact.zeroSensitiveMemory()
            }
        } finally {
            initiator.destroySensitiveKeys()
            responder.destroySensitiveKeys()
        }
    }

    private fun encodeLegacyPng(peer: ContactBackupRecord): ByteArray = StegoIdentityBackup.exportBackupToPng8(
        StegoIdentityBackup.BackupPayload(contacts = listOf(peer)),
        "test backup password",
        kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
    )

    private suspend fun importLegacyPng(repository: ChatRepository, backup: ByteArray): Int {
        val decoded = StegoIdentityBackup.importBackupFromPng8(backup, "test backup password")
        return try {
            repository.importBackupContacts(decoded.contacts)
        } finally {
            decoded.zero()
        }
    }

    private fun legacyContact(id: String) = ContactBackupRecord(
        id = id, name = "Saved peer", chainKeyOut = CryptoUtils.secureRandomBytes(64),
        chainKeyIn = CryptoUtils.secureRandomBytes(64), counterOut = 7, counterIn = 3, rekeyEpoch = 2,
        receivedBitmapBase = 0, receivedBitmap = ByteArray(128), lastActive = 0L, isInitiator = true,
        sas = "1111-2222", fingerprint = "legacy", isVerified = true
    )

    private suspend fun withRepository(dht: FakeDht, block: suspend (AppDatabase, ChatRepository) -> Unit) {
        val database = Room.inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java).build()
        try {
            val repository = ChatRepository(database, dht).apply {
                delayedPutMaxMs = 0L
                decoyPutSlotsCount = 0
                enableDecoyGets = false
            }
            try {
                block(database, repository)
            } finally {
                repository.closeAndJoin()
            }
        } finally {
            database.close()
        }
    }
}
