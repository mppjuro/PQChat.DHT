package org.pqchat.dht.data.repository

import android.app.Application
import androidx.room.Room
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.network.transport.Libp2pKademliaTransport
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class EphemeralDhtExpiryTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun expiryWritesSurviveRestartAndUseSeparateCoverTicksOnPrivateDht() = runBlocking {
        val savedFastMode = DhtLeafNode.isFastTestMode
        DhtLeafNode.isFastTestMode = false
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES"))
        val store = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false)
        val publisher = Libp2pKademliaTransport(autoBootstrap = false)
        val slotKey = Ed25519Engine.generateEphemeralKeyPair()
        val ackKey = CryptoUtils.secureRandomBytes(32)
        val ackSeed = CoverAckProtocol.deriveAckSeed(ackKey, "7")
        try {
            store.start()
            publisher.start()
            publisher.addPeer(Libp2pKademliaTransport.Libp2pPeer(store.myNodeId, "127.0.0.1", store.localPort))
            val slotTarget = Ed25519Engine.computeTarget(slotKey.publicKey)
            val ackTarget = CoverAckProtocol.computeAckTarget(ackKey, "7")
            val initialSeq = DhtClient.DEFAULT_MUTABLE_SEQ
            assertTrue(publisher.putMutable(slotTarget, BinaryFrameCodec.createTombstonePayload(), initialSeq,
                null, slotKey.seed, skipLocalStore = true))
            assertTrue(publisher.putMutable(ackTarget, BinaryFrameCodec.createTombstonePayload(), initialSeq + 1,
                null, ackSeed, skipLocalStore = true))

            val databaseFile = File(folder.root, "ephemeral.db")
            val messageId = withRepository(databaseFile, publisher) { database, repository, queue ->
                val dao = database.messageDao()
                val id = dao.insertMessage(MessageEntity(
                    contactId = "peer", isOutgoing = true, seqNum = 7, textContent = "Expiring message",
                    slotTarget = slotTarget, slotEdSeed = slotKey.seed, ackTarget = ackTarget, ackRatchetKey = ackKey,
                    ephemeralTtlSeconds = 1L, expiresAtTimestamp = System.currentTimeMillis() - 1L
                ))
                repository.purgeSingleExpiredMessage(requireNotNull(dao.getMessageById(id)))
                assertNull(dao.getMessageById(id))
                assertEquals(2, queue.size)
                assertTrue(queue.getAll().all { it.packetClass == PacketClass.BACKGROUND_COVER })
                assertEquals(2L, publisher.totalPutCalls)
                id
            }

            withRepository(databaseFile, publisher) { database, _, queue ->
                assertNull(database.messageDao().getMessageById(messageId))
                withTimeout(5_000) { while (queue.size < 2) delay(10) }
                assertEquals(2L, publisher.totalPutCalls)
                PoissonTrafficGenerator(dhtLeafNode = publisher, outboundPoissonQueue = queue).use { generator ->
                    repeat(2) { tick ->
                        generator.processCoverTrafficTick()
                        assertEquals(3L + tick, publisher.totalPutCalls)
                    }
                }

                val messageTombstone = requireNotNull(publisher.getMutable(slotTarget, skipLocalStore = true))
                val ackTombstone = requireNotNull(publisher.getMutable(ackTarget, skipLocalStore = true))
                assertEquals(initialSeq + 1, messageTombstone.seq)
                assertEquals(initialSeq + 2, ackTombstone.seq)
                assertEquals(900, messageTombstone.v.size)
                assertEquals(900, ackTombstone.v.size)
                assertFalse(messageTombstone.v.contentEquals(ackTombstone.v))
                assertTrue(database.dhtOutboxDao().getDue(System.currentTimeMillis() + 60_000L, 2).isEmpty())
            }
        } finally {
            publisher.stop()
            store.stop()
            ackSeed.fill(0)
            ackKey.fill(0)
            slotKey.seed.fill(0)
            KeystoreCrypto.resetForTesting()
            DhtLeafNode.isFastTestMode = savedFastMode
        }
    }

    private suspend fun <T> withRepository(
        path: File,
        client: DhtClient,
        block: suspend (AppDatabase, ChatRepository, OutboundPoissonQueue) -> T
    ): T {
        val database = Room.databaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java, path.absolutePath)
            .build()
        try {
            val queue = OutboundPoissonQueue()
            val repository = ChatRepository(database, client, outboundPoissonQueue = queue, isStrictPoissonShapingEnabled = true)
            try {
                return block(database, repository, queue)
            } finally {
                repository.closeAndJoin()
            }
        } finally {
            database.close()
        }
    }
}
