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
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.RatchetChain
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.Security
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class CodedAttachmentReceiveIntegrationTest {
    private lateinit var db: AppDatabase
    private lateinit var dht: FakeDht
    private lateinit var repo: ChatRepository
    private lateinit var contact: ContactEntity

    @Before
    fun setUp() = runBlocking {
        KeystoreCrypto.setTestSecretKey(SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES"))
        db = Room.inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java).build()
        dht = FakeDht().also { it.start() }
        repo = ChatRepository(database = db, dhtLeafNode = dht).apply {
            enableDecoyGets = false
            researchTelemetryProvider = { null }
        }
        contact = ContactEntity(
            id = "alice",
            name = "Alice",
            chainKeyOut = Random(23).nextBytes(64),
            chainKeyIn = Random(26).nextBytes(64),
            counterOut = 0,
            counterIn = 0,
            isInitiator = false
        )
        db.contactDao().insertOrUpdate(contact)
    }

    @After
    fun tearDown() = runBlocking {
        repo.closeAndJoin()
        db.close()
        dht.stop()
        KeystoreCrypto.resetForTesting()
    }

    @Test
    fun `adaptive polling keeps its budget and recovers without the first two shard targets`() = runBlocking {
        val payload = Random(17).nextBytes(1700)
        val plan = publishShards(payload, dropped = setOf(0, 1))
        repeat(12) {
            val before = dht.getCalls.get()
            repo.pollConstantBatch(contact.id, batchSize = 8, intraBatchJitterMinMs = 0, intraBatchJitterMaxMs = 0)
            assertEquals(8, dht.getCalls.get() - before)
        }

        val message = db.messageDao().getMessagesForContactFlow(contact.id).first().single()
        assertArrayEquals(payload, message.imageBytes?.raw)
        assertEquals(1, db.contactDao().getContactById(contact.id)?.counterIn)
        assertEquals(1, repo.pendingAckQueue.size)
        assertEquals(plan.budgetedRecords, db.attachmentBudgetDao().getReservedRecords(contact.id, false, System.currentTimeMillis()))
        assertTrue(repo.imageDownloadProgress.value.isEmpty())
    }

    @Test
    fun `receipt rejects a shard addressed to the slot with a mismatched frame sequence`() = runBlocking {
        publishShards(Random(14).nextBytes(1700), headerSequence = 1)
        repeat(5) {
            repo.pollConstantBatch(contact.id, batchSize = 8, intraBatchJitterMinMs = 0, intraBatchJitterMaxMs = 0)
        }

        assertEquals(0, db.attachmentBudgetDao().getReservedRecords(contact.id, false, System.currentTimeMillis()))
        assertTrue(db.messageDao().getMessagesForContactFlow(contact.id).first().isEmpty())
        assertEquals(0, repo.pendingAckQueue.size)
    }

    @Test
    fun `scheduled polling reconstructs legacy DHT chunks within the same eight query budget`() = runBlocking {
        repo.pollBatchRandom = java.util.Random(51)
        val payload = Random(87).nextBytes(3_200)
        val slot = RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
        val chunks = ChunkingEngine.splitData(payload, slot.edPrivateKeySeed, slot.msgKey, 0, 0, contact.inboundDirection)
        try {
            for (chunk in chunks) {
                assertTrue(dht.putMutable(chunk.target, chunk.frame, DhtClient.DEFAULT_MUTABLE_SEQ, sk = chunk.edPrivateKeySeed))
            }
        } finally {
            chunks.forEach { it.edPrivateKeySeed.fill(0) }
            slot.edPrivateKeySeed.fill(0)
            slot.msgKey.fill(0)
            slot.nextChainKey.fill(0)
        }

        repeat(12) {
            val before = dht.getCalls.get()
            repo.pollConstantBatch(contact.id, batchSize = 8, intraBatchJitterMinMs = 0, intraBatchJitterMaxMs = 0)
            assertEquals(8, dht.getCalls.get() - before)
        }

        val message = db.messageDao().getMessagesForContactFlow(contact.id).first().single()
        assertArrayEquals(payload, message.imageBytes?.raw)
        assertEquals(1, db.contactDao().getContactById(contact.id)?.counterIn)
        assertTrue(db.chunkDao().getPendingTransfersForContact(contact.id).isEmpty())
        assertTrue(repo.imageDownloadProgress.value.isEmpty())
    }

    private suspend fun publishShards(
        payload: ByteArray,
        dropped: Set<Int> = emptySet(),
        headerSequence: Int = 0
    ): AttachmentCodingPlan {
        val slot = RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
        val plan = checkNotNull(AttachmentCodingPlan.create(payload.size, 3, 5))
        val shards = ChunkingEngine.splitCoded(payload, plan, slot.copy(counter = headerSequence), 0, contact.inboundDirection)
        try {
            for (shard in shards.filterNot { it.chunkIndex in dropped }) {
                assertTrue(dht.putMutable(shard.target, shard.frame, DhtClient.DEFAULT_MUTABLE_SEQ, sk = shard.edPrivateKeySeed))
            }
        } finally {
            slot.msgKey.fill(0)
            slot.edPrivateKeySeed.fill(0)
            slot.nextChainKey.fill(0)
            shards.forEach { it.edPrivateKeySeed.fill(0) }
        }
        return plan
    }

    private companion object {
        @JvmStatic
        @BeforeClass
        fun setupCrypto() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }
}
