package org.pqchat.dht.ui

import android.app.Application
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.jupiter.api.Tag
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeContactDao
import org.pqchat.dht.test.BaseFakeMessageDao
import org.pqchat.dht.ui.viewmodel.BobHandshakeStatus
import org.pqchat.dht.ui.viewmodel.ChatViewModel
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.Security
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
@Tag("slow")
class BobHandshakeStatusTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setup() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private val testMasterKey = SecretKeySpec(ByteArray(32) { (it * 13 + 5).toByte() }, "AES")
    private val viewModelStore = ViewModelStore()
    private var repository: ChatRepository? = null

    @Before
    fun setUp() {
        KeystoreCrypto.setTestSecretKey(testMasterKey)
    }

    @After
    fun tearDown() {
        viewModelStore.clear()
        repository?.close()
        KeystoreCrypto.resetForTesting()
    }

    private class FakeDhtLeafNode(
        var dropProbability: Double = 0.0
    ) : DhtLeafNode(autoBootstrap = false) {
        val networkStorage = ConcurrentHashMap<String, MutableItem>()
        var putCallCount = 0
        var getCallCount = 0
        var dropGetsRemaining = 0

        override fun start() {}
        override fun stop() {}
        override suspend fun preWarmTarget(target: ByteArray): List<DhtPeer> = emptyList()
        override fun setAdaptiveK(isMobileOrCgnat: Boolean) {}

        override suspend fun putMutable(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            sk: ByteArray,
            skipLocalStore: Boolean
        ): Boolean {
            putCallCount++
            if (dropProbability >= 1.0) return false
            val targetHex = CryptoUtils.toHex(target)
            val keyPair = Ed25519Engine.generateKeyPairFromSeed(sk)
            val signData = Bencode.encodeBep44SignData(v, seq, salt)
            val sig = Ed25519Engine.sign(sk, signData)
            networkStorage[targetHex] = MutableItem(
                v = v.copyOf(),
                seq = seq,
                k = keyPair.publicKey,
                sig = sig,
                salt = salt,
                token = null,
                responder = null
            )
            return true
        }

        override suspend fun getMutable(
            target: ByteArray,
            salt: ByteArray?,
            skipLocalStore: Boolean,
            timeoutMs: Long,
            probeAllReplicas: Boolean,
            minSeq: Long
        ): MutableItem? {
            getCallCount++
            if (dropGetsRemaining > 0) {
                dropGetsRemaining--
                return null
            }
            val targetHex = CryptoUtils.toHex(target)
            return networkStorage[targetHex]
        }
    }

    private fun createTestViewModel(fakeDht: FakeDhtLeafNode): ChatViewModel {
        val app = RuntimeEnvironment.getApplication()
        val repo = ChatRepository(BaseFakeContactDao(), BaseFakeMessageDao(), BaseFakeChunkDao(), fakeDht)
            .also { repository = it }
        val factory = viewModelFactory {
            initializer { ChatViewModel(app, customDhtLeafNode = fakeDht, customRepository = repo) }
        }
        return ViewModelProvider.create(viewModelStore, factory)[ChatViewModel::class]
    }

    @Test
    fun testSuccessfulBobHandshakeFlowTransitions() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 0.0)
        val viewModel = createTestViewModel(fakeDht)

        val recordedStatuses = CopyOnWriteArrayList<BobHandshakeStatus>()
        recordedStatuses.add(viewModel.bobHandshakeStatus.value)
        viewModel.onBobStatusChangedForTesting = { recordedStatuses.add(it) }

        val aliceInit = HandshakeManager.aliceCreateHandshake()
        assertNotNull(aliceInit.qrBytes)
        assertEquals(HandshakeManager.QR_DATA_SIZE, aliceInit.qrBytes.size)

        viewModel.processBobHandshake(aliceInit.qrBytes, "Alice")

        withTimeout(10_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.AWAITING_ALICE) {
                delay(20L)
            }
        }

        assertEquals(BobHandshakeStatus.AWAITING_ALICE, viewModel.bobHandshakeStatus.value)
        assertNotNull("handshakeCompleted must not be null after placement in DHT", viewModel.handshakeCompleted.value)
        assertEquals("Alice", viewModel.handshakeCompleted.value?.contactName)

        // Verify sequential progress through the state machine
        val expectedSequence = listOf(
            BobHandshakeStatus.IDLE,
            BobHandshakeStatus.SCANNING_QR,
            BobHandshakeStatus.ENCAPSULATING,
            BobHandshakeStatus.SENDING_DHT,
            BobHandshakeStatus.DHT_SENT_UNVERIFIED,
            BobHandshakeStatus.VERIFYING_DHT,
            BobHandshakeStatus.PLACED_IN_DHT,
            BobHandshakeStatus.AWAITING_ALICE
        )

        var lastIdx = -1
        for (expected in expectedSequence) {
            val foundIdx = recordedStatuses.indexOf(expected)
            assertTrue("Expected status $expected in recorded transitions: $recordedStatuses", foundIdx >= 0)
            assertTrue("Status $expected must appear after previous status in sequence", foundIdx >= lastIdx)
            lastIdx = foundIdx
        }
    }

    @Test
    fun testFirstPutFailsThenRepublishSucceeds() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 1.0)
        val viewModel = createTestViewModel(fakeDht)

        val recordedStatuses = CopyOnWriteArrayList<BobHandshakeStatus>()
        recordedStatuses.add(viewModel.bobHandshakeStatus.value)
        viewModel.onBobStatusChangedForTesting = { recordedStatuses.add(it) }

        val aliceInit = HandshakeManager.aliceCreateHandshake()
        viewModel.processBobHandshake(aliceInit.qrBytes, "Alice", intervalMs = 25L)

        // Wait until initial put fails and enters retry loop
        withTimeout(5_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.PUT_FAILED_RETRYING) {
                delay(20L)
            }
        }
        assertEquals(BobHandshakeStatus.PUT_FAILED_RETRYING, viewModel.bobHandshakeStatus.value)
        assertNull("handshakeCompleted must be null while retrying", viewModel.handshakeCompleted.value)

        // Network recovers: drop probability becomes 0.0
        fakeDht.dropProbability = 0.0

        withTimeout(10_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.AWAITING_ALICE) {
                delay(20L)
            }
        }

        assertTrue("Must have recorded PUT_FAILED_RETRYING", recordedStatuses.contains(BobHandshakeStatus.PUT_FAILED_RETRYING))
        assertTrue("Must have recorded PLACED_IN_DHT", recordedStatuses.contains(BobHandshakeStatus.PLACED_IN_DHT))
        assertTrue("Must have recorded AWAITING_ALICE", recordedStatuses.contains(BobHandshakeStatus.AWAITING_ALICE))
        assertNotNull(viewModel.handshakeCompleted.value)
    }

    @Test
    fun testPutAlwaysFailsReachesTimeout() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 1.0)
        val viewModel = createTestViewModel(fakeDht)

        val aliceInit = HandshakeManager.aliceCreateHandshake()
        // Fast interval to complete 40 iterations quickly in test
        viewModel.processBobHandshake(aliceInit.qrBytes, "Alice", intervalMs = 2L)

        withTimeout(15_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.TIMEOUT) {
                delay(20L)
            }
        }

        assertEquals(BobHandshakeStatus.TIMEOUT, viewModel.bobHandshakeStatus.value)
        assertNull("handshakeCompleted must remain null on timeout", viewModel.handshakeCompleted.value)
    }

    @Test
    fun testCryptographicFailureTransitionsToFailed() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 0.0)
        val viewModel = createTestViewModel(fakeDht)

        // Corrupted payload of invalid length (100 bytes != 864 bytes)
        val invalidPayload = ByteArray(100) { 0x55.toByte() }
        viewModel.processBobHandshake(invalidPayload, "Alice")

        delay(50L)
        assertEquals(BobHandshakeStatus.FAILED, viewModel.bobHandshakeStatus.value)
        assertNull("handshakeCompleted must be null on failure", viewModel.handshakeCompleted.value)
    }

    @Test
    fun testHandshakeCompletedRemainsNullBeforePlacedInDht() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 1.0)
        val viewModel = createTestViewModel(fakeDht)

        val observedCompletedBeforePlaced = CopyOnWriteArrayList<ChatViewModel.HandshakeCompletedState?>()
        observedCompletedBeforePlaced.add(viewModel.handshakeCompleted.value)
        viewModel.onBobStatusChangedForTesting = { status ->
            if (status != BobHandshakeStatus.PLACED_IN_DHT && status != BobHandshakeStatus.AWAITING_ALICE) {
                observedCompletedBeforePlaced.add(viewModel.handshakeCompleted.value)
            }
        }

        val aliceInit = HandshakeManager.aliceCreateHandshake()
        viewModel.processBobHandshake(aliceInit.qrBytes, "Alice", intervalMs = 10L)

        withTimeout(5_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.PUT_FAILED_RETRYING) {
                delay(20L)
            }
        }

        assertTrue("Observed states must not be empty", observedCompletedBeforePlaced.isNotEmpty())
        assertTrue(
            "handshakeCompleted must remain strictly null before PLACED_IN_DHT",
            observedCompletedBeforePlaced.all { it == null }
        )
    }

    @Test
    fun testResetHandshakeStateCancelsPreSuccessRetryLoopAndAllowsFreshRetry() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 1.0)
        val viewModel = createTestViewModel(fakeDht)

        // Reset at the first observable retry transition, before the caller can schedule more work.
        val reset = CompletableDeferred<Unit>()
        viewModel.onBobStatusChangedForTesting = { status ->
            if (status == BobHandshakeStatus.PUT_FAILED_RETRYING && !reset.isCompleted) {
                viewModel.resetHandshakeState()
                reset.complete(Unit)
            }
        }
        val attempt1Init = HandshakeManager.aliceCreateHandshake()
        viewModel.processBobHandshake(attempt1Init.qrBytes, "AliceAttempt1", intervalMs = 40L)

        withTimeout(5_000L) { reset.await() }
        viewModel.onBobStatusChangedForTesting = null
        assertEquals(BobHandshakeStatus.IDLE, viewModel.bobHandshakeStatus.value)
        assertNull(viewModel.handshakeCompleted.value)

        // Restore network and confirm Attempt 1's cancelled retry loop does not resurrect
        fakeDht.dropProbability = 0.0
        delay(200L)
        assertEquals(BobHandshakeStatus.IDLE, viewModel.bobHandshakeStatus.value)
        assertNull(viewModel.handshakeCompleted.value)
        assertFalse(
            "Cancelled Attempt 1 retry loop must not publish to dead Target_0",
            fakeDht.networkStorage.containsKey(CryptoUtils.toHex(attempt1Init.target0))
        )

        // Attempt 2 proceeds cleanly without interference
        val attempt2Init = HandshakeManager.aliceCreateHandshake()
        viewModel.processBobHandshake(attempt2Init.qrBytes, "AliceAttempt2", intervalMs = 40L)

        withTimeout(10_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.AWAITING_ALICE) {
                delay(20L)
            }
        }

        assertEquals("AliceAttempt2", viewModel.handshakeCompleted.value?.contactName)
        assertTrue(
            "Attempt 2 must publish to its own Target_0",
            fakeDht.networkStorage.containsKey(CryptoUtils.toHex(attempt2Init.target0))
        )
    }

    @Test
    fun testTransientGetVerificationLossRecoversWithoutEnteringRetryLoop() = runBlocking {
        val fakeDht = FakeDhtLeafNode(dropProbability = 0.0).apply {
            dropGetsRemaining = 1
        }
        val viewModel = createTestViewModel(fakeDht)
        val recordedStatuses = CopyOnWriteArrayList<BobHandshakeStatus>()
        viewModel.onBobStatusChangedForTesting = { recordedStatuses.add(it) }

        val aliceInit = HandshakeManager.aliceCreateHandshake()
        viewModel.processBobHandshake(aliceInit.qrBytes, "Alice", intervalMs = 50L)

        withTimeout(10_000L) {
            while (viewModel.bobHandshakeStatus.value != BobHandshakeStatus.AWAITING_ALICE) {
                delay(20L)
            }
        }

        assertFalse(
            "Single transient GET verification drop must recover via immediate retry without PUT_FAILED_RETRYING",
            recordedStatuses.contains(BobHandshakeStatus.PUT_FAILED_RETRYING)
        )
        assertTrue("Expected at least 2 GET calls for verification retry", fakeDht.getCallCount >= 2)
        assertNotNull(viewModel.handshakeCompleted.value)
    }
}
