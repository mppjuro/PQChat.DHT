package org.pqchat.dht.network.transport

import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.*
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeMessageDao
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import java.security.Security
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Unit & integration tests for [DualStackDhtClient]:
 * - Routing modes: `MAINLINE_BEP44_ONLY`, `LIBP2P_ONLY`, `DUAL_STACK_RACE`, `AUTO_FALLBACK`
 * - First-verified-hit GET race without false failure errors on cancelled loser
 * - Circuit-breaker failover threshold, timed primary probe interval, and clean recovery
 * - Tor fail-closed propagation across both backends
 * - Full [ChatRepository] + [OutboundPoissonQueue] multi-message exchange across dynamic mode switches
 */
class DualStackDhtClientTest {

    companion object {
        @BeforeAll
        @JvmStatic
        fun registerBc() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }
    }

    private class ControllableFakeDhtClient(
        val sharedStore: ConcurrentHashMap<String, DhtLeafNode.MutableItem> = ConcurrentHashMap(),
        var failPuts: Boolean = false,
        var failGets: Boolean = false,
        var putDelayMs: Long = 0L,
        var getDelayMs: Long = 0L,
        var activePeers: Int = 8,
        var errorMessage: String? = null
    ) : DhtClient {
        override val myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20)
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)

        val putCalls = AtomicInteger(0)
        val getCalls = AtomicInteger(0)
        private val torCfg = AtomicInteger(0) // 0=direct, 1=blocked, 2=socks5
        private var currentTorMode = TorTransportMode.DIRECT_UDP

        override fun setTorProxy(config: TorProxyConfig?) {
            currentTorMode = when {
                config == null || !config.enabled -> TorTransportMode.DIRECT_UDP
                config.socksPort <= 0 -> TorTransportMode.BLOCKED_ERROR
                else -> TorTransportMode.SOCKS5_TCP
            }
            torCfg.set(currentTorMode.ordinal)
        }

        override val isTorRoutingActive: Boolean
            get() = currentTorMode != TorTransportMode.DIRECT_UDP

        override val torTransportMode: TorTransportMode
            get() = currentTorMode

        override fun start() {}
        override fun stop() {}
        override fun getActivePeerCount(): Int = if (failPuts && failGets) 0 else activePeers
        override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> = emptyList()
        override fun preWarmTargetAsync(target: ByteArray): Job = Job()

        override suspend fun getMutable(
            target: ByteArray,
            salt: ByteArray?,
            skipLocalStore: Boolean,
            timeoutMs: Long,
            probeAllReplicas: Boolean,
            minSeq: Long
        ): DhtLeafNode.MutableItem? {
            getCalls.incrementAndGet()
            if (getDelayMs > 0L) delay(getDelayMs)
            if (currentTorMode == TorTransportMode.BLOCKED_ERROR) {
                lastOperationMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
                return null
            }
            if (failGets) {
                lastOperationMetrics = DhtOpMetrics(dhtError = errorMessage ?: "Simulated GET timeout", nodesQueried = 8, nodesResponded = 0)
                return null
            }
            val item = sharedStore[CryptoUtils.toHex(target)]
            if (item == null || (minSeq >= 0L && item.seq <= minSeq)) {
                lastOperationMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 0, dhtError = errorMessage)
                return null
            }
            lastOperationMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
            return item
        }

        override suspend fun putMutable(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            sk: ByteArray,
            skipLocalStore: Boolean
        ): Boolean {
            val kp = Ed25519Engine.generateKeyPairFromSeed(sk)
            return putMutablePreSigned(target, v, seq, salt, kp.publicKey, ByteArray(64), skipLocalStore)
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
            putCalls.incrementAndGet()
            if (putDelayMs > 0L) delay(putDelayMs)
            if (currentTorMode == TorTransportMode.BLOCKED_ERROR) {
                lastOperationMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
                return false
            }
            if (failPuts) {
                lastOperationMetrics = DhtOpMetrics(dhtError = errorMessage ?: "Simulated PUT failure", putNodesAttempted = 8, putNodesSucceeded = 0)
                return false
            }
            if (v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) return false
            val hex = CryptoUtils.toHex(target)
            val prev = sharedStore[hex]
            if (prev == null || seq >= prev.seq) {
                sharedStore[hex] = DhtLeafNode.MutableItem(v.copyOf(), seq, pk.copyOf(), sig.copyOf(), salt?.copyOf(), null, nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
            }
            lastOperationMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, putNodesAttempted = 8, putNodesSucceeded = 8)
            return true
        }

        override suspend fun sendCoverTrafficDummy(): ByteArray? {
            if (failPuts || currentTorMode == TorTransportMode.BLOCKED_ERROR) return null
            val kp = Ed25519Engine.generateEphemeralKeyPair()
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val ok = putMutable(target, CryptoUtils.secureRandomBytes(900), 1L, null, kp.seed, true)
            kp.seed.fill(0)
            return if (ok) target else null
        }
    }

    private class FakeContactDao : ContactDao {
        val contacts = ConcurrentHashMap<String, ContactEntity>()
        val flow = MutableStateFlow<List<ContactEntity>>(emptyList())
        override fun getAllContactsFlow(): Flow<List<ContactEntity>> = flow
        override suspend fun getContactById(id: String): ContactEntity? = contacts[id]
        override suspend fun insertOrUpdate(contact: ContactEntity) {
            contacts[contact.id] = contact; flow.value = contacts.values.toList()
        }
        override suspend fun updateOutgoingState(id: String, counterOut: Int, chainKeyOut: EncryptedBlob) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateOutgoingStateAndEpoch(id: String, counterOut: Int, chainKeyOut: EncryptedBlob, rekeyEpoch: Long) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut, rekeyEpoch = rekeyEpoch) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingState(id: String, counterIn: Int, chainKeyIn: EncryptedBlob) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, bitmapBase: Int, bitmap: ByteArray) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateAndEpoch(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, rekeyEpoch = rekeyEpoch) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateAndEpochWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long, bitmapBase: Int, bitmap: ByteArray) {
            contacts.computeIfPresent(id) { _, c -> c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, rekeyEpoch = rekeyEpoch, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateRekeyEpoch(id: String, rekeyEpoch: Long) {
            contacts.computeIfPresent(id) { _, c -> c.copy(rekeyEpoch = rekeyEpoch) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?) {
            contacts.computeIfPresent(id) { _, c -> c.copy(resyncRootKeyOut = resyncRootKeyOut, resyncRootKeyIn = resyncRootKeyIn) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?) {
            contacts.computeIfPresent(id) { _, c -> c.copy(resyncRootKeyOut = resyncRootKeyOut) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?) {
            contacts.computeIfPresent(id) { _, c -> c.copy(resyncRootKeyIn = resyncRootKeyIn) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateVerifiedStatus(id: String, isVerified: Boolean) {
            contacts.computeIfPresent(id) { _, c -> c.copy(isVerified = isVerified) }
            flow.value = contacts.values.toList()
        }
        override suspend fun updateContactName(id: String, name: EncryptedText) {
            contacts.computeIfPresent(id) { _, c -> c.copy(name = name) }
            flow.value = contacts.values.toList()
        }
        override suspend fun deleteContact(id: String) {
            contacts.remove(id); flow.value = contacts.values.toList()
        }
    }

    private class FakeMessageDao : BaseFakeMessageDao()
    private class FakeChunkDao : BaseFakeChunkDao()

    private class FakePendingRekeyDao : PendingRekeyOfferDao {
        val offers = ConcurrentHashMap<String, PendingRekeyOfferEntity>()
        val offersFlow = MutableStateFlow<Map<String, PendingRekeyOfferEntity>>(emptyMap())
        override suspend fun getPendingOffer(contactId: String): PendingRekeyOfferEntity? = offers[contactId]
        override fun getPendingOfferFlow(contactId: String): Flow<PendingRekeyOfferEntity?> = offersFlow.map { it[contactId] }
        override fun isRekeyPendingFlow(contactId: String): Flow<Boolean> = offersFlow.map { it.containsKey(contactId) }
        override suspend fun insertOrUpdate(offer: PendingRekeyOfferEntity) {
            offers[offer.contactId] = offer; offersFlow.value = HashMap(offers)
        }
        override suspend fun deletePendingOffer(contactId: String) {
            offers.remove(contactId); offersFlow.value = HashMap(offers)
        }
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `single-stack modes route strictly to their designated backend`() = runBlocking {
        val primary = ControllableFakeDhtClient()
        val secondary = ControllableFakeDhtClient()
        val dual = DualStackDhtClient(primary, secondary, initialMode = TransportMode.MAINLINE_BEP44_ONLY)

        val kp1 = Ed25519Engine.generateEphemeralKeyPair()
        val t1 = Ed25519Engine.computeTarget(kp1.publicKey)
        val frame1 = CryptoUtils.secureRandomBytes(900)

        assertTrue(dual.putMutable(t1, frame1, 1L, null, kp1.seed, true))
        assertEquals(1, primary.putCalls.get())
        assertEquals(0, secondary.putCalls.get())
        assertArrayEquals(frame1, dual.getMutable(t1, null, true)!!.v)
        assertEquals(1, primary.getCalls.get())
        assertEquals(0, secondary.getCalls.get())

        dual.setTransportMode(TransportMode.LIBP2P_ONLY)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, dual.activeBackend.value)
        val kp2 = Ed25519Engine.generateEphemeralKeyPair()
        val t2 = Ed25519Engine.computeTarget(kp2.publicKey)
        val frame2 = CryptoUtils.secureRandomBytes(900)
        assertTrue(dual.putMutable(t2, frame2, 1L, null, kp2.seed, true))
        assertEquals(1, primary.putCalls.get())
        assertEquals(1, secondary.putCalls.get())
        assertArrayEquals(frame2, dual.getMutable(t2, null, true)!!.v)
        assertEquals(1, primary.getCalls.get())
        assertEquals(1, secondary.getCalls.get())

        // Cover traffic dummy preserves 900B across mode
        assertNotNull(dual.sendCoverTrafficDummy())
        assertEquals(2, secondary.putCalls.get())
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `dual-stack race returns fastest GET hit immediately and selects higher seq when probing all replicas`() = runBlocking {
        val mainStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val libStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val primary = ControllableFakeDhtClient(mainStore, getDelayMs = 450L)
        val secondary = ControllableFakeDhtClient(libStore, getDelayMs = 5L)

        val samples = Collections.synchronizedList(mutableListOf<TransportOperationSample>())
        val dual = DualStackDhtClient(
            primaryDht = primary,
            secondaryLibp2p = secondary,
            initialMode = TransportMode.DUAL_STACK_RACE,
            onTransportOperation = { samples.add(it) }
        )

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val frame = CryptoUtils.secureRandomBytes(900)

        assertTrue(dual.putMutable(target, frame, 1L, null, kp.seed, true))
        assertEquals(1, primary.putCalls.get())
        assertEquals(1, secondary.putCalls.get())

        val t0 = System.currentTimeMillis()
        val fetched = dual.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L, probeAllReplicas = false)
        val elapsed = System.currentTimeMillis() - t0
        assertNotNull(fetched)
        assertArrayEquals(frame, fetched!!.v)
        assertTrue(elapsed < 300L, "Race GET should return immediately when fast secondary wins (took ${elapsed}ms)")
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, dual.activeBackend.value)

        // With probeAllReplicas = true, higher seq on slower backend must win
        val newerFrame = CryptoUtils.secureRandomBytes(900)
        primary.putMutable(target, newerFrame, 2L, null, kp.seed, true)
        val bestSeqItem = dual.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L, probeAllReplicas = true)
        assertNotNull(bestSeqItem)
        assertEquals(2L, bestSeqItem!!.seq)
        assertArrayEquals(newerFrame, bestSeqItem.v)
        assertTrue(samples.any { it.raceWinner })
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `auto fallback trips circuit breaker after threshold and recovers automatically on probe interval`() = runBlocking {
        val fakeClock = AtomicLong(1_000_000L)
        val primary = ControllableFakeDhtClient(errorMessage = "Mainline UDP timeout")
        val secondary = ControllableFakeDhtClient()
        val samples = Collections.synchronizedList(mutableListOf<TransportOperationSample>())

        val dual = DualStackDhtClient(
            primaryDht = primary,
            secondaryLibp2p = secondary,
            initialMode = TransportMode.AUTO_FALLBACK,
            failoverThreshold = 3,
            primaryProbeIntervalMs = 60_000L,
            onTransportOperation = { samples.add(it) },
            clockProvider = { fakeClock.get() }
        )

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val frame = CryptoUtils.secureRandomBytes(900)

        // Healthy primary succeeds without touching secondary
        assertTrue(dual.putMutable(target, frame, 1L, null, kp.seed, true))
        assertEquals(1, primary.putCalls.get())
        assertEquals(0, secondary.putCalls.get())
        assertFalse(dual.isPrimaryDegraded.value)

        // Fail Mainline 3 times -> trips circuit breaker at 3rd failure
        primary.failPuts = true
        repeat(3) { idx ->
            fakeClock.addAndGet(500L)
            assertTrue(dual.putMutable(target, frame, (idx + 2).toLong(), null, kp.seed, true))
        }
        assertTrue(dual.isPrimaryDegraded.value)
        assertEquals(1, dual.failoverCount.value)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, dual.activeBackend.value)

        // While degraded and before probe interval elapses, primary is bypassed completely
        val primaryCallsBefore = primary.putCalls.get()
        fakeClock.addAndGet(10_000L) // +10s (< 60s probe interval)
        assertTrue(dual.putMutable(target, frame, 10L, null, kp.seed, true))
        assertEquals(primaryCallsBefore, primary.putCalls.get())

        // Cross-transport GET still retrieves via secondary
        primary.failGets = true
        val fetched = dual.getMutable(target, null, skipLocalStore = true)
        assertNotNull(fetched)
        assertEquals(10L, fetched!!.seq)

        // Primary recovers & probe interval elapses -> next call probes primary and closes circuit breaker
        primary.failPuts = false
        primary.failGets = false
        fakeClock.addAndGet(65_000L)
        assertTrue(dual.putMutable(target, frame, 11L, null, kp.seed, true))
        assertEquals(primaryCallsBefore + 1, primary.putCalls.get())
        assertFalse(dual.isPrimaryDegraded.value)
        assertEquals(1, dual.recoveryCount.value)
        assertEquals(TransportBackend.MAINLINE_BEP44, dual.activeBackend.value)
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `tor fail-closed propagates BLOCKED_ERROR to both stacks simultaneously`() {
        val primary = ControllableFakeDhtClient()
        val secondary = ControllableFakeDhtClient()
        val dual = DualStackDhtClient(primary, secondary, initialMode = TransportMode.DUAL_STACK_RACE)

        dual.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = 0))
        assertEquals(TorTransportMode.BLOCKED_ERROR, primary.torTransportMode)
        assertEquals(TorTransportMode.BLOCKED_ERROR, secondary.torTransportMode)
        assertEquals(TorTransportMode.BLOCKED_ERROR, dual.torTransportMode)
        assertTrue(dual.isTorRoutingActive)

        dual.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = 9050))
        assertEquals(TorTransportMode.SOCKS5_TCP, dual.torTransportMode)

        dual.setTorProxy(null)
        assertEquals(TorTransportMode.DIRECT_UDP, dual.torTransportMode)
        assertFalse(dual.isTorRoutingActive)
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `ChatRepository and OutboundPoissonQueue deliver messages across dynamic transport mode switches`() = runBlocking {
        val mainlineStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val libp2pStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()

        val aliceMain = ControllableFakeDhtClient(mainlineStore)
        val bobMain = ControllableFakeDhtClient(mainlineStore)
        val aliceLib = ControllableFakeDhtClient(libp2pStore)
        val bobLib = ControllableFakeDhtClient(libp2pStore)

        val aliceDual = DualStackDhtClient(aliceMain, aliceLib, initialMode = TransportMode.MAINLINE_BEP44_ONLY)
        val bobDual = DualStackDhtClient(bobMain, bobLib, initialMode = TransportMode.AUTO_FALLBACK)

        val aliceMsgDao = FakeMessageDao()
        val bobMsgDao = FakeMessageDao()
        val aliceRepo = ChatRepository(
            contactDao = FakeContactDao(),
            messageDao = aliceMsgDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = FakePendingRekeyDao(),
            skippedKeyDao = null,
            dhtLeafNode = aliceDual,
            outboundPoissonQueue = OutboundPoissonQueue()
        ).apply {
            delayedPutMaxMs = 0L; decoyPutSlotsCount = 0; enableDecoyGets = false; intraBatchJitterMinMs = 0L; intraBatchJitterMaxMs = 0L
        }
        val bobRepo = ChatRepository(
            contactDao = FakeContactDao(),
            messageDao = bobMsgDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = FakePendingRekeyDao(),
            skippedKeyDao = null,
            dhtLeafNode = bobDual,
            outboundPoissonQueue = OutboundPoissonQueue()
        ).apply {
            delayedPutMaxMs = 0L; decoyPutSlotsCount = 0; enableDecoyGets = false; intraBatchJitterMinMs = 0L; intraBatchJitterMaxMs = 0L
        }

        val a2bSeed = CryptoUtils.secureRandomBytes(64)
        val b2aSeed = CryptoUtils.secureRandomBytes(64)
        aliceRepo.addContact(ContactEntity(id = "bob", name = "Bob", chainKeyOut = a2bSeed, chainKeyIn = b2aSeed, counterOut = 0, counterIn = 0, isInitiator = true))
        bobRepo.addContact(ContactEntity(id = "alice", name = "Alice", chainKeyOut = b2aSeed, chainKeyIn = a2bSeed, counterOut = 0, counterIn = 0, isInitiator = false))

        // 1. Mainline only
        assertTrue(aliceRepo.sendTextMessage("bob", "msg-1-mainline"))
        bobRepo.pollContactIncoming("alice")

        // 2. Switch sender to Dual-Stack Race
        aliceDual.setTransportMode(TransportMode.DUAL_STACK_RACE)
        assertTrue(aliceRepo.sendTextMessage("bob", "msg-2-race"))
        bobRepo.pollContactIncoming("alice")

        // 3. Kill Mainline on both ends; AUTO_FALLBACK fails over to libp2p seamlessly
        aliceDual.setTransportMode(TransportMode.AUTO_FALLBACK)
        aliceMain.failPuts = true; aliceMain.failGets = true
        bobMain.failPuts = true; bobMain.failGets = true
        assertTrue(aliceRepo.sendTextMessage("bob", "msg-3-failover"))
        bobRepo.pollContactIncoming("alice")

        // 4. Explicit LIBP2P_ONLY queued via OutboundPoissonQueue frame dispatch
        aliceDual.setTransportMode(TransportMode.LIBP2P_ONLY)
        bobDual.setTransportMode(TransportMode.LIBP2P_ONLY)
        assertTrue(aliceRepo.sendTextMessage("bob", "msg-4-libp2p-only"))
        bobRepo.pollContactIncoming("alice")

        // Verify direct OutboundPoissonQueue enqueue/dequeue preserves backend routing
        val queue = OutboundPoissonQueue()
        val ephem = Ed25519Engine.generateEphemeralKeyPair()
        val coverTarget = Ed25519Engine.computeTarget(ephem.publicKey)
        queue.enqueue(
            OutboundPoissonFrame(
                target = coverTarget,
                payload = CryptoUtils.secureRandomBytes(900),
                seq = 1L,
                sk = ephem.seed,
                packetClass = PacketClass.BACKGROUND_COVER
            )
        )
        val popped = queue.poll()
        assertNotNull(popped)
        assertTrue(aliceDual.putMutable(popped!!.target, popped.payload, popped.seq, popped.salt, popped.sk, true))
        assertNotNull(bobDual.getMutable(coverTarget, null, true))

        // Verify all 4 messages arrived intact and Double Ratchet counter == 4
        val bobContactAlice = bobRepo.getContact("alice")!!
        assertEquals(4, bobContactAlice.counterIn)
        assertEquals(4, bobMsgDao.messages.count { it.contactId == "alice" })
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `auto fallback never degrades primary on healthy empty GET polls`() = runBlocking {
        val primary = ControllableFakeDhtClient(activePeers = 16, errorMessage = null)
        val secondary = ControllableFakeDhtClient(activePeers = 8)
        val dual = DualStackDhtClient(primary, secondary, initialMode = TransportMode.AUTO_FALLBACK, failoverThreshold = 3)

        val missingTarget = CryptoUtils.secureRandomBytes(20)
        repeat(6) {
            val res = dual.getMutable(missingTarget, null, skipLocalStore = true)
            assertNull(res)
        }
        assertFalse(dual.isPrimaryDegraded.value)
        assertEquals(0, dual.failoverCount.value)
        assertEquals(TransportBackend.MAINLINE_BEP44, dual.activeBackend.value)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `auto fallback does not blackout primary when secondary has zero peers`() = runBlocking {
        val savedLoopback = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = false
        try {
            val primary = ControllableFakeDhtClient(activePeers = 12, failPuts = true, errorMessage = "Transient timeout")
            val secondary = ControllableFakeDhtClient(activePeers = 0)
            val dual = DualStackDhtClient(
                primaryDht = primary,
                secondaryLibp2p = secondary,
                initialMode = TransportMode.AUTO_FALLBACK,
                failoverThreshold = 3,
                primaryProbeIntervalMs = 60_000L
            )

            val kp = Ed25519Engine.generateEphemeralKeyPair()
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val frame = CryptoUtils.secureRandomBytes(900)

            repeat(5) {
                assertFalse(dual.putMutable(target, frame, 1L, null, kp.seed, true))
            }
            assertFalse(dual.isPrimaryDegraded.value)
            assertEquals(0, dual.failoverCount.value)
            assertEquals(0, secondary.putCalls.get())

            // Recovery is immediate on next call without waiting 60s probe interval
            primary.failPuts = false
            assertTrue(dual.putMutable(target, frame, 1L, null, kp.seed, true))
            assertEquals(6, primary.putCalls.get())
        } finally {
            DhtLeafNode.isTestLoopbackMode = savedLoopback
        }
    }

    @Test
    fun `formatTransportComparisonLine formats double RTT without IllegalFormatConversionException`() {
        val zeroLine = org.pqchat.dht.ui.screens.formatTransportComparisonLine("Mainline BEP-44", 0, 0.0, 0.0, 0.0)
        assertEquals("Mainline BEP-44: 0 ops | 0.0% ok | avg 0 ms | opt republish 0 min", zeroLine)

        val fracLine = org.pqchat.dht.ui.screens.formatTransportComparisonLine("libp2p Kademlia", 42, 97.619, 128.7, 360.4)
        assertEquals("libp2p Kademlia: 42 ops | 97.6% ok | avg 129 ms | opt republish 360 min", fracLine)
    }
}
