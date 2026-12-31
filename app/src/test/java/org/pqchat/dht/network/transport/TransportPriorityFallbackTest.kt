package org.pqchat.dht.network.transport

import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.*
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeMessageDao
import org.pqchat.dht.traffic.OutboundPoissonQueue
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.Security
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * Comprehensive verification suite for configurable per-packet-type transport priorities
 * and transparent automatic fallback across:
 * - `HANDSHAKE` (default: Mainline DHT primary -> libp2p fallback)
 * - `SMALL_TEXT` (default: Mainline DHT primary -> libp2p fallback)
 * - `VECTOR_GRAPHIC` (default: direct libp2p stream primary -> fragmented Mainline DHT fallback)
 * - `VOICE_NOTE_LPC10` (default: direct libp2p stream primary -> fragmented Mainline DHT fallback)
 *
 * Covers network errors, ISP blocking (firewall UDP/TCP drop/refusal), timeouts (including a
 * real silent blackhole TCP server socket), custom user policies, Circuit Relay v2 direct delivery,
 * Tor fail-closed guarantees, signature rejection, and full [ChatRepository] E2E transfers.
 */
class TransportPriorityFallbackTest {

    companion object {
        @BeforeAll
        @JvmStatic
        fun registerBc() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }
    }

    private enum class FaultMode {
        NONE,
        NETWORK_ERROR,
        ISP_BLOCKED,
        TIMEOUT,
        AUTH_ERROR,
        NO_PEERS
    }

    private class FaultInjectableDhtClient(
        val store: ConcurrentHashMap<String, DhtLeafNode.MutableItem> = ConcurrentHashMap(),
        var faultMode: FaultMode = FaultMode.NONE,
        var activePeers: Int = 8,
        var hangDelayMs: Long = 3_000L
    ) : DhtClient {
        override val myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20)
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)

        val putCalls = AtomicInteger(0)
        val getCalls = AtomicInteger(0)
        private var currentTorMode = TorTransportMode.DIRECT_UDP

        override fun setTorProxy(config: TorProxyConfig?) {
            currentTorMode = when {
                config == null || !config.enabled -> TorTransportMode.DIRECT_UDP
                config.socksPort <= 0 -> TorTransportMode.BLOCKED_ERROR
                else -> TorTransportMode.SOCKS5_TCP
            }
        }

        override val isTorRoutingActive: Boolean get() = currentTorMode != TorTransportMode.DIRECT_UDP
        override val torTransportMode: TorTransportMode get() = currentTorMode

        override fun start() {}
        override fun stop() {}
        override fun getActivePeerCount(): Int = activePeers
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
            if (currentTorMode == TorTransportMode.BLOCKED_ERROR) {
                lastOperationMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
                return null
            }
            when (faultMode) {
                FaultMode.NONE -> Unit
                FaultMode.NETWORK_ERROR -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "Network IO error: socket closed")
                    return null
                }
                FaultMode.ISP_BLOCKED -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "ISP firewall blocked UDP port 6881 (ECONNREFUSED)")
                    return null
                }
                FaultMode.TIMEOUT -> {
                    delay(hangDelayMs)
                    lastOperationMetrics = DhtOpMetrics(dhtError = "Timeout waiting for KRPC response")
                    return null
                }
                FaultMode.AUTH_ERROR -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "[203] Bad token: unauthorized BEP-44 access")
                    return null
                }
                FaultMode.NO_PEERS -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "No DHT peers available")
                    return null
                }
            }
            val item = store[CryptoUtils.toHex(target)]
            if (item == null || (minSeq >= 0L && item.seq <= minSeq)) {
                lastOperationMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2, dhtError = null)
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
            val sig = Ed25519Engine.sign(sk, Bencode.encodeBep44SignData(v, seq, salt))
            kp.seed.fill(0)
            return putMutablePreSigned(target, v, seq, salt, kp.publicKey, sig, skipLocalStore)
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
            if (currentTorMode == TorTransportMode.BLOCKED_ERROR) {
                lastOperationMetrics = DhtOpMetrics(dhtError = "Tor blocked", isLiveNetwork = true)
                return false
            }
            when (faultMode) {
                FaultMode.NONE -> Unit
                FaultMode.NETWORK_ERROR -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "Network IO error: interface down")
                    throw IOException("Network IO error: interface down")
                }
                FaultMode.ISP_BLOCKED -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "ISP DPI blocked UDP 6881 (network is unreachable)")
                    return false
                }
                FaultMode.TIMEOUT -> {
                    delay(hangDelayMs)
                    lastOperationMetrics = DhtOpMetrics(dhtError = "Timeout waiting for DHT write")
                    return false
                }
                FaultMode.AUTH_ERROR -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "[203] Bad token: unauthorized BEP-44 write")
                    return false
                }
                FaultMode.NO_PEERS -> {
                    lastOperationMetrics = DhtOpMetrics(dhtError = "No DHT peers available")
                    return false
                }
            }
            if (v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) return false
            val hex = CryptoUtils.toHex(target)
            store[hex] = DhtLeafNode.MutableItem(v.copyOf(), seq, pk.copyOf(), sig.copyOf(), salt?.copyOf(), null, nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
            lastOperationMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, putNodesAttempted = 8, putNodesSucceeded = 8)
            return true
        }

        override suspend fun sendCoverTrafficDummy(): ByteArray? = CryptoUtils.secureRandomBytes(20)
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

    private var savedLoopbackMode: Boolean = false
    private val activeLibp2pNodes = mutableListOf<Libp2pKademliaTransport>()
    private val openSockets = mutableListOf<ServerSocket>()

    @BeforeEach
    fun setup() {
        savedLoopbackMode = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = false
    }

    @AfterEach
    fun tearDown() {
        activeLibp2pNodes.forEach { try { it.stop() } catch (_: Throwable) {} }
        activeLibp2pNodes.clear()
        openSockets.forEach { try { it.close() } catch (_: Throwable) {} }
        openSockets.clear()
        DhtLeafNode.isTestLoopbackMode = savedLoopbackMode
    }

    private fun startLibp2pNode(listenPort: Int = 0, enableRelayHop: Boolean = false): Libp2pKademliaTransport {
        return Libp2pKademliaTransport(
            listenPort = listenPort,
            autoBootstrap = false,
            enableRelayHopService = enableRelayHop,
            connectTimeoutMs = 400,
            readTimeoutMs = 400
        ).also {
            it.allowClearnetDirectStream = true
            it.start()
            activeLibp2pNodes.add(it)
        }
    }

    private fun makeSignedUnit(payloadSize: Int = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES): Pair<SignedFrameUnit, ByteArray> {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val payload = CryptoUtils.secureRandomBytes(payloadSize)
        val sig = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(payload, 1L, null))
        kp.seed.fill(0)
        return SignedFrameUnit(
            target = target,
            payload = payload,
            seq = 1L,
            salt = null,
            publicKey = kp.publicKey,
            signature = sig
        ) to payload
    }

    private fun createSampleVoiceBytes(durationMs: Int = 900): ByteArray {
        val sampleCount = (VoiceCodec.SAMPLE_RATE * durationMs) / 1000
        val pcm = ShortArray(sampleCount) { idx ->
            (sin(2.0 * PI * 440.0 * idx / VoiceCodec.SAMPLE_RATE) * 12_000.0).roundToInt().toShort()
        }
        return VoiceCodec.encode(pcm)
    }

    private fun createSampleVectorSketch(): VectorSketchCodec.VectorSketch {
        return VectorSketchCodec.VectorSketch(
            strokes = listOf(
                VectorSketchCodec.SketchStroke(
                    colorIndex = 0,
                    widthIndex = 1,
                    points = listOf(
                        VectorSketchCodec.SketchPoint(0.1f, 0.2f),
                        VectorSketchCodec.SketchPoint(0.5f, 0.8f),
                        VectorSketchCodec.SketchPoint(0.9f, 0.3f)
                    )
                )
            )
        )
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `default policy routes handshakes and text via DHT and graphics and LPC-10 voice via direct libp2p`() = runBlocking {
        val dhtStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val mainDht = FaultInjectableDhtClient(dhtStore)
        val senderLib = startLibp2pNode(listenPort = -1)
        val receiverLib = startLibp2pNode(listenPort = 0)
        val kadPeer = startLibp2pNode(listenPort = 0)

        senderLib.addPeer(Libp2pKademliaTransport.Libp2pPeer(kadPeer.myNodeId, "127.0.0.1", kadPeer.localPort))
        senderLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(receiverLib.myNodeId, "127.0.0.1", receiverLib.localPort))

        val dual = DualStackDhtClient(
            primaryDht = mainDht,
            secondaryLibp2p = senderLib,
            initialMode = TransportMode.PRIORITY_ROUTED
        )

        // 1. Handshake -> DHT primary, zero fallback, zero libp2p calls
        val (hsUnit, hsPayload) = makeSignedUnit()
        val hsRes = dual.putFramesForPacketType(listOf(hsUnit), TransportPacketType.HANDSHAKE)
        assertTrue(hsRes.success)
        assertEquals(TransportBackend.MAINLINE_BEP44, hsRes.finalBackend)
        assertFalse(hsRes.usedFallback)
        assertFalse(hsRes.usedDirectLibp2p)
        assertArrayEquals(hsPayload, mainDht.store[CryptoUtils.toHex(hsUnit.target)]?.v)

        // 2. Small text -> DHT primary
        val (txtUnit, txtPayload) = makeSignedUnit()
        val txtRes = dual.putFramesForPacketType(listOf(txtUnit), TransportPacketType.SMALL_TEXT)
        assertTrue(txtRes.success)
        assertEquals(TransportBackend.MAINLINE_BEP44, txtRes.finalBackend)
        assertFalse(txtRes.usedFallback)
        assertArrayEquals(txtPayload, mainDht.store[CryptoUtils.toHex(txtUnit.target)]?.v)

        // 3. Vector graphic -> direct libp2p primary, bypasses Mainline DHT
        val dhtPutsBeforeMedia = mainDht.putCalls.get()
        val (vecUnit, vecPayload) = makeSignedUnit()
        val vecRes = dual.putFramesForPacketType(listOf(vecUnit), TransportPacketType.VECTOR_GRAPHIC)
        assertTrue(vecRes.success)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, vecRes.finalBackend)
        assertTrue(vecRes.usedDirectLibp2p)
        assertFalse(vecRes.usedFallback)
        assertEquals(dhtPutsBeforeMedia, mainDht.putCalls.get())
        val receivedVec = receiverLib.peekDirectInbox(vecUnit.target)
        assertNotNull(receivedVec)
        assertArrayEquals(vecPayload, receivedVec!!.v)

        // 4. Multi-segment LPC-10 voice note (3 frames) -> direct libp2p batch stream
        val voiceUnits = List(3) { makeSignedUnit() }
        val voiceRes = dual.putFramesForPacketType(voiceUnits.map { it.first }, TransportPacketType.VOICE_NOTE_LPC10)
        assertTrue(voiceRes.success)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, voiceRes.finalBackend)
        assertTrue(voiceRes.usedDirectLibp2p)
        assertFalse(voiceRes.usedFallback)
        assertEquals(3, voiceRes.framesDelivered)
        assertEquals(dhtPutsBeforeMedia, mainDht.putCalls.get())
        voiceUnits.forEach { (unit, expected) ->
            assertArrayEquals(expected, receiverLib.peekDirectInbox(unit.target)?.v)
        }
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `every packet type transparently falls back under network error, ISP block, and timeout`() = runBlocking {
        val policy = TransportPriorityPolicy(
            directAttemptTimeoutMs = 250L,
            dhtAttemptTimeoutMs = 250L
        )
        val faults = listOf(FaultMode.NETWORK_ERROR, FaultMode.ISP_BLOCKED, FaultMode.TIMEOUT)

        // A. Handshakes & Small Text: Mainline DHT primary -> libp2p fallback
        for (pktType in listOf(TransportPacketType.HANDSHAKE, TransportPacketType.SMALL_TEXT)) {
            for (fault in faults) {
                val mainDht = FaultInjectableDhtClient(faultMode = fault, hangDelayMs = 2_000L)
                val libPeer = startLibp2pNode(listenPort = 0)
                val libClient = startLibp2pNode(listenPort = -1).apply {
                    addPeer(Libp2pKademliaTransport.Libp2pPeer(libPeer.myNodeId, "127.0.0.1", libPeer.localPort))
                }
                val dual = DualStackDhtClient(
                    primaryDht = mainDht,
                    secondaryLibp2p = libClient,
                    initialMode = TransportMode.PRIORITY_ROUTED,
                    initialPriorityPolicy = policy
                )
                val (unit, payload) = makeSignedUnit()
                val res = dual.putFramesForPacketType(listOf(unit), pktType)
                assertTrue(res.success, "Fallback must succeed for $pktType under $fault")
                assertTrue(res.usedFallback, "usedFallback must be true for $pktType under $fault")
                assertEquals(TransportBackend.LIBP2P_KADEMLIA, res.finalBackend)
                val expectedReason = when (fault) {
                    FaultMode.NETWORK_ERROR -> TransportFailureReason.NETWORK_ERROR
                    FaultMode.ISP_BLOCKED -> TransportFailureReason.ISP_BLOCKED
                    FaultMode.TIMEOUT -> TransportFailureReason.TIMEOUT
                    FaultMode.AUTH_ERROR -> TransportFailureReason.AUTH_ERROR
                    FaultMode.NO_PEERS -> TransportFailureReason.NO_PEERS
                    FaultMode.NONE -> TransportFailureReason.NONE
                }
                assertEquals(expectedReason, res.primaryFailureReason)

                // Verify receiver transparently fetches from fallback libp2p node
                val receiverLibClient = startLibp2pNode(listenPort = -1).apply {
                    addPeer(Libp2pKademliaTransport.Libp2pPeer(libPeer.myNodeId, "127.0.0.1", libPeer.localPort))
                }
                val receiverDual = DualStackDhtClient(
                    primaryDht = FaultInjectableDhtClient(faultMode = fault, hangDelayMs = 2_000L),
                    secondaryLibp2p = receiverLibClient,
                    initialMode = TransportMode.PRIORITY_ROUTED,
                    initialPriorityPolicy = policy
                )
                val fetched = receiverDual.getMutableForPacketType(
                    target = unit.target,
                    skipLocalStore = true,
                    timeoutMs = 500L,
                    packetType = pktType
                )
                assertNotNull(fetched)
                assertArrayEquals(payload, fetched!!.v)
            }
        }

        // B. Vector Graphics & LPC-10 Voice Notes: Direct libp2p primary -> fragmented Mainline DHT fallback
        // Prepare a closed port for ISP_BLOCKED refusal and a silent blackhole ServerSocket for TIMEOUT
        val closedPortSock = ServerSocket(0)
        val closedPort = closedPortSock.localPort
        closedPortSock.close()

        val blackholeServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).also { openSockets.add(it) }
        val acceptedBlackholeSockets = Collections.synchronizedList(mutableListOf<Socket>())
        val blackholeThread = Thread {
            while (!blackholeServer.isClosed) {
                try {
                    val s = blackholeServer.accept()
                    acceptedBlackholeSockets.add(s)
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            for (pktType in listOf(TransportPacketType.VECTOR_GRAPHIC, TransportPacketType.VOICE_NOTE_LPC10)) {
                for (fault in faults) {
                    val dhtStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
                    val mainDht = FaultInjectableDhtClient(dhtStore)
                    val libClient = startLibp2pNode(listenPort = -1)
                    when (fault) {
                        FaultMode.NETWORK_ERROR -> {
                            // No direct/reachable peers -> direct stream fails immediately with NO_PEERS
                            libClient.directStreamEnabled = false
                        }
                        FaultMode.ISP_BLOCKED -> {
                            // Closed port -> TCP ECONNREFUSED / ISP firewall block
                            libClient.registerDirectPeer(
                                Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.secureRandomBytes(20), "127.0.0.1", closedPort)
                            )
                        }
                        FaultMode.TIMEOUT -> {
                            // Silent blackhole accepts TCP handshake and never sends multistream header -> timeout!
                            libClient.registerDirectPeer(
                                Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.secureRandomBytes(20), "127.0.0.1", blackholeServer.localPort)
                            )
                        }
                        FaultMode.NONE,
                        FaultMode.AUTH_ERROR,
                        FaultMode.NO_PEERS -> Unit
                    }

                    val dual = DualStackDhtClient(
                        primaryDht = mainDht,
                        secondaryLibp2p = libClient,
                        initialMode = TransportMode.PRIORITY_ROUTED,
                        initialPriorityPolicy = policy
                    )

                    val fragmentCount = 3
                    val units = List(fragmentCount) { makeSignedUnit() }
                    val res = dual.putFramesForPacketType(units.map { it.first }, pktType)
                    assertTrue(res.success, "Fragmented DHT fallback must succeed for $pktType under $fault")
                    assertTrue(res.usedFallback, "usedFallback must be true for $pktType under $fault")
                    assertTrue(res.usedFragmentedDhtFallback, "usedFragmentedDhtFallback must be true for $pktType under $fault")
                    assertFalse(res.usedDirectLibp2p)
                    assertEquals(TransportBackend.MAINLINE_BEP44, res.finalBackend)
                    assertEquals(fragmentCount, res.framesDelivered)

                    val receiverDual = DualStackDhtClient(
                        primaryDht = FaultInjectableDhtClient(dhtStore),
                        secondaryLibp2p = startLibp2pNode(listenPort = -1),
                        initialMode = TransportMode.PRIORITY_ROUTED,
                        initialPriorityPolicy = policy
                    )
                    units.forEach { (u, expected) ->
                        val item = receiverDual.getMutableForPacketType(
                            target = u.target,
                            skipLocalStore = true,
                            packetType = pktType
                        )
                        assertNotNull(item, "Fragmented DHT item missing after fallback for $pktType under $fault")
                        assertArrayEquals(expected, item!!.v)
                    }
                }
            }
        } finally {
            try { blackholeServer.close() } catch (_: Throwable) {}
            acceptedBlackholeSockets.forEach { try { it.close() } catch (_: Throwable) {} }
            blackholeThread.join(500)
        }
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `user-configurable priority policy reverses routing paths dynamically`() = runBlocking {
        val dhtStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val mainDht = FaultInjectableDhtClient(dhtStore)
        val senderLib = startLibp2pNode(listenPort = -1)
        val receiverLib = startLibp2pNode(listenPort = 0)
        senderLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(receiverLib.myNodeId, "127.0.0.1", receiverLib.localPort))

        // Reverse default paths: text over direct libp2p, voice over DHT primary
        val customPolicy = TransportPriorityPolicy(
            smallText = TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK,
            voiceNoteLpc10 = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK
        )
        val dual = DualStackDhtClient(
            primaryDht = mainDht,
            secondaryLibp2p = senderLib,
            initialMode = TransportMode.PRIORITY_ROUTED,
            initialPriorityPolicy = customPolicy
        )

        val (txtUnit, _) = makeSignedUnit()
        val txtRes = dual.putFramesForPacketType(listOf(txtUnit), TransportPacketType.SMALL_TEXT)
        assertTrue(txtRes.success)
        assertTrue(txtRes.usedDirectLibp2p)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, txtRes.finalBackend)

        val (voiceUnit, _) = makeSignedUnit()
        val voiceRes = dual.putFramesForPacketType(listOf(voiceUnit), TransportPacketType.VOICE_NOTE_LPC10)
        assertTrue(voiceRes.success)
        assertFalse(voiceRes.usedDirectLibp2p)
        assertEquals(TransportBackend.MAINLINE_BEP44, voiceRes.finalBackend)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `ChatRepository delivers handshake, text, vector sketch, chunked image, and LPC-10 voice across primary failures`() = runBlocking {
        val mainStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val aliceMain = FaultInjectableDhtClient(mainStore)
        val bobMain = FaultInjectableDhtClient(mainStore)

        val aliceLib = startLibp2pNode(listenPort = 0)
        val bobLib = startLibp2pNode(listenPort = 0)
        val kadRelay = startLibp2pNode(listenPort = 0, enableRelayHop = true)

        aliceLib.addPeer(Libp2pKademliaTransport.Libp2pPeer(kadRelay.myNodeId, "127.0.0.1", kadRelay.localPort))
        bobLib.addPeer(Libp2pKademliaTransport.Libp2pPeer(kadRelay.myNodeId, "127.0.0.1", kadRelay.localPort))
        aliceLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(bobLib.myNodeId, "127.0.0.1", bobLib.localPort))
        bobLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(aliceLib.myNodeId, "127.0.0.1", aliceLib.localPort))

        val policy = TransportPriorityPolicy(directAttemptTimeoutMs = 350L, dhtAttemptTimeoutMs = 350L)
        val aliceDual = DualStackDhtClient(
            primaryDht = aliceMain,
            secondaryLibp2p = aliceLib,
            initialMode = TransportMode.PRIORITY_ROUTED,
            primaryProbeIntervalMs = 50L,
            initialPriorityPolicy = policy
        )
        val bobDual = DualStackDhtClient(
            primaryDht = bobMain,
            secondaryLibp2p = bobLib,
            initialMode = TransportMode.PRIORITY_ROUTED,
            primaryProbeIntervalMs = 50L,
            initialPriorityPolicy = policy
        )

        // 1. Handshake over priority-routed DualStackDhtClient (simulate Mainline DHT failure -> transparent libp2p fallback)
        val aliceInit = HandshakeManager.aliceCreateHandshake()
        val bobHs = HandshakeManager.bobProcessQr(aliceInit.qrBytes)
        bobMain.faultMode = FaultMode.ISP_BLOCKED
        val hsPut = bobDual.putMutableForPacketType(
            target = bobHs.target0,
            v = bobHs.frame,
            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
            sk = bobHs.edPrivateKeySeed,
            packetType = TransportPacketType.HANDSHAKE
        )
        assertTrue(hsPut.success)
        assertTrue(hsPut.usedFallback)
        aliceMain.faultMode = FaultMode.ISP_BLOCKED
        val fetchedHs = aliceDual.getMutableForPacketType(
            target = aliceInit.target0,
            skipLocalStore = true,
            timeoutMs = 1500L,
            packetType = TransportPacketType.HANDSHAKE
        )
        assertNotNull(fetchedHs)
        val establishedAlice = HandshakeManager.aliceFinalize(aliceInit.skA, aliceInit.pkA, aliceInit.seedInit, fetchedHs!!.v)
        assertEquals(bobHs.sas, establishedAlice.sas)

        // Recover Mainline DHT for repository tests
        aliceMain.faultMode = FaultMode.NONE
        bobMain.faultMode = FaultMode.NONE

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

        aliceRepo.addContact(
            ContactEntity(
                id = "bob",
                name = "Bob",
                chainKeyOut = establishedAlice.chainKeyOut,
                chainKeyIn = establishedAlice.chainKeyIn,
                counterOut = 0,
                counterIn = 0,
                isInitiator = true
            )
        )
        bobRepo.addContact(
            ContactEntity(
                id = "alice",
                name = "Alice",
                chainKeyOut = bobHs.chainKeyBtoA,
                chainKeyIn = bobHs.chainKeyAtoB,
                counterOut = 0,
                counterIn = 0,
                isInitiator = false
            )
        )

        // 2. Small text via Mainline DHT primary -> fail DHT -> fallback to libp2p
        aliceMain.faultMode = FaultMode.NETWORK_ERROR
        assertTrue(aliceRepo.sendTextMessage("bob", "hello-via-fallback"))
        assertTrue(aliceDual.lastSendResult.value?.usedFallback == true)
        bobMain.faultMode = FaultMode.NETWORK_ERROR
        bobRepo.pollContactIncoming("alice")
        aliceMain.faultMode = FaultMode.NONE
        bobMain.faultMode = FaultMode.NONE
        delay(150L)

        // 3. Vector sketch directly via libp2p stream
        val sketch = createSampleVectorSketch()
        assertTrue(aliceRepo.sendVectorSketch("bob", sketch))
        assertTrue(aliceDual.lastSendResult.value?.usedDirectLibp2p == true)
        bobRepo.pollContactIncoming("alice")

        // 4. LPC-10 voice note via direct libp2p stream, then simulate direct libp2p outage -> fragmented DHT fallback
        val voiceBytes = createSampleVoiceBytes(durationMs = 1500)
        assertTrue(aliceRepo.sendVoiceNote("bob", voiceBytes, 1500))
        assertTrue(aliceDual.lastSendResult.value?.usedDirectLibp2p == true)
        bobRepo.pollContactIncoming("alice")

        assertEquals(1, bobMsgDao.messages.count { it.voiceBytes != null })
        aliceLib.directStreamEnabled = false
        val fallbackVoice = createSampleVoiceBytes(durationMs = 1200)
        assertTrue(aliceRepo.sendVoiceNote("bob", fallbackVoice, 1200))
        val voiceFallbackRes = aliceDual.lastSendResult.value
        assertNotNull(voiceFallbackRes)
        assertTrue(voiceFallbackRes!!.usedFallback)
        assertTrue(voiceFallbackRes.usedFragmentedDhtFallback)
        assertEquals(TransportBackend.MAINLINE_BEP44, voiceFallbackRes.finalBackend)
        // The previous poll schedules asynchronous lookahead. Exercise the ordering where
        // it consumes the fallback slot first, so a foreground poll can correctly return false.
        bobRepo.checkLookaheadWindow("alice")
        bobRepo.pollContactIncoming("alice")

        // 5. Multi-chunk graphic payload (>837B) via fragmented DHT fallback when direct libp2p is disabled
        val multiChunkGraphic = CryptoUtils.secureRandomBytes(ChunkingEngine.CHUNK_SIZE * 2 + 120)
        assertTrue(aliceRepo.sendImagePayload("bob", multiChunkGraphic))
        val imgRes = aliceDual.lastSendResult.value
        assertNotNull(imgRes)
        assertTrue(imgRes!!.usedFallback)
        assertTrue(imgRes.usedFragmentedDhtFallback)
        bobRepo.pollContactIncoming("alice")

        val deliveredMsgs = bobMsgDao.messages.filter { it.contactId == "alice" && !it.isOutgoing }
        assertEquals(5, deliveredMsgs.size, "Expected exactly one message per send across both transports")
        assertTrue(deliveredMsgs.any { it.textContent?.raw == "hello-via-fallback" })
        assertTrue(deliveredMsgs.any { VectorSketchCodec.isVectorSketchWireText(it.textContent?.raw) })
        val voices = deliveredMsgs.filter { it.voiceBytes != null }.sortedBy { it.seqNum }
        assertEquals(2, voices.size)
        assertArrayEquals(voiceBytes, voices[0].rawVoiceBytes)
        assertArrayEquals(fallbackVoice, voices[1].rawVoiceBytes)
        assertTrue(voices[0].seqNum < voices[1].seqNum)
        assertTrue(deliveredMsgs.any { it.imageBytes?.raw?.contentEquals(multiChunkGraphic) == true })

        aliceInit.destroySensitiveKeys()
        bobHs.destroySensitiveKeys()
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `direct stream enforces Tor fail-closed, rejects forged signatures, and supports Circuit Relay v2`() = runBlocking {
        // 1. Tor fail-closed blocks direct libp2p stream and prevents clearnet fallback leak
        val mainDht = FaultInjectableDhtClient()
        val libClient = startLibp2pNode(listenPort = -1)
        val canaryAccepts = AtomicInteger(0)
        val canaryServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).also { openSockets.add(it) }
        val canaryThread = Thread {
            while (!canaryServer.isClosed) {
                try {
                    val s = canaryServer.accept()
                    canaryAccepts.incrementAndGet()
                    s.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            libClient.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.secureRandomBytes(20), "127.0.0.1", canaryServer.localPort))
            val dual = DualStackDhtClient(mainDht, libClient, initialMode = TransportMode.PRIORITY_ROUTED)
            dual.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = 0))

            val (unit, _) = makeSignedUnit()
            val torRes = dual.putFramesForPacketType(listOf(unit), TransportPacketType.VECTOR_GRAPHIC)
            assertFalse(torRes.success)
            assertEquals(TransportFailureReason.TOR_BLOCKED, torRes.primaryFailureReason)
            assertEquals(0, canaryAccepts.get(), "Zero direct TCP connections permitted when Tor proxy is offline")
        } finally {
            try { canaryServer.close() } catch (_: Throwable) {}
            canaryThread.join(500)
        }

        // 2. Tampered Ed25519 signature rejected on direct stream
        val receiver = startLibp2pNode(listenPort = 0)
        val sender = startLibp2pNode(listenPort = -1)
        val (validUnit, _) = makeSignedUnit()
        val forgedUnit = validUnit.copy(
            signature = validUnit.signature.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
        )
        sender.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(receiver.myNodeId, "127.0.0.1", receiver.localPort))
        assertFalse(sender.sendDirectFrames(listOf(forgedUnit), TransportPacketType.VOICE_NOTE_LPC10))
        assertNull(receiver.peekDirectInbox(forgedUnit.target))

        // 3. Direct stream succeeds over Circuit Relay v2 for NAT-blocked receiver
        val relay = startLibp2pNode(listenPort = 0, enableRelayHop = true)
        val natReceiver = startLibp2pNode(listenPort = -1)
        val relayInfo = Libp2pKademliaTransport.Libp2pPeer(relay.myNodeId, "127.0.0.1", relay.localPort)
        assertTrue(natReceiver.reserveCircuitRelay(relayInfo, keepStandbyTunnel = true))

        val relaySender = startLibp2pNode(listenPort = -1)
        relaySender.registerDirectPeer(
            Libp2pKademliaTransport.Libp2pPeer(
                nodeId = natReceiver.myNodeId,
                host = "127.0.0.1",
                port = 0,
                relayHost = "127.0.0.1",
                relayPort = relay.localPort
            )
        )
        val (relayedUnit, relayedPayload) = makeSignedUnit()
        assertTrue(relaySender.sendDirectFrames(listOf(relayedUnit), TransportPacketType.VECTOR_GRAPHIC))
        assertTrue(relaySender.lastOperationUsedRelay)
        assertTrue(relaySender.lastOperationUsedDirectStream)
        assertArrayEquals(relayedPayload, natReceiver.peekDirectInbox(relayedUnit.target)?.v)
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `TransportPriorityFallback classifies AUTH_ERROR, NO_PEERS, TIMEOUT, and blocks fallback under Tor`() {
        var fakeClock = 10_000L
        val fallback = TransportPriorityFallback(
            failoverThreshold = 2,
            probeIntervalMs = 30_000L,
            clockProvider = { fakeClock }
        )

        assertEquals(
            TransportFailureReason.AUTH_ERROR,
            fallback.classifyFailure("[203] Bad token: unauthorized BEP-44 write")
        )
        assertEquals(
            TransportFailureReason.NO_PEERS,
            fallback.classifyFailure(null, timedOut = false, activePeerCount = 0)
        )
        assertEquals(
            TransportFailureReason.TIMEOUT,
            fallback.classifyFailure("Operation aborted", timedOut = true)
        )
        assertEquals(
            TransportFailureReason.TOR_BLOCKED,
            fallback.classifyFailure("Tor fail-closed active")
        )

        assertFalse(fallback.shouldTriggerFallback(TransportFailureReason.TOR_BLOCKED, hasFallbackBackend = true))
        assertTrue(fallback.shouldTriggerFallback(TransportFailureReason.AUTH_ERROR, hasFallbackBackend = true))
        assertTrue(fallback.shouldTriggerFallback(TransportFailureReason.NO_PEERS, hasFallbackBackend = true))

        // Immediate bypass when Mainline has 0 peers and secondary is ready
        val zeroPeerPlan = fallback.planDhtPrimaryExecution(
            preference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
            primaryAvailable = false,
            secondaryAvailable = true
        )
        assertFalse(zeroPeerPlan.tryPrimaryFirst)
        assertEquals(TransportFailureReason.NO_PEERS, zeroPeerPlan.skipReason)
        assertEquals(FallbackDirection.DHT_TO_LIBP2P_DIRECT, zeroPeerPlan.fallbackDirection)
        assertTrue(zeroPeerPlan.preferDirectLibp2pStream)

        // Circuit breaker opens at threshold 2, stays bypassed until probeIntervalMs elapses, then recovers
        assertFalse(fallback.recordPrimaryFailure(secondaryAvailable = true))
        assertTrue(fallback.recordPrimaryFailure(secondaryAvailable = true))
        assertTrue(fallback.isPrimaryDhtDegraded.value)
        assertEquals(1, fallback.primaryFailoverCount.value)

        fakeClock += 5_000L
        val openPlan = fallback.planDhtPrimaryExecution(
            preference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
            primaryAvailable = true,
            secondaryAvailable = true
        )
        assertFalse(openPlan.tryPrimaryFirst)
        assertEquals(TransportFailureReason.NETWORK_ERROR, openPlan.skipReason)

        fakeClock += 30_000L
        val probePlan = fallback.planDhtPrimaryExecution(
            preference = TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK,
            primaryAvailable = true,
            secondaryAvailable = true
        )
        assertTrue(probePlan.tryPrimaryFirst)
        assertTrue(probePlan.probeDue)
        assertTrue(fallback.recordPrimaryRecovery())
        assertFalse(fallback.isPrimaryDhtDegraded.value)
        assertEquals(1, fallback.primaryRecoveryCount.value)
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `handshakes and text automatically fail over to libp2p direct streams on auth error, timeout, and no peers`() = runBlocking {
        val policy = TransportPriorityPolicy(
            directAttemptTimeoutMs = 400L,
            dhtAttemptTimeoutMs = 250L
        )
        val faults = listOf(FaultMode.AUTH_ERROR, FaultMode.TIMEOUT, FaultMode.NO_PEERS)

        for (pktType in listOf(TransportPacketType.HANDSHAKE, TransportPacketType.SMALL_TEXT)) {
            for (fault in faults) {
                val mainDht = FaultInjectableDhtClient(
                    faultMode = fault,
                    activePeers = if (fault == FaultMode.NO_PEERS) 0 else 8,
                    hangDelayMs = 2_000L
                )
                val receiverLib = startLibp2pNode(listenPort = 0)
                val senderLib = startLibp2pNode(listenPort = -1).apply {
                    registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(receiverLib.myNodeId, "127.0.0.1", receiverLib.localPort))
                }
                val dual = DualStackDhtClient(
                    primaryDht = mainDht,
                    secondaryLibp2p = senderLib,
                    initialMode = TransportMode.PRIORITY_ROUTED,
                    initialPriorityPolicy = policy
                )

                val (unit, payload) = makeSignedUnit()
                val res = dual.putFramesForPacketType(listOf(unit), pktType)
                assertTrue(res.success, "libp2p direct stream fallback must succeed for $pktType under $fault")
                assertTrue(res.usedFallback)
                assertTrue(res.usedDirectLibp2p, "Direction 1 fallback must prefer direct libp2p stream when reachable for $pktType under $fault")
                assertEquals(TransportBackend.LIBP2P_KADEMLIA, res.finalBackend)

                val expectedReason = when (fault) {
                    FaultMode.AUTH_ERROR -> TransportFailureReason.AUTH_ERROR
                    FaultMode.TIMEOUT -> TransportFailureReason.TIMEOUT
                    FaultMode.NO_PEERS -> TransportFailureReason.NO_PEERS
                    else -> TransportFailureReason.NETWORK_ERROR
                }
                assertEquals(expectedReason, res.primaryFailureReason)
                if (fault == FaultMode.NO_PEERS) {
                    assertEquals(0, mainDht.putCalls.get(), "Zero DHT peers must bypass Mainline PUT without wasting calls")
                }

                // Verify payload reached the receiver's direct inbox cleanly
                val inboxItem = receiverLib.peekDirectInbox(unit.target)
                assertNotNull(inboxItem)
                assertArrayEquals(payload, inboxItem!!.v)
            }
        }

        // If direct stream is disabled on libp2p, AUTH_ERROR fallback still degrades cleanly to libp2p Kademlia PUT_VALUE
        val kadPeer = startLibp2pNode(listenPort = 0)
        val senderLibNoDirect = startLibp2pNode(listenPort = -1).apply {
            directStreamEnabled = false
            addPeer(Libp2pKademliaTransport.Libp2pPeer(kadPeer.myNodeId, "127.0.0.1", kadPeer.localPort))
        }
        val mainAuthErr = FaultInjectableDhtClient(faultMode = FaultMode.AUTH_ERROR)
        val dualKadFallback = DualStackDhtClient(
            primaryDht = mainAuthErr,
            secondaryLibp2p = senderLibNoDirect,
            initialMode = TransportMode.PRIORITY_ROUTED,
            initialPriorityPolicy = policy
        )
        val (kadUnit, kadPayload) = makeSignedUnit()
        val kadRes = dualKadFallback.putFramesForPacketType(listOf(kadUnit), TransportPacketType.HANDSHAKE)
        assertTrue(kadRes.success)
        assertTrue(kadRes.usedFallback)
        assertFalse(kadRes.usedDirectLibp2p)
        assertEquals(TransportFailureReason.AUTH_ERROR, kadRes.primaryFailureReason)
        assertArrayEquals(kadPayload, senderLibNoDirect.getMutable(kadUnit.target, skipLocalStore = true)?.v)
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `MediaTransferRepository sends media unchunked over direct libp2p by default and falls back to ChunkingEngine in DHT`() = runBlocking {
        val mainStore = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        val aliceMain = FaultInjectableDhtClient(mainStore)
        val bobMain = FaultInjectableDhtClient(mainStore)

        val aliceLib = startLibp2pNode(listenPort = 0)
        val bobLib = startLibp2pNode(listenPort = 0)
        val aliceDirectPeerForBob = Libp2pKademliaTransport.Libp2pPeer(bobLib.myNodeId, "127.0.0.1", bobLib.localPort)
        aliceLib.registerDirectPeer(aliceDirectPeerForBob)
        bobLib.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(aliceLib.myNodeId, "127.0.0.1", aliceLib.localPort))

        val policy = TransportPriorityPolicy(directAttemptTimeoutMs = 400L, dhtAttemptTimeoutMs = 400L)
        val aliceDual = DualStackDhtClient(
            primaryDht = aliceMain,
            secondaryLibp2p = aliceLib,
            initialMode = TransportMode.PRIORITY_ROUTED,
            primaryProbeIntervalMs = 50L,
            initialPriorityPolicy = policy
        )
        val bobDual = DualStackDhtClient(
            primaryDht = bobMain,
            secondaryLibp2p = bobLib,
            initialMode = TransportMode.PRIORITY_ROUTED,
            primaryProbeIntervalMs = 50L,
            initialPriorityPolicy = policy
        )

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

        // 1. Default media path: 16 KB image pushed unchunked over direct libp2p stream -> 0 Mainline DHT writes
        val directMediaPayload = CryptoUtils.secureRandomBytes(16_384)
        val putsBeforeDirect = aliceMain.putCalls.get()
        assertTrue(aliceRepo.sendImagePayload("bob", directMediaPayload))
        val directRes = aliceDual.lastSendResult.value
        assertNotNull(directRes)
        assertTrue(directRes!!.success)
        assertTrue(directRes.usedDirectLibp2p)
        assertFalse(directRes.usedFallback)
        assertFalse(directRes.usedFragmentedDhtFallback)
        assertEquals(TransportBackend.LIBP2P_KADEMLIA, directRes.finalBackend)
        assertEquals(putsBeforeDirect, aliceMain.putCalls.get(), "Unchunked direct libp2p media must bypass Mainline DHT")
        assertTrue(mainStore.isEmpty(), "Mainline DHT store must remain untouched when direct libp2p succeeds")

        // Verify Bob receives and decrypts the full unchunked 16 KB media payload cleanly
        assertTrue(bobRepo.pollContactIncoming("alice"))
        val bobDirectMsgs = bobMsgDao.messages.filter { it.contactId == "alice" && it.imageBytes != null }
        assertEquals(1, bobDirectMsgs.size)
        assertArrayEquals(directMediaPayload, bobDirectMsgs[0].imageBytes!!.raw)

        // 2. Disconnect direct libp2p peer -> sendImagePayload lazily chunks via ChunkingEngine into Mainline DHT
        aliceLib.unregisterDirectPeer(bobLib.myNodeId)
        val fallbackMediaPayload = CryptoUtils.secureRandomBytes(ChunkingEngine.CHUNK_SIZE * 4 + 99)
        assertTrue(aliceRepo.sendImagePayload("bob", fallbackMediaPayload))
        val fallbackRes = aliceDual.lastSendResult.value
        assertNotNull(fallbackRes)
        assertTrue(fallbackRes!!.success)
        assertFalse(fallbackRes.usedDirectLibp2p)
        assertTrue(fallbackRes.usedFallback)
        assertTrue(fallbackRes.usedFragmentedDhtFallback)
        assertEquals(TransportFailureReason.NO_PEERS, fallbackRes.primaryFailureReason)
        assertEquals(TransportBackend.MAINLINE_BEP44, fallbackRes.finalBackend)
        assertEquals(5, fallbackRes.framesDelivered)
        assertTrue(mainStore.size >= 5)
        assertTrue(mainStore.values.all { it.v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES })

        assertTrue(bobRepo.pollContactIncoming("alice"))
        val bobAllImages = bobMsgDao.messages.filter { it.contactId == "alice" && it.imageBytes != null }
        assertEquals(2, bobAllImages.size)
        assertTrue(bobAllImages.any { it.imageBytes?.raw?.contentEquals(fallbackMediaPayload) == true })
    }
}
