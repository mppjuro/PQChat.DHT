package org.pqchat.dht.network.transport

import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.research.HistoricalTtlSampler
import org.pqchat.dht.research.RepublishMode
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.research.TtlSampleEvent
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.security.Security
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Nightly comparative stress & empirical benchmark suite (`@Tag("slow")`) comparing live local
 * BitTorrent Mainline BEP-44 ([DhtLeafNode] cluster) against live local libp2p Kademlia
 * ([Libp2pKademliaTransport] cluster with Circuit Relay v2).
 */
@Tag("slow")
class DualStackNightlyBenchmarkTest {

    companion object {
        @BeforeAll
        @JvmStatic
        fun registerBc() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }
    }

    private var savedLocalTestbed: Boolean = false
    private var savedLoopbackMode: Boolean = false
    private var savedBootstrap: List<Pair<String, Int>> = emptyList()

    private val mainNodes = mutableListOf<DhtLeafNode>()
    private val libp2pNodes = mutableListOf<Libp2pKademliaTransport>()

    @BeforeEach
    fun saveDhtFlags() {
        Assumptions.assumeTrue(
            System.getProperty("runSlowTests") == "true" ||
                System.getenv("RUN_SLOW_TESTS") == "true",
            "Skipping @Tag(\"slow\") DualStackNightlyBenchmarkTest in fast unit test runs"
        )
        savedLocalTestbed = DhtLeafNode.isLocalTestbedMode
        savedLoopbackMode = DhtLeafNode.isTestLoopbackMode
        savedBootstrap = DhtLeafNode.customBootstrapEndpoints
        DhtLeafNode.isLocalTestbedMode = true
        DhtLeafNode.isTestLoopbackMode = false
    }

    @AfterEach
    fun restoreDhtFlags() {
        mainNodes.forEach { try { it.stop() } catch (_: Throwable) {} }
        mainNodes.clear()
        libp2pNodes.forEach { try { it.stop() } catch (_: Throwable) {} }
        libp2pNodes.clear()
        DhtLeafNode.isLocalTestbedMode = savedLocalTestbed
        DhtLeafNode.isTestLoopbackMode = savedLoopbackMode
        DhtLeafNode.customBootstrapEndpoints = savedBootstrap
    }

    @Test
    @Timeout(value = 180, unit = TimeUnit.SECONDS)
    fun `live Mainline BEP-44 vs libp2p Kademlia benchmark failover and republish calibration`() = runBlocking {
        // 1. Spin up 4 live local Mainline BEP-44 UDP nodes + 1 client leaf node
        val mainPairs = List(4) {
            val node = DhtLeafNode(port = 0, autoBootstrap = false)
            val sock = node.initSocket()
            node.start()
            mainNodes.add(node)
            node to sock.localPort
        }
        val mainCluster = mainPairs.map { it.first }
        val mainPorts = mainPairs.map { it.second }
        DhtLeafNode.customBootstrapEndpoints = mainPorts.map { "127.0.0.1" to it }
        for (i in mainCluster.indices) {
            for (j in mainCluster.indices) {
                if (i != j) {
                    mainCluster[i].addPeer(mainCluster[j].myNodeId, InetSocketAddress("127.0.0.1", mainPorts[j]))
                }
            }
        }
        val mainClient = DhtLeafNode(port = 0, autoBootstrap = false).apply {
            initSocket()
            start()
            mainNodes.add(this)
        }
        mainCluster.forEachIndexed { i, n ->
            mainClient.addPeer(n.myNodeId, InetSocketAddress("127.0.0.1", mainPorts[i]))
        }

        // 2. Spin up 3 live local libp2p peers + 1 Circuit Relay v2 hop + 1 NAT-blocked peer
        val libRelay = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false, enableRelayHopService = true).apply {
            start(); libp2pNodes.add(this)
        }
        val libPeers = List(3) {
            Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).apply {
                start(); libp2pNodes.add(this)
            }
        }
        val natBlockedPeer = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false).apply {
            start(); libp2pNodes.add(this)
        }
        val relayInfo = Libp2pKademliaTransport.Libp2pPeer(libRelay.myNodeId, "127.0.0.1", libRelay.localPort)
        assertTrue(natBlockedPeer.reserveCircuitRelay(relayInfo, keepStandbyTunnel = true))

        val directReceiver = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).apply {
            allowClearnetDirectStream = true
            start(); libp2pNodes.add(this)
        }
        val libClient = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false).apply {
            allowClearnetDirectStream = true
            start(); libp2pNodes.add(this)
        }
        libPeers.forEach { p ->
            libClient.addPeer(Libp2pKademliaTransport.Libp2pPeer(p.myNodeId, "127.0.0.1", p.localPort))
        }
        libClient.registerDirectPeer(
            Libp2pKademliaTransport.Libp2pPeer(directReceiver.myNodeId, "127.0.0.1", directReceiver.localPort)
        )
        libClient.addPeer(
            Libp2pKademliaTransport.Libp2pPeer(
                nodeId = natBlockedPeer.myNodeId,
                host = "127.0.0.1",
                port = 0,
                relayHost = "127.0.0.1",
                relayPort = libRelay.localPort
            )
        )

        val tempDir = Files.createTempDirectory("dual_stack_nightly_bench").toFile()
        val clockOffsetMs = AtomicLong(0L)
        val benchClock = { System.currentTimeMillis() + clockOffsetMs.get() }
        val settings = AppSettingsManager().apply {
            setOfflineExperimentEnabled(true)
            setAnonymousStatsEnabled(true)
            setTransportMode(TransportMode.MAINLINE_BEP44_ONLY)
        }
        val dualClient = DualStackDhtClient(
            primaryDht = mainClient,
            secondaryLibp2p = libClient,
            initialMode = TransportMode.MAINLINE_BEP44_ONLY,
            failoverThreshold = 2,
            primaryProbeIntervalMs = 5_000L,
            clockProvider = benchClock
        )
        val telemetry = ResearchTelemetryManager(
            settingsManager = settings,
            dhtClient = dualClient,
            baseDir = tempDir,
            clockProvider = benchClock
        )
        dualClient.onTransportOperation = { sample -> telemetry.recordTransportOperation(sample) }

        try {
            // Benchmark burst: 20 frames on Mainline BEP-44 + 20 frames on libp2p Kademlia
            val burstCount = 20
            var mainSuccess = 0
            var libSuccess = 0

            dualClient.setTransportMode(TransportMode.MAINLINE_BEP44_ONLY)
            repeat(burstCount) {
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                val opStart = benchClock()
                val putOk = dualClient.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                val got = if (putOk) dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L) else null
                val opElapsedMs = (benchClock() - opStart).coerceAtLeast(1L)
                if (putOk && got != null && got.v.contentEquals(frame)) {
                    mainSuccess++
                    telemetry.recordTransportDeliveryOutcome(target, TransportBackend.MAINLINE_BEP44, true, opElapsedMs, 0)
                }
            }

            dualClient.setTransportMode(TransportMode.LIBP2P_ONLY)
            repeat(burstCount) {
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                val opStart = benchClock()
                val putOk = dualClient.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                val got = if (putOk) dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L) else null
                val opElapsedMs = (benchClock() - opStart).coerceAtLeast(1L)
                if (putOk && got != null && got.v.contentEquals(frame)) {
                    libSuccess++
                    telemetry.recordTransportDeliveryOutcome(target, TransportBackend.LIBP2P_KADEMLIA, true, opElapsedMs, 0)
                }
            }

            // Dual-Stack Race burst
            dualClient.setTransportMode(TransportMode.DUAL_STACK_RACE)
            repeat(6) {
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                assertTrue(dualClient.putMutable(target, frame, 1L, null, kp.seed, skipLocalStore = true))
                assertNotNull(dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L))
            }

            assertTrue(mainSuccess >= (burstCount * 0.9).toInt(), "Mainline local cluster success too low: $mainSuccess/$burstCount")
            assertTrue(libSuccess >= (burstCount * 0.9).toInt(), "libp2p local cluster success too low: $libSuccess/$burstCount")

            // Multi-chunk scaling benchmark (1, 2, 4, 8, 16, 32 chunks): Direct libp2p OOB vs Fragmented Mainline BEP-44
            fun signBenchFrame(frame: ByteArray, target: ByteArray, seed: ByteArray): SignedFrameUnit {
                val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
                val sig = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(frame, DhtClient.DEFAULT_MUTABLE_SEQ, null))
                val pub = kp.publicKey
                kp.seed.fill(0)
                return SignedFrameUnit(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, pub, sig)
            }
            for (nChunks in listOf(1, 2, 4, 8, 16, 32)) {
                repeat(2) {
                    val oobUnits = List(nChunks) {
                        val kp = Ed25519Engine.generateEphemeralKeyPair()
                        val target = Ed25519Engine.computeTarget(kp.publicKey)
                        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                        signBenchFrame(frame, target, kp.seed).also { kp.seed.fill(0) }
                    }
                    dualClient.setTransportMode(TransportMode.PRIORITY_ROUTED)
                    val oobRes = dualClient.putFramesForPacketType(oobUnits, TransportPacketType.VECTOR_GRAPHIC)
                    assertTrue(oobRes.success, "Direct libp2p OOB $nChunks-chunk send must succeed")
                    assertTrue(oobRes.usedDirectLibp2p)

                    val dhtUnits = List(nChunks) {
                        val kp = Ed25519Engine.generateEphemeralKeyPair()
                        val target = Ed25519Engine.computeTarget(kp.publicKey)
                        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                        signBenchFrame(frame, target, kp.seed).also { kp.seed.fill(0) }
                    }
                    dualClient.setTransportMode(TransportMode.MAINLINE_BEP44_ONLY)
                    val dhtStart = System.nanoTime()
                    val dhtRes = dualClient.putFramesForPacketType(dhtUnits, TransportPacketType.SMALL_TEXT)
                    val dhtBatchMs = ((System.nanoTime() - dhtStart) / 1_000_000L).coerceAtLeast(1L)
                    assertTrue(dhtRes.success, "Fragmented BEP-44 $nChunks-chunk send must succeed")
                    telemetry.recordTransportOperation(
                        TransportOperationSample(
                            operation = "FRAGMENTED_DHT_PUT",
                            configuredMode = TransportMode.MAINLINE_BEP44_ONLY,
                            backend = TransportBackend.MAINLINE_BEP44,
                            targetPrefix = CryptoUtils.toHex(dhtUnits.first().target).take(8),
                            seqNum = DhtClient.DEFAULT_MUTABLE_SEQ,
                            payloadBytes = nChunks * BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                            rttMs = dhtBatchMs,
                            success = dhtRes.success,
                            wasFallback = false,
                            raceWinner = false,
                            packetType = TransportPacketType.SMALL_TEXT,
                            usedDirectStream = false,
                            timestampEpochMs = benchClock()
                        )
                    )
                }
            }
            libClient.unregisterDirectPeer(directReceiver.myNodeId)

            // Live Mainline outage -> AUTO_FALLBACK to live libp2p -> Mainline recovery
            dualClient.setTransportMode(TransportMode.AUTO_FALLBACK)
            mainCluster.forEach { it.stop() }
            mainClient.stop()

            repeat(3) {
                clockOffsetMs.addAndGet(500L)
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                assertTrue(dualClient.putMutable(target, frame, 1L, null, kp.seed, skipLocalStore = true))
                assertNotNull(dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L))
            }
            assertTrue(dualClient.isPrimaryDegraded.value)
            assertTrue(dualClient.failoverCount.value >= 1)

            // Multi-horizon retention calibration across both stacks
            val sampler = HistoricalTtlSampler(dhtClient = dualClient, onSampleRecorded = { telemetry.recordTtlSample(it) })
            assertTrue(sampler.injectCalibrationProbePair())
            listOf(180.0, 240.0, 360.0).forEach { life ->
                telemetry.recordTtlSample(
                    TtlSampleEvent(
                        sessionId = telemetry.sessionId,
                        targetPrefix = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(20)).take(8),
                        initialPutEpochMs = 1000L,
                        elapsedMinutes = life,
                        elapsedHours = life / 60.0,
                        republishActive = false,
                        isAlive = false,
                        confirmedLifespanMinutes = life,
                        republishMode = RepublishMode.NO_REPUBLISH,
                        transportBackend = "MAINLINE_BEP44"
                    )
                )
            }
            listOf(320.0, 480.0, 600.0).forEach { life ->
                telemetry.recordTtlSample(
                    TtlSampleEvent(
                        sessionId = telemetry.sessionId,
                        targetPrefix = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(20)).take(8),
                        initialPutEpochMs = 1000L,
                        elapsedMinutes = life,
                        elapsedHours = life / 60.0,
                        republishActive = false,
                        isAlive = false,
                        confirmedLifespanMinutes = life,
                        republishMode = RepublishMode.NO_REPUBLISH,
                        transportBackend = "LIBP2P_KADEMLIA"
                    )
                )
            }

            val summary = telemetry.computeTransportComparisonStats()
            assertTrue(summary.mainlineBep44.totalOps >= burstCount)
            assertTrue(summary.libp2pKademlia.totalOps >= burstCount)
            assertTrue(
                summary.mainlineBep44.putRttP50Ms > 0L || summary.mainlineBep44.putRttP95Ms > 0L,
                "Mainline local cluster benchmark must record non-zero PUT RTT (p50=${summary.mainlineBep44.putRttP50Ms}, p95=${summary.mainlineBep44.putRttP95Ms})"
            )
            assertTrue(summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes > 0.0)
            assertTrue(summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes > 0.0)

            // Write CI benchmark report CSV inside build/reports/ with explicit environment and provenance tags
            val outCsv = File("build/reports/dual_stack_benchmark.csv").apply { parentFile?.mkdirs() }
            outCsv.writeText(
                buildString {
                    appendLine("backend,environment,total_ops,success_rate_pct,put_rtt_p50_ms,put_rtt_p95_ms,get_rtt_p50_ms,failovers,optimal_republish_min,republish_calibration_source")
                    appendLine(
                        String.format(
                            Locale.US,
                            "%s,%s,%d,%.2f,%d,%d,%d,%d,%.2f,%s",
                            summary.mainlineBep44.backend,
                            "LOCAL_CLUSTER_LOOPBACK",
                            summary.mainlineBep44.totalOps,
                            summary.mainlineBep44.successRatePercent,
                            summary.mainlineBep44.putRttP50Ms,
                            summary.mainlineBep44.putRttP95Ms,
                            summary.mainlineBep44.getRttP50Ms,
                            summary.totalFailoversToLibp2p,
                            summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes,
                            "SIMULATED_TTL_PROBES"
                        )
                    )
                    appendLine(
                        String.format(
                            Locale.US,
                            "%s,%s,%d,%.2f,%d,%d,%d,%d,%.2f,%s",
                            summary.libp2pKademlia.backend,
                            "LOCAL_CLUSTER_LOOPBACK",
                            summary.libp2pKademlia.totalOps,
                            summary.libp2pKademlia.successRatePercent,
                            summary.libp2pKademlia.putRttP50Ms,
                            summary.libp2pKademlia.putRttP95Ms,
                            summary.libp2pKademlia.getRttP50Ms,
                            summary.libp2pKademlia.fallbackTriggeredCount,
                            summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes,
                            "SIMULATED_TTL_PROBES"
                        )
                    )
                },
                Charsets.UTF_8
            )
            assertTrue(outCsv.exists() && outCsv.length() > 0L)
            if (telemetry.transportComparisonCsvFile.exists() && telemetry.transportComparisonCsvFile.length() > 0L) {
                val outTransportCsv = File("build/reports/research_transport_comparison.csv").apply { parentFile?.mkdirs() }
                telemetry.transportComparisonCsvFile.copyTo(outTransportCsv, overwrite = true)
            }
        } finally {
            telemetry.stop()
            dualClient.stop()
            tempDir.deleteRecursively()
        }
    }

    @Test
    @Timeout(value = 180, unit = TimeUnit.SECONDS)
    fun `nightly live cluster per-packet priority routing and fallback across network error ISP block and timeout`() = runBlocking {
        // 1. Live Mainline BEP-44 4-node cluster + client
        val mainPairs = List(4) {
            val node = DhtLeafNode(port = 0, autoBootstrap = false)
            val sock = node.initSocket()
            node.start()
            mainNodes.add(node)
            node to sock.localPort
        }
        val mainCluster = mainPairs.map { it.first }
        val mainPorts = mainPairs.map { it.second }
        DhtLeafNode.customBootstrapEndpoints = mainPorts.map { "127.0.0.1" to it }
        for (i in mainCluster.indices) {
            for (j in mainCluster.indices) {
                if (i != j) {
                    mainCluster[i].addPeer(mainCluster[j].myNodeId, InetSocketAddress("127.0.0.1", mainPorts[j]))
                }
            }
        }
        val mainClient = DhtLeafNode(port = 0, autoBootstrap = false).apply {
            initSocket()
            start()
            mainNodes.add(this)
        }
        mainCluster.forEachIndexed { i, n ->
            mainClient.addPeer(n.myNodeId, InetSocketAddress("127.0.0.1", mainPorts[i]))
        }

        // 2. Live libp2p cluster + direct receiver peer
        val libPeers = List(2) {
            Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).apply {
                start(); libp2pNodes.add(this)
            }
        }
        val directReceiver = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).apply {
            allowClearnetDirectStream = true
            start(); libp2pNodes.add(this)
        }
        val libClient = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false, connectTimeoutMs = 400, readTimeoutMs = 400).apply {
            allowClearnetDirectStream = true
            start(); libp2pNodes.add(this)
        }
        libPeers.forEach { p ->
            libClient.addPeer(Libp2pKademliaTransport.Libp2pPeer(p.myNodeId, "127.0.0.1", p.localPort))
        }
        val directReceiverInfo = Libp2pKademliaTransport.Libp2pPeer(directReceiver.myNodeId, "127.0.0.1", directReceiver.localPort)
        libClient.registerDirectPeer(directReceiverInfo)

        val policy = TransportPriorityPolicy(directAttemptTimeoutMs = 400L, dhtAttemptTimeoutMs = 1_500L)
        val dualClient = DualStackDhtClient(
            primaryDht = mainClient,
            secondaryLibp2p = libClient,
            initialMode = TransportMode.PRIORITY_ROUTED,
            failoverThreshold = 2,
            primaryProbeIntervalMs = 500L,
            initialPriorityPolicy = policy
        )

        fun signFrame(frame: ByteArray, target: ByteArray, seed: ByteArray): SignedFrameUnit {
            val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
            val sig = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(frame, DhtClient.DEFAULT_MUTABLE_SEQ, null))
            kp.seed.fill(0)
            return SignedFrameUnit(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.publicKey, sig)
        }

        try {
            // A. Normal primary paths:
            // Handshake (0x01) -> Mainline DHT
            val aliceInit = HandshakeManager.aliceCreateHandshake()
            val bobHs = HandshakeManager.bobProcessQr(aliceInit.qrBytes)
            val hsRes = dualClient.putFramesForPacketType(
                listOf(signFrame(bobHs.frame, bobHs.target0, bobHs.edPrivateKeySeed)),
                TransportPacketType.HANDSHAKE
            )
            assertTrue(hsRes.success)
            assertEquals(TransportBackend.MAINLINE_BEP44, hsRes.finalBackend)
            assertFalse(hsRes.usedFallback)
            val gotHs = dualClient.getMutableForPacketType(aliceInit.target0, skipLocalStore = true, timeoutMs = 2000L, packetType = TransportPacketType.HANDSHAKE)
            assertNotNull(gotHs)
            val session = HandshakeManager.aliceFinalize(aliceInit.skA, aliceInit.pkA, aliceInit.seedInit, gotHs!!.v)
            assertEquals(bobHs.sas, session.sas)

            // Small text -> Mainline DHT
            val txtKp = Ed25519Engine.generateEphemeralKeyPair()
            val txtTarget = Ed25519Engine.computeTarget(txtKp.publicKey)
            val txtFrame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
            val txtRes = dualClient.putFramesForPacketType(listOf(signFrame(txtFrame, txtTarget, txtKp.seed)), TransportPacketType.SMALL_TEXT)
            assertTrue(txtRes.success)
            assertEquals(TransportBackend.MAINLINE_BEP44, txtRes.finalBackend)
            assertFalse(txtRes.usedFallback)

            // Vector graphic -> Direct libp2p
            val sketch = VectorSketchCodec.VectorSketch(
                strokes = listOf(VectorSketchCodec.SketchStroke(0, 1, listOf(VectorSketchCodec.SketchPoint(0.1f, 0.1f), VectorSketchCodec.SketchPoint(0.9f, 0.9f))))
            )
            val encodedSketch = VectorSketchCodec.simplifyAndEncodeToBudget(sketch)
            val vecPt = BinaryFrameCodec.encodeTextMessage(0, 0, System.currentTimeMillis(), encodedSketch.wireText)
            val vecKp = Ed25519Engine.generateEphemeralKeyPair()
            val vecTarget = Ed25519Engine.computeTarget(vecKp.publicKey)
            val vecFrame = BinaryFrameCodec.packAeadFrame(CryptoUtils.secureRandomBytes(32), vecPt, vecTarget, "A_TO_B")
            val vecRes = dualClient.putFramesForPacketType(listOf(signFrame(vecFrame, vecTarget, vecKp.seed)), TransportPacketType.VECTOR_GRAPHIC)
            assertTrue(vecRes.success)
            assertTrue(vecRes.usedDirectLibp2p)
            assertFalse(vecRes.usedFallback)
            assertArrayEquals(vecFrame, directReceiver.peekDirectInbox(vecTarget)?.v)

            // LPC-10 Voice Note (3 segments) -> Direct libp2p batch
            val pcm = ShortArray(VoiceCodec.SAMPLE_RATE) { i -> ((i % 40) * 300).toShort() }
            val voiceBytes = VoiceCodec.encode(pcm)
            assertTrue(voiceBytes.isNotEmpty())
            val voiceUnits = List(3) {
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val t = Ed25519Engine.computeTarget(kp.publicKey)
                val f = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                signFrame(f, t, kp.seed).also { kp.seed.fill(0) }
            }
            val voiceRes = dualClient.putFramesForPacketType(voiceUnits, TransportPacketType.VOICE_NOTE_LPC10)
            assertTrue(voiceRes.success)
            assertTrue(voiceRes.usedDirectLibp2p)
            assertEquals(3, voiceRes.framesDelivered)

            // B. Live direct libp2p failures (timeout blackhole + closed ISP-blocked port) -> fragmented Mainline DHT fallback
            libClient.unregisterDirectPeer(directReceiver.myNodeId)
            val blackhole = ServerSocket(0)
            val blackholeSockets = mutableListOf<Socket>()
            val bhThread = Thread {
                while (!blackhole.isClosed) {
                    try {
                        blackholeSockets.add(blackhole.accept())
                    } catch (_: Exception) {
                        break
                    }
                }
            }.apply { isDaemon = true; start() }

            try {
                // Silent blackhole timeout on direct peer -> transparent fragmented DHT fallback
                val deadNodeId = CryptoUtils.secureRandomBytes(20)
                libClient.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(deadNodeId, "127.0.0.1", blackhole.localPort))
                val chunkedUnits = ChunkingEngine.splitData(
                    data = CryptoUtils.secureRandomBytes(ChunkingEngine.CHUNK_SIZE * 2 + 64),
                    currentEdSeed = CryptoUtils.secureRandomBytes(32),
                    currentMsgKey = CryptoUtils.secureRandomBytes(32),
                    seqNum = 1,
                    ackNum = 0,
                    direction = "A_TO_B"
                ).map { signFrame(it.frame, it.target, it.edPrivateKeySeed) }

                val fallbackGraphic = dualClient.putFramesForPacketType(chunkedUnits, TransportPacketType.VECTOR_GRAPHIC)
                assertTrue(fallbackGraphic.success)
                assertTrue(fallbackGraphic.usedFallback)
                assertTrue(fallbackGraphic.usedFragmentedDhtFallback)
                assertEquals(TransportBackend.MAINLINE_BEP44, fallbackGraphic.finalBackend)
                assertEquals(chunkedUnits.size, fallbackGraphic.framesDelivered)
                chunkedUnits.forEach { u ->
                    assertNotNull(mainClient.getMutable(u.target, skipLocalStore = true, timeoutMs = 2000L))
                }

                // Closed port (ISP TCP block) -> fragmented DHT fallback for 3-frame LPC-10 voice
                libClient.unregisterDirectPeer(deadNodeId)
                val closedPortSock = ServerSocket(0)
                val closedPort = closedPortSock.localPort
                closedPortSock.close()
                libClient.registerDirectPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.secureRandomBytes(20), "127.0.0.1", closedPort))
                val voiceFallbackUnits = List(3) {
                    val kp = Ed25519Engine.generateEphemeralKeyPair()
                    val t = Ed25519Engine.computeTarget(kp.publicKey)
                    signFrame(CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES), t, kp.seed).also { kp.seed.fill(0) }
                }
                val fallbackVoice = dualClient.putFramesForPacketType(voiceFallbackUnits, TransportPacketType.VOICE_NOTE_LPC10)
                assertTrue(fallbackVoice.success)
                assertTrue(fallbackVoice.usedFallback)
                assertTrue(fallbackVoice.usedFragmentedDhtFallback)
                assertEquals(TransportBackend.MAINLINE_BEP44, fallbackVoice.finalBackend)
            } finally {
                try { blackhole.close() } catch (_: Throwable) {}
                blackholeSockets.forEach { try { it.close() } catch (_: Throwable) {} }
                bhThread.join(500)
            }

            // C. Live Mainline DHT outage -> transparent libp2p fallback for HANDSHAKE and SMALL_TEXT
            mainCluster.forEach { it.stop() }
            mainClient.stop()
            val hsFallbackKp = Ed25519Engine.generateEphemeralKeyPair()
            val hsFallbackTarget = Ed25519Engine.computeTarget(hsFallbackKp.publicKey)
            val hsFallback = dualClient.putFramesForPacketType(
                listOf(signFrame(CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES), hsFallbackTarget, hsFallbackKp.seed)),
                TransportPacketType.HANDSHAKE
            )
            assertTrue(hsFallback.success)
            assertTrue(hsFallback.usedFallback)
            assertEquals(TransportBackend.LIBP2P_KADEMLIA, hsFallback.finalBackend)

            val txtFallbackKp = Ed25519Engine.generateEphemeralKeyPair()
            val txtFallbackTarget = Ed25519Engine.computeTarget(txtFallbackKp.publicKey)
            val txtFallback = dualClient.putFramesForPacketType(
                listOf(signFrame(CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES), txtFallbackTarget, txtFallbackKp.seed)),
                TransportPacketType.SMALL_TEXT
            )
            assertTrue(txtFallback.success)
            assertTrue(txtFallback.usedFallback)
            assertEquals(TransportBackend.LIBP2P_KADEMLIA, txtFallback.finalBackend)

            aliceInit.destroySensitiveKeys()
            bobHs.destroySensitiveKeys()
        } finally {
            dualClient.stop()
        }
    }
}
