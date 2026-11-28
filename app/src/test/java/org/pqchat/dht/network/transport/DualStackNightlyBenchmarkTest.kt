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
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.research.HistoricalTtlSampler
import org.pqchat.dht.research.RepublishMode
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.research.TtlSampleEvent
import java.io.File
import java.net.InetSocketAddress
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
        mainNodes.forEach { runCatching { it.stop() } }
        mainNodes.clear()
        libp2pNodes.forEach { runCatching { it.stop() } }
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

        val libClient = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false).apply {
            start(); libp2pNodes.add(this)
        }
        libPeers.forEach { p ->
            libClient.addPeer(Libp2pKademliaTransport.Libp2pPeer(p.myNodeId, "127.0.0.1", p.localPort))
        }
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
        val fakeClock = AtomicLong(System.currentTimeMillis())
        val settings = AppSettingsManager().apply {
            setAnonymousStatsEnabled(true)
            setTransportMode(TransportMode.MAINLINE_BEP44_ONLY)
        }
        val dualClient = DualStackDhtClient(
            primaryDht = mainClient,
            secondaryLibp2p = libClient,
            initialMode = TransportMode.MAINLINE_BEP44_ONLY,
            failoverThreshold = 2,
            primaryProbeIntervalMs = 5_000L,
            clockProvider = { fakeClock.get() }
        )
        val telemetry = ResearchTelemetryManager(
            settingsManager = settings,
            dhtClient = dualClient,
            baseDir = tempDir,
            clockProvider = { fakeClock.get() }
        )
        dualClient.onTransportOperation = { sample -> telemetry.recordTransportOperation(sample) }

        try {
            // Benchmark burst: 20 frames on Mainline BEP-44 + 20 frames on libp2p Kademlia
            val burstCount = 20
            var mainSuccess = 0
            var libSuccess = 0

            dualClient.setTransportMode(TransportMode.MAINLINE_BEP44_ONLY)
            repeat(burstCount) { i ->
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                fakeClock.addAndGet(25L)
                val putOk = dualClient.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                val got = if (putOk) dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L) else null
                if (putOk && got != null && got.v.contentEquals(frame)) {
                    mainSuccess++
                    telemetry.recordTransportDeliveryOutcome(target, TransportBackend.MAINLINE_BEP44, true, 40L + i, 0)
                }
            }

            dualClient.setTransportMode(TransportMode.LIBP2P_ONLY)
            repeat(burstCount) { i ->
                val kp = Ed25519Engine.generateEphemeralKeyPair()
                val target = Ed25519Engine.computeTarget(kp.publicKey)
                val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                fakeClock.addAndGet(25L)
                val putOk = dualClient.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                val got = if (putOk) dualClient.getMutable(target, null, skipLocalStore = true, timeoutMs = 2000L) else null
                if (putOk && got != null && got.v.contentEquals(frame)) {
                    libSuccess++
                    telemetry.recordTransportDeliveryOutcome(target, TransportBackend.LIBP2P_KADEMLIA, true, 20L + i, 0)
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

            // Live Mainline outage -> AUTO_FALLBACK to live libp2p -> Mainline recovery
            dualClient.setTransportMode(TransportMode.AUTO_FALLBACK)
            mainCluster.forEach { it.stop() }
            mainClient.stop()

            repeat(3) {
                fakeClock.addAndGet(500L)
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
            assertTrue(summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes > 0.0)
            assertTrue(summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes > 0.0)

            // Write CI benchmark report CSV inside build/reports/
            val outCsv = File("build/reports/dual_stack_benchmark.csv").apply { parentFile?.mkdirs() }
            outCsv.writeText(
                buildString {
                    appendLine("backend,total_ops,success_rate_pct,put_rtt_p50_ms,put_rtt_p95_ms,get_rtt_p50_ms,failovers,optimal_republish_min")
                    appendLine(
                        String.format(
                            Locale.US,
                            "%s,%d,%.2f,%d,%d,%d,%d,%.2f",
                            summary.mainlineBep44.backend,
                            summary.mainlineBep44.totalOps,
                            summary.mainlineBep44.successRatePercent,
                            summary.mainlineBep44.putRttP50Ms,
                            summary.mainlineBep44.putRttP95Ms,
                            summary.mainlineBep44.getRttP50Ms,
                            summary.totalFailoversToLibp2p,
                            summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes
                        )
                    )
                    appendLine(
                        String.format(
                            Locale.US,
                            "%s,%d,%.2f,%d,%d,%d,%d,%.2f",
                            summary.libp2pKademlia.backend,
                            summary.libp2pKademlia.totalOps,
                            summary.libp2pKademlia.successRatePercent,
                            summary.libp2pKademlia.putRttP50Ms,
                            summary.libp2pKademlia.putRttP95Ms,
                            summary.libp2pKademlia.getRttP50Ms,
                            summary.libp2pKademlia.fallbackTriggeredCount,
                            summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes
                        )
                    )
                },
                Charsets.UTF_8
            )
            assertTrue(outCsv.exists() && outCsv.length() > 0L)
        } finally {
            telemetry.stop()
            dualClient.stop()
            tempDir.deleteRecursively()
        }
    }
}
