package org.pqchat.dht.research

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
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import java.io.File
import java.net.InetSocketAddress
import java.security.Security
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Nightly slow integration test (`@Tag("slow")`) that drives real protocol components
 * ([PoissonTrafficGenerator], [OutboundPoissonQueue], [RatchetChain], [DhtLeafNode] local cluster,
 * group fan-out, and cryptographic verification rejections) to export genuine JVM-measurable
 * research telemetry CSVs under `build/reports/ci_research_telemetry/research_telemetry/`.
 */
@Tag("slow")
class CiResearchTelemetryExportTest {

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
    private val nodes = mutableListOf<DhtLeafNode>()

    @BeforeEach
    fun setUp() {
        Assumptions.assumeTrue(
            System.getProperty("runSlowTests") == "true" ||
                System.getenv("RUN_SLOW_TESTS") == "true",
            "Skipping @Tag(\"slow\") CiResearchTelemetryExportTest in fast unit test runs"
        )
        savedLocalTestbed = DhtLeafNode.isLocalTestbedMode
        savedLoopbackMode = DhtLeafNode.isTestLoopbackMode
        savedBootstrap = DhtLeafNode.customBootstrapEndpoints
        DhtLeafNode.isLocalTestbedMode = true
        DhtLeafNode.isTestLoopbackMode = false
    }

    @AfterEach
    fun tearDown() {
        nodes.forEach { try { it.stop() } catch (_: Throwable) {} }
        nodes.clear()
        DhtLeafNode.isLocalTestbedMode = savedLocalTestbed
        DhtLeafNode.isTestLoopbackMode = savedLoopbackMode
        DhtLeafNode.customBootstrapEndpoints = savedBootstrap
    }

    @Test
    @Timeout(value = 180, unit = TimeUnit.SECONDS)
    fun `exports genuine Poisson traffic group fanout convergence and adversarial telemetry CSVs`() = runBlocking {
        val outRoot = File("build/reports/ci_research_telemetry")
        if (outRoot.exists()) outRoot.deleteRecursively()
        outRoot.mkdirs()

        // Spin up a 3-node local Mainline BEP-44 cluster + 1 client leaf node
        val clusterPairs = List(3) {
            val n = DhtLeafNode(port = 0, autoBootstrap = false)
            val s = n.initSocket()
            n.start()
            nodes.add(n)
            n to s.localPort
        }
        val cluster = clusterPairs.map { it.first }
        val ports = clusterPairs.map { it.second }
        DhtLeafNode.customBootstrapEndpoints = ports.map { "127.0.0.1" to it }
        for (i in cluster.indices) {
            for (j in cluster.indices) {
                if (i != j) {
                    cluster[i].addPeer(cluster[j].myNodeId, InetSocketAddress("127.0.0.1", ports[j]))
                }
            }
        }
        val client = DhtLeafNode(port = 0, autoBootstrap = false).apply {
            initSocket()
            start()
            nodes.add(this)
        }
        cluster.forEachIndexed { idx, n ->
            client.addPeer(n.myNodeId, InetSocketAddress("127.0.0.1", ports[idx]))
        }

        val simClockMs = AtomicLong(1_760_000_000_000L)
        val settings = AppSettingsManager().apply {
            setLocalResearchEnabled(true)
            setOfflineExperimentEnabled(true)
        }
        val telemetry = ResearchTelemetryManager(
            settingsManager = settings,
            dhtClient = client,
            baseDir = outRoot,
            clockProvider = { simClockMs.get() }
        )

        val queue = OutboundPoissonQueue()
        val poissonLambda = 1.0 / 30.0
        val generator = PoissonTrafficGenerator(
            dhtLeafNode = client,
            lambda = poissonLambda,
            outboundPoissonQueue = queue,
            isCrowdsourcedRepublishEnabled = false,
            researchTelemetryProvider = { telemetry },
            clock = { simClockMs.get() }
        )

        try {
            // 1. Real Poisson Traffic Shaping & Entropy over 90 ticks
            var chainKey = CryptoUtils.secureRandomBytes(RatchetChain.CHAIN_KEY_SIZE)
            try {
                for (tick in 0 until 90) {
                    val delayMs = generator.computeNextIntervalMs(poissonLambda)
                    simClockMs.addAndGet(delayMs)

                    // Periodically enqueue real WFQ frames derived from RatchetChain (every 3rd tick)
                    if (tick % 3 == 0) {
                        val slot = RatchetChain.deriveSlot(chainKey, tick)
                        val pt = BinaryFrameCodec.encodeTextMessage(
                            seqNum = tick + 1,
                            ackNum = tick,
                            timestampUTC = simClockMs.get(),
                            text = "ci-telemetry-$tick"
                        )
                        val frame = BinaryFrameCodec.packAeadFrame(slot.msgKey, pt, slot.target, "A_TO_B")
                        val pClass = when ((tick / 3) % 3) {
                            0 -> PacketClass.DIRECT_MESSAGE
                            1 -> PacketClass.GROUP_MESSAGE
                            else -> PacketClass.IMAGE_CHUNK
                        }
                        queue.enqueue(
                            OutboundPoissonFrame(
                                target = slot.target,
                                payload = frame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                salt = null,
                                sk = slot.edPrivateKeySeed.copyOf(),
                                skipLocalStore = true,
                                seqNum = tick + 1,
                                packetClass = pClass
                            )
                        )
                        val oldChain = chainKey
                        chainKey = slot.nextChainKey.copyOf()
                        oldChain.fill(0)
                        slot.msgKey.fill(0)
                        slot.edPrivateKeySeed.fill(0)
                    }

                    val opStartNs = System.nanoTime()
                    val event = generator.processCoverTrafficTick(delayMs)
                    val opElapsedMs = ((System.nanoTime() - opStartNs) / 1_000_000L).coerceAtLeast(1L)

                    val role = when {
                        event.isFirstSend -> PacketRole.FIRST_SEND
                        event.isAck -> PacketRole.COVER_ACK_SENT
                        event.isBlindRepublish -> PacketRole.CROWD_REPUBLISH
                        else -> PacketRole.COVER_DUMMY_SENT
                    }
                    telemetry.recordTrafficInterval(
                        role = role,
                        scheduledDelayMs = delayMs,
                        actualDelayMs = delayMs,
                        wakeUpJitterMs = 0L,
                        poissonLambda = poissonLambda,
                        pollingState = "FOREGROUND_CHAT",
                        isScreenOn = true
                    )

                    val targetBytes = try {
                        event.targetHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                    } catch (_: Exception) {
                        ByteArray(20)
                    }
                    telemetry.recordDhtConvergence(
                        operation = "PUT",
                        target = targetBytes,
                        rttMs = opElapsedMs,
                        nodesQueried = client.lastNodesQueried.coerceAtLeast(1),
                        nodesResponded = client.lastNodesResponded,
                        timeouts = 0,
                        subnets24 = listOf("127.0.0")
                    )

                    if (tick % 6 == 0 && event.targetHex.length == 40) {
                        val getStartNs = System.nanoTime()
                        client.getMutable(targetBytes, skipLocalStore = true, timeoutMs = 1_500L)
                        val getElapsedMs = ((System.nanoTime() - getStartNs) / 1_000_000L).coerceAtLeast(1L)
                        telemetry.recordDhtConvergence(
                            operation = "GET",
                            target = targetBytes,
                            rttMs = getElapsedMs,
                            nodesQueried = client.lastNodesQueried.coerceAtLeast(1),
                            nodesResponded = client.lastNodesResponded,
                            timeouts = 0,
                            subnets24 = listOf("127.0.0")
                        )
                    }
                }
            } finally {
                chainKey.fill(0)
            }

            // 2. Group Fan-Out & Key Rotation Telemetry across M in [3, 5, 8]
            for (groupSizeM in listOf(3, 5, 8)) {
                val groupId = CryptoUtils.secureRandomBytes(16)
                repeat(2) { iter ->
                    val fanOutStartNs = System.nanoTime()
                    val perRecipientMs = mutableListOf<Long>()
                    val targets = mutableListOf<ByteArray>()
                    for (m in 0 until groupSizeM) {
                        val kp = Ed25519Engine.generateEphemeralKeyPair()
                        val target = Ed25519Engine.computeTarget(kp.publicKey)
                        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                        val t0 = System.nanoTime()
                        val ok = client.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                        kp.seed.fill(0)
                        assertTrue(ok, "Group fan-out putMutable must succeed on local cluster (M=$groupSizeM)")
                        perRecipientMs.add(((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L))
                        targets.add(target)
                    }
                    // Interleave 2 dummy cover packets in the same fan-out window
                    repeat(2) {
                        val kp = Ed25519Engine.generateEphemeralKeyPair()
                        val target = Ed25519Engine.computeTarget(kp.publicKey)
                        val noise = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                        client.putMutable(target, noise, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
                        kp.seed.fill(0)
                    }
                    val totalMs = ((System.nanoTime() - fanOutStartNs) / 1_000_000L).coerceAtLeast(1L)
                    val skewMs = (perRecipientMs.max() - perRecipientMs.min()).coerceAtLeast(0L)
                    simClockMs.addAndGet(totalMs)
                    telemetry.recordGroupMessageDelivery(
                        groupId = groupId,
                        groupSizeM = groupSizeM,
                        latencyMs = totalMs,
                        fanOutSkewMs = skewMs,
                        epoch = (iter + 1).toLong(),
                        uniqueTargetCount = targets.map { CryptoUtils.toHex(it) }.distinct().size,
                        interleavedCoverCount = 2
                    )

                    // Real group epoch key rotation timing (HKDF-SHA512 per member)
                    val rotStartNs = System.nanoTime()
                    var root = CryptoUtils.secureRandomBytes(32)
                    for (m in 0 until groupSizeM) {
                        val next = HkdfSha512.expand(root, "group-rot-$iter-$m".toByteArray(), 64)
                        root.fill(0)
                        root = next.copyOfRange(0, 32)
                        next.fill(0)
                    }
                    root.fill(0)
                    val rotMs = ((System.nanoTime() - rotStartNs) / 1_000_000L).coerceAtLeast(1L)
                    telemetry.recordKeyRotationConvergence(
                        groupId = groupId,
                        groupSizeM = groupSizeM,
                        convergenceMs = rotMs,
                        epoch = (iter + 2).toLong()
                    )
                    telemetry.recordGroupKeyRotationDuration(rotMs)
                }
            }

            // 3. Genuine Cryptographic & Protocol Anomaly Rejections
            val testKey = CryptoUtils.secureRandomBytes(32)
            val advKp = Ed25519Engine.generateEphemeralKeyPair()
            val advTarget = Ed25519Engine.computeTarget(advKp.publicKey)
            try {
                val pt = BinaryFrameCodec.encodeTextMessage(1, 0, simClockMs.get(), "integrity-check")
                val validFrame = BinaryFrameCodec.packAeadFrame(testKey, pt, advTarget, "A_TO_B")

                // a) BAD_AEAD_TAG: tamper payload byte and verify AES-256-GCM rejects it
                val tamperedFrame = validFrame.copyOf()
                tamperedFrame[tamperedFrame.size - 1] = (tamperedFrame[tamperedFrame.size - 1].toInt() xor 0xFF).toByte()
                val aad = BinaryFrameCodec.buildAad(advTarget, "A_TO_B")
                assertThrows(Exception::class.java) {
                    BinaryFrameCodec.unpackAeadFrame(testKey, tamperedFrame, aad)
                }
                telemetry.recordAdversarialEvent(
                    anomalyType = "BAD_AEAD_TAG",
                    target = advTarget,
                    details = "AES-256-GCM rejected tampered 900B ciphertext",
                    mitigated = true
                )

                // b) BAD_ED25519_SIG: forge signature byte and verify Ed25519 rejects it
                val validSig = Ed25519Engine.sign(advKp.seed, validFrame)
                val badSig = validSig.copyOf()
                badSig[0] = (badSig[0].toInt() xor 0x01).toByte()
                assertFalse(Ed25519Engine.verify(advKp.publicKey, validFrame, badSig))
                telemetry.recordAdversarialEvent(
                    anomalyType = "BAD_ED25519_SIG",
                    target = advTarget,
                    details = "Ed25519 rejected forged signature",
                    mitigated = true
                )

                // c) BITMAP_DUPLICATE: sliding-window bitmap rejects replay of sequence #42
                val bitmap = SlidingWindowBitmap()
                assertTrue(bitmap.markReceived(42))
                assertFalse(bitmap.markReceived(42))
                telemetry.recordAdversarialEvent(
                    anomalyType = "BITMAP_DUPLICATE",
                    target = advTarget,
                    details = "SlidingWindowBitmap rejected duplicate seq=42",
                    mitigated = true
                )
            } finally {
                testKey.fill(0)
                advKp.seed.fill(0)
            }

            // Verify all expected telemetry CSVs exist and contain real rows
            val expectedCsvs = listOf(
                telemetry.packetEventsCsvFile,
                telemetry.trafficIntervalsCsvFile,
                telemetry.groupEventsCsvFile,
                telemetry.kademliaConvergenceCsvFile,
                telemetry.adversarialEventsCsvFile
            )
            for (csvFile in expectedCsvs) {
                assertTrue(csvFile.exists(), "Expected telemetry CSV missing: ${csvFile.absolutePath}")
                val lines = csvFile.readLines(Charsets.UTF_8).filter { it.isNotBlank() }
                assertTrue(lines.size >= 2, "Expected data rows in ${csvFile.name}, found ${lines.size} lines")
            }
        } finally {
            generator.close()
            telemetry.stop()
        }
    }
}
