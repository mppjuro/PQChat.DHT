package org.pqchat.dht.network.transport

import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.research.FirebaseResearchSync
import org.pqchat.dht.research.HistoricalTtlSampler
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.research.RepublishMode
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.research.TtlSampleEvent
import java.io.File
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.ZipFile

/**
 * Tests for empirical comparative research telemetry across Mainline BEP-44 and libp2p Kademlia:
 * - Strict user opt-in gate (zero collection when disabled)
 * - Comparative RTT percentiles, error breakdown, race win-rates, failover/recovery tracking
 * - Multi-horizon TTL decay curve & optimal republish interval computation per network
 * - CSV/ZIP bundle export with zero PII leaks and Firestore schemaVersion == 2 validation
 * - [AppSettingsManager] transport mode default and setter persistence
 */
class DualStackResearchTelemetryTest {

    private class InMemoryMockBackend : DhtClient {
        override val myNodeId: ByteArray = CryptoUtils.secureRandomBytes(20)
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
        val store = ConcurrentHashMap<String, DhtLeafNode.MutableItem>()
        override fun start() {}
        override fun stop() {}
        override fun getActivePeerCount(): Int = 8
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
            val item = store[CryptoUtils.toHex(target)] ?: return null
            if (minSeq >= 0L && item.seq <= minSeq) return null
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
            store[CryptoUtils.toHex(target)] = DhtLeafNode.MutableItem(v, seq, ByteArray(32), ByteArray(64), salt, null, nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
            return true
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
            store[CryptoUtils.toHex(target)] = DhtLeafNode.MutableItem(v, seq, pk, sig, salt, null, nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
            return true
        }

        override suspend fun sendCoverTrafficDummy(): ByteArray? = CryptoUtils.secureRandomBytes(20)
    }

    @Test
    fun `telemetry stays completely inert when anonymous opt-in is disabled`(@TempDir tempDir: Path) {
        val settings = AppSettingsManager()
        assertFalse(settings.isAnonymousStatsEnabled.value)
        val ds = DualStackDhtClient(InMemoryMockBackend(), InMemoryMockBackend())
        val mgr = ResearchTelemetryManager(
            settingsManager = settings,
            dhtClient = ds,
            baseDir = tempDir.toFile()
        )
        try {
            val target = CryptoUtils.secureRandomBytes(20)
            mgr.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.AUTO_FALLBACK,
                    backend = TransportBackend.MAINLINE_BEP44,
                    targetPrefix = CryptoUtils.toHex(target).take(8),
                    rttMs = 45L,
                    success = true
                )
            )
            mgr.recordTransportDeliveryOutcome(
                target = target,
                backend = TransportBackend.LIBP2P_KADEMLIA,
                delivered = true,
                e2eLatencyMs = 120L,
                republishCount = 1
            )
            mgr.recordTransportFailoverRecovery()

            assertEquals(0, mgr.mainlineOpsCount.value)
            assertEquals(0, mgr.libp2pOpsCount.value)
            assertEquals(0, mgr.transportFailoverCount.value)
            assertEquals(0, mgr.eventsCount.value)
            assertEquals(0, mgr.computeTransportComparisonStats().mainlineBep44.totalOps)
            assertEquals(0, mgr.computeTransportComparisonStats().libp2pKademlia.totalOps)
            assertTrue(!mgr.transportComparisonCsvFile.exists() || mgr.transportComparisonCsvFile.readLines().size <= 1)
            assertTrue(!mgr.transportRepublishCalibrationCsvFile.exists() || mgr.transportRepublishCalibrationCsvFile.readLines().size <= 1)
        } finally {
            mgr.stop()
            ds.stop()
        }
    }

    @Test
    fun `comparative metrics TTL decay calibration ZIP export and Firestore schema v2 work accurately`(@TempDir tempDir: Path) = runBlocking {
        val settings = AppSettingsManager()
        settings.setOfflineExperimentEnabled(true)
        settings.setAnonymousStatsEnabled(true)
        assertEquals(TransportMode.DUAL_STACK_RACE, settings.transportMode.value)
        settings.setTransportMode(TransportMode.AUTO_FALLBACK)
        assertEquals(TransportMode.AUTO_FALLBACK, settings.transportMode.value)
        assertEquals(TransportMode.DUAL_STACK_RACE, TransportMode.fromNameOrDefault("UNKNOWN_MODE"))

        val primary = InMemoryMockBackend()
        val secondary = InMemoryMockBackend()
        val dual = DualStackDhtClient(primary, secondary, initialMode = TransportMode.DUAL_STACK_RACE)
        val mgr = ResearchTelemetryManager(
            settingsManager = settings,
            dhtClient = dual,
            baseDir = tempDir.toFile()
        )
        dual.onTransportOperation = { sample -> mgr.recordTransportOperation(sample) }

        try {
            // Feed Mainline BEP-44 samples (mix of successes + timeout/connection failures)
            val targetsMain = List(6) { CryptoUtils.secureRandomBytes(20) }
            targetsMain.forEachIndexed { idx, t ->
                val ok = idx < 4
                mgr.recordTransportOperation(
                    TransportOperationSample(
                        operation = if (idx % 2 == 0) "PUT" else "GET",
                        configuredMode = TransportMode.DUAL_STACK_RACE,
                        backend = TransportBackend.MAINLINE_BEP44,
                        targetPrefix = CryptoUtils.toHex(t).take(8),
                        seqNum = 1L,
                        payloadBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                        rttMs = 80L + idx * 35L,
                        success = ok,
                        wasFallback = false,
                        raceWinner = ok && idx == 0,
                        nodesQueried = 16,
                        nodesResponded = if (ok) 6 else 0,
                        lookupHops = 3,
                        errorCode = if (ok) null else "Timeout waiting for KRPC response"
                    )
                )
            }

            // Feed libp2p Kademlia samples (faster RTT, 1 failover, Circuit Relay v2 used)
            val targetsLib = List(6) { CryptoUtils.secureRandomBytes(20) }
            targetsLib.forEachIndexed { idx, t ->
                val ok = idx < 5
                mgr.recordTransportOperation(
                    TransportOperationSample(
                        operation = if (idx % 2 == 0) "PUT" else "GET",
                        configuredMode = TransportMode.DUAL_STACK_RACE,
                        backend = TransportBackend.LIBP2P_KADEMLIA,
                        targetPrefix = CryptoUtils.toHex(t).take(8),
                        seqNum = 1L,
                        payloadBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                        rttMs = 25L + idx * 12L,
                        success = ok,
                        wasFallback = idx == 4,
                        raceWinner = ok && idx < 3,
                        nodesQueried = 8,
                        nodesResponded = if (ok) 7 else 0,
                        lookupHops = 2,
                        autoNatStatus = AutoNatStatus.RELAYED,
                        usedCircuitRelay = idx % 2 == 0,
                        errorCode = if (ok) null else "Tor SOCKS5 connection reset"
                    )
                )
            }

            // Delivery outcomes + failover recovery
            mgr.recordTransportDeliveryOutcome(targetsMain[0], TransportBackend.MAINLINE_BEP44, delivered = true, e2eLatencyMs = 450L, republishCount = 2)
            mgr.recordTransportDeliveryOutcome(targetsMain[5], TransportBackend.MAINLINE_BEP44, delivered = false, e2eLatencyMs = 0L, republishCount = 0, confirmedLifespanMinutes = 120.0)
            mgr.recordTransportDeliveryOutcome(targetsLib[0], TransportBackend.LIBP2P_KADEMLIA, delivered = true, e2eLatencyMs = 140L, republishCount = 1)
            mgr.recordTransportFailoverRecovery()

            // Multi-horizon TTL decay curves to calibrate optimal republish per network
            // Mainline P25 lifespan ~ 240 min -> optimal = 0.75 * 240 = 180 min
            listOf(240.0, 300.0, 420.0, 500.0).forEach { lifeMin ->
                mgr.recordTtlSample(
                    TtlSampleEvent(
                        sessionId = mgr.sessionId,
                        targetPrefix = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(20)).take(8),
                        initialPutEpochMs = 1000L,
                        elapsedMinutes = lifeMin,
                        elapsedHours = lifeMin / 60.0,
                        republishActive = false,
                        isAlive = false,
                        nodesQueried = 8,
                        nodesResponded = 0,
                        confirmedLifespanMinutes = lifeMin,
                        republishMode = RepublishMode.NO_REPUBLISH,
                        transportBackend = "MAINLINE_BEP44"
                    )
                )
            }
            // libp2p P25 lifespan ~ 480 min -> optimal = 0.75 * 480 = 360 min
            listOf(480.0, 600.0, 720.0, 800.0).forEach { lifeMin ->
                mgr.recordTtlSample(
                    TtlSampleEvent(
                        sessionId = mgr.sessionId,
                        targetPrefix = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(20)).take(8),
                        initialPutEpochMs = 1000L,
                        elapsedMinutes = lifeMin,
                        elapsedHours = lifeMin / 60.0,
                        republishActive = false,
                        isAlive = false,
                        nodesQueried = 8,
                        nodesResponded = 0,
                        confirmedLifespanMinutes = lifeMin,
                        republishMode = RepublishMode.NO_REPUBLISH,
                        transportBackend = "LIBP2P_KADEMLIA"
                    )
                )
            }

            // Paired Dual-Stack calibration probe injection via HistoricalTtlSampler
            val sampler = HistoricalTtlSampler(dhtClient = dual, onSampleRecorded = { mgr.recordTtlSample(it) })
            assertTrue(sampler.injectCalibrationProbePair())
            val probed = sampler.executeSamplingPass(currentTimeMs = System.currentTimeMillis() + 60_000L, sessionId = mgr.sessionId)
            assertEquals(4, probed) // 2 probes on Mainline + 2 probes on libp2p

            val summary = mgr.computeTransportComparisonStats()
            assertEquals("DUAL_STACK_RACE", summary.configuredMode)
            assertEquals(6, summary.mainlineBep44.totalOps)
            assertEquals(6, summary.libp2pKademlia.totalOps)
            assertTrue(summary.libp2pKademlia.successRatePercent > summary.mainlineBep44.successRatePercent)
            assertTrue(summary.mainlineBep44.errorBreakdown.containsKey("TIMEOUT"))
            assertTrue(summary.libp2pKademlia.errorBreakdown.isNotEmpty())
            assertTrue(summary.libp2pKademlia.circuitRelayUsageCount >= 3)
            assertTrue(summary.totalFailoversToLibp2p >= 1)
            assertTrue(summary.totalFailoverRecoveries >= 1)
            assertTrue(summary.latencyDeltaP50Ms > 0L)
            assertTrue(summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes in 150.0..200.0)
            assertTrue(summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes in 330.0..390.0)
            assertTrue(summary.libp2pKademlia.recommendedOptimalRepublishIntervalMinutes > summary.mainlineBep44.recommendedOptimalRepublishIntervalMinutes)

            // Record an E2E packet + ACK for ZIP completeness and verify CSV + ZIP + Firestore schema
            val rawSecret = CryptoUtils.secureRandomBytes(20)
            mgr.recordPacketEvent(PacketRole.FIRST_SEND, rawSecret, rttMs = 42L, success = true)
            mgr.recordDeliveryAck(rawSecret)

            val zipFile = mgr.buildCompressedResearchBundle()
            assertTrue(zipFile.exists() && zipFile.length() > 0L)
            val fullTargetHex = CryptoUtils.toHex(rawSecret)
            ZipFile(zipFile).use { zip ->
                val names = zip.entries().toList().map { it.name }.toSet()
                assertTrue(names.contains("research_transport_comparison.csv"))
                assertTrue(names.contains("research_transport_republish_calibration.csv"))
                for (name in names) {
                    val text = zip.getInputStream(zip.getEntry(name)).bufferedReader().readText()
                    assertFalse(text.contains(fullTargetHex), "Entry $name leaked full 40-char target hex")
                }
            }

            // Firestore aggregate-only payload schemaVersion == 2 compliance
            val payloads = mgr.computeChunkedSessionPayloads()
            assertEquals(1, payloads.size)
            val firstDevice = payloads.first().first
            val firstMetrics = payloads.first().second
            assertTrue(firstMetrics.containsKey("transportComparisonStats"))
            assertEquals("AGGREGATE_ONLY", firstMetrics["bundleZipStatus"])
            assertEquals("", firstMetrics["bundleZipBase64"])
            val doc = mapOf(
                "sessionId" to (firstDevice["sessionId"] as String),
                "timestamp" to FirebaseResearchSync.coarseHourBucketMs(System.currentTimeMillis()),
                "deviceInfo" to firstDevice,
                "metrics" to firstMetrics,
                "schemaVersion" to 2
            )
            val (valid, err) = FirebaseResearchSync.validatePayloadWithReason(doc)
            assertTrue(valid, "Firestore payload validation failed: $err")
            val (privacyOk, privacyErr) = FirebaseResearchSync.validateRemoteAggregatePrivacy(doc)
            assertTrue(privacyOk, "Remote privacy validation failed: $privacyErr")
        } finally {
            mgr.stop()
            dual.stop()
        }
    }
}
