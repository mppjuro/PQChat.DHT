package org.pqchat.dht.research

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

class ResearchConsentAndPrivacyExportTest {

    private lateinit var tempDir: File
    private lateinit var settingsManager: AppSettingsManager

    private class SpyDhtClient : DhtClient {
        override val myNodeId: ByteArray = ByteArray(20) { 7 }
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
        val getCalls = AtomicInteger(0)
        val putCalls = AtomicInteger(0)
        val dummyCalls = AtomicInteger(0)

        override fun start() {}
        override fun stop() {}
        override fun getActivePeerCount(): Int = 8
        override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> = emptyList()
        override fun preWarmTargetAsync(target: ByteArray): kotlinx.coroutines.Job = kotlinx.coroutines.Job()

        override suspend fun getMutable(
            target: ByteArray,
            salt: ByteArray?,
            skipLocalStore: Boolean,
            timeoutMs: Long,
            probeAllReplicas: Boolean,
            minSeq: Long
        ): DhtLeafNode.MutableItem? {
            getCalls.incrementAndGet()
            return null
        }

        override suspend fun putMutable(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            sk: ByteArray,
            skipLocalStore: Boolean
        ): Boolean {
            putCalls.incrementAndGet()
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
            putCalls.incrementAndGet()
            return true
        }

        override suspend fun sendCoverTrafficDummy(): ByteArray? {
            dummyCalls.incrementAndGet()
            return ByteArray(20)
        }
    }

    private class SpyResearchSync : ResearchSync {
        override val syncStatus: StateFlow<String> = MutableStateFlow("idle")
        val authCalls = AtomicInteger(0)
        val syncCalls = AtomicInteger(0)

        override suspend fun ensureAuthenticated(): Boolean {
            authCalls.incrementAndGet()
            return true
        }

        override fun isConfigured(): Boolean = true
        override fun isSafeToSync(isProfilingActive: Boolean): Boolean = true

        override suspend fun syncResearchSessionChunks(
            sessionId: String,
            payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
            isManual: Boolean,
            isConsentStillValid: () -> Boolean
        ): Boolean {
            syncCalls.incrementAndGet()
            return isConsentStillValid()
        }

        override fun stop() {}
    }

    @Before
    fun setUp() {
        tempDir = File(System.getProperty("java.io.tmpdir"), "pqchat_consent_test_${System.nanoTime()}")
        tempDir.mkdirs()
        settingsManager = AppSettingsManager()
    }

    @Test
    fun `all three research consents are disabled by default and generate zero research traffic`(): Unit = runBlocking {
        assertFalse(settingsManager.localResearchEnabled.value)
        assertFalse(settingsManager.activeProbesEnabled.value)
        assertFalse(settingsManager.isAnonymousStatsEnabled.value)

        val spyDht = SpyDhtClient()
        val spySync = SpyResearchSync()
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = spyDht,
            firebaseSync = spySync,
            baseDir = tempDir
        )
        try {
            manager.recordPacketEvent(PacketRole.FIRST_SEND, ByteArray(20) { 1 }, rttMs = 120L)
            manager.recordTrafficInterval(PacketRole.FIRST_SEND, 500L, 520L, 20L, 0.01)
            manager.recordOfflineDuration(45 * 60 * 1000L)
            val synced = manager.forceFirebaseSync()

            assertFalse(synced)
            assertEquals(0, manager.eventsCount.value)
            assertEquals(0, spyDht.getCalls.get())
            assertEquals(0, spyDht.putCalls.get())
            assertEquals(0, spyDht.dummyCalls.get())
            assertEquals(0, spySync.authCalls.get())
            assertEquals(0, spySync.syncCalls.get())
            assertFalse(File(tempDir, "local_research").exists())
            assertTrue(
                !manager.packetEventsCsvFile.exists() || manager.packetEventsCsvFile.readLines().size <= 1
            )
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `local passive consent records metrics without starting active DHT probes`() {
        val spyDht = SpyDhtClient()
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = spyDht,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            settingsManager.setLocalResearchEnabled(true)
            assertTrue(manager.isLocalMeasurementEnabled)
            assertFalse(manager.isActiveProbesEnabled)
            assertFalse(manager.isRemoteUploadEnabled)

            manager.recordPacketEvent(PacketRole.FIRST_SEND, ByteArray(20) { 9 }, rttMs = 85L)
            assertEquals(0, spyDht.getCalls.get())
            assertEquals(0, spyDht.putCalls.get())
            assertEquals(0, manager.ttlSampler?.trackedCount() ?: 0)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `bounded local retention purges expired raw traces while keeping fresh ones`() {
        var fakeClockMs = 1_700_000_000_000L
        settingsManager.setLocalTraceRetentionMs(2L * 60L * 60L * 1000L) // 2 hours
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir,
            clockProvider = { fakeClockMs }
        )
        try {
            val rawDir = File(tempDir, "research_telemetry").apply { mkdirs() }
            val oldFile = File(rawDir, "research_packet_events.csv").apply {
                writeText("header\nrow\n")
                setLastModified(fakeClockMs - 3L * 60L * 60L * 1000L) // 3h old -> expired
            }
            val freshFile = File(rawDir, "research_ttl_samples.csv").apply {
                writeText("header\nrow\n")
                setLastModified(fakeClockMs - 30L * 60L * 1000L) // 30m old -> retained
            }

            val purged = manager.purgeExpiredLocalTraces(fakeClockMs)
            assertEquals(1, purged)
            assertFalse(oldFile.exists())
            assertTrue(freshFile.exists())
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `privacy preserving export contains histograms outcomes costs offline buckets and zero linkable prefixes or exact times`() {
        settingsManager.setLocalResearchEnabled(true)
        settingsManager.setAnonymousStatsEnabled(true)
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            manager.recordPacketEvent(PacketRole.FIRST_SEND, ByteArray(20) { 0xAB.toByte() }, rttMs = 75L)
            manager.recordPacketEvent(PacketRole.PACKET_RECEIVED, ByteArray(20) { 0xAB.toByte() }, rttMs = 180L)
            manager.recordOfflineDuration(10L * 60L * 1000L) // 5m_30m bucket
            manager.recordOfflineDuration(4L * 60L * 60L * 1000L) // 2h_6h bucket

            val preview = manager.previewPrivacyPreservingExport()
            val json = preview.jsonPreview

            assertTrue(preview.payloadBytes > 0)
            assertTrue(json.contains("\"latencyHistograms\""))
            assertTrue(json.contains("\"deliveryOutcomes\""))
            assertTrue(json.contains("\"resourceCosts\""))
            assertTrue(json.contains("\"offlineDurationBuckets\""))
            assertTrue(json.contains("\"5m_30m\": 1"))
            assertTrue(json.contains("\"2h_6h\": 1"))

            // Strictly no cross-device target/group prefixes and no exact wall-clock timestamps
            for (forbidden in PrivacyPreservingResearchExport.FORBIDDEN_EXPORT_FIELDS) {
                assertFalse("Export must not contain $forbidden", json.contains("\"$forbidden\""))
            }
            assertFalse(json.contains("abababab", ignoreCase = true))

            // Local export works completely offline with zero Google services
            val exportedFile = manager.exportLocalPrivacyPreservingReport(File(tempDir, "local_exports"))
            assertTrue(exportedFile.exists())
            assertEquals(json, exportedFile.readText(Charsets.UTF_8))
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `revoking consent mid-upload immediately aborts remaining chunks`(): Unit = runBlocking {
        settingsManager.setAnonymousStatsEnabled(true)
        val writtenChunks = AtomicInteger(0)
        val sync = FirebaseResearchSync(
            context = null,
            customAuthChecker = { true },
            customDocumentWriter = { _, _ ->
                val count = writtenChunks.incrementAndGet()
                // Simulate user revoking upload consent immediately after chunk 1 completes
                if (count == 1) {
                    settingsManager.setAnonymousStatsEnabled(false)
                }
                true
            },
            wifiChecker = { true }
        )

        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            firebaseSync = sync,
            baseDir = tempDir
        )
        val (deviceInfo, baseMetrics) = manager.computeSessionPayload()
        val chunk1 = deviceInfo to (baseMetrics + mapOf("bundleChunkIndex" to 1, "bundleTotalChunks" to 3))
        val chunk2 = deviceInfo to (baseMetrics + mapOf("bundleChunkIndex" to 2, "bundleTotalChunks" to 3))
        val chunk3 = deviceInfo to (baseMetrics + mapOf("bundleChunkIndex" to 3, "bundleTotalChunks" to 3))
        manager.stop()

        val ok = sync.syncResearchSessionChunks(
            sessionId = "sess_revoke_test",
            payloads = listOf(chunk1, chunk2, chunk3),
            isManual = true,
            isConsentStillValid = { settingsManager.isAnonymousStatsEnabled.value }
        )

        assertFalse("Upload must abort when consent is revoked mid-transfer", ok)
        assertEquals("Only chunk 1 should have been written before abort", 1, writtenChunks.get())
        assertTrue(sync.syncStatus.value.contains("cancelled", ignoreCase = true))
        sync.stop()
    }

    @Test
    fun `firebase is optional receiver and local export works without Google services`() {
        val sync = OptionalResearchSyncFactory.create(context = null, enableFirebaseReceiver = false)
        assertTrue(sync is NoOpResearchSync)
        assertFalse(sync.isConfigured())

        val manager = ResearchTelemetryManager(
            context = null,
            settingsManager = settingsManager,
            firebaseSync = sync,
            baseDir = tempDir
        )
        try {
            settingsManager.setLocalResearchEnabled(true)
            manager.recordPacketEvent(PacketRole.FIRST_SEND, ByteArray(20) { 3 }, rttMs = 45L)
            val file = manager.exportLocalPrivacyPreservingReport(File(tempDir, "no_google_export"))
            assertTrue(file.exists())
            assertTrue(file.length() > 0L)
        } finally {
            manager.stop()
        }
    }
}
