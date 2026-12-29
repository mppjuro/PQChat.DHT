package org.pqchat.dht.research

import android.app.Application
import android.content.Context
import com.google.firebase.FirebaseApp
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.network.transport.AutoNatStatus
import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportOperationSample
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Comprehensive Robolectric regression suite for Prompt 5:
 * - All 16 (2^4) combinations of the 4 independent research consents
 * - Strict offline-to-remote isolation (prior offline experiments never leak into later Firebase uploads)
 * - Aggregate-only remote export privacy contract (no raw CSVs, target/group prefixes, or exact timestamps)
 * - Mid-session consent revocation, session rotation, and consent-epoch cancellation
 * - Process restart persistence across fresh [AppSettingsManager] / [ResearchTelemetryManager] instances
 * - Lazy optional Firebase SDK non-initialization before remote upload consent
 * - Real Android `getExternalFilesDir` vs `filesDir` / `exports` / `cacheDir` / `noBackupFilesDir` retention cleanup
 * - Manual `purgeAllResearchData()` cleanup
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class ResearchConsentIsolationAndRetentionTest {

    private lateinit var appContext: Context
    private lateinit var tempDir: File

    private class RecordingDhtClient : DhtClient {
        override val myNodeId: ByteArray = ByteArray(20) { 0x22 }
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 8, nodesResponded = 8, lookupHops = 2)
        val getCalls = AtomicInteger(0)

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
        ): Boolean = true

        override suspend fun putMutablePreSigned(
            target: ByteArray,
            v: ByteArray,
            seq: Long,
            salt: ByteArray?,
            pk: ByteArray,
            sig: ByteArray,
            skipLocalStore: Boolean
        ): Boolean = true

        override suspend fun sendCoverTrafficDummy(): ByteArray? = CryptoUtils.secureRandomBytes(20)
    }

    private class CapturingResearchSync(
        private val onSync: suspend (
            sessionId: String,
            payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
            isConsentStillValid: () -> Boolean
        ) -> Boolean = { _, _, valid -> valid() }
    ) : ResearchSync {
        override val syncStatus: StateFlow<String> = MutableStateFlow("ready")
        val authCalls = AtomicInteger(0)
        val syncCalls = AtomicInteger(0)
        val capturedPayloads = mutableListOf<Pair<String, List<Pair<Map<String, Any>, Map<String, Any>>>>>()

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
            synchronized(capturedPayloads) {
                capturedPayloads.add(sessionId to payloads)
            }
            return onSync(sessionId, payloads, isConsentStillValid)
        }

        override fun stop() {}
    }

    @Before
    fun setUp() {
        appContext = RuntimeEnvironment.getApplication()
        appContext.getSharedPreferences("pqchat_settings", Context.MODE_PRIVATE).edit().clear().commit()
        appContext.getSharedPreferences(FirebaseResearchSync.PREFS_NAME, Context.MODE_PRIVATE).edit().clear().commit()
        tempDir = File(System.getProperty("java.io.tmpdir") ?: ".", "pqchat_iso_${System.nanoTime()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        appContext.getSharedPreferences("pqchat_settings", Context.MODE_PRIVATE).edit().clear().commit()
        appContext.getSharedPreferences(FirebaseResearchSync.PREFS_NAME, Context.MODE_PRIVATE).edit().clear().commit()
        tempDir.deleteRecursively()
        appContext.getExternalFilesDir(null)?.let { File(it, "research_telemetry").deleteRecursively() }
        File(appContext.filesDir, "research_telemetry").deleteRecursively()
        File(appContext.cacheDir, "research_exports").deleteRecursively()
        File(appContext.noBackupFilesDir, "local_research").deleteRecursively()
        File(appContext.noBackupFilesDir, "exact_research").deleteRecursively()
    }

    @Test
    fun `all 16 combinations of the 4 independent consents stay strictly isolated`() {
        for (mask in 0 until 16) {
            val localOn = (mask and 1) != 0
            val probesOn = (mask and 2) != 0
            val offlineOn = (mask and 4) != 0
            val remoteOn = (mask and 8) != 0

            val caseDir = File(tempDir, "combo_$mask").apply { mkdirs() }
            val settings = AppSettingsManager()
            val dht = RecordingDhtClient()
            val sync = CapturingResearchSync()
            val manager = ResearchTelemetryManager(
                context = appContext,
                settingsManager = settings,
                dhtClient = dht,
                firebaseSync = sync,
                baseDir = caseDir
            )
            try {
                settings.setLocalResearchEnabled(localOn)
                settings.setActiveProbesEnabled(probesOn)
                settings.setOfflineExperimentEnabled(offlineOn)
                settings.setAnonymousStatsEnabled(remoteOn)

                val target = ByteArray(20) { (0xA0 + mask).toByte() }
                manager.recordPacketEvent(PacketRole.FIRST_SEND, target, rttMs = 45L, timestampEpochMs = 1_750_000_000_000L + mask)
                manager.recordTtlSample(
                    TtlSampleEvent(
                        sessionId = manager.sessionId,
                        timestampEpochMs = 1_750_000_000_123L,
                        targetPrefix = CryptoUtils.toHex(target).take(8),
                        initialPutEpochMs = 1_750_000_000_000L,
                        elapsedMinutes = 15.0,
                        elapsedHours = 0.25,
                        republishActive = true,
                        isAlive = true,
                        nodesQueried = 8,
                        nodesResponded = 8,
                        republishMode = RepublishMode.OWN_REPUBLISH
                    )
                )

                val localCsv = File(caseDir, "local_research/research_packet_events.csv")
                val offlineCsv = File(caseDir, "research_telemetry/research_packet_events.csv")
                val offlineCsvExistedBeforeSummary = offlineCsv.exists() && offlineCsv.length() > 0L
                val remotePayload = manager.computeSessionPayload().second
                val offlineSummary = manager.getResearchExportSummary()

                assertEquals("mask=$mask localStore", localOn, localCsv.exists() && localCsv.length() > 0L)
                val trackedCount = manager.ttlSampler?.trackedCount() ?: 0
                if (probesOn) {
                    assertTrue("mask=$mask probes tracked must be >= 1, was $trackedCount", trackedCount >= 1)
                } else {
                    assertEquals("mask=$mask probes tracked", 0, trackedCount)
                }
                assertEquals("mask=$mask probe count", if (probesOn) 1 else 0, manager.activeProbeSamplesCount)
                assertEquals("mask=$mask offlineCsv", offlineOn, offlineCsvExistedBeforeSummary)
                assertEquals("mask=$mask offline events", if (offlineOn) 1 else 0, offlineSummary.totalEvents)
                assertEquals("mask=$mask remote events", if (remoteOn) 1 else 0, remotePayload["totalEvents"])
                assertEquals("AGGREGATE_ONLY", remotePayload["bundleZipStatus"])
                assertEquals("", remotePayload["bundleZipBase64"])
            } finally {
                manager.stop()
            }
        }
    }

    @Test
    fun `prior offline experiment timestamps and prefixes never leak into later remote upload`(): Unit = runBlocking {
        val settings = AppSettingsManager()
        val sync = CapturingResearchSync()
        val manager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = settings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = sync,
            baseDir = tempDir,
            clockProvider = { 1_760_000_123_456L }
        )
        try {
            // Phase 1: Offline experiment ON — record known timestamp & target prefix
            settings.setOfflineExperimentEnabled(true)
            val secretOfflineTarget = ByteArray(20) { idx ->
                when (idx) {
                    0 -> 0xDE.toByte()
                    1 -> 0xAD.toByte()
                    2 -> 0xBE.toByte()
                    3 -> 0xEF.toByte()
                    else -> idx.toByte()
                }
            }
            val exactOfflineTs = 1_750_000_123_456L
            manager.recordPacketEvent(
                role = PacketRole.FIRST_SEND,
                target = secretOfflineTarget,
                rttMs = 66L,
                timestampEpochMs = exactOfflineTs
            )
            manager.recordTtlSample(
                TtlSampleEvent(
                    sessionId = manager.sessionId,
                    timestampEpochMs = exactOfflineTs,
                    targetPrefix = "deadbeef",
                    initialPutEpochMs = exactOfflineTs - 60_000L,
                    elapsedMinutes = 1.0,
                    elapsedHours = 1.0 / 60.0,
                    republishActive = true,
                    isAlive = true,
                    nodesQueried = 8,
                    nodesResponded = 8
                )
            )
            assertTrue(manager.packetEventsCsvFile.readText().contains("deadbeef"))
            assertTrue(manager.packetEventsCsvFile.readText().contains(exactOfflineTs.toString()))

            // Phase 2: Disable offline experiment, then enable remote Firebase upload
            settings.setOfflineExperimentEnabled(false)
            settings.setAnonymousStatsEnabled(true)

            val (deviceInfo, metrics) = manager.computeSessionPayload()
            val serialized = (deviceInfo.toString() + metrics.toString()).lowercase()
            assertEquals("Earlier offline event must NOT appear in remote upload", 0, metrics["totalEvents"])
            assertEquals(0, metrics["ttlSamplesCount"])
            assertEquals("AGGREGATE_ONLY", metrics["bundleZipStatus"])
            assertEquals("", metrics["bundleZipBase64"])
            assertEquals(0L, (metrics["bundleZipSizeBytes"] as Number).toLong())
            assertFalse("Offline timestamp leaked into remote payload", serialized.contains(exactOfflineTs.toString()))
            assertFalse("Offline target prefix leaked into remote payload", serialized.contains("deadbeef"))
            assertFalse("Offline CSV filename leaked into remote payload", serialized.contains("research_packet_events.csv"))

            assertTrue(manager.forceFirebaseSync())
            assertEquals(1, sync.syncCalls.get())
            val uploaded = sync.capturedPayloads.single().second.single().second
            assertEquals(0, uploaded["totalEvents"])
            assertEquals("", uploaded["bundleZipBase64"])
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `remote upload consent sends only coarse aggregates and writes zero CSV files`(): Unit = runBlocking {
        val settings = AppSettingsManager()
        val exactTs = 1_760_005_432_789L
        val uploadedDocs = mutableListOf<Map<String, Any>>()
        val realSync = FirebaseResearchSync(
            context = appContext,
            customAuthChecker = { true },
            customDocumentWriter = { _, docData ->
                uploadedDocs.add(docData)
                true
            },
            wifiChecker = { true },
            clockProvider = { exactTs }
        )
        val manager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = settings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = realSync,
            baseDir = tempDir,
            clockProvider = { exactTs }
        )
        try {
            settings.setAnonymousStatsEnabled(true)
            val target = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()) + ByteArray(16)
            val groupId = byteArrayOf(0x11, 0x22, 0x33, 0x44) + ByteArray(12)

            manager.recordPacketEvent(PacketRole.FIRST_SEND, target, rttMs = 55L, timestampEpochMs = exactTs)
            manager.recordGroupMessageDelivery(groupId, groupSizeM = 3, latencyMs = 120L, fanOutSkewMs = 20L)
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.DUAL_STACK_RACE,
                    backend = TransportBackend.MAINLINE_BEP44,
                    targetPrefix = "cafebabe",
                    rttMs = 48L,
                    success = true,
                    autoNatStatus = AutoNatStatus.PUBLIC,
                    timestampEpochMs = exactTs
                )
            )
            manager.recordTtlSample(
                TtlSampleEvent(
                    sessionId = manager.sessionId,
                    timestampEpochMs = exactTs,
                    targetPrefix = "cafebabe",
                    initialPutEpochMs = exactTs - 3_600_000L,
                    elapsedMinutes = 60.0,
                    elapsedHours = 1.0,
                    republishActive = true,
                    isAlive = true,
                    nodesQueried = 8,
                    nodesResponded = 7
                )
            )

            assertFalse("Remote-only consent must not write offline packet CSV", manager.packetEventsCsvFile.exists())
            assertFalse("Remote-only consent must not write offline group CSV", manager.groupEventsCsvFile.exists())
            assertFalse("Remote-only consent must not write offline TTL CSV", manager.ttlSamplesCsvFile.exists())
            assertFalse("Remote-only consent must not write offline transport CSV", manager.transportComparisonCsvFile.exists())

            assertTrue(manager.forceFirebaseSync())
            assertEquals(1, uploadedDocs.size)
            val doc = uploadedDocs.single()
            assertTrue(FirebaseResearchSync.validatePayloadWithReason(doc).first)
            assertTrue(FirebaseResearchSync.validateRemoteAggregatePrivacy(doc).first)
            assertEquals(FirebaseResearchSync.coarseHourBucketMs(exactTs), doc["timestamp"])

            val text = doc.toString().lowercase()
            assertFalse(text.contains("cafebabe"))
            assertFalse(text.contains("11223344"))
            assertFalse(text.contains(exactTs.toString()))
            assertFalse(Regex("\\b\\d{2}:\\d{2}:\\d{2}\\b").containsMatchIn(text))
            @Suppress("UNCHECKED_CAST")
            val metrics = doc["metrics"] as Map<String, Any>
            assertEquals(1, metrics["totalEvents"])
            assertEquals(1, metrics["ttlSamplesCount"])
            assertEquals("AGGREGATE_ONLY", metrics["bundleZipStatus"])
            assertEquals("", metrics["bundleZipBase64"])
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `mid-session revocation rotates remote session clears aggregates and invalidates stale epoch upload`(): Unit = runBlocking {
        val settings = AppSettingsManager()
        val gate = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val sync = CapturingResearchSync(onSync = { _, _, isConsentValid ->
            started.complete(Unit)
            gate.await()
            isConsentValid()
        })
        val manager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = settings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = sync,
            baseDir = tempDir
        )
        try {
            settings.setAnonymousStatsEnabled(true)
            val firstSessionId = manager.remoteSessionId
            manager.recordPacketEvent(PacketRole.FIRST_SEND, CryptoUtils.secureRandomBytes(20), rttMs = 40L)
            assertEquals(1, manager.computeSessionPayload().second["totalEvents"])

            val uploadJob = async { manager.forceFirebaseSync() }
            started.await()

            // Revoke and immediately re-enable consent — the stale in-flight upload epoch MUST still fail
            settings.setAnonymousStatsEnabled(false)
            assertNotEquals(firstSessionId, manager.remoteSessionId)
            assertEquals(0, manager.computeSessionPayload().second["totalEvents"])

            settings.setAnonymousStatsEnabled(true)
            gate.complete(Unit)
            val result = try {
                uploadJob.await()
            } catch (_: kotlinx.coroutines.CancellationException) {
                false
            }
            assertFalse("Stale upload from earlier consent epoch must abort even after re-enabling", result)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `all 4 consents persist across simulated app restart without leaking prior offline data`() {
        val firstSettings = AppSettingsManager(appContext)
        firstSettings.setLocalResearchEnabled(true)
        firstSettings.setActiveProbesEnabled(true)
        firstSettings.setOfflineExperimentEnabled(true)
        firstSettings.setAnonymousStatsEnabled(false)

        val firstManager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = firstSettings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        firstManager.recordPacketEvent(PacketRole.FIRST_SEND, ByteArray(20) { 0x5A }, timestampEpochMs = 1_750_000_999_111L)
        firstManager.stop()

        // Simulate process restart with brand-new instances reading SharedPreferences
        val secondSettings = AppSettingsManager(appContext)
        assertTrue(secondSettings.localResearchEnabled.value)
        assertTrue(secondSettings.activeProbesEnabled.value)
        assertTrue(secondSettings.offlineExperimentEnabled.value)
        assertFalse(secondSettings.isAnonymousStatsEnabled.value)

        val secondManager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = secondSettings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            secondSettings.setOfflineExperimentEnabled(false)
            secondSettings.setAnonymousStatsEnabled(true)
            val metrics = secondManager.computeSessionPayload().second
            assertEquals(0, metrics["totalEvents"])
            assertEquals("AGGREGATE_ONLY", metrics["bundleZipStatus"])
            assertEquals("", metrics["bundleZipBase64"])
        } finally {
            secondManager.stop()
        }
    }

    @Test
    fun `optional Firebase SDK stays uninitialized before explicit remote upload consent`() {
        val settings = AppSettingsManager(appContext)
        assertFalse(settings.isAnonymousStatsEnabled.value)

        val sync = OptionalResearchSyncFactory.create(appContext, enableFirebaseReceiver = true)
        assertTrue("FirebaseApp must NOT be initialized at cold start", FirebaseApp.getApps(appContext).isEmpty())
        if (sync is FirebaseResearchSync) {
            assertFalse(sync.isSdkInitialized())
        }

        val manager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = settings,
            dhtClient = RecordingDhtClient(),
            firebaseSync = sync,
            baseDir = tempDir
        )
        try {
            settings.setLocalResearchEnabled(true)
            settings.setOfflineExperimentEnabled(true)
            settings.setActiveProbesEnabled(true)
            manager.recordPacketEvent(PacketRole.FIRST_SEND, CryptoUtils.secureRandomBytes(20), rttMs = 30L)

            assertTrue("FirebaseApp must remain uninitialized without remote upload consent", FirebaseApp.getApps(appContext).isEmpty())
            if (sync is FirebaseResearchSync) {
                assertFalse(sync.isSdkInitialized())
            }
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `purgeExpiredLocalTraces cleans real getExternalFilesDir filesDir exports cacheDir and rotated files`() {
        val nowMs = 1_760_000_000_000L
        val settings = AppSettingsManager(appContext)
        settings.setLocalTraceRetentionMs(2L * 60L * 60L * 1000L) // 2 hours
        val oldTs = nowMs - 4L * 60L * 60L * 1000L
        val freshTs = nowMs - 30L * 60L * 1000L

        // Instantiate WITHOUT baseDir override so real Android getExternalFilesDir(null) path is exercised
        val manager = ResearchTelemetryManager(
            context = appContext,
            settingsManager = settings,
            firebaseSync = NoOpResearchSync(),
            clockProvider = { nowMs }
        )
        try {
            val extTelDir = File(appContext.getExternalFilesDir(null)!!, "research_telemetry").apply { mkdirs() }
            val extExportsDir = File(extTelDir, "exports").apply { mkdirs() }
            val intTelDir = File(appContext.filesDir, "research_telemetry").apply { mkdirs() }
            val cacheExportsDir = File(appContext.cacheDir, "research_exports").apply { mkdirs() }
            val localStoreDir = File(appContext.noBackupFilesDir, "local_research").apply { mkdirs() }

            val expiredFiles = listOf(
                File(extTelDir, "research_packet_events.csv"),
                File(extTelDir, "research_packet_events.rot_0001_1750000000000.csv"),
                File(extTelDir, "pqchat_research_old_1.zip"),
                File(extTelDir, ResearchTelemetryManager.SESSION_MANIFEST_FILENAME),
                File(extExportsDir, ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME),
                File(intTelDir, "legacy_internal.csv"),
                File(cacheExportsDir, "open-science-expired.zip"),
                File(localStoreDir, "research_packet_events.csv")
            ).onEach { f ->
                f.writeText("expired-data", Charsets.UTF_8)
                f.setLastModified(oldTs)
            }

            val freshFiles = listOf(
                File(extTelDir, "research_ttl_samples.csv"),
                File(extTelDir, "research_ttl_samples.rot_0002_1760000000000.csv"),
                File(extExportsDir, "fresh_archive.zip"),
                File(cacheExportsDir, "open-science-fresh.zip"),
                File(localStoreDir, "research_ttl_samples.csv")
            ).onEach { f ->
                f.writeText("fresh-data", Charsets.UTF_8)
                f.setLastModified(freshTs)
            }

            val purged = manager.purgeExpiredLocalTraces(nowMs)
            assertEquals(expiredFiles.size, purged)
            expiredFiles.forEach { assertFalse("Expired file should be deleted: ${it.absolutePath}", it.exists()) }
            freshFiles.forEach { assertTrue("Fresh file should remain: ${it.absolutePath}", it.exists()) }

            // Manual purgeAllResearchData deletes remaining fresh files across all channels
            val cleared = manager.purgeAllResearchData()
            assertEquals(freshFiles.size, cleared)
            freshFiles.forEach { assertFalse("File should be deleted by purgeAllResearchData: ${it.absolutePath}", it.exists()) }
        } finally {
            manager.stop()
        }
    }
}
