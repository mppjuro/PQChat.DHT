package org.pqchat.dht.research

import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.model.enums.AesKeyStrength
import net.lingala.zip4j.model.enums.EncryptionMethod
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.Bep44MutableStorage
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.network.transport.AutoNatStatus
import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportOperationSample
import org.pqchat.dht.network.transport.TransportPacketType
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

class BlindedOfflineExperimentExportTest {

    private lateinit var tempDir: File
    private lateinit var settingsManager: AppSettingsManager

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
            return true
        }

        override fun stop() {}
    }

    private class MockDhtClient : DhtClient {
        override val myNodeId: ByteArray = ByteArray(20) { 0x11 }
        override var replicationK: Int = 8
        override var lastOperationMetrics: DhtOpMetrics = DhtOpMetrics(nodesQueried = 24, nodesResponded = 8, lookupHops = 3)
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
        ): DhtLeafNode.MutableItem? = null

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

    @Before
    fun setUp() {
        tempDir = File(System.getProperty("java.io.tmpdir"), "pqchat_blinded_exp_${System.nanoTime()}")
        tempDir.mkdirs()
        settingsManager = AppSettingsManager()
    }

    @Test
    fun `offline experiment mode records full 9 CSVs, DHT retention, and libp2p logs with zero Firebase calls`(): Unit = runBlocking {
        assertFalse(settingsManager.offlineExperimentEnabled.value)
        assertFalse(settingsManager.isAnonymousStatsEnabled.value)

        val spySync = SpyResearchSync()
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = MockDhtClient(),
            firebaseSync = spySync,
            baseDir = tempDir
        )
        try {
            settingsManager.setOfflineExperimentEnabled(true)
            assertTrue(manager.isOfflineExperimentEnabled)
            assertTrue(manager.isEnabled)
            assertFalse(manager.isRemoteUploadEnabled)

            val target1 = CryptoUtils.secureRandomBytes(20)
            val target2 = CryptoUtils.secureRandomBytes(20)

            manager.recordPacketEvent(PacketRole.FIRST_SEND, target1, seqNum = 1L, rttMs = 45L, success = true)
            manager.recordPacketEvent(PacketRole.OWN_REPUBLISH, target1, seqNum = 1L, rttMs = 50L, success = true, republishAttempt = 1)
            manager.recordPacketEvent(PacketRole.CROWD_REPUBLISH, target2, seqNum = 1L, rttMs = 62L, success = true)
            manager.recordPacketEvent(PacketRole.PACKET_RECEIVED, target1, seqNum = 1L, rttMs = 38L, success = true)
            manager.recordDeliveryAck(target1)

            manager.recordTtlSample(
                TtlSampleEvent(
                    sessionId = manager.sessionId,
                    targetPrefix = CryptoUtils.toHex(target1).take(8),
                    initialPutEpochMs = 1_700_000_000_000L,
                    elapsedMinutes = 60.0,
                    elapsedHours = 1.0,
                    republishActive = true,
                    isAlive = true,
                    nodesQueried = 8,
                    nodesResponded = 7,
                    probeRttMs = 44L,
                    networkType = "WIFI",
                    pollingState = "FOREGROUND_CHAT",
                    republishMode = RepublishMode.OWN_REPUBLISH,
                    transportBackend = "MAINLINE_BEP44"
                )
            )

            manager.recordGroupMessageDelivery(
                groupId = CryptoUtils.secureRandomBytes(16),
                groupSizeM = 4,
                latencyMs = 135L,
                fanOutSkewMs = 18L
            )
            manager.recordTrafficInterval(
                role = PacketRole.COVER_DUMMY_SENT,
                scheduledDelayMs = 4000L,
                actualDelayMs = 4025L,
                wakeUpJitterMs = 25L,
                poissonLambda = 1.0 / 480.0,
                pollingState = "BACKGROUND_IDLE",
                isScreenOn = true
            )
            manager.recordDhtConvergence(
                operation = "PUT",
                target = target1,
                rttMs = 92L,
                nodesQueried = 24,
                nodesResponded = 8,
                timeouts = 1,
                preWarmingHit = true,
                fastTerminated = true,
                subnets24 = listOf("192.0.2.0/24", "198.51.100.0/24")
            )
            manager.recordAdversarialEvent(
                anomalyType = "BAD_AEAD_TAG",
                target = target2,
                details = "Simulated tampered frame rejected",
                mitigated = true
            )

            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.AUTO_FALLBACK,
                    backend = TransportBackend.MAINLINE_BEP44,
                    targetPrefix = CryptoUtils.toHex(target1).take(8),
                    rttMs = 55L,
                    nodesQueried = 16,
                    nodesResponded = 8,
                    lookupHops = 3,
                    success = true,
                    autoNatStatus = AutoNatStatus.PUBLIC,
                    usedCircuitRelay = false,
                    torActive = false
                )
            )
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "GET",
                    configuredMode = TransportMode.AUTO_FALLBACK,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    targetPrefix = CryptoUtils.toHex(target2).take(8),
                    rttMs = 118L,
                    nodesQueried = 12,
                    nodesResponded = 6,
                    lookupHops = 2,
                    success = true,
                    wasFallback = true,
                    autoNatStatus = AutoNatStatus.PRIVATE,
                    usedCircuitRelay = true,
                    torActive = true
                )
            )

            assertFalse("Firebase sync must stay disabled in offline mode", manager.forceFirebaseSync())
            assertEquals(0, spySync.authCalls.get())
            assertEquals(0, spySync.syncCalls.get())

            val summary = manager.getResearchExportSummary()
            assertEquals(ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME, summary.archiveFilename)
            assertEquals(9, summary.coreCsvFiles.size)
            assertTrue(summary.coreCsvFiles.all { it.exists })
            assertEquals(4, summary.totalEvents)
            assertEquals(1, summary.ttlSamplesCount)
            assertEquals(1, summary.mainlineOpsCount)
            assertEquals(1, summary.libp2pOpsCount)
            assertEquals(2, summary.libp2pCorrelationEntriesCount)
            assertTrue(summary.isOfflineExperimentEnabled)
            assertFalse(summary.isRemoteUploadEnabled)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `encrypted blinded_private_dht_experiment zip packages all 9 CSVs, DHT retention stats, libp2p correlation logs, and valid SHA-256 manifest`() {
        settingsManager.setOfflineExperimentEnabled(true)
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = MockDhtClient(),
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        val password = "ClosedGroupTesterPassphrase#2026".toCharArray()
        try {
            val target = CryptoUtils.secureRandomBytes(20)
            manager.recordPacketEvent(PacketRole.FIRST_SEND, target, rttMs = 42L)
            manager.recordTtlSample(
                TtlSampleEvent(
                    sessionId = manager.sessionId,
                    targetPrefix = CryptoUtils.toHex(target).take(8),
                    initialPutEpochMs = 1_700_000_000_000L,
                    elapsedMinutes = 15.0,
                    elapsedHours = 0.25,
                    republishActive = false,
                    isAlive = true,
                    nodesQueried = 8,
                    nodesResponded = 6,
                    probeRttMs = 39L,
                    republishMode = RepublishMode.NO_REPUBLISH,
                    transportBackend = "LIBP2P_KADEMLIA"
                )
            )
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.PRIORITY_ROUTED,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    targetPrefix = CryptoUtils.toHex(target).take(8),
                    rttMs = 95L,
                    nodesQueried = 10,
                    nodesResponded = 5,
                    lookupHops = 2,
                    success = true,
                    autoNatStatus = AutoNatStatus.PRIVATE,
                    usedCircuitRelay = true,
                    torActive = false
                )
            )

            val exportOutDir = File(tempDir, "offline_exports")
            val result = manager.buildEncryptedBlindedExperimentBundle(
                password = password,
                outputDir = exportOutDir,
                testerTag = "cohort_alpha_01!"
            )

            assertEquals(ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME, result.archiveFile.name)
            assertTrue(result.archiveFile.exists())
            assertTrue(result.sizeBytes > 0L)
            assertEquals("ZIP_AES_256", result.encryptionSpec)

            val decryptedEntries = LinkedHashMap<String, ByteArray>()
            ZipFile(result.archiveFile, password).use { zip ->
                val headers = zip.fileHeaders
                assertTrue(headers.isNotEmpty())
                assertTrue("Every entry must be encrypted", headers.all { it.isEncrypted })
                assertTrue(
                    "Every entry must use AES-256",
                    headers.all {
                        it.encryptionMethod == EncryptionMethod.AES &&
                            it.aesExtraDataRecord?.aesKeyStrength == AesKeyStrength.KEY_STRENGTH_256
                    }
                )

                for (header in headers) {
                    decryptedEntries[header.fileName] = zip.getInputStream(header).use { it.readBytes() }
                }
            }

            // All 9 core CSV files + transport CSVs + retention JSON + libp2p correlation JSON + manifest
            for (coreCsvName in ResearchTelemetryManager.CORE_RESEARCH_CSV_FILENAMES) {
                assertTrue("Archive missing core CSV: $coreCsvName", decryptedEntries.containsKey(coreCsvName))
            }
            assertTrue(decryptedEntries.containsKey("research_transport_comparison.csv"))
            assertTrue(decryptedEntries.containsKey("research_transport_republish_calibration.csv"))
            assertTrue(decryptedEntries.containsKey(ResearchTelemetryManager.DHT_RETENTION_STATS_FILENAME))
            assertTrue(decryptedEntries.containsKey(ResearchTelemetryManager.LIBP2P_CORRELATION_LOGS_FILENAME))
            assertTrue(decryptedEntries.containsKey(ResearchTelemetryManager.SESSION_MANIFEST_FILENAME))

            val retentionJson = decryptedEntries.getValue(ResearchTelemetryManager.DHT_RETENTION_STATS_FILENAME).toString(Charsets.UTF_8)
            assertTrue(retentionJson.contains("\"ttlSummary\""))
            assertTrue(retentionJson.contains("\"dhtRetentionAndConvergence\""))
            assertTrue(retentionJson.contains("\"replicaSurvivalByMode\""))

            val libp2pJson = decryptedEntries.getValue(ResearchTelemetryManager.LIBP2P_CORRELATION_LOGS_FILENAME).toString(Charsets.UTF_8)
            assertTrue(libp2pJson.contains("\"transportComparison\""))
            assertTrue(libp2pJson.contains("\"correlationLogs\""))
            assertTrue(libp2pJson.contains("LIBP2P_KADEMLIA"))
            assertTrue(libp2pJson.contains("\"usedCircuitRelay\": true"))

            val manifestJson = decryptedEntries.getValue(ResearchTelemetryManager.SESSION_MANIFEST_FILENAME).toString(Charsets.UTF_8)
            assertTrue(manifestJson.contains("\"cohortTag\": \"cohort_alpha_01\""))
            assertTrue(manifestJson.contains("\"encryption\": \"ZIP_AES_256\""))
            assertTrue(manifestJson.contains("\"offlineOnly\": true"))

            // Verify SHA-256 checksums for every exported CSV/JSON entry
            for ((name, expectedHash) in result.entryChecksums) {
                val actualBytes = decryptedEntries[name]
                assertTrue("Missing checksummed entry $name", actualBytes != null)
                assertEquals("SHA-256 mismatch for $name", expectedHash, computeSha256(actualBytes!!))
            }

            // Wrong password must fail decryption
            ZipFile(result.archiveFile, "WrongPassword12345".toCharArray()).use { wrongZip ->
                assertThrows(IOException::class.java) {
                    val bytes = wrongZip.getInputStream(wrongZip.fileHeaders.first()).use { it.readBytes() }
                    assertTrue("Expected IOException when decrypting with wrong password, read ${bytes.size} bytes", false)
                }
            }
        } finally {
            password.fill('\u0000')
            manager.stop()
        }
    }

    @Test
    fun `rejects short or blank export passphrases and generates strong passphrases`() {
        settingsManager.setOfflineExperimentEnabled(true)
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            assertThrows(IllegalArgumentException::class.java) {
                manager.buildEncryptedBlindedExperimentBundle("short123".toCharArray(), tempDir)
            }
            assertThrows(IllegalArgumentException::class.java) {
                manager.buildEncryptedBlindedExperimentBundle("            ".toCharArray(), tempDir)
            }

            val p1 = ResearchTelemetryManager.generateStrongExportPassphrase()
            val p2 = ResearchTelemetryManager.generateStrongExportPassphrase()
            try {
                assertTrue(p1.size >= ResearchTelemetryManager.MIN_EXPORT_PASSPHRASE_LENGTH)
                assertTrue(p1.none { it.isWhitespace() })
                assertFalse(p1.contentEquals(p2))
            } finally {
                p1.fill('\u0000')
                p2.fill('\u0000')
            }
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `zero sensitive data leaks in encrypted blinded experiment bundle`() {
        settingsManager.setOfflineExperimentEnabled(true)
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = MockDhtClient(),
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        val password = "StrongBlindedPassword99!".toCharArray()
        try {
            val sensitiveSeedHex = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(32))
            val sensitiveKeyHex = CryptoUtils.toHex(CryptoUtils.secureRandomBytes(32))
            val sensitivePlaintext = "TopSecretClosedGroupPlaintext987"
            val sensitiveContact = "ConfidentialTesterBob"
            val sensitiveIp = "198.51.100.77"
            val fullTarget = CryptoUtils.secureRandomBytes(20)
            val fullTargetHex = CryptoUtils.toHex(fullTarget)

            manager.recordPacketEvent(PacketRole.FIRST_SEND, fullTarget, seqNum = 1L, rttMs = 41L)
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.DUAL_STACK_RACE,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    targetPrefix = fullTargetHex.take(8),
                    rttMs = 77L,
                    success = true
                )
            )
            manager.recordDeliveryAck(fullTarget)

            val bundle = manager.buildEncryptedBlindedExperimentBundle(password, File(tempDir, "leak_check"))
            ZipFile(bundle.archiveFile, password).use { zip ->
                for (header in zip.fileHeaders) {
                    val content = zip.getInputStream(header).bufferedReader(Charsets.UTF_8).use { it.readText() }
                    assertFalse("${header.fileName} leaked seed", content.contains(sensitiveSeedHex))
                    assertFalse("${header.fileName} leaked key", content.contains(sensitiveKeyHex))
                    assertFalse("${header.fileName} leaked plaintext", content.contains(sensitivePlaintext))
                    assertFalse("${header.fileName} leaked contact", content.contains(sensitiveContact))
                    assertFalse("${header.fileName} leaked IP", content.contains(sensitiveIp))
                    assertFalse("${header.fileName} leaked full target", content.contains(fullTargetHex))
                }
            }
        } finally {
            password.fill('\u0000')
            manager.stop()
        }
    }

    @Test
    fun `revokeAllResearchConsent disables offline experiment mode`() {
        settingsManager.setOfflineExperimentEnabled(true)
        settingsManager.setActiveProbesEnabled(true)
        settingsManager.setLocalResearchEnabled(true)
        settingsManager.setAnonymousStatsEnabled(true)

        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            assertTrue(manager.isEnabled)
            settingsManager.revokeAllResearchConsent()

            assertFalse(settingsManager.offlineExperimentEnabled.value)
            assertFalse(settingsManager.activeProbesEnabled.value)
            assertFalse(settingsManager.localResearchEnabled.value)
            assertFalse(settingsManager.isAnonymousStatsEnabled.value)
            assertFalse(manager.isOfflineExperimentEnabled)
            assertFalse(manager.isEnabled)
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `transportComparisonCsv and libp2p correlation JSON record packetType, usedDirectStream, and chunkCount`() {
        settingsManager.setOfflineExperimentEnabled(true)
        val manager = ResearchTelemetryManager(
            settingsManager = settingsManager,
            dhtClient = MockDhtClient(),
            firebaseSync = NoOpResearchSync(),
            baseDir = tempDir
        )
        try {
            val target = CryptoUtils.secureRandomBytes(20)
            val targetPrefix = CryptoUtils.toHex(target).take(8)
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "DIRECT_PUT",
                    configuredMode = TransportMode.PRIORITY_ROUTED,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    targetPrefix = targetPrefix,
                    payloadBytes = 3600,
                    rttMs = 34L,
                    success = true,
                    packetType = TransportPacketType.VECTOR_GRAPHIC,
                    usedDirectStream = true
                )
            )
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "PUT",
                    configuredMode = TransportMode.PRIORITY_ROUTED,
                    backend = TransportBackend.MAINLINE_BEP44,
                    targetPrefix = targetPrefix,
                    payloadBytes = 3600,
                    rttMs = 380L,
                    success = true,
                    packetType = TransportPacketType.VECTOR_GRAPHIC,
                    usedDirectStream = false
                )
            )

            val csv = manager.transportComparisonCsvFile.readText(Charsets.UTF_8)
            assertTrue(csv.contains("packet_type,used_direct_stream,chunk_count"))
            assertTrue(csv.contains(",VECTOR_GRAPHIC,true,4"))
            assertTrue(csv.contains(",VECTOR_GRAPHIC,false,4"))

            val json = manager.buildLibp2pCorrelationLogsJson()
            assertTrue(json.contains("\"packetType\": \"VECTOR_GRAPHIC\""))
            assertTrue(json.contains("\"usedDirectStream\": true"))
            assertTrue(json.contains("\"chunkCount\": 4"))
        } finally {
            manager.stop()
        }
    }

    @Test
    fun `Bep44MutableStorage records StorageOperationTelemetry on loopback PUT and GET`(): Unit = runBlocking {
        val prevLoopback = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = true
        val node = DhtLeafNode(port = 0, autoBootstrap = false)
        val captured = mutableListOf<Bep44MutableStorage.StorageOperationTelemetry>()
        node.bep44Storage.onStorageOperation = { captured.add(it) }
        try {
            val seed = CryptoUtils.secureRandomBytes(32)
            val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val payload = ByteArray(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) { 0x2A }

            val putOk = node.putMutable(target = target, v = payload, seq = 1L, salt = null, sk = seed)
            assertTrue(putOk)

            val item = node.getMutable(target = target)
            assertTrue(item != null)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, item!!.v.size)

            val recent = node.bep44Storage.getRecentStorageTelemetry()
            assertEquals(2, captured.size)
            assertEquals(2, recent.size)
            assertEquals("PUT", recent[0].operation)
            assertTrue(recent[0].success)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, recent[0].payloadBytes)
            assertEquals("GET", recent[1].operation)
            assertTrue(recent[1].success)
            assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, recent[1].payloadBytes)
        } finally {
            DhtLeafNode.isTestLoopbackMode = prevLoopback
            node.stop()
        }
    }
}
