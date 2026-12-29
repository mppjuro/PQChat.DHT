package org.pqchat.dht.research

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.core.content.FileProvider
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.asStateFlow
import org.pqchat.dht.BuildConfig
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportFallbackTiming
import org.pqchat.dht.network.transport.TransportPacketType
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.FileWriter
import java.io.PrintWriter
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Central Coordinator for Academic Research Telemetry in PQChat DHT (Local-First Architecture).
 *
 * Designed for Master's Thesis empirical analysis:
 * - Differentiates original packets (FIRST_SEND) vs own republish (OWN_REPUBLISH) vs crowdsourced relay (CROWD_REPUBLISH) vs received (PACKET_RECEIVED).
 * - Conducts periodic (15-min) historical DHT retention sampling to determine exact packet expiration and survival curves.
 * - Local-First Batch Archiving: Maintains persistent CSV files and dumps resource usage from AndroidResourceProfiler on device.
 * - Compresses all CSVs and session_manifest.json with SHA-256 hashes into a single .zip bundle.
 * - Supports instant offline sharing via Android FileProvider / ACTION_SEND or Cloud Firestore sync (Firebase Spark plan compliant).
 * - Strictly zero plaintext, zero cryptographic keys, and default-off user privacy.
 */
class ResearchTelemetryManager(
    private val context: Context? = null,
    private val settingsManager: AppSettingsManager? = null,
    private val dhtClient: DhtClient? = null,
    /** Remote research synchronization backend used when explicit upload consent is enabled. */
    val firebaseSync: ResearchSync = OptionalResearchSyncFactory.create(context),
    /** Optional resource profiler providing battery, memory, and radio telemetry snapshots. */
    val resourceProfiler: org.pqchat.dht.debug.AndroidResourceProfiler? = null,
    /** Optional override base directory for storing local telemetry CSV and export files. */
    val baseDir: File? = null,
    customTtlSampler: HistoricalTtlSampler? = null,
    private val maxCsvFileBytes: Long = DEFAULT_MAX_CSV_FILE_BYTES,
    private val maxChunkZipBytes: Long = DEFAULT_MAX_CHUNK_ZIP_BYTES,
    private val clockProvider: () -> Long = { System.currentTimeMillis() },
    private val exactResearchBuild: Boolean = BuildConfig.EXACT_RESEARCH_METRICS
) {
    /** Export constants, CSV file manifests, and statistical helpers for [ResearchTelemetryManager]. */
    companion object {
        /** Default maximum file size in bytes before an active telemetry CSV file rotates. */
        const val DEFAULT_MAX_CSV_FILE_BYTES = 1_500_000L
        /** Default maximum compressed size in bytes for each chunked Firestore upload ZIP part. */
        const val DEFAULT_MAX_CHUNK_ZIP_BYTES = 550_000L
        /** Output archive file name for encrypted offline blinded experiment bundles. */
        const val BLINDED_EXPERIMENT_ZIP_FILENAME = "blinded_private_dht_experiment.zip"
        /** JSON entry name for empirical DHT retention statistics inside experiment bundles. */
        const val DHT_RETENTION_STATS_FILENAME = "dht_retention_stats.json"
        /** JSON entry name for Mainline vs libp2p correlation logs inside experiment bundles. */
        const val LIBP2P_CORRELATION_LOGS_FILENAME = "libp2p_correlation_logs.json"
        /** JSON entry name for the SHA-256 session integrity manifest inside experiment bundles. */
        const val SESSION_MANIFEST_FILENAME = "session_manifest.json"
        /** Minimum required passphrase length in non-whitespace characters for encrypted exports. */
        const val MIN_EXPORT_PASSPHRASE_LENGTH = 12
        /** Maximum number of recent libp2p correlation log entries buffered in memory. */
        const val MAX_LIBP2P_CORRELATION_LOG_ENTRIES = 2_000

        /** Ordered list of core telemetry CSV file names managed by [ResearchTelemetryManager]. */
        val CORE_RESEARCH_CSV_FILENAMES: List<String> = listOf(
            "research_telemetry_master.csv",
            "research_packet_events.csv",
            "research_ttl_samples.csv",
            "research_republish_analysis.csv",
            "research_resource_profile.csv",
            "research_group_events.csv",
            "research_traffic_intervals.csv",
            "research_kademlia_convergence.csv",
            "research_adversarial_events.csv"
        )

        private const val PASSPHRASE_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

        /** Generates a high-entropy 23-character passphrase for AES-256 experiment archive export. */
        fun generateStrongExportPassphrase(): CharArray {
            val rng = java.security.SecureRandom()
            val chars = CharArray(23)
            var idx = 0
            for (group in 0 until 4) {
                if (group > 0) {
                    chars[idx++] = '-'
                }
                for (c in 0 until 5) {
                    chars[idx++] = PASSPHRASE_ALPHABET[rng.nextInt(PASSPHRASE_ALPHABET.length)]
                }
            }
            return chars
        }

        private val STUDENT_T_95_TABLE = doubleArrayOf(
            12.7062, 4.3027, 3.1824, 2.7764, 2.5706, 2.4469, 2.3646, 2.3060, 2.2622, 2.2281,
            2.2010, 2.1788, 2.1604, 2.1448, 2.1314, 2.1199, 2.1098, 2.1009, 2.0930, 2.0860,
            2.0796, 2.0739, 2.0687, 2.0639, 2.0595, 2.0555, 2.0518, 2.0484, 2.0452, 2.0423
        )

        /** Returns the two-sided 95% Student-t critical value for [degreesOfFreedom], defaulting to normal `1.959964` above 30. */
        fun studentTCritical95(degreesOfFreedom: Int): Double {
            if (degreesOfFreedom <= 0) return 1.959964
            if (degreesOfFreedom <= STUDENT_T_95_TABLE.size) return STUDENT_T_95_TABLE[degreesOfFreedom - 1]
            return 1.959964
        }
    }

    /** Ephemeral 12-character anonymous identifier generated for offline experiment bundles. */
    val sessionId: String = UUID.randomUUID().toString().take(12)

    private val _remoteSessionId = AtomicReference(UUID.randomUUID().toString().take(12))

    /** Ephemeral 12-character identifier rotated whenever remote upload consent transitions. */
    val remoteSessionId: String
        get() = _remoteSessionId.get()

    private val remoteConsentEpoch = AtomicLong(0L)
    private val activeProbeSamplesRecorded = AtomicInteger(0)

    /** Total number of active DHT retention probe samples observed while [isActiveProbesEnabled] was true. */
    val activeProbeSamplesCount: Int
        get() = activeProbeSamplesRecorded.get()

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val _eventsCount = MutableStateFlow(0)
    /** Observable total count of packet telemetry events recorded in this session. */
    val eventsCount: StateFlow<Int> = _eventsCount.asStateFlow()

    private val _firstSendCount = MutableStateFlow(0)
    /** Observable count of initial outbound send events (`FIRST_SEND`) in this session. */
    val firstSendCount: StateFlow<Int> = _firstSendCount.asStateFlow()

    private val _ownRepublishCount = MutableStateFlow(0)
    /** Observable count of own-message republish events (`OWN_REPUBLISH`) in this session. */
    val ownRepublishCount: StateFlow<Int> = _ownRepublishCount.asStateFlow()

    private val _crowdRepublishCount = MutableStateFlow(0)
    /** Observable count of cooperative crowd republish events (`CROWD_REPUBLISH`) in this session. */
    val crowdRepublishCount: StateFlow<Int> = _crowdRepublishCount.asStateFlow()

    private val _packetsReceivedCount = MutableStateFlow(0)
    /** Observable count of inbound packets received from the DHT (`PACKET_RECEIVED`) in this session. */
    val packetsReceivedCount: StateFlow<Int> = _packetsReceivedCount.asStateFlow()

    private val _ttlSamplesCount = MutableStateFlow(0)
    /** Observable count of historical DHT retention samples recorded in this session. */
    val ttlSamplesCount: StateFlow<Int> = _ttlSamplesCount.asStateFlow()

    // Live per-transport comparative metrics for Mainline BEP-44 vs libp2p Kademlia UI/thesis summary
    private val _mainlineOpsCount = MutableStateFlow(0)
    /** Observable count of operations executed over BitTorrent Mainline BEP-44. */
    val mainlineOpsCount: StateFlow<Int> = _mainlineOpsCount.asStateFlow()

    private val _libp2pOpsCount = MutableStateFlow(0)
    /** Observable count of operations executed over libp2p Kademlia. */
    val libp2pOpsCount: StateFlow<Int> = _libp2pOpsCount.asStateFlow()

    private val _mainlineSuccessRatePct = MutableStateFlow(0.0)
    /** Observable operation success percentage (0 to 100) for BitTorrent Mainline BEP-44. */
    val mainlineSuccessRatePct: StateFlow<Double> = _mainlineSuccessRatePct.asStateFlow()

    private val _libp2pSuccessRatePct = MutableStateFlow(0.0)
    /** Observable operation success percentage (0 to 100) for libp2p Kademlia. */
    val libp2pSuccessRatePct: StateFlow<Double> = _libp2pSuccessRatePct.asStateFlow()

    private val _mainlineAvgRttMs = MutableStateFlow(0.0)
    /** Observable mean round-trip latency in milliseconds for BitTorrent Mainline BEP-44 operations. */
    val mainlineAvgRttMs: StateFlow<Double> = _mainlineAvgRttMs.asStateFlow()

    private val _libp2pAvgRttMs = MutableStateFlow(0.0)
    /** Observable mean round-trip latency in milliseconds for libp2p Kademlia operations. */
    val libp2pAvgRttMs: StateFlow<Double> = _libp2pAvgRttMs.asStateFlow()

    private val _transportFailoverCount = MutableStateFlow(0)
    /** Observable count of failover events from Mainline BEP-44 to libp2p Kademlia. */
    val transportFailoverCount: StateFlow<Int> = _transportFailoverCount.asStateFlow()

    /** Observable status string describing the remote telemetry synchronization state. */
    val syncStatus: StateFlow<String> = firebaseSync.syncStatus

    // Group chat & masking metrics
    private data class GroupMaskingRecord(
        val groupSizeM: Int,
        val uniqueTargetCount: Int,
        val interleavedCoverCount: Int,
        val fanOutSkewMs: Long,
        val decorrelationScore: Double,
        val coverPaddingRatio: Double,
        val maskingCoefficient: Double
    )

    private data class InFlightTracker(
        val messagePrefix: String,
        val initialSentMs: Long,
        val republishAttempts: AtomicInteger = AtomicInteger(0),
        var timeToFirstRepublishMs: Long = 0L,
        var crowdRelayed: Boolean = false,
        @Volatile var transportBackend: String = "MAINLINE_BEP44"
    )

    private class PerTransportAccumulator(val backendName: String) {
        val totalOps = AtomicInteger(0)
        val putOps = AtomicInteger(0)
        val getOps = AtomicInteger(0)
        val republishOps = AtomicInteger(0)
        val successfulOps = AtomicInteger(0)
        val failedOps = AtomicInteger(0)
        val putSuccessOps = AtomicInteger(0)
        val getSuccessOps = AtomicInteger(0)
        val fallbackTriggeredCount = AtomicInteger(0)
        val fallbackSuccessCount = AtomicInteger(0)
        val raceWinCount = AtomicInteger(0)
        val raceParticipatedCount = AtomicInteger(0)
        val circuitRelayUsageCount = AtomicInteger(0)
        val e2eDeliveryTotal = AtomicInteger(0)
        val e2eDeliverySuccess = AtomicInteger(0)
        val putRttSamples = ConcurrentLinkedQueue<Long>()
        val getRttSamples = ConcurrentLinkedQueue<Long>()
        val e2eDeliveryLatencySamples = ConcurrentLinkedQueue<Long>()
        val deliveredRepublishCounts = ConcurrentLinkedQueue<Int>()
        val nodesQueriedSamples = ConcurrentLinkedQueue<Int>()
        val nodesRespondedSamples = ConcurrentLinkedQueue<Int>()
        val lookupHopsSamples = ConcurrentLinkedQueue<Int>()
        val errorBreakdown = ConcurrentHashMap<String, AtomicInteger>()
    }

    private class TelemetryMetricsState(
        val isRemoteAggregateOnly: Boolean,
        initialTransportMode: String
    ) {
        @Volatile
        var hashSalt: ByteArray = CryptoUtils.secureRandomBytes(16)

        val eventsCount = AtomicInteger(0)
        val firstSendCount = AtomicInteger(0)
        val ownRepublishCount = AtomicInteger(0)
        val crowdRepublishCount = AtomicInteger(0)
        val packetsReceivedCount = AtomicInteger(0)
        val ttlSamplesCount = AtomicInteger(0)

        val inFlightRepublishes = ConcurrentHashMap<String, InFlightTracker>()
        val rttSamples = ConcurrentLinkedQueue<Long>()
        val aliveTtlCount = AtomicInteger(0)
        val expiredTtlCount = AtomicInteger(0)
        val deliveredAckCount = AtomicInteger(0)
        val directDeliveredWithoutTrackerCount = AtomicInteger(0)
        val totalDeliveredLatencyMs = AtomicLong(0L)

        val lastOutboundPacketTimestampMs = AtomicLong(0L)
        val outboundIntervalsMs = ConcurrentLinkedQueue<Long>()
        val configuredLambdaSamples = ConcurrentLinkedQueue<Double>()
        val realMsgCount = AtomicInteger(0)
        val coverDummyCount = AtomicInteger(0)
        val blindRepublishCount = AtomicInteger(0)
        val decoyGetCount = AtomicInteger(0)
        val tombstoneCount = AtomicInteger(0)
        val totalOutboundPackets = AtomicInteger(0)

        val targetPrefixByteCounts = java.util.concurrent.atomic.AtomicIntegerArray(256)
        val totalTargetPrefixSamples = AtomicInteger(0)
        val targetNibbleCounts = java.util.concurrent.atomic.AtomicIntegerArray(16)
        val totalTargetNibbleSamples = AtomicInteger(0)
        val uniqueTargetPrefixes: MutableSet<String> = ConcurrentHashMap.newKeySet<String>()

        val totalEd25519Queries = AtomicInteger(0)
        val totalEd25519NodesQueried = AtomicInteger(0)
        val totalEd25519NodesValid = AtomicInteger(0)

        val networkRttMap = ConcurrentHashMap<String, ConcurrentLinkedQueue<Long>>()

        val chunkTransfersTotal = AtomicInteger(0)
        val chunkTransfersResumed = AtomicInteger(0)
        val chunkTransfersSuccessful = AtomicInteger(0)

        val groupLatencyBySize = ConcurrentHashMap<Int, ConcurrentLinkedQueue<Long>>()
        val groupDeliverySkews = ConcurrentLinkedQueue<Long>()
        val groupMaskingRecords = ConcurrentLinkedQueue<GroupMaskingRecord>()
        val keyRotationConvergenceList = ConcurrentLinkedQueue<Long>()
        val totalGroupMessagesTracked = AtomicInteger(0)
        val totalKeyRotationsTracked = AtomicInteger(0)

        val ttlSamplesHistory = ConcurrentLinkedQueue<TtlSampleEvent>()
        val packetBatteryCurrentSamples = ConcurrentLinkedQueue<Pair<Long, Long>>()

        val badEd25519SigCount = AtomicInteger(0)
        val badAeadTagCount = AtomicInteger(0)
        val seqRollbackCount = AtomicInteger(0)
        val slidingWindowDuplicateCount = AtomicInteger(0)
        val blockedTorColdStartLeaksCount = AtomicInteger(0)
        val otherAnomalyCount = AtomicInteger(0)

        val theoreticalDelaysMs = ConcurrentLinkedQueue<Long>()
        val actualTrafficDelaysMs = ConcurrentLinkedQueue<Long>()
        val wakeUpJittersMs = ConcurrentLinkedQueue<Long>()
        val packetRoleCounts = ConcurrentHashMap<String, AtomicInteger>()

        val putLatencySamples = ConcurrentLinkedQueue<Long>()
        val getLatencySamples = ConcurrentLinkedQueue<Long>()
        val queriedNodesList = ConcurrentLinkedQueue<Int>()
        val totalKrpcTimeouts = AtomicInteger(0)
        val totalDhtOps = AtomicInteger(0)
        val totalPreWarmingHits = AtomicInteger(0)
        val totalPreWarmingAttempts = AtomicInteger(0)
        val totalFastTerminatedOps = AtomicInteger(0)
        val subnet24Counts = ConcurrentHashMap<String, AtomicInteger>()
        val totalSubnetSamples = AtomicInteger(0)

        val deliveryLatencyByLifecycleMap = ConcurrentHashMap<String, ConcurrentLinkedQueue<Long>>()
        val deliveryLatencyByTransportMap = ConcurrentHashMap<String, ConcurrentLinkedQueue<Long>>()
        val coverAckLatencyByLifecycleMap = ConcurrentHashMap<String, ConcurrentLinkedQueue<Long>>()
        val pqcRekeyDurationsMs = ConcurrentLinkedQueue<Long>()
        val groupRotationDurationsMs = ConcurrentLinkedQueue<Long>()

        val transportAccumulators = ConcurrentHashMap<String, PerTransportAccumulator>().apply {
            put("MAINLINE_BEP44", PerTransportAccumulator("MAINLINE_BEP44"))
            put("LIBP2P_KADEMLIA", PerTransportAccumulator("LIBP2P_KADEMLIA"))
        }
        val lastObservedTransportMode = AtomicReference(initialTransportMode)
        val transportRecoveryCount = AtomicInteger(0)
        val offlineDurationsMs = ConcurrentLinkedQueue<Long>()

        fun correlationKey(rawPrefix: String): String {
            val normalized = rawPrefix.lowercase(java.util.Locale.US)
            if (!isRemoteAggregateOnly) return normalized
            return hashWithSalt(normalized.toByteArray(Charsets.UTF_8)).take(16)
        }

        fun entropyBytes(rawTarget: ByteArray): ByteArray {
            if (!isRemoteAggregateOnly) return rawTarget
            val salted = ByteArray(hashSalt.size + rawTarget.size)
            System.arraycopy(hashSalt, 0, salted, 0, hashSalt.size)
            System.arraycopy(rawTarget, 0, salted, hashSalt.size, rawTarget.size)
            return CryptoUtils.sha256(salted)
        }

        private fun hashWithSalt(input: ByteArray): String {
            val salted = ByteArray(hashSalt.size + input.size)
            System.arraycopy(hashSalt, 0, salted, 0, hashSalt.size)
            System.arraycopy(input, 0, salted, hashSalt.size, input.size)
            return CryptoUtils.toHex(CryptoUtils.sha256(salted))
        }

        fun reset(defaultTransportMode: String) {
            hashSalt = CryptoUtils.secureRandomBytes(16)
            eventsCount.set(0)
            firstSendCount.set(0)
            ownRepublishCount.set(0)
            crowdRepublishCount.set(0)
            packetsReceivedCount.set(0)
            ttlSamplesCount.set(0)
            inFlightRepublishes.clear()
            rttSamples.clear()
            aliveTtlCount.set(0)
            expiredTtlCount.set(0)
            deliveredAckCount.set(0)
            directDeliveredWithoutTrackerCount.set(0)
            totalDeliveredLatencyMs.set(0L)
            lastOutboundPacketTimestampMs.set(0L)
            outboundIntervalsMs.clear()
            configuredLambdaSamples.clear()
            realMsgCount.set(0)
            coverDummyCount.set(0)
            blindRepublishCount.set(0)
            decoyGetCount.set(0)
            tombstoneCount.set(0)
            totalOutboundPackets.set(0)
            for (i in 0 until 256) targetPrefixByteCounts.set(i, 0)
            totalTargetPrefixSamples.set(0)
            for (i in 0 until 16) targetNibbleCounts.set(i, 0)
            totalTargetNibbleSamples.set(0)
            uniqueTargetPrefixes.clear()
            totalEd25519Queries.set(0)
            totalEd25519NodesQueried.set(0)
            totalEd25519NodesValid.set(0)
            networkRttMap.clear()
            chunkTransfersTotal.set(0)
            chunkTransfersResumed.set(0)
            chunkTransfersSuccessful.set(0)
            groupLatencyBySize.clear()
            groupDeliverySkews.clear()
            groupMaskingRecords.clear()
            keyRotationConvergenceList.clear()
            totalGroupMessagesTracked.set(0)
            totalKeyRotationsTracked.set(0)
            ttlSamplesHistory.clear()
            packetBatteryCurrentSamples.clear()
            badEd25519SigCount.set(0)
            badAeadTagCount.set(0)
            seqRollbackCount.set(0)
            slidingWindowDuplicateCount.set(0)
            blockedTorColdStartLeaksCount.set(0)
            otherAnomalyCount.set(0)
            theoreticalDelaysMs.clear()
            actualTrafficDelaysMs.clear()
            wakeUpJittersMs.clear()
            packetRoleCounts.clear()
            putLatencySamples.clear()
            getLatencySamples.clear()
            queriedNodesList.clear()
            totalKrpcTimeouts.set(0)
            totalDhtOps.set(0)
            totalPreWarmingHits.set(0)
            totalPreWarmingAttempts.set(0)
            totalFastTerminatedOps.set(0)
            subnet24Counts.clear()
            totalSubnetSamples.set(0)
            deliveryLatencyByLifecycleMap.clear()
            deliveryLatencyByTransportMap.clear()
            coverAckLatencyByLifecycleMap.clear()
            pqcRekeyDurationsMs.clear()
            groupRotationDurationsMs.clear()
            transportAccumulators.clear()
            transportAccumulators["MAINLINE_BEP44"] = PerTransportAccumulator("MAINLINE_BEP44")
            transportAccumulators["LIBP2P_KADEMLIA"] = PerTransportAccumulator("LIBP2P_KADEMLIA")
            lastObservedTransportMode.set(defaultTransportMode)
            transportRecoveryCount.set(0)
            offlineDurationsMs.clear()
        }
    }

    private fun defaultTransportModeName(): String = settingsManager?.transportMode?.value?.name ?: "AUTO_FALLBACK"

    // Strictly isolated per-consent telemetry stores (zero cross-channel data mixing)
    private val localPassiveState = TelemetryMetricsState(isRemoteAggregateOnly = false, defaultTransportModeName())
    private val offlineExperimentState = TelemetryMetricsState(isRemoteAggregateOnly = false, defaultTransportModeName())
    private val remoteAggregateState = TelemetryMetricsState(isRemoteAggregateOnly = true, defaultTransportModeName())

    private val libp2pCorrelationLogs = ConcurrentLinkedQueue<Libp2pCorrelationLogEntry>()

    private fun activeStatsState(): TelemetryMetricsState = when {
        isOfflineExperimentEnabled -> offlineExperimentState
        isRemoteUploadEnabled -> remoteAggregateState
        isLocalMeasurementEnabled -> localPassiveState
        else -> offlineExperimentState
    }

    private fun privacyExportState(): TelemetryMetricsState = when {
        isLocalMeasurementEnabled -> localPassiveState
        isRemoteUploadEnabled -> remoteAggregateState
        else -> offlineExperimentState
    }

    private fun refreshLiveCounters() {
        val state = activeStatsState()
        _eventsCount.value = state.eventsCount.get()
        _firstSendCount.value = state.firstSendCount.get()
        _ownRepublishCount.value = state.ownRepublishCount.get()
        _crowdRepublishCount.value = state.crowdRepublishCount.get()
        _packetsReceivedCount.value = state.packetsReceivedCount.get()
        _ttlSamplesCount.value = state.ttlSamplesCount.get()
        refreshLiveTransportFlows(state)
    }

    private val telemetryDir: File by lazy {
        val base = baseDir
            ?: context?.getExternalFilesDir(null)
            ?: context?.filesDir
            ?: File(System.getProperty("java.io.tmpdir") ?: ".", "pqchat_research_telemetry")
        val dir = File(base, "research_telemetry")
        if (!dir.exists()) dir.mkdirs()
        dir
    }

    /** Unified master telemetry CSV file aggregating packet, TTL, group, and transport events. */
    val masterCsvFile: File by lazy { File(telemetryDir, "research_telemetry_master.csv") }
    /** CSV file recording per-packet outbound and inbound telemetry events. */
    val packetEventsCsvFile: File by lazy { File(telemetryDir, "research_packet_events.csv") }
    /** CSV file recording historical DHT TTL retention probe samples. */
    val ttlSamplesCsvFile: File by lazy { File(telemetryDir, "research_ttl_samples.csv") }
    /** CSV file recording message republish and delivery lifecycle summaries. */
    val republishSummaryCsvFile: File by lazy { File(telemetryDir, "research_republish_analysis.csv") }
    /** CSV file recording periodic device battery, RAM, and DHT bandwidth samples. */
    val resourceProfileCsvFile: File by lazy { File(telemetryDir, "research_resource_profile.csv") }
    /** CSV file recording group chat broadcast, skew, and key rotation telemetry. */
    val groupEventsCsvFile: File by lazy { File(telemetryDir, "research_group_events.csv") }
    /** CSV file recording Poisson inter-packet scheduling delays and wake-up jitter. */
    val trafficIntervalsCsvFile: File by lazy { File(telemetryDir, "research_traffic_intervals.csv") }
    /** CSV file recording Kademlia lookup convergence and `/24` subnet diversity metrics. */
    val kademliaConvergenceCsvFile: File by lazy { File(telemetryDir, "research_kademlia_convergence.csv") }
    /** CSV file recording mitigated adversarial and protocol anomaly events. */
    val adversarialEventsCsvFile: File by lazy { File(telemetryDir, "research_adversarial_events.csv") }
    /** CSV file recording per-operation Mainline BEP-44 vs libp2p Kademlia benchmark events. */
    val transportComparisonCsvFile: File by lazy { File(telemetryDir, "research_transport_comparison.csv") }
    /** CSV file recording per-transport republish calibration and delivery outcomes. */
    val transportRepublishCalibrationCsvFile: File by lazy { File(telemetryDir, "research_transport_republish_calibration.csv") }
    private val exactMetricsDir by lazy {
        File(baseDir ?: context?.noBackupFilesDir ?: telemetryDir, "exact_research")
    }
    private val localStore by lazy {
        LocalEncryptedResearchStore(File(baseDir ?: requireNotNull(context).noBackupFilesDir, "local_research"))
    }
    private val exactMetricsFile by lazy { File(exactMetricsDir, "research_exact_transport_v1.csv") }
    private val exactLock = Any()
    private val exactTotals = LinkedHashMap<String, TransportMeasurementTotals>()
    private val exactRows = ConcurrentLinkedQueue<TransportMeasurement>()
    private val exactRowsReady = Channel<Unit>(Channel.CONFLATED)
    private val pendingMediaFallbacks = LinkedHashMap<Long, Pair<Long, Long>>()

    private val csvLock = Any()
    private val csvRotationSequence = AtomicInteger(0)

    /** Periodic DHT retention sampler monitoring target expiration across republish modes, or null when no [DhtClient] is provided. */
    val ttlSampler: HistoricalTtlSampler? = customTtlSampler ?: if (dhtClient != null) {
        HistoricalTtlSampler(
            dhtClient = dhtClient,
            probeIntervalFlow = settingsManager?.statsProbeIntervalMs,
            resourceProfiler = resourceProfiler,
            networkTypeProvider = { detectCurrentNetworkType() },
            onSampleRecorded = { sample ->
                recordTtlSampleInternal(sample)
            }
        )
    } else null

    private val activeUploadJob = AtomicReference<Job?>(null)

    @Volatile
    private var prevActiveProbesEnabled: Boolean = settingsManager?.activeProbesEnabled?.value == true

    @Volatile
    private var prevRemoteUploadEnabled: Boolean = settingsManager?.isAnonymousStatsEnabled?.value == true

    private val consentListener = AppSettingsManager.ResearchConsentListener { _, probesEnabled, _, remoteEnabled ->
        handleConsentTransition(probesEnabled, remoteEnabled)
    }

    private fun handleConsentTransition(probesEnabled: Boolean, remoteEnabled: Boolean) {
        if (probesEnabled != prevActiveProbesEnabled) {
            prevActiveProbesEnabled = probesEnabled
            if (probesEnabled) {
                ttlSampler?.start { sessionId }
            } else {
                ttlSampler?.stop()
            }
        }
        if (remoteEnabled != prevRemoteUploadEnabled) {
            prevRemoteUploadEnabled = remoteEnabled
            remoteConsentEpoch.incrementAndGet()
            if (remoteEnabled) {
                remoteAggregateState.reset(defaultTransportModeName())
                _remoteSessionId.set(UUID.randomUUID().toString().take(12))
                scope.launch {
                    if (isRemoteUploadEnabled && firebaseSync.isConfigured()) {
                        firebaseSync.ensureAuthenticated()
                    }
                }
            } else {
                cancelActiveUpload("Remote upload consent revoked")
                remoteAggregateState.reset(defaultTransportModeName())
                _remoteSessionId.set(UUID.randomUUID().toString().take(12))
                (firebaseSync as? FirebaseResearchSync)?.resetAuthSession()
            }
        }
        refreshLiveCounters()
    }

    init {
        if (exactResearchBuild) {
            scope.launch {
                for (signal in exactRowsReady) flushExactRows()
            }
        }
        purgeExpiredLocalTraces()

        settingsManager?.addResearchConsentListener(consentListener)
        // Apply persisted initial state without eagerly initializing Firebase or creating CSV files when all consents are OFF
        if (prevActiveProbesEnabled) {
            ttlSampler?.start { sessionId }
        }
        if (prevRemoteUploadEnabled) {
            scope.launch {
                if (isRemoteUploadEnabled && firebaseSync.isConfigured()) {
                    firebaseSync.ensureAuthenticated()
                }
            }
        }

        // Periodic background auto-sync check (every 30 minutes with random jitter, strictly on Wi-Fi and not actively profiling)
        scope.launch {
            while (isActive) {
                val jitter = (-5 * 60 * 1000L..5 * 60 * 1000L).random()
                val nextDelay = (30 * 60 * 1000L + jitter).coerceAtLeast(10 * 60 * 1000L)
                delay(nextDelay)
                purgeExpiredLocalTraces()
                val isProfiling = resourceProfiler?.isProfiling?.value == true
                if (isRemoteUploadEnabled && firebaseSync.isSafeToSync(isProfiling) && firebaseSync.isConfigured()) {
                    try {
                        val capturedEpoch = remoteConsentEpoch.get()
                        val uploadSessionId = remoteSessionId
                        val payloads = computeChunkedSessionPayloads()
                        if (isRemoteUploadEnabled && remoteConsentEpoch.get() == capturedEpoch) {
                            firebaseSync.syncResearchSessionChunks(
                                sessionId = uploadSessionId,
                                payloads = payloads,
                                isManual = false,
                                isConsentStillValid = {
                                    isRemoteUploadEnabled && remoteConsentEpoch.get() == capturedEpoch
                                }
                            )
                        }
                    } catch (_: Exception) {}
                }
            }
        }
    }

    /** Remote upload consent (optional receiver such as Firebase). Default FALSE. */
    val isRemoteUploadEnabled: Boolean
        get() = settingsManager?.isAnonymousStatsEnabled?.value == true

    /** Offline closed-group experiment consent (full local CSVs, DHT retention, libp2p logs; zero Firebase). Default FALSE. */
    val isOfflineExperimentEnabled: Boolean
        get() = settingsManager?.offlineExperimentEnabled?.value == true

    /** True when offline closed-group experiment or optional remote aggregate upload consent is active. */
    val isEnabled: Boolean
        get() = isOfflineExperimentEnabled || isRemoteUploadEnabled

    /** Passive local measurement consent (device-only traces & local export). Default FALSE. */
    val isLocalMeasurementEnabled: Boolean
        get() = settingsManager?.localResearchEnabled?.value == true

    /** Exact measurements require an explicitly configured lab build and local research consent. */
    internal val isExactMeasurementEnabled: Boolean
        get() = exactResearchBuild && isLocalMeasurementEnabled

    private fun recordMeasurement(sample: TransportMeasurement) {
        if (!isExactMeasurementEnabled) return
        synchronized(exactLock) {
            exactTotals.getOrPut(sample.key) { TransportMeasurementTotals() }.add(sample)
            exactRows.add(sample)
        }
        exactRowsReady.trySend(Unit)
    }

    private fun flushExactRows() {
        synchronized(csvLock) {
            if (exactRows.isEmpty() || (!exactMetricsDir.isDirectory && !exactMetricsDir.mkdirs())) return
            while (true) {
                val sample = exactRows.poll() ?: break
                appendCsvRow(exactMetricsFile, TransportMeasurement.CSV_HEADER, sample.toCsvRow())
            }
        }
    }

    internal fun recordFallbackTiming(sample: TransportFallbackTiming) {
        recordMeasurement(TransportMeasurement(
            if (sample.primaryAttempted) MeasurementKind.FALLBACK else MeasurementKind.CIRCUIT_BYPASS,
            sample.packetType, sample.from, sample.to,
            durationNanos = sample.durationNanos,
            handoffNanos = sample.handoffNanos
        ))
    }

    internal fun trackMediaFallback(messageId: Long, startedNanos: Long, failedNanos: Long) {
        if (!isExactMeasurementEnabled) return
        synchronized(exactLock) {
            if (pendingMediaFallbacks.size >= 4096) {
                pendingMediaFallbacks.remove(pendingMediaFallbacks.keys.first())
            }
            pendingMediaFallbacks[messageId] = startedNanos to failedNanos
        }
    }

    internal fun mediaFallbackTiming(messageId: Long, startedDhtNanos: Long): TransportFallbackTiming? {
        val (started, failed) = synchronized(exactLock) { pendingMediaFallbacks.remove(messageId) } ?: return null
        if (!isExactMeasurementEnabled) return null
        return TransportFallbackTiming(
            TransportPacketType.VECTOR_GRAPHIC,
            TransportBackend.LIBP2P_KADEMLIA,
            TransportBackend.MAINLINE_BEP44,
            true,
            startedDhtNanos - started,
            startedDhtNanos - failed
        )
    }

    internal fun recordCoverQueueDelay(packetType: TransportPacketType, durationNanos: Long) {
        recordMeasurement(TransportMeasurement(MeasurementKind.COVER_QUEUE, packetType, durationNanos = durationNanos))
    }

    private fun exactUploadMetrics(): Map<String, Any> {
        if (!isExactMeasurementEnabled || !isRemoteUploadEnabled) return emptyMap()
        return synchronized(exactLock) {
            if (exactTotals.isEmpty()) emptyMap()
            else mapOf(TransportMeasurement.FIREBASE_KEY to exactTotals.mapValues { it.value.toMap() })
        }
    }

    private val localEnabled get() = isLocalMeasurementEnabled

    /** Active DHT retention probe consent (separate from passive measurement & upload). Default FALSE. */
    val isActiveProbesEnabled: Boolean
        get() = settingsManager?.activeProbesEnabled?.value == true

    /** True only when passive local measurement, offline closed-group experiment, or remote upload consent is enabled. */
    val isSamplingNetwork: Boolean
        get() = isLocalMeasurementEnabled || isOfflineExperimentEnabled || isRemoteUploadEnabled

    /** Records an offline/disconnected wait interval (ms) for coarse bucketed export. */
    fun recordOfflineDuration(durationMs: Long) {
        if (!isSamplingNetwork || durationMs < 0L) return
        if (isLocalMeasurementEnabled) localPassiveState.offlineDurationsMs.add(durationMs)
        if (isOfflineExperimentEnabled) offlineExperimentState.offlineDurationsMs.add(durationMs)
        if (isRemoteUploadEnabled) remoteAggregateState.offlineDurationsMs.add(durationMs)
    }

    /** Cancels any in-flight remote telemetry upload immediately (e.g., on consent revocation). */
    fun cancelActiveUpload(reason: String = "Consent revoked") {
        activeUploadJob.getAndSet(null)?.cancel(CancellationException(reason))
    }

    private fun resolveAllResearchStorageDirs(): List<File> {
        val candidates = mutableListOf<File>()
        val explicitBase = baseDir
        if (explicitBase != null) {
            val tel = File(explicitBase, "research_telemetry")
            candidates.add(tel)
            candidates.add(File(tel, "exports"))
            candidates.add(File(explicitBase, "research_exports"))
            candidates.add(File(explicitBase, "exact_research"))
        } else if (context != null) {
            context.getExternalFilesDir(null)?.let { ext ->
                val tel = File(ext, "research_telemetry")
                candidates.add(tel)
                candidates.add(File(tel, "exports"))
            }
            context.filesDir?.let { internal ->
                val tel = File(internal, "research_telemetry")
                candidates.add(tel)
                candidates.add(File(tel, "exports"))
            }
            context.cacheDir?.let { cache ->
                candidates.add(File(cache, "research_exports"))
            }
            context.noBackupFilesDir?.let { nb ->
                candidates.add(File(nb, "exact_research"))
            }
        } else {
            val tmpTel = File(File(System.getProperty("java.io.tmpdir") ?: ".", "pqchat_research_telemetry"), "research_telemetry")
            candidates.add(tmpTel)
            candidates.add(File(tmpTel, "exports"))
            candidates.add(File(tmpTel, "exact_research"))
        }
        return candidates.distinctBy { runCatching { it.canonicalPath }.getOrDefault(it.absolutePath) }
    }

    private fun isPurgeableResearchFile(f: File): Boolean {
        if (!f.isFile) return false
        val name = f.name
        return f.extension.equals("csv", ignoreCase = true) ||
            f.extension.equals("zip", ignoreCase = true) ||
            name.endsWith(".zip.tmp", ignoreCase = true) ||
            name == SESSION_MANIFEST_FILENAME ||
            name == "chunk_manifest.json" ||
            (name.startsWith("pqchat_privacy_export_") && name.endsWith(".json"))
    }

    /**
     * Purges raw local trace files older than the configured retention window (default 7 days)
     * across `getExternalFilesDir`, `filesDir`, `exports`, `cacheDir/research_exports`,
     * `exact_research`, and [LocalEncryptedResearchStore] (including rotated CSVs, ZIPs, and manifests).
     */
    fun purgeExpiredLocalTraces(nowMs: Long = clockProvider()): Int {
        val retentionMs = settingsManager?.localTraceRetentionMs?.value
            ?: AppSettingsManager.DEFAULT_LOCAL_TRACE_RETENTION_MS
        if (retentionMs <= 0L) return 0
        val cutoffMs = nowMs - retentionMs
        var purged = 0
        synchronized(csvLock) {
            for (dir in resolveAllResearchStorageDirs()) {
                if (!dir.exists()) continue
                dir.listFiles { f -> isPurgeableResearchFile(f) }
                    ?.forEach { file ->
                        if (file.lastModified() in 1L..cutoffMs && file.delete()) {
                            purged++
                        }
                    }
            }
        }
        val localBase = baseDir ?: context?.noBackupFilesDir
        if (localBase != null) {
            val localDir = File(localBase, "local_research")
            if (localDir.exists()) {
                purged += localStore.purgeExpiredRawTraces(retentionMs, nowMs)
            }
        }
        return purged
    }

    /** Deletes all offline experiment CSVs, rotated segments, ZIP archives, and manifests and resets offline state. */
    fun purgeOfflineExperimentData(): Int {
        var deleted = 0
        synchronized(csvLock) {
            for (dir in resolveAllResearchStorageDirs()) {
                if (!dir.exists() || dir.name == "exact_research") continue
                dir.listFiles { f -> isPurgeableResearchFile(f) }
                    ?.forEach { file ->
                        if (file.delete()) deleted++
                    }
            }
        }
        libp2pCorrelationLogs.clear()
        offlineExperimentState.reset(defaultTransportModeName())
        refreshLiveCounters()
        return deleted
    }

    /** Deletes all local passive research store traces and exact lab measurement CSVs and resets local passive state. */
    fun purgeLocalPassiveData(): Int {
        var deleted = 0
        val localBase = baseDir ?: context?.noBackupFilesDir
        if (localBase != null) {
            val localDir = File(localBase, "local_research")
            if (localDir.exists()) {
                deleted += localStore.clearAll()
            }
        }
        synchronized(csvLock) {
            if (exactMetricsDir.exists()) {
                exactMetricsDir.listFiles { f -> isPurgeableResearchFile(f) }
                    ?.forEach { file ->
                        if (file.delete()) deleted++
                    }
            }
        }
        synchronized(exactLock) {
            exactTotals.clear()
            exactRows.clear()
            pendingMediaFallbacks.clear()
        }
        localPassiveState.reset(defaultTransportModeName())
        refreshLiveCounters()
        return deleted
    }

    /** Cancels active uploads, rotates remote consent epoch, resets all in-memory states, and deletes all local research files. */
    fun purgeAllResearchData(): Int {
        remoteConsentEpoch.incrementAndGet()
        cancelActiveUpload("All research data purged")
        remoteAggregateState.reset(defaultTransportModeName())
        _remoteSessionId.set(UUID.randomUUID().toString().take(12))
        (firebaseSync as? FirebaseResearchSync)?.resetAuthSession()
        activeProbeSamplesRecorded.set(0)
        val deleted = purgeOfflineExperimentData() + purgeLocalPassiveData()
        refreshLiveCounters()
        return deleted
    }

    /**
     * Builds a privacy-preserving aggregate export containing ONLY latency histograms,
     * delivery outcomes, resource costs, and coarse offline duration buckets.
     * Contains ZERO cross-device target/group prefixes and ZERO exact wall-clock timestamps.
     */
    fun buildPrivacyPreservingExport(): PrivacyPreservingResearchExport = buildPrivacyPreservingExport(privacyExportState())

    private fun buildPrivacyPreservingExport(state: TelemetryMetricsState): PrivacyPreservingResearchExport {
        val hw = computeHardwareStats(state)
        val retentionHours = (
            settingsManager?.localTraceRetentionMs?.value
                ?: AppSettingsManager.DEFAULT_LOCAL_TRACE_RETENTION_MS
        ) / (60L * 60L * 1000L)

        val e2eLatencies = mutableListOf<Long>()
        state.deliveryLatencyByLifecycleMap.values.forEach { q -> e2eLatencies.addAll(q) }
        if (e2eLatencies.isEmpty()) {
            e2eLatencies.addAll(state.rttSamples)
        }

        val totalSent = state.firstSendCount.get()
        val delivered = state.deliveredAckCount.get() + state.directDeliveredWithoutTrackerCount.get()
        val pending = state.inFlightRepublishes.size
        val failed = (totalSent - delivered - pending).coerceAtLeast(0)

        return PrivacyPreservingResearchExport(
            schemaVersion = 2,
            exportCohortBucket = "local_aggregate_v2",
            putLatencyHistogram = LatencyHistogram.fromSamplesMs(state.putLatencySamples),
            getLatencyHistogram = LatencyHistogram.fromSamplesMs(state.getLatencySamples),
            e2eDeliveryLatencyHistogram = LatencyHistogram.fromSamplesMs(e2eLatencies),
            deliveryOutcomes = DeliveryOutcomeSummary(
                totalSent = totalSent,
                deliveredCount = delivered,
                failedCount = failed,
                pendingCount = pending,
                ownRepublishCount = state.ownRepublishCount.get(),
                crowdRepublishCount = state.crowdRepublishCount.get(),
                ttlAliveCount = state.aliveTtlCount.get(),
                ttlExpiredCount = state.expiredTtlCount.get()
            ),
            resourceCosts = ResourceCostSummary(
                batteryDrainUahPerHour = hw.batteryDrainUahPerHour,
                energyOverheadUahPerDeliveredMsg = hw.energyOverheadUahPerDeliveredMsg,
                udpTxBytesPerHour = hw.udpTxBytesPerHour.toDouble(),
                udpRxBytesPerHour = hw.udpRxBytesPerHour.toDouble(),
                localTraceRetentionHours = retentionHours
            ),
            offlineDurationHistogram = OfflineDurationHistogram.fromDurationsMs(state.offlineDurationsMs)
        )
    }

    /** Generates a human-inspectable preview of the exact privacy-preserving export payload. */
    fun previewPrivacyPreservingExport(): ExportPreview = buildPrivacyPreservingExport().toExportPreview()

    /**
     * Writes the privacy-preserving aggregate export locally as JSON without requiring
     * Google Play Services or Firebase.
     */
    fun exportLocalPrivacyPreservingReport(outputDir: File = telemetryDir): File {
        outputDir.mkdirs()
        val json = buildPrivacyPreservingExport().toJsonString()
        val outFile = File(outputDir, "pqchat_privacy_export_${UUID.randomUUID().toString().take(8)}.json")
        outFile.writeText(json, Charsets.UTF_8)
        return outFile
    }

    /** Observable flag indicating whether a local encrypted-store CSV write failed. */
    val localWriteFailed get() = localStore.writeFailed

    /** Creates an Android `ACTION_SEND` intent sharing an AES-256 encrypted ZIP snapshot of [localStore] traces. */
    suspend fun encryptedShareIntent(context: Context, password: CharArray): Intent = withContext(Dispatchers.IO) {
        val archive = localStore.export(context.cacheDir, password)
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", archive)
        Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = android.content.ClipData.newRawUri("Encrypted research samples", uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    /** Detects the active network transport category (`TOR_SOCKS5`, `WIFI`, `LTE_CELLULAR`, `VPN`, `ETHERNET`, or `UNKNOWN`). */
    fun detectCurrentNetworkType(): String {
        if (dhtClient?.isTorRoutingActive == true) {
            return "TOR_SOCKS5"
        }
        val ctx = context ?: return "UNKNOWN"
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            val net = cm?.activeNetwork
            val caps = cm?.getNetworkCapabilities(net)
            when {
                caps == null -> "UNKNOWN"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "LTE_CELLULAR"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
                else -> "UNKNOWN"
            }
        } catch (_: Throwable) {
            "UNKNOWN"
        }
    }

    private fun initCsvFiles() {
        synchronized(csvLock) {
            if (!masterCsvFile.exists()) masterCsvFile.writeText(ResearchCsvSchema.MASTER_CSV_HEADER + "\n")
            if (!packetEventsCsvFile.exists()) packetEventsCsvFile.writeText(PacketTelemetryEvent.CSV_HEADER + "\n")
            if (!ttlSamplesCsvFile.exists()) ttlSamplesCsvFile.writeText(TtlSampleEvent.CSV_HEADER + "\n")
            if (!republishSummaryCsvFile.exists()) republishSummaryCsvFile.writeText(RepublishAnalysisSummary.CSV_HEADER + "\n")
            if (!resourceProfileCsvFile.exists()) {
                resourceProfileCsvFile.writeText(org.pqchat.dht.debug.AndroidResourceProfiler.ResourceSample.CSV_HEADER + "\n")
            }
            if (!groupEventsCsvFile.exists()) {
                groupEventsCsvFile.writeText(GroupTelemetryEvent.CSV_HEADER + "\n")
            }
            if (!trafficIntervalsCsvFile.exists()) {
                trafficIntervalsCsvFile.writeText(TrafficIntervalEvent.CSV_HEADER + "\n")
            }
            if (!kademliaConvergenceCsvFile.exists()) {
                kademliaConvergenceCsvFile.writeText(DhtConvergenceEvent.CSV_HEADER + "\n")
            }
            if (!adversarialEventsCsvFile.exists()) {
                adversarialEventsCsvFile.writeText(AdversarialTelemetryEvent.CSV_HEADER + "\n")
            }
            if (!transportComparisonCsvFile.exists()) {
                transportComparisonCsvFile.writeText(TransportBenchmarkEvent.CSV_HEADER + "\n")
            }
            if (!transportRepublishCalibrationCsvFile.exists()) {
                transportRepublishCalibrationCsvFile.writeText(TransportRepublishCalibrationEvent.CSV_HEADER + "\n")
            }
        }
    }

    /** Records coding dimensions and observed recovery without a target or payload identifier. */
    fun recordAttachmentRecovery(dataShards: Int, totalShards: Int, receivedShards: Int, usedParity: Boolean) {
        val recovery = if (usedParity) "PARITY_ASSISTED" else "DATA_COMPLETE"
        recordPacketEvent(
            role = PacketRole.ATTACHMENT_RECOVERY,
            target = ByteArray(0),
            seqNum = 0,
            payloadBytes = 0,
            nodesQueried = 0,
            nodesResponded = 0,
            lookupHops = 0,
            errorCode = "${recovery}_K${dataShards}_N${totalShards}_SHARDS${receivedShards}"
        )
    }

    /**
     * Records an outbound or inbound packet event.
     */
    fun recordPacketEvent(
        role: PacketRole,
        target: ByteArray,
        seqNum: Long = 1L,
        payloadBytes: Int = 900,
        rttMs: Long = 0L,
        nodesQueried: Int = dhtClient?.lastNodesQueried ?: 0,
        nodesResponded: Int = dhtClient?.lastNodesResponded ?: 0,
        lookupHops: Int = dhtClient?.lastLookupHops ?: 0,
        success: Boolean = true,
        republishAttempt: Int = 0,
        messageAgeMs: Long = 0L,
        networkType: String? = null,
        pollingState: String? = null,
        replicationK: Int? = null,
        poissonLambda: Double? = null,
        batteryCurrentUa: Long? = null,
        batteryLevelPct: Int? = null,
        errorCode: String? = null,
        timestampEpochMs: Long = clockProvider()
    ) {
        val localOn = isLocalMeasurementEnabled
        val probesOn = isActiveProbesEnabled
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!localOn && !probesOn && !offlineOn && !remoteOn) return

        val now = timestampEpochMs
        // Independent active DHT retention probes tracking (works even if all other 3 consents are OFF)
        if (probesOn && target.isNotEmpty()) {
            when (role) {
                PacketRole.FIRST_SEND -> ttlSampler?.trackPacket(
                    target = target,
                    initialPutEpochMs = now,
                    republishActive = true,
                    republishMode = RepublishMode.OWN_REPUBLISH
                )

                PacketRole.CROWD_REPUBLISH -> ttlSampler?.trackPacket(
                    target = target,
                    initialPutEpochMs = now,
                    republishActive = true,
                    republishMode = RepublishMode.CROWD_REPUBLISH
                )

                else -> {}
            }
        }
        if (!localOn && !offlineOn && !remoteOn) return

        val targetPrefix = CryptoUtils.toHex(target).take(8)
        val resolvedNetworkType = networkType ?: detectCurrentNetworkType()
        val resolvedPollingState = pollingState ?: (resourceProfiler?.getPollingState() ?: "UNKNOWN")
        val resolvedReplicationK = replicationK ?: (dhtClient?.replicationK ?: 8)
        val resolvedPoissonLambda = poissonLambda ?: (resourceProfiler?.getPoissonLambda() ?: (1.0 / 480.0))
        val resolvedBatteryCurrentUa = batteryCurrentUa ?: (resourceProfiler?.queryBatteryCurrentNowUa() ?: 0L)
        val resolvedBatteryLevelPct = batteryLevelPct ?: (resourceProfiler?.queryBatteryLevelPercent() ?: 100)

        val event = PacketTelemetryEvent(
            sessionId = sessionId,
            timestampEpochMs = now,
            role = role,
            targetPrefix = targetPrefix,
            seqNum = seqNum,
            payloadBytes = payloadBytes,
            rttMs = rttMs,
            nodesQueried = nodesQueried,
            nodesResponded = nodesResponded,
            lookupHops = lookupHops,
            success = success,
            republishAttempt = republishAttempt,
            messageAgeMs = messageAgeMs,
            networkType = resolvedNetworkType,
            pollingState = resolvedPollingState,
            replicationK = resolvedReplicationK,
            poissonLambda = resolvedPoissonLambda,
            batteryCurrentUa = resolvedBatteryCurrentUa,
            batteryLevelPct = resolvedBatteryLevelPct,
            errorCode = errorCode
        )

        if (localOn) {
            localStore.record(event)
            recordPacketEventIntoState(
                state = localPassiveState,
                role = role,
                target = target,
                targetPrefix = targetPrefix,
                now = now,
                rttMs = rttMs,
                nodesQueried = nodesQueried,
                nodesResponded = nodesResponded,
                resolvedNetworkType = resolvedNetworkType,
                resolvedPoissonLambda = resolvedPoissonLambda,
                resolvedBatteryCurrentUa = resolvedBatteryCurrentUa
            )
        }
        if (offlineOn) {
            recordPacketEventIntoState(
                state = offlineExperimentState,
                role = role,
                target = target,
                targetPrefix = targetPrefix,
                now = now,
                rttMs = rttMs,
                nodesQueried = nodesQueried,
                nodesResponded = nodesResponded,
                resolvedNetworkType = resolvedNetworkType,
                resolvedPoissonLambda = resolvedPoissonLambda,
                resolvedBatteryCurrentUa = resolvedBatteryCurrentUa
            )
            appendCsvRow(
                packetEventsCsvFile,
                PacketTelemetryEvent.CSV_HEADER,
                event.toCsvRow(),
                alsoMaster = true,
                masterRow = event.toMasterCsvRow()
            )
        }
        if (remoteOn) {
            recordPacketEventIntoState(
                state = remoteAggregateState,
                role = role,
                target = target,
                targetPrefix = targetPrefix,
                now = now,
                rttMs = rttMs,
                nodesQueried = nodesQueried,
                nodesResponded = nodesResponded,
                resolvedNetworkType = resolvedNetworkType,
                resolvedPoissonLambda = resolvedPoissonLambda,
                resolvedBatteryCurrentUa = resolvedBatteryCurrentUa
            )
        }
        refreshLiveCounters()
    }

    private fun recordPacketEventIntoState(
        state: TelemetryMetricsState,
        role: PacketRole,
        target: ByteArray,
        targetPrefix: String,
        now: Long,
        rttMs: Long,
        nodesQueried: Int,
        nodesResponded: Int,
        resolvedNetworkType: String,
        resolvedPoissonLambda: Double,
        resolvedBatteryCurrentUa: Long
    ) {
        if (rttMs > 0L && state.rttSamples.size < 2000) {
            state.rttSamples.add(rttMs)
        }
        if (resolvedPoissonLambda > 0.0 && state.configuredLambdaSamples.size < 5000) {
            state.configuredLambdaSamples.add(resolvedPoissonLambda)
        }
        if (resolvedBatteryCurrentUa != 0L && state.packetBatteryCurrentSamples.size < 5000) {
            state.packetBatteryCurrentSamples.add(now to resolvedBatteryCurrentUa)
        }
        state.packetRoleCounts.computeIfAbsent(role.name) { AtomicInteger(0) }.incrementAndGet()

        val isOutbound = role in setOf(
            PacketRole.FIRST_SEND,
            PacketRole.GROUP_FAN_OUT,
            PacketRole.OWN_REPUBLISH,
            PacketRole.CROWD_REPUBLISH,
            PacketRole.TOMBSTONE_SENT,
            PacketRole.COVER_ACK_SENT,
            PacketRole.COVER_DUMMY_SENT,
            PacketRole.POLL_BATCH_REAL,
            PacketRole.POLL_BATCH_DECOY,
            PacketRole.DECOY_GET
        )
        if (isOutbound) {
            state.totalOutboundPackets.incrementAndGet()
            when (role) {
                PacketRole.FIRST_SEND, PacketRole.GROUP_FAN_OUT, PacketRole.POLL_BATCH_REAL -> state.realMsgCount.incrementAndGet()
                PacketRole.COVER_DUMMY_SENT -> state.coverDummyCount.incrementAndGet()
                PacketRole.CROWD_REPUBLISH -> state.blindRepublishCount.incrementAndGet()
                PacketRole.DECOY_GET, PacketRole.POLL_BATCH_DECOY -> state.decoyGetCount.incrementAndGet()
                PacketRole.TOMBSTONE_SENT -> state.tombstoneCount.incrementAndGet()
                else -> {}
            }
            val prevOutbound = state.lastOutboundPacketTimestampMs.getAndSet(now)
            if (prevOutbound > 0L && now >= prevOutbound) {
                val interval = now - prevOutbound
                if (state.outboundIntervalsMs.size < 10_000) {
                    state.outboundIntervalsMs.add(interval)
                }
            }
        }

        if (target.isNotEmpty()) {
            val entropySrc = state.entropyBytes(target)
            val entropyHex = CryptoUtils.toHex(entropySrc).take(8)
            val firstByte = entropySrc[0].toInt() and 0xFF
            state.targetPrefixByteCounts.incrementAndGet(firstByte)
            state.totalTargetPrefixSamples.incrementAndGet()
            if (state.uniqueTargetPrefixes.size < 50_000) {
                state.uniqueTargetPrefixes.add(entropyHex)
            }
            for (ch in entropyHex) {
                val nibble = ch.digitToIntOrNull(16)
                if (nibble != null) {
                    state.targetNibbleCounts.incrementAndGet(nibble)
                    state.totalTargetNibbleSamples.incrementAndGet()
                }
            }
        }

        if (nodesQueried > 0) {
            state.totalEd25519Queries.incrementAndGet()
            state.totalEd25519NodesQueried.addAndGet(nodesQueried)
            state.totalEd25519NodesValid.addAndGet(nodesResponded.coerceAtLeast(0))
        }

        if (rttMs > 0L) {
            val netList = state.networkRttMap.computeIfAbsent(resolvedNetworkType) { ConcurrentLinkedQueue() }
            if (netList.size < 2000) {
                netList.add(rttMs)
            }
        }

        val corrKey = state.correlationKey(targetPrefix)
        state.eventsCount.incrementAndGet()
        when (role) {
            PacketRole.FIRST_SEND -> {
                state.firstSendCount.incrementAndGet()
                state.inFlightRepublishes[corrKey] = InFlightTracker(corrKey, now)
            }
            PacketRole.OWN_REPUBLISH -> {
                state.ownRepublishCount.incrementAndGet()
                val tracker = state.inFlightRepublishes[corrKey]
                if (tracker != null) {
                    val attempt = tracker.republishAttempts.incrementAndGet()
                    if (attempt == 1) {
                        tracker.timeToFirstRepublishMs = (now - tracker.initialSentMs).coerceAtLeast(0L)
                    }
                }
            }
            PacketRole.CROWD_REPUBLISH -> {
                state.crowdRepublishCount.incrementAndGet()
                state.inFlightRepublishes[corrKey]?.crowdRelayed = true
            }
            PacketRole.PACKET_RECEIVED -> {
                state.packetsReceivedCount.incrementAndGet()
            }
            else -> {}
        }
    }

    /**
     * Records a Decoy Target query emitted to camouflage real contact rendezvous.
     */
    fun recordDecoyGet(
        target: ByteArray,
        rttMs: Long = 0L,
        nodesQueried: Int = 0,
        nodesResponded: Int = 0
    ) {
        recordPacketEvent(
            role = PacketRole.DECOY_GET,
            target = target,
            rttMs = rttMs,
            nodesQueried = nodesQueried,
            nodesResponded = nodesResponded,
            success = true
        )
    }

    /**
     * Records block/chunk transfer telemetry for multi-frame media resumption analysis.
     */
    fun recordChunkTransfer(wasResumed: Boolean, wasSuccessful: Boolean) {
        if (!isEnabled) return
        val targets = buildList {
            if (isOfflineExperimentEnabled) add(offlineExperimentState)
            if (isRemoteUploadEnabled) add(remoteAggregateState)
        }
        for (state in targets) {
            state.chunkTransfersTotal.incrementAndGet()
            if (wasResumed) {
                state.chunkTransfersResumed.incrementAndGet()
                if (wasSuccessful) {
                    state.chunkTransfersSuccessful.incrementAndGet()
                }
            }
        }
    }

    /**
     * Records group chat message fan-out delivery latency, skew, and recipient masking properties.
     */
    fun recordGroupMessageDelivery(
        groupId: ByteArray,
        groupSizeM: Int,
        latencyMs: Long,
        fanOutSkewMs: Long = 0L,
        epoch: Long = 1L,
        uniqueTargetCount: Int = groupSizeM,
        interleavedCoverCount: Int = 0
    ) {
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return

        val prefix = CryptoUtils.toHex(groupId).take(8)
        val event = GroupTelemetryEvent(
            sessionId = sessionId,
            timestampEpochMs = clockProvider(),
            eventType = if (fanOutSkewMs > 0L) "FAN_OUT_SKEW" else "BROADCAST",
            groupIdPrefix = prefix,
            groupSizeM = groupSizeM,
            latencyMs = latencyMs,
            fanOutSkewMs = fanOutSkewMs,
            epoch = epoch,
            uniqueTargetCount = uniqueTargetCount,
            interleavedCoverCount = interleavedCoverCount
        )
        val decorrelation = event.targetDecorrelationRatio
        val coverRatio = event.coverPaddingRatio
        val temporalDispersion = if (groupSizeM <= 1) {
            1.0
        } else {
            1.0 - kotlin.math.exp(-fanOutSkewMs.coerceAtLeast(0L).toDouble() / 1000.0)
        }
        val burstMasking = maxOf(coverRatio, temporalDispersion)
        val maskingCoeff = (decorrelation * (0.5 + 0.5 * burstMasking)).coerceIn(0.0, 1.0)
        val record = GroupMaskingRecord(
            groupSizeM = groupSizeM,
            uniqueTargetCount = uniqueTargetCount,
            interleavedCoverCount = interleavedCoverCount,
            fanOutSkewMs = fanOutSkewMs,
            decorrelationScore = decorrelation,
            coverPaddingRatio = coverRatio,
            maskingCoefficient = maskingCoeff
        )
        fun apply(state: TelemetryMetricsState) {
            state.totalGroupMessagesTracked.incrementAndGet()
            state.groupLatencyBySize.computeIfAbsent(groupSizeM) { ConcurrentLinkedQueue() }.add(latencyMs)
            if (fanOutSkewMs > 0L) {
                state.groupDeliverySkews.add(fanOutSkewMs)
            }
            if (state.groupMaskingRecords.size < 5000) {
                state.groupMaskingRecords.add(record)
            }
        }
        if (offlineOn) {
            apply(offlineExperimentState)
            appendCsvRow(groupEventsCsvFile, GroupTelemetryEvent.CSV_HEADER, event.toCsvRow(), alsoMaster = true, masterRow = event.toMasterCsvRow())
        }
        if (remoteOn) {
            apply(remoteAggregateState)
        }
    }

    /**
     * Records group key rotation convergence time (GROUP_SUBTYPE_REKEY).
     */
    fun recordKeyRotationConvergence(
        groupId: ByteArray,
        groupSizeM: Int,
        convergenceMs: Long,
        epoch: Long = 1L
    ) {
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return
        if (offlineOn) {
            offlineExperimentState.totalKeyRotationsTracked.incrementAndGet()
            offlineExperimentState.keyRotationConvergenceList.add(convergenceMs)
            val prefix = CryptoUtils.toHex(groupId).take(8)
            val event = GroupTelemetryEvent(
                sessionId = sessionId,
                timestampEpochMs = clockProvider(),
                eventType = "KEY_ROTATION",
                groupIdPrefix = prefix,
                groupSizeM = groupSizeM,
                latencyMs = convergenceMs,
                keyRotationConvergenceMs = convergenceMs,
                epoch = epoch
            )
            appendCsvRow(groupEventsCsvFile, GroupTelemetryEvent.CSV_HEADER, event.toCsvRow(), alsoMaster = true, masterRow = event.toMasterCsvRow())
        }
        if (remoteOn) {
            remoteAggregateState.totalKeyRotationsTracked.incrementAndGet()
            remoteAggregateState.keyRotationConvergenceList.add(convergenceMs)
        }
    }

    /**
     * Records delivery ACK confirmation for a previously sent message.
     */
    fun recordDeliveryAck(
        target: ByteArray,
        deliveredEpochMs: Long = clockProvider()
    ) {
        val prefix = CryptoUtils.toHex(target).take(8)
        if (isOfflineExperimentEnabled) {
            recordDeliveryAckIntoState(offlineExperimentState, prefix, deliveredEpochMs, writeCsv = true)
        }
        if (isRemoteUploadEnabled) {
            recordDeliveryAckIntoState(remoteAggregateState, prefix, deliveredEpochMs, writeCsv = false)
        }
    }

    private fun recordDeliveryAckIntoState(
        state: TelemetryMetricsState,
        rawPrefix: String,
        deliveredEpochMs: Long,
        writeCsv: Boolean
    ): Boolean {
        val corrKey = state.correlationKey(rawPrefix)
        val tracker = state.inFlightRepublishes.remove(corrKey) ?: return false

        val latency = (deliveredEpochMs - tracker.initialSentMs).coerceAtLeast(0L)
        state.deliveredAckCount.incrementAndGet()
        state.totalDeliveredLatencyMs.addAndGet(latency)

        val calEvent = TransportRepublishCalibrationEvent(
            targetPrefix = if (writeCsv) rawPrefix else "",
            sessionId = if (writeCsv) sessionId else remoteSessionId,
            transportBackend = tracker.transportBackend,
            republishMode = if (tracker.crowdRelayed) RepublishMode.CROWD_REPUBLISH else RepublishMode.OWN_REPUBLISH,
            configuredRepublishIntervalMs = settingsManager?.intervalRepublishTier1?.value
                ?: org.pqchat.dht.data.settings.DefaultRepublishConfig.TIER1_INTERVAL,
            initialSentEpochMs = if (writeCsv) tracker.initialSentMs else 0L,
            deliveredEpochMs = if (writeCsv) deliveredEpochMs else -1L,
            isDelivered = true,
            totalRepublishes = tracker.republishAttempts.get(),
            e2eDeliveryLatencyMs = latency,
            finalKAlive = dhtClient?.lastNodesResponded?.coerceAtLeast(1) ?: 1,
            replicationK = dhtClient?.replicationK ?: 8,
            finalStatus = "DELIVERED"
        )
        if (writeCsv) {
            val summary = RepublishAnalysisSummary(
                messagePrefix = rawPrefix,
                sessionId = sessionId,
                initialSentEpochMs = tracker.initialSentMs,
                deliveredEpochMs = deliveredEpochMs,
                isDelivered = true,
                totalRepublishes = tracker.republishAttempts.get(),
                timeToFirstRepublishMs = tracker.timeToFirstRepublishMs,
                endToEndDeliveryLatencyMs = latency,
                crowdRelayed = tracker.crowdRelayed,
                finalStatus = "DELIVERED"
            )
            appendCsvRow(republishSummaryCsvFile, RepublishAnalysisSummary.CSV_HEADER, summary.toCsvRow(), alsoMaster = true, masterRow = summary.toMasterCsvRow())
        }
        recordTransportDeliveryMetricsIntoState(state, calEvent, writeCsv = writeCsv)
        return true
    }

    /** Enriches and records a historical DHT [TtlSampleEvent] strictly into consented isolated channels. */
    fun recordTtlSample(sample: TtlSampleEvent) {
        val localOn = isLocalMeasurementEnabled
        val probesOn = isActiveProbesEnabled
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (probesOn) {
            activeProbeSamplesRecorded.incrementAndGet()
        }
        if (localOn) {
            localStore.record(sample)
        }
        if (!localOn && !offlineOn && !remoteOn) return

        val enriched = if (sample.networkType == "UNKNOWN" || sample.pollingState == "UNKNOWN") {
            sample.copy(
                networkType = if (sample.networkType == "UNKNOWN") detectCurrentNetworkType() else sample.networkType,
                pollingState = if (sample.pollingState == "UNKNOWN") (resourceProfiler?.getPollingState() ?: "UNKNOWN") else sample.pollingState,
                replicationK = if (sample.replicationK == 8 && (dhtClient?.replicationK ?: 8) != 8) (dhtClient?.replicationK ?: 8) else sample.replicationK,
                poissonLambda = if (sample.poissonLambda == (1.0 / 480.0) && resourceProfiler != null) resourceProfiler.getPoissonLambda() else sample.poissonLambda,
                batteryCurrentUa = if (sample.batteryCurrentUa == 0L && resourceProfiler != null) resourceProfiler.queryBatteryCurrentNowUa() else sample.batteryCurrentUa,
                batteryLevelPct = if (sample.batteryLevelPct == -1 && resourceProfiler != null) resourceProfiler.queryBatteryLevelPercent() else sample.batteryLevelPct
            )
        } else {
            sample
        }

        if (localOn) {
            recordTtlSampleIntoState(localPassiveState, enriched, writeCsv = false)
        }
        if (offlineOn) {
            recordTtlSampleIntoState(offlineExperimentState, enriched, writeCsv = true)
        }
        if (remoteOn) {
            val sanitized = enriched.copy(
                sampleId = "",
                sessionId = remoteSessionId,
                timestampEpochMs = 0L,
                isoTimestamp = "",
                targetPrefix = "",
                initialPutEpochMs = 0L
            )
            recordTtlSampleIntoState(remoteAggregateState, sanitized, writeCsv = false)
        }
        refreshLiveCounters()
    }

    private fun recordTtlSampleIntoState(state: TelemetryMetricsState, enriched: TtlSampleEvent, writeCsv: Boolean) {
        state.ttlSamplesCount.incrementAndGet()
        if (enriched.isAlive) {
            state.aliveTtlCount.incrementAndGet()
        } else {
            state.expiredTtlCount.incrementAndGet()
        }
        if (state.ttlSamplesHistory.size < 10_000) {
            state.ttlSamplesHistory.add(enriched)
        }
        if (!writeCsv) return
        appendCsvRow(ttlSamplesCsvFile, TtlSampleEvent.CSV_HEADER, enriched.toCsvRow(), alsoMaster = true, masterRow = enriched.toMasterCsvRow())
        if (enriched.confirmedLifespanMinutes != null) {
            val cal = TransportRepublishCalibrationEvent(
                targetPrefix = enriched.targetPrefix,
                sessionId = sessionId,
                transportBackend = enriched.transportBackend,
                republishMode = enriched.republishMode,
                configuredRepublishIntervalMs = if (enriched.republishActive) {
                    settingsManager?.intervalRepublishTier1?.value
                        ?: org.pqchat.dht.data.settings.DefaultRepublishConfig.TIER1_INTERVAL
                } else 0L,
                initialSentEpochMs = enriched.initialPutEpochMs,
                deliveredEpochMs = -1L,
                isDelivered = false,
                totalRepublishes = 0,
                e2eDeliveryLatencyMs = 0L,
                confirmedLifespanMinutes = enriched.confirmedLifespanMinutes,
                finalKAlive = enriched.kAlive,
                replicationK = enriched.replicationK,
                finalStatus = if (enriched.isAlive) "ALIVE" else "EXPIRED"
            )
            appendCsvRow(
                transportRepublishCalibrationCsvFile,
                TransportRepublishCalibrationEvent.CSV_HEADER,
                cal.toCsvRow()
            )
        }
    }

    /**
     * Records a comparative transport operation sample (Mainline BEP-44 vs libp2p Kademlia)
     * strictly gated behind [isEnabled] opt-in and isolated per consent channel.
     */
    fun recordTransportOperation(
        sample: org.pqchat.dht.network.transport.TransportOperationSample
    ) {
        if (isExactMeasurementEnabled && sample.republishAttempt == 0 &&
            sample.packetType != TransportPacketType.COVER_AND_BACKGROUND
        ) {
            val kind = when (sample.operation) {
                "PUT", "PUT_PRESIGNED", "FRAGMENTED_DHT_PUT" -> MeasurementKind.PACKET_WRITE
                "DIRECT_PUT", "DIRECT_MEDIA_PUT" -> MeasurementKind.DIRECT_ACK
                else -> null
            }
            if (kind != null && sample.rttMs >= 0L) {
                recordMeasurement(TransportMeasurement(
                    kind, sample.packetType, to = sample.backend, success = sample.success,
                    durationNanos = java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(sample.rttMs)
                ))
            }
        }
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return

        if (offlineOn) {
            recordTransportOperationIntoState(offlineExperimentState, sample, writeCsvAndLogs = true)
        }
        if (remoteOn) {
            recordTransportOperationIntoState(remoteAggregateState, sample, writeCsvAndLogs = false)
        }
        refreshLiveCounters()
    }

    private fun recordTransportOperationIntoState(
        state: TelemetryMetricsState,
        sample: org.pqchat.dht.network.transport.TransportOperationSample,
        writeCsvAndLogs: Boolean
    ) {
        val backendName = sample.backend.wireName
        state.lastObservedTransportMode.set(sample.configuredMode.name)
        val acc = state.transportAccumulators.computeIfAbsent(backendName) { PerTransportAccumulator(backendName) }

        acc.totalOps.incrementAndGet()
        val opUpper = sample.operation.uppercase(java.util.Locale.US)
        when {
            opUpper.startsWith("GET") -> {
                acc.getOps.incrementAndGet()
                if (sample.success) acc.getSuccessOps.incrementAndGet()
                if (sample.rttMs >= 0L && acc.getRttSamples.size < 5000) acc.getRttSamples.add(sample.rttMs)
            }
            opUpper.startsWith("REPUBLISH") || sample.republishAttempt > 0 -> {
                acc.republishOps.incrementAndGet()
                acc.putOps.incrementAndGet()
                if (sample.success) acc.putSuccessOps.incrementAndGet()
                if (sample.rttMs >= 0L && acc.putRttSamples.size < 5000) acc.putRttSamples.add(sample.rttMs)
            }
            else -> {
                acc.putOps.incrementAndGet()
                if (sample.success) acc.putSuccessOps.incrementAndGet()
                if (sample.rttMs >= 0L && acc.putRttSamples.size < 5000) acc.putRttSamples.add(sample.rttMs)
            }
        }

        if (sample.success) {
            acc.successfulOps.incrementAndGet()
        } else {
            acc.failedOps.incrementAndGet()
            val errBucket = classifyTransportError(sample.errorCode)
            acc.errorBreakdown.computeIfAbsent(errBucket) { AtomicInteger(0) }.incrementAndGet()
        }

        if (sample.wasFallback) {
            acc.fallbackTriggeredCount.incrementAndGet()
            if (sample.success) acc.fallbackSuccessCount.incrementAndGet()
        }
        if (sample.configuredMode == org.pqchat.dht.network.transport.TransportMode.DUAL_STACK_RACE) {
            acc.raceParticipatedCount.incrementAndGet()
            if (sample.raceWinner) acc.raceWinCount.incrementAndGet()
        }
        if (sample.usedCircuitRelay) {
            acc.circuitRelayUsageCount.incrementAndGet()
        }
        if (sample.nodesQueried > 0 && acc.nodesQueriedSamples.size < 5000) acc.nodesQueriedSamples.add(sample.nodesQueried)
        if (acc.nodesRespondedSamples.size < 5000) acc.nodesRespondedSamples.add(sample.nodesResponded.coerceAtLeast(0))
        if (sample.lookupHops > 0 && acc.lookupHopsSamples.size < 5000) acc.lookupHopsSamples.add(sample.lookupHops)

        if (sample.success && (opUpper == "PUT" || opUpper == "PUT_PRESIGNED")) {
            val corrKey = state.correlationKey(sample.targetPrefix)
            state.inFlightRepublishes[corrKey]?.transportBackend = backendName
        }

        if (!writeCsvAndLogs) return
        val netType = detectCurrentNetworkType()
        val pollState = resourceProfiler?.getPollingState() ?: "UNKNOWN"
        val k = dhtClient?.replicationK ?: 8
        val chunkCount = ((sample.payloadBytes.coerceAtLeast(1) + 899) / 900).coerceAtLeast(1)
        val event = TransportBenchmarkEvent(
            sessionId = sessionId,
            timestampEpochMs = sample.timestampEpochMs,
            transportBackend = backendName,
            configuredMode = sample.configuredMode.name,
            operation = sample.operation,
            targetPrefix = sample.targetPrefix,
            seqNum = sample.seqNum,
            payloadBytes = sample.payloadBytes,
            rttMs = sample.rttMs,
            success = sample.success,
            wasFallback = sample.wasFallback,
            raceWinner = sample.raceWinner,
            nodesQueried = sample.nodesQueried,
            nodesResponded = sample.nodesResponded,
            lookupHops = sample.lookupHops,
            republishAttempt = sample.republishAttempt,
            autoNatStatus = sample.autoNatStatus.name,
            usedCircuitRelay = sample.usedCircuitRelay,
            torActive = sample.torActive,
            networkType = netType,
            pollingState = pollState,
            replicationK = k,
            errorCode = sample.errorCode,
            packetType = sample.packetType.name,
            usedDirectStream = sample.usedDirectStream,
            chunkCount = chunkCount
        )
        appendCsvRow(
            transportComparisonCsvFile,
            TransportBenchmarkEvent.CSV_HEADER,
            event.toCsvRow(),
            alsoMaster = true,
            masterRow = event.toMasterCsvRow()
        )
        val correlationEntry = Libp2pCorrelationLogEntry(
            eventId = event.eventId,
            sessionId = sessionId,
            timestampEpochMs = sample.timestampEpochMs,
            isoTimestamp = event.isoTimestamp,
            transportBackend = backendName,
            configuredMode = sample.configuredMode.name,
            operation = sample.operation,
            targetPrefix = sample.targetPrefix.take(8),
            rttMs = sample.rttMs,
            success = sample.success,
            wasFallback = sample.wasFallback,
            raceWinner = sample.raceWinner,
            nodesQueried = sample.nodesQueried,
            nodesResponded = sample.nodesResponded,
            lookupHops = sample.lookupHops,
            autoNatStatus = sample.autoNatStatus.name,
            usedCircuitRelay = sample.usedCircuitRelay,
            torActive = sample.torActive,
            networkType = netType,
            errorBucket = if (sample.success) null else classifyTransportError(sample.errorCode),
            payloadBytes = sample.payloadBytes,
            packetType = sample.packetType.name,
            usedDirectStream = sample.usedDirectStream,
            chunkCount = chunkCount
        )
        libp2pCorrelationLogs.add(correlationEntry)
        while (libp2pCorrelationLogs.size > MAX_LIBP2P_CORRELATION_LOG_ENTRIES) {
            libp2pCorrelationLogs.poll()
        }
    }

    /**
     * Records an explicit E2E delivery / expiration outcome for a specific [backend]
     * to support empirical republish tuning comparisons between Mainline BEP-44 and libp2p.
     */
    fun recordTransportDeliveryOutcome(
        target: ByteArray,
        backend: org.pqchat.dht.network.transport.TransportBackend,
        delivered: Boolean,
        e2eLatencyMs: Long,
        republishCount: Int,
        republishMode: RepublishMode = if (republishCount > 0) RepublishMode.OWN_REPUBLISH else RepublishMode.NO_REPUBLISH,
        configuredIntervalMs: Long = settingsManager?.intervalRepublishTier1?.value
            ?: org.pqchat.dht.data.settings.DefaultRepublishConfig.TIER1_INTERVAL,
        confirmedLifespanMinutes: Double? = null,
        finalKAlive: Int = 0,
        finalStatus: String = if (delivered) "DELIVERED" else "EXPIRED"
    ) {
        if (isExactMeasurementEnabled && e2eLatencyMs >= 0L) {
            recordMeasurement(TransportMeasurement(
                MeasurementKind.DELIVERY_OUTCOME, to = backend, success = delivered,
                durationNanos = java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(e2eLatencyMs)
            ))
        }
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return

        val now = clockProvider()
        val prefix = CryptoUtils.toHex(target).take(8)
        if (offlineOn) {
            val cal = TransportRepublishCalibrationEvent(
                targetPrefix = prefix,
                sessionId = sessionId,
                transportBackend = backend.wireName,
                republishMode = republishMode,
                configuredRepublishIntervalMs = configuredIntervalMs,
                initialSentEpochMs = (now - e2eLatencyMs.coerceAtLeast(0L)).coerceAtLeast(0L),
                deliveredEpochMs = if (delivered) now else -1L,
                isDelivered = delivered,
                totalRepublishes = republishCount,
                e2eDeliveryLatencyMs = if (delivered) e2eLatencyMs.coerceAtLeast(0L) else 0L,
                confirmedLifespanMinutes = confirmedLifespanMinutes,
                finalKAlive = finalKAlive,
                replicationK = dhtClient?.replicationK ?: 8,
                finalStatus = finalStatus
            )
            recordTransportDeliveryMetricsIntoState(offlineExperimentState, cal, writeCsv = true)
        }
        if (remoteOn) {
            val cal = TransportRepublishCalibrationEvent(
                targetPrefix = "",
                sessionId = remoteSessionId,
                transportBackend = backend.wireName,
                republishMode = republishMode,
                configuredRepublishIntervalMs = configuredIntervalMs,
                initialSentEpochMs = 0L,
                deliveredEpochMs = -1L,
                isDelivered = delivered,
                totalRepublishes = republishCount,
                e2eDeliveryLatencyMs = if (delivered) e2eLatencyMs.coerceAtLeast(0L) else 0L,
                confirmedLifespanMinutes = confirmedLifespanMinutes,
                finalKAlive = finalKAlive,
                replicationK = dhtClient?.replicationK ?: 8,
                finalStatus = finalStatus
            )
            recordTransportDeliveryMetricsIntoState(remoteAggregateState, cal, writeCsv = false)
        }
    }

    /** Increments the counter tracking recoveries back to the primary Mainline BEP-44 transport after failover. */
    fun recordTransportFailoverRecovery() {
        if (!isEnabled) return
        if (isOfflineExperimentEnabled) offlineExperimentState.transportRecoveryCount.incrementAndGet()
        if (isRemoteUploadEnabled) remoteAggregateState.transportRecoveryCount.incrementAndGet()
    }

    private fun recordTransportDeliveryMetricsIntoState(
        state: TelemetryMetricsState,
        cal: TransportRepublishCalibrationEvent,
        writeCsv: Boolean
    ) {
        val acc = state.transportAccumulators.computeIfAbsent(cal.transportBackend) { PerTransportAccumulator(cal.transportBackend) }
        acc.e2eDeliveryTotal.incrementAndGet()
        if (cal.isDelivered) {
            acc.e2eDeliverySuccess.incrementAndGet()
            if (cal.e2eDeliveryLatencyMs >= 0L && acc.e2eDeliveryLatencySamples.size < 5000) {
                acc.e2eDeliveryLatencySamples.add(cal.e2eDeliveryLatencyMs)
            }
            if (acc.deliveredRepublishCounts.size < 5000) {
                acc.deliveredRepublishCounts.add(cal.totalRepublishes)
            }
        }
        if (writeCsv) {
            appendCsvRow(
                transportRepublishCalibrationCsvFile,
                TransportRepublishCalibrationEvent.CSV_HEADER,
                cal.toCsvRow()
            )
        }
    }

    private fun refreshLiveTransportFlows(state: TelemetryMetricsState = activeStatsState()) {
        state.transportAccumulators["MAINLINE_BEP44"]?.let { m ->
            val total = m.totalOps.get()
            _mainlineOpsCount.value = total
            _mainlineSuccessRatePct.value = if (total > 0) (m.successfulOps.get().toDouble() / total * 100.0) else 0.0
            val rtts = m.putRttSamples.toList() + m.getRttSamples.toList()
            _mainlineAvgRttMs.value = if (rtts.isNotEmpty()) rtts.average() else 0.0
        }
        state.transportAccumulators["LIBP2P_KADEMLIA"]?.let { l ->
            val total = l.totalOps.get()
            _libp2pOpsCount.value = total
            _libp2pSuccessRatePct.value = if (total > 0) (l.successfulOps.get().toDouble() / total * 100.0) else 0.0
            val rtts = l.putRttSamples.toList() + l.getRttSamples.toList()
            _libp2pAvgRttMs.value = if (rtts.isNotEmpty()) rtts.average() else 0.0
            val ds = dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient
            _transportFailoverCount.value = maxOf(ds?.failoverCount?.value ?: 0, l.fallbackTriggeredCount.get())
        }
    }

    private fun classifyTransportError(rawError: String?): String {
        if (rawError.isNullOrBlank()) return "UNKNOWN"
        val lower = rawError.lowercase(java.util.Locale.US)
        return when {
            "tor" in lower && "block" in lower -> "TOR_BLOCKED"
            "timeout" in lower || "timed out" in lower -> "TIMEOUT"
            "token" in lower -> "NO_TOKENS"
            "quorum" in lower || "zero ack" in lower -> "QUORUM_FAILED"
            "relay" in lower -> "RELAY_FAILED"
            "signature" in lower -> "BAD_SIGNATURE"
            "no libp2p peers" in lower || "no peers" in lower -> "NO_PEERS"
            "connect" in lower || "socket" in lower || "io" in lower -> "IO_ERROR"
            else -> "OTHER"
        }
    }

    private fun recordTtlSampleInternal(sample: TtlSampleEvent) {
        recordTtlSample(sample)
    }

    /**
     * Records scheduled vs actual Poisson interval and wake-up jitter.
     */
    fun recordTrafficInterval(
        role: PacketRole,
        scheduledDelayMs: Long,
        actualDelayMs: Long,
        wakeUpJitterMs: Long,
        poissonLambda: Double,
        pollingState: String = resourceProfiler?.getPollingState() ?: "UNKNOWN",
        isScreenOn: Boolean = true
    ) {
        val localOn = isLocalMeasurementEnabled
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!localOn && !offlineOn && !remoteOn) return

        val event = TrafficIntervalEvent(
            sessionId = sessionId,
            timestampEpochMs = clockProvider(),
            role = role,
            scheduledDelayMs = scheduledDelayMs,
            actualDelayMs = actualDelayMs,
            wakeUpJitterMs = wakeUpJitterMs,
            poissonLambda = poissonLambda,
            pollingState = pollingState,
            isScreenOn = isScreenOn
        )
        fun apply(state: TelemetryMetricsState) {
            state.theoreticalDelaysMs.add(scheduledDelayMs)
            if (actualDelayMs >= 0L && state.actualTrafficDelaysMs.size < 10_000) {
                state.actualTrafficDelaysMs.add(actualDelayMs)
            }
            if (poissonLambda > 0.0 && state.configuredLambdaSamples.size < 5000) {
                state.configuredLambdaSamples.add(poissonLambda)
            }
            state.wakeUpJittersMs.add(wakeUpJitterMs)
        }
        if (localOn) {
            localStore.record(event)
            apply(localPassiveState)
        }
        if (offlineOn) {
            apply(offlineExperimentState)
            appendCsvRow(trafficIntervalsCsvFile, TrafficIntervalEvent.CSV_HEADER, event.toCsvRow())
        }
        if (remoteOn) {
            apply(remoteAggregateState)
        }
    }

    /**
     * Records Kademlia routing convergence, replica counts, timeouts and subnet diversity.
     */
    fun recordDhtConvergence(
        operation: String,
        target: ByteArray,
        rttMs: Long,
        nodesQueried: Int,
        nodesResponded: Int,
        timeouts: Int,
        preWarmingHit: Boolean = false,
        fastTerminated: Boolean = false,
        subnets24: List<String> = emptyList()
    ) {
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return

        fun apply(state: TelemetryMetricsState) {
            if (operation.equals("PUT", ignoreCase = true)) {
                if (rttMs > 0L) state.putLatencySamples.add(rttMs)
            } else {
                if (rttMs > 0L) state.getLatencySamples.add(rttMs)
            }
            if (nodesQueried > 0) {
                state.queriedNodesList.add(nodesQueried)
            }
            state.totalKrpcTimeouts.addAndGet(timeouts)
            state.totalDhtOps.incrementAndGet()
            if (preWarmingHit) state.totalPreWarmingHits.incrementAndGet()
            state.totalPreWarmingAttempts.incrementAndGet()
            if (fastTerminated) state.totalFastTerminatedOps.incrementAndGet()
            for (subnet in subnets24) {
                if (subnet.isNotBlank()) {
                    state.subnet24Counts.computeIfAbsent(subnet) { AtomicInteger(0) }.incrementAndGet()
                    state.totalSubnetSamples.incrementAndGet()
                }
            }
        }
        if (offlineOn) {
            apply(offlineExperimentState)
            val targetPrefix = CryptoUtils.toHex(target).take(8)
            val event = DhtConvergenceEvent(
                sessionId = sessionId,
                timestampEpochMs = clockProvider(),
                operation = operation,
                targetPrefix = targetPrefix,
                rttMs = rttMs,
                nodesQueried = nodesQueried,
                nodesResponded = nodesResponded,
                timeouts = timeouts,
                preWarmingHit = preWarmingHit,
                fastTerminated = fastTerminated,
                uniqueSubnets24Count = subnets24.distinct().size
            )
            appendCsvRow(kademliaConvergenceCsvFile, DhtConvergenceEvent.CSV_HEADER, event.toCsvRow())
        }
        if (remoteOn) {
            apply(remoteAggregateState)
        }
    }

    /**
     * Records message delivery latency partitioned by lifecycle and network transport.
     */
    fun recordMessageDelivered(
        target: ByteArray,
        latencyMs: Long,
        lifecycleState: String = resourceProfiler?.getPollingState() ?: "UNKNOWN",
        networkType: String = detectCurrentNetworkType()
    ) {
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return
        val rawPrefix = CryptoUtils.toHex(target).take(8)
        val now = clockProvider()
        if (offlineOn) {
            offlineExperimentState.deliveryLatencyByLifecycleMap.computeIfAbsent(lifecycleState) { ConcurrentLinkedQueue() }.add(latencyMs)
            offlineExperimentState.deliveryLatencyByTransportMap.computeIfAbsent(networkType) { ConcurrentLinkedQueue() }.add(latencyMs)
            if (!recordDeliveryAckIntoState(offlineExperimentState, rawPrefix, now, writeCsv = true)) {
                offlineExperimentState.directDeliveredWithoutTrackerCount.incrementAndGet()
            }
        }
        if (remoteOn) {
            remoteAggregateState.deliveryLatencyByLifecycleMap.computeIfAbsent(lifecycleState) { ConcurrentLinkedQueue() }.add(latencyMs)
            remoteAggregateState.deliveryLatencyByTransportMap.computeIfAbsent(networkType) { ConcurrentLinkedQueue() }.add(latencyMs)
            if (!recordDeliveryAckIntoState(remoteAggregateState, rawPrefix, now, writeCsv = false)) {
                remoteAggregateState.directDeliveredWithoutTrackerCount.incrementAndGet()
            }
        }
    }

    /**
     * Records Cover ACK latency partitioned by lifecycle state.
     */
    fun recordCoverAckReceived(
        target: ByteArray,
        latencyMs: Long,
        lifecycleState: String = resourceProfiler?.getPollingState() ?: "UNKNOWN"
    ) {
        if (!isEnabled) return
        if (isOfflineExperimentEnabled) {
            offlineExperimentState.coverAckLatencyByLifecycleMap.computeIfAbsent(lifecycleState) { ConcurrentLinkedQueue() }.add(latencyMs)
        }
        if (isRemoteUploadEnabled) {
            remoteAggregateState.coverAckLatencyByLifecycleMap.computeIfAbsent(lifecycleState) { ConcurrentLinkedQueue() }.add(latencyMs)
        }
        recordPacketEvent(
            role = PacketRole.COVER_ACK_RECEIVED,
            target = target,
            rttMs = latencyMs,
            success = true
        )
    }

    /**
     * Records duration of hybrid PQC rekeying (ML-KEM-512 + X25519).
     */
    fun recordPqcRekeyDuration(durationMs: Long) {
        if (!isEnabled) return
        if (isOfflineExperimentEnabled) offlineExperimentState.pqcRekeyDurationsMs.add(durationMs)
        if (isRemoteUploadEnabled) remoteAggregateState.pqcRekeyDurationsMs.add(durationMs)
    }

    /**
     * Records duration of group key rotation.
     */
    fun recordGroupKeyRotationDuration(durationMs: Long) {
        if (!isEnabled) return
        if (isOfflineExperimentEnabled) offlineExperimentState.groupRotationDurationsMs.add(durationMs)
        if (isRemoteUploadEnabled) remoteAggregateState.groupRotationDurationsMs.add(durationMs)
    }

    /**
     * Records protocol violations, tampered frames, or replay attacks.
     */
    fun recordAdversarialEvent(
        anomalyType: String,
        target: ByteArray? = null,
        details: String = "",
        mitigated: Boolean = true
    ) {
        val offlineOn = isOfflineExperimentEnabled
        val remoteOn = isRemoteUploadEnabled
        if (!offlineOn && !remoteOn) return
        fun apply(state: TelemetryMetricsState) {
            when (anomalyType.uppercase(java.util.Locale.US)) {
                "BAD_ED25519_SIG", "INVALID_SIGNATURE", "BAD_SIGNATURE" -> state.badEd25519SigCount.incrementAndGet()
                "BAD_AEAD_TAG", "AEAD_BAD_TAG", "INVALID_TAG" -> state.badAeadTagCount.incrementAndGet()
                "SEQ_ROLLBACK", "SEQUENCE_ROLLBACK", "ROLLBACK_ATTEMPT", "TOMBSTONE_SLOT_DETECTED", "TOMBSTONE_DETECTED" -> state.seqRollbackCount.incrementAndGet()
                "BITMAP_DUPLICATE", "SLIDING_WINDOW_DUPLICATE", "REPLAY_ATTACK", "REPLAY_ATTACK_ATTEMPT", "REPLAY_ATTEMPT" -> state.slidingWindowDuplicateCount.incrementAndGet()
                "BLOCKED_TOR_LEAK", "TOR_COLD_START_LEAK", "IP_LEAK_PREVENTED" -> state.blockedTorColdStartLeaksCount.incrementAndGet()
                else -> state.otherAnomalyCount.incrementAndGet()
            }
        }
        if (offlineOn) {
            apply(offlineExperimentState)
            val targetPrefix = if (target != null && target.isNotEmpty()) CryptoUtils.toHex(target).take(8) else "00000000"
            val event = AdversarialTelemetryEvent(
                sessionId = sessionId,
                timestampEpochMs = clockProvider(),
                anomalyType = anomalyType,
                targetPrefix = targetPrefix,
                details = details,
                mitigated = mitigated
            )
            appendCsvRow(adversarialEventsCsvFile, AdversarialTelemetryEvent.CSV_HEADER, event.toCsvRow())
        }
        if (remoteOn) {
            apply(remoteAggregateState)
        }
    }

    private fun rotateCsvIfNeededLocked(file: File, header: String, incomingRowBytes: Int) {
        file.parentFile?.let { if (!it.exists()) it.mkdirs() }
        if (!file.exists()) {
            file.writeText(header + "\n", Charsets.UTF_8)
            return
        }
        val minHeaderSize = header.length + 2
        if (maxCsvFileBytes > minHeaderSize && file.length() > minHeaderSize &&
            file.length() + incomingRowBytes >= maxCsvFileBytes
        ) {
            val baseName = file.nameWithoutExtension
            val seq = csvRotationSequence.incrementAndGet()
            val rotatedName = String.format(java.util.Locale.US, "%s.rot_%04d_%d.csv", baseName, seq, clockProvider())
            val rotatedFile = File(file.parentFile, rotatedName)
            if (file.renameTo(rotatedFile)) {
                file.writeText(header + "\n", Charsets.UTF_8)
            }
        }
    }

    private fun appendCsvRow(
        file: File,
        header: String,
        row: String,
        alsoMaster: Boolean = false,
        masterRow: String? = null
    ) {
        synchronized(csvLock) {
            try {
                rotateCsvIfNeededLocked(file, header, row.length + 1)
                PrintWriter(FileWriter(file, true)).use { it.println(row) }
                if (alsoMaster && masterRow != null) {
                    rotateCsvIfNeededLocked(masterCsvFile, ResearchCsvSchema.MASTER_CSV_HEADER, masterRow.length + 1)
                    PrintWriter(FileWriter(masterCsvFile, true)).use { it.println(masterRow) }
                }
            } catch (_: Exception) {}
        }
    }

    /** Returns the list of active core research CSV [File] handles managed by this instance. */
    fun getCoreResearchCsvFiles(): List<File> {
        return listOf(
            masterCsvFile,
            packetEventsCsvFile,
            ttlSamplesCsvFile,
            republishSummaryCsvFile,
            resourceProfileCsvFile,
            groupEventsCsvFile,
            trafficIntervalsCsvFile,
            kademliaConvergenceCsvFile,
            adversarialEventsCsvFile
        )
    }

    /** Returns all rotated historical CSV segment files sorted lexicographically by file name. */
    fun getRotatedCsvFiles(): List<File> {
        return telemetryDir.listFiles { f ->
            f.isFile && f.name.contains(".rot_") && f.name.endsWith(".csv")
        }?.sortedBy { it.name }.orEmpty()
    }

    /** Returns all existing non-empty active core, transport comparison, and rotated CSV files. */
    fun getAllTelemetryCsvFiles(): List<File> {
        val active = getCoreResearchCsvFiles() + listOf(
            transportComparisonCsvFile,
            transportRepublishCalibrationCsvFile
        )
        return (active + getRotatedCsvFiles()).filter { it.exists() && it.length() > 0L }
    }

    /**
     * Asymptotic two-sided Kolmogorov-Smirnov p-value calculation.
     */
    fun computeKolmogorovSmirnovPValue(d: Double, n: Int): Double {
        if (n <= 0 || d <= 0.0) return 1.0
        val sqrtN = kotlin.math.sqrt(n.toDouble())
        val z = (sqrtN + 0.12 + 0.11 / sqrtN) * d
        if (z <= 0.0) return 1.0
        if (z >= 3.0) return 0.0
        var sum = 0.0
        for (k in 1..15) {
            val sign = if (k % 2 == 1) 1.0 else -1.0
            val term = sign * kotlin.math.exp(-2.0 * k * k * z * z)
            sum += term
        }
        val p = 2.0 * sum
        return p.coerceIn(0.0, 1.0)
    }

    /**
     * Computes empirical Kullback-Leibler divergence D_KL(P_emp || Exp(lambda)) in nats
     * using equiprobable quantile binning under the theoretical exponential distribution.
     *
     * Partitioning [0, +inf) into B equiprobable quantile bins ensures every bin has exact
     * theoretical probability q_b = 1/B under Exp(lambda), yielding D_KL >= 0 (0 for exact fit,
     * up to ln(B) for deterministic periodic spikes).
     */
    fun computeExponentialKlDivergenceNats(
        intervalsSec: List<Double>,
        referenceLambda: Double? = null
    ): Double {
        val valid = intervalsSec.filter { it.isFinite() && it >= 0.0 }
        val n = valid.size
        if (n < 5) return 0.0
        val meanSec = valid.average()
        val lambda = referenceLambda?.takeIf { it > 0.0 && it.isFinite() }
            ?: if (meanSec > 0.0) 1.0 / meanSec else return 0.0

        val binCount = kotlin.math.sqrt(n.toDouble()).toInt().coerceIn(5, 20)
        val counts = IntArray(binCount)
        for (x in valid) {
            val u = 1.0 - kotlin.math.exp(-lambda * x)
            val binIdx = (u * binCount).toInt().coerceIn(0, binCount - 1)
            counts[binIdx]++
        }

        val q = 1.0 / binCount.toDouble()
        var dkl = 0.0
        for (c in counts) {
            if (c > 0) {
                val p = c.toDouble() / n.toDouble()
                dkl += p * kotlin.math.ln(p / q)
            }
        }
        return dkl.coerceAtLeast(0.0)
    }

    /**
     * Computes the Anderson-Darling goodness-of-fit statistic (A^2), Stephens modified A*^2,
     * and asymptotic p-value for the exponential distribution Exp(lambda) with estimated rate lambda_hat = 1/mean.
     */
    fun computeAndersonDarlingExponential(intervalsSec: List<Double>): Triple<Double, Double, Double> {
        val sorted = intervalsSec.filter { it.isFinite() && it >= 0.0 }.sorted()
        val n = sorted.size
        if (n < 3) return Triple(0.0, 0.0, 1.0)
        val meanSec = sorted.average()
        if (meanSec <= 0.0) return Triple(0.0, 0.0, 1.0)

        val lambdaHat = 1.0 / meanSec
        var acc = 0.0
        for (i in 0 until n) {
            val wI = (lambdaHat * sorted[i]).coerceAtLeast(1e-15)
            val wRev = (lambdaHat * sorted[n - 1 - i]).coerceAtLeast(0.0)
            val logCdf = if (wI < 35.0) {
                kotlin.math.ln(-java.lang.Math.expm1(-wI))
            } else {
                0.0
            }
            val logSf = -wRev
            acc += (2 * i + 1).toDouble() * (logCdf + logSf)
        }

        val a2 = (-n.toDouble() - acc / n.toDouble()).coerceAtLeast(0.0)
        val a2Star = a2 * (1.0 + 0.6 / n.toDouble())
        val pValue = computeAndersonDarlingExpPValue(a2Star)
        return Triple(a2, a2Star, pValue)
    }

    /**
     * Computes continuous Stephens-calibrated p-value for the exponential Anderson-Darling A*^2 statistic.
     */
    fun computeAndersonDarlingExpPValue(a2Star: Double): Double {
        if (!a2Star.isFinite() || a2Star <= 0.12) return 1.0
        val p = when {
            a2Star < 0.30 -> {
                val dx = a2Star - 0.12
                kotlin.math.exp(-5.8 * dx * dx)
            }

            a2Star < 0.60 -> {
                kotlin.math.exp(0.28370357 - 1.04706567 * a2Star - 1.82138258 * a2Star * a2Star)
            }

            else -> {
                val x = a2Star.coerceAtMost(13.0)
                kotlin.math.exp(0.72367984 - 2.93819843 * x + 0.11173838 * x * x)
            }
        }
        return p.coerceIn(0.0, 1.0)
    }

    private fun computeMeanAndCi95(values: List<Double>): Triple<Double, Double, Double> {
        val n = values.size
        if (n == 0) return Triple(0.0, 0.0, 0.0)
        val mean = values.average()
        if (n == 1) return Triple(mean, mean, mean)
        val variance = values.sumOf { (it - mean) * (it - mean) } / (n - 1).toDouble()
        val se = kotlin.math.sqrt(variance / n.toDouble())
        val tCrit = studentTCritical95(n - 1)
        val half = tCrit * se
        return Triple(mean, mean - half, mean + half)
    }

    /** Computes empirical Poisson traffic-shaping, goodness-of-fit, and target entropy statistics. */
    fun computeTrafficShapingStats(): TrafficShapingStats = computeTrafficShapingStats(activeStatsState())

    private fun computeTrafficShapingStats(state: TelemetryMetricsState): TrafficShapingStats {
        val intervals = state.outboundIntervalsMs.toList().ifEmpty { state.actualTrafficDelaysMs.toList() }
        val count = intervals.size
        val totalOut = state.totalOutboundPackets.get()
        val realCount = state.realMsgCount.get()
        val dummyCount = state.coverDummyCount.get()
        val blindCount = state.blindRepublishCount.get()
        val decoyCount = state.decoyGetCount.get()
        val tombCount = state.tombstoneCount.get()

        val realPct = if (totalOut > 0) (realCount.toDouble() / totalOut * 100.0) else 0.0
        val dummyPct = if (totalOut > 0) (dummyCount.toDouble() / totalOut * 100.0) else 0.0
        val blindPct = if (totalOut > 0) (blindCount.toDouble() / totalOut * 100.0) else 0.0
        val decoyPct = if (totalOut > 0) (decoyCount.toDouble() / totalOut * 100.0) else 0.0
        val tombPct = if (totalOut > 0) (tombCount.toDouble() / totalOut * 100.0) else 0.0

        val theoMeanMs = if (state.theoreticalDelaysMs.isNotEmpty()) state.theoreticalDelaysMs.average() else 0.0
        val jitterMeanMs = if (state.wakeUpJittersMs.isNotEmpty()) state.wakeUpJittersMs.average() else 0.0
        val jitterMaxMs = state.wakeUpJittersMs.maxOrNull() ?: 0L

        val roleDist = state.packetRoleCounts.mapValues { it.value.get() }
        var shannonRoleEntropy = 0.0
        if (totalOut > 0) {
            for ((_, c) in roleDist) {
                if (c > 0) {
                    val p = c.toDouble() / totalOut
                    shannonRoleEntropy -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
                }
            }
        }

        // Target Prefix Shannon Entropy (256-bin byte 0 and 16-bin nibble entropy)
        val totalPrefixes = state.totalTargetPrefixSamples.get()
        var entropyBits = 0.0
        if (totalPrefixes > 0) {
            for (i in 0 until 256) {
                val c = state.targetPrefixByteCounts.get(i)
                if (c > 0) {
                    val p = c.toDouble() / totalPrefixes
                    entropyBits -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
                }
            }
        }
        val entropyNormalized = (entropyBits / 8.0) * 100.0

        val totalNibbles = state.totalTargetNibbleSamples.get()
        var nibbleEntropyBits = 0.0
        if (totalNibbles > 0) {
            for (i in 0 until 16) {
                val c = state.targetNibbleCounts.get(i)
                if (c > 0) {
                    val p = c.toDouble() / totalNibbles
                    nibbleEntropyBits -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
                }
            }
        }
        val nibbleEntropyNormalized = (nibbleEntropyBits / 4.0) * 100.0
        val uniquePrefixes = state.uniqueTargetPrefixes.size
        val targetUniqueRatio = if (totalPrefixes > 0) uniquePrefixes.toDouble() / totalPrefixes.toDouble() else 0.0

        if (count == 0) {
            return TrafficShapingStats(
                sampleCount = 0,
                meanInterPacketMs = 0.0,
                varianceInterPacketMs = 0.0,
                coefficientOfVariation = 0.0,
                kolmogorovSmirnovD = 0.0,
                kolmogorovSmirnovPValue = 1.0,
                deltaTheoreticalMeanMs = theoMeanMs,
                deltaActualMeanMs = 0.0,
                wakeUpJitterMeanMs = jitterMeanMs,
                wakeUpJitterMaxMs = jitterMaxMs,
                packetRoleDistribution = roleDist,
                shannonEntropyBits = shannonRoleEntropy,
                realMsgCount = realCount,
                coverDummyCount = dummyCount,
                blindRepublishCount = blindCount,
                decoyGetCount = decoyCount,
                tombstoneCount = tombCount,
                totalOutboundPackets = totalOut,
                realMsgPercent = realPct,
                coverDummyPercent = dummyPct,
                blindRepublishPercent = blindPct,
                decoyGetPercent = decoyPct,
                tombstonePercent = tombPct,
                targetEntropyBits = entropyBits,
                targetEntropyNormalized = entropyNormalized,
                klDivergenceNats = 0.0,
                klDivergenceConfiguredNats = 0.0,
                andersonDarlingA2 = 0.0,
                andersonDarlingA2Star = 0.0,
                andersonDarlingPValue = 1.0,
                targetNibbleEntropyBits = nibbleEntropyBits,
                targetNibbleEntropyNormalized = nibbleEntropyNormalized,
                uniqueTargetPrefixesCount = uniquePrefixes,
                targetUniqueRatio = targetUniqueRatio
            )
        }

        val meanMs = intervals.average()
        val varianceMs = if (count > 1) {
            intervals.sumOf { (it - meanMs) * (it - meanMs) } / (count - 1)
        } else 0.0
        val stdDevMs = kotlin.math.sqrt(varianceMs)
        val cv = if (meanMs > 0.0) (stdDevMs / meanMs) else 0.0

        val intervalsSec = intervals.map { it / 1000.0 }

        // Kolmogorov-Smirnov test against exponential distribution F(x) = 1 - exp(-lambda * x)
        val ksD = if (count >= 2 && meanMs > 0.0) {
            val meanSec = meanMs / 1000.0
            val lambdaHat = 1.0 / meanSec
            val sortedSec = intervalsSec.sorted()
            var maxD = 0.0
            for (i in 0 until count) {
                val x = sortedSec[i]
                val fTheo = 1.0 - kotlin.math.exp(-lambdaHat * x)
                val fnUpper = (i + 1).toDouble() / count
                val fnLower = i.toDouble() / count
                val dPlus = kotlin.math.abs(fnUpper - fTheo)
                val dMinus = kotlin.math.abs(fTheo - fnLower)
                maxD = maxOf(maxD, dPlus, dMinus)
            }
            maxD
        } else 0.0

        val ksPValue = computeKolmogorovSmirnovPValue(ksD, count)
        val klNats = computeExponentialKlDivergenceNats(intervalsSec)
        val configuredLambda = if (state.configuredLambdaSamples.isNotEmpty()) {
            state.configuredLambdaSamples.average().takeIf { it > 0.0 }
        } else null
        val klConfiguredNats = if (configuredLambda != null && state.theoreticalDelaysMs.isNotEmpty()) {
            computeExponentialKlDivergenceNats(intervalsSec, referenceLambda = configuredLambda)
        } else {
            klNats
        }
        val (adA2, adA2Star, adPValue) = computeAndersonDarlingExponential(intervalsSec)

        return TrafficShapingStats(
            sampleCount = count,
            meanInterPacketMs = meanMs,
            varianceInterPacketMs = varianceMs,
            coefficientOfVariation = cv,
            kolmogorovSmirnovD = ksD,
            kolmogorovSmirnovPValue = ksPValue,
            deltaTheoreticalMeanMs = theoMeanMs,
            deltaActualMeanMs = meanMs,
            wakeUpJitterMeanMs = jitterMeanMs,
            wakeUpJitterMaxMs = jitterMaxMs,
            packetRoleDistribution = roleDist,
            shannonEntropyBits = shannonRoleEntropy,
            realMsgCount = realCount,
            coverDummyCount = dummyCount,
            blindRepublishCount = blindCount,
            decoyGetCount = decoyCount,
            tombstoneCount = tombCount,
            totalOutboundPackets = totalOut,
            realMsgPercent = realPct,
            coverDummyPercent = dummyPct,
            blindRepublishPercent = blindPct,
            decoyGetPercent = decoyPct,
            tombstonePercent = tombPct,
            targetEntropyBits = entropyBits,
            targetEntropyNormalized = entropyNormalized,
            klDivergenceNats = klNats,
            klDivergenceConfiguredNats = klConfiguredNats,
            andersonDarlingA2 = adA2,
            andersonDarlingA2Star = adA2Star,
            andersonDarlingPValue = adPValue,
            targetNibbleEntropyBits = nibbleEntropyBits,
            targetNibbleEntropyNormalized = nibbleEntropyNormalized,
            uniqueTargetPrefixesCount = uniquePrefixes,
            targetUniqueRatio = targetUniqueRatio
        )
    }

    /** Computes DHT PUT/GET latency percentiles, convergence averages, and retention curve statistics. */
    fun computeDhtConvergenceStats(): DhtRetentionAndConvergenceStats = computeDhtConvergenceStats(activeStatsState())

    private fun computeDhtConvergenceStats(state: TelemetryMetricsState): DhtRetentionAndConvergenceStats {
        val puts = state.putLatencySamples.toList().sorted()
        val gets = state.getLatencySamples.toList().sorted()

        fun percentiles(list: List<Long>): List<Long> {
            if (list.isEmpty()) return listOf(0L, 0L, 0L, 0L)
            val n = list.size
            val p50 = list[(n * 0.50).toInt().coerceAtMost(n - 1)]
            val p90 = list[(n * 0.90).toInt().coerceAtMost(n - 1)]
            val p95 = list[(n * 0.95).toInt().coerceAtMost(n - 1)]
            val p99 = list[(n * 0.99).toInt().coerceAtMost(n - 1)]
            return listOf(p50, p90, p95, p99)
        }

        val putPct = percentiles(puts)
        val getPct = percentiles(gets)

        val queriedNodes = state.queriedNodesList.toList()
        val avgNodes = if (queriedNodes.isNotEmpty()) queriedNodes.average() else 0.0
        val totalOps = state.totalDhtOps.get()
        val timeouts = state.totalKrpcTimeouts.get()
        val timeoutRate = if (totalOps > 0) (timeouts.toDouble() / totalOps * 100.0) else 0.0

        val ttlSamples = state.ttlSamplesHistory.toList()
        val replicaSurvival = if (ttlSamples.isNotEmpty()) {
            ttlSamples.map { it.replicaSurvivalRatio }.average()
        } else {
            val ttlAlive = state.aliveTtlCount.get()
            val ttlTotal = ttlAlive + state.expiredTtlCount.get()
            if (ttlTotal > 0) (ttlAlive.toDouble() / ttlTotal) else 0.0
        }

        val preAttempts = state.totalPreWarmingAttempts.get()
        val preHits = state.totalPreWarmingHits.get()
        val preWarmingHitRate = if (preAttempts > 0) (preHits.toDouble() / preAttempts * 100.0) else 0.0

        val fastTermSavings = if (totalOps > 0) (state.totalFastTerminatedOps.get().toDouble() / totalOps * 100.0) else 0.0

        val totalSubnets = state.totalSubnetSamples.get()
        var subnetEntropy = 0.0
        if (totalSubnets > 0) {
            for ((_, cnt) in state.subnet24Counts) {
                val c = cnt.get()
                if (c > 0) {
                    val p = c.toDouble() / totalSubnets
                    subnetEntropy -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
                }
            }
        }

        val decayCurve = computeRetentionCurveStats(state).map { it.toMap() }
        val modeSurvival = computeReplicaSurvivalByMode(state).map { it.toMap() }

        return DhtRetentionAndConvergenceStats(
            putLatencyP50Ms = putPct[0],
            putLatencyP90Ms = putPct[1],
            putLatencyP95Ms = putPct[2],
            putLatencyP99Ms = putPct[3],
            getLatencyP50Ms = getPct[0],
            getLatencyP90Ms = getPct[1],
            getLatencyP95Ms = getPct[2],
            getLatencyP99Ms = getPct[3],
            avgNodesQueriedPerOp = avgNodes,
            krpcTimeoutRatePercent = timeoutRate,
            replicaSurvivalRateKAliveOverK = replicaSurvival,
            preWarmingHitRatePercent = preWarmingHitRate,
            fastTerminationSavingsPercent = fastTermSavings,
            subnet24EntropyBits = subnetEntropy,
            ttlDecayCurve = decayCurve,
            replicaSurvivalByMode = modeSurvival
        )
    }

    /** Computes end-to-end delivery latency averages and PQC/group rekey duration metrics. */
    fun computeE2eDeliveryStats(): EndToEndDeliveryAndRekeyStats = computeE2eDeliveryStats(activeStatsState())

    private fun computeE2eDeliveryStats(state: TelemetryMetricsState): EndToEndDeliveryAndRekeyStats {
        val deliveryByLifecycle = mutableMapOf<String, Double>()
        for ((lifecycle, samples) in state.deliveryLatencyByLifecycleMap) {
            val list = samples.toList()
            if (list.isNotEmpty()) {
                deliveryByLifecycle[lifecycle] = list.average()
            }
        }

        val deliveryByTransport = mutableMapOf<String, Double>()
        for ((transport, samples) in state.deliveryLatencyByTransportMap) {
            val list = samples.toList()
            if (list.isNotEmpty()) {
                deliveryByTransport[transport] = list.average()
            }
        }

        val coverAckByLifecycle = mutableMapOf<String, Double>()
        for ((lifecycle, samples) in state.coverAckLatencyByLifecycleMap) {
            val list = samples.toList()
            if (list.isNotEmpty()) {
                coverAckByLifecycle[lifecycle] = list.average()
            }
        }

        val pqcRekeys = state.pqcRekeyDurationsMs.toList()
        val avgPqcRekey = if (pqcRekeys.isNotEmpty()) pqcRekeys.average() else 0.0

        val groupRotations = state.groupRotationDurationsMs.toList()
        val avgGroupRotation = if (groupRotations.isNotEmpty()) groupRotations.average() else 0.0

        return EndToEndDeliveryAndRekeyStats(
            deliveryLatencyByLifecycle = deliveryByLifecycle,
            deliveryLatencyByTransport = deliveryByTransport,
            coverAckLatencyByLifecycle = coverAckByLifecycle,
            avgPqcRekeyDurationMs = avgPqcRekey,
            avgGroupKeyRotationDurationMs = avgGroupRotation,
            totalPqcRekeys = pqcRekeys.size,
            totalGroupRotations = groupRotations.size
        )
    }

    /** Computes aggregate counters of mitigated adversarial and protocol anomaly events. */
    fun computeAdversarialStats(): AdversarialAnomalyStats = computeAdversarialStats(activeStatsState())

    private fun computeAdversarialStats(state: TelemetryMetricsState): AdversarialAnomalyStats {
        val badSig = state.badEd25519SigCount.get()
        val badTag = state.badAeadTagCount.get()
        val seqRoll = state.seqRollbackCount.get()
        val duplicates = state.slidingWindowDuplicateCount.get()
        val torLeaks = state.blockedTorColdStartLeaksCount.get()
        val other = state.otherAnomalyCount.get()
        val total = badSig + badTag + seqRoll + duplicates + torLeaks + other

        return AdversarialAnomalyStats(
            badEd25519SignatureCount = badSig,
            badAeadTagCount = badTag,
            seqRollbackAttemptsCount = seqRoll,
            slidingWindowDuplicateRejections = duplicates,
            blockedTorColdStartLeaks = torLeaks,
            totalAdversarialEvents = total
        )
    }

    /** Computes battery drain, energy-per-message overhead, RAM PSS, and UDP byte rate statistics. */
    fun computeHardwareStats(): HardwareBatteryStats = computeHardwareStats(activeStatsState())

    private fun computeHardwareStats(state: TelemetryMetricsState): HardwareBatteryStats {
        val profiler = resourceProfiler
        val samples = profiler?.samples ?: emptyList()

        var batteryDrainUahPerHour = 0.0
        var batteryPercentPerHour = 0.0
        var totalEnergyDrainUah = 0.0
        var txBytesPerHour = 0L
        var rxBytesPerHour = 0L
        val profileMap = mutableMapOf<String, Map<String, Any>>()

        if (samples.size >= 2) {
            val first = samples.first()
            val last = samples.last()
            val elapsedMs = (last.timestampEpochMs - first.timestampEpochMs).coerceAtLeast(1000L)
            val hours = elapsedMs.toDouble() / (3600.0 * 1000.0)

            val uahDiff = (first.batteryChargeCounterUah - last.batteryChargeCounterUah).coerceAtLeast(0L)
            if (uahDiff > 0L && hours > 0.0) {
                totalEnergyDrainUah = uahDiff.toDouble()
                batteryDrainUahPerHour = totalEnergyDrainUah / hours
            } else {
                val avgCurrentUa = samples.map { kotlin.math.abs(it.batteryCurrentNowUa) }.average()
                if (avgCurrentUa > 0.0) {
                    batteryDrainUahPerHour = avgCurrentUa
                    totalEnergyDrainUah = avgCurrentUa * hours
                }
            }

            val pctDiff = (first.batteryLevelPercent - last.batteryLevelPercent).coerceAtLeast(0)
            if (hours > 0.0) {
                batteryPercentPerHour = pctDiff.toDouble() / hours
            }

            val txDiff = (last.dhtBytesSent - first.dhtBytesSent).coerceAtLeast(0L)
            val rxDiff = (last.dhtBytesReceived - first.dhtBytesReceived).coerceAtLeast(0L)
            if (hours > 0.0) {
                txBytesPerHour = (txDiff / hours).toLong()
                rxBytesPerHour = (rxDiff / hours).toLong()
            }

            val byLambda = samples.groupBy { it.poissonLambda }
            for ((lambda, sList) in byLambda) {
                val avgUa = sList.map { kotlin.math.abs(it.batteryCurrentNowUa) }.average()
                val label = String.format(java.util.Locale.US, "lambda_%.5f", lambda)
                profileMap[label] = mapOf(
                    "sampleCount" to sList.size,
                    "avgBatteryCurrentUa" to avgUa,
                    "lambda" to lambda
                )
            }
        } else {
            val currentSamples = state.packetBatteryCurrentSamples.toList()
            if (currentSamples.size >= 2) {
                val minTs = currentSamples.minOf { it.first }
                val maxTs = currentSamples.maxOf { it.first }
                val elapsedMs = (maxTs - minTs).coerceAtLeast(1000L)
                val hours = elapsedMs.toDouble() / (3600.0 * 1000.0)
                val avgCurrentUa = currentSamples.map { kotlin.math.abs(it.second) }.average()
                if (avgCurrentUa > 0.0) {
                    batteryDrainUahPerHour = avgCurrentUa
                    totalEnergyDrainUah = avgCurrentUa * hours
                }
            }
        }

        val deliveredRealCount = state.deliveredAckCount.get() + state.directDeliveredWithoutTrackerCount.get()
        val sentRealCount = state.firstSendCount.get()
        val energyPerDeliveredMsg = if (deliveredRealCount > 0) totalEnergyDrainUah / deliveredRealCount.toDouble() else 0.0
        val energyPerSentMsg = if (sentRealCount > 0) totalEnergyDrainUah / sentRealCount.toDouble() else 0.0

        val ramPss = queryRamPssKb()

        return HardwareBatteryStats(
            batteryDrainUahPerHour = batteryDrainUahPerHour,
            batteryPercentPerHour = batteryPercentPerHour,
            ramPssKb = ramPss,
            udpTxBytesPerHour = txBytesPerHour,
            udpRxBytesPerHour = rxBytesPerHour,
            statsByPoissonProfile = profileMap,
            totalEnergyDrainUah = totalEnergyDrainUah,
            deliveredRealMessagesCount = deliveredRealCount,
            energyOverheadUahPerDeliveredMsg = energyPerDeliveredMsg,
            energyOverheadUahPerRealSentMsg = energyPerSentMsg
        )
    }

    /** Queries the current process proportional set size (PSS) memory usage in kilobytes, falling back to JVM heap usage. */
    fun queryRamPssKb(): Long {
        return try {
            android.os.Debug.getPss()
        } catch (_: Throwable) {
            val rt = Runtime.getRuntime()
            (rt.totalMemory() - rt.freeMemory()) / 1024L
        }
    }

    /** Computes min, average, and percentile RTT statistics partitioned by physical or tunnel network type. */
    fun computeNetworkRttStats(): List<NetworkTypeRttStats> = computeNetworkRttStats(activeStatsState())

    private fun computeNetworkRttStats(state: TelemetryMetricsState): List<NetworkTypeRttStats> {
        val result = mutableListOf<NetworkTypeRttStats>()
        for ((netType, queue) in state.networkRttMap) {
            val samples = queue.toList().sorted()
            if (samples.isEmpty()) continue
            val count = samples.size
            val min = samples.first()
            val max = samples.last()
            val avg = samples.average()
            val p50 = samples[(count * 0.50).toInt().coerceAtMost(count - 1)]
            val p90 = samples[(count * 0.90).toInt().coerceAtMost(count - 1)]
            val p99 = samples[(count * 0.99).toInt().coerceAtMost(count - 1)]
            result.add(
                NetworkTypeRttStats(
                    networkType = netType,
                    sampleCount = count,
                    minMs = min,
                    maxMs = max,
                    avgMs = avg,
                    p50Ms = p50,
                    p90Ms = p90,
                    p99Ms = p99
                )
            )
        }
        return result
    }

    /** Computes multi-chunk transfer resumption counts and success percentage. */
    fun computeChunkResumptionStats(): ChunkResumptionStats = computeChunkResumptionStats(activeStatsState())

    private fun computeChunkResumptionStats(state: TelemetryMetricsState): ChunkResumptionStats {
        val total = state.chunkTransfersTotal.get()
        val resumed = state.chunkTransfersResumed.get()
        val success = state.chunkTransfersSuccessful.get()
        val rate = if (resumed > 0) (success.toDouble() / resumed * 100.0) else 0.0
        return ChunkResumptionStats(
            totalTransfers = total,
            resumedTransfers = resumed,
            successfulResumptions = success,
            resumptionSuccessRate = rate
        )
    }

    /** Computes group broadcast latency, fan-out skew, key rotation convergence, and recipient masking statistics. */
    fun computeGroupChatStats(): GroupChatResearchStats = computeGroupChatStats(activeStatsState())

    private fun computeGroupChatStats(state: TelemetryMetricsState): GroupChatResearchStats {
        val latencyMap = mutableMapOf<String, Double>()
        for ((size, latencies) in state.groupLatencyBySize) {
            val list = latencies.toList()
            if (list.isNotEmpty()) {
                latencyMap["size_$size"] = list.average()
            }
        }
        val skews = state.groupDeliverySkews.toList()
        val avgSkew = if (skews.isNotEmpty()) skews.average() else 0.0
        val maxSkew = if (skews.isNotEmpty()) skews.maxOrNull() ?: 0L else 0L

        val rekeys = state.keyRotationConvergenceList.toList()
        val avgRekey = if (rekeys.isNotEmpty()) rekeys.average() else 0.0

        val maskRecords = state.groupMaskingRecords.toList()
        val avgDecorrelation = if (maskRecords.isNotEmpty()) maskRecords.map { it.decorrelationScore }.average() else 0.0
        val avgCoverRatio = if (maskRecords.isNotEmpty()) maskRecords.map { it.coverPaddingRatio }.average() else 0.0
        val avgMasking = if (maskRecords.isNotEmpty()) maskRecords.map { it.maskingCoefficient }.average() else 0.0
        val recipientCorrelation = computeGroupRecipientCorrelation(maskRecords)

        return GroupChatResearchStats(
            latencyByGroupSize = latencyMap,
            avgFanOutDeliverySkewMs = avgSkew,
            maxFanOutDeliverySkewMs = maxSkew,
            avgKeyRotationConvergenceMs = avgRekey,
            totalGroupMessagesTracked = state.totalGroupMessagesTracked.get(),
            totalKeyRotationsTracked = state.totalKeyRotationsTracked.get(),
            recipientDecorrelationScore = avgDecorrelation,
            groupMaskingCoefficient = avgMasking,
            groupMaskingPercent = avgMasking * 100.0,
            avgInterleavedCoverRatio = avgCoverRatio,
            recipientCountCorrelation = recipientCorrelation
        )
    }

    /**
     * Computes Pearson correlation between real group size M and observable slot signature.
     * When recipients use unique derived slots and cover padding keeps window size constant (or
     * independent of M), correlation approaches 0.0; unpadded bursts correlate near 1.0.
     */
    private fun computeGroupRecipientCorrelation(records: List<GroupMaskingRecord>): Double {
        if (records.size < 2) return 0.0
        val xs = records.map { it.groupSizeM.toDouble() }
        val ys = records.map { rec ->
            if (rec.uniqueTargetCount <= 1 && rec.groupSizeM > 1) {
                rec.groupSizeM.toDouble()
            } else {
                (rec.groupSizeM + rec.interleavedCoverCount).toDouble()
            }
        }
        val meanX = xs.average()
        val meanY = ys.average()
        var num = 0.0
        var denX = 0.0
        var denY = 0.0
        for (i in xs.indices) {
            val dx = xs[i] - meanX
            val dy = ys[i] - meanY
            num += dx * dy
            denX += dx * dx
            denY += dy * dy
        }
        val denom = kotlin.math.sqrt(denX * denY)
        return if (denom > 1e-12) (num / denom).coerceIn(-1.0, 1.0) else 0.0
    }

    /** Computes empirical DHT retention survival points across standard time horizons with and without republishing. */
    fun computeRetentionCurveStats(): List<RetentionSurvivalPoint> = computeRetentionCurveStats(activeStatsState())

    private fun computeRetentionCurveStats(state: TelemetryMetricsState): List<RetentionSurvivalPoint> {
        val samples = state.ttlSamplesHistory.toList()
        val horizons = listOf(
            Pair("5m", 5.0 / 60.0),
            Pair("1h", 1.0),
            Pair("2h", 2.0),
            Pair("6h", 6.0),
            Pair("12h", 12.0),
            Pair("24h", 24.0),
            Pair("48h", 48.0)
        )
        val result = mutableListOf<RetentionSurvivalPoint>()
        for ((label, targetHours) in horizons) {
            for (republish in listOf(false, true)) {
                val matching = samples.filter { sample ->
                    sample.republishActive == republish &&
                        kotlin.math.abs(sample.elapsedHours - targetHours) <= (targetHours * 0.40).coerceAtLeast(0.05)
                }
                val total = matching.size
                val alive = matching.count { it.isAlive }
                val rate = if (total > 0) (alive.toDouble() / total * 100.0) else 0.0
                result.add(
                    RetentionSurvivalPoint(
                        horizonLabel = label,
                        horizonHours = targetHours,
                        totalSamples = total,
                        aliveSamples = alive,
                        survivalRatePercent = rate,
                        republishActive = republish
                    )
                )
            }
        }
        return result
    }

    /**
     * Computes the BEP 44 replica survival distribution (k_alive / K) across canonical thesis horizons
     * (15m, 1h, 6h, 12h, 24h, 48h, 72h) partitioned into non-overlapping bins by [RepublishMode]:
     * NO_REPUBLISH, OWN_REPUBLISH, and CROWD_REPUBLISH.
     */
    fun computeReplicaSurvivalByMode(): List<ReplicaSurvivalDistributionPoint> = computeReplicaSurvivalByMode(activeStatsState())

    private fun computeReplicaSurvivalByMode(state: TelemetryMetricsState): List<ReplicaSurvivalDistributionPoint> {
        val samples = state.ttlSamplesHistory.toList()
        data class HorizonBin(val label: String, val targetHours: Double, val minHours: Double, val maxHours: Double)
        val horizons = listOf(
            HorizonBin("15m", 0.25, 0.0, 0.625),
            HorizonBin("1h", 1.0, 0.625, 3.5),
            HorizonBin("6h", 6.0, 3.5, 9.0),
            HorizonBin("12h", 12.0, 9.0, 18.0),
            HorizonBin("24h", 24.0, 18.0, 36.0),
            HorizonBin("48h", 48.0, 36.0, 60.0),
            HorizonBin("72h", 72.0, 60.0, Double.POSITIVE_INFINITY)
        )

        val result = mutableListOf<ReplicaSurvivalDistributionPoint>()
        for (h in horizons) {
            for (mode in RepublishMode.entries) {
                val matching = samples.filter { sample ->
                    sample.republishMode == mode &&
                        sample.elapsedHours >= h.minHours &&
                        sample.elapsedHours < h.maxHours
                }
                val total = matching.size
                val alive = matching.count { it.isAlive }
                val binaryPct = if (total > 0) (alive.toDouble() / total.toDouble() * 100.0) else 0.0
                val ratios = matching.map { it.replicaSurvivalRatio }
                val (meanRatio, lowRatio, highRatio) = computeMeanAndCi95(ratios)
                val meanKAlive = if (total > 0) matching.map { it.kAlive.toDouble() }.average() else 0.0
                val meanKTarget = if (total > 0) matching.map { it.replicationK.toDouble() }.average() else 8.0

                result.add(
                    ReplicaSurvivalDistributionPoint(
                        horizonLabel = h.label,
                        horizonHours = h.targetHours,
                        republishMode = mode,
                        totalSamples = total,
                        aliveSamples = alive,
                        binarySurvivalRatePercent = binaryPct,
                        meanReplicaSurvivalRatio = meanRatio.coerceIn(0.0, 1.0),
                        meanKAlive = meanKAlive,
                        targetReplicationK = meanKTarget,
                        ci95LowerRatio = lowRatio.coerceIn(0.0, 1.0),
                        ci95UpperRatio = highRatio.coerceIn(0.0, 1.0)
                    )
                )
            }
        }
        return result
    }

    /** Computes a summary map of queried DHT nodes versus valid Ed25519 mutable responses. */
    fun computeEd25519SignatureStats(): Map<String, Any> = computeEd25519SignatureStats(activeStatsState())

    private fun computeEd25519SignatureStats(state: TelemetryMetricsState): Map<String, Any> {
        val queries = state.totalEd25519Queries.get()
        val nodesQueried = state.totalEd25519NodesQueried.get()
        val nodesValid = state.totalEd25519NodesValid.get()
        val ratio = if (nodesQueried > 0) (nodesValid.toDouble() / nodesQueried * 100.0) else 0.0
        return mapOf(
            "totalQueries" to queries,
            "totalNodesQueried" to nodesQueried,
            "totalNodesValid" to nodesValid,
            "validSignatureRatioPercent" to ratio
        )
    }

    /** Computes summary RTT statistics (`count`, `minMs`, `maxMs`, `avgMs`, `p50Ms`, `p90Ms`, `p99Ms`) across recorded packet events. */
    fun computeRttStats(): Map<String, Any> = computeRttStats(activeStatsState())

    private fun computeRttStats(state: TelemetryMetricsState): Map<String, Any> {
        val rtts = state.rttSamples.toList().sorted()
        if (rtts.isEmpty()) {
            return mapOf(
                "count" to 0,
                "minMs" to 0L,
                "maxMs" to 0L,
                "avgMs" to 0.0,
                "p50Ms" to 0L,
                "p90Ms" to 0L,
                "p99Ms" to 0L
            )
        }
        val count = rtts.size
        val min = rtts.first()
        val max = rtts.last()
        val avg = rtts.average()
        val p50 = rtts[(count * 0.50).toInt().coerceAtMost(count - 1)]
        val p90 = rtts[(count * 0.90).toInt().coerceAtMost(count - 1)]
        val p99 = rtts[(count * 0.99).toInt().coerceAtMost(count - 1)]
        return mapOf(
            "count" to count,
            "minMs" to min,
            "maxMs" to max,
            "avgMs" to avg,
            "p50Ms" to p50,
            "p90Ms" to p90,
            "p99Ms" to p99
        )
    }

    /** Computes aggregate counts and overall survival percentage across recorded historical TTL probe samples. */
    fun computeTtlStats(): Map<String, Any> = computeTtlStats(activeStatsState())

    private fun computeTtlStats(state: TelemetryMetricsState): Map<String, Any> {
        val alive = state.aliveTtlCount.get()
        val expired = state.expiredTtlCount.get()
        val total = alive + expired
        val rate = if (total > 0) (alive.toDouble() / total * 100.0) else 0.0
        return mapOf(
            "totalSamples" to total,
            "aliveCount" to alive,
            "expiredCount" to expired,
            "survivalRatePercent" to rate
        )
    }

    /** Computes message delivery confirmation rates, average delivery latency, and republish counts. */
    fun computeRepublishStats(): Map<String, Any> = computeRepublishStats(activeStatsState())

    private fun computeRepublishStats(state: TelemetryMetricsState): Map<String, Any> {
        val delivered = state.deliveredAckCount.get()
        val firstSends = state.firstSendCount.get()
        val rate = if (firstSends > 0) (delivered.toDouble() / firstSends * 100.0).coerceAtMost(100.0) else 0.0
        val avgLatency = if (delivered > 0) (state.totalDeliveredLatencyMs.get().toDouble() / delivered) else 0.0
        return mapOf(
            "trackedMessages" to firstSends,
            "deliveredCount" to delivered,
            "deliveryRatePercent" to rate,
            "avgLatencyMs" to avgLatency,
            "ownRepublishes" to state.ownRepublishCount.get(),
            "crowdRelays" to state.crowdRepublishCount.get()
        )
    }

    /** Computes summary battery, wakelock, and DHT byte statistics from [resourceProfiler], or an empty map if unavailable. */
    fun computeResourceStats(): Map<String, Any> {
        val profiler = resourceProfiler ?: return emptyMap()
        val samples = profiler.samples
        if (samples.isEmpty()) return emptyMap()
        val avgBatteryCurrentUa = samples.map { it.batteryCurrentNowUa }.average()
        val firstSample = samples.first()
        val lastSample = samples.last()
        val batteryDrop = (firstSample.batteryLevelPercent - lastSample.batteryLevelPercent).coerceAtLeast(0)
        val maxWakeLockMs = samples.maxOfOrNull { it.wakeLockDurationMs } ?: 0L
        val totalDhtBytesSent = (lastSample.dhtBytesSent - firstSample.dhtBytesSent).coerceAtLeast(0L)
        val totalDhtBytesReceived = (lastSample.dhtBytesReceived - firstSample.dhtBytesReceived).coerceAtLeast(0L)
        return mapOf(
            "samplesCount" to samples.size,
            "avgBatteryCurrentUa" to avgBatteryCurrentUa,
            "batteryDropPercent" to batteryDrop,
            "maxWakeLockDurationMs" to maxWakeLockMs,
            "dhtBytesSent" to totalDhtBytesSent,
            "dhtBytesReceived" to totalDhtBytesReceived
        )
    }

    private fun computePercentileFromSorted(sorted: List<Long>, quantile: Double): Long {
        if (sorted.isEmpty()) return 0L
        val idx = ((sorted.size - 1) * quantile).toInt().coerceIn(0, sorted.size - 1)
        return sorted[idx]
    }

    private fun computeDoublePercentileFromSorted(sorted: List<Double>, quantile: Double): Double {
        if (sorted.isEmpty()) return 0.0
        val idx = ((sorted.size - 1) * quantile).toInt().coerceIn(0, sorted.size - 1)
        return sorted[idx]
    }

    private fun buildPerNetworkTransportStats(
        state: TelemetryMetricsState,
        backendName: String
    ): TransportPerNetworkStats {
        val acc = state.transportAccumulators[backendName] ?: PerTransportAccumulator(backendName)
        val total = acc.totalOps.get()
        val puts = acc.putOps.get()
        val gets = acc.getOps.get()
        val repubs = acc.republishOps.get()
        val ok = acc.successfulOps.get()
        val fail = acc.failedOps.get()
        val putOk = acc.putSuccessOps.get()
        val getOk = acc.getSuccessOps.get()

        val successPct = if (total > 0) ok.toDouble() / total * 100.0 else 0.0
        val errPct = if (total > 0) fail.toDouble() / total * 100.0 else 0.0
        val putPct = if (puts > 0) putOk.toDouble() / puts * 100.0 else 0.0
        val getPct = if (gets > 0) getOk.toDouble() / gets * 100.0 else 0.0

        val putRtts = acc.putRttSamples.toList().sorted()
        val getRtts = acc.getRttSamples.toList().sorted()
        val e2eLatencies = acc.e2eDeliveryLatencySamples.toList().sorted()
        val e2eTotal = acc.e2eDeliveryTotal.get()
        val e2eOk = acc.e2eDeliverySuccess.get()
        val e2ePct = if (e2eTotal > 0) e2eOk.toDouble() / e2eTotal * 100.0 else 0.0
        val repubCounts = acc.deliveredRepublishCounts.toList()
        val avgRepub = if (repubCounts.isNotEmpty()) repubCounts.average() else 0.0

        val nQueried = acc.nodesQueriedSamples.toList()
        val nResp = acc.nodesRespondedSamples.toList()
        val hops = acc.lookupHopsSamples.toList()

        val backendTtlSamples = state.ttlSamplesHistory.toList().filter { it.transportBackend == backendName }
        val ttlTotal = backendTtlSamples.size
        val ttlAlive = backendTtlSamples.count { it.isAlive }
        val ttlSurvivalPct = if (ttlTotal > 0) ttlAlive.toDouble() / ttlTotal * 100.0 else 0.0

        val confirmedLifespans = backendTtlSamples
            .filter { it.confirmedLifespanMinutes != null && it.republishMode == RepublishMode.NO_REPUBLISH }
            .mapNotNull { it.confirmedLifespanMinutes }
            .ifEmpty {
                backendTtlSamples.mapNotNull { it.confirmedLifespanMinutes }
            }
            .sorted()
        val p25LifespanMin = computeDoublePercentileFromSorted(confirmedLifespans, 0.25)
        val medianLifespanMin = computeDoublePercentileFromSorted(confirmedLifespans, 0.50)

        data class HorizonWindow(val label: String, val hours: Double, val minH: Double, val maxH: Double)
        val windows = listOf(
            HorizonWindow("15m", 0.25, 0.0, 0.625),
            HorizonWindow("1h", 1.0, 0.625, 3.5),
            HorizonWindow("6h", 6.0, 3.5, 9.0),
            HorizonWindow("12h", 12.0, 9.0, 18.0),
            HorizonWindow("24h", 24.0, 18.0, 36.0),
            HorizonWindow("48h", 48.0, 36.0, 60.0),
            HorizonWindow("72h", 72.0, 60.0, Double.POSITIVE_INFINITY)
        )
        var halfLifeMin = 0.0
        val survivalByHorizon = mutableListOf<Map<String, Any>>()
        for (w in windows) {
            val matching = backendTtlSamples.filter { it.elapsedHours >= w.minH && it.elapsedHours < w.maxH }
            val count = matching.size
            val alive = matching.count { it.isAlive }
            val meanRatio = if (count > 0) matching.map { it.replicaSurvivalRatio }.average() else 0.0
            val binaryPct = if (count > 0) alive.toDouble() / count * 100.0 else 0.0
            if (halfLifeMin == 0.0 && count > 0 && meanRatio < 0.5) {
                halfLifeMin = w.hours * 60.0
            }
            survivalByHorizon.add(
                mapOf(
                    "horizonLabel" to w.label,
                    "horizonHours" to w.hours,
                    "totalSamples" to count,
                    "aliveSamples" to alive,
                    "binarySurvivalRatePercent" to binaryPct,
                    "meanReplicaSurvivalRatio" to meanRatio
                )
            )
        }

        val recommendedIntervalMin = when {
            p25LifespanMin > 0.0 -> (p25LifespanMin * 0.75).coerceIn(15.0, 720.0)
            halfLifeMin > 0.0 -> (halfLifeMin * 0.85).coerceIn(15.0, 720.0)
            else -> 0.0
        }

        val errMap = acc.errorBreakdown.entries.associate { (k, v) -> k to v.get() }
        return TransportPerNetworkStats(
            backend = backendName,
            totalOps = total,
            putOps = puts,
            getOps = gets,
            republishOps = repubs,
            successfulOps = ok,
            failedOps = fail,
            successRatePercent = successPct,
            errorRatePercent = errPct,
            putSuccessRatePercent = putPct,
            getSuccessRatePercent = getPct,
            putRttMinMs = putRtts.firstOrNull() ?: 0L,
            putRttAvgMs = if (putRtts.isNotEmpty()) putRtts.average() else 0.0,
            putRttP50Ms = computePercentileFromSorted(putRtts, 0.50),
            putRttP90Ms = computePercentileFromSorted(putRtts, 0.90),
            putRttP95Ms = computePercentileFromSorted(putRtts, 0.95),
            putRttP99Ms = computePercentileFromSorted(putRtts, 0.99),
            putRttMaxMs = putRtts.lastOrNull() ?: 0L,
            getRttMinMs = getRtts.firstOrNull() ?: 0L,
            getRttAvgMs = if (getRtts.isNotEmpty()) getRtts.average() else 0.0,
            getRttP50Ms = computePercentileFromSorted(getRtts, 0.50),
            getRttP90Ms = computePercentileFromSorted(getRtts, 0.90),
            getRttP95Ms = computePercentileFromSorted(getRtts, 0.95),
            getRttP99Ms = computePercentileFromSorted(getRtts, 0.99),
            getRttMaxMs = getRtts.lastOrNull() ?: 0L,
            e2eDeliveryCount = e2eTotal,
            e2eDeliverySuccessRatePercent = e2ePct,
            e2eDeliveryAvgMs = if (e2eLatencies.isNotEmpty()) e2eLatencies.average() else 0.0,
            e2eDeliveryP50Ms = computePercentileFromSorted(e2eLatencies, 0.50),
            e2eDeliveryP95Ms = computePercentileFromSorted(e2eLatencies, 0.95),
            errorBreakdown = errMap,
            fallbackTriggeredCount = acc.fallbackTriggeredCount.get(),
            fallbackSuccessCount = acc.fallbackSuccessCount.get(),
            raceWinCount = acc.raceWinCount.get(),
            circuitRelayUsageCount = acc.circuitRelayUsageCount.get(),
            avgNodesQueried = if (nQueried.isNotEmpty()) nQueried.average() else 0.0,
            avgNodesResponded = if (nResp.isNotEmpty()) nResp.average() else 0.0,
            avgLookupHops = if (hops.isNotEmpty()) hops.average() else 0.0,
            ttlSamplesTotal = ttlTotal,
            ttlAliveCount = ttlAlive,
            ttlSurvivalRatePercent = ttlSurvivalPct,
            p25RecordLifespanMinutes = p25LifespanMin,
            medianRecordLifespanMinutes = medianLifespanMin,
            meanReplicaDecayHalfLifeMinutes = halfLifeMin,
            avgRepublishesPerDeliveredMsg = avgRepub,
            recommendedOptimalRepublishIntervalMinutes = recommendedIntervalMin,
            survivalByHorizon = survivalByHorizon
        )
    }

    /**
     * Computes head-to-head comparative statistics between Mainline BEP-44 and libp2p Kademlia,
     * including RTT percentiles, success/error rates, failover counts, and empirical optimal
     * republish intervals per network.
     */
    fun computeTransportComparisonStats(): DualStackComparisonSummary = computeTransportComparisonStats(activeStatsState())

    private fun computeTransportComparisonStats(state: TelemetryMetricsState): DualStackComparisonSummary {
        val ds = dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient
        val configuredMode = ds?.transportMode?.value?.name
            ?: settingsManager?.transportMode?.value?.name
            ?: state.lastObservedTransportMode.get()

        val mainline = buildPerNetworkTransportStats(state, "MAINLINE_BEP44")
        val libp2p = buildPerNetworkTransportStats(state, "LIBP2P_KADEMLIA")

        val mainRaceCount = state.transportAccumulators["MAINLINE_BEP44"]?.raceParticipatedCount?.get() ?: 0
        val libRaceCount = state.transportAccumulators["LIBP2P_KADEMLIA"]?.raceParticipatedCount?.get() ?: 0
        val totalRaces = maxOf(mainRaceCount, libRaceCount)
        val mainWinPct = if (totalRaces > 0) mainline.raceWinCount.toDouble() / totalRaces * 100.0 else 0.0
        val libWinPct = if (totalRaces > 0) libp2p.raceWinCount.toDouble() / totalRaces * 100.0 else 0.0

        val totalFailovers = maxOf(ds?.failoverCount?.value ?: 0, libp2p.fallbackTriggeredCount)
        val totalRecoveries = maxOf(ds?.recoveryCount?.value ?: 0, state.transportRecoveryCount.get())

        val optimalRepublishRecommendation: Map<String, Any> = mapOf(
            "mainlineOptimalIntervalMinutes" to mainline.recommendedOptimalRepublishIntervalMinutes,
            "libp2pOptimalIntervalMinutes" to libp2p.recommendedOptimalRepublishIntervalMinutes,
            "mainlineP25LifespanMinutes" to mainline.p25RecordLifespanMinutes,
            "libp2pP25LifespanMinutes" to libp2p.p25RecordLifespanMinutes,
            "mainlineHalfLifeMinutes" to mainline.meanReplicaDecayHalfLifeMinutes,
            "libp2pHalfLifeMinutes" to libp2p.meanReplicaDecayHalfLifeMinutes,
            "methodology" to "0.75 * P25(NO_REPUBLISH lifespan), fallback 0.85 * half-life"
        )

        return DualStackComparisonSummary(
            configuredMode = configuredMode,
            mainlineBep44 = mainline,
            libp2pKademlia = libp2p,
            totalFailoversToLibp2p = totalFailovers,
            totalFailoverRecoveries = totalRecoveries,
            raceTotalCount = totalRaces,
            mainlineRaceWinRatePercent = mainWinPct,
            libp2pRaceWinRatePercent = libWinPct,
            latencyDeltaP50Ms = mainline.putRttP50Ms - libp2p.putRttP50Ms,
            deliverySuccessRateDeltaPercent = libp2p.e2eDeliverySuccessRatePercent - mainline.e2eDeliverySuccessRatePercent,
            optimalRepublishRecommendation = optimalRepublishRecommendation
        )
    }

    /**
     * Prepares a Firestore-compliant aggregate-only remote session payload sourced EXCLUSIVELY from
     * [remoteAggregateState]. Raw CSV archives, exact event timestamps, and DHT/group/message prefixes
     * are strictly omitted from standard remote uploads so earlier offline experiments never leak.
     */
    fun computeChunkedSessionPayloads(
        maxChunkBytes: Long = maxChunkZipBytes,
        includeExactMeasurements: Boolean = false
    ): List<Pair<Map<String, Any>, Map<String, Any>>> {
        require(maxChunkBytes > 0L) { "maxChunkBytes must be positive" }
        val state = remoteAggregateState
        val activeRemoteSessionId = remoteSessionId
        val coarseHourMs = FirebaseResearchSync.coarseHourBucketMs(clockProvider())
        val bundleGroupId = "${activeRemoteSessionId}_$coarseHourMs"
        val appVer = try {
            BuildConfig.VERSION_NAME
        } catch (_: Throwable) {
            "1.0.0"
        }
        val verCode = try {
            BuildConfig.VERSION_CODE
        } catch (_: Throwable) {
            1
        }
        val model = Build.MODEL ?: "GenericAndroid"
        val sdkInt = Build.VERSION.SDK_INT

        val totalEvents = state.eventsCount.get()
        val firstSends = state.firstSendCount.get()
        val ownRepubs = state.ownRepublishCount.get()
        val crowdRepubs = state.crowdRepublishCount.get()
        val packetsRx = state.packetsReceivedCount.get()
        val ttlCount = state.ttlSamplesCount.get()
        val privacySummary = buildPrivacyPreservingExport(state)
        val aggregateDigest = computeSha256(
            "$activeRemoteSessionId|$coarseHourMs|$totalEvents|$firstSends|$ownRepubs|$crowdRepubs|$packetsRx|$ttlCount"
        )

        val deviceInfo: Map<String, Any> = mapOf(
            "sessionId" to activeRemoteSessionId,
            "deviceModel" to model,
            "androidVersion" to sdkInt,
            "appVersion" to appVer,
            "versionCode" to verCode
        )

        val metrics: Map<String, Any> = mapOf(
            "totalEvents" to totalEvents,
            "firstSendCount" to firstSends,
            "ownRepublishCount" to ownRepubs,
            "crowdRepublishCount" to crowdRepubs,
            "packetsReceivedCount" to packetsRx,
            "ttlSamplesCount" to ttlCount,
            "exportMode" to "AGGREGATE_ONLY",
            "rttStats" to computeRttStats(state),
            "ttlStats" to computeTtlStats(state),
            "republishStats" to computeRepublishStats(state),
            "resourceStats" to computeResourceStats(),
            "trafficShapingStats" to computeTrafficShapingStats(state).toMap(),
            "networkRttStats" to computeNetworkRttStats(state).map { it.toMap() },
            "chunkResumptionStats" to computeChunkResumptionStats(state).toMap(),
            "groupChatStats" to computeGroupChatStats(state).toMap(),
            "retentionCurveStats" to computeRetentionCurveStats(state).map { it.toMap() },
            "replicaSurvivalByMode" to computeReplicaSurvivalByMode(state).map { it.toMap() },
            "ed25519SignatureStats" to computeEd25519SignatureStats(state),
            "dhtRetentionAndConvergenceStats" to computeDhtConvergenceStats(state).toMap(),
            "endToEndDeliveryAndRekeyStats" to computeE2eDeliveryStats(state).toMap(),
            "adversarialAnomalyStats" to computeAdversarialStats(state).toMap(),
            "hardwareBatteryStats" to computeHardwareStats(state).toMap(),
            "transportComparisonStats" to computeTransportComparisonStats(state).toMap(),
            "privacyPreservingSummary" to mapOf(
                "schemaVersion" to privacySummary.schemaVersion,
                "exportCohortBucket" to privacySummary.exportCohortBucket,
                "putLatencyHistogram" to privacySummary.putLatencyHistogram.buckets,
                "getLatencyHistogram" to privacySummary.getLatencyHistogram.buckets,
                "e2eDeliveryLatencyHistogram" to privacySummary.e2eDeliveryLatencyHistogram.buckets,
                "offlineDurationBuckets" to privacySummary.offlineDurationHistogram.buckets
            ),
            "fileChecksums" to emptyMap<String, String>(),
            "manifestSha256" to aggregateDigest,
            "bundleZipSizeBytes" to 0L,
            "bundleZipStatus" to "AGGREGATE_ONLY",
            "bundleZipBase64" to "",
            "bundleChunkIndex" to 1,
            "bundleTotalChunks" to 1,
            "bundleGroupId" to bundleGroupId,
            "bundleTotalZipBytes" to 0L
        ) + if (includeExactMeasurements) exactUploadMetrics() else emptyMap()

        val probeDoc = mapOf<String, Any?>(
            "sessionId" to activeRemoteSessionId,
            "timestamp" to coarseHourMs,
            "deviceInfo" to deviceInfo,
            "metrics" to metrics,
            "schemaVersion" to FirebaseResearchSync.EXPECTED_SCHEMA_VERSION
        )
        val (privacyOk, privacyErr) = FirebaseResearchSync.validateRemoteAggregatePrivacy(probeDoc)
        check(privacyOk) { "Remote aggregate privacy invariant violated: $privacyErr" }

        return listOf(Pair(deviceInfo, metrics))
    }

    /**
     * Prepares device metadata and aggregate-only metrics conforming to `firestore.rules`
     * and remote privacy invariants (zero raw CSVs, zero target prefixes, zero exact timestamps).
     */
    fun computeSessionPayload(): Pair<Map<String, Any>, Map<String, Any>> {
        return computeChunkedSessionPayloads().first()
    }

    /**
     * Generates SessionManifest for the local/offline experiment bundle containing device specs,
     * offline counters, and SHA-256 hashes of all CSV files (both active files and rotated segments).
     */
    fun generateManifestData(): SessionManifest {
        val state = offlineExperimentState
        val checksums = mutableMapOf<String, String>()
        synchronized(csvLock) {
            for (csvFile in getAllTelemetryCsvFiles()) {
                checksums[csvFile.name] = computeSha256(csvFile)
            }
        }

        val now = clockProvider()
        val manifest = SessionManifest(
            sessionId = sessionId,
            appVersion = try { BuildConfig.VERSION_NAME } catch (_: Throwable) { "1.0.0" },
            versionCode = try { BuildConfig.VERSION_CODE } catch (_: Throwable) { 1 },
            deviceModel = Build.MODEL ?: "GenericAndroid",
            androidVersion = Build.VERSION.SDK_INT,
            createdEpochMs = now,
            isoCreatedAt = formatEpochIso(now),
            totalEvents = state.eventsCount.get(),
            firstSendCount = state.firstSendCount.get(),
            ownRepublishCount = state.ownRepublishCount.get(),
            crowdRepublishCount = state.crowdRepublishCount.get(),
            packetsReceivedCount = state.packetsReceivedCount.get(),
            ttlSamplesCount = state.ttlSamplesCount.get(),
            fileChecksums = checksums
        )
        manifest.manifestSha256 = computeSha256(manifest.toJsonString())
        return manifest
    }

    private fun refreshExportFilesAndManifest(): Pair<SessionManifest, File> {
        val dir = telemetryDir
        try {
            resourceProfiler?.exportToCsvFile(dir, "research_resource_profile.csv")
        } catch (_: Exception) {}
        initCsvFiles()
        val manifest = generateManifestData()
        val manifestFile = File(dir, "session_manifest.json")
        manifestFile.writeText(manifest.toJsonString(), Charsets.UTF_8)
        return Pair(manifest, manifestFile)
    }

    /**
     * Packs all CSV files (active + rotated) and session_manifest.json into a compressed ZIP archive.
     */
    fun buildCompressedResearchBundle(): File {
        val dir = telemetryDir
        val (_, manifestFile) = refreshExportFilesAndManifest()

        val timestamp = clockProvider()
        val zipFile = File(dir, "pqchat_research_${sessionId}_${timestamp}.zip")

        val filesToZip = synchronized(csvLock) {
            (getAllTelemetryCsvFiles() + manifestFile).filter { it.exists() && it.length() > 0 }
        }

        ZipOutputStream(BufferedOutputStream(FileOutputStream(zipFile))).use { zos ->
            for (file in filesToZip) {
                val entry = ZipEntry(file.name)
                zos.putNextEntry(entry)
                file.inputStream().use { it.copyTo(zos) }
                zos.closeEntry()
            }
        }

        return zipFile
    }

    /**
     * Builds one or more compressed ZIP bundles strictly bounded by [maxChunkBytes] (default 550 KB).
     * Automatically includes rotated CSV segments and splits oversized CSV files on newline boundaries
     * while preserving CSV headers in every slice so every part is independently parseable.
     */
    fun buildChunkedResearchBundles(maxChunkBytes: Long = maxChunkZipBytes): List<File> {
        val dir = telemetryDir
        val singleZip = buildCompressedResearchBundle()
        if (singleZip.length() <= maxChunkBytes) {
            return listOf(singleZip)
        }

        // Remove oversized single archive before generating chunked parts
        singleZip.delete()

        val (manifest, manifestFile) = refreshExportFilesAndManifest()
        val manifestBytes = manifestFile.readBytes()
        val effectiveMax = maxChunkBytes.coerceAtLeast(8_192L)
        val manifestMargin = manifestBytes.size + 4_096L
        val maxEntryCompressedBudget = (effectiveMax - manifestMargin).coerceAtLeast(2_048L)

        val csvFiles = synchronized(csvLock) { getAllTelemetryCsvFiles() }
        val namedEntries = mutableListOf<Pair<String, ByteArray>>()
        for (csvFile in csvFiles) {
            namedEntries.addAll(splitCsvFileForChunkBudget(csvFile, maxEntryCompressedBudget))
        }

        val bundleGroupId = "${sessionId}_${clockProvider()}"
        val stagedChunks = mutableListOf<MutableList<Pair<String, ByteArray>>>()
        var currentChunk = mutableListOf<Pair<String, ByteArray>>()

        for (entry in namedEntries) {
            val candidateList = ArrayList<Pair<String, ByteArray>>(currentChunk.size + 3)
            candidateList.addAll(currentChunk)
            candidateList.add(entry)
            if (stagedChunks.isEmpty()) {
                candidateList.add("session_manifest.json" to manifestBytes)
            }
            val estChunkManifest = buildChunkManifestBytes(
                bundleGroupId = bundleGroupId,
                chunkIndex = stagedChunks.size + 1,
                totalChunks = 999,
                createdEpochMs = manifest.createdEpochMs,
                isoCreatedAt = manifest.isoCreatedAt,
                entries = candidateList
            )
            val totalZipBytes = measureZipSizeBytes(candidateList + ("chunk_manifest.json" to estChunkManifest))

            if (totalZipBytes <= effectiveMax) {
                currentChunk.add(entry)
            } else {
                if (currentChunk.isNotEmpty()) {
                    stagedChunks.add(currentChunk)
                    currentChunk = mutableListOf(entry)
                } else {
                    stagedChunks.add(mutableListOf(entry))
                }
            }
        }
        if (currentChunk.isNotEmpty() || stagedChunks.isEmpty()) {
            stagedChunks.add(currentChunk)
        }

        val totalChunks = stagedChunks.size
        val timestamp = clockProvider()
        val outputFiles = mutableListOf<File>()
        for ((idx, entries) in stagedChunks.withIndex()) {
            val chunkIndex = idx + 1
            val finalEntries = ArrayList<Pair<String, ByteArray>>(entries.size + 2)
            finalEntries.addAll(entries)
            if (chunkIndex == 1) {
                finalEntries.add("session_manifest.json" to manifestBytes)
            }
            val chunkManifestBytes = buildChunkManifestBytes(
                bundleGroupId = bundleGroupId,
                chunkIndex = chunkIndex,
                totalChunks = totalChunks,
                createdEpochMs = manifest.createdEpochMs,
                isoCreatedAt = manifest.isoCreatedAt,
                entries = finalEntries
            )
            finalEntries.add("chunk_manifest.json" to chunkManifestBytes)

            val partName = String.format(
                java.util.Locale.US,
                "pqchat_research_%s_%d_part%03d_of_%03d.zip",
                sessionId,
                timestamp,
                chunkIndex,
                totalChunks
            )
            val partFile = File(dir, partName)
            ZipOutputStream(BufferedOutputStream(FileOutputStream(partFile))).use { zos ->
                for ((name, data) in finalEntries) {
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(data)
                    zos.closeEntry()
                }
            }
            outputFiles.add(partFile)
        }

        return outputFiles
    }

    private fun buildChunkManifestBytes(
        bundleGroupId: String,
        chunkIndex: Int,
        totalChunks: Int,
        createdEpochMs: Long,
        isoCreatedAt: String,
        entries: List<Pair<String, ByteArray>>
    ): ByteArray {
        val checksums = linkedMapOf<String, String>()
        for ((name, bytes) in entries) {
            checksums[name] = computeSha256(bytes)
        }
        val manifest = ChunkedBundleManifest(
            bundleGroupId = bundleGroupId,
            sessionId = sessionId,
            chunkIndex = chunkIndex,
            totalChunks = totalChunks,
            createdEpochMs = createdEpochMs,
            isoCreatedAt = isoCreatedAt,
            entryChecksums = checksums
        )
        manifest.chunkSha256 = computeSha256(manifest.toJsonString())
        return manifest.toJsonString().toByteArray(Charsets.UTF_8)
    }

    private fun splitCsvFileForChunkBudget(
        csvFile: File,
        maxCompressedBytes: Long
    ): List<Pair<String, ByteArray>> {
        val rawBytes = csvFile.readBytes()
        if (measureZipSizeBytes(listOf(csvFile.name to rawBytes)) <= maxCompressedBytes) {
            return listOf(csvFile.name to rawBytes)
        }

        val text = rawBytes.toString(Charsets.UTF_8)
        val lines = text.lines().filter { it.isNotEmpty() }
        if (lines.size <= 2) {
            return listOf(csvFile.name to rawBytes)
        }

        val header = lines.first()
        val headerBytes = (header + "\n").toByteArray(Charsets.UTF_8)
        val dataLines = lines.drop(1)
        val stem = csvFile.nameWithoutExtension
        val slices = mutableListOf<Pair<String, ByteArray>>()

        var startIdx = 0
        var partNum = 1
        while (startIdx < dataLines.size) {
            // Binary search largest slice [startIdx, endIdx) that compresses within maxCompressedBytes
            var lo = startIdx + 1
            var hi = dataLines.size
            var bestEnd = lo
            var bestBytes: ByteArray? = null

            // Fast exponential probe from startIdx + 1 upward to avoid full range rebuilds on large files
            var probeStep = 16
            var probeEnd = (startIdx + probeStep).coerceAtMost(dataLines.size)
            while (probeEnd < dataLines.size) {
                val candidate = buildCsvSliceBytes(headerBytes, dataLines, startIdx, probeEnd)
                if (measureZipSizeBytes(listOf("${stem}_p.csv" to candidate)) <= maxCompressedBytes) {
                    bestEnd = probeEnd
                    bestBytes = candidate
                    lo = probeEnd
                    probeStep *= 2
                    probeEnd = (startIdx + probeStep).coerceAtMost(dataLines.size)
                } else {
                    hi = probeEnd - 1
                    break
                }
            }

            if (probeEnd == dataLines.size && bestEnd < dataLines.size) {
                val candidate = buildCsvSliceBytes(headerBytes, dataLines, startIdx, dataLines.size)
                if (measureZipSizeBytes(listOf("${stem}_p.csv" to candidate)) <= maxCompressedBytes) {
                    bestEnd = dataLines.size
                    bestBytes = candidate
                    lo = dataLines.size + 1
                }
            }

            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val candidate = buildCsvSliceBytes(headerBytes, dataLines, startIdx, mid)
                if (measureZipSizeBytes(listOf("${stem}_p.csv" to candidate)) <= maxCompressedBytes) {
                    bestEnd = mid
                    bestBytes = candidate
                    lo = mid + 1
                } else {
                    hi = mid - 1
                }
            }

            val finalSliceBytes = bestBytes ?: buildCsvSliceBytes(headerBytes, dataLines, startIdx, bestEnd)
            val sliceName = String.format(java.util.Locale.US, "%s.part%03d.csv", stem, partNum++)
            slices.add(sliceName to finalSliceBytes)
            startIdx = bestEnd
        }

        return slices
    }

    private fun buildCsvSliceBytes(
        headerBytes: ByteArray,
        dataLines: List<String>,
        startIdx: Int,
        endIdxExclusive: Int
    ): ByteArray {
        val baos = java.io.ByteArrayOutputStream()
        baos.write(headerBytes)
        for (i in startIdx until endIdxExclusive) {
            baos.write(dataLines[i].toByteArray(Charsets.UTF_8))
            baos.write('\n'.code)
        }
        return baos.toByteArray()
    }

    private fun measureZipSizeBytes(entries: List<Pair<String, ByteArray>>): Long {
        val baos = java.io.ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, data) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        return baos.size().toLong()
    }

    /**
     * Creates an Android Intent to share the generated research CSV with external apps (Drive, Gmail, USB, etc.).
     */
    fun createShareCsvIntent(context: Context): Intent? {
        val file = masterCsvFile
        if (!file.exists() || file.length() == 0L) return null

        val uri = try {
            FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        } catch (_: Exception) {
            Uri.fromFile(file)
        }

        return Intent(Intent.ACTION_SEND).apply {
            type = "text/csv"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "PQChat Research Telemetry Master CSV ($sessionId)")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    /**
     * Creates an Android Intent to share the full compressed ZIP bundle (.zip) with external apps
     * (Google Drive, PC, messaging, email) without requiring Firebase.
     */
    fun createShareZipIntent(context: Context): Intent? {
        val zipFile = try {
            buildCompressedResearchBundle()
        } catch (_: Exception) {
            null
        } ?: return null

        if (!zipFile.exists() || zipFile.length() == 0L) return null

        val uri = try {
            FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", zipFile)
        } catch (_: Exception) {
            Uri.fromFile(zipFile)
        }

        return Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "PQChat Research Telemetry Bundle ($sessionId)")
            putExtra(Intent.EXTRA_TEXT, "PQChat DHT Research Telemetry Bundle (session: $sessionId)")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    private fun countCsvDataRows(file: File): Int {
        if (!file.exists() || file.length() == 0L) return 0
        return try {
            var lines = 0
            file.bufferedReader(Charsets.UTF_8).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isNotBlank()) lines++
                }
            }
            (lines - 1).coerceAtLeast(0)
        } catch (_: Exception) {
            0
        }
    }

    /**
     * Returns an offline readiness summary across the 9 core CSV files, DHT retention statistics,
     * and libp2p correlation logs without contacting any external service.
     */
    fun getResearchExportSummary(): ResearchExportSummary {
        initCsvFiles()
        return synchronized(csvLock) {
            val coreStatuses = getCoreResearchCsvFiles().map { file ->
                ResearchCsvFileStatus(
                    fileName = file.name,
                    exists = file.exists() && file.length() > 0L,
                    sizeBytes = if (file.exists()) file.length() else 0L,
                    dataRowCount = countCsvDataRows(file)
                )
            }
            val transportStatuses = listOf(
                transportComparisonCsvFile,
                transportRepublishCalibrationCsvFile
            ).map { file ->
                ResearchCsvFileStatus(
                    fileName = file.name,
                    exists = file.exists() && file.length() > 0L,
                    sizeBytes = if (file.exists()) file.length() else 0L,
                    dataRowCount = countCsvDataRows(file)
                )
            }
            val rotated = getRotatedCsvFiles()
            val totalBytes = coreStatuses.sumOf { it.sizeBytes } +
                transportStatuses.sumOf { it.sizeBytes } +
                rotated.sumOf { it.length() }
            val offlineState = offlineExperimentState
            val ttlStats = computeTtlStats(offlineState)
            val survivalRate = (ttlStats["survivalRatePercent"] as? Number)?.toDouble() ?: 0.0
            val mainlineOps = offlineState.transportAccumulators["MAINLINE_BEP44"]?.totalOps?.get() ?: 0
            val libp2pAcc = offlineState.transportAccumulators["LIBP2P_KADEMLIA"]
            val libp2pOps = libp2pAcc?.totalOps?.get() ?: 0
            val failovers = maxOf((dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.failoverCount?.value ?: 0, libp2pAcc?.fallbackTriggeredCount?.get() ?: 0)
            ResearchExportSummary(
                sessionId = sessionId,
                archiveFilename = BLINDED_EXPERIMENT_ZIP_FILENAME,
                coreCsvFiles = coreStatuses,
                transportCsvFiles = transportStatuses,
                rotatedCsvCount = rotated.size,
                totalCsvBytes = totalBytes,
                totalEvents = offlineState.eventsCount.get(),
                ttlSamplesCount = offlineState.ttlSamplesCount.get(),
                ttlSurvivalRatePercent = survivalRate,
                mainlineOpsCount = mainlineOps,
                libp2pOpsCount = libp2pOps,
                libp2pCorrelationEntriesCount = libp2pCorrelationLogs.size,
                transportFailoverCount = failovers,
                isOfflineExperimentEnabled = isOfflineExperimentEnabled,
                isActiveProbesEnabled = isActiveProbesEnabled,
                isRemoteUploadEnabled = isRemoteUploadEnabled
            )
        }
    }

    /** Builds deterministic JSON for DHT retention statistics and survival curves. */
    fun buildDhtRetentionStatsJson(): String {
        val state = offlineExperimentState
        val now = clockProvider()
        val payload = linkedMapOf<String, Any?>(
            "schemaVersion" to 2,
            "sessionId" to sessionId,
            "generatedEpochMs" to now,
            "isoGeneratedAt" to formatEpochIso(now),
            "offlineOnly" to !isRemoteUploadEnabled,
            "ttlSummary" to computeTtlStats(state),
            "republishSummary" to computeRepublishStats(state),
            "dhtRetentionAndConvergence" to computeDhtConvergenceStats(state).toMap(),
            "retentionCurve" to computeRetentionCurveStats(state).map { it.toMap() },
            "replicaSurvivalByMode" to computeReplicaSurvivalByMode(state).map { it.toMap() },
            "ed25519SignatureStats" to computeEd25519SignatureStats(state)
        )
        return toJsonString(payload, indent = 0)
    }

    /** Builds deterministic JSON for Mainline BEP-44 vs libp2p correlation logs and comparison stats. */
    fun buildLibp2pCorrelationLogsJson(): String {
        val state = offlineExperimentState
        val now = clockProvider()
        val entries = libp2pCorrelationLogs.toList()
        val payload = linkedMapOf<String, Any?>(
            "schemaVersion" to 2,
            "sessionId" to sessionId,
            "generatedEpochMs" to now,
            "isoGeneratedAt" to formatEpochIso(now),
            "offlineOnly" to !isRemoteUploadEnabled,
            "transportComparison" to computeTransportComparisonStats(state).toMap(),
            "correlationEntriesCount" to entries.size,
            "correlationLogs" to entries.map { it.toMap() }
        )
        return toJsonString(payload, indent = 0)
    }

    /**
     * Packages all 9 core telemetry CSVs, transport CSVs, rotated CSV segments, DHT retention stats,
     * libp2p correlation logs, and SHA-256 integrity manifest into an AES-256 password-encrypted
     * `blinded_private_dht_experiment.zip` archive strictly offline without staging plaintext ZIPs.
     */
    fun buildEncryptedBlindedExperimentBundle(
        password: CharArray,
        outputDir: File = File(telemetryDir, "exports"),
        testerTag: String? = null
    ): EncryptedExperimentBundleResult {
        require(password.size >= MIN_EXPORT_PASSPHRASE_LENGTH && password.any { !it.isWhitespace() }) {
            "Archive passphrase must be at least $MIN_EXPORT_PASSPHRASE_LENGTH non-whitespace characters."
        }
        try {
            resourceProfiler?.exportToCsvFile(telemetryDir, "research_resource_profile.csv")
        } catch (_: Exception) {}
        initCsvFiles()

        val entries = LinkedHashMap<String, ByteArray>()
        if (isExactMeasurementEnabled) flushExactRows()
        synchronized(csvLock) {
            val allCsv = (getCoreResearchCsvFiles() +
                listOf(transportComparisonCsvFile, transportRepublishCalibrationCsvFile) +
                getRotatedCsvFiles()).distinctBy { it.name }
            for (csvFile in allCsv) {
                if (csvFile.exists()) {
                    entries[csvFile.name] = csvFile.readBytes()
                }
            }
            if (isExactMeasurementEnabled) {
                exactMetricsDir.listFiles { f -> f.isFile && f.extension == "csv" }
                    ?.sortedBy { it.name }
                    ?.forEach { entries[it.name] = it.readBytes() }
            }
        }

        entries[DHT_RETENTION_STATS_FILENAME] = buildDhtRetentionStatsJson().toByteArray(Charsets.UTF_8)
        entries[LIBP2P_CORRELATION_LOGS_FILENAME] = buildLibp2pCorrelationLogsJson().toByteArray(Charsets.UTF_8)

        val entryChecksums = LinkedHashMap<String, String>()
        for ((name, data) in entries) {
            entryChecksums[name] = computeSha256(data)
        }

        val offlineState = offlineExperimentState
        val now = clockProvider()
        val manifest = SessionManifest(
            sessionId = sessionId,
            appVersion = try { BuildConfig.VERSION_NAME } catch (_: Throwable) { "1.0.0" },
            versionCode = try { BuildConfig.VERSION_CODE } catch (_: Throwable) { 1 },
            deviceModel = Build.MODEL ?: "GenericAndroid",
            androidVersion = Build.VERSION.SDK_INT,
            createdEpochMs = now,
            isoCreatedAt = formatEpochIso(now),
            totalEvents = offlineState.eventsCount.get(),
            firstSendCount = offlineState.firstSendCount.get(),
            ownRepublishCount = offlineState.ownRepublishCount.get(),
            crowdRepublishCount = offlineState.crowdRepublishCount.get(),
            packetsReceivedCount = offlineState.packetsReceivedCount.get(),
            ttlSamplesCount = offlineState.ttlSamplesCount.get(),
            fileChecksums = entryChecksums
        )
        manifest.manifestSha256 = computeSha256(manifest.toJsonString())

        val sanitizedTag = testerTag
            ?.replace(Regex("[^A-Za-z0-9_-]"), "")
            ?.take(32)
            ?.takeIf { it.isNotEmpty() }

        val manifestPayload = linkedMapOf<String, Any?>(
            "sessionId" to manifest.sessionId,
            "appVersion" to manifest.appVersion,
            "versionCode" to manifest.versionCode,
            "deviceModel" to manifest.deviceModel,
            "androidVersion" to manifest.androidVersion,
            "createdEpochMs" to manifest.createdEpochMs,
            "isoCreatedAt" to manifest.isoCreatedAt,
            "totalEvents" to manifest.totalEvents,
            "firstSendCount" to manifest.firstSendCount,
            "ownRepublishCount" to manifest.ownRepublishCount,
            "crowdRepublishCount" to manifest.crowdRepublishCount,
            "packetsReceivedCount" to manifest.packetsReceivedCount,
            "ttlSamplesCount" to manifest.ttlSamplesCount,
            "archiveFilename" to BLINDED_EXPERIMENT_ZIP_FILENAME,
            "encryption" to "ZIP_AES_256",
            "offlineOnly" to !isRemoteUploadEnabled,
            "fileChecksums" to entryChecksums,
            "manifestSha256" to manifest.manifestSha256
        )
        if (sanitizedTag != null) {
            manifestPayload["cohortTag"] = sanitizedTag
        }
        entries[SESSION_MANIFEST_FILENAME] = toJsonString(manifestPayload, indent = 0).toByteArray(Charsets.UTF_8)

        outputDir.mkdirs()
        val targetFile = File(outputDir, BLINDED_EXPERIMENT_ZIP_FILENAME)
        val tmpFile = File.createTempFile("blinded_exp_", ".zip.tmp", outputDir)
        try {
            net.lingala.zip4j.io.outputstream.ZipOutputStream(tmpFile.outputStream().buffered(), password).use { zos ->
                for ((name, data) in entries) {
                    val params = net.lingala.zip4j.model.ZipParameters().apply {
                        fileNameInZip = name
                        isEncryptFiles = true
                        encryptionMethod = net.lingala.zip4j.model.enums.EncryptionMethod.AES
                        aesKeyStrength = net.lingala.zip4j.model.enums.AesKeyStrength.KEY_STRENGTH_256
                    }
                    zos.putNextEntry(params)
                    zos.write(data)
                    zos.closeEntry()
                }
            }
            if (targetFile.exists()) {
                targetFile.delete()
            }
            if (!tmpFile.renameTo(targetFile)) {
                tmpFile.copyTo(targetFile, overwrite = true)
                tmpFile.delete()
            }
            return EncryptedExperimentBundleResult(
                archiveFile = targetFile,
                sizeBytes = targetFile.length(),
                entryCount = entries.size,
                entryChecksums = entryChecksums,
                manifestSha256 = manifest.manifestSha256,
                encryptionSpec = "ZIP_AES_256"
            )
        } catch (error: Throwable) {
            tmpFile.delete()
            throw error
        }
    }

    /**
     * Generates the AES-256 encrypted `blinded_private_dht_experiment.zip` inside `cacheDir/research_exports`
     * and builds a FileProvider-backed Android Sharesheet `ACTION_SEND` Intent without any Google/Firebase services.
     */
    suspend fun createEncryptedExperimentShareIntent(
        context: Context,
        password: CharArray,
        testerTag: String? = null,
        fileUriProvider: (Context, File) -> Uri = { ctx, file ->
            FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
        }
    ): Pair<Intent, EncryptedExperimentBundleResult> = withContext(Dispatchers.IO) {
        val exportsDir = File(context.cacheDir, "research_exports").apply { mkdirs() }
        val result = buildEncryptedBlindedExperimentBundle(
            password = password,
            outputDir = exportsDir,
            testerTag = testerTag
        )
        val uri = fileUriProvider(context, result.archiveFile)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_TITLE, BLINDED_EXPERIMENT_ZIP_FILENAME)
            putExtra(Intent.EXTRA_SUBJECT, "PQChat Blinded DHT Experiment ($sessionId)")
            putExtra(
                Intent.EXTRA_TEXT,
                "Encrypted AES-256 research archive ($BLINDED_EXPERIMENT_ZIP_FILENAME, ${result.entryCount} files)."
            )
            clipData = android.content.ClipData.newRawUri(BLINDED_EXPERIMENT_ZIP_FILENAME, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        intent to result
    }

    private fun escapeJson(value: String): String {
        val sb = StringBuilder(value.length + 8)
        for (ch in value) {
            when (ch) {
                '\\' -> sb.append("\\\\")

                '"' -> sb.append("\\\"")

                '\b' -> sb.append("\\b")

                '\u000C' -> sb.append("\\f")

                '\n' -> sb.append("\\n")

                '\r' -> sb.append("\\r")

                '\t' -> sb.append("\\t")

                else -> {
                    if (ch.code < 0x20) {
                        sb.append(String.format(java.util.Locale.US, "\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        return sb.toString()
    }

    private fun toJsonString(value: Any?, indent: Int): String {
        val pad = "  ".repeat(indent)
        val childPad = "  ".repeat(indent + 1)
        return when (value) {
            null -> "null"

            is Boolean -> value.toString()

            is Int, is Long, is Short, is Byte -> value.toString()

            is Double -> if (value.isFinite()) String.format(java.util.Locale.US, "%.6f", value) else "0.0"

            is Float -> if (value.isFinite()) String.format(java.util.Locale.US, "%.6f", value.toDouble()) else "0.0"

            is Number -> value.toString()

            is String -> "\"${escapeJson(value)}\""

            is Map<*, *> -> {
                if (value.isEmpty()) "{}"
                else value.entries.joinToString(
                    prefix = "{\n",
                    postfix = "\n$pad}",
                    separator = ",\n"
                ) { (k, v) ->
                    "$childPad\"${escapeJson(k.toString())}\": ${toJsonString(v, indent + 1)}"
                }
            }

            is Collection<*> -> {
                if (value.isEmpty()) "[]"
                else value.joinToString(
                    prefix = "[\n",
                    postfix = "\n$pad]",
                    separator = ",\n"
                ) { item ->
                    "$childPad${toJsonString(item, indent + 1)}"
                }
            }

            else -> "\"${escapeJson(value.toString())}\""
        }
    }

    /**
     * Manually triggers an immediate batch synchronization of aggregate-only telemetry to the
     * optional remote receiver (e.g. Google Cloud Firestore on Firebase Spark free tier).
     * Strictly requires explicit remote upload consent (isRemoteUploadEnabled == true)
     * and aborts immediately if consent is revoked or toggled mid-upload.
     */
    suspend fun forceFirebaseSync(): Boolean = withContext(Dispatchers.IO) {
        if (!isRemoteUploadEnabled) return@withContext false
        val capturedEpoch = remoteConsentEpoch.get()
        val uploadSessionId = remoteSessionId
        val currentJob = coroutineContext[Job]
        activeUploadJob.set(currentJob)
        try {
            val payloads = computeChunkedSessionPayloads(includeExactMeasurements = true)
            if (!isRemoteUploadEnabled || remoteConsentEpoch.get() != capturedEpoch) return@withContext false
            firebaseSync.syncResearchSessionChunks(
                sessionId = uploadSessionId,
                payloads = payloads,
                isManual = true,
                isConsentStillValid = {
                    isRemoteUploadEnabled &&
                        remoteConsentEpoch.get() == capturedEpoch &&
                        (payloads.none { TransportMeasurement.FIREBASE_KEY in it.second } || isExactMeasurementEnabled)
                }
            )
        } finally {
            activeUploadJob.compareAndSet(currentJob, null)
        }
    }

    /** Cancels background telemetry coroutines, unregisters consent listeners, and stops the TTL sampler and remote sync receiver. */
    fun stop() {
        settingsManager?.removeResearchConsentListener(consentListener)
        exactRowsReady.close()
        flushExactRows()
        scope.cancel()
        ttlSampler?.stop()
        firebaseSync.stop()
    }
}
