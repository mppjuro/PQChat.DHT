package org.pqchat.dht.research

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/**
 * Data structures for academic research telemetry on PQC BitTorrent Mainline DHT messaging.
 * Guaranteed privacy: strictly ZERO plaintext, ZERO seeds, ZERO private keys.
 * Target hashes are truncated to 8-character hex prefixes for correlation without address disclosure.
 */

private val isoFormatter: ThreadLocal<SimpleDateFormat> = ThreadLocal.withInitial {
    SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
}

fun formatEpochIso(epochMs: Long): String = isoFormatter.get()?.format(Date(epochMs)) ?: ""

/**
 * Telemetry record for an individual packet send, receive, republish or dummy event.
 */
data class PacketTelemetryEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val role: PacketRole,
    val targetPrefix: String, // 8 hex chars
    val seqNum: Long = 1L,
    val payloadBytes: Int = 900,
    val rttMs: Long = 0L,
    val nodesQueried: Int = 0,
    val nodesResponded: Int = 0,
    val lookupHops: Int = 0,
    val success: Boolean = true,
    val republishAttempt: Int = 0,
    val messageAgeMs: Long = 0L,
    val networkType: String = "UNKNOWN",
    val pollingState: String = "UNKNOWN",
    val replicationK: Int = 8,
    val poissonLambda: Double = 0.0,
    val batteryCurrentUa: Long = 0L,
    val batteryLevelPct: Int = 100,
    val errorCode: String? = null
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "eventId" to eventId,
        "sessionId" to sessionId,
        "timestampEpochMs" to timestampEpochMs,
        "isoTimestamp" to isoTimestamp,
        "role" to role.name,
        "roleDisplayName" to role.displayName,
        "targetPrefix" to targetPrefix,
        "seqNum" to seqNum,
        "payloadBytes" to payloadBytes,
        "rttMs" to rttMs,
        "nodesQueried" to nodesQueried,
        "nodesResponded" to nodesResponded,
        "lookupHops" to lookupHops,
        "success" to success,
        "republishAttempt" to republishAttempt,
        "messageAgeMs" to messageAgeMs,
        "networkType" to networkType,
        "pollingState" to pollingState,
        "replicationK" to replicationK,
        "poissonLambda" to poissonLambda,
        "batteryCurrentUa" to batteryCurrentUa,
        "batteryLevelPct" to batteryLevelPct,
        "errorCode" to errorCode
    )

    fun toCsvRow(): String {
        val safeError = (errorCode ?: "").replace("\"", "\"\"")
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,${role.name},\"${role.displayName}\",$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,$messageAgeMs,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,\"$safeError\""
    }

    fun toMasterCsvRow(): String {
        val safeError = (errorCode ?: "").replace("\"", "\"\"")
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,PACKET_EVENT,${role.name},$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,$messageAgeMs,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,\"\",$success,\"\",\"\",\"$safeError\""
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,role,role_display_name,target_prefix,seq_num,payload_bytes,rtt_ms,nodes_queried,nodes_responded,lookup_hops,success,republish_attempt,message_age_ms,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,error_code"
    }
}

/**
 * Republishing strategy mode used to partition BEP 44 replica survival curves.
 */
enum class RepublishMode(val displayName: String) {
    /** Control group: record published once without any periodic refresh. */
    NO_REPUBLISH("No Republishing"),

    /** Sender periodically republishes its own unacknowledged message. */
    OWN_REPUBLISH("Own Republish"),

    /** Third-party peers relay cached BEP 44 records via Blind Cooperative Republishing. */
    CROWD_REPUBLISH("Crowd Republish (Blind Cooperative)")
}

/**
 * Telemetry record for an empirical DHT retention (TTL) probe checking packet survival.
 */
data class TtlSampleEvent(
    val sampleId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val targetPrefix: String, // 8 hex chars
    val initialPutEpochMs: Long,
    val elapsedMinutes: Double,
    val elapsedHours: Double,
    val republishActive: Boolean,
    val isAlive: Boolean,
    val nodesQueried: Int = 0,
    val nodesResponded: Int = 0,
    val lookupHops: Int = 0,
    val probeRttMs: Long = 0L,
    val confirmedLifespanMinutes: Double? = null,
    val networkType: String = "UNKNOWN",
    val pollingState: String = "UNKNOWN",
    val replicationK: Int = 8,
    val poissonLambda: Double = 0.0,
    val batteryCurrentUa: Long = 0L,
    val batteryLevelPct: Int = 100,
    val republishMode: RepublishMode = if (republishActive) RepublishMode.OWN_REPUBLISH else RepublishMode.NO_REPUBLISH,
    val transportBackend: String = "MAINLINE_BEP44"
) {
    /** Number of live responding replicas k_alive bounded by replicationK. */
    val kAlive: Int
        get() = if (isAlive) nodesResponded.coerceIn(0, replicationK.coerceAtLeast(1)) else 0

    /** Normalized replica survival ratio k_alive / K in [0.0, 1.0]. */
    val replicaSurvivalRatio: Double
        get() = kAlive.toDouble() / replicationK.coerceAtLeast(1).toDouble()

    fun toMap(): Map<String, Any?> = mapOf(
        "sampleId" to sampleId,
        "sessionId" to sessionId,
        "timestampEpochMs" to timestampEpochMs,
        "isoTimestamp" to isoTimestamp,
        "targetPrefix" to targetPrefix,
        "initialPutEpochMs" to initialPutEpochMs,
        "elapsedMinutes" to elapsedMinutes,
        "elapsedHours" to elapsedHours,
        "republishActive" to republishActive,
        "republishMode" to republishMode.name,
        "transportBackend" to transportBackend,
        "isAlive" to isAlive,
        "nodesQueried" to nodesQueried,
        "nodesResponded" to nodesResponded,
        "kAlive" to kAlive,
        "replicaSurvivalRatio" to replicaSurvivalRatio,
        "lookupHops" to lookupHops,
        "probeRttMs" to probeRttMs,
        "confirmedLifespanMinutes" to confirmedLifespanMinutes,
        "networkType" to networkType,
        "pollingState" to pollingState,
        "replicationK" to replicationK,
        "poissonLambda" to poissonLambda,
        "batteryCurrentUa" to batteryCurrentUa,
        "batteryLevelPct" to batteryLevelPct
    )

    fun toCsvRow(): String {
        val elapsedMinStr = String.format(Locale.US, "%.2f", elapsedMinutes)
        val elapsedHrStr = String.format(Locale.US, "%.4f", elapsedHours)
        val confirmedStr = confirmedLifespanMinutes?.let { String.format(Locale.US, "%.2f", it) } ?: ""
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        val survivalStr = String.format(Locale.US, "%.6f", replicaSurvivalRatio)
        return "$sampleId,$sessionId,$timestampEpochMs,$isoTimestamp,$targetPrefix,$initialPutEpochMs,$elapsedMinStr,$elapsedHrStr,$republishActive,$isAlive,$nodesQueried,$nodesResponded,$lookupHops,$probeRttMs,$confirmedStr,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,${republishMode.name},$kAlive,$survivalStr,$transportBackend"
    }

    fun toMasterCsvRow(): String {
        val elapsedHrStr = String.format(Locale.US, "%.4f", elapsedHours)
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$sampleId,$sessionId,$timestampEpochMs,$isoTimestamp,TTL_PROBE,TTL_PROBE,$targetPrefix,1,900,$probeRttMs,$nodesQueried,$nodesResponded,$lookupHops,$isAlive,0,0,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,$republishActive,$isAlive,$elapsedHrStr,\"\",\"mode=${republishMode.name};kAlive=$kAlive;backend=$transportBackend\""
    }

    companion object {
        const val CSV_HEADER =
            "sample_id,session_id,timestamp_epoch_ms,iso_timestamp,target_prefix,initial_put_epoch_ms,elapsed_minutes,elapsed_hours,republish_active,is_alive,nodes_queried,nodes_responded,lookup_hops,probe_rtt_ms,confirmed_lifespan_minutes,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,republish_mode,k_alive,replica_survival_ratio,transport_backend"
    }
}

/**
 * End-to-end lifecycle summary of an individual message and its republish iterations.
 */
data class RepublishAnalysisSummary(
    val messagePrefix: String, // 8 hex chars
    val sessionId: String,
    val initialSentEpochMs: Long,
    val deliveredEpochMs: Long = -1L,
    val isDelivered: Boolean = false,
    val totalRepublishes: Int = 0,
    val timeToFirstRepublishMs: Long = 0L,
    val endToEndDeliveryLatencyMs: Long = 0L,
    val crowdRelayed: Boolean = false,
    val finalStatus: String = "PENDING"
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "messagePrefix" to messagePrefix,
        "sessionId" to sessionId,
        "initialSentEpochMs" to initialSentEpochMs,
        "deliveredEpochMs" to deliveredEpochMs,
        "isDelivered" to isDelivered,
        "totalRepublishes" to totalRepublishes,
        "timeToFirstRepublishMs" to timeToFirstRepublishMs,
        "endToEndDeliveryLatencyMs" to endToEndDeliveryLatencyMs,
        "crowdRelayed" to crowdRelayed,
        "finalStatus" to finalStatus
    )

    fun toCsvRow(): String {
        return "$messagePrefix,$sessionId,$initialSentEpochMs,$deliveredEpochMs,$isDelivered,$totalRepublishes,$timeToFirstRepublishMs,$endToEndDeliveryLatencyMs,$crowdRelayed,$finalStatus"
    }

    fun toMasterCsvRow(): String {
        val iso = formatEpochIso(initialSentEpochMs)
        return "summary_$messagePrefix,$sessionId,$initialSentEpochMs,$iso,REPUBLISH_SUMMARY,SUMMARY,$messagePrefix,1,900,0,0,0,0,$isDelivered,$totalRepublishes,0,\"\",\"\",8,0.0,0,100,$crowdRelayed,$isDelivered,\"\",$endToEndDeliveryLatencyMs,$finalStatus"
    }

    companion object {
        const val CSV_HEADER =
            "message_prefix,session_id,initial_sent_epoch_ms,delivered_epoch_ms,is_delivered,total_republishes,time_to_first_republish_ms,e2e_delivery_latency_ms,crowd_relayed,final_status"
    }
}

/**
 * Telemetry record for group chat operations (multi-recipient broadcast, delivery latency,
 * fan-out delivery skew, recipient target isolation, and key rotation convergence).
 */
data class GroupTelemetryEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val eventType: String, // "BROADCAST", "RECEIVE", "FAN_OUT_SKEW", "KEY_ROTATION"
    val groupIdPrefix: String, // 8 hex chars
    val groupSizeM: Int,
    val latencyMs: Long = 0L,
    val fanOutSkewMs: Long = 0L,
    val keyRotationConvergenceMs: Long = 0L,
    val epoch: Long = 1L,
    val uniqueTargetCount: Int = groupSizeM,
    val interleavedCoverCount: Int = 0
) {
    /** Recipient slot decorrelation score in [0.0, 1.0]: 1.0 if all N recipients use distinct slots, 0.0 if shared slot. */
    val targetDecorrelationRatio: Double
        get() = when {
            groupSizeM <= 0 -> 0.0
            groupSizeM == 1 -> if (uniqueTargetCount >= 1) 1.0 else 0.0
            uniqueTargetCount <= 1 -> 0.0
            else -> ((uniqueTargetCount.coerceAtMost(groupSizeM) - 1).toDouble() / (groupSizeM - 1).toDouble()).coerceIn(0.0, 1.0)
        }

    /** Fraction of cover/interleaved packets masking real group size N in [0.0, 1.0). */
    val coverPaddingRatio: Double
        get() = if (groupSizeM + interleavedCoverCount > 0) {
            interleavedCoverCount.coerceAtLeast(0).toDouble() / (groupSizeM + interleavedCoverCount).toDouble()
        } else {
            0.0
        }

    fun toMap(): Map<String, Any?> = mapOf(
        "eventId" to eventId,
        "sessionId" to sessionId,
        "timestampEpochMs" to timestampEpochMs,
        "isoTimestamp" to isoTimestamp,
        "eventType" to eventType,
        "groupIdPrefix" to groupIdPrefix,
        "groupSizeM" to groupSizeM,
        "latencyMs" to latencyMs,
        "fanOutSkewMs" to fanOutSkewMs,
        "keyRotationConvergenceMs" to keyRotationConvergenceMs,
        "epoch" to epoch,
        "uniqueTargetCount" to uniqueTargetCount,
        "interleavedCoverCount" to interleavedCoverCount,
        "targetDecorrelationRatio" to targetDecorrelationRatio,
        "coverPaddingRatio" to coverPaddingRatio
    )

    fun toCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$eventType,$groupIdPrefix,$groupSizeM,$latencyMs,$fanOutSkewMs,$keyRotationConvergenceMs,$epoch,$uniqueTargetCount,$interleavedCoverCount"
    }

    fun toMasterCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,GROUP_EVENT,$eventType,$groupIdPrefix,1,900,$latencyMs,$groupSizeM,$groupSizeM,0,true,0,0,\"\",\"\",8,0.0,0,100,false,true,\"\",$latencyMs,\"epoch=$epoch;skew=$fanOutSkewMs;rekey=$keyRotationConvergenceMs;uniq=$uniqueTargetCount;cover=$interleavedCoverCount\""
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,event_type,group_id_prefix,group_size_m,latency_ms,fan_out_skew_ms,key_rotation_convergence_ms,epoch,unique_target_count,interleaved_cover_count"
    }
}

/**
 * Empirical traffic shaping and anonymity efficacy metrics.
 */
data class TrafficShapingStats(
    val sampleCount: Int,
    val meanInterPacketMs: Double,
    val varianceInterPacketMs: Double,
    val coefficientOfVariation: Double,
    val kolmogorovSmirnovD: Double,
    val kolmogorovSmirnovPValue: Double = 0.0,
    val deltaTheoreticalMeanMs: Double = 0.0,
    val deltaActualMeanMs: Double = meanInterPacketMs,
    val wakeUpJitterMeanMs: Double = 0.0,
    val wakeUpJitterMaxMs: Long = 0L,
    val packetRoleDistribution: Map<String, Int> = emptyMap(),
    val shannonEntropyBits: Double = 0.0,
    val realMsgCount: Int,
    val coverDummyCount: Int,
    val blindRepublishCount: Int,
    val decoyGetCount: Int,
    val tombstoneCount: Int,
    val totalOutboundPackets: Int,
    val realMsgPercent: Double,
    val coverDummyPercent: Double,
    val blindRepublishPercent: Double,
    val decoyGetPercent: Double,
    val tombstonePercent: Double,
    val targetEntropyBits: Double,
    val targetEntropyNormalized: Double,
    val klDivergenceNats: Double = 0.0,
    val klDivergenceConfiguredNats: Double = 0.0,
    val andersonDarlingA2: Double = 0.0,
    val andersonDarlingA2Star: Double = 0.0,
    val andersonDarlingPValue: Double = 1.0,
    val targetNibbleEntropyBits: Double = 0.0,
    val targetNibbleEntropyNormalized: Double = 0.0,
    val uniqueTargetPrefixesCount: Int = 0,
    val targetUniqueRatio: Double = 0.0
) {
    fun toMap(): Map<String, Any> = mapOf(
        "sampleCount" to sampleCount,
        "meanInterPacketMs" to meanInterPacketMs,
        "varianceInterPacketMs" to varianceInterPacketMs,
        "coefficientOfVariation" to coefficientOfVariation,
        "kolmogorovSmirnovD" to kolmogorovSmirnovD,
        "kolmogorovSmirnovPValue" to kolmogorovSmirnovPValue,
        "klDivergenceNats" to klDivergenceNats,
        "klDivergenceConfiguredNats" to klDivergenceConfiguredNats,
        "andersonDarlingA2" to andersonDarlingA2,
        "andersonDarlingA2Star" to andersonDarlingA2Star,
        "andersonDarlingPValue" to andersonDarlingPValue,
        "deltaTheoreticalMeanMs" to deltaTheoreticalMeanMs,
        "deltaActualMeanMs" to deltaActualMeanMs,
        "wakeUpJitterMeanMs" to wakeUpJitterMeanMs,
        "wakeUpJitterMaxMs" to wakeUpJitterMaxMs,
        "packetRoleDistribution" to packetRoleDistribution,
        "shannonEntropyBits" to shannonEntropyBits,
        "realMsgCount" to realMsgCount,
        "coverDummyCount" to coverDummyCount,
        "blindRepublishCount" to blindRepublishCount,
        "decoyGetCount" to decoyGetCount,
        "tombstoneCount" to tombstoneCount,
        "totalOutboundPackets" to totalOutboundPackets,
        "realMsgPercent" to realMsgPercent,
        "coverDummyPercent" to coverDummyPercent,
        "blindRepublishPercent" to blindRepublishPercent,
        "decoyGetPercent" to decoyGetPercent,
        "tombstonePercent" to tombstonePercent,
        "targetEntropyBits" to targetEntropyBits,
        "targetEntropyNormalized" to targetEntropyNormalized,
        "targetNibbleEntropyBits" to targetNibbleEntropyBits,
        "targetNibbleEntropyNormalized" to targetNibbleEntropyNormalized,
        "uniqueTargetPrefixesCount" to uniqueTargetPrefixesCount,
        "targetUniqueRatio" to targetUniqueRatio
    )
}

/**
 * Retention and Kademlia routing convergence metrics.
 */
data class DhtRetentionAndConvergenceStats(
    val putLatencyP50Ms: Long,
    val putLatencyP90Ms: Long,
    val putLatencyP95Ms: Long,
    val putLatencyP99Ms: Long,
    val getLatencyP50Ms: Long,
    val getLatencyP90Ms: Long,
    val getLatencyP95Ms: Long,
    val getLatencyP99Ms: Long,
    val avgNodesQueriedPerOp: Double,
    val krpcTimeoutRatePercent: Double,
    val replicaSurvivalRateKAliveOverK: Double,
    val preWarmingHitRatePercent: Double,
    val fastTerminationSavingsPercent: Double,
    val subnet24EntropyBits: Double,
    val ttlDecayCurve: List<Map<String, Any>>,
    val replicaSurvivalByMode: List<Map<String, Any>> = emptyList()
) {
    fun toMap(): Map<String, Any> = mapOf(
        "putLatencyP50Ms" to putLatencyP50Ms,
        "putLatencyP90Ms" to putLatencyP90Ms,
        "putLatencyP95Ms" to putLatencyP95Ms,
        "putLatencyP99Ms" to putLatencyP99Ms,
        "getLatencyP50Ms" to getLatencyP50Ms,
        "getLatencyP90Ms" to getLatencyP90Ms,
        "getLatencyP95Ms" to getLatencyP95Ms,
        "getLatencyP99Ms" to getLatencyP99Ms,
        "avgNodesQueriedPerOp" to avgNodesQueriedPerOp,
        "krpcTimeoutRatePercent" to krpcTimeoutRatePercent,
        "replicaSurvivalRateKAliveOverK" to replicaSurvivalRateKAliveOverK,
        "preWarmingHitRatePercent" to preWarmingHitRatePercent,
        "fastTerminationSavingsPercent" to fastTerminationSavingsPercent,
        "subnet24EntropyBits" to subnet24EntropyBits,
        "ttlDecayCurve" to ttlDecayCurve,
        "replicaSurvivalByMode" to replicaSurvivalByMode
    )
}

/**
 * End-to-end delivery and PQC rekeying metrics partitioned by device lifecycle and transport.
 */
data class EndToEndDeliveryAndRekeyStats(
    val deliveryLatencyByLifecycle: Map<String, Double>,
    val deliveryLatencyByTransport: Map<String, Double>,
    val coverAckLatencyByLifecycle: Map<String, Double>,
    val avgPqcRekeyDurationMs: Double,
    val avgGroupKeyRotationDurationMs: Double,
    val totalPqcRekeys: Int,
    val totalGroupRotations: Int
) {
    fun toMap(): Map<String, Any> = mapOf(
        "deliveryLatencyByLifecycle" to deliveryLatencyByLifecycle,
        "deliveryLatencyByTransport" to deliveryLatencyByTransport,
        "coverAckLatencyByLifecycle" to coverAckLatencyByLifecycle,
        "avgPqcRekeyDurationMs" to avgPqcRekeyDurationMs,
        "avgGroupKeyRotationDurationMs" to avgGroupKeyRotationDurationMs,
        "totalPqcRekeys" to totalPqcRekeys,
        "totalGroupRotations" to totalGroupRotations
    )
}

/**
 * Adversarial anomaly counters and protocol threat mitigation telemetry.
 */
data class AdversarialAnomalyStats(
    val badEd25519SignatureCount: Int,
    val badAeadTagCount: Int,
    val seqRollbackAttemptsCount: Int,
    val slidingWindowDuplicateRejections: Int,
    val blockedTorColdStartLeaks: Int,
    val totalAdversarialEvents: Int
) {
    fun toMap(): Map<String, Any> = mapOf(
        "badEd25519SignatureCount" to badEd25519SignatureCount,
        "badAeadTagCount" to badAeadTagCount,
        "seqRollbackAttemptsCount" to seqRollbackAttemptsCount,
        "slidingWindowDuplicateRejections" to slidingWindowDuplicateRejections,
        "blockedTorColdStartLeaks" to blockedTorColdStartLeaks,
        "totalAdversarialEvents" to totalAdversarialEvents
    )
}

/**
 * Hardware and battery impact metrics profiled across Poisson traffic profiles.
 */
data class HardwareBatteryStats(
    val batteryDrainUahPerHour: Double,
    val batteryPercentPerHour: Double,
    val ramPssKb: Long,
    val udpTxBytesPerHour: Long,
    val udpRxBytesPerHour: Long,
    val statsByPoissonProfile: Map<String, Map<String, Any>>,
    val totalEnergyDrainUah: Double = 0.0,
    val deliveredRealMessagesCount: Int = 0,
    val energyOverheadUahPerDeliveredMsg: Double = 0.0,
    val energyOverheadUahPerRealSentMsg: Double = 0.0
) {
    fun toMap(): Map<String, Any> = mapOf(
        "batteryDrainUahPerHour" to batteryDrainUahPerHour,
        "batteryPercentPerHour" to batteryPercentPerHour,
        "ramPssKb" to ramPssKb,
        "udpTxBytesPerHour" to udpTxBytesPerHour,
        "udpRxBytesPerHour" to udpRxBytesPerHour,
        "statsByPoissonProfile" to statsByPoissonProfile,
        "totalEnergyDrainUah" to totalEnergyDrainUah,
        "deliveredRealMessagesCount" to deliveredRealMessagesCount,
        "energyOverheadUahPerDeliveredMsg" to energyOverheadUahPerDeliveredMsg,
        "energyOverheadUahPerRealSentMsg" to energyOverheadUahPerRealSentMsg
    )
}

/**
 * Raw time-series record for Poisson interval scheduling and wake-up jitter analysis.
 */
data class TrafficIntervalEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val role: PacketRole,
    val scheduledDelayMs: Long,
    val actualDelayMs: Long,
    val wakeUpJitterMs: Long,
    val poissonLambda: Double,
    val pollingState: String,
    val isScreenOn: Boolean
) {
    fun toCsvRow(): String {
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,${role.name},$scheduledDelayMs,$actualDelayMs,$wakeUpJitterMs,$lambdaStr,$pollingState,$isScreenOn"
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,role,scheduled_delay_ms,actual_delay_ms,wake_up_jitter_ms,poisson_lambda,polling_state,is_screen_on"
    }
}

/**
 * Raw record for detected protocol violations, tampered frames, or replay attacks.
 */
data class AdversarialTelemetryEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val anomalyType: String,
    val targetPrefix: String,
    val details: String,
    val mitigated: Boolean = true
) {
    fun toCsvRow(): String {
        val safeDetails = details.replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$anomalyType,$targetPrefix,\"$safeDetails\",$mitigated"
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,anomaly_type,target_prefix,details,mitigated"
    }
}

/**
 * Raw record for Kademlia convergence, replication count, and /24 subnet diversity.
 */
data class DhtConvergenceEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val operation: String,
    val targetPrefix: String,
    val rttMs: Long,
    val nodesQueried: Int,
    val nodesResponded: Int,
    val timeouts: Int,
    val preWarmingHit: Boolean,
    val fastTerminated: Boolean,
    val uniqueSubnets24Count: Int
) {
    fun toCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$operation,$targetPrefix,$rttMs,$nodesQueried,$nodesResponded,$timeouts,$preWarmingHit,$fastTerminated,$uniqueSubnets24Count"
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,operation,target_prefix,rtt_ms,nodes_queried,nodes_responded,timeouts,pre_warming_hit,fast_terminated,unique_subnets_24_count"
    }
}

/**
 * Network RTT percentiles partitioned by physical network environment.
 */
data class NetworkTypeRttStats(
    val networkType: String,
    val sampleCount: Int,
    val minMs: Long,
    val maxMs: Long,
    val avgMs: Double,
    val p50Ms: Long,
    val p90Ms: Long,
    val p99Ms: Long
) {
    fun toMap(): Map<String, Any> = mapOf(
        "networkType" to networkType,
        "sampleCount" to sampleCount,
        "minMs" to minMs,
        "maxMs" to maxMs,
        "avgMs" to avgMs,
        "p50Ms" to p50Ms,
        "p90Ms" to p90Ms,
        "p99Ms" to p99Ms
    )
}

/**
 * Resumption success rate for multi-chunk media and document transfers.
 */
data class ChunkResumptionStats(
    val totalTransfers: Int,
    val resumedTransfers: Int,
    val successfulResumptions: Int,
    val resumptionSuccessRate: Double
) {
    fun toMap(): Map<String, Any> = mapOf(
        "totalTransfers" to totalTransfers,
        "resumedTransfers" to resumedTransfers,
        "successfulResumptions" to successfulResumptions,
        "resumptionSuccessRate" to resumptionSuccessRate
    )
}

/**
 * Empirical group messaging latency, masking efficacy, and key rotation convergence metrics.
 */
data class GroupChatResearchStats(
    val latencyByGroupSize: Map<String, Double>,
    val avgFanOutDeliverySkewMs: Double,
    val maxFanOutDeliverySkewMs: Long,
    val avgKeyRotationConvergenceMs: Double,
    val totalGroupMessagesTracked: Int,
    val totalKeyRotationsTracked: Int,
    val recipientDecorrelationScore: Double = 0.0,
    val groupMaskingCoefficient: Double = 0.0,
    val groupMaskingPercent: Double = 0.0,
    val avgInterleavedCoverRatio: Double = 0.0,
    val recipientCountCorrelation: Double = 0.0
) {
    fun toMap(): Map<String, Any> = mapOf(
        "latencyByGroupSize" to latencyByGroupSize,
        "avgFanOutDeliverySkewMs" to avgFanOutDeliverySkewMs,
        "maxFanOutDeliverySkewMs" to maxFanOutDeliverySkewMs,
        "avgKeyRotationConvergenceMs" to avgKeyRotationConvergenceMs,
        "totalGroupMessagesTracked" to totalGroupMessagesTracked,
        "totalKeyRotationsTracked" to totalKeyRotationsTracked,
        "recipientDecorrelationScore" to recipientDecorrelationScore,
        "groupMaskingCoefficient" to groupMaskingCoefficient,
        "groupMaskingPercent" to groupMaskingPercent,
        "avgInterleavedCoverRatio" to avgInterleavedCoverRatio,
        "recipientCountCorrelation" to recipientCountCorrelation
    )
}

/**
 * Retention survival curve data point in function of elapsed hours since initial PUT.
 */
data class RetentionSurvivalPoint(
    val horizonLabel: String,
    val horizonHours: Double,
    val totalSamples: Int,
    val aliveSamples: Int,
    val survivalRatePercent: Double,
    val republishActive: Boolean
) {
    fun toMap(): Map<String, Any> = mapOf(
        "horizonLabel" to horizonLabel,
        "horizonHours" to horizonHours,
        "totalSamples" to totalSamples,
        "aliveSamples" to aliveSamples,
        "survivalRatePercent" to survivalRatePercent,
        "republishActive" to republishActive
    )
}

/**
 * Replica survival distribution (k_alive / K) at a given horizon partitioned by [RepublishMode].
 */
data class ReplicaSurvivalDistributionPoint(
    val horizonLabel: String,
    val horizonHours: Double,
    val republishMode: RepublishMode,
    val totalSamples: Int,
    val aliveSamples: Int,
    val binarySurvivalRatePercent: Double,
    val meanReplicaSurvivalRatio: Double,
    val meanKAlive: Double,
    val targetReplicationK: Double,
    val ci95LowerRatio: Double,
    val ci95UpperRatio: Double
) {
    fun toMap(): Map<String, Any> = mapOf(
        "horizonLabel" to horizonLabel,
        "horizonHours" to horizonHours,
        "republishMode" to republishMode.name,
        "totalSamples" to totalSamples,
        "aliveSamples" to aliveSamples,
        "binarySurvivalRatePercent" to binarySurvivalRatePercent,
        "meanReplicaSurvivalRatio" to meanReplicaSurvivalRatio,
        "meanKAlive" to meanKAlive,
        "targetReplicationK" to targetReplicationK,
        "ci95LowerRatio" to ci95LowerRatio,
        "ci95UpperRatio" to ci95UpperRatio
    )
}

/**
 * Metadata describing a single part of a chunked research ZIP bundle (<= 550 KB).
 */
data class ChunkedBundleManifest(
    val bundleGroupId: String,
    val sessionId: String,
    val chunkIndex: Int,
    val totalChunks: Int,
    val createdEpochMs: Long,
    val isoCreatedAt: String,
    val entryChecksums: Map<String, String>,
    var chunkSha256: String = ""
) {
    fun toJsonString(): String {
        val checksumsJson = entryChecksums.entries.joinToString(",") { (k, v) ->
            "\"$k\":\"$v\""
        }
        return """{
  "bundleGroupId": "$bundleGroupId",
  "sessionId": "$sessionId",
  "chunkIndex": $chunkIndex,
  "totalChunks": $totalChunks,
  "createdEpochMs": $createdEpochMs,
  "isoCreatedAt": "$isoCreatedAt",
  "entryChecksums": {$checksumsJson},
  "chunkSha256": "$chunkSha256"
}""".trimIndent()
    }
}

object ResearchCsvSchema {
    const val MASTER_CSV_HEADER =
        "record_id,session_id,timestamp_epoch_ms,iso_timestamp,record_type,packet_role,target_prefix,seq_num,payload_bytes,rtt_ms,nodes_queried,nodes_responded,lookup_hops,success,republish_attempt,message_age_ms,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,republish_active,is_alive,elapsed_hours,e2e_latency_ms,error_or_status"
}

/**
 * Metadata manifest describing the research session, device telemetry context,
 * and cryptographic SHA-256 hashes of each constituent CSV file in the research bundle.
 */
data class SessionManifest(
    val sessionId: String,
    val appVersion: String,
    val versionCode: Int,
    val deviceModel: String,
    val androidVersion: Int,
    val createdEpochMs: Long,
    val isoCreatedAt: String,
    val totalEvents: Int,
    val firstSendCount: Int,
    val ownRepublishCount: Int,
    val crowdRepublishCount: Int,
    val packetsReceivedCount: Int,
    val ttlSamplesCount: Int,
    val fileChecksums: Map<String, String>,
    var manifestSha256: String = ""
) {
    fun toMap(): Map<String, Any> = mapOf(
        "sessionId" to sessionId,
        "appVersion" to appVersion,
        "versionCode" to versionCode,
        "deviceModel" to deviceModel,
        "androidVersion" to androidVersion,
        "createdEpochMs" to createdEpochMs,
        "isoCreatedAt" to isoCreatedAt,
        "totalEvents" to totalEvents,
        "firstSendCount" to firstSendCount,
        "ownRepublishCount" to ownRepublishCount,
        "crowdRepublishCount" to crowdRepublishCount,
        "packetsReceivedCount" to packetsReceivedCount,
        "ttlSamplesCount" to ttlSamplesCount,
        "fileChecksums" to fileChecksums,
        "manifestSha256" to manifestSha256
    )

    fun toJsonString(): String {
        val checksumsJson = fileChecksums.entries.joinToString(",") { (k, v) ->
            "\"$k\":\"$v\""
        }
        return """{
  "sessionId": "$sessionId",
  "appVersion": "$appVersion",
  "versionCode": $versionCode,
  "deviceModel": "$deviceModel",
  "androidVersion": $androidVersion,
  "createdEpochMs": $createdEpochMs,
  "isoCreatedAt": "$isoCreatedAt",
  "totalEvents": $totalEvents,
  "firstSendCount": $firstSendCount,
  "ownRepublishCount": $ownRepublishCount,
  "crowdRepublishCount": $crowdRepublishCount,
  "packetsReceivedCount": $packetsReceivedCount,
  "ttlSamplesCount": $ttlSamplesCount,
  "fileChecksums": {$checksumsJson},
  "manifestSha256": "$manifestSha256"
}""".trimIndent()
    }
}

fun computeSha256(bytes: ByteArray): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    return digest.digest(bytes).joinToString("") { "%02x".format(it) }
}

fun computeSha256(file: java.io.File): String {
    if (!file.exists() || file.length() == 0L) return ""
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    file.inputStream().use { fis ->
        val buffer = ByteArray(8192)
        var read: Int
        while (fis.read(buffer).also { read = it } != -1) {
            digest.update(buffer, 0, read)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

fun computeSha256(text: String): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    return digest.digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}

/**
 * Per-operation benchmark telemetry event comparing BitTorrent Mainline BEP-44 vs libp2p Kademlia.
 * Captures RTT, success/failure, categorized error code, failover, race win, AutoNAT & Tor state.
 */
data class TransportBenchmarkEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long = System.currentTimeMillis(),
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val transportBackend: String,
    val configuredMode: String,
    val operation: String,
    val targetPrefix: String,
    val seqNum: Long = 1L,
    val payloadBytes: Int = 900,
    val rttMs: Long = 0L,
    val success: Boolean = true,
    val wasFallback: Boolean = false,
    val raceWinner: Boolean = false,
    val nodesQueried: Int = 0,
    val nodesResponded: Int = 0,
    val lookupHops: Int = 0,
    val republishAttempt: Int = 0,
    val autoNatStatus: String = "UNKNOWN",
    val usedCircuitRelay: Boolean = false,
    val torActive: Boolean = false,
    val networkType: String = "UNKNOWN",
    val pollingState: String = "UNKNOWN",
    val replicationK: Int = 8,
    val errorCode: String? = null,
    val packetType: String = "SMALL_TEXT",
    val usedDirectStream: Boolean = false,
    val chunkCount: Int = ((payloadBytes.coerceAtLeast(1) + 899) / 900).coerceAtLeast(1)
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "eventId" to eventId,
        "sessionId" to sessionId,
        "timestampEpochMs" to timestampEpochMs,
        "isoTimestamp" to isoTimestamp,
        "transportBackend" to transportBackend,
        "configuredMode" to configuredMode,
        "operation" to operation,
        "targetPrefix" to targetPrefix,
        "seqNum" to seqNum,
        "payloadBytes" to payloadBytes,
        "rttMs" to rttMs,
        "success" to success,
        "wasFallback" to wasFallback,
        "raceWinner" to raceWinner,
        "nodesQueried" to nodesQueried,
        "nodesResponded" to nodesResponded,
        "lookupHops" to lookupHops,
        "republishAttempt" to republishAttempt,
        "autoNatStatus" to autoNatStatus,
        "usedCircuitRelay" to usedCircuitRelay,
        "torActive" to torActive,
        "networkType" to networkType,
        "pollingState" to pollingState,
        "replicationK" to replicationK,
        "errorCode" to errorCode,
        "packetType" to packetType,
        "usedDirectStream" to usedDirectStream,
        "chunkCount" to chunkCount
    )

    fun toCsvRow(): String {
        val safeErr = (errorCode ?: "").replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$transportBackend,$configuredMode,$operation,$targetPrefix,$seqNum,$payloadBytes,$rttMs,$success,$wasFallback,$raceWinner,$nodesQueried,$nodesResponded,$lookupHops,$republishAttempt,$autoNatStatus,$usedCircuitRelay,$torActive,$networkType,$pollingState,$replicationK,\"$safeErr\",$packetType,$usedDirectStream,$chunkCount"
    }

    fun toMasterCsvRow(): String {
        val safeErr = (errorCode ?: "").replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,TRANSPORT_BENCHMARK,$operation,$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,0,$networkType,$pollingState,$replicationK,0.0,0,100,false,$success,\"\",\"\",\"backend=$transportBackend;mode=$configuredMode;fallback=$wasFallback;raceWin=$raceWinner;relay=$usedCircuitRelay;direct=$usedDirectStream;pktType=$packetType;chunks=$chunkCount;err=$safeErr\""
    }

    companion object {
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,transport_backend,configured_mode,operation,target_prefix,seq_num,payload_bytes,rtt_ms,success,was_fallback,race_winner,nodes_queried,nodes_responded,lookup_hops,republish_attempt,auto_nat_status,used_circuit_relay,tor_active,network_type,polling_state,replication_k,error_code,packet_type,used_direct_stream,chunk_count"
    }
}

/**
 * Per-message republish calibration and E2E delivery outcome partitioned by transport backend,
 * enabling empirical optimization of Tier 1/2/3 republish schedules for Mainline vs libp2p.
 */
data class TransportRepublishCalibrationEvent(
    val targetPrefix: String,
    val sessionId: String,
    val transportBackend: String,
    val republishMode: RepublishMode,
    val configuredRepublishIntervalMs: Long = 0L,
    val initialSentEpochMs: Long,
    val deliveredEpochMs: Long = -1L,
    val isDelivered: Boolean = false,
    val totalRepublishes: Int = 0,
    val e2eDeliveryLatencyMs: Long = 0L,
    val confirmedLifespanMinutes: Double? = null,
    val finalKAlive: Int = 0,
    val replicationK: Int = 8,
    val finalStatus: String = "PENDING"
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "targetPrefix" to targetPrefix,
        "sessionId" to sessionId,
        "transportBackend" to transportBackend,
        "republishMode" to republishMode.name,
        "configuredRepublishIntervalMs" to configuredRepublishIntervalMs,
        "initialSentEpochMs" to initialSentEpochMs,
        "deliveredEpochMs" to deliveredEpochMs,
        "isDelivered" to isDelivered,
        "totalRepublishes" to totalRepublishes,
        "e2eDeliveryLatencyMs" to e2eDeliveryLatencyMs,
        "confirmedLifespanMinutes" to confirmedLifespanMinutes,
        "finalKAlive" to finalKAlive,
        "replicationK" to replicationK,
        "finalStatus" to finalStatus
    )

    fun toCsvRow(): String {
        val lifespanStr = confirmedLifespanMinutes?.let { String.format(Locale.US, "%.2f", it) } ?: ""
        return "$targetPrefix,$sessionId,$transportBackend,${republishMode.name},$configuredRepublishIntervalMs,$initialSentEpochMs,$deliveredEpochMs,$isDelivered,$totalRepublishes,$e2eDeliveryLatencyMs,$lifespanStr,$finalKAlive,$replicationK,$finalStatus"
    }

    companion object {
        const val CSV_HEADER =
            "target_prefix,session_id,transport_backend,republish_mode,configured_republish_interval_ms,initial_sent_epoch_ms,delivered_epoch_ms,is_delivered,total_republishes,e2e_delivery_latency_ms,confirmed_lifespan_minutes,final_k_alive,replication_k,final_status"
    }
}

/**
 * Aggregated thesis metrics for a single decentralized transport backend (Mainline BEP-44 or libp2p Kademlia).
 */
data class TransportPerNetworkStats(
    val backend: String,
    val totalOps: Int,
    val putOps: Int,
    val getOps: Int,
    val republishOps: Int,
    val successfulOps: Int,
    val failedOps: Int,
    val successRatePercent: Double,
    val errorRatePercent: Double,
    val putSuccessRatePercent: Double,
    val getSuccessRatePercent: Double,
    val putRttMinMs: Long,
    val putRttAvgMs: Double,
    val putRttP50Ms: Long,
    val putRttP90Ms: Long,
    val putRttP95Ms: Long,
    val putRttP99Ms: Long,
    val putRttMaxMs: Long,
    val getRttMinMs: Long,
    val getRttAvgMs: Double,
    val getRttP50Ms: Long,
    val getRttP90Ms: Long,
    val getRttP95Ms: Long,
    val getRttP99Ms: Long,
    val getRttMaxMs: Long,
    val e2eDeliveryCount: Int,
    val e2eDeliverySuccessRatePercent: Double,
    val e2eDeliveryAvgMs: Double,
    val e2eDeliveryP50Ms: Long,
    val e2eDeliveryP95Ms: Long,
    val errorBreakdown: Map<String, Int>,
    val fallbackTriggeredCount: Int,
    val fallbackSuccessCount: Int,
    val raceWinCount: Int,
    val circuitRelayUsageCount: Int,
    val avgNodesQueried: Double,
    val avgNodesResponded: Double,
    val avgLookupHops: Double,
    val ttlSamplesTotal: Int,
    val ttlAliveCount: Int,
    val ttlSurvivalRatePercent: Double,
    val p25RecordLifespanMinutes: Double,
    val medianRecordLifespanMinutes: Double,
    val meanReplicaDecayHalfLifeMinutes: Double,
    val avgRepublishesPerDeliveredMsg: Double,
    val recommendedOptimalRepublishIntervalMinutes: Double,
    val survivalByHorizon: List<Map<String, Any>> = emptyList()
) {
    fun toMap(): Map<String, Any> = mapOf(
        "backend" to backend,
        "totalOps" to totalOps,
        "putOps" to putOps,
        "getOps" to getOps,
        "republishOps" to republishOps,
        "successfulOps" to successfulOps,
        "failedOps" to failedOps,
        "successRatePercent" to successRatePercent,
        "errorRatePercent" to errorRatePercent,
        "putSuccessRatePercent" to putSuccessRatePercent,
        "getSuccessRatePercent" to getSuccessRatePercent,
        "putRttMinMs" to putRttMinMs,
        "putRttAvgMs" to putRttAvgMs,
        "putRttP50Ms" to putRttP50Ms,
        "putRttP90Ms" to putRttP90Ms,
        "putRttP95Ms" to putRttP95Ms,
        "putRttP99Ms" to putRttP99Ms,
        "putRttMaxMs" to putRttMaxMs,
        "getRttMinMs" to getRttMinMs,
        "getRttAvgMs" to getRttAvgMs,
        "getRttP50Ms" to getRttP50Ms,
        "getRttP90Ms" to getRttP90Ms,
        "getRttP95Ms" to getRttP95Ms,
        "getRttP99Ms" to getRttP99Ms,
        "getRttMaxMs" to getRttMaxMs,
        "e2eDeliveryCount" to e2eDeliveryCount,
        "e2eDeliverySuccessRatePercent" to e2eDeliverySuccessRatePercent,
        "e2eDeliveryAvgMs" to e2eDeliveryAvgMs,
        "e2eDeliveryP50Ms" to e2eDeliveryP50Ms,
        "e2eDeliveryP95Ms" to e2eDeliveryP95Ms,
        "errorBreakdown" to errorBreakdown,
        "fallbackTriggeredCount" to fallbackTriggeredCount,
        "fallbackSuccessCount" to fallbackSuccessCount,
        "raceWinCount" to raceWinCount,
        "circuitRelayUsageCount" to circuitRelayUsageCount,
        "avgNodesQueried" to avgNodesQueried,
        "avgNodesResponded" to avgNodesResponded,
        "avgLookupHops" to avgLookupHops,
        "ttlSamplesTotal" to ttlSamplesTotal,
        "ttlAliveCount" to ttlAliveCount,
        "ttlSurvivalRatePercent" to ttlSurvivalRatePercent,
        "p25RecordLifespanMinutes" to p25RecordLifespanMinutes,
        "medianRecordLifespanMinutes" to medianRecordLifespanMinutes,
        "meanReplicaDecayHalfLifeMinutes" to meanReplicaDecayHalfLifeMinutes,
        "avgRepublishesPerDeliveredMsg" to avgRepublishesPerDeliveredMsg,
        "recommendedOptimalRepublishIntervalMinutes" to recommendedOptimalRepublishIntervalMinutes,
        "survivalByHorizon" to survivalByHorizon
    )
}

/**
 * Head-to-head empirical comparison between BitTorrent Mainline BEP-44 and libp2p Kademlia
 * exported into Master's thesis telemetry bundles and Firestore `metrics.transportComparisonStats`.
 */
data class DualStackComparisonSummary(
    val configuredMode: String,
    val mainlineBep44: TransportPerNetworkStats,
    val libp2pKademlia: TransportPerNetworkStats,
    val totalFailoversToLibp2p: Int,
    val totalFailoverRecoveries: Int,
    val raceTotalCount: Int,
    val mainlineRaceWinRatePercent: Double,
    val libp2pRaceWinRatePercent: Double,
    val latencyDeltaP50Ms: Long,
    val deliverySuccessRateDeltaPercent: Double,
    val optimalRepublishRecommendation: Map<String, Any>
) {
    fun toMap(): Map<String, Any> = mapOf(
        "configuredMode" to configuredMode,
        "mainlineBep44" to mainlineBep44.toMap(),
        "libp2pKademlia" to libp2pKademlia.toMap(),
        "totalFailoversToLibp2p" to totalFailoversToLibp2p,
        "totalFailoverRecoveries" to totalFailoverRecoveries,
        "raceTotalCount" to raceTotalCount,
        "mainlineRaceWinRatePercent" to mainlineRaceWinRatePercent,
        "libp2pRaceWinRatePercent" to libp2pRaceWinRatePercent,
        "latencyDeltaP50Ms" to latencyDeltaP50Ms,
        "deliverySuccessRateDeltaPercent" to deliverySuccessRateDeltaPercent,
        "optimalRepublishRecommendation" to optimalRepublishRecommendation
    )
}

/**
 * Correlation log entry capturing Mainline BEP-44 vs libp2p Kademlia routing, failover,
 * AutoNAT, Circuit Relay v2, and Tor transport correlation metadata without PII or keys.
 */
data class Libp2pCorrelationLogEntry(
    val eventId: String = UUID.randomUUID().toString(),
    val sessionId: String,
    val timestampEpochMs: Long,
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    val transportBackend: String,
    val configuredMode: String,
    val operation: String,
    val targetPrefix: String,
    val rttMs: Long,
    val success: Boolean,
    val wasFallback: Boolean,
    val raceWinner: Boolean,
    val nodesQueried: Int,
    val nodesResponded: Int,
    val lookupHops: Int,
    val autoNatStatus: String,
    val usedCircuitRelay: Boolean,
    val torActive: Boolean,
    val networkType: String,
    val errorBucket: String?,
    val payloadBytes: Int = 900,
    val packetType: String = "SMALL_TEXT",
    val usedDirectStream: Boolean = false,
    val chunkCount: Int = ((payloadBytes.coerceAtLeast(1) + 899) / 900).coerceAtLeast(1)
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "eventId" to eventId,
        "sessionId" to sessionId,
        "timestampEpochMs" to timestampEpochMs,
        "isoTimestamp" to isoTimestamp,
        "transportBackend" to transportBackend,
        "configuredMode" to configuredMode,
        "operation" to operation,
        "targetPrefix" to targetPrefix.take(8),
        "rttMs" to rttMs,
        "success" to success,
        "wasFallback" to wasFallback,
        "raceWinner" to raceWinner,
        "nodesQueried" to nodesQueried,
        "nodesResponded" to nodesResponded,
        "lookupHops" to lookupHops,
        "autoNatStatus" to autoNatStatus,
        "usedCircuitRelay" to usedCircuitRelay,
        "torActive" to torActive,
        "networkType" to networkType,
        "errorBucket" to errorBucket,
        "payloadBytes" to payloadBytes,
        "packetType" to packetType,
        "usedDirectStream" to usedDirectStream,
        "chunkCount" to chunkCount
    )
}

/**
 * Readiness status for a single telemetry CSV file included in the offline export archive.
 */
data class ResearchCsvFileStatus(
    val fileName: String,
    val exists: Boolean,
    val sizeBytes: Long,
    val dataRowCount: Int
)

/**
 * Aggregated readiness summary shown on the offline Export Research Data settings screen.
 */
data class ResearchExportSummary(
    val sessionId: String,
    val archiveFilename: String,
    val coreCsvFiles: List<ResearchCsvFileStatus>,
    val transportCsvFiles: List<ResearchCsvFileStatus>,
    val rotatedCsvCount: Int,
    val totalCsvBytes: Long,
    val totalEvents: Int,
    val ttlSamplesCount: Int,
    val ttlSurvivalRatePercent: Double,
    val mainlineOpsCount: Int,
    val libp2pOpsCount: Int,
    val libp2pCorrelationEntriesCount: Int,
    val transportFailoverCount: Int,
    val isOfflineExperimentEnabled: Boolean,
    val isActiveProbesEnabled: Boolean,
    val isRemoteUploadEnabled: Boolean
)

/**
 * Metadata for an AES-256 encrypted blinded experiment archive generated completely offline.
 */
data class EncryptedExperimentBundleResult(
    val archiveFile: java.io.File,
    val sizeBytes: Long,
    val entryCount: Int,
    val entryChecksums: Map<String, String>,
    val manifestSha256: String,
    val encryptionSpec: String = "ZIP_AES_256"
)

