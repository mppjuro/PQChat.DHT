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

/** Formats a Unix epoch timestamp in milliseconds as a UTC ISO-8601 string. */
fun formatEpochIso(epochMs: Long): String = isoFormatter.get()?.format(Date(epochMs)) ?: ""

/**
 * Telemetry record for an individual packet send, receive, republish or dummy event.
 */
data class PacketTelemetryEvent(
    /** Unique identifier for this telemetry event. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event creation timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Cryptographic and traffic-shaping role assigned to the packet. */
    val role: PacketRole,
    /** Truncated 8-character hexadecimal prefix of the DHT target key. */
    val targetPrefix: String, // 8 hex chars
    /** BEP-44 mutable item sequence number associated with the packet. */
    val seqNum: Long = 1L,
    /** Packet payload size in bytes (nominally 900 bytes). */
    val payloadBytes: Int = 900,
    /** Measured round-trip time in milliseconds for the DHT operation. */
    val rttMs: Long = 0L,
    /** Number of DHT nodes queried during the operation. */
    val nodesQueried: Int = 0,
    /** Number of DHT nodes that responded successfully. */
    val nodesResponded: Int = 0,
    /** Number of iterative Kademlia lookup hops executed. */
    val lookupHops: Int = 0,
    /** Whether the DHT operation succeeded. */
    val success: Boolean = true,
    /** Republish iteration counter (`0` for initial send). */
    val republishAttempt: Int = 0,
    /** Age of the message in milliseconds at the time of this event. */
    val messageAgeMs: Long = 0L,
    /** Active physical or tunnel network type (for example `WIFI`, `LTE_CELLULAR`, or `TOR_SOCKS5`). */
    val networkType: String = "UNKNOWN",
    /** Adaptive polling lifecycle state active during the event. */
    val pollingState: String = "UNKNOWN",
    /** Configured Kademlia replication factor K. */
    val replicationK: Int = 8,
    /** Configured Poisson arrival rate parameter lambda in packets per second. */
    val poissonLambda: Double = 0.0,
    /** Instantaneous battery current draw in microamperes. */
    val batteryCurrentUa: Long = 0L,
    /** Device battery charge percentage (0 to 100). */
    val batteryLevelPct: Int = 100,
    /** Optional diagnostic error code if the operation failed or recovered shards. */
    val errorCode: String? = null
) {
    /** Converts this event into a flat map suitable for JSON serialization or remote upload. */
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

    /** Formats this event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val safeError = (errorCode ?: "").replace("\"", "\"\"")
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,${role.name},\"${role.displayName}\",$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,$messageAgeMs,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,\"$safeError\""
    }

    /** Formats this event as a unified master CSV row matching [ResearchCsvSchema.MASTER_CSV_HEADER]. */
    fun toMasterCsvRow(): String {
        val safeError = (errorCode ?: "").replace("\"", "\"\"")
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,PACKET_EVENT,${role.name},$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,$messageAgeMs,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,\"\",$success,\"\",\"\",\"$safeError\""
    }

    /** CSV schema metadata for [PacketTelemetryEvent]. */
    companion object {
        /** Comma-separated header line for `research_packet_events.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,role,role_display_name,target_prefix,seq_num,payload_bytes,rtt_ms,nodes_queried,nodes_responded,lookup_hops,success,republish_attempt,message_age_ms,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,error_code"
    }
}

/**
 * Republishing strategy mode used to partition BEP 44 replica survival curves.
 */
enum class RepublishMode(
    /** Human-readable label for this republish strategy. */
    val displayName: String
) {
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
    /** Unique identifier for this TTL probe sample. */
    val sampleId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Probe execution timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Truncated 8-character hexadecimal prefix of the probed DHT target. */
    val targetPrefix: String, // 8 hex chars
    /** Epoch timestamp in milliseconds when the record was initially stored. */
    val initialPutEpochMs: Long,
    /** Elapsed time in minutes since [initialPutEpochMs]. */
    val elapsedMinutes: Double,
    /** Elapsed time in hours since [initialPutEpochMs]. */
    val elapsedHours: Double,
    /** Whether periodic republishing is enabled for the probed record. */
    val republishActive: Boolean,
    /** Whether at least one DHT replica returned the record during this probe. */
    val isAlive: Boolean,
    /** Number of DHT nodes queried during the probe. */
    val nodesQueried: Int = 0,
    /** Number of DHT replicas that returned the record. */
    val nodesResponded: Int = 0,
    /** Number of iterative Kademlia lookup hops taken during the probe. */
    val lookupHops: Int = 0,
    /** Probe round-trip time in milliseconds. */
    val probeRttMs: Long = 0L,
    /** Confirmed total lifespan in minutes when definitive expiration is detected, or null if still alive. */
    val confirmedLifespanMinutes: Double? = null,
    /** Active network type during the probe. */
    val networkType: String = "UNKNOWN",
    /** Adaptive polling lifecycle state during the probe. */
    val pollingState: String = "UNKNOWN",
    /** Target Kademlia replication factor K. */
    val replicationK: Int = 8,
    /** Configured Poisson rate parameter lambda in packets per second. */
    val poissonLambda: Double = 0.0,
    /** Instantaneous battery current draw in microamperes during the probe. */
    val batteryCurrentUa: Long = 0L,
    /** Device battery charge percentage (0 to 100) during the probe. */
    val batteryLevelPct: Int = 100,
    /** Republishing mode active for the probed record. */
    val republishMode: RepublishMode = if (republishActive) RepublishMode.OWN_REPUBLISH else RepublishMode.NO_REPUBLISH,
    /** Transport backend probed (for example `MAINLINE_BEP44` or `LIBP2P_KADEMLIA`). */
    val transportBackend: String = "MAINLINE_BEP44"
) {
    /** Number of live responding replicas k_alive bounded by replicationK. */
    val kAlive: Int
        get() = if (isAlive) nodesResponded.coerceIn(0, replicationK.coerceAtLeast(1)) else 0

    /** Normalized replica survival ratio k_alive / K in [0.0, 1.0]. */
    val replicaSurvivalRatio: Double
        get() = kAlive.toDouble() / replicationK.coerceAtLeast(1).toDouble()

    /** Converts this TTL sample into a map for JSON serialization. */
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

    /** Formats this TTL sample as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val elapsedMinStr = String.format(Locale.US, "%.2f", elapsedMinutes)
        val elapsedHrStr = String.format(Locale.US, "%.4f", elapsedHours)
        val confirmedStr = confirmedLifespanMinutes?.let { String.format(Locale.US, "%.2f", it) } ?: ""
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        val survivalStr = String.format(Locale.US, "%.6f", replicaSurvivalRatio)
        return "$sampleId,$sessionId,$timestampEpochMs,$isoTimestamp,$targetPrefix,$initialPutEpochMs,$elapsedMinStr,$elapsedHrStr,$republishActive,$isAlive,$nodesQueried,$nodesResponded,$lookupHops,$probeRttMs,$confirmedStr,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,${republishMode.name},$kAlive,$survivalStr,$transportBackend"
    }

    /** Formats this TTL sample as a unified master CSV row matching [ResearchCsvSchema.MASTER_CSV_HEADER]. */
    fun toMasterCsvRow(): String {
        val elapsedHrStr = String.format(Locale.US, "%.4f", elapsedHours)
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$sampleId,$sessionId,$timestampEpochMs,$isoTimestamp,TTL_PROBE,TTL_PROBE,$targetPrefix,1,900,$probeRttMs,$nodesQueried,$nodesResponded,$lookupHops,$isAlive,0,0,$networkType,$pollingState,$replicationK,$lambdaStr,$batteryCurrentUa,$batteryLevelPct,$republishActive,$isAlive,$elapsedHrStr,\"\",\"mode=${republishMode.name};kAlive=$kAlive;backend=$transportBackend\""
    }

    /** CSV schema metadata for [TtlSampleEvent]. */
    companion object {
        /** Comma-separated header line for `research_ttl_samples.csv`. */
        const val CSV_HEADER =
            "sample_id,session_id,timestamp_epoch_ms,iso_timestamp,target_prefix,initial_put_epoch_ms,elapsed_minutes,elapsed_hours,republish_active,is_alive,nodes_queried,nodes_responded,lookup_hops,probe_rtt_ms,confirmed_lifespan_minutes,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,republish_mode,k_alive,replica_survival_ratio,transport_backend"
    }
}

/**
 * End-to-end lifecycle summary of an individual message and its republish iterations.
 */
data class RepublishAnalysisSummary(
    /** Truncated 8-character hexadecimal prefix of the message DHT target. */
    val messagePrefix: String, // 8 hex chars
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Epoch timestamp in milliseconds when the message was first transmitted. */
    val initialSentEpochMs: Long,
    /** Epoch timestamp in milliseconds when delivery ACK was received, or `-1L` if undelivered. */
    val deliveredEpochMs: Long = -1L,
    /** Whether the message was confirmed delivered. */
    val isDelivered: Boolean = false,
    /** Total number of own republish attempts performed prior to resolution. */
    val totalRepublishes: Int = 0,
    /** Elapsed time in milliseconds between initial send and the first republish attempt. */
    val timeToFirstRepublishMs: Long = 0L,
    /** End-to-end delivery latency in milliseconds from initial send to delivery confirmation. */
    val endToEndDeliveryLatencyMs: Long = 0L,
    /** Whether the message was also relayed via cooperative crowd republishing. */
    val crowdRelayed: Boolean = false,
    /** Final delivery lifecycle status string (for example `DELIVERED` or `PENDING`). */
    val finalStatus: String = "PENDING"
) {
    /** Converts this summary into a map for JSON serialization. */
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

    /** Formats this republish summary as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        return "$messagePrefix,$sessionId,$initialSentEpochMs,$deliveredEpochMs,$isDelivered,$totalRepublishes,$timeToFirstRepublishMs,$endToEndDeliveryLatencyMs,$crowdRelayed,$finalStatus"
    }

    /** Formats this republish summary as a unified master CSV row matching [ResearchCsvSchema.MASTER_CSV_HEADER]. */
    fun toMasterCsvRow(): String {
        val iso = formatEpochIso(initialSentEpochMs)
        return "summary_$messagePrefix,$sessionId,$initialSentEpochMs,$iso,REPUBLISH_SUMMARY,SUMMARY,$messagePrefix,1,900,0,0,0,0,$isDelivered,$totalRepublishes,0,\"\",\"\",8,0.0,0,100,$crowdRelayed,$isDelivered,\"\",$endToEndDeliveryLatencyMs,$finalStatus"
    }

    /** CSV schema metadata for [RepublishAnalysisSummary]. */
    companion object {
        /** Comma-separated header line for `research_republish_analysis.csv`. */
        const val CSV_HEADER =
            "message_prefix,session_id,initial_sent_epoch_ms,delivered_epoch_ms,is_delivered,total_republishes,time_to_first_republish_ms,e2e_delivery_latency_ms,crowd_relayed,final_status"
    }
}

/**
 * Telemetry record for group chat operations (multi-recipient broadcast, delivery latency,
 * fan-out delivery skew, recipient target isolation, and key rotation convergence).
 */
data class GroupTelemetryEvent(
    /** Unique identifier for this group telemetry event. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Group event category (for example `BROADCAST`, `RECEIVE`, `FAN_OUT_SKEW`, or `KEY_ROTATION`). */
    val eventType: String, // "BROADCAST", "RECEIVE", "FAN_OUT_SKEW", "KEY_ROTATION"
    /** Truncated 8-character hexadecimal prefix of the group identifier. */
    val groupIdPrefix: String, // 8 hex chars
    /** Total number of recipient members in the group. */
    val groupSizeM: Int,
    /** Measured operation latency in milliseconds. */
    val latencyMs: Long = 0L,
    /** Time span in milliseconds between the first and last recipient fan-out writes. */
    val fanOutSkewMs: Long = 0L,
    /** Convergence time in milliseconds for a group key rotation epoch. */
    val keyRotationConvergenceMs: Long = 0L,
    /** Group sender-key epoch number associated with the event. */
    val epoch: Long = 1L,
    /** Count of distinct DHT target slots used across recipients. */
    val uniqueTargetCount: Int = groupSizeM,
    /** Number of interleaved cover packets transmitted alongside the group fan-out. */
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

    /** Converts this group telemetry event into a map for JSON serialization. */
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

    /** Formats this group event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$eventType,$groupIdPrefix,$groupSizeM,$latencyMs,$fanOutSkewMs,$keyRotationConvergenceMs,$epoch,$uniqueTargetCount,$interleavedCoverCount"
    }

    /** Formats this group event as a unified master CSV row matching [ResearchCsvSchema.MASTER_CSV_HEADER]. */
    fun toMasterCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,GROUP_EVENT,$eventType,$groupIdPrefix,1,900,$latencyMs,$groupSizeM,$groupSizeM,0,true,0,0,\"\",\"\",8,0.0,0,100,false,true,\"\",$latencyMs,\"epoch=$epoch;skew=$fanOutSkewMs;rekey=$keyRotationConvergenceMs;uniq=$uniqueTargetCount;cover=$interleavedCoverCount\""
    }

    /** CSV schema metadata for [GroupTelemetryEvent]. */
    companion object {
        /** Comma-separated header line for `research_group_events.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,event_type,group_id_prefix,group_size_m,latency_ms,fan_out_skew_ms,key_rotation_convergence_ms,epoch,unique_target_count,interleaved_cover_count"
    }
}

/**
 * Empirical traffic shaping and anonymity efficacy metrics.
 */
data class TrafficShapingStats(
    /** Number of inter-packet interval samples analyzed. */
    val sampleCount: Int,
    /** Sample mean of observed inter-packet intervals in milliseconds. */
    val meanInterPacketMs: Double,
    /** Sample variance of observed inter-packet intervals in milliseconds squared. */
    val varianceInterPacketMs: Double,
    /** Coefficient of variation (standard deviation divided by mean) of inter-packet intervals. */
    val coefficientOfVariation: Double,
    /** Kolmogorov-Smirnov test statistic D comparing inter-packet intervals against an exponential fit. */
    val kolmogorovSmirnovD: Double,
    /** Asymptotic two-sided p-value corresponding to [kolmogorovSmirnovD]. */
    val kolmogorovSmirnovPValue: Double = 0.0,
    /** Mean scheduled inter-packet delay in milliseconds from the Poisson generator. */
    val deltaTheoreticalMeanMs: Double = 0.0,
    /** Mean actual observed inter-packet delay in milliseconds. */
    val deltaActualMeanMs: Double = meanInterPacketMs,
    /** Mean scheduler wake-up jitter in milliseconds. */
    val wakeUpJitterMeanMs: Double = 0.0,
    /** Maximum observed scheduler wake-up jitter in milliseconds. */
    val wakeUpJitterMaxMs: Long = 0L,
    /** Breakdown of outbound and inbound packet counts keyed by [PacketRole] name. */
    val packetRoleDistribution: Map<String, Int> = emptyMap(),
    /** Shannon entropy in bits across observed packet role counts. */
    val shannonEntropyBits: Double = 0.0,
    /** Count of outbound real user message and poll packets. */
    val realMsgCount: Int,
    /** Count of synthetic cover dummy packets transmitted. */
    val coverDummyCount: Int,
    /** Count of cooperative blind republish packets transmitted. */
    val blindRepublishCount: Int,
    /** Count of decoy GET packets transmitted. */
    val decoyGetCount: Int,
    /** Count of 900-byte tombstone overwrite packets transmitted. */
    val tombstoneCount: Int,
    /** Total count of all outbound packets recorded. */
    val totalOutboundPackets: Int,
    /** Percentage of outbound packets carrying real messages or real polls. */
    val realMsgPercent: Double,
    /** Percentage of outbound packets that are synthetic cover dummies. */
    val coverDummyPercent: Double,
    /** Percentage of outbound packets that are blind cooperative republishes. */
    val blindRepublishPercent: Double,
    /** Percentage of outbound packets that are decoy GET queries. */
    val decoyGetPercent: Double,
    /** Percentage of outbound packets that are secure tombstones. */
    val tombstonePercent: Double,
    /** First-byte Shannon entropy in bits across observed DHT target prefixes (maximum 8.0). */
    val targetEntropyBits: Double,
    /** Normalized first-byte target prefix entropy expressed as a percentage of 8 bits. */
    val targetEntropyNormalized: Double,
    /** Empirical Kullback-Leibler divergence in nats relative to the fitted exponential distribution. */
    val klDivergenceNats: Double = 0.0,
    /** Empirical Kullback-Leibler divergence in nats relative to the configured Poisson rate lambda. */
    val klDivergenceConfiguredNats: Double = 0.0,
    /** Unmodified Anderson-Darling exponential goodness-of-fit statistic A^2. */
    val andersonDarlingA2: Double = 0.0,
    /** Stephens-modified Anderson-Darling exponential statistic A*^2. */
    val andersonDarlingA2Star: Double = 0.0,
    /** Asymptotic p-value corresponding to [andersonDarlingA2Star]. */
    val andersonDarlingPValue: Double = 1.0,
    /** Hexadecimal nibble Shannon entropy in bits across target prefixes (maximum 4.0). */
    val targetNibbleEntropyBits: Double = 0.0,
    /** Normalized target nibble entropy expressed as a percentage of 4 bits. */
    val targetNibbleEntropyNormalized: Double = 0.0,
    /** Number of distinct 8-character target prefixes observed. */
    val uniqueTargetPrefixesCount: Int = 0,
    /** Ratio of unique target prefixes to total target prefix samples. */
    val targetUniqueRatio: Double = 0.0
) {
    /** Converts these traffic shaping statistics into a map for JSON serialization. */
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
    /** 50th percentile DHT PUT latency in milliseconds. */
    val putLatencyP50Ms: Long,
    /** 90th percentile DHT PUT latency in milliseconds. */
    val putLatencyP90Ms: Long,
    /** 95th percentile DHT PUT latency in milliseconds. */
    val putLatencyP95Ms: Long,
    /** 99th percentile DHT PUT latency in milliseconds. */
    val putLatencyP99Ms: Long,
    /** 50th percentile DHT GET latency in milliseconds. */
    val getLatencyP50Ms: Long,
    /** 90th percentile DHT GET latency in milliseconds. */
    val getLatencyP90Ms: Long,
    /** 95th percentile DHT GET latency in milliseconds. */
    val getLatencyP95Ms: Long,
    /** 99th percentile DHT GET latency in milliseconds. */
    val getLatencyP99Ms: Long,
    /** Average number of Kademlia nodes queried per DHT operation. */
    val avgNodesQueriedPerOp: Double,
    /** Percentage of KRPC node queries that timed out. */
    val krpcTimeoutRatePercent: Double,
    /** Average replica survival ratio (`k_alive / K`) across recorded TTL samples. */
    val replicaSurvivalRateKAliveOverK: Double,
    /** Percentage of DHT operations that benefited from routing table pre-warming. */
    val preWarmingHitRatePercent: Double,
    /** Percentage of DHT operations that terminated early upon achieving quorum. */
    val fastTerminationSavingsPercent: Double,
    /** Shannon entropy in bits across `/24` IPv4 subnets of queried DHT peers. */
    val subnet24EntropyBits: Double,
    /** Serialized retention survival curve points across elapsed time horizons. */
    val ttlDecayCurve: List<Map<String, Any>>,
    /** Serialized replica survival distribution points partitioned by [RepublishMode]. */
    val replicaSurvivalByMode: List<Map<String, Any>> = emptyList()
) {
    /** Converts these DHT retention and convergence statistics into a map for JSON serialization. */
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
    /** Mean end-to-end delivery latency in milliseconds keyed by polling lifecycle state. */
    val deliveryLatencyByLifecycle: Map<String, Double>,
    /** Mean end-to-end delivery latency in milliseconds keyed by physical or tunnel transport type. */
    val deliveryLatencyByTransport: Map<String, Double>,
    /** Mean cover ACK round-trip latency in milliseconds keyed by polling lifecycle state. */
    val coverAckLatencyByLifecycle: Map<String, Double>,
    /** Average duration in milliseconds for hybrid post-quantum rekey handshakes. */
    val avgPqcRekeyDurationMs: Double,
    /** Average duration in milliseconds for group sender-key rotations. */
    val avgGroupKeyRotationDurationMs: Double,
    /** Total number of hybrid PQC rekey operations recorded. */
    val totalPqcRekeys: Int,
    /** Total number of group sender-key rotations recorded. */
    val totalGroupRotations: Int
) {
    /** Converts these delivery and rekeying statistics into a map for JSON serialization. */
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
    /** Count of rejected packets with invalid Ed25519 mutable item signatures. */
    val badEd25519SignatureCount: Int,
    /** Count of rejected payloads failing AES-256-GCM AEAD tag authentication. */
    val badAeadTagCount: Int,
    /** Count of rejected sequence rollback or tombstone overwrite attempts. */
    val seqRollbackAttemptsCount: Int,
    /** Count of duplicate packets rejected by the sliding-window replay filter. */
    val slidingWindowDuplicateRejections: Int,
    /** Count of clearnet UDP attempts blocked while Tor fail-closed mode was active or bootstrapping. */
    val blockedTorColdStartLeaks: Int,
    /** Total number of adversarial anomaly events recorded across all categories. */
    val totalAdversarialEvents: Int
) {
    /** Converts these adversarial anomaly counters into a map for JSON serialization. */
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
    /** Estimated battery charge consumption rate in microampere-hours per hour. */
    val batteryDrainUahPerHour: Double,
    /** Estimated battery percentage drain rate per hour. */
    val batteryPercentPerHour: Double,
    /** Process proportional set size (PSS) memory footprint in kilobytes. */
    val ramPssKb: Long,
    /** Outbound DHT UDP bytes transmitted per hour. */
    val udpTxBytesPerHour: Long,
    /** Inbound DHT UDP bytes received per hour. */
    val udpRxBytesPerHour: Long,
    /** Battery current draw statistics partitioned by configured Poisson lambda label. */
    val statsByPoissonProfile: Map<String, Map<String, Any>>,
    /** Total estimated battery charge consumed during the profiled window in microampere-hours. */
    val totalEnergyDrainUah: Double = 0.0,
    /** Count of real user messages confirmed delivered during the session. */
    val deliveredRealMessagesCount: Int = 0,
    /** Energy overhead in microampere-hours amortized per delivered message. */
    val energyOverheadUahPerDeliveredMsg: Double = 0.0,
    /** Energy overhead in microampere-hours amortized per initial real message sent. */
    val energyOverheadUahPerRealSentMsg: Double = 0.0
) {
    /** Converts these hardware and battery statistics into a map for JSON serialization. */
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
    /** Unique identifier for this traffic interval record. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Packet role emitted at the end of the scheduled interval. */
    val role: PacketRole,
    /** Target exponential inter-arrival delay in milliseconds computed by the Poisson scheduler. */
    val scheduledDelayMs: Long,
    /** Actual elapsed delay in milliseconds before packet dispatch. */
    val actualDelayMs: Long,
    /** Difference in milliseconds between actual dispatch time and scheduled wake-up time. */
    val wakeUpJitterMs: Long,
    /** Poisson rate parameter lambda in packets per second active for this interval. */
    val poissonLambda: Double,
    /** Adaptive polling lifecycle state active during this interval. */
    val pollingState: String,
    /** Whether the device screen was interactive during this interval. */
    val isScreenOn: Boolean
) {
    /** Formats this traffic interval record as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val lambdaStr = String.format(Locale.US, "%.6f", poissonLambda)
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,${role.name},$scheduledDelayMs,$actualDelayMs,$wakeUpJitterMs,$lambdaStr,$pollingState,$isScreenOn"
    }

    /** CSV schema metadata for [TrafficIntervalEvent]. */
    companion object {
        /** Comma-separated header line for `research_traffic_intervals.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,role,scheduled_delay_ms,actual_delay_ms,wake_up_jitter_ms,poisson_lambda,polling_state,is_screen_on"
    }
}

/**
 * Raw record for detected protocol violations, tampered frames, or replay attacks.
 */
data class AdversarialTelemetryEvent(
    /** Unique identifier for this adversarial event record. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Classification label for the detected anomaly or protocol violation. */
    val anomalyType: String,
    /** Truncated 8-character hexadecimal prefix of the associated DHT target, or zeros if none. */
    val targetPrefix: String,
    /** Non-sensitive diagnostic summary describing how the anomaly manifested. */
    val details: String,
    /** Whether the protocol defense successfully mitigated or rejected the anomaly. */
    val mitigated: Boolean = true
) {
    /** Formats this adversarial event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val safeDetails = details.replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$anomalyType,$targetPrefix,\"$safeDetails\",$mitigated"
    }

    /** CSV schema metadata for [AdversarialTelemetryEvent]. */
    companion object {
        /** Comma-separated header line for `research_adversarial_events.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,anomaly_type,target_prefix,details,mitigated"
    }
}

/**
 * Raw record for Kademlia convergence, replication count, and /24 subnet diversity.
 */
data class DhtConvergenceEvent(
    /** Unique identifier for this convergence event. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** DHT operation type (`PUT` or `GET`). */
    val operation: String,
    /** Truncated 8-character hexadecimal prefix of the queried DHT target. */
    val targetPrefix: String,
    /** Total operation round-trip time in milliseconds. */
    val rttMs: Long,
    /** Total number of Kademlia nodes queried during the lookup or store. */
    val nodesQueried: Int,
    /** Number of queried nodes that responded before completion. */
    val nodesResponded: Int,
    /** Number of per-node KRPC timeouts encountered. */
    val timeouts: Int,
    /** Whether pre-warmed routing hints accelerated the operation. */
    val preWarmingHit: Boolean,
    /** Whether the lookup terminated early once sufficient replicas responded. */
    val fastTerminated: Boolean,
    /** Number of distinct `/24` IPv4 subnets represented among responding nodes. */
    val uniqueSubnets24Count: Int
) {
    /** Formats this convergence event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$operation,$targetPrefix,$rttMs,$nodesQueried,$nodesResponded,$timeouts,$preWarmingHit,$fastTerminated,$uniqueSubnets24Count"
    }

    /** CSV schema metadata for [DhtConvergenceEvent]. */
    companion object {
        /** Comma-separated header line for `research_kademlia_convergence.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,operation,target_prefix,rtt_ms,nodes_queried,nodes_responded,timeouts,pre_warming_hit,fast_terminated,unique_subnets_24_count"
    }
}

/**
 * Network RTT percentiles partitioned by physical network environment.
 */
data class NetworkTypeRttStats(
    /** Physical or tunnel network category (for example `WIFI`, `LTE_CELLULAR`, or `TOR_SOCKS5`). */
    val networkType: String,
    /** Number of RTT samples recorded on this network type. */
    val sampleCount: Int,
    /** Minimum observed RTT in milliseconds. */
    val minMs: Long,
    /** Maximum observed RTT in milliseconds. */
    val maxMs: Long,
    /** Mean observed RTT in milliseconds. */
    val avgMs: Double,
    /** Median (50th percentile) RTT in milliseconds. */
    val p50Ms: Long,
    /** 90th percentile RTT in milliseconds. */
    val p90Ms: Long,
    /** 99th percentile RTT in milliseconds. */
    val p99Ms: Long
) {
    /** Converts these network RTT statistics into a map for JSON serialization. */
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
    /** Total number of multi-chunk transfers tracked. */
    val totalTransfers: Int,
    /** Number of multi-chunk transfers that required resumption after interruption. */
    val resumedTransfers: Int,
    /** Number of resumed transfers that completed successfully. */
    val successfulResumptions: Int,
    /** Percentage of resumed transfers that completed successfully. */
    val resumptionSuccessRate: Double
) {
    /** Converts these chunk resumption statistics into a map for JSON serialization. */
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
    /** Average group message latency in milliseconds keyed by group size label (for example `size_4`). */
    val latencyByGroupSize: Map<String, Double>,
    /** Mean fan-out delivery skew across group recipients in milliseconds. */
    val avgFanOutDeliverySkewMs: Double,
    /** Maximum observed fan-out delivery skew across group recipients in milliseconds. */
    val maxFanOutDeliverySkewMs: Long,
    /** Mean convergence latency in milliseconds for group sender-key rotations. */
    val avgKeyRotationConvergenceMs: Double,
    /** Total number of group broadcast deliveries tracked. */
    val totalGroupMessagesTracked: Int,
    /** Total number of group key rotation events tracked. */
    val totalKeyRotationsTracked: Int,
    /** Mean recipient slot decorrelation score across tracked group broadcasts. */
    val recipientDecorrelationScore: Double = 0.0,
    /** Mean group masking coefficient in the range 0.0 to 1.0 combining slot isolation and burst masking. */
    val groupMaskingCoefficient: Double = 0.0,
    /** Group masking effectiveness expressed as a percentage (0 to 100). */
    val groupMaskingPercent: Double = 0.0,
    /** Average ratio of interleaved cover packets to total packets in group bursts. */
    val avgInterleavedCoverRatio: Double = 0.0,
    /** Pearson correlation between actual group size M and observable slot activity. */
    val recipientCountCorrelation: Double = 0.0
) {
    /** Converts these group chat research statistics into a map for JSON serialization. */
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
    /** Human-readable horizon label (for example `5m`, `1h`, or `24h`). */
    val horizonLabel: String,
    /** Target elapsed time horizon in hours since initial DHT PUT. */
    val horizonHours: Double,
    /** Total number of TTL samples falling within this horizon window. */
    val totalSamples: Int,
    /** Number of samples in this horizon window where the record remained alive. */
    val aliveSamples: Int,
    /** Percentage of samples alive at this horizon (`aliveSamples / totalSamples * 100`). */
    val survivalRatePercent: Double,
    /** Whether periodic republishing was active for this cohort. */
    val republishActive: Boolean
) {
    /** Converts this retention survival point into a map for JSON serialization. */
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
    /** Human-readable horizon label (for example `15m`, `1h`, or `72h`). */
    val horizonLabel: String,
    /** Canonical elapsed time horizon in hours. */
    val horizonHours: Double,
    /** Republishing strategy cohort for this survival bin. */
    val republishMode: RepublishMode,
    /** Total number of TTL probe samples in this horizon and mode bin. */
    val totalSamples: Int,
    /** Number of samples in this bin where at least one replica was alive. */
    val aliveSamples: Int,
    /** Binary survival percentage (`aliveSamples / totalSamples * 100`). */
    val binarySurvivalRatePercent: Double,
    /** Sample mean of the replica survival ratio `k_alive / K`. */
    val meanReplicaSurvivalRatio: Double,
    /** Mean count of responding live replicas `k_alive` in this bin. */
    val meanKAlive: Double,
    /** Average target replication factor `K` across samples in this bin. */
    val targetReplicationK: Double,
    /** Lower bound of the 95% Student-t confidence interval for [meanReplicaSurvivalRatio]. */
    val ci95LowerRatio: Double,
    /** Upper bound of the 95% Student-t confidence interval for [meanReplicaSurvivalRatio]. */
    val ci95UpperRatio: Double
) {
    /** Converts this replica survival distribution point into a map for JSON serialization. */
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
    /** Identifier grouping all ZIP parts belonging to the same chunked export. */
    val bundleGroupId: String,
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** 1-based index of this chunk within the multi-part bundle. */
    val chunkIndex: Int,
    /** Total number of chunks in the multi-part bundle. */
    val totalChunks: Int,
    /** Creation timestamp in Unix epoch milliseconds. */
    val createdEpochMs: Long,
    /** UTC ISO-8601 representation of [createdEpochMs]. */
    val isoCreatedAt: String,
    /** Map from archive entry file names to their lowercase hex SHA-256 checksums. */
    val entryChecksums: Map<String, String>,
    /** SHA-256 checksum of this manifest JSON computed prior to setting this field. */
    var chunkSha256: String = ""
) {
    /** Serializes this chunk manifest to formatted JSON. */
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

/** Shared CSV schema definitions for unified research telemetry exports. */
object ResearchCsvSchema {
    /** Comma-separated header line for `research_telemetry_master.csv`. */
    const val MASTER_CSV_HEADER =
        "record_id,session_id,timestamp_epoch_ms,iso_timestamp,record_type,packet_role,target_prefix,seq_num,payload_bytes,rtt_ms,nodes_queried,nodes_responded,lookup_hops,success,republish_attempt,message_age_ms,network_type,polling_state,replication_k,poisson_lambda,battery_current_ua,battery_level_pct,republish_active,is_alive,elapsed_hours,e2e_latency_ms,error_or_status"
}

/**
 * Metadata manifest describing the research session, device telemetry context,
 * and cryptographic SHA-256 hashes of each constituent CSV file in the research bundle.
 */
data class SessionManifest(
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Application version name recorded for the session. */
    val appVersion: String,
    /** Application integer version code recorded for the session. */
    val versionCode: Int,
    /** Android device model name. */
    val deviceModel: String,
    /** Android OS API level (`Build.VERSION.SDK_INT`). */
    val androidVersion: Int,
    /** Manifest creation timestamp in Unix epoch milliseconds. */
    val createdEpochMs: Long,
    /** UTC ISO-8601 representation of [createdEpochMs]. */
    val isoCreatedAt: String,
    /** Total number of telemetry events recorded in the session. */
    val totalEvents: Int,
    /** Count of initial outbound send events in the session. */
    val firstSendCount: Int,
    /** Count of own-message republish events in the session. */
    val ownRepublishCount: Int,
    /** Count of cooperative crowd republish events in the session. */
    val crowdRepublishCount: Int,
    /** Count of inbound packets received from the DHT in the session. */
    val packetsReceivedCount: Int,
    /** Count of historical TTL retention samples recorded in the session. */
    val ttlSamplesCount: Int,
    /** Map from bundled telemetry file names to their lowercase hex SHA-256 digests. */
    val fileChecksums: Map<String, String>,
    /** SHA-256 digest of the manifest JSON computed prior to setting this field. */
    var manifestSha256: String = ""
) {
    /** Converts this session manifest into a map for JSON serialization or Firestore upload. */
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

    /** Serializes this session manifest to formatted JSON. */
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

/** Computes the lowercase hexadecimal SHA-256 digest of a raw [bytes] array. */
fun computeSha256(bytes: ByteArray): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    return digest.digest(bytes).joinToString("") { "%02x".format(it) }
}

/** Computes the lowercase hexadecimal SHA-256 digest of [file], or an empty string if missing or empty. */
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

/** Computes the lowercase hexadecimal SHA-256 digest of UTF-8 encoded [text]. */
fun computeSha256(text: String): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    return digest.digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}

/**
 * Per-operation benchmark telemetry event comparing BitTorrent Mainline BEP-44 vs libp2p Kademlia.
 * Captures RTT, success/failure, categorized error code, failover, race win, AutoNAT & Tor state.
 */
data class TransportBenchmarkEvent(
    /** Unique identifier for this transport benchmark event. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Event timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long = System.currentTimeMillis(),
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Transport backend executed for this operation (`MAINLINE_BEP44` or `LIBP2P_KADEMLIA`). */
    val transportBackend: String,
    /** Configured dual-stack routing mode active during the operation. */
    val configuredMode: String,
    /** Operation verb (for example `PUT`, `GET`, or `REPUBLISH`). */
    val operation: String,
    /** Truncated 8-character hexadecimal prefix of the target key. */
    val targetPrefix: String,
    /** Mutable item sequence number associated with the operation. */
    val seqNum: Long = 1L,
    /** Payload size in bytes. */
    val payloadBytes: Int = 900,
    /** Measured operation round-trip latency in milliseconds. */
    val rttMs: Long = 0L,
    /** Whether the transport operation succeeded. */
    val success: Boolean = true,
    /** Whether this operation ran as a failover after primary transport failure. */
    val wasFallback: Boolean = false,
    /** Whether this backend won a concurrent dual-stack race. */
    val raceWinner: Boolean = false,
    /** Number of peers queried during the operation. */
    val nodesQueried: Int = 0,
    /** Number of peers that responded during the operation. */
    val nodesResponded: Int = 0,
    /** Number of iterative lookup hops executed. */
    val lookupHops: Int = 0,
    /** Republish attempt count (`0` for initial operations). */
    val republishAttempt: Int = 0,
    /** Observed AutoNAT reachability status string. */
    val autoNatStatus: String = "UNKNOWN",
    /** Whether a libp2p Circuit Relay v2 hop was used. */
    val usedCircuitRelay: Boolean = false,
    /** Whether Tor SOCKS5 routing was active during the operation. */
    val torActive: Boolean = false,
    /** Active physical or tunnel network type. */
    val networkType: String = "UNKNOWN",
    /** Adaptive polling lifecycle state active during the operation. */
    val pollingState: String = "UNKNOWN",
    /** Configured replication factor K. */
    val replicationK: Int = 8,
    /** Raw or categorized diagnostic error code if the operation failed. */
    val errorCode: String? = null,
    /** Payload classification label (for example `SMALL_TEXT`). */
    val packetType: String = "SMALL_TEXT",
    /** Whether a direct libp2p stream bypass was used instead of DHT storage. */
    val usedDirectStream: Boolean = false,
    /** Number of 900-byte DHT chunks represented by [payloadBytes]. */
    val chunkCount: Int = ((payloadBytes.coerceAtLeast(1) + 899) / 900).coerceAtLeast(1)
) {
    /** Converts this benchmark event into a map for JSON serialization. */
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

    /** Formats this benchmark event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val safeErr = (errorCode ?: "").replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,$transportBackend,$configuredMode,$operation,$targetPrefix,$seqNum,$payloadBytes,$rttMs,$success,$wasFallback,$raceWinner,$nodesQueried,$nodesResponded,$lookupHops,$republishAttempt,$autoNatStatus,$usedCircuitRelay,$torActive,$networkType,$pollingState,$replicationK,\"$safeErr\",$packetType,$usedDirectStream,$chunkCount"
    }

    /** Formats this benchmark event as a unified master CSV row matching [ResearchCsvSchema.MASTER_CSV_HEADER]. */
    fun toMasterCsvRow(): String {
        val safeErr = (errorCode ?: "").replace("\"", "\"\"")
        return "$eventId,$sessionId,$timestampEpochMs,$isoTimestamp,TRANSPORT_BENCHMARK,$operation,$targetPrefix,$seqNum,$payloadBytes,$rttMs,$nodesQueried,$nodesResponded,$lookupHops,$success,$republishAttempt,0,$networkType,$pollingState,$replicationK,0.0,0,100,false,$success,\"\",\"\",\"backend=$transportBackend;mode=$configuredMode;fallback=$wasFallback;raceWin=$raceWinner;relay=$usedCircuitRelay;direct=$usedDirectStream;pktType=$packetType;chunks=$chunkCount;err=$safeErr\""
    }

    /** CSV schema metadata for [TransportBenchmarkEvent]. */
    companion object {
        /** Comma-separated header line for `research_transport_comparison.csv`. */
        const val CSV_HEADER =
            "event_id,session_id,timestamp_epoch_ms,iso_timestamp,transport_backend,configured_mode,operation,target_prefix,seq_num,payload_bytes,rtt_ms,success,was_fallback,race_winner,nodes_queried,nodes_responded,lookup_hops,republish_attempt,auto_nat_status,used_circuit_relay,tor_active,network_type,polling_state,replication_k,error_code,packet_type,used_direct_stream,chunk_count"
    }
}

/**
 * Per-message republish calibration and E2E delivery outcome partitioned by transport backend,
 * enabling empirical optimization of Tier 1/2/3 republish schedules for Mainline vs libp2p.
 */
data class TransportRepublishCalibrationEvent(
    /** Truncated 8-character hexadecimal prefix of the message target. */
    val targetPrefix: String,
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Transport backend used for the message (`MAINLINE_BEP44` or `LIBP2P_KADEMLIA`). */
    val transportBackend: String,
    /** Republishing mode active for this message. */
    val republishMode: RepublishMode,
    /** Configured Tier-1 republish interval in milliseconds (`0L` when disabled). */
    val configuredRepublishIntervalMs: Long = 0L,
    /** Epoch timestamp in milliseconds when the message was initially transmitted. */
    val initialSentEpochMs: Long,
    /** Epoch timestamp in milliseconds when delivery ACK was received, or `-1L` if not delivered. */
    val deliveredEpochMs: Long = -1L,
    /** Whether the message was confirmed delivered. */
    val isDelivered: Boolean = false,
    /** Total number of republish iterations executed. */
    val totalRepublishes: Int = 0,
    /** End-to-end delivery latency in milliseconds. */
    val e2eDeliveryLatencyMs: Long = 0L,
    /** Confirmed DHT record lifespan in minutes if observed expiring, or null otherwise. */
    val confirmedLifespanMinutes: Double? = null,
    /** Final count of live replicas observed at delivery or expiration. */
    val finalKAlive: Int = 0,
    /** Target replication factor K. */
    val replicationK: Int = 8,
    /** Final lifecycle outcome string (for example `DELIVERED`, `ALIVE`, or `EXPIRED`). */
    val finalStatus: String = "PENDING"
) {
    /** Converts this calibration event into a map for JSON serialization. */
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

    /** Formats this calibration event as a CSV row matching [CSV_HEADER]. */
    fun toCsvRow(): String {
        val lifespanStr = confirmedLifespanMinutes?.let { String.format(Locale.US, "%.2f", it) } ?: ""
        return "$targetPrefix,$sessionId,$transportBackend,${republishMode.name},$configuredRepublishIntervalMs,$initialSentEpochMs,$deliveredEpochMs,$isDelivered,$totalRepublishes,$e2eDeliveryLatencyMs,$lifespanStr,$finalKAlive,$replicationK,$finalStatus"
    }

    /** CSV schema metadata for [TransportRepublishCalibrationEvent]. */
    companion object {
        /** Comma-separated header line for `research_transport_republish_calibration.csv`. */
        const val CSV_HEADER =
            "target_prefix,session_id,transport_backend,republish_mode,configured_republish_interval_ms,initial_sent_epoch_ms,delivered_epoch_ms,is_delivered,total_republishes,e2e_delivery_latency_ms,confirmed_lifespan_minutes,final_k_alive,replication_k,final_status"
    }
}

/**
 * Aggregated thesis metrics for a single decentralized transport backend (Mainline BEP-44 or libp2p Kademlia).
 */
data class TransportPerNetworkStats(
    /** Wire name of the transport backend summarized by these statistics. */
    val backend: String,
    /** Total number of operations executed on this backend. */
    val totalOps: Int,
    /** Number of PUT and republish store operations executed. */
    val putOps: Int,
    /** Number of GET lookup operations executed. */
    val getOps: Int,
    /** Number of republish operations executed. */
    val republishOps: Int,
    /** Total number of operations that succeeded. */
    val successfulOps: Int,
    /** Total number of operations that failed. */
    val failedOps: Int,
    /** Overall operation success percentage (0 to 100). */
    val successRatePercent: Double,
    /** Overall operation failure percentage (0 to 100). */
    val errorRatePercent: Double,
    /** Success percentage across PUT operations. */
    val putSuccessRatePercent: Double,
    /** Success percentage across GET operations. */
    val getSuccessRatePercent: Double,
    /** Minimum observed PUT round-trip latency in milliseconds. */
    val putRttMinMs: Long,
    /** Mean observed PUT round-trip latency in milliseconds. */
    val putRttAvgMs: Double,
    /** 50th percentile PUT round-trip latency in milliseconds. */
    val putRttP50Ms: Long,
    /** 90th percentile PUT round-trip latency in milliseconds. */
    val putRttP90Ms: Long,
    /** 95th percentile PUT round-trip latency in milliseconds. */
    val putRttP95Ms: Long,
    /** 99th percentile PUT round-trip latency in milliseconds. */
    val putRttP99Ms: Long,
    /** Maximum observed PUT round-trip latency in milliseconds. */
    val putRttMaxMs: Long,
    /** Minimum observed GET round-trip latency in milliseconds. */
    val getRttMinMs: Long,
    /** Mean observed GET round-trip latency in milliseconds. */
    val getRttAvgMs: Double,
    /** 50th percentile GET round-trip latency in milliseconds. */
    val getRttP50Ms: Long,
    /** 90th percentile GET round-trip latency in milliseconds. */
    val getRttP90Ms: Long,
    /** 95th percentile GET round-trip latency in milliseconds. */
    val getRttP95Ms: Long,
    /** 99th percentile GET round-trip latency in milliseconds. */
    val getRttP99Ms: Long,
    /** Maximum observed GET round-trip latency in milliseconds. */
    val getRttMaxMs: Long,
    /** Total number of end-to-end delivery outcomes recorded on this backend. */
    val e2eDeliveryCount: Int,
    /** Percentage of tracked end-to-end deliveries that succeeded. */
    val e2eDeliverySuccessRatePercent: Double,
    /** Mean end-to-end delivery latency in milliseconds. */
    val e2eDeliveryAvgMs: Double,
    /** 50th percentile end-to-end delivery latency in milliseconds. */
    val e2eDeliveryP50Ms: Long,
    /** 95th percentile end-to-end delivery latency in milliseconds. */
    val e2eDeliveryP95Ms: Long,
    /** Histogram of failed operation counts keyed by normalized error bucket. */
    val errorBreakdown: Map<String, Int>,
    /** Number of operations where this backend ran as a fallback. */
    val fallbackTriggeredCount: Int,
    /** Number of fallback operations on this backend that succeeded. */
    val fallbackSuccessCount: Int,
    /** Number of dual-stack races won by this backend. */
    val raceWinCount: Int,
    /** Number of operations routed through a Circuit Relay v2 peer. */
    val circuitRelayUsageCount: Int,
    /** Mean number of peers queried per operation. */
    val avgNodesQueried: Double,
    /** Mean number of peers that responded per operation. */
    val avgNodesResponded: Double,
    /** Mean number of iterative lookup hops per operation. */
    val avgLookupHops: Double,
    /** Total number of TTL retention samples collected for this backend. */
    val ttlSamplesTotal: Int,
    /** Number of TTL samples where the record remained alive. */
    val ttlAliveCount: Int,
    /** Percentage of TTL samples where the record remained alive. */
    val ttlSurvivalRatePercent: Double,
    /** 25th percentile confirmed record lifespan in minutes (primarily from un-republished controls). */
    val p25RecordLifespanMinutes: Double,
    /** Median confirmed record lifespan in minutes. */
    val medianRecordLifespanMinutes: Double,
    /** Estimated replica decay half-life in minutes where mean survival ratio drops below 0.5. */
    val meanReplicaDecayHalfLifeMinutes: Double,
    /** Mean number of republishes required per delivered message. */
    val avgRepublishesPerDeliveredMsg: Double,
    /** Recommended optimal republish interval in minutes derived from empirical retention bounds. */
    val recommendedOptimalRepublishIntervalMinutes: Double,
    /** Per-horizon survival curve summary maps for this backend. */
    val survivalByHorizon: List<Map<String, Any>> = emptyList()
) {
    /** Converts these per-network transport statistics into a map for JSON serialization. */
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
    /** Active dual-stack transport mode configured for the session. */
    val configuredMode: String,
    /** Aggregated performance and retention statistics for BitTorrent Mainline BEP-44. */
    val mainlineBep44: TransportPerNetworkStats,
    /** Aggregated performance and retention statistics for libp2p Kademlia. */
    val libp2pKademlia: TransportPerNetworkStats,
    /** Total number of automatic failovers from Mainline BEP-44 to libp2p Kademlia. */
    val totalFailoversToLibp2p: Int,
    /** Total number of recoveries back to the primary Mainline BEP-44 transport. */
    val totalFailoverRecoveries: Int,
    /** Total number of dual-stack race operations evaluated. */
    val raceTotalCount: Int,
    /** Percentage of dual-stack races won by Mainline BEP-44. */
    val mainlineRaceWinRatePercent: Double,
    /** Percentage of dual-stack races won by libp2p Kademlia. */
    val libp2pRaceWinRatePercent: Double,
    /** Difference between Mainline and libp2p median PUT RTT in milliseconds. */
    val latencyDeltaP50Ms: Long,
    /** Difference between libp2p and Mainline end-to-end delivery success percentages. */
    val deliverySuccessRateDeltaPercent: Double,
    /** Empirical optimal republish interval recommendations and methodology metadata. */
    val optimalRepublishRecommendation: Map<String, Any>
) {
    /** Converts this dual-stack comparison summary into a map for JSON serialization. */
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
    /** Unique identifier for this correlation log entry. */
    val eventId: String = UUID.randomUUID().toString(),
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Operation timestamp in Unix epoch milliseconds. */
    val timestampEpochMs: Long,
    /** UTC ISO-8601 representation of [timestampEpochMs]. */
    val isoTimestamp: String = formatEpochIso(timestampEpochMs),
    /** Transport backend recorded for this entry (`MAINLINE_BEP44` or `LIBP2P_KADEMLIA`). */
    val transportBackend: String,
    /** Configured dual-stack routing mode. */
    val configuredMode: String,
    /** Operation verb (for example `PUT`, `GET`, or `REPUBLISH`). */
    val operation: String,
    /** Truncated 8-character hexadecimal prefix of the target key. */
    val targetPrefix: String,
    /** Measured round-trip latency in milliseconds. */
    val rttMs: Long,
    /** Whether the operation succeeded. */
    val success: Boolean,
    /** Whether this operation ran as a failover fallback. */
    val wasFallback: Boolean,
    /** Whether this backend won a dual-stack race. */
    val raceWinner: Boolean,
    /** Number of peers queried. */
    val nodesQueried: Int,
    /** Number of peers that responded. */
    val nodesResponded: Int,
    /** Number of iterative lookup hops executed. */
    val lookupHops: Int,
    /** AutoNAT reachability status string. */
    val autoNatStatus: String,
    /** Whether a libp2p Circuit Relay v2 hop was used. */
    val usedCircuitRelay: Boolean,
    /** Whether Tor routing was active during the operation. */
    val torActive: Boolean,
    /** Active physical or tunnel network type. */
    val networkType: String,
    /** Normalized failure bucket name, or null when [success] is true. */
    val errorBucket: String?,
    /** Payload size in bytes. */
    val payloadBytes: Int = 900,
    /** Packet type classification label. */
    val packetType: String = "SMALL_TEXT",
    /** Whether a direct stream was used instead of DHT storage. */
    val usedDirectStream: Boolean = false,
    /** Number of 900-byte DHT chunks represented by [payloadBytes]. */
    val chunkCount: Int = ((payloadBytes.coerceAtLeast(1) + 899) / 900).coerceAtLeast(1)
) {
    /** Converts this correlation log entry into a map for JSON serialization. */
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
    /** File name of the telemetry CSV file. */
    val fileName: String,
    /** Whether the CSV file exists on disk and is non-empty. */
    val exists: Boolean,
    /** Current size of the CSV file in bytes (`0L` if absent). */
    val sizeBytes: Long,
    /** Number of non-header data rows present in the CSV file. */
    val dataRowCount: Int
)

/**
 * Aggregated readiness summary shown on the offline Export Research Data settings screen.
 */
data class ResearchExportSummary(
    /** Anonymous research session identifier. */
    val sessionId: String,
    /** Target file name for the encrypted blinded experiment ZIP archive. */
    val archiveFilename: String,
    /** Readiness statuses for the core research CSV files. */
    val coreCsvFiles: List<ResearchCsvFileStatus>,
    /** Readiness statuses for the dual-stack transport comparison CSV files. */
    val transportCsvFiles: List<ResearchCsvFileStatus>,
    /** Number of rotated historical CSV segment files on disk. */
    val rotatedCsvCount: Int,
    /** Total size in bytes across all active and rotated telemetry CSV files. */
    val totalCsvBytes: Long,
    /** Total number of telemetry events recorded in the session. */
    val totalEvents: Int,
    /** Total number of historical TTL probe samples recorded. */
    val ttlSamplesCount: Int,
    /** Overall empirical TTL survival rate percentage across recorded samples. */
    val ttlSurvivalRatePercent: Double,
    /** Total number of Mainline BEP-44 operations recorded. */
    val mainlineOpsCount: Int,
    /** Total number of libp2p Kademlia operations recorded. */
    val libp2pOpsCount: Int,
    /** Number of in-memory libp2p correlation log entries buffered for export. */
    val libp2pCorrelationEntriesCount: Int,
    /** Total number of transport failovers from Mainline to libp2p observed. */
    val transportFailoverCount: Int,
    /** Whether offline closed-group experiment telemetry is enabled. */
    val isOfflineExperimentEnabled: Boolean,
    /** Whether active DHT retention probes are enabled. */
    val isActiveProbesEnabled: Boolean,
    /** Whether optional remote telemetry upload is enabled. */
    val isRemoteUploadEnabled: Boolean
)

/**
 * Metadata for an AES-256 encrypted blinded experiment archive generated completely offline.
 */
data class EncryptedExperimentBundleResult(
    /** File handle pointing to the generated AES-256 encrypted ZIP archive. */
    val archiveFile: java.io.File,
    /** Total compressed archive size in bytes. */
    val sizeBytes: Long,
    /** Number of entries packaged inside the encrypted archive. */
    val entryCount: Int,
    /** Map from archive entry file names to their lowercase hex SHA-256 checksums. */
    val entryChecksums: Map<String, String>,
    /** SHA-256 checksum of the session manifest embedded in the archive. */
    val manifestSha256: String,
    /** Encryption specification identifier used to protect archive entries (default `ZIP_AES_256`). */
    val encryptionSpec: String = "ZIP_AES_256"
)

