package org.pqchat.dht.research

/**
 * Privacy-preserving aggregate research export schema.
 *
 * Exports ONLY coarse statistical aggregates:
 * - Latency histograms (PUT RTT, GET RTT, E2E delivery latency)
 * - Delivery outcomes (delivered/failed/pending counts, republish survival counts)
 * - Resource costs (battery drain uAh/h, energy per delivered msg, UDP TX/RX bytes/h)
 * - Offline duration buckets (<5m, 5-30m, 30m-2h, 2-6h, 6-24h, >=24h)
 *
 * Strictly excludes cross-device linkable identifiers (target prefixes, group IDs/prefixes,
 * message prefixes) and exact wall-clock timestamps/hours.
 */
data class LatencyHistogram(
    /** Map from latency bucket labels (for example `lt_50ms` or `gte_5000ms`) to sample counts. */
    val buckets: Map<String, Int>
) {
    /** Factory and bucket definitions for [LatencyHistogram]. */
    companion object {
        /** Ordered list of `(bucketLabel, upperBoundMsExclusive)` pairs used to bin latency samples. */
        val BUCKET_BOUNDS_MS: List<Pair<String, Long>> = listOf(
            "lt_50ms" to 50L,
            "50_100ms" to 100L,
            "100_250ms" to 250L,
            "250_500ms" to 500L,
            "500_1000ms" to 1_000L,
            "1000_2500ms" to 2_500L,
            "2500_5000ms" to 5_000L
        )
        /** Label for the overflow bucket capturing samples greater than or equal to 5000 ms. */
        const val OVERFLOW_BUCKET = "gte_5000ms"

        /** Aggregates raw millisecond latency [samples] into a [LatencyHistogram], ignoring negative values. */
        fun fromSamplesMs(samples: Collection<Long>): LatencyHistogram {
            val counts = linkedMapOf<String, Int>()
            for ((label, _) in BUCKET_BOUNDS_MS) counts[label] = 0
            counts[OVERFLOW_BUCKET] = 0
            for (v in samples) {
                if (v < 0L) continue
                var placed = false
                for ((label, upperExclusive) in BUCKET_BOUNDS_MS) {
                    if (v < upperExclusive) {
                        counts[label] = (counts[label] ?: 0) + 1
                        placed = true
                        break
                    }
                }
                if (!placed) {
                    counts[OVERFLOW_BUCKET] = (counts[OVERFLOW_BUCKET] ?: 0) + 1
                }
            }
            return LatencyHistogram(counts)
        }
    }
}

/**
 * Coarse histogram of offline or disconnected wait durations used in privacy-preserving exports.
 */
data class OfflineDurationHistogram(
    /** Map from coarse duration bucket labels (for example `lt_5m` or `gte_24h`) to sample counts. */
    val buckets: Map<String, Int>
) {
    /** Factory and bucket definitions for [OfflineDurationHistogram]. */
    companion object {
        /** Ordered list of `(bucketLabel, upperBoundMsExclusive)` pairs used to bin offline durations. */
        val BUCKET_BOUNDS_MS: List<Pair<String, Long>> = listOf(
            "lt_5m" to 5L * 60L * 1000L,
            "5m_30m" to 30L * 60L * 1000L,
            "30m_2h" to 2L * 60L * 60L * 1000L,
            "2h_6h" to 6L * 60L * 60L * 1000L,
            "6h_24h" to 24L * 60L * 60L * 1000L
        )
        /** Label for the overflow bucket capturing offline durations of 24 hours or longer. */
        const val OVERFLOW_BUCKET = "gte_24h"

        /** Aggregates raw offline [durations] in milliseconds into an [OfflineDurationHistogram], ignoring negative values. */
        fun fromDurationsMs(durations: Collection<Long>): OfflineDurationHistogram {
            val counts = linkedMapOf<String, Int>()
            for ((label, _) in BUCKET_BOUNDS_MS) counts[label] = 0
            counts[OVERFLOW_BUCKET] = 0
            for (d in durations) {
                if (d < 0L) continue
                var placed = false
                for ((label, upperExclusive) in BUCKET_BOUNDS_MS) {
                    if (d < upperExclusive) {
                        counts[label] = (counts[label] ?: 0) + 1
                        placed = true
                        break
                    }
                }
                if (!placed) {
                    counts[OVERFLOW_BUCKET] = (counts[OVERFLOW_BUCKET] ?: 0) + 1
                }
            }
            return OfflineDurationHistogram(counts)
        }
    }
}

/**
 * Aggregate counts of message delivery outcomes, republish operations, and DHT TTL survival totals.
 */
data class DeliveryOutcomeSummary(
    /** Total number of initial outbound messages sent during the session. */
    val totalSent: Int,
    /** Total number of messages confirmed as delivered. */
    val deliveredCount: Int,
    /** Total number of messages classified as failed. */
    val failedCount: Int,
    /** Number of sent messages still pending delivery confirmation. */
    val pendingCount: Int,
    /** Number of self-initiated message republish operations performed. */
    val ownRepublishCount: Int,
    /** Number of cooperative third-party crowd republish operations performed. */
    val crowdRepublishCount: Int,
    /** Number of historical TTL probes that observed the target record alive. */
    val ttlAliveCount: Int,
    /** Number of historical TTL probes that observed the target record expired. */
    val ttlExpiredCount: Int
)

/**
 * Aggregate battery, energy, network bandwidth, and local trace retention statistics.
 */
data class ResourceCostSummary(
    /** Estimated battery charge consumption rate in microampere-hours per hour. */
    val batteryDrainUahPerHour: Double,
    /** Average energy overhead in microampere-hours per delivered message. */
    val energyOverheadUahPerDeliveredMsg: Double,
    /** Outbound UDP traffic rate in bytes per hour. */
    val udpTxBytesPerHour: Double,
    /** Inbound UDP traffic rate in bytes per hour. */
    val udpRxBytesPerHour: Double,
    /** Configured local raw trace retention window in hours. */
    val localTraceRetentionHours: Long
)

/**
 * Human-inspectable preview of a [PrivacyPreservingResearchExport] payload and its field guarantees.
 */
data class ExportPreview(
    /** Schema version number of the serialized export payload. */
    val schemaVersion: Int,
    /** Formatted JSON string that will be exported. */
    val jsonPreview: String,
    /** UTF-8 byte length of [jsonPreview]. */
    val payloadBytes: Int,
    /** Summary descriptions of the statistical categories included in the export. */
    val includedCategories: List<String>,
    /** Names of sensitive or linkable fields guaranteed to be excluded from the export. */
    val excludedSensitiveFields: List<String>
)

/**
 * Privacy-preserving aggregate research export containing only coarse histograms and summary counters.
 */
data class PrivacyPreservingResearchExport(
    /** Schema version number for the aggregate export format. */
    val schemaVersion: Int = 2,
    /** Cohort bucket identifier describing the aggregation grouping. */
    val exportCohortBucket: String,
    /** Histogram of DHT PUT round-trip latencies in milliseconds. */
    val putLatencyHistogram: LatencyHistogram,
    /** Histogram of DHT GET round-trip latencies in milliseconds. */
    val getLatencyHistogram: LatencyHistogram,
    /** Histogram of end-to-end message delivery latencies in milliseconds. */
    val e2eDeliveryLatencyHistogram: LatencyHistogram,
    /** Aggregate counts of delivery outcomes and TTL survival probes. */
    val deliveryOutcomes: DeliveryOutcomeSummary,
    /** Aggregate battery, energy, and UDP bandwidth cost metrics. */
    val resourceCosts: ResourceCostSummary,
    /** Coarse histogram of offline duration intervals. */
    val offlineDurationHistogram: OfflineDurationHistogram
) {
    /** Serializes this aggregate export to deterministic JSON after verifying privacy invariants. */
    fun toJsonString(): String {
        val sb = StringBuilder()
        sb.append("{\n")
        sb.append("  \"schemaVersion\": ").append(schemaVersion).append(",\n")
        sb.append("  \"exportCohortBucket\": \"").append(exportCohortBucket).append("\",\n")
        sb.append("  \"latencyHistograms\": {\n")
        sb.append("    \"putRttMs\": ").append(mapToJson(putLatencyHistogram.buckets)).append(",\n")
        sb.append("    \"getRttMs\": ").append(mapToJson(getLatencyHistogram.buckets)).append(",\n")
        sb.append("    \"e2eDeliveryMs\": ").append(mapToJson(e2eDeliveryLatencyHistogram.buckets)).append("\n")
        sb.append("  },\n")
        sb.append("  \"deliveryOutcomes\": {\n")
        sb.append("    \"totalSent\": ").append(deliveryOutcomes.totalSent).append(",\n")
        sb.append("    \"deliveredCount\": ").append(deliveryOutcomes.deliveredCount).append(",\n")
        sb.append("    \"failedCount\": ").append(deliveryOutcomes.failedCount).append(",\n")
        sb.append("    \"pendingCount\": ").append(deliveryOutcomes.pendingCount).append(",\n")
        sb.append("    \"ownRepublishCount\": ").append(deliveryOutcomes.ownRepublishCount).append(",\n")
        sb.append("    \"crowdRepublishCount\": ").append(deliveryOutcomes.crowdRepublishCount).append(",\n")
        sb.append("    \"ttlAliveCount\": ").append(deliveryOutcomes.ttlAliveCount).append(",\n")
        sb.append("    \"ttlExpiredCount\": ").append(deliveryOutcomes.ttlExpiredCount).append("\n")
        sb.append("  },\n")
        sb.append("  \"resourceCosts\": {\n")
        sb.append("    \"batteryDrainUahPerHour\": ").append(formatDouble(resourceCosts.batteryDrainUahPerHour)).append(",\n")
        sb.append("    \"energyOverheadUahPerDeliveredMsg\": ").append(formatDouble(resourceCosts.energyOverheadUahPerDeliveredMsg)).append(",\n")
        sb.append("    \"udpTxBytesPerHour\": ").append(formatDouble(resourceCosts.udpTxBytesPerHour)).append(",\n")
        sb.append("    \"udpRxBytesPerHour\": ").append(formatDouble(resourceCosts.udpRxBytesPerHour)).append(",\n")
        sb.append("    \"localTraceRetentionHours\": ").append(resourceCosts.localTraceRetentionHours).append("\n")
        sb.append("  },\n")
        sb.append("  \"offlineDurationBuckets\": ").append(mapToJson(offlineDurationHistogram.buckets)).append("\n")
        sb.append("}\n")
        val json = sb.toString()
        assertPrivacyInvariants(json)
        return json
    }

    /** Builds an [ExportPreview] summarizing the serialized JSON payload and excluded sensitive fields. */
    fun toExportPreview(): ExportPreview {
        val json = toJsonString()
        return ExportPreview(
            schemaVersion = schemaVersion,
            jsonPreview = json,
            payloadBytes = json.toByteArray(Charsets.UTF_8).size,
            includedCategories = listOf(
                "latencyHistograms (PUT RTT, GET RTT, E2E delivery)",
                "deliveryOutcomes (counts and TTL survival totals)",
                "resourceCosts (battery uAh/h, energy/msg, UDP bytes/h)",
                "offlineDurationBuckets (coarse wait intervals)"
            ),
            excludedSensitiveFields = FORBIDDEN_EXPORT_FIELDS
        )
    }

    /** Privacy invariant helpers and forbidden field definitions for [PrivacyPreservingResearchExport]. */
    companion object {
        /** List of cross-device linkable identifiers and exact timestamp keys prohibited in exports. */
        val FORBIDDEN_EXPORT_FIELDS = listOf(
            "targetPrefix",
            "target_prefix",
            "groupId",
            "group_id",
            "groupPrefix",
            "group_prefix",
            "messagePrefix",
            "message_prefix",
            "timestampEpochMs",
            "timestamp_epoch_ms",
            "isoCreatedAt",
            "createdEpochMs"
        )

        private val EXACT_TIME_REGEX = Regex("\\b\\d{2}:\\d{2}:\\d{2}\\b")

        /** Verifies that [json] contains no forbidden linkable keys or exact wall-clock `HH:mm:ss` timestamps. */
        fun assertPrivacyInvariants(json: String) {
            for (field in FORBIDDEN_EXPORT_FIELDS) {
                check(!json.contains("\"$field\"")) {
                    "Privacy-preserving export must not contain forbidden field '$field'"
                }
            }
            check(!EXACT_TIME_REGEX.containsMatchIn(json)) {
                "Privacy-preserving export must not contain exact wall-clock hours/minutes/seconds"
            }
        }

        private fun mapToJson(map: Map<String, Int>): String {
            return map.entries.joinToString(prefix = "{", postfix = "}", separator = ", ") { (k, v) ->
                "\"$k\": $v"
            }
        }

        private fun formatDouble(v: Double): String {
            return if (v.isFinite()) String.format(java.util.Locale.US, "%.3f", v) else "0.000"
        }
    }
}
