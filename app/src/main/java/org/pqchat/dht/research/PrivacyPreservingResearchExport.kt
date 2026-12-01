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
    val buckets: Map<String, Int>
) {
    companion object {
        val BUCKET_BOUNDS_MS: List<Pair<String, Long>> = listOf(
            "lt_50ms" to 50L,
            "50_100ms" to 100L,
            "100_250ms" to 250L,
            "250_500ms" to 500L,
            "500_1000ms" to 1_000L,
            "1000_2500ms" to 2_500L,
            "2500_5000ms" to 5_000L
        )
        const val OVERFLOW_BUCKET = "gte_5000ms"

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

data class OfflineDurationHistogram(
    val buckets: Map<String, Int>
) {
    companion object {
        val BUCKET_BOUNDS_MS: List<Pair<String, Long>> = listOf(
            "lt_5m" to 5L * 60L * 1000L,
            "5m_30m" to 30L * 60L * 1000L,
            "30m_2h" to 2L * 60L * 60L * 1000L,
            "2h_6h" to 6L * 60L * 60L * 1000L,
            "6h_24h" to 24L * 60L * 60L * 1000L
        )
        const val OVERFLOW_BUCKET = "gte_24h"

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

data class DeliveryOutcomeSummary(
    val totalSent: Int,
    val deliveredCount: Int,
    val failedCount: Int,
    val pendingCount: Int,
    val ownRepublishCount: Int,
    val crowdRepublishCount: Int,
    val ttlAliveCount: Int,
    val ttlExpiredCount: Int
)

data class ResourceCostSummary(
    val batteryDrainUahPerHour: Double,
    val energyOverheadUahPerDeliveredMsg: Double,
    val udpTxBytesPerHour: Double,
    val udpRxBytesPerHour: Double,
    val localTraceRetentionHours: Long
)

data class ExportPreview(
    val schemaVersion: Int,
    val jsonPreview: String,
    val payloadBytes: Int,
    val includedCategories: List<String>,
    val excludedSensitiveFields: List<String>
)

data class PrivacyPreservingResearchExport(
    val schemaVersion: Int = 2,
    val exportCohortBucket: String,
    val putLatencyHistogram: LatencyHistogram,
    val getLatencyHistogram: LatencyHistogram,
    val e2eDeliveryLatencyHistogram: LatencyHistogram,
    val deliveryOutcomes: DeliveryOutcomeSummary,
    val resourceCosts: ResourceCostSummary,
    val offlineDurationHistogram: OfflineDurationHistogram
) {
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

    companion object {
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
