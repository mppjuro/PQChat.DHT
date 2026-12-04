package org.pqchat.dht.research

import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportPacketType

/** Events measured in an opted-in lab session. */
internal enum class MeasurementKind {
    /** A write attempted on a DHT backend. */
    PACKET_WRITE,
    /** A direct libp2p operation expecting an acknowledgment. */
    DIRECT_ACK,
    /** End-to-end delivery result supplied by a calibration run. */
    DELIVERY_OUTCOME,
    /** Switch after the initially preferred transport failed. */
    FALLBACK,
    /** Selection of an alternate backend without attempting the preferred one. */
    CIRCUIT_BYPASS,
    /** Time spent in the outbound Poisson queue. */
    COVER_QUEUE
}

/**
 * An exact observation without peer, target or message identifiers.
 *
 * @property kind Event category used to group measurements.
 * @property packetType Routing classification, or null for a protocol-wide outcome.
 * @property from Original backend when measuring a switch.
 * @property to Backend that handled the operation or was selected as the alternate.
 * @property success Observed operation result, or null for a duration-only measurement.
 * @property durationNanos Elapsed duration expressed in nanoseconds.
 * @property handoffNanos Portion of the duration spent switching to the alternate backend.
 */
internal data class TransportMeasurement(
    val kind: MeasurementKind,
    val packetType: TransportPacketType? = null,
    val from: TransportBackend? = null,
    val to: TransportBackend? = null,
    val success: Boolean? = null,
    val durationNanos: Long,
    val handoffNanos: Long = 0L
) {
    /** Stable series key shared by the CSV rows and the Firebase aggregates. */
    val key: String
        get() = "${kind.name}.${packetType?.name ?: "ALL"}.${from?.name ?: "NONE"}.${to?.name ?: "NONE"}"

    /** Encodes the sample as one row in the versioned lab CSV format. */
    fun toCsvRow(): String = listOf(key, success?.let { if (it) 1 else 0 } ?: "", durationNanos, handoffNanos)
        .joinToString(",")

    /** Shared schema and allowed series for lab exports. */
    companion object {
        /** Column order for the per-event CSV. */
        const val CSV_HEADER = "series,success,duration_ns,handoff_ns"
        /** Field containing exact transport aggregates in a manual research upload. */
        const val FIREBASE_KEY = "exactTransportMetricsV1"
        /** Series that the Firebase payload validator accepts. */
        val firebaseSeriesKeys: Set<String> = buildSet {
            for (packet in TransportPacketType.entries) {
                for (backend in TransportBackend.entries) {
                    for (kind in listOf(MeasurementKind.PACKET_WRITE, MeasurementKind.DIRECT_ACK)) {
                        add(TransportMeasurement(kind, packet, to = backend, durationNanos = 0).key)
                    }
                    for (kind in listOf(MeasurementKind.FALLBACK, MeasurementKind.CIRCUIT_BYPASS)) {
                        val other = TransportBackend.entries.single { it != backend }
                        add(TransportMeasurement(kind, packet, backend, other, durationNanos = 0).key)
                    }
                }
                add(TransportMeasurement(MeasurementKind.COVER_QUEUE, packet, durationNanos = 0).key)
            }
            for (backend in TransportBackend.entries) {
                add(TransportMeasurement(MeasurementKind.DELIVERY_OUTCOME, to = backend, durationNanos = 0).key)
            }
        }
    }
}

/** Counts and duration sums for one series in the current research session. */
internal class TransportMeasurementTotals {
    private var count = 0L
    private var outcomes = 0L
    private var successes = 0L
    private var durationNanos = 0L
    private var handoffNanos = 0L

    /** Adds one event. Outcome counters advance only when the sample has a result. */
    fun add(sample: TransportMeasurement) {
        count++
        sample.success?.let {
            outcomes++
            if (it) successes++
        }
        durationNanos += sample.durationNanos
        handoffNanos += sample.handoffNanos
    }

    /** Snapshots the integer fields shared by the upload validator and the export script. */
    fun toMap(): Map<String, Long> = mapOf(
        "count" to count,
        "outcomes" to outcomes,
        "successes" to successes,
        "durationNs" to durationNanos,
        "handoffNs" to handoffNanos
    )
}
