package org.pqchat.dht.research

import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportPacketType

internal enum class MeasurementKind {
    PACKET_WRITE, DIRECT_ACK, DELIVERY_OUTCOME, FALLBACK, CIRCUIT_BYPASS, COVER_QUEUE
}

internal data class TransportMeasurement(
    val kind: MeasurementKind,
    val packetType: TransportPacketType? = null,
    val from: TransportBackend? = null,
    val to: TransportBackend? = null,
    val success: Boolean? = null,
    val durationNanos: Long,
    val handoffNanos: Long = 0L
) {
    val key: String
        get() = "${kind.name}.${packetType?.name ?: "ALL"}.${from?.name ?: "NONE"}.${to?.name ?: "NONE"}"

    fun toCsvRow(): String = listOf(key, success?.let { if (it) 1 else 0 } ?: "", durationNanos, handoffNanos)
        .joinToString(",")

    companion object {
        const val CSV_HEADER = "series,success,duration_ns,handoff_ns"
        const val FIREBASE_KEY = "exactTransportMetricsV1"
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

internal class TransportMeasurementTotals {
    private var count = 0L
    private var outcomes = 0L
    private var successes = 0L
    private var durationNanos = 0L
    private var handoffNanos = 0L

    fun add(sample: TransportMeasurement) {
        count++
        sample.success?.let {
            outcomes++
            if (it) successes++
        }
        durationNanos += sample.durationNanos
        handoffNanos += sample.handoffNanos
    }

    fun toMap(): Map<String, Long> = mapOf(
        "count" to count,
        "outcomes" to outcomes,
        "successes" to successes,
        "durationNs" to durationNanos,
        "handoffNs" to handoffNanos
    )
}
