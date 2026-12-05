package org.pqchat.dht.protocol

import org.pqchat.dht.data.settings.AttachmentCoding

/**
 * Counts logical record PUT attempts, including an independently budgeted refresh.
 * The transport's replica fan-out is separate from this bound.
 */
@ConsistentCopyVisibility
data class AttachmentCodingPlan private constructor(
    /** Total unencoded attachment payload size in bytes. */
    val payloadBytes: Int,
    /** Number of systematic data shards per Reed-Solomon stripe. */
    val dataShards: Int,
    /** Total number of shards (data plus parity) per Reed-Solomon stripe. */
    val totalShards: Int,
    /** Number of Reed-Solomon stripes required to cover [payloadBytes]. */
    val stripeCount: Int
) {
    /** Total number of physical DHT shard records emitted in one publication round. */
    val initialRecords: Int get() = stripeCount * totalShards

    /** Total logical record PUT budget across all [PUBLISH_ROUNDS] for this attachment. */
    val budgetedRecords: Int get() = initialRecords * PUBLISH_ROUNDS

    /** Returns the unpadded byte length covered by the zero-based [stripe]. */
    fun stripeBytes(stripe: Int): Int {
        require(stripe in 0 until stripeCount)
        val capacity = dataShards * ChunkingEngine.CHUNK_SIZE
        return minOf(capacity, payloadBytes - stripe * capacity)
    }

    /** Returns the byte length of each erasure-coded shard belonging to record [index]. */
    fun shardBytes(index: Int): Int {
        require(index in 0 until initialRecords)
        return (stripeBytes(index / totalShards) + dataShards - 1) / dataShards
    }

    /**
     * Coding limits, timing thresholds, and factory methods for [AttachmentCodingPlan].
     */
    companion object {
        /** Maximum total budgeted records permitted for a single attachment. */
        const val MAX_RECORDS_PER_ATTACHMENT = 256

        /** Maximum total attachment records permitted per recipient within [BUDGET_WINDOW_MS]. */
        const val MAX_RECORDS_PER_RECIPIENT = 512

        /** Maximum total shards inspected when discovering erasure-coded attachment stripes. */
        const val MAX_DISCOVERY_SHARDS = AttachmentCoding.MAX_TOTAL_SHARDS

        /** Number of budgeted publication rounds (initial publish plus one refresh). */
        const val PUBLISH_ROUNDS = 2

        /** Delay in milliseconds before an unacknowledged attachment triggers a refresh round. */
        const val REFRESH_AFTER_MS = 90 * 60 * 1000L

        /** Age threshold in milliseconds after which no further attachment refreshes are scheduled. */
        const val LAST_WRITE_AFTER_MS = 3 * 60 * 60 * 1000L

        /** Rolling 24-hour window in milliseconds for per-recipient attachment write budgeting. */
        const val BUDGET_WINDOW_MS = 24 * 60 * 60 * 1000L

        /** Largest attachment that fits the write budget for [coding], including refreshes. */
        fun maxPayloadBytes(coding: AttachmentCoding): Int =
            MAX_RECORDS_PER_ATTACHMENT / PUBLISH_ROUNDS / coding.totalShards *
                coding.dataShards * ChunkingEngine.CHUNK_SIZE

        /** Creates a validated [AttachmentCodingPlan] for [payloadBytes] with `(k, n)` coding, or null if out of bounds. */
        fun create(payloadBytes: Int, k: Int, n: Int): AttachmentCodingPlan? {
            if (payloadBytes <= 0 ||
                k !in 2..AttachmentCoding.MAX_DATA_SHARDS ||
                n !in (k + 1)..AttachmentCoding.MAX_TOTAL_SHARDS
            ) return null

            val stripeCapacity = k * ChunkingEngine.CHUNK_SIZE
            val stripeCount = 1 + (payloadBytes - 1) / stripeCapacity
            if (stripeCount > MAX_RECORDS_PER_ATTACHMENT / PUBLISH_ROUNDS / n) return null
            return AttachmentCodingPlan(payloadBytes, k, n, stripeCount)
        }
    }
}
