package org.pqchat.dht.protocol

import org.pqchat.dht.data.settings.AttachmentCoding

/**
 * Counts logical record PUT attempts, including an independently budgeted refresh.
 * The transport's replica fan-out is separate from this bound.
 */
@ConsistentCopyVisibility
data class AttachmentCodingPlan private constructor(
    val payloadBytes: Int,
    val dataShards: Int,
    val totalShards: Int,
    val stripeCount: Int
) {
    val initialRecords: Int get() = stripeCount * totalShards
    val budgetedRecords: Int get() = initialRecords * PUBLISH_ROUNDS

    fun stripeBytes(stripe: Int): Int {
        require(stripe in 0 until stripeCount)
        val capacity = dataShards * ChunkingEngine.CHUNK_SIZE
        return minOf(capacity, payloadBytes - stripe * capacity)
    }

    fun shardBytes(index: Int): Int {
        require(index in 0 until initialRecords)
        return (stripeBytes(index / totalShards) + dataShards - 1) / dataShards
    }

    companion object {
        const val MAX_RECORDS_PER_ATTACHMENT = 256
        const val MAX_RECORDS_PER_RECIPIENT = 512
        const val MAX_DISCOVERY_SHARDS = AttachmentCoding.MAX_TOTAL_SHARDS
        const val PUBLISH_ROUNDS = 2
        const val REFRESH_AFTER_MS = 90 * 60 * 1000L
        const val LAST_WRITE_AFTER_MS = 3 * 60 * 60 * 1000L
        const val BUDGET_WINDOW_MS = 24 * 60 * 60 * 1000L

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
