package org.pqchat.dht.data.settings

/**
 * Reed-Solomon erasure-coding configuration for multi-shard attachment delivery over the DHT.
 */
data class AttachmentCoding(
    /** Number of required data shards (`1` when erasure coding is disabled, or `2..7`). */
    val dataShards: Int,
    /** Total number of transmitted shards including parity (`1` when disabled, up to `8`). */
    val totalShards: Int
) {
    init {
        require(isSupported(dataShards, totalShards)) { "Invalid Reed–Solomon delivery dimensions" }
    }

    /** Human-readable description of the coding ratio (for example `"2 of 3"` or `"Off (1:1)"`). */
    val label: String
        get() = if (this == OFF) "Off (1:1)" else "$dataShards of $totalShards"

    /** Predefined Reed-Solomon attachment coding presets and validation helpers. */
    companion object {
        /** Maximum supported number of data shards (`7`). */
        const val MAX_DATA_SHARDS = 7

        /** Maximum supported total shard count including parity (`8`). */
        const val MAX_TOTAL_SHARDS = 8

        /** Erasure coding disabled (`1:1` raw chunk delivery). */
        val OFF = AttachmentCoding(1, 1)

        /** Default delivery profile, which uses one write per record. */
        val DEFAULT = OFF

        /** 2-of-3 Reed-Solomon coding (tolerates loss of 1 shard). */
        val TWO_OF_THREE = AttachmentCoding(2, 3)

        /** 3-of-4 Reed-Solomon coding (tolerates loss of 1 shard with lower overhead). */
        val THREE_OF_FOUR = AttachmentCoding(3, 4)

        /** 3-of-5 Reed-Solomon coding (tolerates loss of up to 2 shards). */
        val THREE_OF_FIVE = AttachmentCoding(3, 5)

        /**
         * Returns `true` if `dataShards` and `totalShards` form a supported coding configuration.
         */
        fun isSupported(dataShards: Int, totalShards: Int): Boolean =
            (dataShards == 1 && totalShards == 1) ||
                (dataShards in 2..MAX_DATA_SHARDS && totalShards in (dataShards + 1)..MAX_TOTAL_SHARDS)

        /** Parses a persisted preference string or returns the default delivery profile. */
        internal fun fromStoredValue(value: String?): AttachmentCoding = when (value) {
            null -> DEFAULT

            "OFF" -> OFF

            "TWO_OF_THREE" -> TWO_OF_THREE

            "THREE_OF_FOUR" -> THREE_OF_FOUR

            "THREE_OF_FIVE" -> THREE_OF_FIVE

            else -> {
                val data = value.substringBefore(':').toIntOrNull()
                val total = value.substringAfter(':', "").toIntOrNull()
                if (data != null && total != null && isSupported(data, total)) AttachmentCoding(data, total) else DEFAULT
            }
        }
    }
}
