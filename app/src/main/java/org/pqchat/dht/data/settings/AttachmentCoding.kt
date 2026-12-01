package org.pqchat.dht.data.settings

data class AttachmentCoding(val dataShards: Int, val totalShards: Int) {
    init {
        require(isSupported(dataShards, totalShards)) { "Invalid Reed–Solomon delivery dimensions" }
    }

    val label: String
        get() = if (this == OFF) "Off (1:1)" else "$dataShards of $totalShards"

    companion object {
        const val MAX_DATA_SHARDS = 7
        const val MAX_TOTAL_SHARDS = 8

        val OFF = AttachmentCoding(1, 1)
        val TWO_OF_THREE = AttachmentCoding(2, 3)
        val THREE_OF_FOUR = AttachmentCoding(3, 4)
        val THREE_OF_FIVE = AttachmentCoding(3, 5)

        fun isSupported(dataShards: Int, totalShards: Int): Boolean =
            (dataShards == 1 && totalShards == 1) ||
                (dataShards in 2..MAX_DATA_SHARDS && totalShards in (dataShards + 1)..MAX_TOTAL_SHARDS)

        internal fun fromStoredValue(value: String?): AttachmentCoding = when (value) {
            null, "OFF" -> OFF
            "TWO_OF_THREE" -> TWO_OF_THREE
            "THREE_OF_FOUR" -> THREE_OF_FOUR
            "THREE_OF_FIVE" -> THREE_OF_FIVE
            else -> {
                val data = value.substringBefore(':').toIntOrNull()
                val total = value.substringAfter(':', "").toIntOrNull()
                if (data != null && total != null && isSupported(data, total)) AttachmentCoding(data, total) else OFF
            }
        }
    }
}
