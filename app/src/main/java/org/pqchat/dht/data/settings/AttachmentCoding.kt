package org.pqchat.dht.data.settings

enum class AttachmentCoding(val dataShards: Int, val totalShards: Int, val label: String) {
    OFF(0, 0, "Off"),
    TWO_OF_THREE(2, 3, "2 of 3"),
    THREE_OF_FOUR(3, 4, "3 of 4"),
    THREE_OF_FIVE(3, 5, "3 of 5")
}
