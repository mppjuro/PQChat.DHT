package org.pqchat.dht.network.transport

/** Monotonic time from routing start to the first attempt on the alternate backend. */
data class TransportFallbackTiming(
    val packetType: TransportPacketType,
    val from: TransportBackend,
    val to: TransportBackend,
    val primaryAttempted: Boolean,
    val durationNanos: Long,
    val handoffNanos: Long
)
