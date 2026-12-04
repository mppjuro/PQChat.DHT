package org.pqchat.dht.network.transport

/**
 * Monotonic timing of a switch to an alternate backend.
 *
 * @property packetType Category that determined the routing policy.
 * @property from Backend originally preferred for the send.
 * @property to Alternate backend selected for the next attempt.
 * @property primaryAttempted Whether the preferred backend was tried before switching.
 * @property durationNanos Elapsed time from routing start to the alternate attempt.
 * @property handoffNanos Time from primary failure to the alternate attempt, or the full
 * routing interval when the primary was bypassed.
 */
data class TransportFallbackTiming(
    val packetType: TransportPacketType,
    val from: TransportBackend,
    val to: TransportBackend,
    val primaryAttempted: Boolean,
    val durationNanos: Long,
    val handoffNanos: Long
)
