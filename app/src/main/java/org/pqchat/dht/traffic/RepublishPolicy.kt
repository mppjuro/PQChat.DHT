package org.pqchat.dht.traffic

import org.pqchat.dht.data.settings.DefaultRepublishConfig

/**
 * Tiers for exponential backoff republishing of unacknowledged messages.
 */
enum class RepublishTier {
    TIER1_INITIAL,   // 0 - 2h (default 15m)
    TIER2_EXTENDED,  // 2h - 12h (default 1h)
    TIER3_LONG_TERM, // 12h - 48h (default 1.5h / 90m, calibrated to prevent BEP 44 ~2h node eviction)
    EXPIRED          // >= 48h (TTL exceeded)
}

/**
 * Configuration and evaluation policy for unacknowledged message republishing in DHT.
 *
 * Implements Exponential Backoff and TTL limit per architecture requirements:
 * - 0 - 2h: 15 minutes (default)
 * - 2 - 12h: 1 hour (default)
 * - 12 - 48h: 1.5 hours / 90 minutes (default, calibrated to prevent BEP 44 ~2h node TTL eviction)
 * - >= 48h: TTL expired -> EXPIRED_OFFLINE, stop radio wakeups.
 * @property tier1IntervalMs Republish interval in milliseconds during [RepublishTier.TIER1_INITIAL].
 * @property tier1ThresholdMs Age threshold in milliseconds separating Tier 1 and Tier 2.
 * @property tier2IntervalMs Republish interval in milliseconds during [RepublishTier.TIER2_EXTENDED].
 * @property tier2ThresholdMs Age threshold in milliseconds separating Tier 2 and Tier 3.
 * @property tier3IntervalMs Republish interval in milliseconds during [RepublishTier.TIER3_LONG_TERM].
 * @property maxTtlMs Maximum message retention TTL in milliseconds before expiration.
 */
data class RepublishPolicy(
    val tier1IntervalMs: Long = DefaultRepublishConfig.TIER1_INTERVAL,
    val tier1ThresholdMs: Long = DefaultRepublishConfig.TIER1_THRESHOLD,
    val tier2IntervalMs: Long = DefaultRepublishConfig.TIER2_INTERVAL,
    val tier2ThresholdMs: Long = DefaultRepublishConfig.TIER2_THRESHOLD,
    val tier3IntervalMs: Long = DefaultRepublishConfig.TIER3_INTERVAL,
    val maxTtlMs: Long = DefaultRepublishConfig.MAX_TTL
) {
    /**
     * Returns true if message age exceeds or equals the maximum TTL.
     */
    fun isExpired(ageMs: Long): Boolean = ageMs >= maxTtlMs

    /**
     * Maps message age to its corresponding backoff tier.
     */
    fun getTier(ageMs: Long): RepublishTier = when {
        ageMs >= maxTtlMs -> RepublishTier.EXPIRED
        ageMs < tier1ThresholdMs -> RepublishTier.TIER1_INITIAL
        ageMs < tier2ThresholdMs -> RepublishTier.TIER2_EXTENDED
        else -> RepublishTier.TIER3_LONG_TERM
    }

    /**
     * Returns the republish interval in milliseconds for a specific tier.
     * Returns -1 if the tier is EXPIRED.
     */
    fun getIntervalForTier(tier: RepublishTier): Long = when (tier) {
        RepublishTier.TIER1_INITIAL -> tier1IntervalMs
        RepublishTier.TIER2_EXTENDED -> tier2IntervalMs
        RepublishTier.TIER3_LONG_TERM -> tier3IntervalMs
        RepublishTier.EXPIRED -> -1L
    }

    /**
     * Returns the republish interval in milliseconds for a given message age.
     * Returns -1 if expired.
     */
    fun getIntervalForAge(ageMs: Long): Long = getIntervalForTier(getTier(ageMs))
}

/**
 * Decision representing how WorkManager should be scheduled based on active unacknowledged messages.
 *
 * @property shouldSchedule `true` if periodic republish work should remain scheduled.
 * @property intervalMinutes Computed WorkManager repeat interval in minutes (minimum 15).
 * @property tier Highest-priority active [RepublishTier], or `null` when no tasks remain.
 * @property activeTaskCount Number of active unexpired republish tasks.
 * @property expiredTaskIds Message IDs that exceeded [RepublishPolicy.maxTtlMs] during evaluation.
 */
data class WorkScheduleDecision(
    val shouldSchedule: Boolean,
    val intervalMinutes: Long,
    val tier: RepublishTier?,
    val activeTaskCount: Int,
    val expiredTaskIds: List<Long>
)
