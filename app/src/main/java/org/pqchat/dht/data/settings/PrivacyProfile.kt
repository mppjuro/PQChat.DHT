package org.pqchat.dht.data.settings

import kotlin.math.roundToLong
import org.pqchat.dht.network.tor.TorState

private const val PROFILE_DEFAULT_POISSON_LAMBDA_PER_SEC = 1.0 / 480.0
private const val PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS = 60_000L

/**
 * High-level communication privacy presets exposed in settings and diagnostics.
 *
 * Parameters are calibrated from `docs/threat_model.md` (§5.8–5.9) and Tier 5
 * Android delivery measurements. Selecting a profile atomically updates Strict
 * Poisson shaping, polling cadence, direct-stream policy, and polling intervals.
 *
 * @property displayName Short human-readable label displayed in profile chips and cards.
 * @property summary One-line summary of the latency/privacy trade-off.
 * @property strictPoissonEnabled Whether outbound DHT writes wait for memoryless Poisson ticks.
 * @property poissonLambdaPerSec Default Poisson arrival rate in events per second.
 * @property constantRatePollingEnabled Whether polling cadence stays decoupled from open chats.
 * @property constantRateIntervalMs Base polling interval in milliseconds when constant-rate mode is active.
 * @property directStreamAllowed Whether `/pqchat/direct/1.0.0` peer streams are permitted (still Tor-gated by default).
 * @property intervalForegroundMs Foreground-chat polling interval in milliseconds.
 * @property intervalAppActiveMs Active-app polling interval in milliseconds.
 * @property intervalBackgroundIdleMs Background-idle polling interval in milliseconds.
 * @property intervalDozeSleepMs Doze-sleep polling interval in milliseconds.
 */
enum class PrivacyProfile(
    val displayName: String,
    val summary: String,
    val strictPoissonEnabled: Boolean,
    val poissonLambdaPerSec: Double,
    val constantRatePollingEnabled: Boolean,
    val constantRateIntervalMs: Long,
    val directStreamAllowed: Boolean,
    val intervalForegroundMs: Long,
    val intervalAppActiveMs: Long,
    val intervalBackgroundIdleMs: Long,
    val intervalDozeSleepMs: Long
) {
    /** Low-latency preset with immediate sends and faster adaptive focus polling. */
    FAST(
        displayName = "Fast",
        summary = "Low latency; immediate writes and faster adaptive polling (5s chat).",
        strictPoissonEnabled = false,
        poissonLambdaPerSec = PROFILE_DEFAULT_POISSON_LAMBDA_PER_SEC,
        constantRatePollingEnabled = false,
        constantRateIntervalMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        directStreamAllowed = true,
        intervalForegroundMs = 5_000L,
        intervalAppActiveMs = 30_000L,
        intervalBackgroundIdleMs = 180_000L,
        intervalDozeSleepMs = DefaultIntervals.DOZE_SLEEP
    ),

    /** Default balanced preset preserving adaptive polling and background cover traffic. */
    BALANCED(
        displayName = "Balanced",
        summary = "Adaptive polling with background cover traffic; Tor-gated direct streams.",
        strictPoissonEnabled = false,
        poissonLambdaPerSec = PROFILE_DEFAULT_POISSON_LAMBDA_PER_SEC,
        constantRatePollingEnabled = false,
        constantRateIntervalMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        directStreamAllowed = true,
        intervalForegroundMs = DefaultIntervals.FOREGROUND_CHAT,
        intervalAppActiveMs = DefaultIntervals.APP_ACTIVE,
        intervalBackgroundIdleMs = DefaultIntervals.BACKGROUND_IDLE,
        intervalDozeSleepMs = DefaultIntervals.DOZE_SLEEP
    ),

    /** High-privacy preset enforcing Strict Poisson shaping, constant-rate polling, and blocked direct streams. */
    HIGH_PRIVACY(
        displayName = "High Privacy (Stealth)",
        summary = "Strict Poisson (~8 min mean), constant-rate polling, no direct peer streams.",
        strictPoissonEnabled = true,
        poissonLambdaPerSec = PROFILE_DEFAULT_POISSON_LAMBDA_PER_SEC,
        constantRatePollingEnabled = true,
        constantRateIntervalMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        directStreamAllowed = false,
        intervalForegroundMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        intervalAppActiveMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        intervalBackgroundIdleMs = PROFILE_CONSTANT_RATE_POLLING_INTERVAL_MS,
        intervalDozeSleepMs = DefaultIntervals.DOZE_SLEEP
    );

    /**
     * Returns `true` when the live individual toggle states still match this preset exactly.
     *
     * @param strictPoisson Active Strict Poisson traffic shaping flag.
     * @param constantRatePolling Active constant-rate polling flag.
     * @param directStreamEnabled Active libp2p direct-stream permission flag.
     * @param foregroundIntervalMs Configured foreground-chat polling interval in milliseconds.
     */
    fun matchesSettings(
        strictPoisson: Boolean,
        constantRatePolling: Boolean,
        directStreamEnabled: Boolean,
        foregroundIntervalMs: Long = intervalForegroundMs
    ): Boolean = strictPoissonEnabled == strictPoisson &&
        constantRatePollingEnabled == constantRatePolling &&
        directStreamAllowed == directStreamEnabled &&
        intervalForegroundMs == foregroundIntervalMs

    /** Default profile constants and safe parsing helpers. */
    companion object {
        /** Default Poisson event rate (`1/480 s^-1`, mean 8 minutes / 7.5 writes per hour). */
        const val DEFAULT_POISSON_LAMBDA_PER_SEC = 1.0 / 480.0

        /** Minimum permitted Poisson event rate (`1/3600 s^-1`, 1 write per hour). */
        const val MIN_POISSON_LAMBDA_PER_SEC = 1.0 / 3600.0

        /** Maximum permitted Poisson event rate (`1/5 s^-1`, used by test/debug harnesses). */
        const val MAX_POISSON_LAMBDA_PER_SEC = 1.0 / 5.0

        /** Constant-rate polling cadence used in [HIGH_PRIVACY] mode while awake (`60 s`). */
        const val CONSTANT_RATE_POLLING_INTERVAL_MS = 60_000L

        /**
         * Parses a persisted [PrivacyProfile] enum name, defaulting to [BALANCED].
         *
         * @param raw Persisted enum name or `null`.
         */
        fun fromNameOrDefault(raw: String?): PrivacyProfile = entries.firstOrNull { it.name == raw } ?: BALANCED

        /**
         * Clamps a Poisson rate [lambda] into `[MIN_POISSON_LAMBDA_PER_SEC, MAX_POISSON_LAMBDA_PER_SEC]`.
         *
         * @param lambda Candidate rate in events per second.
         */
        fun clampLambda(lambda: Double): Double = if (!lambda.isFinite() || lambda <= 0.0) {
            DEFAULT_POISSON_LAMBDA_PER_SEC
        } else {
            lambda.coerceIn(MIN_POISSON_LAMBDA_PER_SEC, MAX_POISSON_LAMBDA_PER_SEC)
        }
    }
}

/**
 * Snapshot of active transport, traffic-shaping, coding, and signing protections plus explicit
 * limitations rendered in the `Privacy Posture` card.
 *
 * @property profile Selected [PrivacyProfile] preset.
 * @property isCustomOverride `true` when individual toggles diverge from [profile].
 * @property torEnabled `true` when embedded Tor routing is turned on by the user.
 * @property torStateLabel Human-readable status label for Tor connectivity.
 * @property torFailClosedActive `true` when clearnet fallback is strictly blocked.
 * @property strictPoissonEnabled `true` when all outbound writes wait for Poisson ticks.
 * @property poissonLambdaPerSec Active Poisson rate parameter lambda (events per second).
 * @property meanSendIntervalSeconds Expected mean gap between Poisson ticks in seconds.
 * @property nextScheduledSendEtaSeconds Seconds until the next scheduled Poisson tick, or `null` if unavailable.
 * @property outboundQueueDepth Number of frames currently waiting in the outbound Poisson queue.
 * @property constantRatePollingEnabled `true` when polling cadence is decoupled from chat focus.
 * @property activePollingIntervalSeconds Base polling interval in seconds for the current state.
 * @property attachmentCoding Active whole-record Reed-Solomon redundancy preset.
 * @property directStreamStatus Summary of `/pqchat/direct/1.0.0` peer-stream policy.
 * @property sqiSignDirectTextEnabled `true` when experimental SQIsign signatures are enabled for direct text.
 * @property downgradeBlockedOnFailure Always `true`: Tor or network failures never silently weaken active protections.
 * @property limitations Honest list of observable metadata or latency trade-offs for the current state.
 */
data class PrivacyPosture(
    val profile: PrivacyProfile,
    val isCustomOverride: Boolean,
    val torEnabled: Boolean,
    val torStateLabel: String,
    val torFailClosedActive: Boolean,
    val strictPoissonEnabled: Boolean,
    val poissonLambdaPerSec: Double,
    val meanSendIntervalSeconds: Long,
    val nextScheduledSendEtaSeconds: Long?,
    val outboundQueueDepth: Int,
    val constantRatePollingEnabled: Boolean,
    val activePollingIntervalSeconds: Long,
    val attachmentCoding: AttachmentCoding,
    val directStreamStatus: String,
    val sqiSignDirectTextEnabled: Boolean,
    val downgradeBlockedOnFailure: Boolean = true,
    val limitations: List<String>
) {
    /** Factory computing a consistent [PrivacyPosture] snapshot from live runtime inputs. */
    companion object {
        /**
         * Evaluates the current runtime security posture and its explicit limitations.
         *
         * @param profile Selected [PrivacyProfile].
         * @param torEnabled Whether embedded Tor routing is enabled.
         * @param torState Current [TorState] reported by `EmbeddedTorManager`.
         * @param strictPoissonEnabled Whether Strict Poisson shaping is enabled.
         * @param poissonLambdaPerSec Active Poisson arrival rate in events per second.
         * @param nextScheduledTickAtMs Epoch millis of the next scheduled Poisson tick (`0` if unset).
         * @param nowMs Current epoch millis used to compute [nextScheduledSendEtaSeconds].
         * @param outboundQueueDepth Current depth of `OutboundPoissonQueue`.
         * @param constantRatePollingEnabled Whether constant-rate polling is enabled.
         * @param activePollingIntervalMs Active base polling interval in milliseconds.
         * @param attachmentCoding Active Reed-Solomon [AttachmentCoding] preset.
         * @param directStreamEnabled Whether `/pqchat/direct/1.0.0` is enabled by user policy.
         * @param allowClearnetDirectStream Whether direct TCP streams are allowed without Tor.
         * @param sqiSignDirectTextEnabled Whether experimental SQIsign signing is enabled for direct text.
         * @param foregroundIntervalMs Configured foreground-chat polling interval in milliseconds.
         */
        @Suppress("LongParameterList")
        fun evaluate(
            profile: PrivacyProfile,
            torEnabled: Boolean,
            torState: TorState,
            strictPoissonEnabled: Boolean,
            poissonLambdaPerSec: Double,
            nextScheduledTickAtMs: Long,
            nowMs: Long,
            outboundQueueDepth: Int,
            constantRatePollingEnabled: Boolean,
            activePollingIntervalMs: Long,
            attachmentCoding: AttachmentCoding,
            directStreamEnabled: Boolean,
            allowClearnetDirectStream: Boolean,
            sqiSignDirectTextEnabled: Boolean,
            foregroundIntervalMs: Long = profile.intervalForegroundMs
        ): PrivacyPosture {
            val safeLambda = PrivacyProfile.clampLambda(poissonLambdaPerSec)
            val meanIntervalSec = (1.0 / safeLambda).roundToLong().coerceAtLeast(1L)
            val etaSeconds = if (nextScheduledTickAtMs > 0L) {
                ((nextScheduledTickAtMs - nowMs).coerceAtLeast(0L) + 999L) / 1000L
            } else {
                null
            }
            val torStateLabel = when {
                !torEnabled -> "Disabled (clearnet UDP/TCP)"
                torState is TorState.Connected -> "Connected (fail-closed)"
                torState is TorState.Bootstrapping -> "Bootstrapping ${torState.progress}% (fail-closed wait)"
                torState is TorState.Error -> "Error (fail-closed, no fallback)"
                torState is TorState.Starting -> "Starting (fail-closed, no fallback)"
                else -> "Disconnected (fail-closed, no fallback)"
            }
            val directStreamStatus = when {
                !directStreamEnabled -> "Blocked"
                torEnabled -> "Tor-only"
                allowClearnetDirectStream -> "Clearnet allowed"
                else -> "Blocked (Tor inactive)"
            }
            val limitations = buildList {
                if (!torEnabled) {
                    add("Tor is disabled: DHT peers and network observers can see your IP address.")
                } else if (torState !is TorState.Connected) {
                    add("Tor is not connected yet: fail-closed mode blocks direct clearnet fallback.")
                }
                if (!strictPoissonEnabled) {
                    add("Immediate DHT writes expose send timing and burst activity.")
                } else {
                    val meanMinutes = (meanIntervalSec + 30L) / 60L
                    add(
                        "Strict Poisson delays each queued frame by ~$meanMinutes min on average " +
                            "(longer with RS shards or groups); Android Doze defers screen-off ticks."
                    )
                    if (attachmentCoding != AttachmentCoding.OFF) {
                        add(
                            "Reed-Solomon ${attachmentCoding.label} emits ${attachmentCoding.totalShards}x " +
                                "frames per message through the Poisson queue."
                        )
                    }
                }
                if (!constantRatePollingEnabled) {
                    add("Adaptive polling accelerates when opening a chat (focus-correlated cadence).")
                }
                if (sqiSignDirectTextEnabled) {
                    add("SQIsign Level III is an experimental NIST Round 3 candidate.")
                }
            }
            return PrivacyPosture(
                profile = profile,
                isCustomOverride = !profile.matchesSettings(
                    strictPoisson = strictPoissonEnabled,
                    constantRatePolling = constantRatePollingEnabled,
                    directStreamEnabled = directStreamEnabled,
                    foregroundIntervalMs = foregroundIntervalMs
                ),
                torEnabled = torEnabled,
                torStateLabel = torStateLabel,
                torFailClosedActive = torEnabled,
                strictPoissonEnabled = strictPoissonEnabled,
                poissonLambdaPerSec = safeLambda,
                meanSendIntervalSeconds = meanIntervalSec,
                nextScheduledSendEtaSeconds = etaSeconds,
                outboundQueueDepth = outboundQueueDepth.coerceAtLeast(0),
                constantRatePollingEnabled = constantRatePollingEnabled,
                activePollingIntervalSeconds = (activePollingIntervalMs.coerceAtLeast(0L) + 999L) / 1000L,
                attachmentCoding = attachmentCoding,
                directStreamStatus = directStreamStatus,
                sqiSignDirectTextEnabled = sqiSignDirectTextEnabled,
                downgradeBlockedOnFailure = true,
                limitations = limitations
            )
        }
    }
}
