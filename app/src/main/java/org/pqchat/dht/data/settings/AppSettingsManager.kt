package org.pqchat.dht.data.settings

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.network.tor.TorBridgeMode
import org.pqchat.dht.network.tor.TorBridgeSettings
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.network.transport.TransportPathPreference
import org.pqchat.dht.network.transport.TransportPriorityPolicy
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** UI color theme preference for the application. */
enum class ThemeMode {
    /** Follows the Android system dark/light theme setting. */
    SYSTEM,
    /** Forces the dark color theme. */
    DARK,
    /** Forces the light color theme. */
    LIGHT
}

/** Result of evaluating a user-entered lock screen PIN against stored PIN hashes. */
enum class PinAuthResult {
    /** Input matches the primary app unlock PIN. */
    NORMAL_UNLOCK,
    /** Input matches the duress PIN and must trigger emergency key wipe and decoy mode. */
    DURESS_TRIGGERED,
    /** Input is empty or does not match any configured PIN. */
    INVALID,
    /** Neither a normal unlock PIN nor a duress PIN is currently configured. */
    NO_PIN_SET
}

/** Selectable polling or republish interval preset displayed in settings UI. */
data class SyncIntervalOption(
    /** Human-readable duration label. */
    val label: String,
    /** Duration in milliseconds. */
    val millis: Long
)

/** Available DHT polling interval presets shown in settings. */
val SYNC_INTERVAL_OPTIONS = listOf(
    SyncIntervalOption("5 seconds", 5_000L),
    SyncIntervalOption("10 seconds", 10_000L),
    SyncIntervalOption("20 seconds", 20_000L),
    SyncIntervalOption("30 seconds", 30_000L),
    SyncIntervalOption("1 minute", 60_000L),
    SyncIntervalOption("2 minutes", 120_000L),
    SyncIntervalOption("3 minutes", 180_000L),
    SyncIntervalOption("5 minutes", 300_000L),
    SyncIntervalOption("10 minutes", 600_000L),
    SyncIntervalOption("15 minutes", 900_000L),
    SyncIntervalOption("30 minutes", 1_800_000L),
    SyncIntervalOption("1 hour", 3_600_000L),
    SyncIntervalOption("2 hours", 7_200_000L)
)

/** Default adaptive DHT polling intervals (in milliseconds) across the 4 lifecycle states. */
object DefaultIntervals {
    /** Polling interval while viewing an active conversation (`10s`). */
    const val FOREGROUND_CHAT = 10_000L // 10 seconds
    /** Polling interval while the app is open on non-chat screens (`1m`). */
    const val APP_ACTIVE = 60_000L       // 1 minute
    /** Polling interval while backgrounded with screen on or interactive (`5m`). */
    const val BACKGROUND_IDLE = 300_000L // 5 minutes
    /** Polling interval during deep sleep / Doze mode (`15m`). */
    const val DOZE_SLEEP = 900_000L      // 15 minutes
}

/** Default tiered DHT republishing intervals and maximum record TTL (in milliseconds). */
object DefaultRepublishConfig {
    /** Tier 1 republish cadence for freshly sent records (`15m`). */
    const val TIER1_INTERVAL = 15 * 60 * 1000L       // 15 minutes (up to 2h)
    /** Age threshold transitioning from Tier 1 to Tier 2 (`2h`). */
    const val TIER1_THRESHOLD = 2 * 60 * 60 * 1000L   // 2 hours
    /** Tier 2 republish cadence for medium-age records (`1h`). */
    const val TIER2_INTERVAL = 60 * 60 * 1000L       // 1 hour (up to 12h)
    /** Age threshold transitioning from Tier 2 to Tier 3 (`12h`). */
    const val TIER2_THRESHOLD = 12 * 60 * 60 * 1000L  // 12 hours
    /** Tier 3 republish cadence calibrated to the ~2h BEP-44 record lifetime (`90m`). */
    const val TIER3_INTERVAL = 90 * 60 * 1000L       // 1.5 hours / 90 minutes (calibrated for native BEP 44 ~2h TTL)
    /** Maximum lifetime for republishing an unacknowledged DHT record (`48h`). */
    const val MAX_TTL = 48 * 60 * 60 * 1000L         // 48 hours (maximum TTL)
}

/** Default and bounded PNG8 image compression parameters. */
object DefaultImageCompression {
    /** Default maximum image dimension in pixels (`400`). */
    const val DEFAULT_MAX_EDGE = 400
    /** Default indexed PNG8 palette size (`16` colors). */
    const val DEFAULT_COLOR_COUNT = 16
    /** Minimum allowed PNG8 palette size (`2` colors). */
    const val MIN_COLORS = 2
    /** Maximum allowed PNG8 palette size (`256` colors). */
    const val MAX_COLORS = 256
    /** Minimum maximum-edge value in pixels. */
    const val MIN_MAX_EDGE = 200
    /** Maximum maximum-edge value in pixels. */
    const val MAX_MAX_EDGE = 1000
    /** Available longest-edge settings in pixels. */
    val EDGE_OPTIONS = listOf(200, 400, 600, 800, 1000)
    /** Quick choices for the indexed PNG8 palette. */
    val PALETTE_PRESETS = listOf(2, 16, 32, 64, 128)

    internal fun nearestEdge(pixels: Int): Int = EDGE_OPTIONS.minBy { kotlin.math.abs(pixels.toLong() - it) }
}

/** Selectable interval options for Tier 1 DHT republishing. */
val REPUBLISH_TIER1_OPTIONS = listOf(
    SyncIntervalOption("5 minutes", 5 * 60 * 1000L),
    SyncIntervalOption("10 minutes", 10 * 60 * 1000L),
    SyncIntervalOption("15 minutes", 15 * 60 * 1000L),
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L)
)

/** Selectable interval options for Tier 2 DHT republishing. */
val REPUBLISH_TIER2_OPTIONS = listOf(
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L),
    SyncIntervalOption("2 hours", 2 * 60 * 60 * 1000L),
    SyncIntervalOption("3 hours", 3 * 60 * 60 * 1000L),
    SyncIntervalOption("4 hours", 4 * 60 * 60 * 1000L)
)

/** Selectable interval options for Tier 3 DHT republishing. */
val REPUBLISH_TIER3_OPTIONS = listOf(
    SyncIntervalOption("1 hour", 60 * 60 * 1000L),
    SyncIntervalOption("1.5 hours", 90 * 60 * 1000L),
    SyncIntervalOption("2 hours", 2 * 60 * 60 * 1000L),
    SyncIntervalOption("3 hours", 3 * 60 * 60 * 1000L),
    SyncIntervalOption("4 hours", 4 * 60 * 60 * 1000L),
    SyncIntervalOption("6 hours", 6 * 60 * 60 * 1000L)
)

/** Selectable maximum TTL options for DHT record republishing. */
val REPUBLISH_TTL_OPTIONS = listOf(
    SyncIntervalOption("12 hours", 12 * 60 * 60 * 1000L),
    SyncIntervalOption("24 hours", 24 * 60 * 60 * 1000L),
    SyncIntervalOption("36 hours", 36 * 60 * 60 * 1000L),
    SyncIntervalOption("48 hours", 48 * 60 * 60 * 1000L),
    SyncIntervalOption("72 hours", 72 * 60 * 60 * 1000L)
)

/** Selectable interval options for optional active DHT retention probes. */
val RESEARCH_PROBE_INTERVAL_OPTIONS = listOf(
    SyncIntervalOption("5 minutes", 5 * 60 * 1000L),
    SyncIntervalOption("10 minutes", 10 * 60 * 1000L),
    SyncIntervalOption("15 minutes (recommended)", 15 * 60 * 1000L),
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L)
)

/**
 * Central `SharedPreferences`-backed repository exposing reactive `StateFlow` settings for UI,
 * polling, republishing, Tor/transport policies, PIN/duress authentication, Dead Man's Switch,
 * and Master Identity Seed lifecycle.
 */
class AppSettingsManager(
    context: Context? = null,
    sharedPreferences: SharedPreferences? = null
) {

    private val prefs: SharedPreferences? =
        sharedPreferences ?: context?.getSharedPreferences("pqchat_settings", Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(
        try {
            ThemeMode.valueOf(prefs?.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.name) ?: ThemeMode.SYSTEM.name)
        } catch (_: Exception) {
            ThemeMode.SYSTEM
        }
    )
    /** Current UI theme mode. */
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    private val _isSendOnEnterEnabled = MutableStateFlow(prefs?.getBoolean(KEY_SEND_ON_ENTER, true) ?: true)
    /** Whether pressing the software Enter key sends messages directly. */
    val isSendOnEnterEnabled: StateFlow<Boolean> = _isSendOnEnterEnabled.asStateFlow()

    private val _signDirectText = MutableStateFlow(prefs?.getBoolean(KEY_SIGN_DIRECT_TEXT, false) ?: false)
    /** Whether newly composed direct text messages request SQIsign authentication. */
    val signDirectText: StateFlow<Boolean> = _signDirectText.asStateFlow()

    /** Persists the local preference to sign eligible outgoing direct text messages with SQIsign. */
    fun setSignDirectText(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_SIGN_DIRECT_TEXT, enabled)?.apply()
        _signDirectText.value = enabled
    }

    private val _signDirectSketch = MutableStateFlow(prefs?.getBoolean(KEY_SIGN_DIRECT_SKETCH, false) ?: false)
    /** Whether newly composed direct vector sketches request SQIsign authentication. */
    val signDirectSketch: StateFlow<Boolean> = _signDirectSketch.asStateFlow()

    /** Persists the local preference to sign outgoing direct vector sketches with SQIsign. */
    fun setSignDirectSketch(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_SIGN_DIRECT_SKETCH, enabled)?.apply()
        _signDirectSketch.value = enabled
    }

    private val _intervalForegroundChat = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_FOREGROUND, DefaultIntervals.FOREGROUND_CHAT) ?: DefaultIntervals.FOREGROUND_CHAT
    )
    /** Polling interval in milliseconds when viewing an active chat screen. */
    val intervalForegroundChat: StateFlow<Long> = _intervalForegroundChat.asStateFlow()

    private val _intervalAppActive = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_APP_ACTIVE, DefaultIntervals.APP_ACTIVE) ?: DefaultIntervals.APP_ACTIVE
    )
    /** Polling interval in milliseconds when the app is active outside a chat screen. */
    val intervalAppActive: StateFlow<Long> = _intervalAppActive.asStateFlow()

    private val _intervalBackgroundIdle = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_BG_IDLE, DefaultIntervals.BACKGROUND_IDLE) ?: DefaultIntervals.BACKGROUND_IDLE
    )
    /** Polling interval in milliseconds when the app is backgrounded while interactive. */
    val intervalBackgroundIdle: StateFlow<Long> = _intervalBackgroundIdle.asStateFlow()

    private val _intervalDozeSleep = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_DOZE, DefaultIntervals.DOZE_SLEEP) ?: DefaultIntervals.DOZE_SLEEP
    )
    /** Polling interval in milliseconds during device sleep or Doze mode. */
    val intervalDozeSleep: StateFlow<Long> = _intervalDozeSleep.asStateFlow()

    private val _isForegroundServiceEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_FOREGROUND_SERVICE, false) ?: false
    )
    /** Whether the persistent foreground sync service notification is enabled. */
    val isForegroundServiceEnabled: StateFlow<Boolean> = _isForegroundServiceEnabled.asStateFlow()

    // DHT Republishing policy settings (Tier 1..3 and Max TTL)
    private val _intervalRepublishTier1 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER1, DefaultRepublishConfig.TIER1_INTERVAL) ?: DefaultRepublishConfig.TIER1_INTERVAL
    )
    /** Tier 1 DHT republish interval in milliseconds. */
    val intervalRepublishTier1: StateFlow<Long> = _intervalRepublishTier1.asStateFlow()

    private val _intervalRepublishTier2 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER2, DefaultRepublishConfig.TIER2_INTERVAL) ?: DefaultRepublishConfig.TIER2_INTERVAL
    )
    /** Tier 2 DHT republish interval in milliseconds. */
    val intervalRepublishTier2: StateFlow<Long> = _intervalRepublishTier2.asStateFlow()

    private val _intervalRepublishTier3 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER3, DefaultRepublishConfig.TIER3_INTERVAL) ?: DefaultRepublishConfig.TIER3_INTERVAL
    )
    /** Tier 3 DHT republish interval in milliseconds. */
    val intervalRepublishTier3: StateFlow<Long> = _intervalRepublishTier3.asStateFlow()

    private val _republishMaxTtl = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_MAX_TTL, DefaultRepublishConfig.MAX_TTL) ?: DefaultRepublishConfig.MAX_TTL
    )
    /** Maximum DHT record republishing lifetime in milliseconds. */
    val republishMaxTtl: StateFlow<Long> = _republishMaxTtl.asStateFlow()

    private val _imageMaxEdge = MutableStateFlow(
        DefaultImageCompression.nearestEdge(
            prefs?.getInt(KEY_IMAGE_MAX_EDGE, DefaultImageCompression.DEFAULT_MAX_EDGE)
                ?: DefaultImageCompression.DEFAULT_MAX_EDGE
        )
    )
    /** Configured maximum edge length in pixels for outgoing compressed PNG8 images. */
    val imageMaxEdge: StateFlow<Int> = _imageMaxEdge.asStateFlow()

    private val _imageColorCount = MutableStateFlow(
        (prefs?.getInt(KEY_IMAGE_COLOR_COUNT, DefaultImageCompression.DEFAULT_COLOR_COUNT)
            ?: DefaultImageCompression.DEFAULT_COLOR_COUNT)
            .coerceIn(DefaultImageCompression.MIN_COLORS, DefaultImageCompression.MAX_COLORS)
    )
    /** Configured color palette size for outgoing PNG8 quantization. */
    val imageColorCount: StateFlow<Int> = _imageColorCount.asStateFlow()

    private val _attachmentCoding = MutableStateFlow(
        AttachmentCoding.fromStoredValue(prefs?.getString(KEY_ATTACHMENT_CODING, null))
    )
    /** Reed-Solomon erasure-coding preset applied to outgoing multi-chunk attachments. */
    val attachmentCoding: StateFlow<AttachmentCoding> = _attachmentCoding.asStateFlow()

    /** Persists and publishes the selected Reed-Solomon `coding` setting for attachments. */
    fun setAttachmentCoding(coding: AttachmentCoding) {
        prefs?.edit()?.putString(KEY_ATTACHMENT_CODING, "${coding.dataShards}:${coding.totalShards}")?.apply()
        _attachmentCoding.value = coding
    }

    private val _isCrowdsourcedRepublishEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_CROWDSOURCED_REPUBLISH, true) ?: true
    )
    /** Whether blind crowdsourced DHT slot republishing for contacts is enabled. */
    val isCrowdsourcedRepublishEnabled: StateFlow<Boolean> = _isCrowdsourcedRepublishEnabled.asStateFlow()

    private val _isTorEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_TOR_ENABLED, false) ?: false
    )
    /** Whether fail-closed Tor circuit routing is enabled for DHT transport. */
    val isTorEnabled: StateFlow<Boolean> = _isTorEnabled.asStateFlow()

    private val _torBridgeSettings = MutableStateFlow(TorBridgeSettings(
        mode = TorBridgeMode.entries.firstOrNull { it.name == prefs?.getString(KEY_TOR_BRIDGE_MODE, null) }
            ?: TorBridgeMode.DIRECT,
        obfs4Bridge = prefs?.getString(KEY_TOR_OBFS4_BRIDGE, "").orEmpty()
    ))
    /** Local first-hop Tor transport configuration. */
    val torBridgeSettings: StateFlow<TorBridgeSettings> = _torBridgeSettings.asStateFlow()

    /** Persists the first-hop method used when embedded Tor routing is enabled. */
    fun setTorBridgeMode(mode: TorBridgeMode) {
        prefs?.edit()?.putString(KEY_TOR_BRIDGE_MODE, mode.name)?.apply()
        _torBridgeSettings.value = _torBridgeSettings.value.copy(mode = mode)
    }

    /** Validates and stores a BridgeDB line. Returns false if the input cannot be used. */
    fun setTorObfs4Bridge(value: String): Boolean {
        val line = TorBridgeSettings.normalizeObfs4(value) ?: return false
        prefs?.edit()?.putString(KEY_TOR_OBFS4_BRIDGE, line)?.apply()
        _torBridgeSettings.value = _torBridgeSettings.value.copy(obfs4Bridge = line)
        return true
    }

    private val _isBiometricLockEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_BIOMETRIC_LOCK, false) ?: false
    )
    /** Whether biometric prompt authentication is enabled for app unlock. */
    val isBiometricLockEnabled: StateFlow<Boolean> = _isBiometricLockEnabled.asStateFlow()

    private val _isAppLockPinSet = MutableStateFlow(
        prefs?.getString(KEY_APP_LOCK_PIN_HASH, null) != null
    )
    /** Whether a primary app lock PIN hash is currently stored. */
    val isAppLockPinSet: StateFlow<Boolean> = _isAppLockPinSet.asStateFlow()

    private val _isDuressPinSet = MutableStateFlow(
        prefs?.getString(KEY_DURESS_PIN_HASH, null) != null
    )
    /** Whether a duress wipe PIN hash is currently stored. */
    val isDuressPinSet: StateFlow<Boolean> = _isDuressPinSet.asStateFlow()

    private val _isDuressActive = MutableStateFlow(
        prefs?.getBoolean(KEY_IS_DURESS_ACTIVE, false) ?: false
    )
    /** Whether duress mode has been activated in the current session. */
    val isDuressActive: StateFlow<Boolean> = _isDuressActive.asStateFlow()

    // Master's thesis anonymous research telemetry — 4 independent consents, ALL default FALSE

    /** Synchronous listener notified whenever any of the 4 independent research consents changes. */
    fun interface ResearchConsentListener {
        /** Called synchronously after a research consent flag is persisted and updated in memory. */
        fun onResearchConsentsChanged(
            localEnabled: Boolean,
            activeProbesEnabled: Boolean,
            offlineExperimentEnabled: Boolean,
            remoteUploadEnabled: Boolean
        )
    }

    private val researchConsentListeners = java.util.concurrent.CopyOnWriteArrayList<ResearchConsentListener>()

    /** Registers a synchronous [ResearchConsentListener] for immediate consent-transition handling. */
    fun addResearchConsentListener(listener: ResearchConsentListener) {
        researchConsentListeners.addIfAbsent(listener)
    }

    /** Unregisters a previously registered [ResearchConsentListener]. */
    fun removeResearchConsentListener(listener: ResearchConsentListener) {
        researchConsentListeners.remove(listener)
    }

    private fun notifyResearchConsentListeners() {
        val local = _localResearchEnabled.value
        val probes = _activeProbesEnabled.value
        val offline = _offlineExperimentEnabled.value
        val remote = _isAnonymousStatsEnabled.value
        for (listener in researchConsentListeners) {
            listener.onResearchConsentsChanged(local, probes, offline, remote)
        }
    }

    // 1. Remote upload consent (optional receiver such as Firebase)
    private val _isAnonymousStatsEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_ANONYMOUS_STATS, false) ?: false
    )
    /** Opt-in consent for anonymous remote telemetry upload. */
    val isAnonymousStatsEnabled: StateFlow<Boolean> = _isAnonymousStatsEnabled.asStateFlow()

    // 2. Local passive measurement consent (device-only traces & local export)
    private val _localResearchEnabled = MutableStateFlow(prefs?.getBoolean(KEY_LOCAL_RESEARCH, false) ?: false)
    /** Opt-in consent for device-local passive measurement trace collection. */
    val localResearchEnabled: StateFlow<Boolean> = _localResearchEnabled.asStateFlow()

    // 3. Active DHT retention probes consent (separate from passive local measurement & upload)
    private val _activeProbesEnabled = MutableStateFlow(prefs?.getBoolean(KEY_ACTIVE_PROBES, false) ?: false)
    /** Opt-in consent for periodic active DHT retention probes. */
    val activeProbesEnabled: StateFlow<Boolean> = _activeProbesEnabled.asStateFlow()

    // 4. Closed-group offline experiment telemetry consent (full local CSVs, DHT retention, libp2p logs; zero Firebase)
    private val _offlineExperimentEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_OFFLINE_EXPERIMENT, false) ?: false
    )
    /** Opt-in consent for closed-group offline experiment CSV/log collection. */
    val offlineExperimentEnabled: StateFlow<Boolean> = _offlineExperimentEnabled.asStateFlow()

    // Bounded retention window for local raw traces (default 7 days, clamped 1h..30d)
    private val _localTraceRetentionMs = MutableStateFlow(
        prefs?.getLong(KEY_LOCAL_TRACE_RETENTION_MS, DEFAULT_LOCAL_TRACE_RETENTION_MS)
            ?: DEFAULT_LOCAL_TRACE_RETENTION_MS
    )
    /** Retention duration in milliseconds for local raw research traces (`1h..30d`). */
    val localTraceRetentionMs: StateFlow<Long> = _localTraceRetentionMs.asStateFlow()

    /** Enables or disables local passive measurement trace collection. */
    fun setLocalResearchEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_LOCAL_RESEARCH, enabled)?.apply()
        _localResearchEnabled.value = enabled
        notifyResearchConsentListeners()
    }

    /** Enables or disables periodic active DHT retention probes. */
    fun setActiveProbesEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_ACTIVE_PROBES, enabled)?.apply()
        _activeProbesEnabled.value = enabled
        notifyResearchConsentListeners()
    }

    /** Enables or disables closed-group offline experiment telemetry. */
    fun setOfflineExperimentEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_OFFLINE_EXPERIMENT, enabled)?.apply()
        _offlineExperimentEnabled.value = enabled
        notifyResearchConsentListeners()
    }

    /** Sets the local trace retention duration in milliseconds, clamped to `1h..30d`. */
    fun setLocalTraceRetentionMs(millis: Long) {
        val bounded = millis.coerceIn(MIN_LOCAL_TRACE_RETENTION_MS, MAX_LOCAL_TRACE_RETENTION_MS)
        prefs?.edit()?.putLong(KEY_LOCAL_TRACE_RETENTION_MS, bounded)?.apply()
        _localTraceRetentionMs.value = bounded
    }

    /** Revokes all research telemetry, probe, and offline experiment consents at once. */
    fun revokeAllResearchConsent() {
        setAnonymousStatsEnabled(false)
        setActiveProbesEnabled(false)
        setLocalResearchEnabled(false)
        setOfflineExperimentEnabled(false)
    }

    private val _statsProbeIntervalMs = MutableStateFlow(
        prefs?.getLong(KEY_STATS_PROBE_INTERVAL, 15 * 60 * 1000L) ?: (15 * 60 * 1000L)
    )
    /** Interval in milliseconds between active DHT retention probes. */
    val statsProbeIntervalMs: StateFlow<Long> = _statsProbeIntervalMs.asStateFlow()

    // Strict traffic shaping is opt-in.
    private val _isStrictPoissonShapingEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_STRICT_POISSON_SHAPING, false) ?: false
    )
    /** Whether strict constant-rate Poisson outbound shaping is enabled. */
    val isStrictPoissonShapingEnabled: StateFlow<Boolean> = _isStrictPoissonShapingEnabled.asStateFlow()

    private val _privacyProfile = MutableStateFlow(
        PrivacyProfile.fromNameOrDefault(prefs?.getString(KEY_PRIVACY_PROFILE, null))
    )

    /** Selected high-level communication privacy preset (`FAST`, `BALANCED`, or `HIGH_PRIVACY`). */
    val privacyProfile: StateFlow<PrivacyProfile> = _privacyProfile.asStateFlow()

    private val _isConstantRatePollingEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_CONSTANT_RATE_POLLING, false) ?: false
    )

    /** Whether inbound polling cadence stays constant instead of accelerating when a chat opens. */
    val isConstantRatePollingEnabled: StateFlow<Boolean> = _isConstantRatePollingEnabled.asStateFlow()

    private val _poissonLambdaPerSec = MutableStateFlow(
        PrivacyProfile.clampLambda(
            prefs?.getString(KEY_POISSON_LAMBDA_PER_SEC, null)?.toDoubleOrNull()
                ?: PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC
        )
    )

    /** Persisted Poisson arrival rate parameter lambda in events per second. */
    val poissonLambdaPerSec: StateFlow<Double> = _poissonLambdaPerSec.asStateFlow()

    private val _isDirectStreamEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_DIRECT_STREAM_ENABLED, true) ?: true
    )

    /** Whether `/pqchat/direct/1.0.0` peer streams are permitted (still Tor-gated by default). */
    val isDirectStreamEnabled: StateFlow<Boolean> = _isDirectStreamEnabled.asStateFlow()

    // Zero-overhead Cover-ACK Read Receipts (default TRUE; user can opt out for read-status privacy)
    private val _isReadReceiptsEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_READ_RECEIPTS_ENABLED, true) ?: true
    )
    /** Whether read-receipt flags are piggybacked onto cover-traffic acknowledgments. */
    val isReadReceiptsEnabled: StateFlow<Boolean> = _isReadReceiptsEnabled.asStateFlow()

    // Dead Man's Switch / Safety Canary configuration
    private val _isDeadManSwitchEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_DEAD_MAN_SWITCH_ENABLED, false) ?: false
    )
    /** Whether the Dead Man's Switch inactivity Safety Canary is enabled. */
    val isDeadManSwitchEnabled: StateFlow<Boolean> = _isDeadManSwitchEnabled.asStateFlow()

    private val _deadManSwitchTimeoutHours = MutableStateFlow(
        prefs?.getInt(KEY_DEAD_MAN_TIMEOUT_HOURS, 24) ?: 24
    )
    /** Inactivity timeout in hours before the Dead Man's Switch triggers (`1..720`). */
    val deadManSwitchTimeoutHours: StateFlow<Int> = _deadManSwitchTimeoutHours.asStateFlow()

    private val _deadManTrustedContactIds = MutableStateFlow<Set<String>>(
        prefs?.getStringSet(KEY_DEAD_MAN_TRUSTED_CONTACTS, emptySet()) ?: emptySet()
    )
    /** Set of contact IDs designated to receive Safety Canary alerts. */
    val deadManTrustedContactIds: StateFlow<Set<String>> = _deadManTrustedContactIds.asStateFlow()

    private val _deadManEmergencyNote = MutableStateFlow(
        prefs?.getString(KEY_DEAD_MAN_EMERGENCY_NOTE, "Safety canary alert: User inactivity threshold reached or emergency SOS triggered.")
            ?: "Safety canary alert: User inactivity threshold reached or emergency SOS triggered."
    )
    /** Emergency payload text sent to trusted contacts when the Safety Canary triggers. */
    val deadManEmergencyNote: StateFlow<String> = _deadManEmergencyNote.asStateFlow()

    private val _lastUserActivityTimestamp = MutableStateFlow(
        prefs?.getLong(KEY_DEAD_MAN_LAST_ACTIVITY, System.currentTimeMillis()) ?: System.currentTimeMillis()
    )
    /** Epoch millisecond timestamp of the most recent recorded user activity. */
    val lastUserActivityTimestamp: StateFlow<Long> = _lastUserActivityTimestamp.asStateFlow()

    private val _isCanaryTriggered = MutableStateFlow(
        prefs?.getBoolean(KEY_CANARY_TRIGGERED, false) ?: false
    )
    /** Whether the Safety Canary alert has already fired for the current inactivity window. */
    val isCanaryTriggered: StateFlow<Boolean> = _isCanaryTriggered.asStateFlow()

    private val _transportMode = MutableStateFlow(
        TransportMode.fromNameOrDefault(prefs?.getString(KEY_TRANSPORT_MODE, null))
    )
    /** Selected network transport routing mode (Mainline DHT, Tor, or hybrid policy). */
    val transportMode: StateFlow<TransportMode> = _transportMode.asStateFlow()

    private val _transportPriorityPolicy = MutableStateFlow(loadTransportPriorityPolicy())
    /** Per-packet-class transport path preference policy. */
    val transportPriorityPolicy: StateFlow<TransportPriorityPolicy> = _transportPriorityPolicy.asStateFlow()

    private fun loadTransportPriorityPolicy(): TransportPriorityPolicy = TransportPriorityPolicy(
        handshake = TransportPathPreference.fromNameOrDefault(
            prefs?.getString(KEY_TRANSPORT_PRIORITY_HANDSHAKE, null),
            TransportPriorityPolicy.DEFAULT.handshake
        ),
        smallText = TransportPathPreference.fromNameOrDefault(
            prefs?.getString(KEY_TRANSPORT_PRIORITY_SMALL_TEXT, null),
            TransportPriorityPolicy.DEFAULT.smallText
        ),
        vectorGraphic = TransportPathPreference.fromNameOrDefault(
            prefs?.getString(KEY_TRANSPORT_PRIORITY_VECTOR_GRAPHIC, null),
            TransportPriorityPolicy.DEFAULT.vectorGraphic
        ),
        voiceNoteLpc10 = TransportPathPreference.fromNameOrDefault(
            prefs?.getString(KEY_TRANSPORT_PRIORITY_VOICE_LPC10, null),
            TransportPriorityPolicy.DEFAULT.voiceNoteLpc10
        ),
        coverAndBackground = TransportPathPreference.fromNameOrDefault(
            prefs?.getString(KEY_TRANSPORT_PRIORITY_COVER, null),
            TransportPriorityPolicy.DEFAULT.coverAndBackground
        )
    )

    @Volatile
    private var cachedMasterSeed: ByteArray? = null

    private val _masterIdentityFingerprint = MutableStateFlow(loadStoredIdentityFingerprint())
    /** Derived human-readable fingerprint of the Master Identity Seed, or `"UNINITIALIZED"`. */
    val masterIdentityFingerprint: StateFlow<String> = _masterIdentityFingerprint.asStateFlow()

    private fun loadStoredIdentityFingerprint(): String {
        val stored = prefs?.getString(KEY_MASTER_IDENTITY_FP, null)
        if (!stored.isNullOrBlank()) return stored
        return "UNINITIALIZED"
    }

    /**
     * Retrieves the device's 32-byte Master Identity Seed encrypted at rest via AndroidKeyStore
     * (`MAGIC_ROW_BOUND_V2`), generating and persisting a fresh CSPRNG seed on first invocation.
     * In headless JVM unit tests without Keystore, keeps the seed strictly in memory.
     */
    @Synchronized
    fun getOrCreateMasterIdentitySeed(): ByteArray {
        cachedMasterSeed?.let { cached ->
            if (cached.size == org.pqchat.dht.crypto.ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE) {
                return cached.copyOf()
            }
        }
        val encB64 = prefs?.getString(KEY_MASTER_IDENTITY_SEED_ENC, null)
        if (!encB64.isNullOrBlank()) {
            try {
                val encBytes = java.util.Base64.getDecoder().decode(encB64)
                val seed = org.pqchat.dht.crypto.KeystoreCrypto.decrypt(
                    encrypted = encBytes,
                    table = "settings",
                    id = "identity",
                    column = "masterSeed"
                )
                if (seed != null && seed.size == org.pqchat.dht.crypto.ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE) {
                    cachedMasterSeed = seed.copyOf()
                    val fp = org.pqchat.dht.crypto.ShamirSecretSharing.deriveIdentityFingerprint(seed)
                    prefs.edit().putString(KEY_MASTER_IDENTITY_FP, fp).apply()
                    _masterIdentityFingerprint.value = fp
                    return seed
                }
                seed?.fill(0)
            } catch (_: Throwable) {
                // Key wiped or unavailable; fall through to regenerate/in-memory seed
            }
        }

        val fresh = CryptoUtils.secureRandomBytes(org.pqchat.dht.crypto.ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE)
        persistMasterIdentitySeed(fresh)
        return fresh
    }

    /**
     * Restores a 32-byte Master Identity Seed from Shamir recovery shares, persists it via
     * AndroidKeyStore, and returns the updated identity fingerprint.
     */
    @Synchronized
    fun restoreMasterIdentitySeed(seed: ByteArray): String {
        require(seed.size == org.pqchat.dht.crypto.ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE) {
            "Master identity seed must be ${org.pqchat.dht.crypto.ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE} bytes"
        }
        persistMasterIdentitySeed(seed)
        return _masterIdentityFingerprint.value
    }

    private fun persistMasterIdentitySeed(seed: ByteArray) {
        cachedMasterSeed?.fill(0)
        cachedMasterSeed = seed.copyOf()
        val fp = org.pqchat.dht.crypto.ShamirSecretSharing.deriveIdentityFingerprint(seed)
        _masterIdentityFingerprint.value = fp
        val editor = prefs?.edit() ?: return
        editor.putString(KEY_MASTER_IDENTITY_FP, fp)
        try {
            val enc = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(
                plaintext = seed,
                table = "settings",
                id = "identity",
                column = "masterSeed"
            )
            if (enc != null) {
                editor.putString(KEY_MASTER_IDENTITY_SEED_ENC, java.util.Base64.getEncoder().encodeToString(enc))
            }
        } catch (_: Throwable) {
            // Headless JVM tests without Keystore retain seed in memory only
        }
        editor.apply()
    }

    /** Zeroes and clears the in-memory cached Master Identity Seed buffer. */
    @Synchronized
    fun clearCachedMasterSeed() {
        cachedMasterSeed?.fill(0)
        cachedMasterSeed = null
    }

    /**
     * Derives the device's 32-byte Ed25519 Offline Master Public Key from the onboarding
     * Master Identity Seed while immediately zeroing sensitive seed buffers.
     */
    fun getOfflineMasterPublicKey(): ByteArray {
        val seed = getOrCreateMasterIdentitySeed()
        val kp = try {
            org.pqchat.dht.protocol.KeyRevocationManager.deriveOfflineMasterKeyPair(seed)
        } finally {
            seed.fill(0)
        }
        return try {
            kp.publicKey.copyOf()
        } finally {
            kp.seed.fill(0)
        }
    }

    /**
     * Signs an arbitrary [transcript] using the onboarding Offline Master Ed25519 key pair.
     * Returns `(publicKey32B, signature64B)` and zeroes all sensitive key buffers before returning.
     */
    fun signWithOfflineMasterKey(transcript: ByteArray): Pair<ByteArray, ByteArray> {
        val seed = getOrCreateMasterIdentitySeed()
        val kp = try {
            org.pqchat.dht.protocol.KeyRevocationManager.deriveOfflineMasterKeyPair(seed)
        } finally {
            seed.fill(0)
        }
        return try {
            val sig = org.pqchat.dht.crypto.Ed25519Engine.sign(kp.seed, transcript)
            kp.publicKey.copyOf() to sig
        } finally {
            kp.seed.fill(0)
        }
    }

    /** Loads the persisted JSON array of verified offline key revocation alerts, if any. */
    fun loadVerifiedRevocationAlertsJson(): String? =
        prefs?.getString(KEY_VERIFIED_REVOCATION_ALERTS, null)

    /** Persists the JSON array of verified offline key revocation alerts. */
    fun saveVerifiedRevocationAlertsJson(json: String) {
        prefs?.edit()?.putString(KEY_VERIFIED_REVOCATION_ALERTS, json)?.apply()
    }

    /** Returns the stored hex-encoded offline master Ed25519 public key for peer `identifier`, or `null`. */
    fun getPeerOfflineMasterKeyHex(identifier: String): String? =
        prefs?.getString("$KEY_PEER_OFFLINE_MASTER_PREFIX$identifier", null)

    /** Persists the hex-encoded offline master Ed25519 public key for peer `identifier`. */
    fun setPeerOfflineMasterKeyHex(identifier: String, publicKeyHex: String) {
        prefs?.edit()?.putString("$KEY_PEER_OFFLINE_MASTER_PREFIX$identifier", publicKeyHex)?.apply()
    }

    /** Sets and persists the active UI `mode`. */
    fun setThemeMode(mode: ThemeMode) {
        prefs?.edit()?.putString(KEY_THEME_MODE, mode.name)?.apply()
        _themeMode.value = mode
    }

    /** Enables or disables sending messages on Enter key press. */
    fun setSendOnEnterEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_SEND_ON_ENTER, enabled)?.apply()
        _isSendOnEnterEnabled.value = enabled
    }

    /** Sets and persists the foreground-chat polling interval in `millis`. */
    fun setIntervalForegroundChat(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_FOREGROUND, millis)?.apply()
        _intervalForegroundChat.value = millis
    }

    /** Sets and persists the active-app polling interval in `millis`. */
    fun setIntervalAppActive(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_APP_ACTIVE, millis)?.apply()
        _intervalAppActive.value = millis
    }

    /** Sets and persists the background-idle polling interval in `millis`. */
    fun setIntervalBackgroundIdle(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_BG_IDLE, millis)?.apply()
        _intervalBackgroundIdle.value = millis
    }

    /** Sets and persists the Doze-sleep polling interval in `millis`. */
    fun setIntervalDozeSleep(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_DOZE, millis)?.apply()
        _intervalDozeSleep.value = millis
    }

    /** Enables or disables the persistent foreground synchronization service. */
    fun setForegroundServiceEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_FOREGROUND_SERVICE, enabled)?.apply()
        _isForegroundServiceEnabled.value = enabled
    }

    /** Sets and persists the Tier 1 DHT republish interval in `millis`. */
    fun setIntervalRepublishTier1(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER1, millis)?.apply()
        _intervalRepublishTier1.value = millis
    }

    /** Sets and persists the Tier 2 DHT republish interval in `millis`. */
    fun setIntervalRepublishTier2(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER2, millis)?.apply()
        _intervalRepublishTier2.value = millis
    }

    /** Sets and persists the Tier 3 DHT republish interval in `millis`. */
    fun setIntervalRepublishTier3(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER3, millis)?.apply()
        _intervalRepublishTier3.value = millis
    }

    /** Sets and persists the maximum DHT record republishing TTL in `millis`. */
    fun setRepublishMaxTtl(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_MAX_TTL, millis)?.apply()
        _republishMaxTtl.value = millis
    }

    /** Sets the maximum image edge dimension to the closest supported setting. */
    fun setImageMaxEdge(maxEdge: Int) {
        val clamped = DefaultImageCompression.nearestEdge(maxEdge)
        prefs?.edit()?.putInt(KEY_IMAGE_MAX_EDGE, clamped)?.apply()
        _imageMaxEdge.value = clamped
    }

    /** Sets the PNG8 color palette size, clamped to `MIN_COLORS..MAX_COLORS`. */
    fun setImageColorCount(count: Int) {
        val clamped = count.coerceIn(DefaultImageCompression.MIN_COLORS, DefaultImageCompression.MAX_COLORS)
        prefs?.edit()?.putInt(KEY_IMAGE_COLOR_COUNT, clamped)?.apply()
        _imageColorCount.value = clamped
    }

    /** Enables or disables blind crowdsourced DHT slot republishing. */
    fun setCrowdsourcedRepublishEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_CROWDSOURCED_REPUBLISH, enabled)?.apply()
        _isCrowdsourcedRepublishEnabled.value = enabled
    }

    /** Enables or disables Tor routing for all DHT traffic. */
    fun setTorEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_TOR_ENABLED, enabled)?.apply()
        _isTorEnabled.value = enabled
    }

    /** Enables or disables biometric app-lock authentication. */
    fun setBiometricLockEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_BIOMETRIC_LOCK, enabled)?.apply()
        _isBiometricLockEnabled.value = enabled
    }

    /**
     * Derives a 256-bit PIN hash using PBKDF2WithHmacSHA256 (120,000 iterations).
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        val chars = pin.toCharArray()
        val spec = PBEKeySpec(chars, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_LENGTH_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            chars.fill('\u0000')
            spec.clearPassword()
        }
    }

    /**
     * Legacy single-round SHA-256 hash retained solely for transparent migration of older PINs.
     */
    private fun legacyHashPinSha256(pin: String, salt: ByteArray): ByteArray {
        val pinBytes = pin.toByteArray(Charsets.UTF_8)
        return try {
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            digest.update(salt)
            digest.digest(pinBytes)
        } finally {
            pinBytes.fill(0)
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val result = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val i = b.toInt() and 0xFF
            result.append(hexChars[i ushr 4])
            result.append(hexChars[i and 0x0F])
        }
        return result.toString()
    }

    private fun hexToBytes(hex: String): ByteArray {
        if (hex.length % 2 != 0) return ByteArray(0)
        val len = hex.length
        val data = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            val hi = Character.digit(hex[i], 16)
            val lo = Character.digit(hex[i + 1], 16)
            if (hi < 0 || lo < 0) {
                data.fill(0)
                return ByteArray(0)
            }
            data[i / 2] = ((hi shl 4) + lo).toByte()
            i += 2
        }
        return data
    }

    /**
     * Sets or clears the primary app unlock PIN, storing a salted PBKDF2-HMAC-SHA256 hash
     * and zeroing transient PIN/salt buffers.
     */
    fun setAppLockPin(pin: String?) {
        val editor = prefs?.edit()
        if (pin.isNullOrBlank()) {
            editor?.remove(KEY_APP_LOCK_PIN_HASH)
            editor?.remove(KEY_APP_LOCK_PIN_SALT)
            editor?.apply()
            _isAppLockPinSet.value = false
        } else {
            val salt = CryptoUtils.secureRandomBytes(16)
            var hash: ByteArray? = null
            try {
                hash = hashPin(pin.trim(), salt)
                editor?.putString(KEY_APP_LOCK_PIN_SALT, bytesToHex(salt))
                editor?.putString(KEY_APP_LOCK_PIN_HASH, bytesToHex(hash))
                editor?.apply()
                _isAppLockPinSet.value = true
            } finally {
                salt.fill(0)
                hash?.fill(0)
            }
        }
    }

    /**
     * Sets or clears the duress wipe PIN, storing a salted PBKDF2-HMAC-SHA256 hash
     * and zeroing transient PIN/salt buffers.
     */
    fun setDuressPin(pin: String?) {
        val editor = prefs?.edit()
        if (pin.isNullOrBlank()) {
            editor?.remove(KEY_DURESS_PIN_HASH)
            editor?.remove(KEY_DURESS_PIN_SALT)
            editor?.apply()
            _isDuressPinSet.value = false
        } else {
            val salt = CryptoUtils.secureRandomBytes(16)
            var hash: ByteArray? = null
            try {
                hash = hashPin(pin.trim(), salt)
                editor?.putString(KEY_DURESS_PIN_SALT, bytesToHex(salt))
                editor?.putString(KEY_DURESS_PIN_HASH, bytesToHex(hash))
                editor?.apply()
                _isDuressPinSet.value = true
            } finally {
                salt.fill(0)
                hash?.fill(0)
            }
        }
    }

    /**
     * Activates or clears duress mode. When `active` is `true`, overwrites stored PIN hashes/salts
     * with CSPRNG noise, removes duress/identity flags, and clears cached master identity state.
     */
    fun setDuressActive(active: Boolean) {
        if (active) {
            // Overwrite PIN hashes and salts with indistinguishable CSPRNG noise and remove explicit duress/canary flags
            prefs?.edit()
                ?.putString(KEY_APP_LOCK_PIN_HASH, bytesToHex(CryptoUtils.secureRandomBytes(32)))
                ?.putString(KEY_APP_LOCK_PIN_SALT, bytesToHex(CryptoUtils.secureRandomBytes(16)))
                ?.putString(KEY_DURESS_PIN_HASH, bytesToHex(CryptoUtils.secureRandomBytes(32)))
                ?.putString(KEY_DURESS_PIN_SALT, bytesToHex(CryptoUtils.secureRandomBytes(16)))
                ?.remove(KEY_IS_DURESS_ACTIVE)
                ?.remove(KEY_CANARY_TRIGGERED)
                ?.remove(KEY_MASTER_IDENTITY_SEED_ENC)
                ?.remove(KEY_MASTER_IDENTITY_FP)
                ?.remove(KEY_VERIFIED_REVOCATION_ALERTS)
                ?.apply()
            clearCachedMasterSeed()
            _masterIdentityFingerprint.value = "UNINITIALIZED"
            _isDuressActive.value = true
        } else {
            prefs?.edit()?.remove(KEY_IS_DURESS_ACTIVE)?.apply()
            _isDuressActive.value = false
        }
    }

    /** Clears the in-memory duress-active flag (`setDuressActive(false)`). */
    fun clearDuressActive() {
        setDuressActive(false)
    }

    /**
     * Constant-time verification of `inputPin` against the duress PIN and primary app-lock PIN,
     * transparently upgrading legacy SHA-256 PINs to PBKDF2-HMAC-SHA256 upon successful unlock.
     */
    fun verifyPin(inputPin: String): PinAuthResult {
        val cleanPin = inputPin.trim()
        if (cleanPin.isEmpty()) return PinAuthResult.INVALID

        val duressHashHex = prefs?.getString(KEY_DURESS_PIN_HASH, null)
        val duressSaltHex = prefs?.getString(KEY_DURESS_PIN_SALT, null)
        if (duressHashHex != null && duressSaltHex != null) {
            val salt = hexToBytes(duressSaltHex)
            val storedHash = hexToBytes(duressHashHex)
            var computedHash: ByteArray? = null
            var legacyHash: ByteArray? = null
            try {
                if (salt.isNotEmpty() && storedHash.isNotEmpty()) {
                    computedHash = hashPin(cleanPin, salt)
                    if (CryptoUtils.constantTimeEquals(computedHash, storedHash)) {
                        return PinAuthResult.DURESS_TRIGGERED
                    }
                    legacyHash = legacyHashPinSha256(cleanPin, salt)
                    if (CryptoUtils.constantTimeEquals(legacyHash, storedHash)) {
                        return PinAuthResult.DURESS_TRIGGERED
                    }
                }
            } finally {
                salt.fill(0)
                storedHash.fill(0)
                computedHash?.fill(0)
                legacyHash?.fill(0)
            }
        }

        val appLockHashHex = prefs?.getString(KEY_APP_LOCK_PIN_HASH, null)
        val appLockSaltHex = prefs?.getString(KEY_APP_LOCK_PIN_SALT, null)
        if (appLockHashHex != null && appLockSaltHex != null) {
            val salt = hexToBytes(appLockSaltHex)
            val storedHash = hexToBytes(appLockHashHex)
            var computedHash: ByteArray? = null
            var legacyHash: ByteArray? = null
            try {
                if (salt.isNotEmpty() && storedHash.isNotEmpty()) {
                    computedHash = hashPin(cleanPin, salt)
                    if (CryptoUtils.constantTimeEquals(computedHash, storedHash)) {
                        return PinAuthResult.NORMAL_UNLOCK
                    }
                    legacyHash = legacyHashPinSha256(cleanPin, salt)
                    if (CryptoUtils.constantTimeEquals(legacyHash, storedHash)) {
                        // Transparently migrate legacy SHA-256 PIN to 120,000-iteration PBKDF2-HMAC-SHA256
                        val newSalt = CryptoUtils.secureRandomBytes(16)
                        var newHash: ByteArray? = null
                        try {
                            newHash = hashPin(cleanPin, newSalt)
                            prefs.edit()
                                ?.putString(KEY_APP_LOCK_PIN_SALT, bytesToHex(newSalt))
                                ?.putString(KEY_APP_LOCK_PIN_HASH, bytesToHex(newHash))
                                ?.apply()
                        } finally {
                            newSalt.fill(0)
                            newHash?.fill(0)
                        }
                        return PinAuthResult.NORMAL_UNLOCK
                    }
                }
            } finally {
                salt.fill(0)
                storedHash.fill(0)
                computedHash?.fill(0)
                legacyHash?.fill(0)
            }
        }

        if (duressHashHex == null && appLockHashHex == null) {
            return PinAuthResult.NO_PIN_SET
        }

        return PinAuthResult.INVALID
    }

    /** Enables or disables anonymous remote telemetry uploads. */
    fun setAnonymousStatsEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_ANONYMOUS_STATS, enabled)?.apply()
        _isAnonymousStatsEnabled.value = enabled
        notifyResearchConsentListeners()
    }

    /** Sets and persists the active DHT retention probe interval in `millis`. */
    fun setStatsProbeIntervalMs(millis: Long) {
        prefs?.edit()?.putLong(KEY_STATS_PROBE_INTERVAL, millis)?.apply()
        _statsProbeIntervalMs.value = millis
    }

    /** Enables or disables strict constant-rate Poisson outbound traffic shaping. */
    fun setStrictPoissonShapingEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_STRICT_POISSON_SHAPING, enabled)?.apply()
        _isStrictPoissonShapingEnabled.value = enabled
    }

    /** Enables or disables constant-rate inbound polling decoupled from active chat focus. */
    fun setConstantRatePollingEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_CONSTANT_RATE_POLLING, enabled)?.apply()
        _isConstantRatePollingEnabled.value = enabled
    }

    /** Sets and persists the Poisson arrival rate parameter lambda (clamped to valid bounds). */
    fun setPoissonLambdaPerSec(lambda: Double) {
        val clamped = PrivacyProfile.clampLambda(lambda)
        prefs?.edit()?.putString(KEY_POISSON_LAMBDA_PER_SEC, clamped.toString())?.apply()
        _poissonLambdaPerSec.value = clamped
    }

    /** Enables or disables `/pqchat/direct/1.0.0` peer streams (still Tor-gated by default). */
    fun setDirectStreamEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_DIRECT_STREAM_ENABLED, enabled)?.apply()
        _isDirectStreamEnabled.value = enabled
    }

    /**
     * Atomically applies all parameters of [profile] and persists them to preferences.
     *
     * @param profile Target [PrivacyProfile] preset to activate.
     */
    fun applyPrivacyProfile(profile: PrivacyProfile) {
        prefs?.edit()
            ?.putString(KEY_PRIVACY_PROFILE, profile.name)
            ?.putBoolean(KEY_STRICT_POISSON_SHAPING, profile.strictPoissonEnabled)
            ?.putString(KEY_POISSON_LAMBDA_PER_SEC, profile.poissonLambdaPerSec.toString())
            ?.putBoolean(KEY_CONSTANT_RATE_POLLING, profile.constantRatePollingEnabled)
            ?.putBoolean(KEY_DIRECT_STREAM_ENABLED, profile.directStreamAllowed)
            ?.putLong(KEY_INTERVAL_FOREGROUND, profile.intervalForegroundMs)
            ?.putLong(KEY_INTERVAL_APP_ACTIVE, profile.intervalAppActiveMs)
            ?.putLong(KEY_INTERVAL_BG_IDLE, profile.intervalBackgroundIdleMs)
            ?.putLong(KEY_INTERVAL_DOZE, profile.intervalDozeSleepMs)
            ?.apply()
        _privacyProfile.value = profile
        _isStrictPoissonShapingEnabled.value = profile.strictPoissonEnabled
        _poissonLambdaPerSec.value = profile.poissonLambdaPerSec
        _isConstantRatePollingEnabled.value = profile.constantRatePollingEnabled
        _isDirectStreamEnabled.value = profile.directStreamAllowed
        _intervalForegroundChat.value = profile.intervalForegroundMs
        _intervalAppActive.value = profile.intervalAppActiveMs
        _intervalBackgroundIdle.value = profile.intervalBackgroundIdleMs
        _intervalDozeSleep.value = profile.intervalDozeSleepMs
    }

    /** Enables or disables the Dead Man's Switch, resetting the activity timestamp when enabled. */
    fun setDeadManSwitchEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_DEAD_MAN_SWITCH_ENABLED, enabled)?.apply()
        _isDeadManSwitchEnabled.value = enabled
        if (enabled) {
            recordUserActivity()
        }
    }

    /** Sets the Dead Man's Switch inactivity timeout in `hours`, clamped to `1..720`. */
    fun setDeadManSwitchTimeoutHours(hours: Int) {
        val clamped = hours.coerceIn(1, 720)
        prefs?.edit()?.putInt(KEY_DEAD_MAN_TIMEOUT_HOURS, clamped)?.apply()
        _deadManSwitchTimeoutHours.value = clamped
    }

    /** Enables or disables zero-overhead Cover-ACK read receipts. */
    fun setReadReceiptsEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_READ_RECEIPTS_ENABLED, enabled)?.apply()
        _isReadReceiptsEnabled.value = enabled
    }

    /** Replaces the set of trusted contact IDs notified by the Safety Canary. */
    fun setDeadManTrustedContactIds(ids: Set<String>) {
        prefs?.edit()?.putStringSet(KEY_DEAD_MAN_TRUSTED_CONTACTS, ids)?.apply()
        _deadManTrustedContactIds.value = ids
    }

    /** Adds `contactId` to the Safety Canary trusted contacts set. */
    fun addDeadManTrustedContactId(contactId: String) {
        val current = _deadManTrustedContactIds.value.toMutableSet()
        current.add(contactId)
        setDeadManTrustedContactIds(current)
    }

    /** Removes `contactId` from the Safety Canary trusted contacts set. */
    fun removeDeadManTrustedContactId(contactId: String) {
        val current = _deadManTrustedContactIds.value.toMutableSet()
        current.remove(contactId)
        setDeadManTrustedContactIds(current)
    }

    /** Sets and persists the emergency Safety Canary message text. */
    fun setDeadManEmergencyNote(note: String) {
        prefs?.edit()?.putString(KEY_DEAD_MAN_EMERGENCY_NOTE, note)?.apply()
        _deadManEmergencyNote.value = note
    }

    /** Updates the last-user-activity `timestamp` used by the Dead Man's Switch timer. */
    fun recordUserActivity(timestamp: Long = System.currentTimeMillis()) {
        prefs?.edit()?.putLong(KEY_DEAD_MAN_LAST_ACTIVITY, timestamp)?.apply()
        _lastUserActivityTimestamp.value = timestamp
    }

    /** Marks whether the Safety Canary alert has been triggered for the current cycle. */
    fun setCanaryTriggered(triggered: Boolean) {
        prefs?.edit()?.putBoolean(KEY_CANARY_TRIGGERED, triggered)?.apply()
        _isCanaryTriggered.value = triggered
    }

    /** Sets and persists the active `TransportMode`. */
    fun setTransportMode(mode: TransportMode) {
        prefs?.edit()?.putString(KEY_TRANSPORT_MODE, mode.name)?.apply()
        _transportMode.value = mode
    }

    /** Persists and publishes a complete `TransportPriorityPolicy`. */
    fun setTransportPriorityPolicy(policy: TransportPriorityPolicy) {
        prefs?.edit()
            ?.putString(KEY_TRANSPORT_PRIORITY_HANDSHAKE, policy.handshake.name)
            ?.putString(KEY_TRANSPORT_PRIORITY_SMALL_TEXT, policy.smallText.name)
            ?.putString(KEY_TRANSPORT_PRIORITY_VECTOR_GRAPHIC, policy.vectorGraphic.name)
            ?.putString(KEY_TRANSPORT_PRIORITY_VOICE_LPC10, policy.voiceNoteLpc10.name)
            ?.putString(KEY_TRANSPORT_PRIORITY_COVER, policy.coverAndBackground.name)
            ?.apply()
        _transportPriorityPolicy.value = policy
    }

    /** Updates the transport path `preference` for a specific `packetType`. */
    fun setPacketTransportPreference(
        packetType: TransportPacketType,
        preference: TransportPathPreference
    ) {
        setTransportPriorityPolicy(_transportPriorityPolicy.value.withPreference(packetType, preference))
    }

    /** Restores `TransportPriorityPolicy.DEFAULT` for all packet classes. */
    fun resetTransportPriorityPolicyToDefaults() {
        setTransportPriorityPolicy(TransportPriorityPolicy.DEFAULT)
    }

    /** Returns `true` if the Dead Man's Switch is enabled, untriggered, and past its timeout. */
    fun isDeadManSwitchExpired(): Boolean {
        if (!_isDeadManSwitchEnabled.value || _isCanaryTriggered.value) return false
        val timeoutMs = _deadManSwitchTimeoutHours.value * 3600_000L
        val elapsed = System.currentTimeMillis() - _lastUserActivityTimestamp.value
        return elapsed > timeoutMs
    }

    /** Builds a `RepublishPolicy` snapshot from the currently configured tier intervals and max TTL. */
    fun getRepublishPolicy(): org.pqchat.dht.traffic.RepublishPolicy = org.pqchat.dht.traffic.RepublishPolicy(
        tier1IntervalMs = _intervalRepublishTier1.value,
        tier1ThresholdMs = DefaultRepublishConfig.TIER1_THRESHOLD,
        tier2IntervalMs = _intervalRepublishTier2.value,
        tier2ThresholdMs = DefaultRepublishConfig.TIER2_THRESHOLD,
        tier3IntervalMs = _intervalRepublishTier3.value,
        maxTtlMs = _republishMaxTtl.value
    )

    /** Cryptographic PIN KDF parameters, local trace retention bounds, and preference key constants. */
    companion object {
        /** PBKDF2 iteration count used for PIN hashing (`120,000`). */
        const val PBKDF2_ITERATIONS = 120_000
        /** Derived key bit length for PBKDF2 PIN hashes (`256`). */
        const val PBKDF2_KEY_LENGTH_BITS = 256
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_SEND_ON_ENTER = "send_on_enter"
        private const val KEY_SIGN_DIRECT_TEXT = "sign_direct_text"
        private const val KEY_SIGN_DIRECT_SKETCH = "sign_direct_sketch"
        private const val KEY_INTERVAL_FOREGROUND = "interval_foreground"
        private const val KEY_INTERVAL_APP_ACTIVE = "interval_app_active"
        private const val KEY_INTERVAL_BG_IDLE = "interval_bg_idle"
        private const val KEY_INTERVAL_DOZE = "interval_doze"
        private const val KEY_FOREGROUND_SERVICE = "foreground_service_enabled"
        private const val KEY_REPUBLISH_TIER1 = "republish_tier1_interval"
        private const val KEY_REPUBLISH_TIER2 = "republish_tier2_interval"
        private const val KEY_REPUBLISH_TIER3 = "republish_tier3_interval"
        private const val KEY_REPUBLISH_MAX_TTL = "republish_max_ttl"
        private const val KEY_IMAGE_MAX_EDGE = "image_max_edge"
        private const val KEY_IMAGE_COLOR_COUNT = "image_color_count"
        private const val KEY_ATTACHMENT_CODING = "attachment_coding"
        private const val KEY_CROWDSOURCED_REPUBLISH = "crowdsourced_republish_enabled"
        private const val KEY_TOR_ENABLED = "tor_enabled"
        private const val KEY_PRIVACY_PROFILE = "privacy_profile"
        private const val KEY_CONSTANT_RATE_POLLING = "constant_rate_polling_enabled"
        private const val KEY_POISSON_LAMBDA_PER_SEC = "poisson_lambda_per_sec"
        private const val KEY_DIRECT_STREAM_ENABLED = "direct_stream_enabled"
        private const val KEY_TOR_BRIDGE_MODE = "tor_bridge_mode"
        private const val KEY_TOR_OBFS4_BRIDGE = "tor_obfs4_bridge"
        private const val KEY_BIOMETRIC_LOCK = "biometric_lock_enabled"
        private const val KEY_APP_LOCK_PIN_HASH = "app_lock_pin_hash"
        private const val KEY_APP_LOCK_PIN_SALT = "app_lock_pin_salt"
        private const val KEY_DURESS_PIN_HASH = "duress_pin_hash"
        private const val KEY_DURESS_PIN_SALT = "duress_pin_salt"
        private const val KEY_IS_DURESS_ACTIVE = "is_duress_active"
        private const val KEY_ANONYMOUS_STATS = "anonymous_stats_enabled"
        private const val KEY_LOCAL_RESEARCH = "local_research_enabled"
        private const val KEY_ACTIVE_PROBES = "research_active_probes_enabled"
        private const val KEY_OFFLINE_EXPERIMENT = "research_offline_experiment_enabled"
        private const val KEY_LOCAL_TRACE_RETENTION_MS = "research_local_trace_retention_ms"
        private const val KEY_STATS_PROBE_INTERVAL = "stats_probe_interval"
        /** Minimum configurable local research trace retention window (`1 hour`). */
        const val MIN_LOCAL_TRACE_RETENTION_MS = 60L * 60L * 1000L // 1 hour
        /** Default local research trace retention window (`7 days`). */
        const val DEFAULT_LOCAL_TRACE_RETENTION_MS = 7L * 24L * 60L * 60L * 1000L // 7 days
        /** Maximum configurable local research trace retention window (`30 days`). */
        const val MAX_LOCAL_TRACE_RETENTION_MS = 30L * 24L * 60L * 60L * 1000L // 30 days
        private const val KEY_STRICT_POISSON_SHAPING = "strict_poisson_shaping_enabled"
        private const val KEY_READ_RECEIPTS_ENABLED = "read_receipts_enabled"
        private const val KEY_DEAD_MAN_SWITCH_ENABLED = "dead_man_switch_enabled"
        private const val KEY_DEAD_MAN_TIMEOUT_HOURS = "dead_man_timeout_hours"
        private const val KEY_DEAD_MAN_TRUSTED_CONTACTS = "dead_man_trusted_contacts"
        private const val KEY_DEAD_MAN_EMERGENCY_NOTE = "dead_man_emergency_note"
        private const val KEY_DEAD_MAN_LAST_ACTIVITY = "dead_man_last_activity"
        private const val KEY_CANARY_TRIGGERED = "canary_triggered"
        private const val KEY_TRANSPORT_MODE = "transport_mode"
        private const val KEY_TRANSPORT_PRIORITY_HANDSHAKE = "transport_priority_handshake"
        private const val KEY_TRANSPORT_PRIORITY_SMALL_TEXT = "transport_priority_small_text"
        private const val KEY_TRANSPORT_PRIORITY_VECTOR_GRAPHIC = "transport_priority_vector_graphic"
        private const val KEY_TRANSPORT_PRIORITY_VOICE_LPC10 = "transport_priority_voice_lpc10"
        private const val KEY_TRANSPORT_PRIORITY_COVER = "transport_priority_cover"
        private const val KEY_MASTER_IDENTITY_SEED_ENC = "master_identity_seed_enc"
        private const val KEY_MASTER_IDENTITY_FP = "master_identity_fp"
        private const val KEY_VERIFIED_REVOCATION_ALERTS = "verified_revocation_alerts_json"
        private const val KEY_PEER_OFFLINE_MASTER_PREFIX = "peer_offline_master_pk_"
    }
}

/** Selectable Dead Man's Switch inactivity timeout preset displayed in settings UI. */
data class DeadManTimeoutOption(
    /** Human-readable duration label. */
    val label: String,
    /** Inactivity timeout duration in hours. */
    val hours: Int
)

/** Predefined Dead Man's Switch timeout options shown in safety settings. */
val DEAD_MAN_TIMEOUT_OPTIONS = listOf(
    DeadManTimeoutOption("12 hours", 12),
    DeadManTimeoutOption("24 hours (1 day)", 24),
    DeadManTimeoutOption("48 hours (2 days)", 48),
    DeadManTimeoutOption("72 hours (3 days)", 72),
    DeadManTimeoutOption("168 hours (7 days)", 168)
)
