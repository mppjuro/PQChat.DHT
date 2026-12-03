package org.pqchat.dht.data.settings

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.network.transport.TransportPathPreference
import org.pqchat.dht.network.transport.TransportPriorityPolicy
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

enum class ThemeMode {
    SYSTEM,
    DARK,
    LIGHT
}

enum class PinAuthResult {
    NORMAL_UNLOCK,
    DURESS_TRIGGERED,
    INVALID,
    NO_PIN_SET
}

data class SyncIntervalOption(
    val label: String,
    val millis: Long
)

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

object DefaultIntervals {
    const val FOREGROUND_CHAT = 10_000L // 10 seconds
    const val APP_ACTIVE = 60_000L       // 1 minute
    const val BACKGROUND_IDLE = 300_000L // 5 minutes
    const val DOZE_SLEEP = 900_000L      // 15 minutes
}

object DefaultRepublishConfig {
    const val TIER1_INTERVAL = 15 * 60 * 1000L       // 15 minutes (up to 2h)
    const val TIER1_THRESHOLD = 2 * 60 * 60 * 1000L   // 2 hours
    const val TIER2_INTERVAL = 60 * 60 * 1000L       // 1 hour (up to 12h)
    const val TIER2_THRESHOLD = 12 * 60 * 60 * 1000L  // 12 hours
    const val TIER3_INTERVAL = 90 * 60 * 1000L       // 1.5 hours / 90 minutes (calibrated for native BEP 44 ~2h TTL)
    const val MAX_TTL = 48 * 60 * 60 * 1000L         // 48 hours (maximum TTL)
}

object DefaultImageCompression {
    const val DEFAULT_MAX_EDGE = 1000 // Default max edge value: 1000px
    const val DEFAULT_COLOR_COUNT = 128 // Default PNG8 color count
    const val MIN_COLORS = 8
    const val MAX_COLORS = 256
    const val MIN_MAX_EDGE = 400
    const val MAX_MAX_EDGE = 1600
}

val REPUBLISH_TIER1_OPTIONS = listOf(
    SyncIntervalOption("5 minutes", 5 * 60 * 1000L),
    SyncIntervalOption("10 minutes", 10 * 60 * 1000L),
    SyncIntervalOption("15 minutes", 15 * 60 * 1000L),
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L)
)

val REPUBLISH_TIER2_OPTIONS = listOf(
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L),
    SyncIntervalOption("2 hours", 2 * 60 * 60 * 1000L),
    SyncIntervalOption("3 hours", 3 * 60 * 60 * 1000L),
    SyncIntervalOption("4 hours", 4 * 60 * 60 * 1000L)
)

val REPUBLISH_TIER3_OPTIONS = listOf(
    SyncIntervalOption("1 hour", 60 * 60 * 1000L),
    SyncIntervalOption("1.5 hours", 90 * 60 * 1000L),
    SyncIntervalOption("2 hours", 2 * 60 * 60 * 1000L),
    SyncIntervalOption("3 hours", 3 * 60 * 60 * 1000L),
    SyncIntervalOption("4 hours", 4 * 60 * 60 * 1000L),
    SyncIntervalOption("6 hours", 6 * 60 * 60 * 1000L)
)

val REPUBLISH_TTL_OPTIONS = listOf(
    SyncIntervalOption("12 hours", 12 * 60 * 60 * 1000L),
    SyncIntervalOption("24 hours", 24 * 60 * 60 * 1000L),
    SyncIntervalOption("36 hours", 36 * 60 * 60 * 1000L),
    SyncIntervalOption("48 hours", 48 * 60 * 60 * 1000L),
    SyncIntervalOption("72 hours", 72 * 60 * 60 * 1000L)
)

val RESEARCH_PROBE_INTERVAL_OPTIONS = listOf(
    SyncIntervalOption("5 minutes", 5 * 60 * 1000L),
    SyncIntervalOption("10 minutes", 10 * 60 * 1000L),
    SyncIntervalOption("15 minutes (recommended)", 15 * 60 * 1000L),
    SyncIntervalOption("30 minutes", 30 * 60 * 1000L),
    SyncIntervalOption("1 hour", 60 * 60 * 1000L)
)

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
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    private val _isSendOnEnterEnabled = MutableStateFlow(prefs?.getBoolean(KEY_SEND_ON_ENTER, true) ?: true)
    val isSendOnEnterEnabled: StateFlow<Boolean> = _isSendOnEnterEnabled.asStateFlow()

    private val _intervalForegroundChat = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_FOREGROUND, DefaultIntervals.FOREGROUND_CHAT) ?: DefaultIntervals.FOREGROUND_CHAT
    )
    val intervalForegroundChat: StateFlow<Long> = _intervalForegroundChat.asStateFlow()

    private val _intervalAppActive = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_APP_ACTIVE, DefaultIntervals.APP_ACTIVE) ?: DefaultIntervals.APP_ACTIVE
    )
    val intervalAppActive: StateFlow<Long> = _intervalAppActive.asStateFlow()

    private val _intervalBackgroundIdle = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_BG_IDLE, DefaultIntervals.BACKGROUND_IDLE) ?: DefaultIntervals.BACKGROUND_IDLE
    )
    val intervalBackgroundIdle: StateFlow<Long> = _intervalBackgroundIdle.asStateFlow()

    private val _intervalDozeSleep = MutableStateFlow(
        prefs?.getLong(KEY_INTERVAL_DOZE, DefaultIntervals.DOZE_SLEEP) ?: DefaultIntervals.DOZE_SLEEP
    )
    val intervalDozeSleep: StateFlow<Long> = _intervalDozeSleep.asStateFlow()

    private val _isForegroundServiceEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_FOREGROUND_SERVICE, false) ?: false
    )
    val isForegroundServiceEnabled: StateFlow<Boolean> = _isForegroundServiceEnabled.asStateFlow()

    // DHT Republishing policy settings (Tier 1..3 and Max TTL)
    private val _intervalRepublishTier1 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER1, DefaultRepublishConfig.TIER1_INTERVAL) ?: DefaultRepublishConfig.TIER1_INTERVAL
    )
    val intervalRepublishTier1: StateFlow<Long> = _intervalRepublishTier1.asStateFlow()

    private val _intervalRepublishTier2 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER2, DefaultRepublishConfig.TIER2_INTERVAL) ?: DefaultRepublishConfig.TIER2_INTERVAL
    )
    val intervalRepublishTier2: StateFlow<Long> = _intervalRepublishTier2.asStateFlow()

    private val _intervalRepublishTier3 = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_TIER3, DefaultRepublishConfig.TIER3_INTERVAL) ?: DefaultRepublishConfig.TIER3_INTERVAL
    )
    val intervalRepublishTier3: StateFlow<Long> = _intervalRepublishTier3.asStateFlow()

    private val _republishMaxTtl = MutableStateFlow(
        prefs?.getLong(KEY_REPUBLISH_MAX_TTL, DefaultRepublishConfig.MAX_TTL) ?: DefaultRepublishConfig.MAX_TTL
    )
    val republishMaxTtl: StateFlow<Long> = _republishMaxTtl.asStateFlow()

    private val _imageMaxEdge = MutableStateFlow(
        prefs?.getInt(KEY_IMAGE_MAX_EDGE, DefaultImageCompression.DEFAULT_MAX_EDGE) ?: DefaultImageCompression.DEFAULT_MAX_EDGE
    )
    val imageMaxEdge: StateFlow<Int> = _imageMaxEdge.asStateFlow()

    private val _imageColorCount = MutableStateFlow(
        prefs?.getInt(KEY_IMAGE_COLOR_COUNT, DefaultImageCompression.DEFAULT_COLOR_COUNT) ?: DefaultImageCompression.DEFAULT_COLOR_COUNT
    )
    val imageColorCount: StateFlow<Int> = _imageColorCount.asStateFlow()

    private val _attachmentCoding = MutableStateFlow(
        AttachmentCoding.fromStoredValue(prefs?.getString(KEY_ATTACHMENT_CODING, null))
    )
    val attachmentCoding: StateFlow<AttachmentCoding> = _attachmentCoding.asStateFlow()

    fun setAttachmentCoding(coding: AttachmentCoding) {
        prefs?.edit()?.putString(KEY_ATTACHMENT_CODING, "${coding.dataShards}:${coding.totalShards}")?.apply()
        _attachmentCoding.value = coding
    }

    private val _isCrowdsourcedRepublishEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_CROWDSOURCED_REPUBLISH, true) ?: true
    )
    val isCrowdsourcedRepublishEnabled: StateFlow<Boolean> = _isCrowdsourcedRepublishEnabled.asStateFlow()

    private val _isTorEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_TOR_ENABLED, false) ?: false
    )
    val isTorEnabled: StateFlow<Boolean> = _isTorEnabled.asStateFlow()

    private val _isBiometricLockEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_BIOMETRIC_LOCK, false) ?: false
    )
    val isBiometricLockEnabled: StateFlow<Boolean> = _isBiometricLockEnabled.asStateFlow()

    private val _isAppLockPinSet = MutableStateFlow(
        prefs?.getString(KEY_APP_LOCK_PIN_HASH, null) != null
    )
    val isAppLockPinSet: StateFlow<Boolean> = _isAppLockPinSet.asStateFlow()

    private val _isDuressPinSet = MutableStateFlow(
        prefs?.getString(KEY_DURESS_PIN_HASH, null) != null
    )
    val isDuressPinSet: StateFlow<Boolean> = _isDuressPinSet.asStateFlow()

    private val _isDuressActive = MutableStateFlow(
        prefs?.getBoolean(KEY_IS_DURESS_ACTIVE, false) ?: false
    )
    val isDuressActive: StateFlow<Boolean> = _isDuressActive.asStateFlow()

    // Master's thesis anonymous research telemetry — 3 independent consents, ALL default FALSE
    // 1. Remote upload consent (optional receiver such as Firebase)
    private val _isAnonymousStatsEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_ANONYMOUS_STATS, false) ?: false
    )
    val isAnonymousStatsEnabled: StateFlow<Boolean> = _isAnonymousStatsEnabled.asStateFlow()

    // 2. Local passive measurement consent (device-only traces & local export)
    private val _localResearchEnabled = MutableStateFlow(prefs?.getBoolean(KEY_LOCAL_RESEARCH, false) ?: false)
    val localResearchEnabled: StateFlow<Boolean> = _localResearchEnabled.asStateFlow()

    // 3. Active DHT retention probes consent (separate from passive local measurement & upload)
    private val _activeProbesEnabled = MutableStateFlow(prefs?.getBoolean(KEY_ACTIVE_PROBES, false) ?: false)
    val activeProbesEnabled: StateFlow<Boolean> = _activeProbesEnabled.asStateFlow()

    // 4. Closed-group offline experiment telemetry consent (full local CSVs, DHT retention, libp2p logs; zero Firebase)
    private val _offlineExperimentEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_OFFLINE_EXPERIMENT, false) ?: false
    )
    val offlineExperimentEnabled: StateFlow<Boolean> = _offlineExperimentEnabled.asStateFlow()

    // Bounded retention window for local raw traces (default 7 days, clamped 1h..30d)
    private val _localTraceRetentionMs = MutableStateFlow(
        prefs?.getLong(KEY_LOCAL_TRACE_RETENTION_MS, DEFAULT_LOCAL_TRACE_RETENTION_MS)
            ?: DEFAULT_LOCAL_TRACE_RETENTION_MS
    )
    val localTraceRetentionMs: StateFlow<Long> = _localTraceRetentionMs.asStateFlow()

    fun setLocalResearchEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_LOCAL_RESEARCH, enabled)?.apply()
        _localResearchEnabled.value = enabled
    }

    fun setActiveProbesEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_ACTIVE_PROBES, enabled)?.apply()
        _activeProbesEnabled.value = enabled
    }

    fun setOfflineExperimentEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_OFFLINE_EXPERIMENT, enabled)?.apply()
        _offlineExperimentEnabled.value = enabled
    }

    fun setLocalTraceRetentionMs(millis: Long) {
        val bounded = millis.coerceIn(MIN_LOCAL_TRACE_RETENTION_MS, MAX_LOCAL_TRACE_RETENTION_MS)
        prefs?.edit()?.putLong(KEY_LOCAL_TRACE_RETENTION_MS, bounded)?.apply()
        _localTraceRetentionMs.value = bounded
    }

    fun revokeAllResearchConsent() {
        setAnonymousStatsEnabled(false)
        setActiveProbesEnabled(false)
        setLocalResearchEnabled(false)
        setOfflineExperimentEnabled(false)
    }

    private val _statsProbeIntervalMs = MutableStateFlow(
        prefs?.getLong(KEY_STATS_PROBE_INTERVAL, 15 * 60 * 1000L) ?: (15 * 60 * 1000L)
    )
    val statsProbeIntervalMs: StateFlow<Long> = _statsProbeIntervalMs.asStateFlow()

    // Strict traffic shaping is opt-in.
    private val _isStrictPoissonShapingEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_STRICT_POISSON_SHAPING, false) ?: false
    )
    val isStrictPoissonShapingEnabled: StateFlow<Boolean> = _isStrictPoissonShapingEnabled.asStateFlow()

    // Zero-overhead Cover-ACK Read Receipts (default TRUE; user can opt out for read-status privacy)
    private val _isReadReceiptsEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_READ_RECEIPTS_ENABLED, true) ?: true
    )
    val isReadReceiptsEnabled: StateFlow<Boolean> = _isReadReceiptsEnabled.asStateFlow()

    // Dead Man's Switch / Safety Canary configuration
    private val _isDeadManSwitchEnabled = MutableStateFlow(
        prefs?.getBoolean(KEY_DEAD_MAN_SWITCH_ENABLED, false) ?: false
    )
    val isDeadManSwitchEnabled: StateFlow<Boolean> = _isDeadManSwitchEnabled.asStateFlow()

    private val _deadManSwitchTimeoutHours = MutableStateFlow(
        prefs?.getInt(KEY_DEAD_MAN_TIMEOUT_HOURS, 24) ?: 24
    )
    val deadManSwitchTimeoutHours: StateFlow<Int> = _deadManSwitchTimeoutHours.asStateFlow()

    private val _deadManTrustedContactIds = MutableStateFlow<Set<String>>(
        prefs?.getStringSet(KEY_DEAD_MAN_TRUSTED_CONTACTS, emptySet()) ?: emptySet()
    )
    val deadManTrustedContactIds: StateFlow<Set<String>> = _deadManTrustedContactIds.asStateFlow()

    private val _deadManEmergencyNote = MutableStateFlow(
        prefs?.getString(KEY_DEAD_MAN_EMERGENCY_NOTE, "Safety canary alert: User inactivity threshold reached or emergency SOS triggered.")
            ?: "Safety canary alert: User inactivity threshold reached or emergency SOS triggered."
    )
    val deadManEmergencyNote: StateFlow<String> = _deadManEmergencyNote.asStateFlow()

    private val _lastUserActivityTimestamp = MutableStateFlow(
        prefs?.getLong(KEY_DEAD_MAN_LAST_ACTIVITY, System.currentTimeMillis()) ?: System.currentTimeMillis()
    )
    val lastUserActivityTimestamp: StateFlow<Long> = _lastUserActivityTimestamp.asStateFlow()

    private val _isCanaryTriggered = MutableStateFlow(
        prefs?.getBoolean(KEY_CANARY_TRIGGERED, false) ?: false
    )
    val isCanaryTriggered: StateFlow<Boolean> = _isCanaryTriggered.asStateFlow()

    private val _transportMode = MutableStateFlow(
        TransportMode.fromNameOrDefault(prefs?.getString(KEY_TRANSPORT_MODE, null))
    )
    val transportMode: StateFlow<TransportMode> = _transportMode.asStateFlow()

    private val _transportPriorityPolicy = MutableStateFlow(loadTransportPriorityPolicy())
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

    fun loadVerifiedRevocationAlertsJson(): String? =
        prefs?.getString(KEY_VERIFIED_REVOCATION_ALERTS, null)

    fun saveVerifiedRevocationAlertsJson(json: String) {
        prefs?.edit()?.putString(KEY_VERIFIED_REVOCATION_ALERTS, json)?.apply()
    }

    fun getPeerOfflineMasterKeyHex(identifier: String): String? =
        prefs?.getString("$KEY_PEER_OFFLINE_MASTER_PREFIX$identifier", null)

    fun setPeerOfflineMasterKeyHex(identifier: String, publicKeyHex: String) {
        prefs?.edit()?.putString("$KEY_PEER_OFFLINE_MASTER_PREFIX$identifier", publicKeyHex)?.apply()
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs?.edit()?.putString(KEY_THEME_MODE, mode.name)?.apply()
        _themeMode.value = mode
    }

    fun setSendOnEnterEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_SEND_ON_ENTER, enabled)?.apply()
        _isSendOnEnterEnabled.value = enabled
    }

    fun setIntervalForegroundChat(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_FOREGROUND, millis)?.apply()
        _intervalForegroundChat.value = millis
    }

    fun setIntervalAppActive(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_APP_ACTIVE, millis)?.apply()
        _intervalAppActive.value = millis
    }

    fun setIntervalBackgroundIdle(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_BG_IDLE, millis)?.apply()
        _intervalBackgroundIdle.value = millis
    }

    fun setIntervalDozeSleep(millis: Long) {
        prefs?.edit()?.putLong(KEY_INTERVAL_DOZE, millis)?.apply()
        _intervalDozeSleep.value = millis
    }

    fun setForegroundServiceEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_FOREGROUND_SERVICE, enabled)?.apply()
        _isForegroundServiceEnabled.value = enabled
    }

    fun setIntervalRepublishTier1(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER1, millis)?.apply()
        _intervalRepublishTier1.value = millis
    }

    fun setIntervalRepublishTier2(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER2, millis)?.apply()
        _intervalRepublishTier2.value = millis
    }

    fun setIntervalRepublishTier3(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_TIER3, millis)?.apply()
        _intervalRepublishTier3.value = millis
    }

    fun setRepublishMaxTtl(millis: Long) {
        prefs?.edit()?.putLong(KEY_REPUBLISH_MAX_TTL, millis)?.apply()
        _republishMaxTtl.value = millis
    }

    fun setImageMaxEdge(maxEdge: Int) {
        val clamped = maxEdge.coerceIn(DefaultImageCompression.MIN_MAX_EDGE, DefaultImageCompression.MAX_MAX_EDGE)
        prefs?.edit()?.putInt(KEY_IMAGE_MAX_EDGE, clamped)?.apply()
        _imageMaxEdge.value = clamped
    }

    fun setImageColorCount(count: Int) {
        val clamped = count.coerceIn(DefaultImageCompression.MIN_COLORS, DefaultImageCompression.MAX_COLORS)
        prefs?.edit()?.putInt(KEY_IMAGE_COLOR_COUNT, clamped)?.apply()
        _imageColorCount.value = clamped
    }

    fun setCrowdsourcedRepublishEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_CROWDSOURCED_REPUBLISH, enabled)?.apply()
        _isCrowdsourcedRepublishEnabled.value = enabled
    }

    fun setTorEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_TOR_ENABLED, enabled)?.apply()
        _isTorEnabled.value = enabled
    }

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

    fun clearDuressActive() {
        setDuressActive(false)
    }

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

    fun setAnonymousStatsEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_ANONYMOUS_STATS, enabled)?.apply()
        _isAnonymousStatsEnabled.value = enabled
    }

    fun setStatsProbeIntervalMs(millis: Long) {
        prefs?.edit()?.putLong(KEY_STATS_PROBE_INTERVAL, millis)?.apply()
        _statsProbeIntervalMs.value = millis
    }

    fun setStrictPoissonShapingEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_STRICT_POISSON_SHAPING, enabled)?.apply()
        _isStrictPoissonShapingEnabled.value = enabled
    }

    fun setDeadManSwitchEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_DEAD_MAN_SWITCH_ENABLED, enabled)?.apply()
        _isDeadManSwitchEnabled.value = enabled
        if (enabled) {
            recordUserActivity()
        }
    }

    fun setDeadManSwitchTimeoutHours(hours: Int) {
        val clamped = hours.coerceIn(1, 720)
        prefs?.edit()?.putInt(KEY_DEAD_MAN_TIMEOUT_HOURS, clamped)?.apply()
        _deadManSwitchTimeoutHours.value = clamped
    }

    fun setReadReceiptsEnabled(enabled: Boolean) {
        prefs?.edit()?.putBoolean(KEY_READ_RECEIPTS_ENABLED, enabled)?.apply()
        _isReadReceiptsEnabled.value = enabled
    }

    fun setDeadManTrustedContactIds(ids: Set<String>) {
        prefs?.edit()?.putStringSet(KEY_DEAD_MAN_TRUSTED_CONTACTS, ids)?.apply()
        _deadManTrustedContactIds.value = ids
    }

    fun addDeadManTrustedContactId(contactId: String) {
        val current = _deadManTrustedContactIds.value.toMutableSet()
        current.add(contactId)
        setDeadManTrustedContactIds(current)
    }

    fun removeDeadManTrustedContactId(contactId: String) {
        val current = _deadManTrustedContactIds.value.toMutableSet()
        current.remove(contactId)
        setDeadManTrustedContactIds(current)
    }

    fun setDeadManEmergencyNote(note: String) {
        prefs?.edit()?.putString(KEY_DEAD_MAN_EMERGENCY_NOTE, note)?.apply()
        _deadManEmergencyNote.value = note
    }

    fun recordUserActivity(timestamp: Long = System.currentTimeMillis()) {
        prefs?.edit()?.putLong(KEY_DEAD_MAN_LAST_ACTIVITY, timestamp)?.apply()
        _lastUserActivityTimestamp.value = timestamp
    }

    fun setCanaryTriggered(triggered: Boolean) {
        prefs?.edit()?.putBoolean(KEY_CANARY_TRIGGERED, triggered)?.apply()
        _isCanaryTriggered.value = triggered
    }

    fun setTransportMode(mode: TransportMode) {
        prefs?.edit()?.putString(KEY_TRANSPORT_MODE, mode.name)?.apply()
        _transportMode.value = mode
    }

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

    fun setPacketTransportPreference(
        packetType: TransportPacketType,
        preference: TransportPathPreference
    ) {
        setTransportPriorityPolicy(_transportPriorityPolicy.value.withPreference(packetType, preference))
    }

    fun resetTransportPriorityPolicyToDefaults() {
        setTransportPriorityPolicy(TransportPriorityPolicy.DEFAULT)
    }

    fun isDeadManSwitchExpired(): Boolean {
        if (!_isDeadManSwitchEnabled.value || _isCanaryTriggered.value) return false
        val timeoutMs = _deadManSwitchTimeoutHours.value * 3600_000L
        val elapsed = System.currentTimeMillis() - _lastUserActivityTimestamp.value
        return elapsed > timeoutMs
    }

    fun getRepublishPolicy(): org.pqchat.dht.traffic.RepublishPolicy = org.pqchat.dht.traffic.RepublishPolicy(
        tier1IntervalMs = _intervalRepublishTier1.value,
        tier1ThresholdMs = DefaultRepublishConfig.TIER1_THRESHOLD,
        tier2IntervalMs = _intervalRepublishTier2.value,
        tier2ThresholdMs = DefaultRepublishConfig.TIER2_THRESHOLD,
        tier3IntervalMs = _intervalRepublishTier3.value,
        maxTtlMs = _republishMaxTtl.value
    )

    companion object {
        const val PBKDF2_ITERATIONS = 120_000
        const val PBKDF2_KEY_LENGTH_BITS = 256
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_SEND_ON_ENTER = "send_on_enter"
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
        const val MIN_LOCAL_TRACE_RETENTION_MS = 60L * 60L * 1000L // 1 hour
        const val DEFAULT_LOCAL_TRACE_RETENTION_MS = 7L * 24L * 60L * 60L * 1000L // 7 days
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

data class DeadManTimeoutOption(
    val label: String,
    val hours: Int
)

val DEAD_MAN_TIMEOUT_OPTIONS = listOf(
    DeadManTimeoutOption("12 hours", 12),
    DeadManTimeoutOption("24 hours (1 day)", 24),
    DeadManTimeoutOption("48 hours (2 days)", 48),
    DeadManTimeoutOption("72 hours (3 days)", 72),
    DeadManTimeoutOption("168 hours (7 days)", 168)
)
