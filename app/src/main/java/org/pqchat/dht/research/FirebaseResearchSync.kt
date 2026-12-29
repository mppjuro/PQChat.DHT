package org.pqchat.dht.research

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.firestore.FirebaseFirestore
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.tasks.await
import org.pqchat.dht.BuildConfig
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Handles batch synchronization of academic research telemetry to Google Cloud Firestore (Firebase Spark free tier).
 *
 * Design Principles:
 * 1. Cloud Firestore Only: No Cloud Storage dependency (zero costs, Spark-plan compliant).
 * 2. Local-First Batch Archiving: Never polls or writes individual events over cellular radio.
 *    Telemetry is aggregated locally in memory; raw CSV archives are excluded from standard remote uploads.
 * 3. Compact Aggregate Payloads: Writes coarse statistical aggregates to `research_sessions/{sessionId}`,
 *    strictly respecting the 1 MB Firestore limit and hour-bucketed timestamps.
 * 4. Strict Security & Validation: Matches `firestore.rules` create-only policy (requires non-null auth,
 *    `timestamp`, `deviceInfo`, and `metrics` map) and enforces privacy-preserving aggregate checks.
 * 5. Rate-limited & Wi-Fi only: Automatic sync occurs at most once every 30 minutes (±5 minutes jitter) and strictly on Wi-Fi.
 *    Manual sync can be triggered at any time by the user.
 * 6. Lazy SDK Initialization: Never calls `FirebaseApp.initializeApp` until remote upload consent is granted
 *    and authentication or upload actually executes.
 * 7. Safe No-Op Fallback: If Firebase is not configured (missing google-services.json and BuildConfig
 *    keys), all operations gracefully complete as no-op without throwing exceptions.
 */
class FirebaseResearchSync(
    private val context: Context? = null,
    private val firestoreProvider: (() -> FirebaseFirestore?)? = null,
    private val authProvider: (() -> FirebaseAuth?)? = null,
    private val customAuthChecker: (suspend () -> Boolean)? = null,
    private val customDocumentWriter: (suspend (docId: String, documentData: Map<String, Any>) -> Boolean)? = null,
    private val wifiChecker: (() -> Boolean)? = null,
    private val clockProvider: () -> Long = { System.currentTimeMillis() }
) : ResearchSync {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val _syncStatus = MutableStateFlow("Local storage active")
    /** Observable status message describing Firebase authentication and sync progress. */
    override val syncStatus: StateFlow<String> = _syncStatus.asStateFlow()

    private val isAuthenticating = AtomicBoolean(false)
    @Volatile
    private var isAuthenticated = false

    @Volatile
    private var lastAutoSyncTimestamp = 0L
    @Volatile
    private var hasSynced = false
    private val uploadSeq = AtomicLong(0L)
    private val syncedSessionIds = LinkedHashSet<String>()
    private val stateLock = Any()

    init {
        loadPersistedState()
    }

    private fun loadPersistedState() {
        val ctx = context ?: return
        try {
            val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            synchronized(stateLock) {
                lastAutoSyncTimestamp = prefs.getLong(KEY_LAST_AUTO_SYNC_MS, 0L).coerceAtLeast(0L)
                uploadSeq.set(prefs.getLong(KEY_UPLOAD_SEQ, 0L).coerceAtLeast(0L))
                val storedIds = prefs.getStringSet(KEY_SYNCED_SESSION_IDS, emptySet()).orEmpty()
                syncedSessionIds.clear()
                storedIds.take(MAX_STORED_SESSION_IDS).forEach { id ->
                    if (id.isNotBlank()) syncedSessionIds.add(id)
                }
            }
        } catch (_: Throwable) {}
    }

    private fun recordSuccessfulSync(sessionId: String, timestampMs: Long) {
        synchronized(stateLock) {
            hasSynced = true
            lastAutoSyncTimestamp = timestampMs
            if (sessionId.isNotBlank()) {
                syncedSessionIds.remove(sessionId)
                syncedSessionIds.add(sessionId)
                while (syncedSessionIds.size > MAX_STORED_SESSION_IDS) {
                    val oldest = syncedSessionIds.iterator().next()
                    syncedSessionIds.remove(oldest)
                }
            }
            val ctx = context ?: return
            try {
                val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                prefs.edit()
                    .putLong(KEY_LAST_AUTO_SYNC_MS, lastAutoSyncTimestamp)
                    .putLong(KEY_UPLOAD_SEQ, uploadSeq.get())
                    .putStringSet(KEY_SYNCED_SESSION_IDS, LinkedHashSet(syncedSessionIds))
                    .apply()
            } catch (_: Throwable) {}
        }
    }

    private fun allocateBaseDocId(sessionId: String): String = synchronized(stateLock) {
        if (!hasSynced && !hasSessionSynced(sessionId)) {
            sessionId
        } else {
            val seq = uploadSeq.incrementAndGet()
            "${sessionId}_b$seq"
        }
    }

    /** Returns the epoch timestamp in milliseconds of the most recent successful Firestore sync, or `0L` if none. */
    fun getLastAutoSyncTimestamp(): Long = synchronized(stateLock) { lastAutoSyncTimestamp }

    /** Returns a snapshot set of research session IDs already uploaded to Firestore. */
    fun getSyncedSessionIds(): Set<String> = synchronized(stateLock) { syncedSessionIds.toSet() }

    /** Returns true if [sessionId] has already been synchronized to Firestore. */
    fun hasSessionSynced(sessionId: String): Boolean = synchronized(stateLock) { syncedSessionIds.contains(sessionId) }

    /** Resets the in-memory remote auth state when remote upload consent is revoked. */
    fun resetAuthSession() {
        isAuthenticated = false
        isAuthenticating.set(false)
        _syncStatus.value = "Remote upload disabled"
    }

    /** Returns true only if the Firebase SDK has actually been initialized or authenticated. */
    fun isSdkInitialized(): Boolean {
        if (isAuthenticated) return true
        val ctx = context ?: return false
        return try {
            FirebaseApp.getApps(ctx).isNotEmpty()
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Checks whether Firebase configuration is present WITHOUT calling `FirebaseApp.initializeApp`
     * or `FirebaseApp.getInstance()`, preserving strict zero-initialization before user consent.
     */
    private fun hasStaticFirebaseConfig(): Boolean {
        if (firestoreProvider != null || authProvider != null || customDocumentWriter != null) {
            return true
        }
        val ctx = context ?: return false
        val projectId = try {
            BuildConfig.FIREBASE_PROJECT_ID
        } catch (_: Throwable) {
            ""
        }
        val appId = try {
            BuildConfig.FIREBASE_APP_ID
        } catch (_: Throwable) {
            ""
        }
        val apiKey = try {
            BuildConfig.FIREBASE_API_KEY
        } catch (_: Throwable) {
            ""
        }
        if (projectId.isNotBlank() && appId.isNotBlank() && apiKey.isNotBlank()) {
            return true
        }
        val resourceOptions = try {
            FirebaseOptions.fromResource(ctx)
        } catch (_: Throwable) {
            null
        }
        if (resourceOptions != null &&
            !resourceOptions.projectId.isNullOrBlank() &&
            resourceOptions.applicationId.isNotBlank() &&
            resourceOptions.apiKey.isNotBlank()
        ) {
            return true
        }
        return try {
            FirebaseApp.getApps(ctx).isNotEmpty()
        } catch (_: Throwable) {
            false
        }
    }

    private fun tryInitializeFirebase(): Boolean {
        val ctx = context ?: return false
        try {
            if (FirebaseApp.getApps(ctx).isNotEmpty() || FirebaseApp.initializeApp(ctx) != null) {
                return true
            }
        } catch (_: Exception) {}

        // Attempt programmatic configuration from BuildConfig if google-services.json was absent
        val projectId = try { BuildConfig.FIREBASE_PROJECT_ID } catch (_: Throwable) { "" }
        val appId = try { BuildConfig.FIREBASE_APP_ID } catch (_: Throwable) { "" }
        val apiKey = try { BuildConfig.FIREBASE_API_KEY } catch (_: Throwable) { "" }

        if (projectId.isNotBlank() && appId.isNotBlank() && apiKey.isNotBlank()) {
            try {
                val options = FirebaseOptions.Builder()
                    .setProjectId(projectId)
                    .setApplicationId(appId)
                    .setApiKey(apiKey)
                    .build()
                FirebaseApp.initializeApp(ctx, options)
                return true
            } catch (_: Exception) {
                return false
            }
        }

        return false
    }

    private fun ensureFirebaseInitialized(): Boolean {
        if (context == null) {
            return try {
                FirebaseApp.getInstance()
                true
            } catch (_: Exception) {
                false
            }
        }
        return tryInitializeFirebase()
    }

    /** Returns true if Firebase or custom test hooks are configured without initializing the SDK. */
    override fun isConfigured(): Boolean = isFirebaseConfigured()

    /** Checks whether Firebase configuration or injected test providers are available without initializing the SDK. */
    fun isFirebaseConfigured(): Boolean = hasStaticFirebaseConfig()

    private fun getFirestore(): FirebaseFirestore? {
        if (firestoreProvider != null) return firestoreProvider.invoke()
        return if (hasStaticFirebaseConfig() && ensureFirebaseInitialized()) {
            try { FirebaseFirestore.getInstance() } catch (_: Exception) { null }
        } else null
    }

    private fun getAuth(): FirebaseAuth? {
        if (authProvider != null) return authProvider.invoke()
        return if (hasStaticFirebaseConfig() && ensureFirebaseInitialized()) {
            try { FirebaseAuth.getInstance() } catch (_: Exception) { null }
        } else null
    }

    /** Ensures an anonymous Firebase Auth session is active before writing to Firestore. */
    override suspend fun ensureAuthenticated(): Boolean = withContext(Dispatchers.IO) {
        if (isAuthenticated) return@withContext true
        val checker = customAuthChecker
        if (checker != null) {
            val ok = try { checker.invoke() } catch (_: Exception) { false }
            if (ok) {
                isAuthenticated = true
                _syncStatus.value = "Authenticated anonymously with Firebase"
            } else {
                _syncStatus.value = "Firebase authentication rejected"
            }
            return@withContext ok
        }
        val auth = getAuth() ?: run {
            _syncStatus.value = "Firebase not configured (local storage)"
            return@withContext false
        }

        if (auth.currentUser != null) {
            isAuthenticated = true
            _syncStatus.value = "Authenticated anonymously"
            return@withContext true
        }

        if (isAuthenticating.compareAndSet(false, true)) {
            try {
                auth.signInAnonymously().await()
                isAuthenticated = true
                _syncStatus.value = "Authenticated anonymously with Firebase"
                return@withContext true
            } catch (e: Exception) {
                _syncStatus.value = "Firebase login error: ${e.message}"
                return@withContext false
            } finally {
                isAuthenticating.set(false)
            }
        }
        return@withContext false
    }

    /** Returns true when the device currently has an active Wi-Fi network transport or test override. */
    fun isWifiConnected(): Boolean {
        wifiChecker?.let { return it.invoke() }
        val ctx = context ?: return false
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val network = cm.activeNetwork ?: return false
        val capabilities = cm.getNetworkCapabilities(network) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }

    /** Constants and Firestore schema validation helpers for [FirebaseResearchSync]. */
    companion object {
        /** Default minimum interval between automatic background Firestore sync attempts (30 minutes). */
        const val DEFAULT_BATCH_SYNC_INTERVAL_MS = 30 * 60 * 1000L // 30 minutes
        /** Randomization jitter window subtracted or added around the automatic sync interval (5 minutes). */
        const val JITTER_WINDOW_MS = 5 * 60 * 1000L                // +/- 5 minutes
        /** SharedPreferences file name used to persist sync timestamps and uploaded session IDs. */
        const val PREFS_NAME = "pqchat_firebase_research_sync"
        /** SharedPreferences key storing the last automatic sync epoch timestamp in milliseconds. */
        const val KEY_LAST_AUTO_SYNC_MS = "last_auto_sync_ms"

        /** SharedPreferences key storing the monotonic non-timestamped upload batch counter. */
        const val KEY_UPLOAD_SEQ = "upload_seq"
        /** SharedPreferences key storing the bounded set of previously uploaded session IDs. */
        const val KEY_SYNCED_SESSION_IDS = "synced_session_ids"
        /** Maximum number of uploaded session IDs retained in SharedPreferences. */
        const val MAX_STORED_SESSION_IDS = 200
        /** Expected research payload schema version enforced by Firestore security rules. */
        const val EXPECTED_SCHEMA_VERSION = 2
        /** Minimum accepted epoch timestamp in milliseconds required by Firestore schema validation. */
        const val MIN_VALID_TIMESTAMP_MS = 1_700_000_000_000L
        /** Maximum allowed size in bytes for a compressed research bundle embedded in a Firestore document. */
        const val MAX_BUNDLE_ZIP_BYTES = 700_000L
        /** Target maximum size in bytes per ZIP chunk before Base64 encoding for Firestore upload. */
        const val MAX_CHUNK_ZIP_BYTES = 550_000L
        /** Maximum allowed length in characters for the Base64-encoded ZIP bundle field. */
        const val MAX_BUNDLE_BASE64_CHARS = 950_000

        private val REQUIRED_TOP_LEVEL_KEYS = setOf(
            "sessionId",
            "timestamp",
            "deviceInfo",
            "metrics",
            "schemaVersion"
        )
        private val REQUIRED_DEVICE_INFO_KEYS = setOf(
            "sessionId",
            "deviceModel",
            "androidVersion",
            "appVersion",
            "versionCode"
        )
        private val REQUIRED_METRICS_KEYS = setOf(
            "totalEvents",
            "firstSendCount",
            "ownRepublishCount",
            "crowdRepublishCount",
            "packetsReceivedCount",
            "ttlSamplesCount"
        )
        private val FORBIDDEN_REMOTE_KEYS = setOf(
            "targetPrefix",
            "target_prefix",
            "groupIdPrefix",
            "group_id_prefix",
            "groupId",
            "group_id",
            "messagePrefix",
            "message_prefix",
            "timestampEpochMs",
            "timestamp_epoch_ms",
            "isoTimestamp",
            "iso_timestamp",
            "isoCreatedAt",
            "createdEpochMs"
        )
        private val EXACT_TIME_REGEX = Regex("(?<!\\d)\\d{2}:\\d{2}:\\d{2}(?!\\d)")

        /** Truncates an epoch millisecond timestamp to its coarse UTC hour bucket while staying above [MIN_VALID_TIMESTAMP_MS]. */
        fun coarseHourBucketMs(epochMs: Long): Long = ((epochMs / 3_600_000L) * 3_600_000L).coerceAtLeast(MIN_VALID_TIMESTAMP_MS + 1L)

        /**
         * Verifies that a remote aggregate upload contains NO raw CSV ZIP bundles, NO DHT/group/message
         * prefixes, NO exact event timestamps, and NO `HH:mm:ss` wall-clock strings.
         */
        fun validateRemoteAggregatePrivacy(documentData: Map<String, Any?>): Pair<Boolean, String?> {
            val metrics = documentData["metrics"] as? Map<*, *>
                ?: return false to "metrics must be a Map"
            val rawBase64 = metrics["bundleZipBase64"] as? String
            if (!rawBase64.isNullOrEmpty()) {
                return false to "Raw CSV ZIP bundles are prohibited in standard remote aggregate uploads"
            }
            val zipSize = asIntegralLong(metrics["bundleZipSizeBytes"]) ?: 0L
            if (zipSize > 0L) {
                return false to "Non-zero bundleZipSizeBytes ($zipSize) is prohibited in standard remote aggregate uploads"
            }
            val fileChecksums = metrics["fileChecksums"] as? Map<*, *>
            if (fileChecksums != null && fileChecksums.isNotEmpty()) {
                return false to "Raw file checksum maps are prohibited in standard remote aggregate uploads"
            }
            fun scan(node: Any?, path: String): String? {
                when (node) {
                    is Map<*, *> -> {
                        for ((k, v) in node) {
                            val keyName = k?.toString() ?: continue
                            if (keyName in FORBIDDEN_REMOTE_KEYS) {
                                return "Forbidden linkable or exact-timestamp key '$path.$keyName' in remote aggregate payload"
                            }
                            scan(v, "$path.$keyName")?.let { return it }
                        }
                    }

                    is Iterable<*> -> {
                        node.forEachIndexed { idx, item ->
                            scan(item, "$path[$idx]")?.let { return it }
                        }
                    }

                    is String -> {
                        if (EXACT_TIME_REGEX.containsMatchIn(node)) {
                            return "Exact wall-clock timestamp detected at '$path' in remote aggregate payload"
                        }
                    }
                }
                return null
            }
            scan(documentData["deviceInfo"], "deviceInfo")?.let { return false to it }
            scan(metrics, "metrics")?.let { return false to it }
            return true to null
        }

        private fun asIntegralLong(value: Any?): Long? = when (value) {
            is Long -> value
            is Int -> value.toLong()
            is Short -> value.toLong()
            is Byte -> value.toLong()
            else -> null
        }

        /**
         * Validates a Firestore document payload against `firestore.rules` schema constraints.
         * Returns Pair(true, null) if valid, or Pair(false, diagnosticReason) otherwise.
         */
        fun validatePayloadWithReason(documentData: Map<String, Any?>): Pair<Boolean, String?> {
            if (!documentData.keys.containsAll(REQUIRED_TOP_LEVEL_KEYS) ||
                documentData.keys.size != REQUIRED_TOP_LEVEL_KEYS.size
            ) {
                return false to "Top-level keys must match exactly $REQUIRED_TOP_LEVEL_KEYS (found ${documentData.keys})"
            }

            val sessionId = documentData["sessionId"] as? String
                ?: return false to "sessionId must be a String"
            if (sessionId.length !in 8..64) {
                return false to "sessionId length must be between 8 and 64 (was ${sessionId.length})"
            }

            val timestamp = asIntegralLong(documentData["timestamp"])
                ?: return false to "timestamp must be an integer"
            if (timestamp <= MIN_VALID_TIMESTAMP_MS) {
                return false to "timestamp must be > $MIN_VALID_TIMESTAMP_MS (was $timestamp)"
            }

            val schemaVersion = asIntegralLong(documentData["schemaVersion"])
                ?: return false to "schemaVersion must be an integer"
            if (schemaVersion != EXPECTED_SCHEMA_VERSION.toLong()) {
                return false to "schemaVersion must be $EXPECTED_SCHEMA_VERSION (was $schemaVersion)"
            }

            val deviceInfo = documentData["deviceInfo"] as? Map<*, *>
                ?: return false to "deviceInfo must be a Map"
            if (!deviceInfo.keys.containsAll(REQUIRED_DEVICE_INFO_KEYS)) {
                return false to "deviceInfo missing required keys: ${REQUIRED_DEVICE_INFO_KEYS - deviceInfo.keys}"
            }
            if (deviceInfo["deviceModel"] !is String) {
                return false to "deviceInfo.deviceModel must be a String"
            }
            if (asIntegralLong(deviceInfo["androidVersion"]) == null) {
                return false to "deviceInfo.androidVersion must be an integer"
            }
            if (asIntegralLong(deviceInfo["versionCode"]) == null) {
                return false to "deviceInfo.versionCode must be an integer"
            }

            val metrics = documentData["metrics"] as? Map<*, *>
                ?: return false to "metrics must be a Map"
            if (!metrics.keys.containsAll(REQUIRED_METRICS_KEYS)) {
                return false to "metrics missing required keys: ${REQUIRED_METRICS_KEYS - metrics.keys}"
            }

            val totalEvents = asIntegralLong(metrics["totalEvents"])
                ?: return false to "metrics.totalEvents must be an integer"
            if (totalEvents < 0L) {
                return false to "metrics.totalEvents must be >= 0 (was $totalEvents)"
            }

            for (counterKey in REQUIRED_METRICS_KEYS) {
                if (counterKey == "totalEvents") continue
                if (asIntegralLong(metrics[counterKey]) == null) {
                    return false to "metrics.$counterKey must be an integer"
                }
            }

            if (metrics.containsKey("bundleZipSizeBytes")) {
                val zipSize = asIntegralLong(metrics["bundleZipSizeBytes"])
                    ?: return false to "metrics.bundleZipSizeBytes must be an integer"
                if (zipSize < 0L || zipSize > MAX_BUNDLE_ZIP_BYTES) {
                    return false to "metrics.bundleZipSizeBytes must be in 0..$MAX_BUNDLE_ZIP_BYTES (was $zipSize)"
                }
            }

            if (metrics.containsKey("bundleZipBase64")) {
                val base64 = metrics["bundleZipBase64"] as? String
                    ?: return false to "metrics.bundleZipBase64 must be a String"
                if (base64.length > MAX_BUNDLE_BASE64_CHARS) {
                    return false to "metrics.bundleZipBase64 length exceeds $MAX_BUNDLE_BASE64_CHARS (was ${base64.length})"
                }
            }

            if (TransportMeasurement.FIREBASE_KEY in metrics &&
                !validateExactTransportMetrics(metrics[TransportMeasurement.FIREBASE_KEY])
            ) {
                return false to "Invalid exact transport metrics"
            }

            return true to null
        }

        private fun validateExactTransportMetrics(value: Any?): Boolean {
            val series = value as? Map<*, *> ?: return false
            if (series.isEmpty()) return false
            return series.all { (key, rawTotals) ->
                if (key !in TransportMeasurement.firebaseSeriesKeys) return@all false
                val totals = rawTotals as? Map<*, *> ?: return@all false
                if (totals.keys != setOf("count", "outcomes", "successes", "durationNs", "handoffNs")) return@all false
                val count = asIntegralLong(totals["count"]) ?: return@all false
                val outcomes = asIntegralLong(totals["outcomes"]) ?: return@all false
                val successes = asIntegralLong(totals["successes"]) ?: return@all false
                val duration = asIntegralLong(totals["durationNs"]) ?: return@all false
                val handoff = asIntegralLong(totals["handoffNs"]) ?: return@all false
                count > 0L && outcomes in 0..count && successes in 0..outcomes && duration >= 0L && handoff in 0..duration
            }
        }

        /**
         * Returns true if [documentData] strictly satisfies `firestore.rules` validation checks.
         */
        fun validatePayloadAgainstFirestoreRules(documentData: Map<String, Any?>): Boolean =
            validatePayloadWithReason(documentData).first
    }

    /**
     * Validates [documentData] against `firestore.rules` constraints prior to network submission.
     */
    fun validatePayloadAgainstRules(documentData: Map<String, Any?>): Boolean =
        validatePayloadAgainstFirestoreRules(documentData)

    /**
     * Checks whether environmental conditions permit safe delayed batch synchronization.
     * Guaranteed protection against timing side-channels and measurement distortion:
     * 1. Never transmit during active radio profiling or loopback benchmarks.
     * 2. Require Wi-Fi connection for automated background batch syncing.
     */
    override fun isSafeToSync(isProfilingActive: Boolean): Boolean {
        if (isProfilingActive) return false
        return isWifiConnected()
    }

    /**
     * Synchronizes the research session metrics and optional compressed payload directly to Cloud Firestore.
     * Complies with `firestore.rules` requirements:
     * - `request.auth != null`
     * - Contains keys: `['sessionId', 'timestamp', 'deviceInfo', 'metrics', 'schemaVersion']`
     * - `metrics` is a Map
     * - Document size strictly capped well below 1 MB.
     *
     * @param sessionId anonymous session identifier
     * @param deviceInfo device metadata (model, android version, app version)
     * @param metrics aggregated statistics, survival rates, RTT percentiles and checksums
     * @param isManual true if user explicitly triggered sync via Settings/Diagnostics (bypasses timer/Wi-Fi restrictions)
     */
    suspend fun syncResearchSession(
        sessionId: String,
        deviceInfo: Map<String, Any>,
        metrics: Map<String, Any>,
        isManual: Boolean = false,
        isConsentStillValid: () -> Boolean = { true }
    ): Boolean = withContext(Dispatchers.IO) {
        if (!isConsentStillValid() || (!isManual && TransportMeasurement.FIREBASE_KEY in metrics)) {
            return@withContext false
        }
        if (!isFirebaseConfigured()) {
            _syncStatus.value = "Local storage active (Firebase not configured)"
            return@withContext false
        }

        val now = clockProvider()
        if (!isManual) {
            // Rate-limit: at most once every 30 minutes with jitter window
            val minInterval = DEFAULT_BATCH_SYNC_INTERVAL_MS - JITTER_WINDOW_MS
            val lastSync = getLastAutoSyncTimestamp()
            if (lastSync > 0L && now - lastSync < minInterval) {
                return@withContext false
            }
            // Strict check: no active radio profiling and Wi-Fi only
            if (!isSafeToSync()) {
                return@withContext false
            }
        }

        val coarseTimestamp = coarseHourBucketMs(now)
        val documentData = mapOf(
            "sessionId" to sessionId,
            "timestamp" to coarseTimestamp,
            "deviceInfo" to deviceInfo,
            "metrics" to metrics,
            "schemaVersion" to EXPECTED_SCHEMA_VERSION
        )

        val (isValid, validationError) = validatePayloadWithReason(documentData)
        if (!isValid) {
            _syncStatus.value = "Payload validation failed: $validationError"
            return@withContext false
        }

        val (isPrivacySafe, privacyError) = validateRemoteAggregatePrivacy(documentData)
        if (!isPrivacySafe) {
            _syncStatus.value = "Privacy guard rejected payload: $privacyError"
            return@withContext false
        }

        if (!isConsentStillValid() || !ensureAuthenticated() || !isConsentStillValid()) {
            return@withContext false
        }

        val docId = allocateBaseDocId(sessionId)
        _syncStatus.value = "Saving metrics to Cloud Firestore..."
        val ok = writeFirestoreDocument(docId, sessionId, documentData)
        if (ok) {
            recordSuccessfulSync(sessionId, now)
            _syncStatus.value = "Successfully synchronized with Cloud Firestore"
        }
        return@withContext ok
    }

    /**
     * Synchronizes a multi-part remote research session across sequential `research_sessions` documents,
     * enforcing coarse hour-bucketed timestamps and aggregate-only privacy validation before upload.
     */
    override suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean,
        isConsentStillValid: () -> Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        if (!isConsentStillValid()) {
            _syncStatus.value = "Upload cancelled: consent revoked"
            return@withContext false
        }
        if (payloads.isEmpty() || (!isManual && payloads.any { TransportMeasurement.FIREBASE_KEY in it.second })) {
            return@withContext false
        }
        if (payloads.size == 1) {
            if (!isConsentStillValid()) {
                _syncStatus.value = "Upload cancelled: consent revoked"
                return@withContext false
            }
            return@withContext syncResearchSession(
                sessionId = sessionId,
                deviceInfo = payloads[0].first,
                metrics = payloads[0].second,
                isManual = isManual,
                isConsentStillValid = isConsentStillValid
            )
        }

        if (!isFirebaseConfigured()) {
            _syncStatus.value = "Local storage active (Firebase not configured)"
            return@withContext false
        }

        val now = clockProvider()
        if (!isManual) {
            val minInterval = DEFAULT_BATCH_SYNC_INTERVAL_MS - JITTER_WINDOW_MS
            val lastSync = getLastAutoSyncTimestamp()
            if (lastSync > 0L && now - lastSync < minInterval) {
                return@withContext false
            }
            if (!isSafeToSync()) {
                return@withContext false
            }
        }

        val coarseTimestamp = coarseHourBucketMs(now)
        // Pre-flight validate every chunk document before transmitting any part
        val preparedDocs = payloads.mapIndexed { idx, (deviceInfo, metrics) ->
            val docData = mapOf(
                "sessionId" to sessionId,
                "timestamp" to coarseTimestamp,
                "deviceInfo" to deviceInfo,
                "metrics" to metrics,
                "schemaVersion" to EXPECTED_SCHEMA_VERSION
            )
            val (isValid, validationError) = validatePayloadWithReason(docData)
            if (!isValid) {
                _syncStatus.value = "Chunk ${idx + 1} payload validation failed: $validationError"
                return@withContext false
            }
            val (isPrivacySafe, privacyError) = validateRemoteAggregatePrivacy(docData)
            if (!isPrivacySafe) {
                _syncStatus.value = "Chunk ${idx + 1} privacy guard rejected payload: $privacyError"
                return@withContext false
            }
            docData
        }

        if (!isConsentStillValid()) {
            _syncStatus.value = "Upload cancelled: consent revoked"
            return@withContext false
        }
        if (!ensureAuthenticated()) {
            return@withContext false
        }

        val baseDocId = allocateBaseDocId(sessionId)
        val total = preparedDocs.size
        for ((idx, docData) in preparedDocs.withIndex()) {
            if (!isConsentStillValid()) {
                _syncStatus.value = "Upload cancelled: consent revoked"
                return@withContext false
            }
            val partNum = idx + 1
            val docId = if (partNum == 1) baseDocId else "${baseDocId}_part${partNum}_of_${total}"
            _syncStatus.value = "Saving chunk $partNum/$total to Cloud Firestore..."
            val ok = writeFirestoreDocument(docId, "${sessionId}_part${partNum}_of_${total}", docData)
            if (!ok) {
                return@withContext false
            }
        }

        recordSuccessfulSync(sessionId, now)
        _syncStatus.value = "Successfully synchronized $total chunks with Cloud Firestore"
        return@withContext true
    }

    private suspend fun writeFirestoreDocument(
        docId: String,
        fallbackPrefix: String,
        documentData: Map<String, Any>
    ): Boolean {
        val customWriter = customDocumentWriter
        if (customWriter != null) {
            return try {
                val ok = customWriter.invoke(docId, documentData)
                if (!ok) {
                    _syncStatus.value = "Firestore write rejected"
                }
                ok
            } catch (e: Exception) {
                _syncStatus.value = "Firestore write error: ${e.message}"
                false
            }
        }

        val firestore = getFirestore() ?: run {
            _syncStatus.value = "Firestore unavailable"
            return false
        }

        return try {
            try {
                firestore.collection("research_sessions")
                    .document(docId)
                    .set(documentData)
                    .await()
            } catch (_: Exception) {
                val fallbackId = "${fallbackPrefix}_r${uploadSeq.incrementAndGet()}"
                firestore.collection("research_sessions")
                    .document(fallbackId)
                    .set(documentData)
                    .await()
            }
            true
        } catch (e: Exception) {
            _syncStatus.value = "Firestore write error: ${e.message}"
            false
        }
    }

    /** Cancels background synchronization coroutines managed by this instance. */
    override fun stop() {
        scope.cancel()
    }
}
