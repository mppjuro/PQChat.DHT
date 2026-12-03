package org.pqchat.dht.research

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Optional remote synchronization of research sessions collected with explicit upload consent. */
interface ResearchSync {
    /** Observable status message describing the current remote synchronization state. */
    val syncStatus: StateFlow<String>

    /** Ensures an authenticated session exists with the remote backend, returning true on success. */
    suspend fun ensureAuthenticated(): Boolean

    /** Returns true when a remote synchronization backend is configured and available. */
    fun isConfigured(): Boolean

    /** Returns true when environmental conditions (such as Wi-Fi and idle profiler) allow background sync. */
    fun isSafeToSync(isProfilingActive: Boolean = false): Boolean

    /** Uploads one or more chunked session payloads when [isConsentStillValid] remains true. */
    suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean = false,
        isConsentStillValid: () -> Boolean = { true }
    ): Boolean

    /** Cancels background synchronization coroutines and releases resources. */
    fun stop()
}

/**
 * Default zero-Google-dependency receiver used when Firebase is disabled, unconfigured,
 * or absent on devices without Google Play Services.
 */
class NoOpResearchSync : ResearchSync {
    private val _syncStatus = MutableStateFlow("Local-only mode (no remote receiver configured)")
    /** Observable status flow fixed to local-only mode. */
    override val syncStatus: StateFlow<String> = _syncStatus.asStateFlow()

    /** Always returns false because no remote backend is configured. */
    override suspend fun ensureAuthenticated(): Boolean = false

    /** Always returns false because remote sync is disabled in no-op mode. */
    override fun isConfigured(): Boolean = false

    /** Always returns false because no remote backend is available for synchronization. */
    override fun isSafeToSync(isProfilingActive: Boolean): Boolean = false

    /** Always returns false without transmitting any telemetry payloads. */
    override suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean,
        isConsentStillValid: () -> Boolean
    ): Boolean = false

    /** No-op cleanup for the local-only synchronization receiver. */
    override fun stop() {}
}

/**
 * Resolves the optional remote telemetry receiver.
 * Firebase is strictly optional: if unavailable or unconfigured, falls back to [NoOpResearchSync]
 * so full chat and local export work without any Google services.
 */
object OptionalResearchSyncFactory {
    /** Creates a [ResearchSync] implementation, falling back to [NoOpResearchSync] if Firebase is disabled or unconfigured. */
    fun create(context: Context? = null, enableFirebaseReceiver: Boolean = true): ResearchSync {
        if (!enableFirebaseReceiver) return NoOpResearchSync()
        return try {
            val candidate = FirebaseResearchSync(context)
            if (candidate.isConfigured()) candidate else NoOpResearchSync()
        } catch (_: Throwable) {
            NoOpResearchSync()
        }
    }
}
