package org.pqchat.dht.research

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Optional remote synchronization of research sessions collected with explicit upload consent. */
interface ResearchSync {
    val syncStatus: StateFlow<String>
    suspend fun ensureAuthenticated(): Boolean
    fun isConfigured(): Boolean
    fun isSafeToSync(isProfilingActive: Boolean = false): Boolean
    suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean = false,
        isConsentStillValid: () -> Boolean = { true }
    ): Boolean
    fun stop()
}

/**
 * Default zero-Google-dependency receiver used when Firebase is disabled, unconfigured,
 * or absent on devices without Google Play Services.
 */
class NoOpResearchSync : ResearchSync {
    private val _syncStatus = MutableStateFlow("Local-only mode (no remote receiver configured)")
    override val syncStatus: StateFlow<String> = _syncStatus.asStateFlow()

    override suspend fun ensureAuthenticated(): Boolean = false
    override fun isConfigured(): Boolean = false
    override fun isSafeToSync(isProfilingActive: Boolean): Boolean = false

    override suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean,
        isConsentStillValid: () -> Boolean
    ): Boolean = false

    override fun stop() {}
}

/**
 * Resolves the optional remote telemetry receiver.
 * Firebase is strictly optional: if unavailable or unconfigured, falls back to [NoOpResearchSync]
 * so full chat and local export work without any Google services.
 */
object OptionalResearchSyncFactory {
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
