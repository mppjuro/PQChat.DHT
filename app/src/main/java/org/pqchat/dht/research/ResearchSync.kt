package org.pqchat.dht.research

import kotlinx.coroutines.flow.StateFlow

/** Optional remote synchronization of research sessions collected with cloud consent. */
interface ResearchSync {
    val syncStatus: StateFlow<String>
    suspend fun ensureAuthenticated(): Boolean
    fun isConfigured(): Boolean
    fun isSafeToSync(isProfilingActive: Boolean = false): Boolean
    suspend fun syncResearchSessionChunks(
        sessionId: String,
        payloads: List<Pair<Map<String, Any>, Map<String, Any>>>,
        isManual: Boolean = false
    ): Boolean
    fun stop()
}
