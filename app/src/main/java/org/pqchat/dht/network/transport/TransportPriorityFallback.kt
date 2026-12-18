package org.pqchat.dht.network.transport

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Direction of automatic transport fallback executed when a primary transport path fails
 * or is bypassed due to lack of peers or an open circuit breaker.
 */
enum class FallbackDirection {
    /** No fallback transition is configured or required for this route. */
    NONE,

    /** Mainline BEP-44 DHT primary failed over to libp2p direct streams (with Kademlia fallback). */
    DHT_TO_LIBP2P_DIRECT,

    /** Direct libp2p stream primary failed over to 900-byte chunked Mainline BEP-44 DHT storage. */
    LIBP2P_TO_CHUNKED_DHT
}

/**
 * Execution plan produced by [TransportPriorityFallback] before dispatching an outbound
 * or inbound transport operation.
 */
data class TransportRoutePlan(
    /** Effective [TransportPathPreference] resolved from global mode and per-packet policy. */
    val preference: TransportPathPreference,
    /** Primary backend assigned to execute the operation when healthy. */
    val primaryBackend: TransportBackend,
    /** Fallback backend to attempt if the primary fails or is bypassed, or null if disabled. */
    val fallbackBackend: TransportBackend?,
    /** True if the primary backend should be attempted before the fallback backend. */
    val tryPrimaryFirst: Boolean,
    /** True if this attempt constitutes a periodic half-open recovery probe against a degraded backend. */
    val probeDue: Boolean,
    /** Pre-classified reason when [tryPrimaryFirst] is false (e.g., [TransportFailureReason.NO_PEERS]). */
    val skipReason: TransportFailureReason = TransportFailureReason.NONE,
    /** Semantic direction of fallback if the primary backend fails or is bypassed. */
    val fallbackDirection: FallbackDirection = FallbackDirection.NONE,
    /** True if libp2p direct streams (`/pqchat/direct/1.0.0`) should be prioritized on the libp2p leg. */
    val preferDirectLibp2pStream: Boolean = false,
    /** True if fallback to Mainline BEP-44 DHT requires chunked 900-byte records. */
    val useChunkedDhtFallback: Boolean = false
)

/**
 * Bidirectional transport routing and circuit-breaker fallback coordinator used by
 * [DualStackDhtClient].
 *
 * Manages both routing directions cleanly:
 * - **Direction 1 (Text & Handshakes):** Mainline BEP-44 DHT primary with automatic failover to
 *   libp2p direct streams (and Kademlia `PUT_VALUE` fallback) on authorization errors, timeouts,
 *   empty routing tables (`NO_PEERS`), ISP blocks, or network errors.
 * - **Direction 2 (Media & Large Payloads):** Direct libp2p stream primary with lazy fallback to
 *   `ChunkingEngine` 900-byte chunking in Mainline BEP-44 DHT only when direct libp2p delivery
 *   cannot be established.
 *
 * Strictly forbids fallback on [TransportFailureReason.TOR_BLOCKED] to preserve fail-closed Tor
 * anonymity guarantees across both stacks.
 */
class TransportPriorityFallback(
    private val failoverThreshold: Int = DEFAULT_FAILOVER_THRESHOLD,
    private val probeIntervalMs: Long = DEFAULT_PROBE_INTERVAL_MS,
    private val clockProvider: () -> Long = { System.currentTimeMillis() }
) {
    /** Default circuit-breaker thresholds and recovery probe intervals for [TransportPriorityFallback]. */
    companion object {
        /** Consecutive failures required to open a backend's circuit breaker. */
        const val DEFAULT_FAILOVER_THRESHOLD = 3

        /** Minimum interval in milliseconds between half-open recovery probes to a degraded backend. */
        const val DEFAULT_PROBE_INTERVAL_MS = 60_000L
    }

    private val _isPrimaryDhtDegraded = MutableStateFlow(false)
    /** Whether the primary Mainline BEP-44 DHT backend is currently marked degraded. */
    val isPrimaryDhtDegraded: StateFlow<Boolean> = _isPrimaryDhtDegraded.asStateFlow()

    private val _primaryFailoverCount = MutableStateFlow(0)
    /** Total number of times the Mainline BEP-44 DHT circuit breaker has tripped open. */
    val primaryFailoverCount: StateFlow<Int> = _primaryFailoverCount.asStateFlow()

    private val _primaryRecoveryCount = MutableStateFlow(0)
    /** Total number of times the Mainline BEP-44 DHT backend recovered from degraded state. */
    val primaryRecoveryCount: StateFlow<Int> = _primaryRecoveryCount.asStateFlow()

    private val _isLibp2pDegraded = MutableStateFlow(false)
    /** Whether the direct libp2p backend is currently marked degraded. */
    val isLibp2pDegraded: StateFlow<Boolean> = _isLibp2pDegraded.asStateFlow()

    private val _libp2pFailoverCount = MutableStateFlow(0)
    /** Total number of times the direct libp2p circuit breaker has tripped open. */
    val libp2pFailoverCount: StateFlow<Int> = _libp2pFailoverCount.asStateFlow()

    private val _libp2pRecoveryCount = MutableStateFlow(0)
    /** Total number of times the direct libp2p backend recovered from degraded state. */
    val libp2pRecoveryCount: StateFlow<Int> = _libp2pRecoveryCount.asStateFlow()

    private val consecutivePrimaryFailures = AtomicInteger(0)
    private val lastPrimaryProbeMs = AtomicLong(0L)
    private val consecutiveLibp2pFailures = AtomicInteger(0)
    private val lastLibp2pProbeMs = AtomicLong(0L)

    /**
     * Resolves the effective [TransportPathPreference] for [packetType] given the active global
     * [mode] and per-packet [policy].
     */
    fun resolvePreference(
        mode: TransportMode,
        policy: TransportPriorityPolicy,
        packetType: TransportPacketType
    ): TransportPathPreference = when (mode) {
        TransportMode.MAINLINE_BEP44_ONLY -> TransportPathPreference.DHT_ONLY

        TransportMode.LIBP2P_ONLY -> TransportPathPreference.LIBP2P_ONLY

        TransportMode.DUAL_STACK_RACE -> TransportPathPreference.DUAL_STACK_RACE

        TransportMode.AUTO_FALLBACK,
        TransportMode.PRIORITY_ROUTED -> policy.preferenceFor(packetType)
    }

    /**
     * Returns true when media payloads for [packetType] should attempt unchunked direct libp2p
     * streaming before falling back to chunked Mainline DHT storage.
     */
    fun shouldAttemptDirectMediaFirst(
        mode: TransportMode,
        policy: TransportPriorityPolicy,
        packetType: TransportPacketType,
        torBlocked: Boolean
    ): Boolean {
        if (torBlocked) return false
        val preference = resolvePreference(mode, policy, packetType)
        return preference == TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK ||
            preference == TransportPathPreference.LIBP2P_ONLY
    }

    /**
     * Normalizes an error description, timeout flag, and active peer count into a [TransportFailureReason].
     */
    fun classifyFailure(
        errorMessage: String?,
        timedOut: Boolean = false,
        activePeerCount: Int = -1
    ): TransportFailureReason = classifyTransportFailure(
        errorMessage = errorMessage,
        timedOut = timedOut,
        activePeerCount = activePeerCount
    )

    /**
     * Returns true if automatic fallback to a secondary backend is permitted after [reason].
     * Always returns false when [reason] is [TransportFailureReason.TOR_BLOCKED] or when no
     * fallback backend is available.
     */
    fun shouldTriggerFallback(reason: TransportFailureReason, hasFallbackBackend: Boolean): Boolean =
        hasFallbackBackend && reason != TransportFailureReason.TOR_BLOCKED

    /**
     * Computes an execution plan for Direction 1 (`DHT -> libp2p Direct`) operations, bypassing
     * Mainline DHT immediately when zero DHT peers are available or the circuit breaker is open.
     */
    fun planDhtPrimaryExecution(
        preference: TransportPathPreference,
        primaryAvailable: Boolean,
        secondaryAvailable: Boolean,
        nowMs: Long = clockProvider()
    ): TransportRoutePlan {
        val degraded = _isPrimaryDhtDegraded.value
        val probeDue = degraded && (nowMs - lastPrimaryProbeMs.get()) >= probeIntervalMs

        if (!primaryAvailable && secondaryAvailable) {
            return TransportRoutePlan(
                preference = preference,
                primaryBackend = TransportBackend.MAINLINE_BEP44,
                fallbackBackend = TransportBackend.LIBP2P_KADEMLIA,
                tryPrimaryFirst = false,
                probeDue = false,
                skipReason = TransportFailureReason.NO_PEERS,
                fallbackDirection = FallbackDirection.DHT_TO_LIBP2P_DIRECT,
                preferDirectLibp2pStream = true,
                useChunkedDhtFallback = false
            )
        }

        if (degraded && !probeDue && secondaryAvailable) {
            return TransportRoutePlan(
                preference = preference,
                primaryBackend = TransportBackend.MAINLINE_BEP44,
                fallbackBackend = TransportBackend.LIBP2P_KADEMLIA,
                tryPrimaryFirst = false,
                probeDue = false,
                skipReason = TransportFailureReason.NETWORK_ERROR,
                fallbackDirection = FallbackDirection.DHT_TO_LIBP2P_DIRECT,
                preferDirectLibp2pStream = true,
                useChunkedDhtFallback = false
            )
        }

        return TransportRoutePlan(
            preference = preference,
            primaryBackend = TransportBackend.MAINLINE_BEP44,
            fallbackBackend = TransportBackend.LIBP2P_KADEMLIA,
            tryPrimaryFirst = true,
            probeDue = probeDue,
            skipReason = TransportFailureReason.NONE,
            fallbackDirection = FallbackDirection.DHT_TO_LIBP2P_DIRECT,
            preferDirectLibp2pStream = true,
            useChunkedDhtFallback = false
        )
    }

    /**
     * Computes an execution plan for Direction 2 (`libp2p Direct -> Chunked DHT`) operations,
     * bypassing direct libp2p immediately when no direct/active libp2p peer exists or the libp2p
     * circuit breaker is open.
     */
    fun planLibp2pPrimaryExecution(
        preference: TransportPathPreference,
        libp2pAvailable: Boolean,
        dhtAvailable: Boolean,
        nowMs: Long = clockProvider()
    ): TransportRoutePlan {
        val degraded = _isLibp2pDegraded.value
        val probeDue = degraded && (nowMs - lastLibp2pProbeMs.get()) >= probeIntervalMs

        if (!libp2pAvailable && dhtAvailable) {
            return TransportRoutePlan(
                preference = preference,
                primaryBackend = TransportBackend.LIBP2P_KADEMLIA,
                fallbackBackend = TransportBackend.MAINLINE_BEP44,
                tryPrimaryFirst = false,
                probeDue = false,
                skipReason = TransportFailureReason.NO_PEERS,
                fallbackDirection = FallbackDirection.LIBP2P_TO_CHUNKED_DHT,
                preferDirectLibp2pStream = true,
                useChunkedDhtFallback = true
            )
        }

        if (degraded && !probeDue && dhtAvailable) {
            return TransportRoutePlan(
                preference = preference,
                primaryBackend = TransportBackend.LIBP2P_KADEMLIA,
                fallbackBackend = TransportBackend.MAINLINE_BEP44,
                tryPrimaryFirst = false,
                probeDue = false,
                skipReason = TransportFailureReason.NETWORK_ERROR,
                fallbackDirection = FallbackDirection.LIBP2P_TO_CHUNKED_DHT,
                preferDirectLibp2pStream = true,
                useChunkedDhtFallback = true
            )
        }

        return TransportRoutePlan(
            preference = preference,
            primaryBackend = TransportBackend.LIBP2P_KADEMLIA,
            fallbackBackend = TransportBackend.MAINLINE_BEP44,
            tryPrimaryFirst = true,
            probeDue = probeDue,
            skipReason = TransportFailureReason.NONE,
            fallbackDirection = FallbackDirection.LIBP2P_TO_CHUNKED_DHT,
            preferDirectLibp2pStream = true,
            useChunkedDhtFallback = true
        )
    }

    /** Records the timestamp of a half-open recovery probe to Mainline BEP-44 DHT. */
    fun markPrimaryProbeAttempted(nowMs: Long = clockProvider()) {
        lastPrimaryProbeMs.set(nowMs)
    }

    /** Records the timestamp of a half-open recovery probe to direct libp2p. */
    fun markLibp2pProbeAttempted(nowMs: Long = clockProvider()) {
        lastLibp2pProbeMs.set(nowMs)
    }

    /**
     * Records a Mainline BEP-44 DHT failure and trips the circuit breaker when the failure
     * threshold is reached and [secondaryAvailable] is true. Returns true if the breaker tripped
     * on this call.
     */
    fun recordPrimaryFailure(secondaryAvailable: Boolean): Boolean {
        val count = consecutivePrimaryFailures.incrementAndGet()
        if (count >= failoverThreshold && !_isPrimaryDhtDegraded.value && secondaryAvailable) {
            _isPrimaryDhtDegraded.value = true
            lastPrimaryProbeMs.set(clockProvider())
            _primaryFailoverCount.value += 1
            return true
        }
        return false
    }

    /**
     * Clears Mainline BEP-44 DHT degradation counters and returns true if the circuit breaker
     * transitioned from degraded to healthy.
     */
    fun recordPrimaryRecovery(): Boolean {
        val wasDegraded = _isPrimaryDhtDegraded.getAndSetFalse()
        consecutivePrimaryFailures.set(0)
        if (wasDegraded) {
            _primaryRecoveryCount.value += 1
        }
        return wasDegraded
    }

    /**
     * Records a libp2p failure and trips the libp2p circuit breaker when the failure threshold is
     * reached and [dhtAvailable] is true. Returns true if the breaker tripped on this call.
     */
    fun recordLibp2pFailure(dhtAvailable: Boolean): Boolean {
        val count = consecutiveLibp2pFailures.incrementAndGet()
        if (count >= failoverThreshold && !_isLibp2pDegraded.value && dhtAvailable) {
            _isLibp2pDegraded.value = true
            lastLibp2pProbeMs.set(clockProvider())
            _libp2pFailoverCount.value += 1
            return true
        }
        return false
    }

    /**
     * Clears libp2p degradation counters and returns true if the circuit breaker transitioned from
     * degraded to healthy.
     */
    fun recordLibp2pRecovery(): Boolean {
        val wasDegraded = _isLibp2pDegraded.getAndSetFalse()
        consecutiveLibp2pFailures.set(0)
        if (wasDegraded) {
            _libp2pRecoveryCount.value += 1
        }
        return wasDegraded
    }

    /** Resets all circuit-breaker counters, timestamps, and degraded flags for both stacks. */
    fun reset() {
        consecutivePrimaryFailures.set(0)
        lastPrimaryProbeMs.set(0L)
        _isPrimaryDhtDegraded.value = false
        consecutiveLibp2pFailures.set(0)
        lastLibp2pProbeMs.set(0L)
        _isLibp2pDegraded.value = false
    }

    private fun MutableStateFlow<Boolean>.getAndSetFalse(): Boolean {
        val prev = value
        if (prev) value = false
        return prev
    }
}
