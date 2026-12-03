package org.pqchat.dht.research

import kotlinx.coroutines.*
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.leaf.DhtClient
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Historical Packet Retention & Expiration Sampler for Master's Thesis Research.
 *
 * Requirements addressed:
 * - Periodically (every ~15 minutes) queries BitTorrent Mainline DHT for historical packet targets.
 * - Determines the exact time-to-live (TTL) and moment of expiration for original messages on the DHT.
 * - Compares empirical survival curves: records subject to periodic republish vs records without republish.
 * - Supports injection of calibration probe pairs (1 with republish, 1 without republish) for baseline analysis.
 */
class HistoricalTtlSampler(
    private val dhtClient: DhtClient,
    private val onSampleRecorded: (TtlSampleEvent) -> Unit,
    /** Interval in milliseconds between consecutive DHT retention probe passes. */
    @Volatile var probeIntervalMs: Long = DEFAULT_PROBE_INTERVAL_MS,
    private val probeIntervalFlow: kotlinx.coroutines.flow.StateFlow<Long>? = null,
    private val resourceProfiler: org.pqchat.dht.debug.AndroidResourceProfiler? = null,
    private val networkTypeProvider: (() -> String)? = null
) {
    /** Default interval and retention tracking bounds for [HistoricalTtlSampler]. */
    companion object {
        /** Default interval between DHT retention sampling passes (15 minutes). */
        const val DEFAULT_PROBE_INTERVAL_MS = 15 * 60 * 1000L // 15 minutes
        /** Maximum packet age tracked before sampling stops (72 hours). */
        const val MAX_TRACKED_AGE_MS = 72 * 60 * 60 * 1000L   // 72 hours
    }

    /**
     * Mutable tracking record for a single DHT target monitored for historical TTL expiration.
     */
    data class TrackedPacket(
        /** Full 20-byte SHA-1 DHT target identifier being probed. */
        val target: ByteArray,
        /** Truncated 8-character hexadecimal prefix of [target] used for privacy-preserving logging. */
        val targetPrefix: String, // 8 hex chars
        /** Epoch timestamp in milliseconds when the packet was first published to the DHT. */
        val initialPutEpochMs: Long,
        /** Whether periodic republishing is enabled for this tracked packet. */
        val republishActive: Boolean,
        /** Most recent epoch timestamp in milliseconds when at least one replica responded. */
        var lastSeenAliveMs: Long = initialPutEpochMs,
        /** Whether this packet has been declared expired after consecutive probe misses or timeout. */
        var isExpired: Boolean = false,
        /** Number of consecutive sampling passes that failed to observe any live replica. */
        var consecutiveMisses: Int = 0,
        /** Republishing mode associated with this tracked packet. */
        var republishMode: RepublishMode = if (republishActive) RepublishMode.OWN_REPUBLISH else RepublishMode.NO_REPUBLISH,
        /** Transport backend identifier where the record resides (for example `MAINLINE_BEP44` or `LIBP2P_KADEMLIA`). */
        val transportBackend: String = "MAINLINE_BEP44"
    ) {
        /** Compares two [TrackedPacket] instances by [target] byte content and [transportBackend]. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is TrackedPacket) return false
            return target.contentEquals(other.target) && transportBackend == other.transportBackend
        }

        /** Computes a hash code from [target] content and [transportBackend]. */
        override fun hashCode(): Int = 31 * target.contentHashCode() + transportBackend.hashCode()
    }

    private val trackedPackets = ConcurrentHashMap<String, TrackedPacket>()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var samplerJob: Job? = null
    private val isRunning = AtomicBoolean(false)

    /** Returns the total number of packets registered for tracking, including expired entries. */
    fun trackedCount(): Int = trackedPackets.size

    private fun trackingKey(prefix: String, backend: String): String = "${backend}_${prefix}"

    private fun resolveClientForBackend(backend: String): DhtClient {
        val ds = dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient ?: return dhtClient
        return if (backend == "LIBP2P_KADEMLIA") ds.secondaryLibp2p else ds.primaryDht
    }

    /**
     * Registers a newly transmitted packet for ongoing historical DHT retention sampling.
     */
    fun trackPacket(
        target: ByteArray,
        initialPutEpochMs: Long = System.currentTimeMillis(),
        republishActive: Boolean = true,
        republishMode: RepublishMode = if (republishActive) RepublishMode.OWN_REPUBLISH else RepublishMode.NO_REPUBLISH,
        transportBackend: String = "MAINLINE_BEP44"
    ) {
        val prefix = CryptoUtils.toHex(target).take(8)
        val tracked = TrackedPacket(
            target = target.copyOf(),
            targetPrefix = prefix,
            initialPutEpochMs = initialPutEpochMs,
            republishActive = republishMode != RepublishMode.NO_REPUBLISH,
            lastSeenAliveMs = initialPutEpochMs,
            republishMode = republishMode,
            transportBackend = transportBackend
        )
        trackedPackets[trackingKey(prefix, transportBackend)] = tracked
    }

    /**
     * Updates the [RepublishMode] for an already tracked target (e.g., when crowd-relayed).
     */
    fun updateRepublishMode(target: ByteArray, mode: RepublishMode, transportBackend: String? = null) {
        val prefix = CryptoUtils.toHex(target).take(8)
        if (transportBackend != null) {
            trackedPackets[trackingKey(prefix, transportBackend)]?.let { existing ->
                existing.republishMode = mode
            }
        } else {
            trackedPackets.values.filter { it.targetPrefix == prefix }.forEach { existing ->
                existing.republishMode = mode
            }
        }
    }

    /**
     * Injects a synthetic calibration probe pair into the DHT to measure baseline node churn:
     * - One packet without republish (NO_REPUBLISH decay control)
     * - One packet configured with active own republish (OWN_REPUBLISH)
     */
    suspend fun injectCalibrationProbePair(): Boolean = withContext(Dispatchers.IO) {
        try {
            val now = System.currentTimeMillis()
            val ds = dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient
            if (ds != null) {
                val mainDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val mainRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                var libDecay = false
                var libRepub = false
                if (ds.secondaryLibp2p.getActivePeerCount() > 0 || org.pqchat.dht.dht.leaf.DhtLeafNode.isTestLoopbackMode) {
                    libDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                    libRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                }
                return@withContext mainDecay || mainRepub || libDecay || libRepub
            }
            val backend = if (dhtClient is org.pqchat.dht.network.transport.Libp2pKademliaTransport) "LIBP2P_KADEMLIA" else "MAINLINE_BEP44"
            val okDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, dhtClient, backend)
            val okRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, dhtClient, backend)
            return@withContext okDecay || okRepub
        } catch (_: Exception) {
            return@withContext false
        }
    }

    /**
     * Injects a 3-mode calibration probe triplet into the DHT comparing
     * NO_REPUBLISH, OWN_REPUBLISH, and CROWD_REPUBLISH retention curves.
     */
    suspend fun injectCalibrationProbeTriplet(): Boolean = withContext(Dispatchers.IO) {
        try {
            val now = System.currentTimeMillis()
            val ds = dhtClient as? org.pqchat.dht.network.transport.DualStackDhtClient
            if (ds != null) {
                val mainOk = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44") ||
                    injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44") ||
                    injectCalibrationProbe(now, RepublishMode.CROWD_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val libOk = if (ds.secondaryLibp2p.getActivePeerCount() > 0 || org.pqchat.dht.dht.leaf.DhtLeafNode.isTestLoopbackMode) {
                    injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA") ||
                        injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA") ||
                        injectCalibrationProbe(now, RepublishMode.CROWD_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                } else false
                return@withContext mainOk || libOk
            }
            val backend = if (dhtClient is org.pqchat.dht.network.transport.Libp2pKademliaTransport) "LIBP2P_KADEMLIA" else "MAINLINE_BEP44"
            val okDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, dhtClient, backend)
            val okOwn = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, dhtClient, backend)
            val okCrowd = injectCalibrationProbe(now, RepublishMode.CROWD_REPUBLISH, dhtClient, backend)
            return@withContext okDecay || okOwn || okCrowd
        } catch (_: Exception) {
            return@withContext false
        }
    }

    private suspend fun injectCalibrationProbe(
        now: Long,
        mode: RepublishMode,
        client: DhtClient = dhtClient,
        backend: String = "MAINLINE_BEP44"
    ): Boolean {
        val seed = CryptoUtils.secureRandomBytes(32)
        val keyPair = Ed25519Engine.generateKeyPairFromSeed(seed)
        val target = Ed25519Engine.computeTarget(keyPair.publicKey)
        val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val ok = client.putMutable(
            target = target,
            v = payload,
            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
            salt = null,
            sk = seed,
            skipLocalStore = false
        )
        if (ok) {
            trackPacket(
                target = target,
                initialPutEpochMs = now,
                republishActive = mode != RepublishMode.NO_REPUBLISH,
                republishMode = mode,
                transportBackend = backend
            )
        }
        return ok
    }

    /**
     * Executes a single sampling pass over all tracked historical packet targets.
     * When probing, uses probeAllReplicas=true to count responding replicas without early cancellation,
     * recording multi-point retention decay curves (nodesResponded from K to 0).
     */
    suspend fun executeSamplingPass(
        currentTimeMs: Long = System.currentTimeMillis(),
        sessionId: String = "session"
    ): Int = withContext(Dispatchers.IO) {
        var samplesCount = 0
        val items = trackedPackets.values.toList()

        for (item in items) {
            val ageMs = (currentTimeMs - item.initialPutEpochMs).coerceAtLeast(0L)
            if (ageMs > MAX_TRACKED_AGE_MS || item.isExpired) {
                continue
            }

            val tStart = System.currentTimeMillis()
            val targetClient = resolveClientForBackend(item.transportBackend)
            // Probe target backend across all replicas (skipLocalStore = true to query external network nodes)
            val retrieved = try {
                targetClient.getMutable(
                    target = item.target,
                    salt = null,
                    skipLocalStore = true,
                    timeoutMs = 4000L,
                    probeAllReplicas = true
                )
            } catch (_: Exception) {
                null
            }
            val probeRttMs = System.currentTimeMillis() - tStart

            val isAlive = (retrieved != null)
            val elapsedMinutes = ageMs / (60.0 * 1000.0)
            val elapsedHours = ageMs / (3600.0 * 1000.0)

            val nodesQueried = retrieved?.nodesQueried?.takeIf { it > 0 } ?: targetClient.lastNodesQueried
            val nodesResponded = if (isAlive) {
                (retrieved.nodesResponded.takeIf { it > 0 } ?: targetClient.lastNodesResponded).coerceAtLeast(1)
            } else {
                0
            }
            val lookupHops = retrieved?.lookupHops?.takeIf { it > 0 } ?: targetClient.lastLookupHops

            var confirmedLifespanMin: Double? = null

            if (isAlive && nodesResponded > 0) {
                item.lastSeenAliveMs = currentTimeMs
                item.consecutiveMisses = 0
            } else {
                item.consecutiveMisses++
                // Require 2 consecutive misses or >2h elapsed to declare definitive expiration
                if (item.consecutiveMisses >= 2 || elapsedHours >= 2.0) {
                    item.isExpired = true
                    val totalLifespanMs = (item.lastSeenAliveMs - item.initialPutEpochMs).coerceAtLeast(0L)
                    confirmedLifespanMin = totalLifespanMs / (60.0 * 1000.0)
                }
            }

            val sample = TtlSampleEvent(
                sessionId = sessionId,
                timestampEpochMs = currentTimeMs,
                targetPrefix = item.targetPrefix,
                initialPutEpochMs = item.initialPutEpochMs,
                elapsedMinutes = elapsedMinutes,
                elapsedHours = elapsedHours,
                republishActive = item.republishActive,
                isAlive = isAlive && nodesResponded > 0,
                nodesQueried = nodesQueried,
                nodesResponded = nodesResponded,
                lookupHops = lookupHops,
                probeRttMs = probeRttMs,
                confirmedLifespanMinutes = confirmedLifespanMin,
                networkType = networkTypeProvider?.invoke() ?: "UNKNOWN",
                pollingState = resourceProfiler?.getPollingState() ?: "UNKNOWN",
                replicationK = targetClient.replicationK,
                poissonLambda = resourceProfiler?.getPoissonLambda() ?: (1.0 / 480.0),
                batteryCurrentUa = resourceProfiler?.queryBatteryCurrentNowUa() ?: 0L,
                batteryLevelPct = resourceProfiler?.queryBatteryLevelPercent() ?: 100,
                republishMode = item.republishMode,
                transportBackend = item.transportBackend
            )

            onSampleRecorded(sample)
            samplesCount++
        }

        return@withContext samplesCount
    }

    /** Starts the background retention sampling loop using [sessionIdProvider] for emitted samples. */
    fun start(sessionIdProvider: () -> String) {
        if (isRunning.compareAndSet(false, true)) {
            samplerJob = scope.launch {
                // Initial calibration probe injection on start
                injectCalibrationProbePair()

                // Dynamically observe settingsManager.statsProbeIntervalMs if provided
                probeIntervalFlow?.let { flow ->
                    launch {
                        flow.collect { newInterval ->
                            if (newInterval > 0L) {
                                probeIntervalMs = newInterval
                            }
                        }
                    }
                }

                while (isActive) {
                    val currentInterval = probeIntervalFlow?.value ?: probeIntervalMs
                    delay(currentInterval.coerceAtLeast(1000L))
                    val sessionId = sessionIdProvider()
                    executeSamplingPass(System.currentTimeMillis(), sessionId)
                }
            }
        }
    }

    /** Stops the background retention sampling loop and cancels any active probe coroutine. */
    fun stop() {
        isRunning.set(false)
        samplerJob?.cancel()
    }

    /** Returns the total number of tracked packet records, including expired targets. */
    fun getTrackedCount(): Int = trackedPackets.size

    /** Returns the number of tracked packet targets that have not yet expired. */
    fun getActiveTrackingCount(): Int = trackedPackets.values.count { !it.isExpired }
}
