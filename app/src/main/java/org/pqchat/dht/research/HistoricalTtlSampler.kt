package org.pqchat.dht.research

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.debug.AndroidResourceProfiler
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.Libp2pKademliaTransport
import org.pqchat.dht.traffic.BlindRepublishPool
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Historical Packet Retention & Expiration Sampler for Master's Thesis Research.
 *
 * Requirements addressed:
 * - Periodically (every ~15 minutes) queries BitTorrent Mainline DHT and libp2p Kademlia for historical packet targets.
 * - Determines the empirical time-to-live (TTL) and moment of expiration for records on the DHT.
 * - Compares empirical survival curves across `NO_REPUBLISH`, `OWN_REPUBLISH`, and `CROWD_REPUBLISH`.
 * - Injects calibration probe pairs/triplets whose `OWN_REPUBLISH` and `CROWD_REPUBLISH` arms are
 *   genuinely republished on schedule using pre-signed records (with private seeds zeroed immediately after signing).
 * - Always probes survival BEFORE executing due renewals so observed survival reflects true pre-renewal state.
 */
class HistoricalTtlSampler(
    private val dhtClient: DhtClient,
    private val onSampleRecorded: (TtlSampleEvent) -> Unit,
    /** Interval in milliseconds between consecutive DHT retention probe passes. */
    @Volatile var probeIntervalMs: Long = DEFAULT_PROBE_INTERVAL_MS,
    private val probeIntervalFlow: StateFlow<Long>? = null,
    private val resourceProfiler: AndroidResourceProfiler? = null,
    private val networkTypeProvider: (() -> String)? = null,
    private val blindRepublishPool: BlindRepublishPool? = BlindRepublishPool.defaultInstance,
    /** Periodic republish interval in milliseconds for `OWN_REPUBLISH` calibration probes. */
    @Volatile var ownRepublishIntervalMs: Long = DEFAULT_CALIBRATION_REPUBLISH_INTERVAL_MS,
    /** Periodic republish interval in milliseconds for `CROWD_REPUBLISH` calibration probes. */
    @Volatile var crowdRepublishIntervalMs: Long = DEFAULT_CALIBRATION_REPUBLISH_INTERVAL_MS,
    private val clockProvider: () -> Long = { System.currentTimeMillis() }
) {
    /** Default interval, calibration republish schedule, and retention tracking bounds for [HistoricalTtlSampler]. */
    companion object {
        /** Default interval between DHT retention sampling passes (15 minutes). */
        const val DEFAULT_PROBE_INTERVAL_MS = 15 * 60 * 1000L

        /** Default periodic republish interval for calibration probes (90 minutes, matching Tier 3 republish policy). */
        const val DEFAULT_CALIBRATION_REPUBLISH_INTERVAL_MS = 90 * 60 * 1000L

        /** Maximum number of pre-signed monotonic renewals generated per `OWN_REPUBLISH` calibration probe. */
        const val MAX_PRESIGNED_OWN_RENEWALS = 64

        /** Maximum packet age tracked before sampling stops (72 hours). */
        const val MAX_TRACKED_AGE_MS = 72 * 60 * 60 * 1000L
    }

    /**
     * Mutable tracking record for a single DHT target monitored for historical TTL expiration.
     */
    data class TrackedPacket(
        /** Full 20-byte SHA-1 DHT target identifier being probed. */
        val target: ByteArray,
        /** Truncated 8-character hexadecimal prefix of [target] used for privacy-preserving logging. */
        val targetPrefix: String,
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

    /**
     * Public-only pre-signed republish schedule for a synthetic calibration probe.
     *
     * Never stores any Ed25519 private key or seed; private material is zeroed immediately during
     * probe injection after pre-signing the renewal sequence.
     */
    private class CalibrationRepublishSchedule(
        val target: ByteArray,
        val publicKey: ByteArray,
        val payload: ByteArray,
        val mode: RepublishMode,
        val transportBackend: String,
        val presignedOwnRenewals: ArrayDeque<Pair<Long, ByteArray>>,
        val crowdSignature: ByteArray?,
        @Volatile var nextRepublishEpochMs: Long,
        @Volatile var republishCount: Int = 0,
        @Volatile var lastPublishedSeq: Long = DhtClient.DEFAULT_MUTABLE_SEQ
    )

    private val trackedPackets = ConcurrentHashMap<String, TrackedPacket>()
    private val calibrationSchedules = ConcurrentHashMap<String, CalibrationRepublishSchedule>()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var samplerJob: Job? = null
    private val isRunning = AtomicBoolean(false)

    /** Returns the total number of packets registered for tracking, including expired entries. */
    fun trackedCount(): Int = trackedPackets.size

    private fun trackingKey(prefix: String, backend: String): String = "${backend}_$prefix"

    private fun resolveClientForBackend(backend: String): DhtClient {
        val ds = dhtClient as? DualStackDhtClient ?: return dhtClient
        return if (backend == "LIBP2P_KADEMLIA") ds.secondaryLibp2p else ds.primaryDht
    }

    /**
     * Registers a newly transmitted packet for ongoing historical DHT retention sampling.
     */
    fun trackPacket(
        target: ByteArray,
        initialPutEpochMs: Long = clockProvider(),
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
     * - One packet without republish (`NO_REPUBLISH` decay control)
     * - One packet scheduled for periodic pre-signed owner republishing (`OWN_REPUBLISH`)
     */
    suspend fun injectCalibrationProbePair(): Boolean = withContext(Dispatchers.IO) {
        try {
            val now = clockProvider()
            val ds = dhtClient as? DualStackDhtClient
            if (ds != null) {
                val mainDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val mainRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                var libDecay = false
                var libRepub = false
                if (ds.secondaryLibp2p.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode) {
                    libDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                    libRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                }
                return@withContext mainDecay || mainRepub || libDecay || libRepub
            }
            val backend = if (dhtClient is Libp2pKademliaTransport) "LIBP2P_KADEMLIA" else "MAINLINE_BEP44"
            val okDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, dhtClient, backend)
            val okRepub = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, dhtClient, backend)
            return@withContext okDecay || okRepub
        } catch (_: Exception) {
            return@withContext false
        }
    }

    /**
     * Injects a 3-mode calibration probe triplet into the DHT comparing
     * `NO_REPUBLISH`, `OWN_REPUBLISH`, and `CROWD_REPUBLISH` retention curves.
     *
     * Evaluates all three arms unconditionally without short-circuiting so every cohort arm
     * is injected on every active transport backend.
     */
    suspend fun injectCalibrationProbeTriplet(): Boolean = withContext(Dispatchers.IO) {
        try {
            val now = clockProvider()
            val ds = dhtClient as? DualStackDhtClient
            if (ds != null) {
                val mainDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val mainOwn = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val mainCrowd = injectCalibrationProbe(now, RepublishMode.CROWD_REPUBLISH, ds.primaryDht, "MAINLINE_BEP44")
                val mainOk = mainDecay || mainOwn || mainCrowd

                val libOk = if (ds.secondaryLibp2p.getActivePeerCount() > 0 || DhtLeafNode.isTestLoopbackMode) {
                    val libDecay = injectCalibrationProbe(now, RepublishMode.NO_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                    val libOwn = injectCalibrationProbe(now, RepublishMode.OWN_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                    val libCrowd = injectCalibrationProbe(now, RepublishMode.CROWD_REPUBLISH, ds.secondaryLibp2p, "LIBP2P_KADEMLIA")
                    libDecay || libOwn || libCrowd
                } else {
                    false
                }
                return@withContext mainOk || libOk
            }
            val backend = if (dhtClient is Libp2pKademliaTransport) "LIBP2P_KADEMLIA" else "MAINLINE_BEP44"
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
        val seed = CryptoUtils.secureRandomBytes(Ed25519Engine.SEED_SIZE)
        val keyPair = Ed25519Engine.generateKeyPairFromSeed(seed)
        val publicKey = keyPair.publicKey.copyOf()
        val target = Ed25519Engine.computeTarget(publicKey)
        val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val initialSeq = DhtClient.DEFAULT_MUTABLE_SEQ
        val initialSig: ByteArray
        val presignedOwnRenewals = ArrayDeque<Pair<Long, ByteArray>>()
        try {
            initialSig = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(payload, initialSeq, null))
            if (mode == RepublishMode.OWN_REPUBLISH) {
                for (offset in 1..MAX_PRESIGNED_OWN_RENEWALS) {
                    val nextSeq = initialSeq + offset
                    val nextSig = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(payload, nextSeq, null))
                    presignedOwnRenewals.addLast(nextSeq to nextSig)
                }
            }
        } finally {
            seed.fill(0)
            keyPair.seed.fill(0)
        }

        val ok = client.putMutablePreSigned(
            target = target,
            v = payload,
            seq = initialSeq,
            salt = null,
            pk = publicKey,
            sig = initialSig,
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
            val key = trackingKey(CryptoUtils.toHex(target).take(8), backend)
            when (mode) {
                RepublishMode.OWN_REPUBLISH -> {
                    calibrationSchedules[key] = CalibrationRepublishSchedule(
                        target = target.copyOf(),
                        publicKey = publicKey,
                        payload = payload.copyOf(),
                        mode = mode,
                        transportBackend = backend,
                        presignedOwnRenewals = presignedOwnRenewals,
                        crowdSignature = null,
                        nextRepublishEpochMs = now + ownRepublishIntervalMs.coerceAtLeast(1000L)
                    )
                }

                RepublishMode.CROWD_REPUBLISH -> {
                    blindRepublishPool?.verifyAndAdd(
                        target = target,
                        publicKey = publicKey,
                        seq = initialSeq,
                        v = payload,
                        sig = initialSig,
                        salt = null,
                        now = now
                    )
                    calibrationSchedules[key] = CalibrationRepublishSchedule(
                        target = target.copyOf(),
                        publicKey = publicKey,
                        payload = payload.copyOf(),
                        mode = mode,
                        transportBackend = backend,
                        presignedOwnRenewals = ArrayDeque(),
                        crowdSignature = initialSig.copyOf(),
                        nextRepublishEpochMs = now + crowdRepublishIntervalMs.coerceAtLeast(1000L)
                    )
                }

                RepublishMode.NO_REPUBLISH -> Unit
            }
        }
        return ok
    }

    /**
     * Executes a single sampling pass over all tracked historical packet targets.
     *
     * Methodological ordering:
     * 1. **Probe phase (first):** Queries all tracked targets using `probeAllReplicas = true` to measure
     *    true pre-renewal survival and replica decay curves (`nodesResponded` from `K` down to `0`).
     * 2. **Republish phase (second):** Executes due periodic renewals for `OWN_REPUBLISH` (pre-signed
     *    monotonic sequence increment) and `CROWD_REPUBLISH` (pre-signed same-sequence refresh via
     *    [BlindRepublishPool] and DHT re-broadcast) calibration probes.
     */
    suspend fun executeSamplingPass(
        currentTimeMs: Long = clockProvider(),
        sessionId: String = "session"
    ): Int = withContext(Dispatchers.IO) {
        var samplesCount = 0
        val items = trackedPackets.values.toList()

        // Phase 1: Probe BEFORE any calibration republishing so survival reflects pre-renewal state.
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

        // Phase 2: Execute due periodic renewals for OWN_REPUBLISH and CROWD_REPUBLISH calibration probes.
        executeDueCalibrationRepublishes(items, currentTimeMs)

        return@withContext samplesCount
    }

    private suspend fun executeDueCalibrationRepublishes(
        items: List<TrackedPacket>,
        currentTimeMs: Long
    ) {
        for (item in items) {
            val key = trackingKey(item.targetPrefix, item.transportBackend)
            val schedule = calibrationSchedules[key] ?: continue
            val ageMs = (currentTimeMs - item.initialPutEpochMs).coerceAtLeast(0L)
            if (ageMs > MAX_TRACKED_AGE_MS || item.isExpired) {
                calibrationSchedules.remove(key)
                continue
            }
            if (currentTimeMs < schedule.nextRepublishEpochMs) {
                continue
            }
            val targetClient = resolveClientForBackend(schedule.transportBackend)
            when (schedule.mode) {
                RepublishMode.OWN_REPUBLISH -> {
                    val nextEnvelope = synchronized(schedule) {
                        if (schedule.presignedOwnRenewals.isEmpty()) null else schedule.presignedOwnRenewals.removeFirst()
                    }
                    if (nextEnvelope != null) {
                        val (nextSeq, nextSig) = nextEnvelope
                        val ok = try {
                            targetClient.putMutablePreSigned(
                                target = schedule.target,
                                v = schedule.payload,
                                seq = nextSeq,
                                salt = null,
                                pk = schedule.publicKey,
                                sig = nextSig,
                                skipLocalStore = false
                            )
                        } catch (_: Exception) {
                            false
                        }
                        if (ok) {
                            schedule.republishCount++
                            schedule.lastPublishedSeq = nextSeq
                        }
                        schedule.nextRepublishEpochMs = currentTimeMs + ownRepublishIntervalMs.coerceAtLeast(1000L)
                    }
                }

                RepublishMode.CROWD_REPUBLISH -> {
                    val crowdSig = schedule.crowdSignature ?: continue
                    blindRepublishPool?.verifyAndAdd(
                        target = schedule.target,
                        publicKey = schedule.publicKey,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        v = schedule.payload,
                        sig = crowdSig,
                        salt = null,
                        now = currentTimeMs
                    )
                    val ok = try {
                        targetClient.putMutablePreSigned(
                            target = schedule.target,
                            v = schedule.payload,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            pk = schedule.publicKey,
                            sig = crowdSig,
                            skipLocalStore = false
                        )
                    } catch (_: Exception) {
                        false
                    }
                    if (ok) {
                        schedule.republishCount++
                    }
                    schedule.nextRepublishEpochMs = currentTimeMs + crowdRepublishIntervalMs.coerceAtLeast(1000L)
                }

                RepublishMode.NO_REPUBLISH -> Unit
            }
        }
    }

    /** Starts the background retention sampling loop using [sessionIdProvider] for emitted samples. */
    fun start(sessionIdProvider: () -> String) {
        if (isRunning.compareAndSet(false, true)) {
            samplerJob = scope.launch {
                // Inject full 3-arm calibration triplet (NO_REPUBLISH, OWN_REPUBLISH, CROWD_REPUBLISH) on start.
                injectCalibrationProbeTriplet()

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
                    executeSamplingPass(clockProvider(), sessionId)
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

    /**
     * Returns the cumulative number of calibration probe renewals executed so far,
     * optionally filtered by [mode].
     */
    fun getCalibrationRepublishCount(mode: RepublishMode? = null): Int = calibrationSchedules.values
        .filter { mode == null || it.mode == mode }
        .sumOf { it.republishCount }
}
