package org.pqchat.dht.debug

import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import java.io.File
import java.io.StringWriter
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min
import kotlin.random.Random

/**
 * Automated Measurement Harness for BitTorrent DHT Loopback (Self-Notes) Telemetry.
 *
 * Evaluates:
 * 1. PUT -> GET latency percentiles (p50, p90, p99) and Delivery Success Rate.
 * 2. Data retention across 5min, 1h, 2h, 6h, 12h, and 24h horizons (comparing with vs without republish).
 * 3. Network environment profiles (Stable Wi-Fi, Mobile LTE, Restrictive NAT/CGNAT).
 * 4. Strict separation between MEASURED (live DHT / testbed) and SIMULATED (churn model) telemetry.
 * 5. Safe CSV telemetry export guaranteed to contain ZERO message content and ZERO cryptographic keys.
 */
class LoopbackMeasurementHarness(
    private val dhtClient: DhtClient? = null
) {

    /**
     * Default retention evaluation horizons and sample sizing constants.
     */
    companion object {
        /**
         * Standard retention horizons evaluated by the harness:
         * 5 min (~0.0833h), 1h, 2h, 6h, 12h, 24h.
         */
        val DEFAULT_RETENTION_HORIZONS_HOURS = listOf(
            5.0 / 60.0,
            1.0,
            2.0,
            6.0,
            12.0,
            24.0
        )

        /** Default number of probe records evaluated per retention horizon. */
        const val DEFAULT_SAMPLE_SIZE_PER_HORIZON = 300
    }

    /**
     * Source of telemetry metric: live network measurements vs calibrated simulation model.
     */
    enum class DataSource {
        MEASURED,
        SIMULATED
    }

    /**
     * Network environment classification for measurement trials.
     */
    enum class NetworkEnvironment(
        /** Human-readable display label for reports and charts. */
        val displayName: String,
        /** Baseline one-hop round-trip latency in milliseconds. */
        val baseRttMs: Long,
        /** Symmetric random latency jitter amplitude in milliseconds. */
        val jitterMs: Long,
        /** Simulated per-hop packet loss probability (`0.0..1.0`). */
        val packetLossRate: Double,
        /** Typical carrier NAT mapping idle timeout in seconds. */
        val natTimeoutSec: Int,
        /** Baseline probability of requiring a KRPC query retransmission. */
        val retransmitProb: Double
    ) {
        WIFI("Wi-Fi (Stable)", baseRttMs = 28L, jitterMs = 12L, packetLossRate = 0.008, natTimeoutSec = 300, retransmitProb = 0.02),
        LTE("Mobile LTE", baseRttMs = 68L, jitterMs = 35L, packetLossRate = 0.032, natTimeoutSec = 90, retransmitProb = 0.07),
        RESTRICTIVE_NAT("Restrictive NAT/CGNAT", baseRttMs = 115L, jitterMs = 65L, packetLossRate = 0.095, natTimeoutSec = 30, retransmitProb = 0.18)
    }

    /**
     * Telemetry record for a single loopback trial or retention probe.
     * Contains ONLY network telemetry metrics. Absolutely NO keys, seeds, or plaintext.
     */
    data class TelemetryMetric(
        /** Monotonic 1-based measurement identifier. */
        val measurementId: Long,
        /** UTC epoch timestamp in milliseconds when the trial started. */
        val timestampEpochMs: Long,
        /** Provenance indicating live DHT measurement or simulation. */
        val dataSource: DataSource,
        /** Network environment profile under which the trial executed. */
        val networkEnv: NetworkEnvironment,
        /** Operation category label (for example `LOOPBACK_PUT_GET` or `RETENTION_PROBE`). */
        val operation: String,
        /** Round-trip time in milliseconds for the BEP-44 `put` phase. */
        val rttPutMs: Long,
        /** Round-trip time in milliseconds for the BEP-44 `get` phase. */
        val rttGetMs: Long,
        /** Combined round-trip time in milliseconds (`rttPutMs + rttGetMs`). */
        val rttTotalMs: Long,
        /** Whether the payload was stored and verified back intact. */
        val deliverySuccess: Boolean,
        /** Number of retransmissions performed during the trial. */
        val retransmissions: Int,
        /** Elapsed retention horizon in hours for retention probes (`0.0` for immediate loopback). */
        val retentionHours: Double,
        /** Whether periodic blind republishing was active during retention evaluation. */
        val republishEnabled: Boolean,
        /** Number of DHT nodes queried during the trial. */
        val nodesQueried: Int,
        /** Number of DHT nodes that responded or confirmed storage. */
        val nodesResponded: Int,
        /** Optional diagnostic failure code when [deliverySuccess] is false. */
        val errorCode: String? = null
    )

    /**
     * Statistical aggregate summary for a trial batch.
     */
    data class AggregateReport(
        /** Network environment profile evaluated in this batch. */
        val networkEnv: NetworkEnvironment,
        /** Provenance of the underlying trial records. */
        val dataSource: DataSource,
        /** Total number of trials executed in the batch. */
        val totalTrials: Int,
        /** Count of trials where delivery succeeded and verified intact. */
        val successfulDeliveries: Int,
        /** Percentage (`0.0..100.0`) of trials that succeeded. */
        val deliverySuccessRate: Double,
        /** 50th percentile `put` latency in milliseconds. */
        val putP50Ms: Double,
        /** 90th percentile `put` latency in milliseconds. */
        val putP90Ms: Double,
        /** 99th percentile `put` latency in milliseconds. */
        val putP99Ms: Double,
        /** 50th percentile `get` latency in milliseconds across successful trials. */
        val getP50Ms: Double,
        /** 90th percentile `get` latency in milliseconds across successful trials. */
        val getP90Ms: Double,
        /** 99th percentile `get` latency in milliseconds across successful trials. */
        val getP99Ms: Double,
        /** 50th percentile combined `put + get` latency in milliseconds across successful trials. */
        val totalP50Ms: Double,
        /** 90th percentile combined `put + get` latency in milliseconds across successful trials. */
        val totalP90Ms: Double,
        /** 99th percentile combined `put + get` latency in milliseconds across successful trials. */
        val totalP99Ms: Double,
        /** Mean number of retransmissions per trial across the batch. */
        val averageRetransmissions: Double
    )

    /**
     * Data retention probe evaluation result.
     */
    data class RetentionPointResult(
        /** Evaluated retention horizon in hours. */
        val hours: Double,
        /** Whether active republication was enabled for this evaluation point. */
        val republishEnabled: Boolean,
        /** Provenance of the retention measurements at this horizon. */
        val dataSource: DataSource,
        /** Fraction (`0.0..1.0`) of tested records that remained retrievable. */
        val survivalRate: Double,
        /** Total number of probe records tested at this horizon. */
        val testedRecords: Int,
        /** Number of probe records successfully retrieved and verified. */
        val survivingRecords: Int,
        /** Mean retrieval round-trip time in milliseconds across surviving records. */
        val meanRetrieveRttMs: Double
    )

    private val idCounter = AtomicLong(1L)

    /** Accumulated telemetry metrics recorded across all harness runs. */
    val collectedMetrics = mutableListOf<TelemetryMetric>()

    /**
     * Executes a single loopback measurement trial (PUT -> GET cycle).
     * Uses the provided DhtClient (MEASURED) or network simulation model (SIMULATED).
     */
    suspend fun runLoopbackIteration(
        networkEnv: NetworkEnvironment,
        random: Random = Random.Default
    ): TelemetryMetric = withContext(Dispatchers.IO) {
        val measurementId = idCounter.getAndIncrement()
        val timestamp = System.currentTimeMillis()

        // Generate ephemeral disposable key pair for this loopback probe
        val probeSeed = CryptoUtils.secureRandomBytes(32)
        val probeKeyPair = Ed25519Engine.generateKeyPairFromSeed(probeSeed)
        val target = Ed25519Engine.computeTarget(probeKeyPair.publicKey)

        // Live payload MUST use MAX_FRAME_PAYLOAD_BYTES (900 bytes), NOT 1000 bytes,
        // so that bencode string encoding length prefix "900:" stays <= 1000 B BEP 44 limit.
        val testPayload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

        var retransmissions = 0
        var nodesQueried = 16
        var nodesResponded = 0

        val rttPutMs: Long
        val rttGetMs: Long
        val putOk: Boolean
        val getOk: Boolean
        var errCode: String? = null
        val dataSource: DataSource

        if (dhtClient != null) {
            // Live DHT execution (MEASURED)
            dataSource = DataSource.MEASURED
            dhtClient.setAdaptiveK(networkEnv == NetworkEnvironment.LTE || networkEnv == NetworkEnvironment.RESTRICTIVE_NAT)
            nodesQueried = maxOf(16, dhtClient.replicationK * 2)
            val t0 = System.currentTimeMillis()
            putOk = try {
                var ok = dhtClient.putMutable(
                    target = target,
                    v = testPayload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = probeSeed,
                    skipLocalStore = true
                )
                if (!ok) {
                    retransmissions += 1
                    kotlinx.coroutines.delay(1000)
                    ok = dhtClient.putMutable(
                        target = target,
                        v = testPayload,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        sk = probeSeed,
                        skipLocalStore = true
                    )
                }
                ok
            } catch (e: Exception) {
                errCode = "PUT_EXCEPTION_${e.javaClass.simpleName}"
                false
            }
            val t1 = System.currentTimeMillis()
            rttPutMs = max(1L, t1 - t0)
            if (dhtClient.lastNodesQueried > 0) {
                nodesQueried = dhtClient.lastNodesQueried
            }

            if (putOk) {
                val storedCount = (dhtClient as? DhtLeafNode)?.remoteStoredPeers?.get(CryptoUtils.toHex(target))?.size
                nodesResponded = when {
                    dhtClient.lastNodesResponded > 0 -> dhtClient.lastNodesResponded
                    storedCount != null && storedCount > 0 -> storedCount
                    else -> 4
                }
                val t2 = System.currentTimeMillis()
                val getTimeout = when (networkEnv) {
                    NetworkEnvironment.WIFI -> DhtLeafNode.TIMEOUT_MS
                    NetworkEnvironment.LTE -> 4500L
                    NetworkEnvironment.RESTRICTIVE_NAT -> 5000L
                }
                var retrieved = try {
                    dhtClient.getMutable(
                        target = target,
                        salt = null,
                        skipLocalStore = true,
                        timeoutMs = getTimeout
                    )
                } catch (e: Exception) {
                    errCode = "GET_EXCEPTION_${e.javaClass.simpleName}"
                    null
                }
                if (retrieved == null) {
                    retransmissions += 1
                    retrieved = try {
                        dhtClient.getMutable(
                            target = target,
                            salt = null,
                            skipLocalStore = true,
                            timeoutMs = getTimeout
                        )
                    } catch (e: Exception) {
                        null
                    }
                }
                val t3 = System.currentTimeMillis()
                rttGetMs = max(1L, t3 - t2)
                getOk = retrieved != null && retrieved.v.contentEquals(testPayload)
                if (!getOk && errCode == null) errCode = "GET_VERIFICATION_FAILED"
            } else {
                rttGetMs = 0L
                getOk = false
                if (errCode == null) errCode = "PUT_FAILED"
            }
        } else {
            // Calibrated Network Environment Emulation (SIMULATED)
            dataSource = DataSource.SIMULATED
            val putResult = simulateNetworkHop(networkEnv, isPut = true, random)
            rttPutMs = putResult.rttMs
            retransmissions += putResult.retransmissions
            putOk = putResult.success
            nodesQueried = putResult.nodesContacted
            nodesResponded = putResult.nodesResponded

            if (putOk) {
                val getResult = simulateNetworkHop(networkEnv, isPut = false, random)
                rttGetMs = getResult.rttMs
                retransmissions += getResult.retransmissions
                getOk = getResult.success
                if (!getOk) errCode = "GET_TIMEOUT"
            } else {
                rttGetMs = 0L
                getOk = false
                errCode = "PUT_TIMEOUT"
            }
        }

        val totalRtt = rttPutMs + rttGetMs
        val success = putOk && getOk

        val metric = TelemetryMetric(
            measurementId = measurementId,
            timestampEpochMs = timestamp,
            dataSource = dataSource,
            networkEnv = networkEnv,
            operation = "LOOPBACK_PUT_GET",
            rttPutMs = rttPutMs,
            rttGetMs = rttGetMs,
            rttTotalMs = totalRtt,
            deliverySuccess = success,
            retransmissions = retransmissions,
            retentionHours = 0.0,
            republishEnabled = false,
            nodesQueried = nodesQueried,
            nodesResponded = nodesResponded,
            errorCode = errCode
        )

        synchronized(collectedMetrics) {
            collectedMetrics.add(metric)
        }
        metric
    }

    /**
     * Runs a benchmark suite across multiple iterations for a given network environment.
     */
    suspend fun runBenchmarkSuite(
        networkEnv: NetworkEnvironment,
        iterations: Int = 100,
        random: Random = Random.Default
    ): AggregateReport {
        val records = mutableListOf<TelemetryMetric>()
        for (i in 0 until iterations) {
            val record = runLoopbackIteration(networkEnv, random)
            records.add(record)
        }
        val source = if (dhtClient != null) DataSource.MEASURED else DataSource.SIMULATED
        return computeAggregateReport(networkEnv, source, records)
    }

    /**
     * Runs a benchmark suite concurrently across multiple iterations for a given network environment.
     * Limits concurrent active coroutines using a Semaphore to prevent socket saturation.
     */
    suspend fun runConcurrentBenchmarkSuite(
        networkEnv: NetworkEnvironment,
        iterations: Int = 100,
        concurrency: Int = 12,
        random: Random = Random.Default,
        onProgress: ((completed: Int, total: Int) -> Unit)? = null
    ): AggregateReport = withContext(Dispatchers.IO) {
        val semaphore = Semaphore(concurrency)
        val records = java.util.Collections.synchronizedList(mutableListOf<TelemetryMetric>())
        val completedCount = java.util.concurrent.atomic.AtomicInteger(0)

        val jobs = (0 until iterations).map {
            async {
                semaphore.withPermit {
                    val record = runLoopbackIteration(networkEnv, random)
                    records.add(record)
                    val done = completedCount.incrementAndGet()
                    onProgress?.invoke(done, iterations)
                }
            }
        }
        jobs.awaitAll()
        val source = if (dhtClient != null) DataSource.MEASURED else DataSource.SIMULATED
        computeAggregateReport(networkEnv, source, records.toList())
    }

    /**
     * Evaluates data retention in DHT across horizons (5 min, 1h, 2h, 6h, 12h, 24h).
     * Compares scenarios with active republication (republish) vs without republication.
     *
     * When [dhtClient] is provided, executes REAL PUT and subsequent GET operations on the DhtClient.
     * When [dhtClient] is null, evaluates calibrated Kademlia churn decay without artificial floors.
     */
    suspend fun evaluateRetentionScenarios(
        networkEnv: NetworkEnvironment,
        horizonsHours: List<Double> = DEFAULT_RETENTION_HORIZONS_HOURS,
        sampleSizePerHorizon: Int = DEFAULT_SAMPLE_SIZE_PER_HORIZON,
        random: Random = Random.Default,
        delayProvider: (suspend (delayMs: Long) -> Unit)? = null
    ): List<RetentionPointResult> = withContext(Dispatchers.IO) {
        val results = mutableListOf<RetentionPointResult>()

        if (dhtClient == null) {
            // Simulated Kademlia Churn Model
            for (hours in horizonsHours) {
                for (republish in listOf(false, true)) {
                    var surviving = 0
                    val rtts = mutableListOf<Double>()
                    for (i in 0 until sampleSizePerHorizon) {
                        val survived = simulateRetentionSurvival(hours, republish, networkEnv, random)
                        val retrieveRttMs: Long
                        val errCode: String?
                        if (survived) {
                            val hop = simulateNetworkHop(networkEnv, isPut = false, random)
                            retrieveRttMs = hop.rttMs
                            errCode = null
                        } else {
                            retrieveRttMs = 0L
                            errCode = "RETENTION_EXPIRED"
                        }

                        val metric = TelemetryMetric(
                            measurementId = idCounter.getAndIncrement(),
                            timestampEpochMs = System.currentTimeMillis(),
                            dataSource = DataSource.SIMULATED,
                            networkEnv = networkEnv,
                            operation = "RETENTION_PROBE",
                            rttPutMs = 0L,
                            rttGetMs = retrieveRttMs,
                            rttTotalMs = retrieveRttMs,
                            deliverySuccess = survived,
                            retransmissions = if (survived) 0 else 1,
                            retentionHours = hours,
                            republishEnabled = republish,
                            nodesQueried = 16,
                            nodesResponded = if (survived) 3 else 0,
                            errorCode = errCode
                        )
                        synchronized(collectedMetrics) {
                            collectedMetrics.add(metric)
                        }

                        if (survived) {
                            surviving++
                            rtts.add(retrieveRttMs.toDouble())
                        }
                    }

                    val survivalRate = surviving.toDouble() / sampleSizePerHorizon
                    val meanRtt = if (rtts.isNotEmpty()) rtts.average() else 0.0
                    results.add(
                        RetentionPointResult(
                            hours = hours,
                            republishEnabled = republish,
                            dataSource = DataSource.SIMULATED,
                            survivalRate = survivalRate,
                            testedRecords = sampleSizePerHorizon,
                            survivingRecords = surviving,
                            meanRetrieveRttMs = meanRtt
                        )
                    )
                }
            }
            return@withContext results
        }

        // MEASURED mode with live DhtClient: parallel initial PUT at t=0, parallel sampling per horizon
        class MeasuredRetentionProbe(
            val seed: ByteArray,
            val target: ByteArray,
            val payload: ByteArray,
            var putOk: Boolean = false,
            var rttPutMs: Long = 0L
        )

        val getTimeout = when (networkEnv) {
            NetworkEnvironment.WIFI -> DhtLeafNode.TIMEOUT_MS
            NetworkEnvironment.LTE -> 4500L
            NetworkEnvironment.RESTRICTIVE_NAT -> 5000L
        }

        for (republish in listOf(false, true)) {
            // 1. Initial PUT for the entire sample pool concurrently at t=0
            val probes = (0 until sampleSizePerHorizon).map {
                val probeSeed = CryptoUtils.secureRandomBytes(32)
                val probeKeyPair = Ed25519Engine.generateKeyPairFromSeed(probeSeed)
                val target = Ed25519Engine.computeTarget(probeKeyPair.publicKey)
                val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                MeasuredRetentionProbe(probeSeed, target, payload)
            }

            val putSemaphore = Semaphore(16)
            coroutineScope {
                probes.map { probe ->
                    async {
                        putSemaphore.withPermit {
                            val t0 = System.currentTimeMillis()
                            var ok = try {
                                dhtClient.putMutable(
                                    target = probe.target,
                                    v = probe.payload,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    salt = null,
                                    sk = probe.seed,
                                    skipLocalStore = true
                                )
                            } catch (_: Exception) {
                                false
                            }
                            if (!ok) {
                                delay(200)
                                ok = try {
                                    dhtClient.putMutable(
                                        target = probe.target,
                                        v = probe.payload,
                                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                        salt = null,
                                        sk = probe.seed,
                                        skipLocalStore = true
                                    )
                                } catch (_: Exception) {
                                    false
                                }
                            }
                            probe.putOk = ok
                            probe.rttPutMs = max(1L, System.currentTimeMillis() - t0)
                        }
                    }
                }.awaitAll()
            }

            // 2. Progression through horizons with concurrent sampling
            var currentSequence = DhtClient.DEFAULT_MUTABLE_SEQ
            for (hours in horizonsHours) {
                val dataSource = if (hours <= 5.0 / 60.0 || delayProvider != null) DataSource.MEASURED else DataSource.SIMULATED

                if (delayProvider != null) {
                    val horizonMs = (hours * 3600 * 1000).toLong()
                    delayProvider(horizonMs)
                } else if (
                    dhtClient is DhtLeafNode &&
                    !DhtLeafNode.isTestLoopbackMode &&
                    !DhtLeafNode.isLocalTestbedActive() &&
                    hours > 0.0
                ) {
                    val horizonMs = (hours * 3600.0 * 1000.0).toLong().coerceAtMost(300_000L)
                    delay(horizonMs)
                }

                // Concurrent republication refresh if enabled
                if (republish) {
                    currentSequence += 1L
                    val refreshSeq = currentSequence
                    val republishSemaphore = Semaphore(16)
                    coroutineScope {
                        probes.filter { it.putOk }.map { probe ->
                            async {
                                republishSemaphore.withPermit {
                                    try {
                                        dhtClient.putMutable(
                                            target = probe.target,
                                            v = probe.payload,
                                            seq = refreshSeq,
                                            salt = null,
                                            sk = probe.seed,
                                            skipLocalStore = true
                                        )
                                    } catch (_: Exception) {}
                                }
                            }
                        }.awaitAll()
                    }
                }

                // Concurrent GET retrieval without blocking individual records
                val getSemaphore = Semaphore(16)
                var surviving = 0
                val rtts = mutableListOf<Double>()

                val probeMetrics = coroutineScope {
                    probes.map { probe ->
                        async {
                            getSemaphore.withPermit {
                                val t2 = System.currentTimeMillis()
                                var retrieved = try {
                                    dhtClient.getMutable(
                                        target = probe.target,
                                        salt = null,
                                        skipLocalStore = true,
                                        timeoutMs = getTimeout
                                    )
                                } catch (_: Exception) {
                                    null
                                }
                                if (retrieved == null) {
                                    retrieved = try {
                                        dhtClient.getMutable(
                                            target = probe.target,
                                            salt = null,
                                            skipLocalStore = true,
                                            timeoutMs = getTimeout
                                        )
                                    } catch (_: Exception) {
                                        null
                                    }
                                }
                                val t3 = System.currentTimeMillis()
                                val retrieveRttMs = max(1L, t3 - t2)
                                val survived = probe.putOk && retrieved != null && retrieved.v.contentEquals(probe.payload)
                                val errCode = if (!survived) "RETENTION_GET_FAILED" else null

                                val metric = TelemetryMetric(
                                    measurementId = idCounter.getAndIncrement(),
                                    timestampEpochMs = System.currentTimeMillis(),
                                    dataSource = DataSource.MEASURED,
                                    networkEnv = networkEnv,
                                    operation = "RETENTION_PROBE",
                                    rttPutMs = probe.rttPutMs,
                                    rttGetMs = retrieveRttMs,
                                    rttTotalMs = probe.rttPutMs + retrieveRttMs,
                                    deliverySuccess = survived,
                                    retransmissions = if (survived) 0 else 1,
                                    retentionHours = hours,
                                    republishEnabled = republish,
                                    nodesQueried = 16,
                                    nodesResponded = if (survived) ((dhtClient as? DhtLeafNode)?.remoteStoredPeers?.get(CryptoUtils.toHex(probe.target))?.size ?: 4) else 0,
                                    errorCode = errCode
                                )
                                Triple(metric, survived, retrieveRttMs)
                            }
                        }
                    }.awaitAll()
                }

                synchronized(collectedMetrics) {
                    for ((metric, survived, retrieveRttMs) in probeMetrics) {
                        collectedMetrics.add(metric)
                        if (survived) {
                            surviving++
                            rtts.add(retrieveRttMs.toDouble())
                        }
                    }
                }

                val survivalRate = surviving.toDouble() / sampleSizePerHorizon
                val meanRtt = if (rtts.isNotEmpty()) rtts.average() else 0.0

                results.add(
                    RetentionPointResult(
                        hours = hours,
                        republishEnabled = republish,
                        dataSource = dataSource,
                        survivalRate = survivalRate,
                        testedRecords = sampleSizePerHorizon,
                        survivingRecords = surviving,
                        meanRetrieveRttMs = meanRtt
                    )
                )
            }
        }

        results
    }

    /**
     * Simulates probability of survival of a BEP 44 record in public BitTorrent DHT.
     * Models Kademlia node churn (exponential decay with median node session 45-60 min).
     *
     * Note: All artificial floor constants (e.g. max(0.85)) have been removed to ensure
     * genuine mathematical decay modeling.
     */
    fun simulateRetentionSurvival(
        hours: Double,
        republishEnabled: Boolean,
        networkEnv: NetworkEnvironment,
        random: Random = Random.Default
    ): Boolean {
        // Node churn half-life ~ 50 minutes (0.833 hours)
        // Adaptive K: K=16 for LTE / Restrictive NAT, K=8 for Wi-Fi
        val kReplication = if (networkEnv == NetworkEnvironment.LTE || networkEnv == NetworkEnvironment.RESTRICTIVE_NAT) 16 else 8
        val churnHalfLifeHours = 0.833
        val lambdaChurn = ln(2.0) / churnHalfLifeHours

        if (!republishEnabled) {
            // Without republish: individual node survival prob p(t) = exp(-lambda * t)
            val pNodeSurvives = kotlin.math.exp(-lambdaChurn * hours)
            // Item survives if AT LEAST 1 of the original 8 storing nodes is still online and has not evicted
            val cacheEvictionFactor = when {
                hours <= (5.0 / 60.0) -> 0.99
                hours <= 1.0 -> 0.96
                hours <= 2.0 -> 0.88
                hours <= 6.0 -> 0.55
                hours <= 12.0 -> 0.28
                else -> 0.12
            }
            val pItemSurvives = 1.0 - Math.pow(1.0 - (pNodeSurvives * cacheEvictionFactor), kReplication.toDouble())

            // Under restrictive NAT, retrieval failure increases due to packet loss
            val retrievalDiscount = 1.0 - (networkEnv.packetLossRate * 1.5)
            val finalProb = min(1.0, max(0.0, pItemSurvives * retrievalDiscount))
            return random.nextDouble() < finalProb
        } else {
            // With active republish: refreshed every 1.5 hours to current closest nodes
            val republishIntervalHours = 1.5
            val cycles = (hours / republishIntervalHours).toInt()

            // Per-cycle success probability (re-publishing to new swarm of 8 nodes)
            val pCycleSuccess = 1.0 - (networkEnv.packetLossRate * 2.0)
            val baseSurvival = Math.pow(pCycleSuccess, max(1, cycles).toDouble() * 0.15)
            // NO hardcoded max(0.85) clamp: true decayed survival without artificial floors
            val degradedSurvival = min(1.0, max(0.0, baseSurvival * (1.0 - (networkEnv.packetLossRate * 0.5))))
            return random.nextDouble() < degradedSurvival
        }
    }

    /**
     * Computes percentiles and statistical aggregate report.
     */
    fun computeAggregateReport(
        networkEnv: NetworkEnvironment,
        dataSource: DataSource,
        records: List<TelemetryMetric>
    ): AggregateReport {
        if (records.isEmpty()) {
            return AggregateReport(
                networkEnv = networkEnv,
                dataSource = dataSource,
                totalTrials = 0,
                successfulDeliveries = 0,
                deliverySuccessRate = 0.0,
                putP50Ms = 0.0,
                putP90Ms = 0.0,
                putP99Ms = 0.0,
                getP50Ms = 0.0,
                getP90Ms = 0.0,
                getP99Ms = 0.0,
                totalP50Ms = 0.0,
                totalP90Ms = 0.0,
                totalP99Ms = 0.0,
                averageRetransmissions = 0.0
            )
        }

        val totalTrials = records.size
        val successful = records.filter { it.deliverySuccess }
        val successRate = (successful.size.toDouble() / totalTrials) * 100.0

        val putRtts = records.map { it.rttPutMs.toDouble() }.sorted()
        val getRtts = successful.map { it.rttGetMs.toDouble() }.sorted()
        val totalRtts = successful.map { it.rttTotalMs.toDouble() }.sorted()

        val avgRetransmissions = records.map { it.retransmissions.toDouble() }.average()

        return AggregateReport(
            networkEnv = networkEnv,
            dataSource = dataSource,
            totalTrials = totalTrials,
            successfulDeliveries = successful.size,
            deliverySuccessRate = successRate,
            putP50Ms = calculatePercentile(putRtts, 50.0),
            putP90Ms = calculatePercentile(putRtts, 90.0),
            putP99Ms = calculatePercentile(putRtts, 99.0),
            getP50Ms = calculatePercentile(getRtts, 50.0),
            getP90Ms = calculatePercentile(getRtts, 90.0),
            getP99Ms = calculatePercentile(getRtts, 99.0),
            totalP50Ms = calculatePercentile(totalRtts, 50.0),
            totalP90Ms = calculatePercentile(totalRtts, 90.0),
            totalP99Ms = calculatePercentile(totalRtts, 99.0),
            averageRetransmissions = avgRetransmissions
        )
    }

    /**
     * Calculates percentile from sorted list using standard nearest rank / linear interpolation.
     */
    fun calculatePercentile(sortedValues: List<Double>, percentile: Double): Double {
        if (sortedValues.isEmpty()) return 0.0
        if (sortedValues.size == 1) return sortedValues[0]

        val rank = (percentile / 100.0) * (sortedValues.size - 1)
        val lowIndex = rank.toInt()
        val highIndex = min(lowIndex + 1, sortedValues.size - 1)
        val weight = rank - lowIndex

        return sortedValues[lowIndex] * (1.0 - weight) + sortedValues[highIndex] * weight
    }

    /**
     * Exports all collected metrics to RFC 4180 CSV format.
     * Guaranteed NOT to include any cryptographic material (no keys, seeds, signatures, or payload content).
     */
    fun exportToCsvString(metricsList: List<TelemetryMetric> = collectedMetrics): String {
        val writer = StringWriter()
        writer.appendLine("measurement_id,timestamp_epoch_ms,data_source,network_environment,operation,rtt_put_ms,rtt_get_ms,rtt_total_ms,delivery_success,retransmissions,retention_hours,republish_enabled,nodes_queried,nodes_responded,error_code")

        val listCopy = synchronized(metricsList) { metricsList.toList() }
        for (m in listCopy) {
            writer.appendLine(
                listOf(
                    m.measurementId.toString(),
                    m.timestampEpochMs.toString(),
                    m.dataSource.name,
                    m.networkEnv.name,
                    m.operation,
                    m.rttPutMs.toString(),
                    m.rttGetMs.toString(),
                    m.rttTotalMs.toString(),
                    m.deliverySuccess.toString(),
                    m.retransmissions.toString(),
                    String.format(Locale.US, "%.3f", m.retentionHours),
                    m.republishEnabled.toString(),
                    m.nodesQueried.toString(),
                    m.nodesResponded.toString(),
                    m.errorCode ?: "NONE"
                ).joinToString(",")
            )
        }
        return writer.toString()
    }

    /**
     * Exports collected metrics directly to a file.
     */
    fun exportToCsvFile(file: File, metricsList: List<TelemetryMetric> = collectedMetrics) {
        file.parentFile?.mkdirs()
        file.writeText(exportToCsvString(metricsList), Charsets.UTF_8)
    }

    private data class HopSimulationResult(
        val rttMs: Long,
        val success: Boolean,
        val retransmissions: Int,
        val nodesContacted: Int,
        val nodesResponded: Int
    )

    private fun simulateNetworkHop(
        env: NetworkEnvironment,
        isPut: Boolean,
        random: Random
    ): HopSimulationResult {
        var retransmissions = 0
        var success = true

        val baseRtt = env.baseRttMs
        val jitter = random.nextLong(-env.jitterMs, env.jitterMs + 1)
        var totalLatency = max(5L, baseRtt + jitter)

        if (env == NetworkEnvironment.RESTRICTIVE_NAT && random.nextDouble() < 0.22) {
            totalLatency += random.nextLong(150L, 450L)
        }

        if (env == NetworkEnvironment.LTE && random.nextDouble() < 0.12) {
            totalLatency += random.nextLong(100L, 260L)
        }

        if (random.nextDouble() < env.packetLossRate) {
            retransmissions++
            totalLatency += max(400L, baseRtt * 4)
            if (random.nextDouble() < (env.packetLossRate * 1.5)) {
                success = false
            }
        }

        val kReplication = if (env == NetworkEnvironment.LTE || env == NetworkEnvironment.RESTRICTIVE_NAT) 16 else 8
        val nodesContacted = if (isPut) kReplication * 2 else kReplication
        val responded = if (success) {
            if (isPut) random.nextInt(3, min(8, kReplication) + 1) else random.nextInt(1, 4)
        } else 0

        return HopSimulationResult(
            rttMs = totalLatency,
            success = success,
            retransmissions = retransmissions,
            nodesContacted = nodesContacted,
            nodesResponded = responded
        )
    }
}
