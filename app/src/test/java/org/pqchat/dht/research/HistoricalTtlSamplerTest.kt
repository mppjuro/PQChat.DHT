package org.pqchat.dht.research

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode

class HistoricalTtlSamplerTest {

    private lateinit var mockDhtClient: ResearchTelemetryManagerTest.MockDhtClient
    private val recordedSamples = mutableListOf<TtlSampleEvent>()

    @Before
    fun setup() {
        mockDhtClient = ResearchTelemetryManagerTest.MockDhtClient()
        recordedSamples.clear()
    }

    @Test
    fun `test tracking packet and sampling retention lifecycle`() = runBlocking {
        val sampler = HistoricalTtlSampler(
            dhtClient = mockDhtClient,
            onSampleRecorded = { recordedSamples.add(it) }
        )

        val target = CryptoUtils.secureRandomBytes(20)
        val initialTime = 1_000_000L

        // Store item in mock DHT
        mockDhtClient.putMutable(target, ByteArray(900), 1L, null, ByteArray(32))

        // Track packet
        sampler.trackPacket(target, initialPutEpochMs = initialTime, republishActive = true)
        assertEquals(1, sampler.getTrackedCount())
        assertEquals(1, sampler.getActiveTrackingCount())

        // Pass 1: 15 minutes elapsed, item is alive in DHT
        val pass1Time = initialTime + 15 * 60 * 1000L
        val pass1Count = sampler.executeSamplingPass(pass1Time, "sess_1")
        assertEquals(1, pass1Count)
        assertEquals(1, recordedSamples.size)

        val sample1 = recordedSamples[0]
        assertTrue("Item should be detected alive on pass 1", sample1.isAlive)
        assertEquals(15.0, sample1.elapsedMinutes, 0.01)
        assertEquals(0.25, sample1.elapsedHours, 0.01)
        assertTrue(sample1.republishActive)
        assertNull("Confirmed lifespan is not set while still alive", sample1.confirmedLifespanMinutes)

        // Simulate item evicted / expired from DHT (e.g. node dropped cache)
        mockDhtClient.storedItems.remove(CryptoUtils.toHex(target))

        // Pass 2: 30 minutes elapsed, first miss
        val pass2Time = initialTime + 30 * 60 * 1000L
        sampler.executeSamplingPass(pass2Time, "sess_1")
        assertEquals(2, recordedSamples.size)
        val sample2 = recordedSamples[1]
        assertFalse("Item should be missed on pass 2", sample2.isAlive)

        // Pass 3: 45 minutes elapsed, second consecutive miss -> confirmed expired!
        val pass3Time = initialTime + 45 * 60 * 1000L
        sampler.executeSamplingPass(pass3Time, "sess_1")
        assertEquals(3, recordedSamples.size)
        val sample3 = recordedSamples[2]
        assertFalse("Item should be marked expired", sample3.isAlive)
        assertNotNull("Confirmed lifespan should be calculated", sample3.confirmedLifespanMinutes)
        assertEquals("Lifespan corresponds to last seen time (15 min)", 15.0, sample3.confirmedLifespanMinutes!!, 0.01)

        // Subsequent pass should ignore expired items
        val pass4Count = sampler.executeSamplingPass(initialTime + 60 * 60 * 1000L, "sess_1")
        assertEquals(0, pass4Count)
    }

    @Test
    fun `test calibration probe injection generates dual decay and republish targets`() = runBlocking {
        val sampler = HistoricalTtlSampler(
            dhtClient = mockDhtClient,
            onSampleRecorded = { recordedSamples.add(it) }
        )

        val success = sampler.injectCalibrationProbePair()
        assertTrue("Calibration probe injection should succeed", success)
        assertEquals("Should register 2 tracked calibration packets", 2, sampler.getTrackedCount())
    }

    @Test
    fun `test multipoint replica decay curve K to 0 and probeAllReplicas`() = runBlocking {
        var recordedProbeAllReplicas = false
        var currentRespondedCount = 8

        val client = object : DhtClient by mockDhtClient {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): DhtLeafNode.MutableItem? {
                recordedProbeAllReplicas = probeAllReplicas
                if (currentRespondedCount <= 0) return null
                return DhtLeafNode.MutableItem(
                    v = ByteArray(900),
                    seq = 1L,
                    k = ByteArray(32),
                    sig = ByteArray(64),
                    salt = salt,
                    token = null,
                    responder = null,
                    nodesQueried = 24,
                    nodesResponded = currentRespondedCount,
                    lookupHops = 3
                )
            }
        }

        val sampler = HistoricalTtlSampler(
            dhtClient = client,
            onSampleRecorded = { recordedSamples.add(it) }
        )

        val target = CryptoUtils.secureRandomBytes(20)
        val initialTime = 10_000_000L
        sampler.trackPacket(target, initialPutEpochMs = initialTime, republishActive = false)

        // Window 1 (15m): 8 replicas responding
        currentRespondedCount = 8
        sampler.executeSamplingPass(initialTime + 15 * 60 * 1000L, "sess_decay")
        assertTrue("Sampler must set probeAllReplicas = true", recordedProbeAllReplicas)
        assertEquals(1, recordedSamples.size)
        assertEquals(8, recordedSamples[0].nodesResponded)
        assertTrue(recordedSamples[0].isAlive)

        // Window 2 (30m): 5 replicas responding
        currentRespondedCount = 5
        sampler.executeSamplingPass(initialTime + 30 * 60 * 1000L, "sess_decay")
        assertEquals(2, recordedSamples.size)
        assertEquals(5, recordedSamples[1].nodesResponded)
        assertTrue(recordedSamples[1].isAlive)

        // Window 3 (45m): 2 replicas responding
        currentRespondedCount = 2
        sampler.executeSamplingPass(initialTime + 45 * 60 * 1000L, "sess_decay")
        assertEquals(3, recordedSamples.size)
        assertEquals(2, recordedSamples[2].nodesResponded)
        assertTrue(recordedSamples[2].isAlive)

        // Window 4 (60m): 0 replicas responding (evicted/expired)
        currentRespondedCount = 0
        sampler.executeSamplingPass(initialTime + 60 * 60 * 1000L, "sess_decay")
        assertEquals(4, recordedSamples.size)
        assertEquals(0, recordedSamples[3].nodesResponded)
        assertFalse(recordedSamples[3].isAlive)
    }

    @Test
    fun `test dynamic probe interval flow updates timer`() = runBlocking {
        val intervalFlow = kotlinx.coroutines.flow.MutableStateFlow(15 * 60 * 1000L)
        val sampler = HistoricalTtlSampler(
            dhtClient = mockDhtClient,
            probeIntervalFlow = intervalFlow,
            onSampleRecorded = { recordedSamples.add(it) }
        )

        assertEquals(15 * 60 * 1000L, sampler.probeIntervalMs)

        // Update settings flow
        intervalFlow.value = 5 * 60 * 1000L
        sampler.start { "test_session" }
        kotlinx.coroutines.delay(100L)

        assertEquals(5 * 60 * 1000L, sampler.probeIntervalMs)
        sampler.stop()
    }

    @Test
    fun `test enrichment with AndroidResourceProfiler and network provider`() = runBlocking {
        val profiler = org.pqchat.dht.debug.AndroidResourceProfiler(
            context = null,
            dhtClient = mockDhtClient,
            pollingStateProvider = { "DOZE_SLEEP" },
            lambdaProvider = { 1.0 / 600.0 },
            batteryCurrentProvider = { 45000L },
            batteryLevelProvider = { 75 }
        )

        val sampler = HistoricalTtlSampler(
            dhtClient = mockDhtClient,
            resourceProfiler = profiler,
            networkTypeProvider = { "TOR_SOCKS5" },
            onSampleRecorded = { recordedSamples.add(it) }
        )

        val target = CryptoUtils.secureRandomBytes(20)
        mockDhtClient.putMutable(target, ByteArray(900), 1L, null, ByteArray(32))
        sampler.trackPacket(target, initialPutEpochMs = 1_000_000L, republishActive = false)

        sampler.executeSamplingPass(1_000_000L + 15 * 60 * 1000L, "sess_prof")
        assertEquals(1, recordedSamples.size)
        val sample = recordedSamples[0]

        assertEquals("TOR_SOCKS5", sample.networkType)
        assertEquals("DOZE_SLEEP", sample.pollingState)
        assertEquals(45000L, sample.batteryCurrentUa)
        assertEquals(75, sample.batteryLevelPct)
        assertEquals(1.0 / 600.0, sample.poissonLambda, 0.00001)
        assertEquals(8, sample.replicationK)
        assertEquals(RepublishMode.NO_REPUBLISH, sample.republishMode)
    }

    @Test
    fun `test calibration probe triplet and RepublishMode propagation`() = runBlocking {
        val sampler = HistoricalTtlSampler(
            dhtClient = mockDhtClient,
            onSampleRecorded = { recordedSamples.add(it) }
        )

        val ok = sampler.injectCalibrationProbeTriplet()
        assertTrue("Calibration triplet injection should succeed", ok)
        assertEquals("Should register 3 tracked calibration packets", 3, sampler.getTrackedCount())

        val passTime = System.currentTimeMillis() + 15 * 60 * 1000L
        val count = sampler.executeSamplingPass(passTime, "sess_triplet")
        assertEquals(3, count)
        val modes = recordedSamples.map { it.republishMode }.toSet()
        assertEquals(setOf(RepublishMode.NO_REPUBLISH, RepublishMode.OWN_REPUBLISH, RepublishMode.CROWD_REPUBLISH), modes)

        val extraTarget = CryptoUtils.secureRandomBytes(20)
        val extraPrefix = CryptoUtils.toHex(extraTarget).take(8)
        mockDhtClient.putMutable(extraTarget, ByteArray(900), 1L, null, ByteArray(32))
        sampler.trackPacket(extraTarget, initialPutEpochMs = 1_000_000L, republishMode = RepublishMode.OWN_REPUBLISH)
        sampler.updateRepublishMode(extraTarget, RepublishMode.CROWD_REPUBLISH)
        recordedSamples.clear()
        sampler.executeSamplingPass(1_000_000L + 3_600_000L, "sess_triplet")
        val extraSample = recordedSamples.firstOrNull { it.targetPrefix == extraPrefix }
        assertNotNull("Expected recorded sample for extra target", extraSample)
        assertEquals(RepublishMode.CROWD_REPUBLISH, extraSample!!.republishMode)
        assertEquals(1.0, extraSample.replicaSurvivalRatio, 0.001)
    }

    @Test
    fun `test calibration triplet on DualStackDhtClient injects all three arms without short-circuit`() = runBlocking {
        val savedLoopback = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = true
        try {
            val primary = ResearchTelemetryManagerTest.MockDhtClient()
            val secondary = ResearchTelemetryManagerTest.MockDhtClient()
            val dual = org.pqchat.dht.network.transport.DualStackDhtClient(primary, secondary)
            val pool = org.pqchat.dht.traffic.BlindRepublishPool()
            val sampler = HistoricalTtlSampler(
                dhtClient = dual,
                onSampleRecorded = { recordedSamples.add(it) },
                blindRepublishPool = pool
            )

            val ok = sampler.injectCalibrationProbeTriplet()
            assertTrue("Dual-stack triplet injection must succeed", ok)
            assertEquals("All 6 calibration arms (3 Mainline + 3 libp2p) must be registered", 6, sampler.getTrackedCount())
            assertEquals("Primary Mainline backend must receive all 3 arms", 3, primary.storedItems.size)
            assertEquals("Secondary libp2p backend must receive all 3 arms", 3, secondary.storedItems.size)
            assertEquals("Both CROWD_REPUBLISH arms must be cached in BlindRepublishPool", 2, pool.size())

            val probed = sampler.executeSamplingPass(System.currentTimeMillis() + 15 * 60 * 1000L, "sess_ds_triplet")
            assertEquals(6, probed)
            val mainlineModes = recordedSamples.filter { it.transportBackend == "MAINLINE_BEP44" }.map { it.republishMode }.toSet()
            val libp2pModes = recordedSamples.filter { it.transportBackend == "LIBP2P_KADEMLIA" }.map { it.republishMode }.toSet()
            val expectedModes = setOf(RepublishMode.NO_REPUBLISH, RepublishMode.OWN_REPUBLISH, RepublishMode.CROWD_REPUBLISH)
            assertEquals(expectedModes, mainlineModes)
            assertEquals(expectedModes, libp2pModes)
        } finally {
            DhtLeafNode.isTestLoopbackMode = savedLoopback
        }
    }

    @Test
    fun `test calibration OWN_REPUBLISH and CROWD_REPUBLISH periodically renew after probe phase while NO_REPUBLISH decays`() = runBlocking {
        val opLog = mutableListOf<String>()
        val publishedSeqsByPrefix = mutableMapOf<String, MutableList<Long>>()
        var nowMs = 1_000_000L

        val spyClient = object : DhtClient by mockDhtClient {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): DhtLeafNode.MutableItem? {
                opLog.add("GET:${CryptoUtils.toHex(target).take(8)}")
                return mockDhtClient.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            }

            override suspend fun putMutablePreSigned(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                pk: ByteArray,
                sig: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                // Verify every pre-signed calibration publish has an authentic Ed25519 signature and target
                assertTrue(
                    "Pre-signed calibration record must match SHA-1(pk)",
                    org.pqchat.dht.crypto.Ed25519Engine.computeTarget(pk, salt).contentEquals(target)
                )
                assertTrue(
                    "Pre-signed calibration record must have valid Ed25519 signature",
                    org.pqchat.dht.crypto.Ed25519Engine.verify(
                        pk,
                        org.pqchat.dht.dht.bencode.Bencode.encodeBep44SignData(v, seq, salt),
                        sig
                    )
                )
                val prefix = CryptoUtils.toHex(target).take(8)
                opLog.add("PUT:$prefix:$seq")
                publishedSeqsByPrefix.getOrPut(prefix) { mutableListOf() }.add(seq)
                return mockDhtClient.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
            }
        }

        val pool = org.pqchat.dht.traffic.BlindRepublishPool()
        val republishIntervalMs = 30 * 60 * 1000L
        val sampler = HistoricalTtlSampler(
            dhtClient = spyClient,
            onSampleRecorded = { recordedSamples.add(it) },
            blindRepublishPool = pool,
            ownRepublishIntervalMs = republishIntervalMs,
            crowdRepublishIntervalMs = republishIntervalMs,
            clockProvider = { nowMs }
        )

        assertTrue(sampler.injectCalibrationProbeTriplet())
        assertEquals(3, sampler.getTrackedCount())
        assertEquals("CROWD_REPUBLISH arm must be inserted into BlindRepublishPool on injection", 1, pool.size(nowMs))

        // Identify target prefix for each mode via initial sampling pass before any republish is due (t + 15m)
        nowMs += 15 * 60 * 1000L
        sampler.executeSamplingPass(nowMs, "sess_repub")
        assertEquals(3, recordedSamples.size)
        val noRepubPrefix = recordedSamples.first { it.republishMode == RepublishMode.NO_REPUBLISH }.targetPrefix
        val ownRepubPrefix = recordedSamples.first { it.republishMode == RepublishMode.OWN_REPUBLISH }.targetPrefix
        val crowdRepubPrefix = recordedSamples.first { it.republishMode == RepublishMode.CROWD_REPUBLISH }.targetPrefix

        // Simulate DHT eviction of all 3 records right before the 30-minute renewal window
        mockDhtClient.storedItems.clear()
        opLog.clear()
        recordedSamples.clear()

        // Pass at t + 30m: Probe MUST run before Republish (recording alive=false), then OWN & CROWD renew!
        nowMs = 1_000_000L + republishIntervalMs
        sampler.executeSamplingPass(nowMs, "sess_repub")
        assertEquals(3, recordedSamples.size)
        assertTrue("All 3 evicted targets must be observed dead BEFORE Phase 2 republish", recordedSamples.all { !it.isAlive })

        val lastGetIndex = opLog.indexOfLast { it.startsWith("GET:") }
        val firstPutIndex = opLog.indexOfFirst { it.startsWith("PUT:") }
        assertTrue("Expected renewal PUT operations after probes: $opLog", firstPutIndex >= 0)
        assertTrue("All GET probes must execute strictly before PUT renewals: $opLog", lastGetIndex < firstPutIndex)

        assertEquals(listOf(1L), publishedSeqsByPrefix[noRepubPrefix])
        assertEquals(listOf(1L, 2L), publishedSeqsByPrefix[ownRepubPrefix])
        assertEquals(listOf(1L, 1L), publishedSeqsByPrefix[crowdRepubPrefix])
        assertEquals(1, sampler.getCalibrationRepublishCount(RepublishMode.OWN_REPUBLISH))
        assertEquals(1, sampler.getCalibrationRepublishCount(RepublishMode.CROWD_REPUBLISH))
        assertEquals(0, sampler.getCalibrationRepublishCount(RepublishMode.NO_REPUBLISH))

        // Pass at t + 45m: OWN and CROWD recovered via renewal, while NO_REPUBLISH hits 2nd consecutive miss & expires!
        recordedSamples.clear()
        nowMs += 15 * 60 * 1000L
        sampler.executeSamplingPass(nowMs, "sess_repub")
        val byMode = recordedSamples.associateBy { it.republishMode }
        assertTrue("OWN_REPUBLISH must be alive after renewal", byMode[RepublishMode.OWN_REPUBLISH]!!.isAlive)
        assertTrue("CROWD_REPUBLISH must be alive after renewal", byMode[RepublishMode.CROWD_REPUBLISH]!!.isAlive)
        assertFalse("NO_REPUBLISH must remain dead", byMode[RepublishMode.NO_REPUBLISH]!!.isAlive)
        assertNotNull("NO_REPUBLISH must record confirmedLifespanMinutes on 2nd miss", byMode[RepublishMode.NO_REPUBLISH]!!.confirmedLifespanMinutes)

        // Pass at t + 60m: OWN_REPUBLISH advances monotonically to seq = 3
        nowMs = 1_000_000L + 2 * republishIntervalMs
        sampler.executeSamplingPass(nowMs, "sess_repub")
        assertEquals(listOf(1L, 2L, 3L), publishedSeqsByPrefix[ownRepubPrefix])
        assertEquals(2, sampler.getCalibrationRepublishCount(RepublishMode.OWN_REPUBLISH))
    }
}
