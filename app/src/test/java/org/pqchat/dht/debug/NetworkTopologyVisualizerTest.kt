package org.pqchat.dht.debug

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory
import org.pqchat.dht.ui.components.computeTimelineMarkers
import org.pqchat.dht.ui.components.computeTrafficBreakdown

/**
 * Unit tests for [MessageDebugLogger] traffic timeline stream and [NetworkTopologyVisualizer]
 * breakdown / adversary-indistinguishability projections.
 */
class NetworkTopologyVisualizerTest {

    @Before
    fun setUp() {
        MessageDebugLogger.isEnabled = true
        MessageDebugLogger.clearTrafficEvents()
        MessageDebugLogger.emitCount.set(0)
    }

    @After
    fun tearDown() {
        MessageDebugLogger.clearTrafficEvents()
        MessageDebugLogger.emitCount.set(0)
    }

    @Test
    fun `logCoverTrafficEvent appends timeline events without incrementing emitCount`() {
        MessageDebugLogger.logCoverTrafficEvent(
            category = TrafficPacketCategory.POISSON_NOISE,
            targetHashHex = "deadbeefcafebabe01234567",
            frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
            intervalSeconds = 2.4,
            label = "Poisson Dummy"
        )
        MessageDebugLogger.logCoverTrafficEvent(
            category = TrafficPacketCategory.COVER_ACK,
            targetHashHex = "1234567890abcdef",
            frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
            intervalSeconds = 1.7,
            label = "Cover ACK"
        )

        val events = MessageDebugLogger.trafficEvents.value
        assertEquals(2, events.size)
        assertEquals("deadbeef", events[0].targetHashPrefix)
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, events[0].frameSizeBytes)
        assertEquals(TrafficPacketCategory.COVER_ACK, events[1].category)
        assertEquals("Cover event logging must not increment JSON emitCount", 0, MessageDebugLogger.emitCount.get())
    }

    @Test
    fun `traffic ring buffer caps at 120 events and clears cleanly`() {
        repeat(150) { idx ->
            MessageDebugLogger.logCoverTrafficEvent(
                category = TrafficPacketCategory.COVER_TRAFFIC,
                targetHashHex = "%08x".format(idx),
                frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
            )
        }

        val buffered = MessageDebugLogger.trafficEvents.value
        assertEquals(120, buffered.size)
        assertEquals("0000001e", buffered.first().targetHashPrefix)
        assertEquals("00000095", buffered.last().targetHashPrefix)

        MessageDebugLogger.clearTrafficEvents()
        assertTrue(MessageDebugLogger.trafficEvents.value.isEmpty())
    }

    @Test
    fun `emitDebugDemoBurst populates mixed real and cover 900B frames without metadata leak`() {
        MessageDebugLogger.emitDebugDemoBurst()
        val events = MessageDebugLogger.trafficEvents.value
        assertEquals(12, events.size)
        assertTrue(events.all { it.frameSizeBytes == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES })

        val breakdown = computeTrafficBreakdown(events)
        assertEquals(12, breakdown.totalPackets)
        assertEquals(3, breakdown.realCount)
        assertEquals(3, breakdown.coverCount)
        assertEquals(3, breakdown.poissonNoiseCount)
        assertEquals(2, breakdown.coverAckCount)
        assertEquals(1, breakdown.republishCount)
        assertTrue(breakdown.allFramesUniform900B)
        assertEquals(75f, breakdown.coverRatioPercent, 0.5f)
    }

    @Test
    fun `adversary timeline markers project every packet to uniform 900B size regardless of category`() {
        val now = 1_800_000_000_000L
        val sample = listOf(
            MessageDebugLogger.TrafficTimelineEvent(
                id = 1,
                timestampMs = now - 30_000L,
                category = TrafficPacketCategory.REAL_MESSAGE,
                direction = "OUTGOING",
                frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                targetHashPrefix = "11112222",
                label = "Text"
            ),
            MessageDebugLogger.TrafficTimelineEvent(
                id = 2,
                timestampMs = now - 15_000L,
                category = TrafficPacketCategory.POISSON_NOISE,
                direction = "OUTGOING",
                frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                targetHashPrefix = "33334444",
                label = "Noise"
            ),
            MessageDebugLogger.TrafficTimelineEvent(
                id = 3,
                timestampMs = now - 90_000L, // Outside 60s window
                category = TrafficPacketCategory.COVER_TRAFFIC,
                direction = "OUTGOING",
                frameSizeBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                targetHashPrefix = "55556666",
                label = "Stale"
            )
        )

        val markers = computeTimelineMarkers(sample, windowMs = 60_000L, nowMs = now)
        assertEquals(2, markers.size)
        assertEquals(0.5f, markers[0].normalizedX, 0.01f)
        assertEquals(0.75f, markers[1].normalizedX, 0.01f)
        assertTrue(markers.all { it.adversaryUniformBytes == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES })
    }
}
