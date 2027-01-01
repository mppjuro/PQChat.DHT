package org.pqchat.dht.performance

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.pqchat.dht.data.settings.AttachmentCoding

class DeliveryWorkloadTest {
    @Test
    @Tag("slow")
    fun measuresAuthenticatedDirectAndGroupDelivery() = runBlocking {
        val result = DeliveryWorkload(AttachmentCoding.OFF, 1.0, false, true, 5, 28_000L, 1).run()
        assertTrue(result.direct.single() != null)
        assertTrue(result.groups.single() != null)
        assertTrue(result.refreshes > 0)
        assertTrue(result.peakDepth >= 3)
        assertTrue(result.bytes > 900 * 3)
    }

    @Test
    @Tag("slow")
    fun measuresCodedDeliveryWithConstantRatePolling() = runBlocking {
        for (coding in listOf(AttachmentCoding.TWO_OF_THREE, AttachmentCoding.THREE_OF_FIVE)) {
            val result = DeliveryWorkload(coding, 1.0, true, false, 5, 50_000L, 1).run()
            assertTrue(result.direct.single() != null, "direct $coding")
            assertTrue(result.groups.single() != null, "group $coding")
            assertEquals(0, result.refreshes)
            assertEquals(3 * coding.totalShards, result.peakDepth)
            assertTrue(result.timerResumes > result.polls)
        }
    }
}
