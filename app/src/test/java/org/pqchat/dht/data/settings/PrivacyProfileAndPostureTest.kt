package org.pqchat.dht.data.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.pqchat.dht.network.tor.TorState
import org.pqchat.dht.traffic.AdaptivePollingManager

/**
 * Unit tests covering [PrivacyProfile] presets, constant-rate polling decoupling in
 * [AdaptivePollingManager], and honest fail-closed reporting in [PrivacyPosture].
 */
class PrivacyProfileAndPostureTest {

    @Test
    fun `applyPrivacyProfile updates all settings atomically`() {
        val settings = AppSettingsManager(context = null)

        assertEquals(PrivacyProfile.BALANCED, settings.privacyProfile.value)
        assertFalse(settings.isStrictPoissonShapingEnabled.value)
        assertFalse(settings.isConstantRatePollingEnabled.value)
        assertTrue(settings.isDirectStreamEnabled.value)

        settings.applyPrivacyProfile(PrivacyProfile.HIGH_PRIVACY)
        assertEquals(PrivacyProfile.HIGH_PRIVACY, settings.privacyProfile.value)
        assertTrue(settings.isStrictPoissonShapingEnabled.value)
        assertTrue(settings.isConstantRatePollingEnabled.value)
        assertFalse(settings.isDirectStreamEnabled.value)
        assertEquals(PrivacyProfile.CONSTANT_RATE_POLLING_INTERVAL_MS, settings.intervalForegroundChat.value)
        assertEquals(PrivacyProfile.CONSTANT_RATE_POLLING_INTERVAL_MS, settings.intervalAppActive.value)
        assertEquals(PrivacyProfile.CONSTANT_RATE_POLLING_INTERVAL_MS, settings.intervalBackgroundIdle.value)
        assertEquals(DefaultIntervals.DOZE_SLEEP, settings.intervalDozeSleep.value)

        settings.applyPrivacyProfile(PrivacyProfile.FAST)
        assertEquals(PrivacyProfile.FAST, settings.privacyProfile.value)
        assertFalse(settings.isStrictPoissonShapingEnabled.value)
        assertFalse(settings.isConstantRatePollingEnabled.value)
        assertTrue(settings.isDirectStreamEnabled.value)
        assertEquals(5_000L, settings.intervalForegroundChat.value)
        assertEquals(30_000L, settings.intervalAppActive.value)
        assertEquals(180_000L, settings.intervalBackgroundIdle.value)
        assertEquals(DefaultIntervals.DOZE_SLEEP, settings.intervalDozeSleep.value)

        settings.applyPrivacyProfile(PrivacyProfile.BALANCED)
        assertEquals(PrivacyProfile.BALANCED, settings.privacyProfile.value)
        assertFalse(settings.isStrictPoissonShapingEnabled.value)
        assertFalse(settings.isConstantRatePollingEnabled.value)
        assertTrue(settings.isDirectStreamEnabled.value)
        assertEquals(DefaultIntervals.FOREGROUND_CHAT, settings.intervalForegroundChat.value)
        assertEquals(DefaultIntervals.APP_ACTIVE, settings.intervalAppActive.value)
        assertEquals(DefaultIntervals.BACKGROUND_IDLE, settings.intervalBackgroundIdle.value)
    }

    @Test
    fun `clampLambda rejects non-finite and out-of-range values`() {
        assertEquals(PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC, PrivacyProfile.clampLambda(Double.NaN), 1e-12)
        assertEquals(PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC, PrivacyProfile.clampLambda(0.0), 1e-12)
        assertEquals(PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC, PrivacyProfile.clampLambda(-1.0), 1e-12)
        assertEquals(PrivacyProfile.MIN_POISSON_LAMBDA_PER_SEC, PrivacyProfile.clampLambda(1e-9), 1e-12)
        assertEquals(PrivacyProfile.MAX_POISSON_LAMBDA_PER_SEC, PrivacyProfile.clampLambda(5.0), 1e-12)
    }

    @Test
    fun `constant-rate polling ignores chat focus changes and avoids extra polls`() {
        val pollCount = java.util.concurrent.atomic.AtomicInteger(0)
        val manager = AdaptivePollingManager(onPollRequested = { pollCount.incrementAndGet() })
        manager.isFastMode = true
        manager.jitterRatio = 0.0
        manager.constantRateIntervalMs = 60_000L
        manager.constantRatePollingEnabled = true
        try {
            manager.transitionTo(AdaptivePollingManager.PollingState.BACKGROUND_IDLE)
            val deadlineMs = System.currentTimeMillis() + 2_000L
            while ((pollCount.get() < 1 || manager.isSyncing.value) && System.currentTimeMillis() < deadlineMs) {
                Thread.sleep(10L)
            }
            assertEquals(1, pollCount.get())
            assertEquals(60_000L, manager.getCurrentIntervalMs())

            manager.onChatOpened("peer-1")
            assertEquals(60_000L, manager.getCurrentIntervalMs())
            assertEquals(AdaptivePollingManager.PollingState.BACKGROUND_IDLE, manager.currentState.value)

            manager.onChatClosed()
            assertEquals(60_000L, manager.getCurrentIntervalMs())

            manager.transitionTo(AdaptivePollingManager.PollingState.APP_ACTIVE_OTHER)
            assertEquals(60_000L, manager.getCurrentIntervalMs())
            Thread.sleep(100L)
            assertEquals(1, pollCount.get())

            manager.transitionTo(AdaptivePollingManager.PollingState.FOREGROUND_CHAT)
            assertEquals(60_000L, manager.getCurrentIntervalMs())
            Thread.sleep(100L)
            assertEquals(1, pollCount.get())

            manager.transitionTo(AdaptivePollingManager.PollingState.DOZE_SLEEP)
            assertEquals(manager.intervalDozeSleepMs, manager.getCurrentIntervalMs())
            assertEquals(-1L, manager.nextPollInMs.value)
        } finally {
            manager.pause()
        }
    }

    @Test
    fun `posture reports fail-closed Tor states and detects custom overrides`() {
        val settings = AppSettingsManager(context = null)
        settings.setTorEnabled(true)
        settings.applyPrivacyProfile(PrivacyProfile.HIGH_PRIVACY)

        val errorPosture = PrivacyPosture.evaluate(
            profile = settings.privacyProfile.value,
            torEnabled = settings.isTorEnabled.value,
            torState = TorState.Error("socks refused"),
            strictPoissonEnabled = settings.isStrictPoissonShapingEnabled.value,
            poissonLambdaPerSec = settings.poissonLambdaPerSec.value,
            nextScheduledTickAtMs = 10_000L,
            nowMs = 4_500L,
            outboundQueueDepth = 3,
            constantRatePollingEnabled = settings.isConstantRatePollingEnabled.value,
            activePollingIntervalMs = 60_000L,
            attachmentCoding = AttachmentCoding.TWO_OF_THREE,
            directStreamEnabled = settings.isDirectStreamEnabled.value,
            allowClearnetDirectStream = false,
            sqiSignDirectTextEnabled = true,
            foregroundIntervalMs = settings.intervalForegroundChat.value
        )
        assertFalse(errorPosture.isCustomOverride)
        assertTrue(errorPosture.torFailClosedActive)
        assertTrue(errorPosture.downgradeBlockedOnFailure)
        assertEquals("Error (fail-closed, no fallback)", errorPosture.torStateLabel)
        assertEquals(480L, errorPosture.meanSendIntervalSeconds)
        assertEquals(6L, errorPosture.nextScheduledSendEtaSeconds)
        assertEquals(3, errorPosture.outboundQueueDepth)
        assertEquals("Blocked", errorPosture.directStreamStatus)
        assertTrue(errorPosture.limitations.any { it.contains("fail-closed") })
        assertTrue(errorPosture.limitations.any { it.contains("Reed-Solomon") })
        assertTrue(errorPosture.limitations.any { it.contains("SQIsign") })
        // Active privacy controls remain unchanged on Tor failure.
        assertTrue(settings.isTorEnabled.value)
        assertTrue(settings.isStrictPoissonShapingEnabled.value)
        assertTrue(settings.isConstantRatePollingEnabled.value)
        assertFalse(settings.isDirectStreamEnabled.value)

        val bootstrappingPosture = PrivacyPosture.evaluate(
            profile = PrivacyProfile.HIGH_PRIVACY,
            torEnabled = true,
            torState = TorState.Bootstrapping(progress = 45, summary = "Loading relay descriptors"),
            strictPoissonEnabled = false,
            poissonLambdaPerSec = 1.0 / 480.0,
            nextScheduledTickAtMs = 0L,
            nowMs = 1_000L,
            outboundQueueDepth = -2,
            constantRatePollingEnabled = true,
            activePollingIntervalMs = 60_000L,
            attachmentCoding = AttachmentCoding.OFF,
            directStreamEnabled = true,
            allowClearnetDirectStream = false,
            sqiSignDirectTextEnabled = false
        )
        assertTrue(bootstrappingPosture.isCustomOverride)
        assertEquals("Bootstrapping 45% (fail-closed wait)", bootstrappingPosture.torStateLabel)
        assertNull(bootstrappingPosture.nextScheduledSendEtaSeconds)
        assertEquals(0, bootstrappingPosture.outboundQueueDepth)
        assertEquals("Tor-only", bootstrappingPosture.directStreamStatus)
    }

    @Test
    fun `posture detects custom foreground interval override between Fast and Balanced`() {
        val balancedAtFastInterval = PrivacyPosture.evaluate(
            profile = PrivacyProfile.BALANCED,
            torEnabled = false,
            torState = TorState.Disconnected,
            strictPoissonEnabled = false,
            poissonLambdaPerSec = PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC,
            nextScheduledTickAtMs = 0L,
            nowMs = 1_000L,
            outboundQueueDepth = 0,
            constantRatePollingEnabled = false,
            activePollingIntervalMs = 5_000L,
            attachmentCoding = AttachmentCoding.OFF,
            directStreamEnabled = true,
            allowClearnetDirectStream = false,
            sqiSignDirectTextEnabled = false,
            foregroundIntervalMs = 5_000L
        )
        assertTrue(balancedAtFastInterval.isCustomOverride)

        val fastExact = PrivacyPosture.evaluate(
            profile = PrivacyProfile.FAST,
            torEnabled = false,
            torState = TorState.Disconnected,
            strictPoissonEnabled = false,
            poissonLambdaPerSec = PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC,
            nextScheduledTickAtMs = 0L,
            nowMs = 1_000L,
            outboundQueueDepth = 0,
            constantRatePollingEnabled = false,
            activePollingIntervalMs = 5_000L,
            attachmentCoding = AttachmentCoding.OFF,
            directStreamEnabled = true,
            allowClearnetDirectStream = false,
            sqiSignDirectTextEnabled = false,
            foregroundIntervalMs = 5_000L
        )
        assertFalse(fastExact.isCustomOverride)
    }

    @Test
    fun `posture reports disabled Tor and clearnet direct stream block honestly`() {
        val posture = PrivacyPosture.evaluate(
            profile = PrivacyProfile.BALANCED,
            torEnabled = false,
            torState = TorState.Disconnected,
            strictPoissonEnabled = false,
            poissonLambdaPerSec = PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC,
            nextScheduledTickAtMs = 0L,
            nowMs = 1_000L,
            outboundQueueDepth = 0,
            constantRatePollingEnabled = false,
            activePollingIntervalMs = 10_000L,
            attachmentCoding = AttachmentCoding.OFF,
            directStreamEnabled = true,
            allowClearnetDirectStream = false,
            sqiSignDirectTextEnabled = false,
            foregroundIntervalMs = DefaultIntervals.FOREGROUND_CHAT
        )
        assertFalse(posture.isCustomOverride)
        assertFalse(posture.torFailClosedActive)
        assertEquals("Disabled (clearnet UDP/TCP)", posture.torStateLabel)
        assertEquals("Blocked (Tor inactive)", posture.directStreamStatus)
        assertTrue(posture.limitations.any { it.contains("Tor is disabled") })
        assertTrue(posture.limitations.any { it.contains("Immediate DHT writes") })
        assertTrue(posture.limitations.any { it.contains("Adaptive polling") })
    }
}
