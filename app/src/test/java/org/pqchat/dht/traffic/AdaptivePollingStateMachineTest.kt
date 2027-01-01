package org.pqchat.dht.traffic

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.pqchat.dht.traffic.AdaptivePollingManager.PollingState

/**
 * Pure state machine unit tests for AdaptivePollingManager.
 *
 * Requirements:
 * - Deterministic, instantaneous transitions without Thread.sleep or delay() calls.
 * - Full verification of the 4-state lifecycle model defined in AGENTS.md Section 6.
 * - Verification that minimizing an Activity (ON_STOP) while the device screen is ON
 *   maps strictly to BACKGROUND_IDLE (5m), NOT DOZE_SLEEP (15m).
 * - Verification that device screen off maps strictly to DOZE_SLEEP (15m).
 */
class AdaptivePollingStateMachineTest {

    private var manager: AdaptivePollingManager? = null

    @Before
    fun setUp() {
        manager = AdaptivePollingManager(onPollRequested = {})
    }

    @After
    fun tearDown() {
        manager?.stop()
    }

    @Test
    fun testResolvePollingState_truthTable() {
        // 1. Screen OFF (!isScreenInteractive) -> ALWAYS DOZE_SLEEP
        assertEquals(
            PollingState.DOZE_SLEEP,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = false, isAppForeground = false, activeChatContactId = null)
        )
        assertEquals(
            PollingState.DOZE_SLEEP,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = false, isAppForeground = false, activeChatContactId = "alice")
        )
        assertEquals(
            PollingState.DOZE_SLEEP,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = false, isAppForeground = true, activeChatContactId = null)
        )
        assertEquals(
            PollingState.DOZE_SLEEP,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = false, isAppForeground = true, activeChatContactId = "alice")
        )

        // 2. Screen ON, App in background (!isAppForeground) -> ALWAYS BACKGROUND_IDLE (5 min)
        assertEquals(
            PollingState.BACKGROUND_IDLE,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = true, isAppForeground = false, activeChatContactId = null)
        )
        assertEquals(
            PollingState.BACKGROUND_IDLE,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = true, isAppForeground = false, activeChatContactId = "alice")
        )

        // 3. Screen ON, App in foreground, No active chat -> APP_ACTIVE_OTHER (1 min)
        assertEquals(
            PollingState.APP_ACTIVE_OTHER,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = true, isAppForeground = true, activeChatContactId = null)
        )

        // 4. Screen ON, App in foreground, Active chat -> FOREGROUND_CHAT (10 sec)
        assertEquals(
            PollingState.FOREGROUND_CHAT,
            AdaptivePollingManager.resolvePollingState(isScreenInteractive = true, isAppForeground = true, activeChatContactId = "alice")
        )
    }

    @Test
    fun testInitialStateIsAppActiveOther() {
        val m = manager!!
        assertTrue("Initial screen interactive state must be true", m.isScreenInteractive)
        assertTrue("Initial app foreground state must be true", m.isAppForeground)
        assertNull("Initial active chat must be null", m.activeChatContactId)
        assertEquals("Initial polling state must be APP_ACTIVE_OTHER", PollingState.APP_ACTIVE_OTHER, m.currentState.value)
    }

    @Test
    fun testActiveChatOpenAndCloseTransitions() {
        val m = manager!!

        // Open chat with Bob
        m.onChatOpened("bob")
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)
        assertEquals("bob", m.activeChatContactId)

        // Switch to Charlie
        m.onChatOpened("charlie")
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)
        assertEquals("charlie", m.activeChatContactId)

        // Close chat
        m.onChatClosed()
        assertEquals(PollingState.APP_ACTIVE_OTHER, m.currentState.value)
        assertNull(m.activeChatContactId)
    }

    @Test
    fun testAppMinimizationWithScreenOnMapsToBackgroundIdleNotDozeSleep() {
        val m = manager!!

        // App is minimized (e.g. user taps Home button or switches app while screen is ON)
        m.onAppMinimized()

        assertTrue("Screen should remain interactive", m.isScreenInteractive)
        assertEquals("State must be BACKGROUND_IDLE, NEVER DOZE_SLEEP", PollingState.BACKGROUND_IDLE, m.currentState.value)

        // Return to foreground
        m.onAppForegrounded()
        assertEquals("Returning to foreground must transition to APP_ACTIVE_OTHER", PollingState.APP_ACTIVE_OTHER, m.currentState.value)
    }

    @Test
    fun testAppMinimizationWhileInActiveChatPreservesChatTargetOnReturn() {
        val m = manager!!

        m.onChatOpened("alice")
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)

        // User leaves app to home screen (screen stays on)
        m.onAppMinimized()
        assertEquals(PollingState.BACKGROUND_IDLE, m.currentState.value)
        assertEquals("alice", m.activeChatContactId)

        // User switches back to PQChat
        m.onAppForegrounded()
        assertEquals("Must return directly to FOREGROUND_CHAT because Alice was active", PollingState.FOREGROUND_CHAT, m.currentState.value)
        assertEquals("alice", m.activeChatContactId)
    }

    @Test
    fun testScreenOffWhileInActiveChatTransitionsToDozeSleepAndRestoresOnScreenOn() {
        val m = manager!!

        m.onChatOpened("alice")
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)

        // User locks phone while looking at chat
        m.onDeviceScreenOff()
        assertEquals(PollingState.DOZE_SLEEP, m.currentState.value)
        assertEquals("alice", m.activeChatContactId)

        // User turns screen back on
        m.onDeviceScreenOn()
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)
        assertEquals("alice", m.activeChatContactId)
    }

    @Test
    fun testScreenOffWhileMinimizedTransitionsToDozeSleepAndRestoresToBackgroundIdle() {
        val m = manager!!

        m.onAppMinimized()
        assertEquals(PollingState.BACKGROUND_IDLE, m.currentState.value)

        // Screen turns off while in background
        m.onDeviceScreenOff()
        assertEquals(PollingState.DOZE_SLEEP, m.currentState.value)

        // Screen turns on, but user did not reopen app (still on lockscreen/other app)
        m.onDeviceScreenOn()
        assertEquals("Must transition to BACKGROUND_IDLE because app is still minimized", PollingState.BACKGROUND_IDLE, m.currentState.value)

        // Now user reopens app
        m.onAppForegrounded()
        assertEquals(PollingState.APP_ACTIVE_OTHER, m.currentState.value)
    }

    @Test
    fun testSetScreenInteractiveAndSetAppForegroundDirectly() {
        val m = manager!!

        m.setScreenInteractive(false)
        assertEquals(PollingState.DOZE_SLEEP, m.currentState.value)

        m.setAppForeground(false)
        assertEquals(PollingState.DOZE_SLEEP, m.currentState.value)

        m.setScreenInteractive(true)
        assertEquals(PollingState.BACKGROUND_IDLE, m.currentState.value)

        m.setAppForeground(true)
        assertEquals(PollingState.APP_ACTIVE_OTHER, m.currentState.value)
    }

    @Test
    fun testUpdateInputsAtomically() {
        val m = manager!!

        val state1 = m.updateInputs(
            isScreenInteractive = false,
            isAppForeground = false,
            activeChatContactId = "bob"
        )
        assertEquals(PollingState.DOZE_SLEEP, state1)
        assertEquals(PollingState.DOZE_SLEEP, m.currentState.value)

        val state2 = m.updateInputs(
            isScreenInteractive = true,
            isAppForeground = false,
            activeChatContactId = "bob"
        )
        assertEquals(PollingState.BACKGROUND_IDLE, state2)
        assertEquals(PollingState.BACKGROUND_IDLE, m.currentState.value)

        val state3 = m.updateInputs(
            isScreenInteractive = true,
            isAppForeground = true,
            activeChatContactId = "bob"
        )
        assertEquals(PollingState.FOREGROUND_CHAT, state3)
        assertEquals(PollingState.FOREGROUND_CHAT, m.currentState.value)

        val state4 = m.updateInputs(
            isScreenInteractive = true,
            isAppForeground = true,
            activeChatContactId = null
        )
        assertEquals(PollingState.APP_ACTIVE_OTHER, state4)
        assertEquals(PollingState.APP_ACTIVE_OTHER, m.currentState.value)
    }

    @Test(timeout = 5000)
    fun testRapidTransitionsExecuteWithoutDelaysOrBlocking() {
        val m = manager!!
        // Measure state transitions independently of the host security provider's jitter sampling cost.
        m.random = java.util.Random(714L)
        repeat(10) {
            m.onChatOpened("warmup_$it")
            m.onAppMinimized()
            m.onDeviceScreenOff()
            m.onDeviceScreenOn()
            m.onAppForegrounded()
            m.onChatClosed()
        }

        val startNs = System.nanoTime()

        repeat(500) {
            m.onChatOpened("user_$it")
            m.onAppMinimized()
            m.onDeviceScreenOff()
            m.onDeviceScreenOn()
            m.onAppForegrounded()
            m.onChatClosed()
        }

        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
        assertTrue(
            "500 full state transition cycles should execute without delays or blocking (< 2500ms), took ${elapsedMs}ms",
            elapsedMs < 2_500L
        )
    }

    @Test(timeout = 5000)
    fun testIdlePreWarmDoesNotOverlapWhileActive() {
        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
        val startedFirst = java.util.concurrent.CountDownLatch(1)
        val completedFirst = java.util.concurrent.CountDownLatch(1)
        val startedSecond = java.util.concurrent.CountDownLatch(1)
        val preWarmStarts = java.util.concurrent.atomic.AtomicInteger(0)
        val pollCount = java.util.concurrent.atomic.AtomicInteger(0)
        val secondPollSeen = java.util.concurrent.CountDownLatch(1)

        val m = AdaptivePollingManager(
            onPollRequested = {
                if (pollCount.incrementAndGet() >= 2) {
                    secondPollSeen.countDown()
                }
            },
            onIdlePreWarm = {
                val n = preWarmStarts.incrementAndGet()
                if (n == 1) {
                    startedFirst.countDown()
                    gate.await()
                    completedFirst.countDown()
                } else {
                    startedSecond.countDown()
                }
            }
        )
        try {
            m.jitterRatio = 0.0
            m.updateIntervals(foreground = 1_000L, appActive = 1_000L, bgIdle = 1_000L, doze = 1_000L)
            m.transitionTo(PollingState.APP_ACTIVE_OTHER)

            assertTrue("First pre-warm should start", startedFirst.await(2, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue("Second poll should run while first pre-warm is blocked", secondPollSeen.await(3, java.util.concurrent.TimeUnit.SECONDS))
            Thread.sleep(150L)
            assertEquals("Overlapping idle pre-warm must not launch while prior batch is active", 1, preWarmStarts.get())

            gate.complete(Unit)
            assertTrue("First pre-warm should complete once unblocked", completedFirst.await(2, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue("Subsequent pre-warm should start after prior batch finishes", startedSecond.await(3, java.util.concurrent.TimeUnit.SECONDS))
        } finally {
            gate.complete(Unit)
            m.stop()
        }
    }
}
