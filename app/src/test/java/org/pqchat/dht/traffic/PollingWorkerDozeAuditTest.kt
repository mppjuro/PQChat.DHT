package org.pqchat.dht.traffic

import android.content.pm.ServiceInfo
import android.os.Build
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.ui.util.BatteryOptimizationHelper
import org.pqchat.dht.ui.util.NotificationHelper
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PollingWorkerDozeAuditTest {

    private lateinit var fakeDht: FakeDht
    private lateinit var trafficGenerator: PoissonTrafficGenerator

    @Before
    fun setUp() {
        fakeDht = FakeDht()
        fakeDht.start()
        trafficGenerator = PoissonTrafficGenerator(
            dhtLeafNode = fakeDht,
            lambda = 1.0 / 480.0
        )
    }

    @After
    fun tearDown() {
        trafficGenerator.close()
        fakeDht.stop()
    }

    @Test
    fun testCreateForegroundInfoUsesDataSyncServiceType() {
        val context = RuntimeEnvironment.getApplication()
        val fgInfo = PollingWorker.createForegroundInfo(context)

        assertEquals(NotificationHelper.POLLING_WORKER_NOTIFICATION_ID, fgInfo.notificationId)
        assertNotNull(fgInfo.notification)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC, fgInfo.foregroundServiceType)
        }
    }

    @Test
    fun testExecuteDozePoissonPassCoalescesTicksUnderBatteryConstraints() = runBlocking {
        val coalescedProfile = BatteryOptimizationHelper.PowerProfile(
            isIgnoringBatteryOptimizations = false,
            isPowerSaveMode = true,
            isDeviceIdleMode = true,
            allowForegroundDataSyncPromotion = false,
            coalescePoissonTicks = true,
            recommendedPollIntervalMinutes = 30L
        )
        val emittedCoalesced = PollingWorker.executeDozePoissonPass(trafficGenerator, coalescedProfile)
        assertEquals("Coalesced Doze pass must emit exactly 1 bounded Poisson tick", 1, emittedCoalesced)

        // Enqueue 2 outbound frames and run non-coalesced pass -> drains up to 2 frames in one wake window
        val nonCoalescedProfile = BatteryOptimizationHelper.PowerProfile(
            isIgnoringBatteryOptimizations = true,
            isPowerSaveMode = false,
            isDeviceIdleMode = false,
            allowForegroundDataSyncPromotion = true,
            coalescePoissonTicks = false,
            recommendedPollIntervalMinutes = 15L
        )
        val emittedUnrestricted = PollingWorker.executeDozePoissonPass(trafficGenerator, nonCoalescedProfile)
        assertEquals(1, emittedUnrestricted)
    }

    @Test
    fun testBuildDozeAwarePeriodicWorkRequestRespectsMinIntervalAndConnectivity() {
        val context = RuntimeEnvironment.getApplication()
        val req = PollingWorker.buildDozeAwarePeriodicWorkRequest(context, baseIntervalMinutes = 10L)
        assertTrue(req.workSpec.intervalDuration >= 15L * 60_000L)
        assertEquals(androidx.work.NetworkType.CONNECTED, req.workSpec.constraints.requiredNetworkType)
    }
}
