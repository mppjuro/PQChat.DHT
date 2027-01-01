package org.pqchat.dht.performance

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Debug
import android.os.Process
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.AndroidJUnitRunner
import kotlinx.coroutines.*
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Test
import org.pqchat.dht.data.settings.AttachmentCoding
import java.io.File
import java.security.Security
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Keep the standard application, workers, contacts and public network out of this workload. */
class IsolatedRunner : AndroidJUnitRunner() {
    override fun newApplication(cl: ClassLoader, className: String, context: Context): Application =
        super.newApplication(cl, Application::class.java.name, context)
}

class DeliveryProfileTest {
    @Test
    fun measure(): Unit = runBlocking {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        check(ctx.packageName == "org.pqchat.dht.tier5")
        check(ctx.applicationContext.javaClass == Application::class.java)
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        val args = InstrumentationRegistry.getArguments()
        fun arg(key: String) = requireNotNull(args.getString(key))
        val coding = when (arg("coding")) {
            "off" -> AttachmentCoding.OFF
            "2of3" -> AttachmentCoding.TWO_OF_THREE
            "3of5" -> AttachmentCoding.THREE_OF_FIVE
            else -> error("Unknown profile")
        }
        val battery = ctx.getSystemService(BatteryManager::class.java)
        fun read(id: Int) = battery.getLongProperty(id).takeIf { it > 0 }
        fun plugged() = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            ?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) != 0
        val powered = AtomicBoolean(plugged())
        val energy = read(BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER)
        val charge = read(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)
        val cpu = Process.getElapsedCpuTime()
        val peak = AtomicLong(Debug.getPss())
        val sampler = launch(Dispatchers.IO) {
            while (isActive) {
                delay(1_000)
                if (!powered.get() && plugged()) powered.set(true)
                peak.set(maxOf(peak.get(), Debug.getPss()))
            }
        }
        val result = try {
            DeliveryWorkload(coding, arg("rate").toDouble(), arg("poll") == "constant",
                arg("refresh") == "once", arg("seed").toLong()).run()
        } finally {
            sampler.cancelAndJoin()
        }
        val row = JSONObject()
        row.put("cpu_ms", Process.getElapsedCpuTime() - cpu)
        row.put("peak_pss_kib", peak.get())
        row.put("android_api", Build.VERSION.SDK_INT)
        row.put("powered", powered.get() || plugged())
        fun delta(start: Long?, id: Int): Any {
            val end = read(id)
            return if (start != null && end != null && start > end) start - end else JSONObject.NULL
        }
        row.put("energy_nwh", delta(energy, BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER))
        row.put("charge_uah", delta(charge, BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER))
        row.put("elapsed_ms", result.elapsedMs)
        row.put("bytes", result.bytes)
        row.put("queue_peak", result.peakDepth)
        row.put("queue_end", result.finalDepth)
        row.put("poll_batches", result.polls)
        row.put("timer_resumes", result.timerResumes)
        row.put("writes", result.writes)
        row.put("refresh_writes", result.refreshes)
        row.put("direct", JSONArray(result.direct))
        row.put("groups", JSONArray(result.groups))
        row.put("seed", arg("seed").toInt())
        for (key in listOf("poll", "refresh", "coding", "rate")) row.put(key, arg(key))
        File(ctx.filesDir, "tier5.json").writeText(row.toString())
    }
}
