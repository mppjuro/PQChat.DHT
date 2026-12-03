package org.pqchat.dht.ui.util

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import org.pqchat.dht.debug.SecureLog

/**
 * Utility helper to inspect and request ignoring battery optimizations (Doze mode whitelist),
 * plus evaluate Android 15 Doze / Power Saver state to minimize radio wakeups while keeping
 * DHT polling and Poisson cover traffic operational.
 */
object BatteryOptimizationHelper {

    private const val TAG = "BatteryOptimization"

    /**
     * Snapshot of system battery and Doze constraints guiding background worker behavior.
     *
     * @property isIgnoringBatteryOptimizations `true` if PQChat is exempt from Doze restrictions.
     * @property isPowerSaveMode `true` if Android Battery Saver is currently active.
     * @property isDeviceIdleMode `true` if the device is currently in deep Doze idle mode.
     * @property allowForegroundDataSyncPromotion `true` if promoting a worker to `dataSync` FGS is safe.
     * @property coalescePoissonTicks `true` if Poisson ticks should be coalesced to conserve radio power.
     * @property recommendedPollIntervalMinutes Recommended periodic polling interval in minutes.
     */
    data class PowerProfile(
        val isIgnoringBatteryOptimizations: Boolean,
        val isPowerSaveMode: Boolean,
        val isDeviceIdleMode: Boolean,
        val allowForegroundDataSyncPromotion: Boolean,
        val coalescePoissonTicks: Boolean,
        val recommendedPollIntervalMinutes: Long
    )

    /**
     * Checks if the app is currently whitelisted from system battery optimizations.
     */
    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        return try {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            powerManager?.isIgnoringBatteryOptimizations(context.packageName) ?: false
        } catch (e: Exception) {
            SecureLog.e(TAG, "Error checking battery optimization status", e)
            false
        }
    }

    /**
     * Returns true when Android system Power Saver (Battery Saver) is active.
     */
    fun isPowerSaveMode(context: Context): Boolean {
        return try {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            powerManager?.isPowerSaveMode ?: false
        } catch (e: Exception) {
            SecureLog.w(TAG, "Error checking power save mode", e)
            false
        }
    }

    /**
     * Returns true when the device is currently in Android Doze deep-idle mode.
     */
    fun isDeviceIdleMode(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return false
        return try {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            powerManager?.isDeviceIdleMode ?: false
        } catch (e: Exception) {
            SecureLog.w(TAG, "Error checking device idle mode", e)
            false
        }
    }

    /**
     * Evaluates current power/Doze constraints so background workers can coalesce Poisson
     * cover ticks into a single radio wake window and avoid unnecessary battery drain.
     */
    fun evaluatePowerProfile(context: Context, baseIntervalMinutes: Long = 15L): PowerProfile {
        val ignoringOpt = isIgnoringBatteryOptimizations(context)
        val powerSave = isPowerSaveMode(context)
        val deviceIdle = isDeviceIdleMode(context)
        val allowFgs = ignoringOpt || !deviceIdle
        val coalesce = powerSave || deviceIdle || !ignoringOpt
        val recommendedInterval = if (powerSave) {
            maxOf(baseIntervalMinutes, 30L)
        } else {
            baseIntervalMinutes.coerceAtLeast(15L)
        }
        return PowerProfile(
            isIgnoringBatteryOptimizations = ignoringOpt,
            isPowerSaveMode = powerSave,
            isDeviceIdleMode = deviceIdle,
            allowForegroundDataSyncPromotion = allowFgs,
            coalescePoissonTicks = coalesce,
            recommendedPollIntervalMinutes = recommendedInterval
        )
    }

    /**
     * Launches the system intent requesting the user to disable battery optimizations for PQChat.
     * Tries the direct application request dialog first, with a fallback to the global settings list.
     */
    @SuppressLint("BatteryLife")
    fun requestIgnoreBatteryOptimizations(context: Context): Boolean {
        if (isIgnoringBatteryOptimizations(context)) {
            SecureLog.i(TAG, "Battery optimizations are already disabled")
            return true
        }

        return try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:${context.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            true
        } catch (e: Exception) {
            SecureLog.w(TAG, "Direct ignore battery optimization request failed, falling back to settings", e)
            try {
                val fallbackIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(fallbackIntent)
                true
            } catch (fallbackError: Exception) {
                SecureLog.e(TAG, "Failed to launch battery optimization settings", fallbackError)
                false
            }
        }
    }
}
