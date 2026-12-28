package org.pqchat.dht.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.pqchat.dht.PQChatApplication
import org.pqchat.dht.debug.SecureLog
import org.pqchat.dht.dht.leaf.TorTransportMode

/**
 * BroadcastReceiver triggered by AlarmManager.setAndAllowWhileIdle during Doze mode.
 * Wakes up modem radio and CPU with a transient WakeLock to poll DHT during maintenance windows.
 */
class DhtAlarmReceiver : BroadcastReceiver() {

    /**
     * Acquires a transient partial wake lock on [ACTION_DOZE_POLL], executes a constant-batch
     * DHT poll and a coalesced cover-traffic tick if Tor is not blocked, and reschedules the
     * next Doze maintenance alarm before finishing.
     *
     * @param context The application context receiving the alarm broadcast.
     * @param intent The alarm intent, expected to carry [ACTION_DOZE_POLL].
     */
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_DOZE_POLL) return

        val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val wakeLock = powerManager?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "pqchat:dht_doze_poll")
        var lockStartTime = 0L
        try {
            wakeLock?.acquire(30_000L) // Max 30s safety timeout
            lockStartTime = org.pqchat.dht.debug.AndroidResourceProfiler.onWakeLockAcquired("pqchat:dht_doze_poll")
        } catch (e: Exception) {
            SecureLog.w(TAG, "Failed to acquire wake lock for Doze poll", e)
        }

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            val app = context.applicationContext as? PQChatApplication
            try {
                val repository = app?.repository
                if (repository == null) {
                    SecureLog.w(TAG, "PQChatApplication repository not initialized, skipping Doze poll")
                    return@launch
                }
                if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
                    return@launch
                }

                repository.pollConstantBatch(null)
                // Coalesce a single Poisson cover/outbound tick into the same radio wake window
                if (app.dualStackClient.torTransportMode != TorTransportMode.BLOCKED_ERROR) {
                    if (app.trafficGenerator.isStrictShapingActive()) {
                        app.trafficGenerator.processScheduledTickIfDue()
                    } else {
                        app.trafficGenerator.processCoverTrafficTick(delayMs = 0L)
                    }
                }
            } catch (e: Exception) {
                SecureLog.e(TAG, "Error during Doze DHT poll pass", e)
            } finally {
                // Ensure the next Doze alarm is scheduled even if polling fails or throws
                if (!org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) {
                    try {
                        app?.pollingScheduler?.scheduleNextDozeAlarm()
                    } catch (e: Exception) {
                        SecureLog.e(TAG, "Failed to reschedule next Doze alarm in finally", e)
                    }
                }

                try {
                    if (wakeLock?.isHeld == true) {
                        wakeLock.release()
                    }
                } catch (e: Exception) {
                    SecureLog.w(TAG, "Failed to release wake lock", e)
                } finally {
                    if (lockStartTime > 0L) {
                        org.pqchat.dht.debug.AndroidResourceProfiler.onWakeLockReleased(lockStartTime, "pqchat:dht_doze_poll")
                    }
                }
                pendingResult.finish()
            }
        }
    }

    /** Companion constants for [DhtAlarmReceiver]. */
    companion object {
        private const val TAG = "DhtAlarmReceiver"

        /** Broadcast intent action used to trigger a Doze maintenance DHT poll. */
        const val ACTION_DOZE_POLL = "org.pqchat.dht.ACTION_DOZE_POLL"
    }
}
