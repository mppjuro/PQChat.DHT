package org.pqchat.dht.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import org.pqchat.dht.debug.SecureLog

/**
 * Dynamically registered BroadcastReceiver that monitors device screen state.
 *
 * Transitions the AdaptivePollingManager state:
 * - ACTION_SCREEN_OFF: Transitions to DOZE_SLEEP and schedules next Doze alarm.
 * - ACTION_SCREEN_ON: Transitions to FOREGROUND_CHAT / APP_ACTIVE if the app is currently visible,
 *   or to BACKGROUND_IDLE if the app is minimized but device is active.
 */
class ScreenStateReceiver(
    private val onScreenOffCallback: () -> Unit,
    private val onScreenOnCallback: (isAppForegrounded: Boolean) -> Unit,
    private val isAppForegroundProvider: () -> Boolean = {
        try {
            ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        } catch (e: Exception) {
            SecureLog.w(TAG, "Failed to query ProcessLifecycleOwner state", e)
            false
        }
    }
) : BroadcastReceiver() {

    constructor(
        pollingScheduler: PollingScheduler,
        isAppForegroundProvider: () -> Boolean = {
            try {
                ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            } catch (e: Exception) {
                SecureLog.w(TAG, "Failed to query ProcessLifecycleOwner state", e)
                false
            }
        }
    ) : this(
        onScreenOffCallback = {
            SecureLog.i(TAG, "Screen turned OFF -> transitioning to DOZE_SLEEP")
            pollingScheduler.onDeviceScreenOff()
        },
        onScreenOnCallback = { isForegrounded ->
            SecureLog.i(TAG, "Screen turned ON (isForegrounded=$isForegrounded)")
            pollingScheduler.onDeviceScreenOn(isForegrounded)
        },
        isAppForegroundProvider = isAppForegroundProvider
    )

    /**
     * Dispatches `ACTION_SCREEN_OFF` and `ACTION_SCREEN_ON` events to the registered
     * polling callbacks, querying foreground visibility when the screen turns on.
     *
     * @param context The context in which the receiver is running.
     * @param intent The screen state broadcast intent.
     */
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        SecureLog.d(TAG, "Screen state broadcast received: $action")

        when (action) {
            Intent.ACTION_SCREEN_OFF -> {
                onScreenOffCallback()
            }

            Intent.ACTION_SCREEN_ON -> {
                val isAppForegrounded = isAppForegroundProvider()
                onScreenOnCallback(isAppForegrounded)
            }
        }
    }

    /** Companion helpers for creating intent filters and querying screen interactive state. */
    companion object {
        private const val TAG = "ScreenStateReceiver"

        /**
         * Creates an [IntentFilter] matching `ACTION_SCREEN_OFF` and `ACTION_SCREEN_ON`.
         *
         * @return Configured [IntentFilter] for dynamic receiver registration.
         */
        fun createIntentFilter(): IntentFilter {
            return IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
        }

        /**
         * Queries [PowerManager.isInteractive] to determine whether the device screen is currently on.
         *
         * @param context Context used to retrieve the system [PowerManager].
         * @return `true` if the screen is interactive or if the power service is unavailable.
         */
        fun isScreenInteractive(context: Context): Boolean {
            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            return powerManager?.isInteractive ?: true
        }
    }
}
