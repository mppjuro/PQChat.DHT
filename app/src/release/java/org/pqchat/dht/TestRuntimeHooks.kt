package org.pqchat.dht

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import org.pqchat.dht.network.transport.TransportOperationSample
import org.pqchat.dht.ui.MainActivity

/**
 * Release-build no-op stub for runtime test hooks.
 *
 * Keeps production release bytecode free of emulator/testbed overrides while matching
 * the internal signature expected by [PQChatApplication] and [MainActivity].
 */
@Suppress("UNUSED_PARAMETER")
internal object TestRuntimeHooks {
    /** No-op DHT bootstrap override in release builds. */
    fun configureDht() = Unit

    /** Disables the emulator probe's dedicated libp2p listener in release builds. */
    fun transportProbeListenPort(context: Context): Int = -1

    /** Skips emulator peer and probe configuration in release builds. */
    fun configureTransportProbe(app: PQChatApplication) = Unit

    /** Discards emulator transport observations in release builds. */
    fun recordTransportProbe(sample: TransportOperationSample) = Unit

    /** Returns the production Poisson cover-traffic rate (`1/480 s^-1`) in release builds. */
    fun poissonLambda(context: Context): Double = 1.0 / 480.0

    /** No-op network chaos probe observer in release builds. */
    fun observeNetworkProbe(app: PQChatApplication, scope: CoroutineScope) = Unit

    /** No-op blind-republish probe observer in release builds. */
    fun observeBlindRepublishProbe(app: PQChatApplication, scope: CoroutineScope) = Unit

    /** Ignores test launch extras and returns `false` in release builds. */
    fun applyLaunchOptions(activity: MainActivity, intent: Intent?): Boolean = false
}
