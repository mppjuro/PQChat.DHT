package org.pqchat.dht

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import org.pqchat.dht.ui.MainActivity

@Suppress("UNUSED_PARAMETER")
internal object TestRuntimeHooks {
    fun configureDht() = Unit

    fun poissonLambda(context: Context): Double = 1.0 / 480.0

    fun observeNetworkProbe(app: PQChatApplication, scope: CoroutineScope) = Unit

    fun applyLaunchOptions(activity: MainActivity, intent: Intent?): Boolean = false
}
