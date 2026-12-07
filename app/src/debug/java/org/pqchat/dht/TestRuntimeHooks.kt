package org.pqchat.dht

import android.content.Context
import android.content.Intent
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.debug.SecureLog
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.voice.VoicePlayer
import org.pqchat.dht.media.voice.VoiceRecorder
import org.pqchat.dht.network.transport.Libp2pKademliaTransport
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportOperationSample
import org.pqchat.dht.ui.MainActivity
import org.pqchat.dht.ui.util.SecureScreenConfig

/**
 * Debug-build runtime hooks supporting local emulator testbeds, fast-mode intervals,
 * and automated network-chaos probes.
 */
internal object TestRuntimeHooks {
    private const val USE_REAL_DHT = "use_real_dht"
    private const val IS_LOCAL_TESTBED = "is_local_testbed"
    private const val BOOTSTRAP_HOST = "dht_bootstrap_host"
    private const val BOOTSTRAP_PORT = "dht_bootstrap_port"
    private const val FAST_MODE = "e2e_fast_mode"
    private const val QR_IMAGE_CAPTURE = "e2e_qr_image_capture"
    private const val LOCAL_HOST = "10.0.2.2"
    private const val LOCAL_PORT = 30000
    private const val TRANSPORT_PROBE = "transport-e2e"
    private const val TRANSPORT_PROBE_TAG = "TransportE2E"
    private const val TRANSPORT_PEER_PORT = "e2e_transport_peer_port"
    private const val TRANSPORT_PEER_ID = "e2e_transport_peer_id"
    private const val TRANSPORT_RESET = "e2e_transport_reset"
    private const val PROBE_LISTEN_PORT = 19554
    private const val BLIND_REPUBLISH_PROBE = "blind-republish-e2e"
    private const val BLIND_REPUBLISH_PROBE_TAG = "BlindRepublishE2E"
    private val nodeIdFileLock = Any()
    private var transportProbeEnabled = false

    /** Configures emulator runs to target the host-forwarded local DHT cluster by default. */
    fun configureDht() {
        if (!DhtLeafNode.isEmulator()) return
        DhtLeafNode.isLocalTestbedMode = true
        if (DhtLeafNode.customBootstrapEndpoints.isEmpty()) {
            DhtLeafNode.customBootstrapEndpoints = listOf(LOCAL_HOST to LOCAL_PORT)
        }
    }

    /** Opens a TCP listener only on a debug emulator explicitly configured by the orchestrator. */
    fun transportProbeListenPort(context: Context): Int =
        if (DhtLeafNode.isEmulator() && File(context.filesDir, TRANSPORT_PROBE).isFile) PROBE_LISTEN_PORT else -1

    /** Publishes the local peer ID through app-private storage for the other emulator. */
    fun configureTransportProbe(app: PQChatApplication) {
        transportProbeEnabled = transportProbeListenPort(app) > 0
        if (!transportProbeEnabled) return
        app.settingsManager.setTransportMode(TransportMode.PRIORITY_ROUTED)
        File(app.filesDir, "$TRANSPORT_PROBE-node").writeText(CryptoUtils.toHex(app.libp2pTransport.myNodeId))
    }

    /** Records backend outcomes and a slot correlation token without serializing payloads. */
    fun recordTransportProbe(sample: TransportOperationSample) {
        if (!transportProbeEnabled || !sample.operation.endsWith("PUT")) return
        val slot = SecureLog.sha256Token(sample.targetPrefix).substringAfter(':').substringBefore('(')
        SecureLog.i(
            TRANSPORT_PROBE_TAG,
            "attempt ${sample.operation} ${sample.packetType} ${sample.backend} $slot ${sample.seqNum} " +
                "${sample.payloadBytes} ${sample.success} ${sample.wasFallback} ${sample.usedDirectStream}"
        )
    }

    /** Returns the accelerated Poisson rate (`0.2 Hz` for chaos, `1/12 Hz` for blind republish, otherwise `1/480 Hz`). */
    fun poissonLambda(context: Context): Double = when {
        isNetworkProbeEnabled(context) -> 1.0 / 5.0
        isBlindRepublishProbeEnabled(context) -> 1.0 / 12.0
        else -> 1.0 / 480.0
    }

    /** Launches log-only telemetry observers when the debug network-chaos probe marker file exists. */
    fun observeNetworkProbe(app: PQChatApplication, scope: CoroutineScope) {
        if (!isNetworkProbeEnabled(app)) return
        scope.launch {
            app.trafficGenerator.eventFlow.collect { event ->
                if (event.intervalSeconds > 0 && event.isFirstSend) {
                    SecureLog.i("ChaosProbe", "scheduled-send")
                }
            }
        }
        scope.launch {
            val polling = app.pollingScheduler.pollingManager
            polling.isSyncing.collect { syncing ->
                if (syncing && polling.activeChatContactId != null) {
                    SecureLog.i("ChaosProbe", "foreground-poll")
                }
            }
        }
    }

    /** Configures shortened polling/republish timers and logs redacted blind-republish tokens when enabled. */
    fun observeBlindRepublishProbe(app: PQChatApplication, scope: CoroutineScope) {
        if (!isBlindRepublishProbeEnabled(app)) return
        app.settingsManager.setIntervalForegroundChat(5_000L)
        app.settingsManager.setIntervalAppActive(10_000L)
        app.settingsManager.setIntervalBackgroundIdle(15_000L)
        app.settingsManager.setIntervalRepublishTier1(30_000L)
        app.settingsManager.setCrowdsourcedRepublishEnabled(true)
        app.pollingScheduler.pollingManager.updateIntervals(5_000L, 10_000L, 15_000L, 60_000L)

        val nodeIdFile = File(app.filesDir, "$BLIND_REPUBLISH_PROBE-node")
        synchronized(nodeIdFileLock) {
            nodeIdFile.writeText(CryptoUtils.toHex(app.dhtLeafNode.myNodeId) + "\n")
        }
        val previousRotationCallback = app.dhtLeafNode.onNodeIdRotated
        app.dhtLeafNode.onNodeIdRotated = { newNodeId, reason ->
            previousRotationCallback?.invoke(newNodeId, reason)
            synchronized(nodeIdFileLock) {
                nodeIdFile.appendText(CryptoUtils.toHex(newNodeId) + "\n")
            }
        }

        val previousCachedCallback = app.repository.blindRepublishPool.onEntryCached
        app.repository.blindRepublishPool.onEntryCached = { target, seq, poolSize ->
            previousCachedCallback?.invoke(target, seq, poolSize)
            val slot = SecureLog.sha256Token(CryptoUtils.toHex(target)).substringAfter(':').substringBefore('(')
            SecureLog.i(BLIND_REPUBLISH_PROBE_TAG, "harvested $slot $seq $poolSize")
        }

        scope.launch {
            app.trafficGenerator.eventFlow.collect { event ->
                if (event.isBlindRepublish && event.targetHex.isNotEmpty()) {
                    val slot = SecureLog.sha256Token(event.targetHex).substringAfter(':').substringBefore('(')
                    SecureLog.i(BLIND_REPUBLISH_PROBE_TAG, "republished $slot ${event.payloadSize} ${event.success}")
                }
            }
        }
    }

    /** Applies E2E bootstrap, fast-mode, and screenshot-capture intent extras in debug emulator runs. */
    fun applyLaunchOptions(activity: MainActivity, intent: Intent?): Boolean {
        if (intent == null || !hasLaunchOptions(intent)) return false
        val app = activity.application as? PQChatApplication ?: return false
        val useRealDht = intent.getBooleanExtra(USE_REAL_DHT, false)
        val localTestbed = intent.getBooleanExtra(IS_LOCAL_TESTBED, false)
        val isRealDht = useRealDht || (intent.hasExtra(IS_LOCAL_TESTBED) && !localTestbed)
        val port = intent.getIntExtra(BOOTSTRAP_PORT, -1)
        if (isRealDht) {
            DhtLeafNode.customBootstrapEndpoints = emptyList()
            DhtLeafNode.isLocalTestbedMode = false
            app.dhtLeafNode.reconfigureCustomBootstrap(emptyList())
        } else if (port > 0 || localTestbed) {
            val host = intent.getStringExtra(BOOTSTRAP_HOST) ?: LOCAL_HOST
            app.dhtLeafNode.reconfigureCustomBootstrap(listOf(host to if (port > 0) port else LOCAL_PORT))
        }

        if (intent.getBooleanExtra(FAST_MODE, false)) {
            enableFastMode(app, isRealDht, useRealDht)
        }
        if (DhtLeafNode.isEmulator() && intent.getBooleanExtra(QR_IMAGE_CAPTURE, false)) {
            SecureScreenConfig.isEnabled = false
        }
        if (transportProbeEnabled) {
            val peerPort = intent.getIntExtra(TRANSPORT_PEER_PORT, -1)
            val peerId = intent.getStringExtra(TRANSPORT_PEER_ID)
            if (peerPort in 1024..65535 && peerId != null && peerId.matches(Regex("[0-9a-f]{40}"))) {
                val peer = Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.fromHex(peerId), LOCAL_HOST, peerPort)
                app.libp2pTransport.addPeer(peer)
                app.libp2pTransport.registerDirectPeer(peer)
            }
            if (intent.getBooleanExtra(TRANSPORT_RESET, false)) {
                app.dualStackClient.fallbackCoordinator.reset()
            }
        }
        return true
    }

    private fun hasLaunchOptions(intent: Intent): Boolean =
        intent.hasExtra(USE_REAL_DHT) || intent.hasExtra(IS_LOCAL_TESTBED) ||
            intent.hasExtra(BOOTSTRAP_PORT) || intent.hasExtra(BOOTSTRAP_HOST) || intent.hasExtra(FAST_MODE) ||
            intent.hasExtra(QR_IMAGE_CAPTURE) || intent.hasExtra(TRANSPORT_PEER_PORT) ||
            intent.hasExtra(TRANSPORT_RESET)

    private fun isNetworkProbeEnabled(context: Context): Boolean =
        DhtLeafNode.isEmulator() && File(context.filesDir, "network-chaos").isFile

    private fun isBlindRepublishProbeEnabled(context: Context): Boolean =
        DhtLeafNode.isEmulator() && File(context.filesDir, BLIND_REPUBLISH_PROBE).isFile

    private fun enableFastMode(app: PQChatApplication, isRealDht: Boolean, useRealDht: Boolean) {
        val foregroundInterval = if (isRealDht) 3500L else 2000L
        val activeInterval = if (isRealDht) 4000L else 2000L
        val backgroundInterval = if (isRealDht) 5000L else 3000L
        val dozeInterval = if (isRealDht) 8000L else 5000L
        app.settingsManager.setIntervalForegroundChat(foregroundInterval)
        app.settingsManager.setIntervalAppActive(activeInterval)
        app.settingsManager.setIntervalBackgroundIdle(backgroundInterval)
        app.settingsManager.setIntervalDozeSleep(dozeInterval)

        val polling = app.pollingScheduler.pollingManager
        polling.jitterRatio = 0.0
        polling.updateIntervals(foregroundInterval, activeInterval, backgroundInterval, dozeInterval)
        polling.isFastMode = true
        app.trafficGenerator.isFastMode = true
        app.repository.isFastTestMode = true
        app.repository.outboundPoissonQueue.isFastMode = true
        DhtLeafNode.isFastTestMode = true
        app.researchTelemetryManager.ttlSampler?.stop()
        app.repository.decoyTargetPool.clear()
        app.repository.blindRepublishPool.clear()
        app.repository.delayedPutMaxMs = 0L
        app.repository.decoyPutSlotsCount = 0
        VoiceRecorder.isSyntheticAudioTestMode = true
        VoicePlayer.isSyntheticAudioTestMode = true

        if (useRealDht) {
            app.repository.decoyTargetPool.isEnabled = false
            app.trafficGenerator.decoyTargetPool.isEnabled = false
            app.repository.blindRepublishPool.isEnabled = false
        }
    }
}
