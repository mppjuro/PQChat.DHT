package org.pqchat.dht

import android.app.Application
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.network.tor.TorBridgeMode
import org.pqchat.dht.network.tor.TorState
import org.pqchat.dht.service.PollingScheduler
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import org.pqchat.dht.ui.util.NotificationHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.security.Security

/**
 * Android [Application] entry point for PQChat.DHT.
 *
 * Bootstraps the Bouncy Castle security provider, Room database, Kademlia DHT leaf node,
 * libp2p and dual-stack transports, embedded Tor daemon, Poisson cover-traffic generator,
 * adaptive polling scheduler, lifecycle coordinator, and research telemetry components.
 */
class PQChatApplication : Application() {

    /**
     * Global singleton accessor initialized during [onCreate].
     */
    companion object {
        /**
         * Active application instance for components that require global context or singletons.
         */
        lateinit var instance: PQChatApplication
            private set
    }

    /**
     * Encrypted Room database storing identities, contacts, sessions, messages, and DHT caches.
     */
    lateinit var database: AppDatabase
        private set
    /**
     * Leaf-only BitTorrent Mainline Kademlia DHT client (`BEP-44` mutable storage).
     */
    lateinit var dhtLeafNode: DhtLeafNode
        private set
    /**
     * Secondary libp2p Kademlia transport used in dual-stack or libp2p-only transport modes.
     */
    lateinit var libp2pTransport: org.pqchat.dht.network.transport.Libp2pKademliaTransport
        private set
    /**
     * Unified DHT transport multiplexer coordinating Mainline DHT and libp2p backends.
     */
    lateinit var dualStackClient: org.pqchat.dht.network.transport.DualStackDhtClient
        private set
    /**
     * Central messaging repository managing handshakes, ratchets, groups, and DHT storage.
     */
    lateinit var repository: ChatRepository
        private set
    /**
     * Memoryless Poisson cover-traffic scheduler and weighted fair outbound queue dispatcher.
     */
    lateinit var trafficGenerator: PoissonTrafficGenerator
        private set
    /**
     * Reactive user preferences manager for transport, Tor, cover-traffic, and OPSEC settings.
     */
    lateinit var settingsManager: AppSettingsManager
        private set
    /**
     * Adaptive DHT polling scheduler driving 4-state foreground/background/Doze retrieval cycles.
     */
    lateinit var pollingScheduler: PollingScheduler
        private set
    /**
     * Embedded Tor daemon manager enforcing fail-closed SOCKS5/TCP-tunnel DHT routing.
     */
    lateinit var embeddedTorManager: org.pqchat.dht.network.tor.EmbeddedTorManager
        private set
    /**
     * Process and screen-state lifecycle observer coordinating adaptive polling transitions.
     */
    lateinit var lifecycleCoordinator: org.pqchat.dht.service.PollingLifecycleCoordinator
        private set
    /**
     * Empirical device CPU, memory, battery, and network profiler for diagnostic telemetry.
     */
    lateinit var resourceProfiler: org.pqchat.dht.debug.AndroidResourceProfiler
        private set
    /**
     * Opt-in research telemetry coordinator for empirical transport and performance experiments.
     */
    lateinit var researchTelemetryManager: org.pqchat.dht.research.ResearchTelemetryManager
        private set

    private var networkCallback: android.net.ConnectivityManager.NetworkCallback? = null
    private val appScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Initializes security providers, persistence, transports, Tor observers, and background schedulers.
     */
    override fun onCreate() {
        super.onCreate()
        instance = this

        // Plant global OPSEC SHA-256 redacting logging tree before any initialization logs
        org.pqchat.dht.debug.SecureLog.resetToDefaultTree()

        // Register Bouncy Castle Provider (includes PQC in 1.78+)
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.insertProviderAt(BouncyCastleProvider(), 1)

        // Initialize Notification Channels
        NotificationHelper.createNotificationChannel(this)

        // Initialize Settings Manager first to determine Tor and transport policies synchronously
        settingsManager = AppSettingsManager(this)
        val isTorInitiallyEnabled = settingsManager.isTorEnabled.value

        // Initialize Core Components & Singletons
        database = AppDatabase.getInstance(this)
        TestRuntimeHooks.configureDht()

        dhtLeafNode = DhtLeafNode(port = DhtLeafNode.DEFAULT_DHT_PORT, nodeCacheDao = database.dhtNodeCacheDao())
        libp2pTransport = org.pqchat.dht.network.transport.Libp2pKademliaTransport(
            listenPort = TestRuntimeHooks.transportProbeListenPort(this),
            autoBootstrap = !DhtLeafNode.isLocalTestbedMode
        ).apply {
            directStreamEnabled = settingsManager.isDirectStreamEnabled.value
        }
        TestRuntimeHooks.configureTransportProbe(this)
        dualStackClient = org.pqchat.dht.network.transport.DualStackDhtClient(
            primaryDht = dhtLeafNode,
            secondaryLibp2p = libp2pTransport,
            initialMode = settingsManager.transportMode.value,
            initialPriorityPolicy = settingsManager.transportPriorityPolicy.value,
            onTransportOperation = { sample ->
                TestRuntimeHooks.recordTransportProbe(sample)
                if (::researchTelemetryManager.isInitialized) {
                    researchTelemetryManager.recordTransportOperation(sample)
                }
            },
            onFallbackTiming = { sample: org.pqchat.dht.network.transport.TransportFallbackTiming ->
                if (::researchTelemetryManager.isInitialized) {
                    researchTelemetryManager.recordFallbackTiming(sample)
                }
            }.takeIf { BuildConfig.EXACT_RESEARCH_METRICS }
        )

        // 1 & 2: Fail-Closed Tor configuration across both stacks prior to any network start or worker queues
        if (isTorInitiallyEnabled) {
            dualStackClient.setTorProxy(
                TorProxyConfig(socksPort = 0, bridgeOnly = settingsManager.torBridgeSettings.value.mode != TorBridgeMode.DIRECT)
            )
        }

        dualStackClient.start()

        val pendingAckQueue = org.pqchat.dht.traffic.PendingAckQueue()
        val outboundPoissonQueue = org.pqchat.dht.traffic.OutboundPoissonQueue()
        repository = ChatRepository(
            database = database,
            dhtLeafNode = dualStackClient,
            pendingAckQueue = pendingAckQueue,
            outboundPoissonQueue = outboundPoissonQueue,
            strictPoissonShapingEnabledProvider = { settingsManager.isStrictPoissonShapingEnabled.value },
            settingsManager = settingsManager
        )
        val hookLambda = TestRuntimeHooks.poissonLambda(this)
        val defaultLambda = org.pqchat.dht.data.settings.PrivacyProfile.DEFAULT_POISSON_LAMBDA_PER_SEC
        val initialLambda = if (hookLambda != defaultLambda) hookLambda else settingsManager.poissonLambdaPerSec.value
        trafficGenerator = PoissonTrafficGenerator(
            dhtLeafNode = dualStackClient,
            lambda = initialLambda,
            pendingAckQueue = pendingAckQueue,
            blindRepublishPool = repository.blindRepublishPool,
            outboundPoissonQueue = outboundPoissonQueue,
            crowdsourcedRepublishEnabledProvider = { settingsManager.isCrowdsourcedRepublishEnabled.value },
            readReceiptsEnabledProvider = { settingsManager.isReadReceiptsEnabled.value },
            safetyCanaryProvider = { repository.pollPendingSafetyCanary() },
            researchTelemetryProvider = { if (::researchTelemetryManager.isInitialized) researchTelemetryManager else null },
            strictShapingEnabled = repository::isStrictPoissonShaping,
            recordCodingProvider = { settingsManager.attachmentCoding.value },
            onBeforeTickRefill = { repository.publishPendingDhtWrites() }
        ).apply { start() }
        pollingScheduler = PollingScheduler(this, repository, dualStackClient, settingsManager).apply { start() }
        embeddedTorManager = org.pqchat.dht.network.tor.EmbeddedTorManager(this).apply {
            onCircuitChanged = { circuitId ->
                dhtLeafNode.onTorCircuitChanged(circuitId)
            }
        }
        registerNetworkInterfaceMonitor()

        appScope.launch {
            repository.flushOutboundPoissonQueueOnChanges(settingsManager.isStrictPoissonShapingEnabled)
        }
        TestRuntimeHooks.observeNetworkProbe(this, appScope)
        TestRuntimeHooks.observeBlindRepublishProbe(this, appScope)
        appScope.launch {
            settingsManager.transportMode.collect { mode ->
                dualStackClient.setTransportMode(mode)
            }
        }
        appScope.launch {
            settingsManager.transportPriorityPolicy.collect { policy ->
                dualStackClient.setPriorityPolicy(policy)
            }
        }
        appScope.launch {
            settingsManager.isDirectStreamEnabled.collect { enabled ->
                libp2pTransport.directStreamEnabled = enabled
            }
        }
        if (hookLambda == defaultLambda) {
            appScope.launch {
                settingsManager.poissonLambdaPerSec.collect { rate ->
                    trafficGenerator.updateLambda(rate)
                }
            }
        }
        appScope.launch {
            combine(settingsManager.isTorEnabled, settingsManager.torBridgeSettings) { enabled, bridges ->
                if (enabled) bridges else null
            }.distinctUntilChanged().collectLatest { bridges ->
                if (bridges == null) {
                    embeddedTorManager.stop()
                    dualStackClient.setTorProxy(null)
                    appScope.launch {
                        repository.publishPendingDhtWrites()
                        repository.flushOutboundPoissonQueue()
                    }
                    return@collectLatest
                }

                val blocked = TorProxyConfig(socksPort = 0, bridgeOnly = bridges.mode != TorBridgeMode.DIRECT)
                dualStackClient.setTorProxy(blocked)
                embeddedTorManager.start(bridges)
                embeddedTorManager.state
                    .map { (it as? TorState.Connected)?.socksPort }
                    .distinctUntilChanged()
                    .collect { port ->
                        if (port != null && settingsManager.isTorEnabled.value &&
                            settingsManager.torBridgeSettings.value == bridges
                        ) {
                            dualStackClient.setTorProxy(blocked.copy(socksPort = port))
                            if (!repository.isStrictPoissonShaping()) {
                                trafficGenerator.triggerImmediateTick()
                            }
                            appScope.launch {
                                repository.publishPendingDhtWrites()
                                repository.flushOutboundPoissonQueue()
                            }
                        } else {
                            dualStackClient.setTorProxy(blocked)
                        }
                    }
            }
        }

        // Unified Lifecycle and Screen State Coordinator for Adaptive Polling
        lifecycleCoordinator = org.pqchat.dht.service.PollingLifecycleCoordinator(this, pollingScheduler).apply { start() }

        // Empirical Android Resource Telemetry Profiler (for research / thesis telemetry)
        resourceProfiler = org.pqchat.dht.debug.AndroidResourceProfiler(
            context = this,
            dhtClient = dualStackClient,
            lifecycleCoordinator = lifecycleCoordinator,
            trafficGenerator = trafficGenerator
        )

        // Academic Research & Firebase Sync Telemetry Coordinator (Master's Thesis)
        researchTelemetryManager = org.pqchat.dht.research.ResearchTelemetryManager(
            context = this,
            settingsManager = settingsManager,
            dhtClient = dualStackClient,
            resourceProfiler = resourceProfiler
        )
    }

    private fun registerNetworkInterfaceMonitor() {
        try {
            val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
            val callback = object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    notifyNetworkSignature(cm, network)
                }

                override fun onCapabilitiesChanged(
                    network: android.net.Network,
                    networkCapabilities: android.net.NetworkCapabilities
                ) {
                    notifyNetworkSignature(cm, network, networkCapabilities)
                }

                override fun onLinkPropertiesChanged(
                    network: android.net.Network,
                    linkProperties: android.net.LinkProperties
                ) {
                    notifyNetworkSignature(cm, network, linkProperties = linkProperties)
                }

                override fun onLost(network: android.net.Network) {
                    dhtLeafNode.onNetworkInterfaceLost()
                    libp2pTransport.onNetworkInterfaceLost()
                }
            }
            networkCallback = callback
            cm.registerDefaultNetworkCallback(callback)
        } catch (_: Throwable) {
            // ConnectivityManager unavailable or permission restricted
        }
    }

    private fun notifyNetworkSignature(
        cm: android.net.ConnectivityManager,
        network: android.net.Network,
        capsOverride: android.net.NetworkCapabilities? = null,
        linkProperties: android.net.LinkProperties? = null
    ) {
        val caps = capsOverride ?: cm.getNetworkCapabilities(network)
        val links = linkProperties ?: cm.getLinkProperties(network)
        val transports = buildList {
            if (caps != null) {
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) add("WIFI")
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) add("CELLULAR")
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) add("VPN")
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) add("ETHERNET")
            }
        }.joinToString("+").ifEmpty { "OTHER" }
        val iface = links?.interfaceName ?: "unknown"
        val addrs = links?.linkAddresses
            ?.mapNotNull { it.address?.hostAddress }
            ?.sorted()
            ?.joinToString(",")
            ?: ""
        val signature = "$network|$transports|$iface|$addrs"
        dhtLeafNode.onNetworkInterfaceChanged(signature)
        libp2pTransport.onNetworkInterfaceChanged()
        pollingScheduler.updateNetworkAdaptiveK()
    }

    /**
     * Cancels application coroutines, unregisters network callbacks, and stops background services.
     */
    override fun onTerminate() {
        super.onTerminate()
        appScope.cancel()
        networkCallback?.let { cb ->
            try {
                getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Throwable) {}
            networkCallback = null
        }
        researchTelemetryManager.stop()
        resourceProfiler.stopSession()
        lifecycleCoordinator.stop()
        pollingScheduler.stop()
        trafficGenerator.stop()
        dualStackClient.stop()
        embeddedTorManager.stop()
    }
}
