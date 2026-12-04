package org.pqchat.dht.network.tor

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import javax.net.SocketFactory

/**
 * High-level manager orchestrating the embedded Tor engine lifecycle.
 *
 * Responsibilities:
 * - Controls the start, stop, and restart transitions of the Tor engine.
 * - Tracks real-time bootstrapping progress (0-100%) and publishes [TorState].
 * - Exposes an RFC 1928-compliant [TorSocketFactory] and [Socks5Client] with domain-based
 *   routing to prevent DNS leaks.
 * - Safe release of background processes and coroutine scopes.
 */
class EmbeddedTorManager(
    private val context: Context? = null,
    /** Directory storing persistent Tor state, consensus data, and generated `torrc` configuration. */
    val dataDir: File = context?.getDir("tor", Context.MODE_PRIVATE)
        ?: File(System.getProperty("java.io.tmpdir"), "pqchat_tor_${System.currentTimeMillis()}"),
    private val processRunner: TorProcessRunner = DefaultTorProcessRunner(context = context)
) {

    private val managerScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var startJob: Job? = null
    private var controlMonitorJob: Job? = null
    private var generation = 0L
    @Volatile private var bridgeSettings = TorBridgeSettings()
    @Volatile private var controlCookie: File? = null

    /** Optional listener invoked when a new Tor circuit is built or `SIGNAL NEWNYM` completes. */
    @Volatile
    var onCircuitChanged: ((circuitId: String?) -> Unit)? = null

    private val _state = MutableStateFlow<TorState>(TorState.Disconnected)
    /** Observable lifecycle and bootstrap state flow for the embedded Tor engine. */
    val state: StateFlow<TorState> = _state.asStateFlow()

    /** Whether the Tor daemon has finished bootstrapping and is ready to accept SOCKS5 connections. */
    val isConnected: Boolean
        get() = _state.value is TorState.Connected

    /** Active local SOCKS5 port when connected, or null otherwise. */
    val socksPort: Int?
        get() = (_state.value as? TorState.Connected)?.socksPort

    /** Active local Tor ControlPort when connected, or null otherwise. */
    val controlPort: Int?
        get() = (_state.value as? TorState.Connected)?.controlPort

    /** [SocketFactory] that fails closed unless the embedded Tor SOCKS5 proxy is connected. */
    val socketFactory: SocketFactory = TorSocketFactory {
        socksPort?.let { InetSocketAddress("127.0.0.1", it) }
    }

    /**
     * Returns a configured [Socks5Client] if Tor is currently connected.
     */
    fun getSocks5Client(): Socks5Client? {
        val port = socksPort ?: return null
        return Socks5Client("127.0.0.1", port)
    }

    /**
     * Starts the embedded Tor engine asynchronously.
     */
    suspend fun start(bridges: TorBridgeSettings = TorBridgeSettings()) = withContext(Dispatchers.IO) {
        startLocked(bridges)
    }

    @Synchronized
    private fun startLocked(bridges: TorBridgeSettings) {
        if (_state.value is TorState.Starting || _state.value is TorState.Bootstrapping || _state.value is TorState.Connected) {
            if (bridgeSettings == bridges) return
        }
        stop()
        val startingGeneration = generation
        bridgeSettings = bridges

        _state.value = TorState.Starting

        val modeDir = when (bridges.mode) {
            TorBridgeMode.DIRECT -> dataDir
            TorBridgeMode.OBFS4 -> File(dataDir, "obfs4")
            TorBridgeMode.SNOWFLAKE -> File(dataDir, "snowflake")
        }
        val config = TorConfig(
            dataDir = modeDir,
            socksPort = 0, // dynamic ephemeral
            controlPort = 0,
            bridges = bridges
        )

        startJob = managerScope.launch {
            try {
                processRunner.start(
                    config = config,
                    onBootstrapUpdate = { progress, summary ->
                        applyIfCurrent(startingGeneration) {
                            _state.value = TorState.Bootstrapping(progress, summary)
                        }
                    },
                    onReady = { readySocksPort, readyControlPort ->
                        applyIfCurrent(startingGeneration) {
                            controlCookie = if (config.usesBridges) File(modeDir, "control_auth_cookie") else null
                            _state.value = TorState.Connected(readySocksPort, readyControlPort)
                            onCircuitChanged?.invoke("ready:$readySocksPort:$readyControlPort")
                            if (readyControlPort > 0) {
                                startControlPortCircuitMonitor(readyControlPort, controlCookie)
                            }
                        }
                    },
                    onError = { message, cause ->
                        applyIfCurrent(startingGeneration) {
                            _state.value = TorState.Error(message, cause)
                        }
                    }
                )
            } catch (e: Exception) {
                applyIfCurrent(startingGeneration) {
                    _state.value = TorState.Error("Tor initialization failed: ${e.message}", e)
                }
            }
        }
    }

    @Synchronized
    private fun applyIfCurrent(expectedGeneration: Long, update: () -> Unit) {
        if (generation == expectedGeneration) update()
    }

    private fun authenticationCommand(cookie: File?): String {
        if (cookie == null) return "AUTHENTICATE\r\n"
        val bytes = cookie.readBytes()
        return try {
            require(bytes.size == 32)
            "AUTHENTICATE ${org.pqchat.dht.crypto.CryptoUtils.toHex(bytes)}\r\n"
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Requests a new Tor circuit via ControlPort (`SIGNAL NEWNYM`) and notifies [onCircuitChanged].
     */
    suspend fun requestNewCircuit(): Boolean = withContext(Dispatchers.IO) {
        val port = controlPort ?: return@withContext false
        if (port <= 0) return@withContext false
        return@withContext try {
            java.net.Socket().use { sock ->
                sock.soTimeout = 3000
                sock.connect(InetSocketAddress("127.0.0.1", port), 3000)
                val out = sock.getOutputStream().bufferedWriter()
                val reader = sock.getInputStream().bufferedReader()
                out.write(authenticationCommand(controlCookie))
                out.flush()
                val authResp = reader.readLine() ?: ""
                if (!authResp.startsWith("250")) return@withContext false
                out.write("SIGNAL NEWNYM\r\n")
                out.flush()
                val nymResp = reader.readLine() ?: ""
                out.write("QUIT\r\n")
                out.flush()
                if (nymResp.startsWith("250")) {
                    onCircuitChanged?.invoke("newnym:${System.nanoTime()}")
                    true
                } else {
                    false
                }
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun startControlPortCircuitMonitor(port: Int, cookie: File?) {
        controlMonitorJob?.cancel()
        controlMonitorJob = managerScope.launch {
            val seenCircuits = HashSet<String>()
            val circBuiltRegex = Regex("^650\\s+CIRC\\s+(\\S+)\\s+BUILT\\b")
            try {
                java.net.Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", port), 3000)
                    val out = sock.getOutputStream().bufferedWriter()
                    val reader = sock.getInputStream().bufferedReader()
                    out.write(authenticationCommand(cookie))
                    out.write("SETEVENTS CIRC\r\n")
                    out.flush()
                    while (isConnected && kotlinx.coroutines.currentCoroutineContext()[Job]?.isActive == true) {
                        val line = reader.readLine() ?: break
                        val match = circBuiltRegex.find(line)
                        if (match != null) {
                            val circId = match.groupValues[1]
                            if (seenCircuits.add(circId)) {
                                onCircuitChanged?.invoke("circ:$circId")
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // ControlPort unavailable (e.g. external Orbot or unit-test simulation)
            }
        }
    }

    /**
     * Gracefully stops the Tor engine and reverts state to [TorState.Disconnected].
     */
    @Synchronized
    fun stop() {
        generation++
        controlCookie = null
        controlMonitorJob?.cancel()
        controlMonitorJob = null
        startJob?.cancel()
        startJob = null
        try {
            processRunner.stop()
        } catch (_: Exception) {
        }
        _state.value = TorState.Disconnected
    }

    /**
     * Restarts the Tor engine.
     */
    suspend fun restart() {
        val bridges = bridgeSettings
        stop()
        start(bridges)
    }
}
