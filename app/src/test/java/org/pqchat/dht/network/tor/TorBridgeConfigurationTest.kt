package org.pqchat.dht.network.tor

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class TorBridgeConfigurationTest {
    private val fakeBridge = "obfs4 192.0.2.17:443 ${"AB".repeat(20)} cert=${"C".repeat(70)} iat-mode=0"
    private val stateDirectory = File("tor test state")
    private val lyrebird = File("/data/app/test/lib/x86_64/liblyrebird.so")

    @Test
    fun `obfs4 uses only the validated bridge line and requires cookie authentication`() {
        val settings = TorBridgeSettings(TorBridgeMode.OBFS4, "Bridge $fakeBridge")
        val config = TorConfig(stateDirectory, bridges = settings)
        val torrc = config.generateTorrc(19050, 19051, lyrebird)
        assertTrue(torrc.lineSequence().any { it == "UseBridges 1" })
        assertTrue(torrc.lineSequence().any { it == "Bridge $fakeBridge" })
        assertTrue(torrc.lineSequence().any { it == "CookieAuthentication 1" })
        assertTrue(torrc.lineSequence().any { it == "ClientTransportPlugin obfs4 exec ${lyrebird.absolutePath}" })
        assertFalse(settings.toString().contains("192.0.2.17"))
        assertNull(TorBridgeSettings.normalizeObfs4("$fakeBridge\nUseBridges 0"))
        assertNull(TorBridgeSettings.normalizeObfs4(fakeBridge.replace(":443", ":65536")))
        assertNull(TorBridgeSettings.normalizeObfs4(fakeBridge.replace("192.0.2.17", "bridge.example")))
        assertThrows(IllegalArgumentException::class.java) {
            config.generateTorrc(19050, 19051)
        }
        assertThrows(IllegalArgumentException::class.java) {
            config.generateTorrc(19050, 19051, File("test binaries/liblyrebird.so"))
        }
    }

    @Test
    fun `snowflake uses integrated configuration and standard Tor stays opt in`() {
        val snowflake = TorConfig(stateDirectory, bridges = TorBridgeSettings(TorBridgeMode.SNOWFLAKE))
            .generateTorrc(19050, 19051, lyrebird)
        assertTrue(snowflake.lineSequence().any { it.startsWith("Bridge snowflake ") })
        assertTrue(snowflake.lineSequence().any { it.startsWith("ClientTransportPlugin snowflake exec ") })
        val standard = TorConfig(stateDirectory).generateTorrc(19050, 19051)
        assertFalse(standard.contains("UseBridges"))
        assertFalse(standard.contains("ClientTransportPlugin"))
    }

    @Test
    fun `missing native bridge transport fails closed even when JVM simulation is enabled`() = runBlocking {
        val manager = EmbeddedTorManager(
            dataDir = stateDirectory,
            processRunner = DefaultTorProcessRunner(forceSimulation = true)
        )
        try {
            manager.start(TorBridgeSettings(TorBridgeMode.SNOWFLAKE))
            withTimeout(3_000) { manager.state.first { it is TorState.Error } }
            assertNull(manager.socksPort)
            assertNull(manager.getSocks5Client())
        } finally {
            manager.stop()
        }
    }
}
