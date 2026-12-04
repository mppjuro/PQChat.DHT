package org.pqchat.dht.network.tor

import java.io.File

/**
 * Configuration parameters for the embedded Tor engine.
 */
data class TorConfig(
    /** Persistent Tor data directory for cached consensus and state files. */
    val dataDir: File,
    /** Desired SOCKS5 port, or `0` to allocate a dynamic ephemeral port. */
    val socksPort: Int = 0, // 0 means dynamic ephemeral port
    /** Desired Tor ControlPort, or `0` to allocate a dynamic ephemeral port. */
    val controlPort: Int = 0,
    /** Optional Tor DNSPort, or `0` to omit `DNSPort` from the generated configuration. */
    val dnsPort: Int = 0,
    /** Destination file path where the generated `torrc` configuration is written. */
    val torrcFile: File = File(dataDir, "torrc"),
    /** Additional raw `torrc` lines appended after the standard client-only directives. */
    val customDirectives: List<String> = emptyList(),
    /** First-hop preferences applied after the base client options. */
    val bridges: TorBridgeSettings = TorBridgeSettings()
) {
    internal val usesBridges: Boolean get() = bridges.mode != TorBridgeMode.DIRECT
    /**
     * Generates standard torrc content with strict client-only and metadata-protection directives.
     *
     * @param actualSocksPort Allocated loopback SOCKS port.
     * @param actualControlPort Allocated loopback control port, or zero to omit it.
     * @param lyrebird Managed transport executable required in obfs4 and Snowflake modes.
     */
    fun generateTorrc(actualSocksPort: Int, actualControlPort: Int, lyrebird: File? = null): String {
        return buildString {
            appendLine("# ==================================================")
            appendLine("# PQChat Embedded Tor Configuration (Auto-generated)")
            appendLine("# ==================================================")
            appendLine("DataDirectory ${quoteTorrcPath(dataDir)}")
            appendLine("SocksPort 127.0.0.1:$actualSocksPort")
            if (actualControlPort > 0) {
                appendLine("ControlPort 127.0.0.1:$actualControlPort")
                appendLine("CookieAuthentication ${if (usesBridges) 1 else 0}")
            }
            if (dnsPort > 0) {
                appendLine("DNSPort 127.0.0.1:$dnsPort")
            }
            appendLine("ClientOnly 1")
            appendLine("AvoidDiskWrites 1")
            appendLine("SafeLogging 1")
            appendLine("LearnCircuitBuildTimeout 1")
            customDirectives.forEach { appendLine(it) }
            if (usesBridges) {
                bridges.directives(requireNotNull(lyrebird) { "Bundled Lyrebird executable is required" })
                    .forEach { appendLine(it) }
            }
        }
    }
}
