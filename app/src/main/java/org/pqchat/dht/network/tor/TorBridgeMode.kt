package org.pqchat.dht.network.tor

import java.io.File

/**
 * Transport used for the connection from the embedded Tor client to its first hop.
 *
 * @property label Display name shown in the Tor settings.
 * @property transport Managed Lyrebird transport name, or null for a standard Tor connection.
 */
enum class TorBridgeMode(val label: String, internal val transport: String?) {
    DIRECT("Standard Tor", null),
    OBFS4("obfs4", "obfs4"),
    SNOWFLAKE("Snowflake", "snowflake")
}

/**
 * Bridge preferences stored on the device.
 *
 * @property mode First-hop transport selected by the user.
 * @property obfs4Bridge Locally saved BridgeDB line used when [mode] is [TorBridgeMode.OBFS4].
 */
data class TorBridgeSettings(
    val mode: TorBridgeMode = TorBridgeMode.DIRECT,
    val obfs4Bridge: String = ""
) {
    internal fun directives(lyrebird: File): List<String> {
        val transport = mode.transport ?: return emptyList()
        val bridge = when (mode) {
            TorBridgeMode.OBFS4 -> requireNotNull(normalizeObfs4(obfs4Bridge)) { "Enter a valid obfs4 bridge line" }
            TorBridgeMode.SNOWFLAKE -> SNOWFLAKE_BRIDGE
            TorBridgeMode.DIRECT -> error("Standard Tor does not use a bridge")
        }
        val executable = lyrebird.absolutePath
        // Tor tokenizes ClientTransportPlugin commands without shell quote processing.
        require(executable.none { it.isWhitespace() || it.isISOControl() || it in "#\"'" }) {
            "The Lyrebird executable path is incompatible with Tor"
        }
        return listOf(
            "UseBridges 1",
            "ClientTransportPlugin $transport exec $executable",
            "Bridge $bridge"
        )
    }

    /** Describes the selected mode without including the configured bridge address. */
    override fun toString(): String = "TorBridgeSettings(mode=$mode)"

    /** Parses bridge input and supplies the built-in Snowflake configuration. */
    companion object {
        private val obfs4Format = Regex(
            """obfs4 ([0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]+]):([0-9]{1,5}) [0-9A-Fa-f]{40} cert=[A-Za-z0-9+/]{70}(?:==)? iat-mode=[012]"""
        )

        /** Validates one BridgeDB line without resolving addresses or accepting extra directives. */
        fun normalizeObfs4(raw: String): String? {
            if (raw.length > 256 || raw.any { it.code < 32 || it.code > 126 }) return null
            val line = raw.trim().removePrefix("Bridge ").trimStart().replace(Regex(" +"), " ")
            val parts = obfs4Format.matchEntire(line) ?: return null
            if (parts.groupValues[2].toInt() !in 1..65535) return null
            val host = parts.groupValues[1]
            if (host.startsWith("[")) {
                if (!host.contains(':')) return null
                try {
                    if (java.net.InetAddress.getByName(host.removeSurrounding("[", "]")).address.size != 16) return null
                } catch (_: java.net.UnknownHostException) {
                    return null
                }
            } else if (host.split('.').any { it.toInt() !in 0..255 }) {
                return null
            }
            return line
        }

        // https://support.torproject.org/little-t-tor/circumvention/using-bridges/
        private const val SNOWFLAKE_FINGERPRINT = "2B280B23E1107BB62ABFC40DDCC8824814F80A72"
        private const val SNOWFLAKE_BRIDGE = "snowflake 192.0.2.3:80 $SNOWFLAKE_FINGERPRINT " +
            "fingerprint=$SNOWFLAKE_FINGERPRINT url=https://1098762253.rsc.cdn77.org " +
            "front=www.phpmyadmin.net,cdn.zk.mk " +
            "ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478," +
            "stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478," +
            "stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn"
    }
}

internal fun quoteTorrcPath(path: File): String =
    "\"" + path.absolutePath.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
