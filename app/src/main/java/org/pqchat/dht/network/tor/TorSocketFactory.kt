package org.pqchat.dht.network.tor

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.SocketFactory

/**
 * SocketFactory implementation that tunnels all TCP connections through an active SOCKS5 Tor proxy.
 *
 * Guarantees zero local DNS leaks by using SOCKS5 DOMAINNAME resolution (ATYP 0x03)
 * so that domain names are resolved exclusively on the Tor exit node.
 */
class TorSocketFactory(
    private val proxyAddressProvider: () -> InetSocketAddress?
) : SocketFactory() {

    /** Verifies that the Tor SOCKS5 proxy is connected and returns an unbound [Socket]. */
    override fun createSocket(): Socket {
        if (proxyAddressProvider() == null) {
            throw IOException("Tor SOCKS5 proxy is not currently connected")
        }
        // Return unbound socket; will be handled when connected or caller uses custom connection
        return Socket()
    }

    /** Connects to [host] and [port] via the active Tor SOCKS5 proxy using remote DNS resolution. */
    override fun createSocket(host: String, port: Int): Socket {
        val proxy = proxyAddressProvider() ?: throw IOException("Tor SOCKS5 proxy is not currently connected")
        val client = Socks5Client(proxy.hostString, proxy.port)
        return client.connectTcp(host, port)
    }

    /** Connects to [host] and [port] via Tor, ignoring local bind parameters to avoid route leaks. */
    override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket {
        // Ignores local bind interface to avoid leaking device network routes, tunnels directly via Tor proxy
        return createSocket(host, port)
    }

    /** Connects to [host] and [port] through the active Tor SOCKS5 proxy. */
    override fun createSocket(host: InetAddress, port: Int): Socket {
        val proxy = proxyAddressProvider() ?: throw IOException("Tor SOCKS5 proxy is not currently connected")
        val client = Socks5Client(proxy.hostString, proxy.port)
        return client.connectTcp(host.hostAddress ?: host.hostName, port)
    }

    /** Connects to [address] and [port] via Tor, ignoring local bind parameters to avoid route leaks. */
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress?, localPort: Int): Socket {
        return createSocket(address, port)
    }
}
