package org.pqchat.dht.network.transport

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.Security
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Live loopback TCP tests for [Libp2pKademliaTransport]:
 * - Multi-node `/ipfs/kad/1.0.0` `PUT_VALUE`, `GET_VALUE`, pre-signed tombstones, and replica probing
 * - `/libp2p/autonat/1.0.0` reachability classification (`PUBLIC` vs `PRIVATE`)
 * - `/libp2p/circuit/relay/0.2.0/{hop,stop}` Circuit Relay v2 standby tunneling for NAT-blocked peers
 * - Fail-closed Tor SOCKS5 enforcement (blocked offline vs full SOCKS5 `ATYP 0x03` tunneling)
 */
class Libp2pKademliaTransportTest {

    companion object {
        @BeforeAll
        @JvmStatic
        fun registerBc() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }
    }

    private var savedLoopbackMode: Boolean = false
    private val activeTransports = mutableListOf<Libp2pKademliaTransport>()

    @BeforeEach
    fun saveState() {
        savedLoopbackMode = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = false
    }

    @AfterEach
    fun restoreState() {
        activeTransports.forEach { try { it.stop() } catch (_: Throwable) {} }
        activeTransports.clear()
        DhtLeafNode.isTestLoopbackMode = savedLoopbackMode
    }

    private fun startNode(
        listenPort: Int = 0,
        enableRelayHopService: Boolean = false
    ): Libp2pKademliaTransport {
        return Libp2pKademliaTransport(
            listenPort = listenPort,
            autoBootstrap = false,
            enableRelayHopService = enableRelayHopService,
            connectTimeoutMs = 2000,
            readTimeoutMs = 3000
        ).also {
            it.start()
            activeTransports.add(it)
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `live 3-node Kademlia cluster executes put get tombstones and replica probing`() = runBlocking {
        val nodeA = startNode()
        val nodeB = startNode()
        val nodeC = startNode()

        val peerB = Libp2pKademliaTransport.Libp2pPeer(nodeB.myNodeId, "127.0.0.1", nodeB.localPort)
        val peerC = Libp2pKademliaTransport.Libp2pPeer(nodeC.myNodeId, "127.0.0.1", nodeC.localPort)
        val peerA = Libp2pKademliaTransport.Libp2pPeer(nodeA.myNodeId, "127.0.0.1", nodeA.localPort)

        nodeA.addPeer(peerB)
        nodeA.addPeer(peerC)
        nodeB.addPeer(peerA)
        nodeB.addPeer(peerC)
        nodeC.addPeer(peerA)
        nodeC.addPeer(peerB)

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val salt = "slot-1".toByteArray()
        val target = Ed25519Engine.computeTarget(kp.publicKey, salt)
        val frame1 = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

        // Reject unsalted target when salt is non-empty
        val wrongUnsaltedTarget = Ed25519Engine.computeTarget(kp.publicKey)
        assertFalse(nodeA.putMutable(wrongUnsaltedTarget, frame1, DhtClient.DEFAULT_MUTABLE_SEQ, salt, kp.seed, skipLocalStore = true))

        // Put from A across the cluster and read from C
        val putOk = nodeA.putMutable(target, frame1, DhtClient.DEFAULT_MUTABLE_SEQ, salt, kp.seed, skipLocalStore = true)
        assertTrue(putOk)
        assertTrue(nodeA.totalPutCalls >= 1L)
        assertTrue(nodeA.totalBytesSent > 900L)

        // Probe all replicas from a 4th observer connected to nodeB and nodeC (both hold replicas)
        val observer = startNode(listenPort = -1)
        observer.addPeer(peerB)
        observer.addPeer(peerC)
        val fetchedAll = observer.getMutable(
            target = target,
            salt = salt,
            skipLocalStore = true,
            timeoutMs = 3000L,
            probeAllReplicas = true
        )
        assertNotNull(fetchedAll)
        assertArrayEquals(frame1, fetchedAll!!.v)
        assertEquals(DhtClient.DEFAULT_MUTABLE_SEQ, fetchedAll.seq)
        assertTrue(fetchedAll.nodesResponded >= 2)
        assertTrue(observer.totalGetCalls >= 1L)
        assertTrue(observer.totalBytesReceived > 900L)

        // Pre-signed tombstone overwrite (seq = DEFAULT_MUTABLE_SEQ + 1)
        val tombstone = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val tombSeq = DhtClient.DEFAULT_MUTABLE_SEQ + 1L
        val tombSig = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(tombstone, tombSeq, salt))
        assertTrue(nodeB.putMutablePreSigned(target, tombstone, tombSeq, salt, kp.publicKey, tombSig, skipLocalStore = true))

        // minSeq filtering ignores seq=1 and returns tombstone seq=2
        val fetchedTomb = nodeC.getMutable(target, salt, skipLocalStore = true, timeoutMs = 3000L, minSeq = 1L)
        assertNotNull(fetchedTomb)
        assertEquals(tombSeq, fetchedTomb!!.seq)
        assertArrayEquals(tombstone, fetchedTomb.v)

        // Reject invalid frame size (!= 900) and forged signature
        assertFalse(nodeA.putMutable(target, ByteArray(512), tombSeq + 1, salt, kp.seed, skipLocalStore = true))
        val forgedSig = tombSig.copyOf().apply { this[0] = (this[0].toInt() xor 0x55).toByte() }
        assertFalse(nodeA.putMutablePreSigned(target, tombstone, tombSeq + 1, salt, kp.publicKey, forgedSig, skipLocalStore = true))

        // Cover traffic dummy + keepalive ping
        val coverTarget = nodeA.sendCoverTrafficDummy()
        assertNotNull(coverTarget)
        assertEquals(20, coverTarget!!.size)
        assertTrue(nodeA.sendKeepalivePing())
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `autonat detects PUBLIC when port is reachable and PRIVATE when closed`() = runBlocking {
        val observer = startNode()
        val reachableNode = startNode()
        val observerPeer = Libp2pKademliaTransport.Libp2pPeer(observer.myNodeId, "127.0.0.1", observer.localPort)

        val pubStatus = reachableNode.probeAutoNat(observerPeer, "127.0.0.1", reachableNode.localPort)
        assertEquals(AutoNatStatus.PUBLIC, pubStatus)
        assertEquals(AutoNatStatus.PUBLIC, reachableNode.autoNatStatus.value)

        // Find a guaranteed closed ephemeral port
        val tempSock = ServerSocket(0)
        val closedPort = tempSock.localPort
        tempSock.close()

        val privStatus = reachableNode.probeAutoNat(observerPeer, "127.0.0.1", closedPort)
        assertEquals(AutoNatStatus.PRIVATE, privStatus)
        assertEquals(AutoNatStatus.PRIVATE, reachableNode.autoNatStatus.value)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `circuit relay v2 splices Kademlia PUT and GET to NAT-blocked standby peer`() = runBlocking {
        val relay = startNode(listenPort = 0, enableRelayHopService = true)
        val natBlockedStorage = startNode(listenPort = -1)
        val client = startNode(listenPort = -1)

        val relayPeer = Libp2pKademliaTransport.Libp2pPeer(relay.myNodeId, "127.0.0.1", relay.localPort)
        val reserved = natBlockedStorage.reserveCircuitRelay(relayPeer, keepStandbyTunnel = true)
        assertTrue(reserved)
        assertEquals(AutoNatStatus.RELAYED, natBlockedStorage.autoNatStatus.value)

        // Client knows only the relay endpoint for the NAT-blocked target peer (port = 0)
        client.addPeer(
            Libp2pKademliaTransport.Libp2pPeer(
                nodeId = natBlockedStorage.myNodeId,
                host = "127.0.0.1",
                port = 0,
                relayHost = "127.0.0.1",
                relayPort = relay.localPort
            )
        )

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

        val putOk = client.putMutable(target, frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
        assertTrue(putOk)
        assertTrue(client.lastOperationUsedRelay)

        // Brief yield so relay standby slot re-arms cleanly
        delay(50)

        val fetched = client.getMutable(target, null, skipLocalStore = true, timeoutMs = 4000L)
        assertNotNull(fetched)
        assertArrayEquals(frame, fetched!!.v)
        assertTrue(client.lastOperationUsedRelay)
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `tor fail-closed blocks clearnet sockets when proxy offline and tunnels via SOCKS5 when ready`() = runBlocking {
        val server = startNode()
        val client = startNode(listenPort = -1)

        // Canary socket simulating an un-proxied clearnet peer
        val canaryAccepts = AtomicInteger(0)
        val canaryServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val canaryThread = Thread {
            while (!canaryServer.isClosed) {
                try {
                    val s = canaryServer.accept()
                    canaryAccepts.incrementAndGet()
                    s.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            // Enable Tor with proxy not yet listening (socksPort = 0 -> fail-closed)
            client.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = 0))
            assertTrue(client.isTorRoutingActive)
            assertEquals(TorTransportMode.BLOCKED_ERROR, client.torTransportMode)

            client.addPeer(Libp2pKademliaTransport.Libp2pPeer(server.myNodeId, "127.0.0.1", canaryServer.localPort))

            val kp = Ed25519Engine.generateEphemeralKeyPair()
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

            assertFalse(client.putMutable(target, frame, 1L, null, kp.seed, skipLocalStore = true))
            assertNull(client.getMutable(target, null, skipLocalStore = true))
            assertEquals("Tor blocked", client.lastOperationMetrics.dhtError)
            assertEquals(0, canaryAccepts.get(), "Zero clearnet TCP connections permitted while Tor offline")

            // Now launch an in-process mock SOCKS5 server forwarding to `server`
            val socksRunning = AtomicBoolean(true)
            val sawAtypDomain = AtomicBoolean(false)
            val proxiedConnections = AtomicInteger(0)
            val socksServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            val socksThread = Thread {
                while (socksRunning.get() && !socksServer.isClosed) {
                    val clientSock = try { socksServer.accept() } catch (_: Exception) { break }
                    Thread {
                        serveSocks5Connect(clientSock, sawAtypDomain, proxiedConnections)
                    }.apply { isDaemon = true; start() }
                }
            }.apply { isDaemon = true; start() }

            try {
                val clientWithTor = startNode(listenPort = -1)
                clientWithTor.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = socksServer.localPort))
                assertEquals(TorTransportMode.SOCKS5_TCP, clientWithTor.torTransportMode)
                assertTrue(clientWithTor.isTorRoutingActive)
                clientWithTor.addPeer(Libp2pKademliaTransport.Libp2pPeer(server.myNodeId, "127.0.0.1", server.localPort))

                val putViaTor = clientWithTor.putMutable(target, frame, 1L, null, kp.seed, skipLocalStore = true)
                assertTrue(putViaTor)
                val gotViaTor = clientWithTor.getMutable(target, null, skipLocalStore = true, timeoutMs = 4000L)
                assertNotNull(gotViaTor)
                assertArrayEquals(frame, gotViaTor!!.v)
                assertTrue(sawAtypDomain.get(), "SOCKS5 proxy must receive ATYP 0x03 to prevent local DNS leaks")
                assertTrue(proxiedConnections.get() >= 2)
            } finally {
                socksRunning.set(false)
                try { socksServer.close() } catch (_: Throwable) {}
                socksThread.join(1000)
            }
        } finally {
            try { canaryServer.close() } catch (_: Throwable) {}
            canaryThread.join(1000)
        }
    }

    private fun serveSocks5Connect(
        clientSock: Socket,
        sawAtypDomain: AtomicBoolean,
        proxiedConnections: AtomicInteger
    ) {
        var upstream: Socket? = null
        try {
            val cIn = clientSock.getInputStream()
            val cOut = clientSock.getOutputStream()
            // Greeting: ver(1), nmethods(1), methods...
            val ver = cIn.read()
            val nMethods = cIn.read()
            if (ver != 0x05 || nMethods <= 0) return
            cIn.readNBytesCompat(nMethods)
            cOut.write(byteArrayOf(0x05, 0x00))
            cOut.flush()

            // Request header: ver(5), cmd(1=CONNECT), rsv(0), atyp
            val req = cIn.readNBytesCompat(4)
            if (req.size < 4 || req[0] != 0x05.toByte() || req[1] != 0x01.toByte()) return
            val atyp = req[3].toInt() and 0xFF
            val destHost = when (atyp) {
                0x03 -> {
                    sawAtypDomain.set(true)
                    val len = cIn.read()
                    String(cIn.readNBytesCompat(len), StandardCharsets.UTF_8)
                }
                0x01 -> {
                    val ip = cIn.readNBytesCompat(4)
                    ip.joinToString(".") { (it.toInt() and 0xFF).toString() }
                }
                else -> return
            }
            val portBytes = cIn.readNBytesCompat(2)
            val destPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            upstream = Socket()
            upstream.connect(InetSocketAddress(destHost, destPort), 2000)
            proxiedConnections.incrementAndGet()

            cOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
            cOut.flush()

            val t1 = Thread {
                copyQuiet(cIn, upstream.getOutputStream())
                try { upstream.shutdownOutput() } catch (_: Throwable) {}
            }.apply { isDaemon = true; start() }
            val t2 = Thread {
                copyQuiet(upstream.getInputStream(), cOut)
                try { clientSock.shutdownOutput() } catch (_: Throwable) {}
            }.apply { isDaemon = true; start() }
            t1.join(3000)
            t2.join(3000)
        } catch (_: Exception) {
        } finally {
            try { upstream?.close() } catch (_: Throwable) {}
            try { clientSock.close() } catch (_: Throwable) {}
        }
    }

    private fun InputStream.readNBytesCompat(n: Int): ByteArray {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = read(out, off, n - off)
            if (r < 0) break
            off += r
        }
        return if (off == n) out else out.copyOf(off)
    }

    private fun copyQuiet(input: InputStream, output: OutputStream) {
        val buf = ByteArray(4096)
        try {
            while (true) {
                val r = input.read(buf)
                if (r <= 0) break
                output.write(buf, 0, r)
                output.flush()
            }
        } catch (_: Exception) {
        }
    }
}
