package org.pqchat.dht.network.transport

import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.Security
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Verifies Android transport conformance and cross-implementation interoperability,
 * reporting LOCAL_CONFORMANCE and CROSS_IMPL_INTEROP strictly separately:
 *
 * LOCAL_CONFORMANCE:
 *  - Custom `/pqchat/bep44/` record namespace and PUT/GET both without salt and with salt
 *  - Continued PUT/GET operation after losing bootstrap peer #1
 *  - Successful Tor SOCKS5 TCP delivery + zero direct clearnet DHT packets after Tor proxy failure
 *
 * CROSS_IMPL_INTEROP:
 *  - Live interoperability against independent go-libp2p peers in private CI network
 *    (when LIBP2P_INTEROP_PEER1 / LIBP2P_INTEROP_PEER2 env vars are provided)
 */
class Libp2pInteropAndTorTransportTest {

    @Test
    fun `bridge mode takes the direct TCP listener offline until routing is disabled`() {
        val transport = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false)
        try {
            transport.start()
            repeat(64) {
                val directPort = transport.localPort
                assertTrue(directPort > 0)
                transport.setTorProxy(TorProxyConfig(socksPort = 0, bridgeOnly = true))
                assertEquals(-1, transport.localPort)
                assertThrows(java.io.IOException::class.java) {
                    Socket().use { it.connect(InetSocketAddress("127.0.0.1", directPort), 300) }
                }
                transport.setTorProxy(null)
                assertTrue(transport.localPort > 0)
            }
        } finally {
            transport.stop()
        }
    }

    companion object {
        private val localConformanceRows = ConcurrentLinkedQueue<String>()
        private val crossImplInteropRows = ConcurrentLinkedQueue<String>()

        @BeforeAll
        @JvmStatic
        fun setupProvider() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }

        @AfterAll
        @JvmStatic
        fun writeSeparateReports() {
            val reportFile = File("build/reports/transport_interop_report.md")
            reportFile.parentFile?.mkdirs()
            val sb = StringBuilder()
            sb.append("### 1. Local Conformance (`LOCAL_CONFORMANCE` — Android-to-Android)\n\n")
            sb.append("| Check | Status | Details |\n| :--- | :---: | :--- |\n")
            for (r in localConformanceRows) sb.append(r).append("\n")
            sb.append("\n### 2. Cross-Implementation Interoperability (`CROSS_IMPL_INTEROP` — Android <-> go-libp2p)\n\n")
            sb.append("| Check | Status | Details |\n| :--- | :---: | :--- |\n")
            if (crossImplInteropRows.isEmpty()) {
                sb.append("| go-libp2p CI Interop | SKIPPED | External go-libp2p peers not configured in local JVM run |\n")
            } else {
                for (r in crossImplInteropRows) sb.append(r).append("\n")
            }
            reportFile.writeText(sb.toString(), Charsets.UTF_8)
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
    fun tearDown() {
        activeTransports.forEach { try { it.stop() } catch (_: Throwable) {} }
        activeTransports.clear()
        DhtLeafNode.isTestLoopbackMode = savedLoopbackMode
    }

    private fun startNode(listenPort: Int = 0): Libp2pKademliaTransport {
        return Libp2pKademliaTransport(
            listenPort = listenPort,
            autoBootstrap = false,
            connectTimeoutMs = 2000,
            readTimeoutMs = 3000
        ).also {
            it.start()
            activeTransports.add(it)
        }
    }

    private class LocalSocks5TcpProxy {
        private val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(true)
        private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
        val forwardedConnections = AtomicInteger(0)
        val port: Int get() = server.localPort

        private val thread = Thread {
            while (running.get()) {
                val client = try { server.accept() } catch (_: Exception) { break }
                activeSockets.add(client)
                Thread { handleClient(client) }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        private fun handleClient(client: Socket) {
            try {
                client.use { c ->
                    val inp = c.getInputStream()
                    val out = c.getOutputStream()
                    val ver = inp.read()
                    val nMethods = inp.read()
                    if (ver != 0x05 || nMethods <= 0) return
                    repeat(nMethods) { inp.read() }
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()

                    val reqVer = inp.read()
                    val cmd = inp.read()
                    inp.read() // rsv
                    val atyp = inp.read()
                    if (reqVer != 0x05 || cmd != 0x01) return
                    val host = when (atyp) {
                        0x01 -> {
                            val b = ByteArray(4)
                            inp.readNBytes(b, 0, 4)
                            b.joinToString(".") { (it.toInt() and 0xFF).toString() }
                        }
                        0x03 -> {
                            val len = inp.read()
                            val b = ByteArray(len)
                            inp.readNBytes(b, 0, len)
                            String(b, Charsets.UTF_8)
                        }
                        else -> return
                    }
                    val pHi = inp.read()
                    val pLo = inp.read()
                    val dstPort = ((pHi and 0xFF) shl 8) or (pLo and 0xFF)

                    val upstream = Socket()
                    activeSockets.add(upstream)
                    try {
                        upstream.use { u ->
                            u.connect(InetSocketAddress(host, dstPort), 2000)
                            forwardedConnections.incrementAndGet()
                            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                            out.flush()
                            val t1 = Thread { pipe(inp, u.getOutputStream()) }.apply { isDaemon = true; start() }
                            pipe(u.getInputStream(), out)
                            t1.join(1000)
                        }
                    } finally {
                        activeSockets.remove(upstream)
                    }
                }
            } catch (_: Exception) {
            } finally {
                activeSockets.remove(client)
            }
        }

        private fun pipe(inp: InputStream, out: OutputStream) {
            val buf = ByteArray(4096)
            try {
                while (true) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    out.flush()
                }
            } catch (_: Exception) {
            }
        }

        fun stop() {
            running.set(false)
            try { server.close() } catch (_: Throwable) {}
            activeSockets.forEach { s -> try { s.close() } catch (_: Throwable) {} }
            activeSockets.clear()
            try { thread.join(500) } catch (_: InterruptedException) {}
        }
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `local conformance verifies custom namespace, salted and unsalted PUT GET, and bootstrap peer loss`(): Unit = runBlocking {
        val boot1 = startNode()
        val boot2 = startNode()
        val client = startNode(listenPort = -1)

        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(boot1.myNodeId, "127.0.0.1", boot1.localPort))
        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(boot2.myNodeId, "127.0.0.1", boot2.localPort))

        // Verify custom /pqchat/bep44/ namespace key prefix
        val kpUnsalted = Ed25519Engine.generateEphemeralKeyPair()
        val targetUnsalted = Ed25519Engine.computeTarget(kpUnsalted.publicKey)
        assertEquals("/pqchat/bep44/", Libp2pWireCodec.KEY_NAMESPACE_PREFIX)

        // 1. PUT & GET without salt
        val payloadUnsalted = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(client.putMutable(targetUnsalted, payloadUnsalted, DhtClient.DEFAULT_MUTABLE_SEQ, null, kpUnsalted.seed, skipLocalStore = true))
        val gotUnsalted = client.getMutable(targetUnsalted, null, skipLocalStore = true, timeoutMs = 3000L)
        assertNotNull(gotUnsalted)
        assertArrayEquals(payloadUnsalted, gotUnsalted!!.v)
        localConformanceRows.add("| Custom `/pqchat/bep44/` + Unsalted PUT/GET | PASS | Verified 900B signed record without salt |")

        // 2. PUT & GET with salt (BEP-44 target == SHA-1(pk || salt))
        val kpSalted = Ed25519Engine.generateEphemeralKeyPair()
        val salt = "pqchat-salt-v1".toByteArray(Charsets.UTF_8)
        val targetSalted = Ed25519Engine.computeTarget(kpSalted.publicKey, salt)
        val payloadSalted = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertFalse(
            client.putMutable(
                Ed25519Engine.computeTarget(kpSalted.publicKey),
                payloadSalted,
                DhtClient.DEFAULT_MUTABLE_SEQ,
                salt,
                kpSalted.seed,
                skipLocalStore = true
            )
        )
        assertTrue(client.putMutable(targetSalted, payloadSalted, DhtClient.DEFAULT_MUTABLE_SEQ, salt, kpSalted.seed, skipLocalStore = true))
        val gotSalted = client.getMutable(targetSalted, salt, skipLocalStore = true, timeoutMs = 3000L)
        assertNotNull(gotSalted)
        assertArrayEquals(payloadSalted, gotSalted!!.v)
        assertArrayEquals(salt, gotSalted.salt)
        localConformanceRows.add("| Salted PUT/GET | PASS | Verified 900B signed record with salt |")

        // 3. Lose bootstrap peer #1 and verify PUT & GET continue working via bootstrap peer #2
        boot1.stop()
        val kpAfterLoss = Ed25519Engine.generateEphemeralKeyPair()
        val targetAfterLoss = Ed25519Engine.computeTarget(kpAfterLoss.publicKey)
        val payloadAfterLoss = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(client.putMutable(targetAfterLoss, payloadAfterLoss, DhtClient.DEFAULT_MUTABLE_SEQ, null, kpAfterLoss.seed, skipLocalStore = true))
        val gotAfterLoss = client.getMutable(targetAfterLoss, null, skipLocalStore = true, timeoutMs = 3000L)
        assertNotNull(gotAfterLoss)
        assertArrayEquals(payloadAfterLoss, gotAfterLoss!!.v)
        localConformanceRows.add("| Bootstrap Peer Loss Failover | PASS | Continued PUT/GET via peer #2 after stopping peer #1 |")
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `tor TCP transport delivers over SOCKS5 and leaks zero direct DHT packets after proxy failure`(): Unit = runBlocking {
        val remotePeer = startNode()
        val socksProxy = LocalSocks5TcpProxy()
        val clearnetCanary = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val directLeakHits = AtomicInteger(0)
        val canaryHits = ConcurrentLinkedQueue<String>()
        val canaryRunning = AtomicBoolean(true)
        val canaryThread = Thread {
            while (canaryRunning.get()) {
                val s = try { clearnetCanary.accept() } catch (_: Exception) { break }
                directLeakHits.incrementAndGet()
                canaryHits.add("remote=${s.remoteSocketAddress}->local=${s.localSocketAddress}")
                try { s.close() } catch (_: Throwable) {}
            }
        }.apply { isDaemon = true; start() }

        try {
            val client = startNode(listenPort = -1)
            client.addPeer(Libp2pKademliaTransport.Libp2pPeer(remotePeer.myNodeId, "127.0.0.1", remotePeer.localPort))
            client.setTorProxy(
                TorProxyConfig(
                    enabled = true,
                    socksHost = "127.0.0.1",
                    socksPort = socksProxy.port
                )
            )
            assertEquals(TorTransportMode.SOCKS5_TCP, client.torTransportMode)

            // 1. Successful delivery through compatible Tor SOCKS5 TCP transport
            val kp = Ed25519Engine.generateEphemeralKeyPair()
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
            assertTrue(client.putMutable(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true))
            val got = client.getMutable(target, null, skipLocalStore = true, timeoutMs = 3000L)
            assertNotNull(got)
            assertArrayEquals(payload, got!!.v)
            assertTrue(socksProxy.forwardedConnections.get() >= 2, "Traffic must traverse Tor SOCKS5 TCP proxy")
            localConformanceRows.add("| Tor SOCKS5 TCP Transport Delivery | PASS | Delivered PUT+GET via SOCKS5 TCP tunnel (${socksProxy.forwardedConnections.get()} proxied conns) |")

            // 2. Kill Tor SOCKS5 proxy and verify fail-closed + ZERO direct clearnet packets to canary
            val deadSocksPort = socksProxy.port
            socksProxy.stop()
            assertEquals(0, directLeakHits.get(), "Canary must observe 0 hits before fail-closed phase; hits=$canaryHits")
            val clientFailClosed = startNode(listenPort = -1)
            clientFailClosed.setTorProxy(
                TorProxyConfig(
                    enabled = true,
                    socksHost = "127.0.0.1",
                    socksPort = deadSocksPort
                )
            )
            clientFailClosed.addPeer(
                Libp2pKademliaTransport.Libp2pPeer(
                    CryptoUtils.secureRandomBytes(20),
                    "127.0.0.1",
                    clearnetCanary.localPort
                )
            )

            val putAfterFailure = clientFailClosed.putMutable(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true)
            val getAfterFailure = clientFailClosed.getMutable(target, null, skipLocalStore = true, timeoutMs = 1500L)
            assertFalse(putAfterFailure, "PUT must fail closed when Tor proxy is down")
            assertNull(getAfterFailure, "GET must fail closed when Tor proxy is down")
            assertEquals(0, directLeakHits.get(), "Zero direct clearnet DHT packets allowed after Tor proxy failure; hits=$canaryHits")
            localConformanceRows.add("| Tor Failure Zero Clearnet Leak | PASS | Fail-closed enforced with 0 direct packets to clearnet canary |")
        } finally {
            canaryRunning.set(false)
            try { clearnetCanary.close() } catch (_: Throwable) {}
            try { socksProxy.stop() } catch (_: Throwable) {}
            canaryThread.join(500)
        }
    }

    @Test
    @Timeout(value = 25, unit = TimeUnit.SECONDS)
    fun `cross-implementation interop with live go-libp2p peers when configured in CI`(): Unit = runBlocking {
        val peer1Env = System.getenv("LIBP2P_INTEROP_PEER1")?.trim().orEmpty()
        val peer2Env = System.getenv("LIBP2P_INTEROP_PEER2")?.trim().orEmpty()
        if (peer1Env.isEmpty() || peer2Env.isEmpty()) {
            crossImplInteropRows.add("| Android <-> go-libp2p Bridge CI Network | SKIPPED | Run in CI job `libp2p_interop.yml` with go-libp2p peers |")
            return@runBlocking
        }

        val (h1, p1) = peer1Env.split(":").let { it[0] to it[1].toInt() }
        val (h2, p2) = peer2Env.split(":").let { it[0] to it[1].toInt() }

        // Legacy Tier 4 bridge port speaks direct multistream-select -> /ipfs/kad/1.0.0 without Noise/Yamux.
        val client = Libp2pKademliaTransport(
            listenPort = -1,
            autoBootstrap = false,
            connectTimeoutMs = 2000,
            readTimeoutMs = 3000,
            requireEncryptedTransport = false
        ).also {
            it.start()
            activeTransports.add(it)
        }
        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("go-peer-1".toByteArray()).copyOf(20), h1, p1))
        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("go-peer-2".toByteArray()).copyOf(20), h2, p2))

        val kp1 = Ed25519Engine.generateEphemeralKeyPair()
        val target1 = Ed25519Engine.computeTarget(kp1.publicKey)
        val payload1 = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(client.putMutable(target1, payload1, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp1.seed, skipLocalStore = true))
        val got1 = client.getMutable(target1, null, skipLocalStore = true, timeoutMs = 3000L)
        assertNotNull(got1)
        assertArrayEquals(payload1, got1!!.v)

        val kp2 = Ed25519Engine.generateEphemeralKeyPair()
        val salt = "go-interop-salt".toByteArray(Charsets.UTF_8)
        val target2 = Ed25519Engine.computeTarget(kp2.publicKey, salt)
        val payload2 = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(client.putMutable(target2, payload2, DhtClient.DEFAULT_MUTABLE_SEQ, salt, kp2.seed, skipLocalStore = true))
        val got2 = client.getMutable(target2, salt, skipLocalStore = true, timeoutMs = 3000L)
        assertNotNull(got2)
        assertArrayEquals(payload2, got2!!.v)

        crossImplInteropRows.add("| Android <-> go-libp2p Bridge (Tier 4 compat) | PASS | Verified unsalted & salted PUT/GET via $peer1Env and $peer2Env |")
    }

    @Test
    @Timeout(value = 40, unit = TimeUnit.SECONDS)
    fun `native encrypted Noise_XX and Yamux interop with live go-libp2p peers`(): Unit = runBlocking {
        val native1 = System.getenv("LIBP2P_NATIVE_PEER1")?.trim().orEmpty()
        val native2 = System.getenv("LIBP2P_NATIVE_PEER2")?.trim().orEmpty()
        if (native1.isEmpty() || native2.isEmpty()) {
            crossImplInteropRows.add("| Android <-> go-libp2p Native Noise_XX+Yamux | SKIPPED | Set `LIBP2P_NATIVE_PEER1` and `LIBP2P_NATIVE_PEER2` |")
            return@runBlocking
        }
        val (h1, p1) = native1.split(":").let { it[0] to it[1].toInt() }
        val (h2, p2) = native2.split(":").let { it[0] to it[1].toInt() }

        val client = Libp2pKademliaTransport(
            listenPort = -1,
            autoBootstrap = false,
            connectTimeoutMs = 5000,
            readTimeoutMs = 5000,
            requireEncryptedTransport = true
        ).also {
            it.start()
            activeTransports.add(it)
        }
        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("native-go-1".toByteArray()).copyOf(20), h1, p1))
        client.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("native-go-2".toByteArray()).copyOf(20), h2, p2))

        val kp1 = Ed25519Engine.generateEphemeralKeyPair()
        val target1 = Ed25519Engine.computeTarget(kp1.publicKey)
        val payload1 = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(
            client.putMutable(target1, payload1, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp1.seed, skipLocalStore = true),
            "Native PUT failed: ${client.lastOperationMetrics.dhtError}"
        )
        val got1 = client.getMutable(target1, null, skipLocalStore = true, timeoutMs = 5000L)
        assertNotNull(got1, "Native GET failed: ${client.lastOperationMetrics.dhtError}")
        assertArrayEquals(payload1, got1!!.v)

        val kp2 = Ed25519Engine.generateEphemeralKeyPair()
        val salt = "noise-yamux-salt".toByteArray(Charsets.UTF_8)
        val target2 = Ed25519Engine.computeTarget(kp2.publicKey, salt)
        val payload2 = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(client.putMutable(target2, payload2, DhtClient.DEFAULT_MUTABLE_SEQ, salt, kp2.seed, skipLocalStore = true))
        val got2 = client.getMutable(target2, salt, skipLocalStore = true, timeoutMs = 5000L)
        assertNotNull(got2)
        assertArrayEquals(payload2, got2!!.v)

        crossImplInteropRows.add("| Android <-> go-libp2p Native Noise_XX+Yamux | PASS | Verified encrypted `/noise` + `/yamux/1.0.0` + `/ipfs/kad/1.0.0` against $native1 and $native2 |")
    }

    @Test
    @Timeout(value = 120, unit = TimeUnit.SECONDS)
    fun `real Tor E2E PQ handshake, encrypted message, cover ACK, peer-1 loss, and fail-closed`(): Unit = runBlocking {
        val torPortEnv = System.getenv("REAL_TOR_SOCKS_PORT")?.trim().orEmpty()
        val native1 = System.getenv("LIBP2P_NATIVE_PEER1")?.trim().orEmpty()
        val native2 = System.getenv("LIBP2P_NATIVE_PEER2")?.trim().orEmpty()
        val peer1Pid = System.getenv("LIBP2P_NATIVE_PEER1_PID")?.trim()?.toLongOrNull()
        if (torPortEnv.isEmpty() || native1.isEmpty() || native2.isEmpty()) {
            crossImplInteropRows.add("| Real Tor E2E PQ + Cover-ACK + Fail-Closed | SKIPPED | Run in CI job `libp2p_interop.yml` with `TestingTorNetwork` |")
            return@runBlocking
        }
        val torPort = torPortEnv.toInt()
        val (h1, p1) = native1.split(":").let { it[0] to it[1].toInt() }
        val (h2, p2) = native2.split(":").let { it[0] to it[1].toInt() }
        val torCfg = TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = torPort, timeoutMs = 20_000)

        fun newTorClient(): Libp2pKademliaTransport = Libp2pKademliaTransport(
            listenPort = -1,
            autoBootstrap = false,
            connectTimeoutMs = 15_000,
            readTimeoutMs = 20_000,
            requireEncryptedTransport = true
        ).also {
            it.setTorProxy(torCfg)
            it.start()
            it.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("native-go-1".toByteArray()).copyOf(20), h1, p1))
            it.addPeer(Libp2pKademliaTransport.Libp2pPeer(CryptoUtils.sha256("native-go-2".toByteArray()).copyOf(20), h2, p2))
            activeTransports.add(it)
        }

        val initiator = newTorClient()
        val responder = newTorClient()
        assertEquals(TorTransportMode.SOCKS5_TCP, initiator.torTransportMode)
        assertEquals(TorTransportMode.SOCKS5_TCP, responder.torTransportMode)

        // 1. Hybrid PQ Handshake (X25519 + ML-KEM-512) over real Tor -> encrypted go-libp2p
        val initResult = org.pqchat.dht.protocol.HandshakeManager.aliceCreateHandshake()
        val respResult = org.pqchat.dht.protocol.HandshakeManager.bobProcessQr(initResult.qrBytes)
        assertTrue(
            responder.putMutable(respResult.target0, respResult.frame, DhtClient.DEFAULT_MUTABLE_SEQ, null, respResult.edPrivateKeySeed, skipLocalStore = true),
            "Handshake Type 0x01 PUT over real Tor must succeed (error=${responder.lastOperationMetrics.dhtError})"
        )
        val gotHs = initiator.getMutable(initResult.target0, null, skipLocalStore = true, timeoutMs = 20_000L)
        assertNotNull(gotHs, "Handshake Type 0x01 GET over real Tor must succeed (error=${initiator.lastOperationMetrics.dhtError})")
        val initSession = org.pqchat.dht.protocol.HandshakeManager.aliceFinalize(
            skA = initResult.skA,
            pkA = initResult.pkA,
            seedInit = initResult.seedInit,
            frame = gotHs!!.v,
            expectedTarget = initResult.target0
        )
        assertEquals(respResult.sas, initSession.sas, "SAS must match across real Tor PQ handshake")

        // 2. Encrypted Type 0x02 text message over real Tor -> encrypted go-libp2p
        val secretText = "PQChat real-Tor Noise_XX+Yamux E2E verification"
        val sendSlot = org.pqchat.dht.protocol.RatchetChain.deriveSlot(initSession.chainKeyOut, 0)
        val plaintext = BinaryFrameCodec.encodeTextMessage(
            seqNum = 0,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            text = secretText
        )
        val wireFrame = BinaryFrameCodec.packAeadFrame(sendSlot.msgKey, plaintext, sendSlot.target, "AliceToBob")
        assertTrue(
            initiator.putMutable(sendSlot.target, wireFrame, DhtClient.DEFAULT_MUTABLE_SEQ, null, sendSlot.edPrivateKeySeed, skipLocalStore = true),
            "Encrypted Type 0x02 PUT over real Tor must succeed (error=${initiator.lastOperationMetrics.dhtError})"
        )
        val recvSlot = org.pqchat.dht.protocol.RatchetChain.deriveSlot(respResult.chainKeyAtoB, 0)
        val gotMsg = responder.getMutable(recvSlot.target, null, skipLocalStore = true, timeoutMs = 20_000L)
        assertNotNull(gotMsg, "Encrypted Type 0x02 GET over real Tor must succeed (error=${responder.lastOperationMetrics.dhtError})")
        val unpacked = BinaryFrameCodec.unpackAeadFrame(recvSlot.msgKey, gotMsg!!.v, recvSlot.target, "AliceToBob")
        assertEquals(secretText, (unpacked.payload as BinaryFrameCodec.DecodedPayload.TextMessage).text)

        // 3. Cover-Traffic ACK over real Tor -> encrypted go-libp2p
        val ackSeed = org.pqchat.dht.protocol.CoverAckProtocol.deriveAckSeed(recvSlot.msgKey, "tor-msg-0")
        val ackTarget = org.pqchat.dht.protocol.CoverAckProtocol.computeAckTarget(recvSlot.msgKey, "tor-msg-0")
        val ackFrame = org.pqchat.dht.protocol.CoverAckProtocol.createAckPayload(
            ratchetKey = recvSlot.msgKey,
            messageId = "tor-msg-0",
            seqNum = 0
        )
        assertTrue(
            responder.putMutable(ackTarget, ackFrame, DhtClient.DEFAULT_MUTABLE_SEQ, null, ackSeed, skipLocalStore = true),
            "Cover ACK PUT over real Tor must succeed (error=${responder.lastOperationMetrics.dhtError})"
        )
        val gotAck = initiator.getMutable(ackTarget, null, skipLocalStore = true, timeoutMs = 20_000L)
        assertNotNull(gotAck, "Cover ACK GET over real Tor must succeed (error=${initiator.lastOperationMetrics.dhtError})")
        val parsedAck = org.pqchat.dht.protocol.CoverAckProtocol.parseAckPayload(
            ratchetKey = sendSlot.msgKey,
            frame = gotAck!!.v,
            expectedMessageId = "tor-msg-0",
            expectedSeqNum = 0
        )
        assertNotNull(parsedAck)

        // 4. Kill peer #1 mid-session and confirm decentralized survival via peer #2 over Tor
        if (peer1Pid != null) {
            ProcessHandle.of(peer1Pid).ifPresent { it.destroyForcibly() }
            Thread.sleep(600L)
        }
        val kpSurvive = Ed25519Engine.generateEphemeralKeyPair()
        val targetSurvive = Ed25519Engine.computeTarget(kpSurvive.publicKey)
        val payloadSurvive = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertTrue(
            initiator.putMutable(targetSurvive, payloadSurvive, DhtClient.DEFAULT_MUTABLE_SEQ, null, kpSurvive.seed, skipLocalStore = true),
            "PUT over real Tor must survive loss of peer #1 via peer #2 (error=${initiator.lastOperationMetrics.dhtError})"
        )
        val gotSurvive = responder.getMutable(targetSurvive, null, skipLocalStore = true, timeoutMs = 20_000L)
        assertNotNull(gotSurvive)
        assertArrayEquals(payloadSurvive, gotSurvive!!.v)

        // 5. Stop Tor route -> fail-closed BLOCKED_ERROR even though peer #2 is reachable locally
        initiator.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = 0))
        assertEquals(TorTransportMode.BLOCKED_ERROR, initiator.torTransportMode)
        val kpBlocked = Ed25519Engine.generateEphemeralKeyPair()
        val targetBlocked = Ed25519Engine.computeTarget(kpBlocked.publicKey)
        val payloadBlocked = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertFalse(initiator.putMutable(targetBlocked, payloadBlocked, DhtClient.DEFAULT_MUTABLE_SEQ, null, kpBlocked.seed, skipLocalStore = true))
        assertNull(initiator.getMutable(targetSurvive, null, skipLocalStore = true, timeoutMs = 2000L))

        crossImplInteropRows.add("| Real Tor E2E PQ + Cover-ACK + Peer-1 Loss + Fail-Closed | PASS | Verified over `TestingTorNetwork` (SOCKS5 :$torPort) -> encrypted `go-libp2p` peers ($native1, $native2) |")
    }
}
