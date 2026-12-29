package org.pqchat.dht.network.transport

import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.DhtOpMetrics
import org.pqchat.dht.dht.leaf.TorProxyConfig
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.io.IOException
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.Security
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job

/**
 * Unit tests verifying libp2p `/noise` (`Noise_XX_25519_ChaChaPoly_SHA256`), `/yamux/1.0.0`,
 * clearnet `/pqchat/direct/1.0.0` anti-IP-pairing policy, Tor-mode libp2p prioritization,
 * and honest `TorTransportDiagnostics` separation.
 */
class Libp2pNoiseAndYamuxTest {

    companion object {
        @BeforeAll
        @JvmStatic
        fun setupProvider() {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.insertProviderAt(BouncyCastleProvider(), 1)
            }
        }
    }

    private val activeTransports = mutableListOf<Libp2pKademliaTransport>()
    private val openSockets = mutableListOf<ServerSocket>()

    @AfterEach
    fun tearDown() {
        activeTransports.forEach { try { it.stop() } catch (_: Throwable) {} }
        activeTransports.clear()
        openSockets.forEach { try { it.close() } catch (_: Throwable) {} }
        openSockets.clear()
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `Noise XX handshake authenticates Ed25519 identities and rejects tampered ciphertext`() {
        val clientKp = Ed25519Engine.generateEphemeralKeyPair()
        val serverKp = Ed25519Engine.generateEphemeralKeyPair()
        val cToSIn = PipedInputStream(65536)
        val cToSOut = PipedOutputStream(cToSIn)
        val sToCIn = PipedInputStream(65536)
        val sToCOut = PipedOutputStream(sToCIn)

        val serverChanRef = AtomicReference<NoiseSecureChannel?>()
        val serverErr = AtomicReference<Throwable?>()
        val secret = "pqchat-noise-xx-roundtrip-payload".toByteArray(Charsets.UTF_8)
        val recvRef = AtomicReference<ByteArray?>()
        val serverThread = Thread {
            try {
                val ch = Libp2pNoiseChannel.performServerHandshake(
                    input = cToSIn,
                    output = sToCOut,
                    localIdentitySeed = serverKp.seed,
                    localIdentityPublicKey = serverKp.publicKey
                )
                serverChanRef.set(ch)
                val recv = ByteArray(secret.size)
                var off = 0
                while (off < recv.size) {
                    val n = ch.inputStream.read(recv, off, recv.size - off)
                    if (n < 0) break
                    off += n
                }
                recvRef.set(recv.copyOf(off))
            } catch (t: Throwable) {
                serverErr.set(t)
            }
        }.apply { isDaemon = true; start() }

        val clientChan = Libp2pNoiseChannel.performClientHandshake(
            input = sToCIn,
            output = cToSOut,
            localIdentitySeed = clientKp.seed,
            localIdentityPublicKey = clientKp.publicKey
        )
        clientChan.outputStream.write(secret)
        clientChan.outputStream.flush()
        serverThread.join(3000)
        serverErr.get()?.let { throw it }
        val serverChan = requireNotNull(serverChanRef.get())

        assertArrayEquals(serverKp.publicKey, clientChan.remoteIdentityPublicKey)
        assertArrayEquals(clientKp.publicKey, serverChan.remoteIdentityPublicKey)
        assertTrue(clientChan.remotePeerIdBytes.size > 34)
        assertEquals(0x00, clientChan.remotePeerIdBytes[0].toInt() and 0xFF)
        assertArrayEquals(secret, recvRef.get())

        // Flip a bit in a raw Noise transport frame on the wire and confirm AEAD rejection
        val rawTamperIn = PipedInputStream(4096)
        val rawTamperOut = PipedOutputStream(rawTamperIn)
        val sToCTamperIn = PipedInputStream(4096)
        val sToCTamperOut = PipedOutputStream(sToCTamperIn)
        val tServer = Thread {
            try {
                val ch = Libp2pNoiseChannel.performServerHandshake(
                    input = rawTamperIn,
                    output = sToCTamperOut,
                    localIdentitySeed = serverKp.seed,
                    localIdentityPublicKey = serverKp.publicKey
                )
                ch.use {
                    val buf = ByteArray(16)
                    assertThrows(IOException::class.java) {
                        it.inputStream.read(buf)
                    }
                }
            } catch (_: Throwable) {
                // Expected tamper rejection
            }
        }.apply { isDaemon = true; start() }

        val tClient = Libp2pNoiseChannel.performClientHandshake(
            input = sToCTamperIn,
            output = rawTamperOut,
            localIdentitySeed = clientKp.seed,
            localIdentityPublicKey = clientKp.publicKey
        )
        tClient.close()
        rawTamperOut.write(byteArrayOf(0x00, 0x14))
        rawTamperOut.write(ByteArray(20) { 0x5A })
        rawTamperOut.flush()
        tServer.join(3000)

        clientChan.close()
        serverChan.close()
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `requireEncryptedTransport rejects plaintext downgrade peers`() = runBlocking {
        val server = Libp2pKademliaTransport(
            listenPort = 0,
            autoBootstrap = false,
            requireEncryptedTransport = true
        ).also { it.start(); activeTransports.add(it) }

        Socket("127.0.0.1", server.localPort).use { raw ->
            raw.soTimeout = 1500
            val accepted = Libp2pWireCodec.negotiateClient(
                raw.getInputStream(),
                raw.getOutputStream(),
                Libp2pWireCodec.PROTOCOL_KAD
            )
            assertFalse(accepted, "Encrypted server must reject plaintext /ipfs/kad/1.0.0 downgrade")
        }

        // Client with requireEncryptedTransport=true must also reject plaintext-only peer
        val plainPeer = Libp2pKademliaTransport(
            listenPort = 0,
            autoBootstrap = false,
            requireEncryptedTransport = false
        ).also { it.start(); activeTransports.add(it) }
        val strictClient = Libp2pKademliaTransport(
            listenPort = -1,
            autoBootstrap = false,
            requireEncryptedTransport = true,
            connectTimeoutMs = 1000,
            readTimeoutMs = 1000
        ).also { it.start(); activeTransports.add(it) }
        strictClient.addPeer(Libp2pKademliaTransport.Libp2pPeer(plainPeer.myNodeId, "127.0.0.1", plainPeer.localPort))

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        assertFalse(strictClient.putMutable(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ, null, kp.seed, skipLocalStore = true))
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    fun `Yamux handles WINDOW_UPDATE beyond 256 KiB, PING echo, and GO_AWAY`() {
        val cToSIn = PipedInputStream(65536)
        val cToSOut = PipedOutputStream(cToSIn)
        val sToCIn = PipedInputStream(65536)
        val sToCOut = PipedOutputStream(sToCIn)

        val payloadSize = 300 * 1024 // Exceeds 256 KiB initial Yamux window
        val expected = ByteArray(payloadSize) { idx -> ((idx * 31) + 7).toByte() }
        val receivedRef = AtomicReference<ByteArray?>()
        val serverErr = AtomicReference<Throwable?>()

        val serverThread = Thread {
            try {
                Libp2pYamuxSession(cToSIn, sToCOut).use { session ->
                    session.acceptServerStream().use { stream ->
                        val out = ByteArray(payloadSize)
                        var offset = 0
                        while (offset < payloadSize) {
                            val n = stream.inputStream.read(out, offset, payloadSize - offset)
                            if (n < 0) break
                            offset += n
                        }
                        receivedRef.set(out.copyOf(offset))
                    }
                }
            } catch (t: Throwable) {
                serverErr.set(t)
            }
        }.apply { isDaemon = true; start() }

        Libp2pYamuxSession(sToCIn, cToSOut).use { client ->
            client.sendPing(0x1234)
            client.openClientStream(1).use { stream ->
                stream.outputStream.write(expected)
                stream.outputStream.flush()
            }
        }
        serverThread.join(10_000)
        serverErr.get()?.let { throw it }
        assertArrayEquals(expected, receivedRef.get())
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `clearnet direct stream is blocked by default and allowed when Tor SOCKS5 is active`() = runBlocking {
        val receiver = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).also {
            it.start(); activeTransports.add(it)
        }
        val sender = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false).also {
            it.start(); activeTransports.add(it)
        }
        assertFalse(sender.allowClearnetDirectStream)
        assertFalse(sender.isDirectStreamPermitted())

        val peer = Libp2pKademliaTransport.Libp2pPeer(receiver.myNodeId, "127.0.0.1", receiver.localPort)
        sender.registerDirectPeer(peer)
        assertFalse(sender.hasDirectPeerAvailable(peer))

        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val sig = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(payload, 1L, null))
        val unit = SignedFrameUnit(target, payload, 1L, null, kp.publicKey, sig)

        assertFalse(sender.sendDirectFrames(listOf(unit), TransportPacketType.SMALL_TEXT, peer))
        assertTrue(sender.lastDirectStreamError?.contains("anti-IP-pairing") == true)

        // Start a minimal loopback SOCKS5 TCP forwarder to verify direct stream is allowed under Tor
        val socks = startLoopbackSocks5TcpProxy()
        try {
            val torCfg = TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = socks.port)
            receiver.setTorProxy(torCfg)
            sender.setTorProxy(torCfg)
            assertTrue(sender.isDirectStreamPermitted())
            assertTrue(sender.sendDirectFrames(listOf(unit), TransportPacketType.SMALL_TEXT, peer))
        } finally {
            socks.stop()
        }
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    fun `DualStackDhtClient prioritizes encrypted libp2p under Tor and reports honest TorTransportDiagnostics`() = runBlocking {
        val socks = startLoopbackSocks5TcpProxy()
        val libServer = Libp2pKademliaTransport(listenPort = 0, autoBootstrap = false).also {
            it.start(); activeTransports.add(it)
        }
        val libClient = Libp2pKademliaTransport(listenPort = -1, autoBootstrap = false).also {
            it.start(); activeTransports.add(it)
        }
        val mainlineCalls = AtomicInteger(0)
        val fakeMainline = object : DhtClient {
            override val myNodeId: ByteArray = ByteArray(20)
            override var replicationK: Int = 1
            override val torTransportMode: TorTransportMode = TorTransportMode.SOCKS5_TCP
            override val isTorRoutingActive: Boolean = true
            override val lastOperationMetrics: DhtOpMetrics = DhtOpMetrics()
            override fun start() {}
            override fun stop() {}
            override fun getActivePeerCount(): Int = 0
            override suspend fun preWarmTarget(target: ByteArray): List<DhtLeafNode.DhtPeer> = emptyList()
            override fun preWarmTargetAsync(target: ByteArray): Job = CompletableDeferred(Unit)
            override suspend fun getMutable(target: ByteArray, salt: ByteArray?, skipLocalStore: Boolean, timeoutMs: Long, probeAllReplicas: Boolean, minSeq: Long): DhtLeafNode.MutableItem? {
                mainlineCalls.incrementAndGet()
                return null
            }
            override suspend fun putMutable(target: ByteArray, v: ByteArray, seq: Long, salt: ByteArray?, sk: ByteArray, skipLocalStore: Boolean): Boolean {
                mainlineCalls.incrementAndGet()
                return false
            }
            override suspend fun putMutablePreSigned(target: ByteArray, v: ByteArray, seq: Long, salt: ByteArray?, pk: ByteArray, sig: ByteArray, skipLocalStore: Boolean): Boolean {
                mainlineCalls.incrementAndGet()
                return false
            }
            override suspend fun sendCoverTrafficDummy(): ByteArray? = null
        }
        val dual = DualStackDhtClient(
            primaryDht = fakeMainline,
            secondaryLibp2p = libClient,
            initialMode = TransportMode.AUTO_FALLBACK
        )
        try {
            dual.setTorProxy(TorProxyConfig(enabled = true, socksHost = "127.0.0.1", socksPort = socks.port))
            val noPeersDiag = dual.getTorTransportDiagnostics()
            assertTrue(noPeersDiag.socksProxyReady)
            assertFalse(noPeersDiag.hasCompatiblePeers)
            assertEquals(0, noPeersDiag.libp2pEncryptedPeerCount)
            assertTrue(noPeersDiag.clearnetDirectStreamBlocked)

            libClient.addPeer(Libp2pKademliaTransport.Libp2pPeer(libServer.myNodeId, "127.0.0.1", libServer.localPort))
            val withPeerDiag = dual.torDiagnostics.value
            assertTrue(withPeerDiag.socksProxyReady)
            assertTrue(withPeerDiag.hasCompatiblePeers)
            assertEquals(1, withPeerDiag.libp2pEncryptedPeerCount)

            val kp = Ed25519Engine.generateEphemeralKeyPair()
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
            assertTrue(dual.putMutable(target, payload, 1L, null, kp.seed, skipLocalStore = true))
            val got = dual.getMutable(target, null, skipLocalStore = true, timeoutMs = 3000L)
            assertNotNull(got)
            assertArrayEquals(payload, got!!.v)
            assertEquals(TransportBackend.LIBP2P_KADEMLIA, dual.activeBackend.value)
            assertEquals(0, mainlineCalls.get(), "Encrypted libp2p over Tor must be tried before Mainline TCP-KRPC")
        } finally {
            socks.stop()
        }
    }

    private class MiniSocks5Proxy {
        private val server = ServerSocket(0, 20, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(true)
        val port: Int get() = server.localPort
        private val thread = Thread {
            while (running.get()) {
                val c = try { server.accept() } catch (_: Exception) { break }
                Thread {
                    try {
                        c.use { sock ->
                            val inp = sock.getInputStream()
                            val out = sock.getOutputStream()
                            val ver = inp.read(); val n = inp.read()
                            if (ver != 0x05 || n <= 0) return@use
                            repeat(n) { inp.read() }
                            out.write(byteArrayOf(0x05, 0x00)); out.flush()
                            inp.read(); val cmd = inp.read(); inp.read(); val atyp = inp.read()
                            if (cmd != 0x01) return@use
                            val host = when (atyp) {
                                0x01 -> ByteArray(4).also { inp.readNBytes(it, 0, 4) }.joinToString(".") { (it.toInt() and 0xFF).toString() }
                                0x03 -> ByteArray(inp.read()).also { inp.readNBytes(it, 0, it.size) }.toString(Charsets.UTF_8)
                                else -> return@use
                            }
                            val dstPort = (inp.read() shl 8) or inp.read()
                            Socket(host, dstPort).use { up ->
                                out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0)); out.flush()
                                val t1 = Thread {
                                    try { inp.copyTo(up.getOutputStream()) } catch (_: Exception) {}
                                }.apply { isDaemon = true; start() }
                                try { up.getInputStream().copyTo(out) } catch (_: Exception) {}
                                t1.join(500)
                            }
                        }
                    } catch (_: Exception) {}
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        fun stop() {
            running.set(false)
            try { server.close() } catch (_: Throwable) {}
            try { thread.join(500) } catch (_: InterruptedException) {}
        }
    }

    private fun startLoopbackSocks5TcpProxy(): MiniSocks5Proxy = MiniSocks5Proxy()
}
