package org.pqchat.dht.network.transport

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Unit tests for [Libp2pWireCodec]:
 * - Bounded LEB128 varint & length-prefixed framing
 * - `/multistream/1.0.0` negotiation (accept + `"na"` rejection)
 * - Protobuf codecs for `/ipfs/kad/1.0.0`, `/libp2p/circuit/relay/0.2.0/{hop,stop}`, `/libp2p/autonat/1.0.0`
 * - Rigid 900-byte Ed25519 signed BEP-44 record envelope verification
 */
class Libp2pWireCodecTest {
    @Test
    fun `each shard target has an independent XOR neighborhood`() {
        val firstTarget = ByteArray(20)
        val otherTarget = ByteArray(20).also { it[0] = 0x80.toByte() }
        val firstPeer = firstTarget.copyOf().also { it[19] = 1 }
        val otherPeer = otherTarget.copyOf().also { it[19] = 1 }
        assertTrue(Libp2pWireCodec.compareKadDistance(firstTarget, firstPeer, otherPeer) < 0)
        assertTrue(Libp2pWireCodec.compareKadDistance(otherTarget, firstPeer, otherPeer) > 0)
        assertArrayEquals(otherTarget, Libp2pWireCodec.extractTargetFromKadKey(Libp2pWireCodec.buildKadKey(otherTarget)))
    }

    @Test
    fun `varint round-trip and malformed bounds enforcement`() {
        val values = listOf(0, 1, 127, 128, 16384, Libp2pWireCodec.MAX_MESSAGE_BYTES)
        for (v in values) {
            val out = ByteArrayOutputStream()
            Libp2pWireCodec.writeVarint(out, v)
            val decoded = Libp2pWireCodec.readVarint(ByteArrayInputStream(out.toByteArray()))
            assertEquals(v, decoded)
        }

        // Reject >5-byte varint
        val malformedVarint = byteArrayOf(0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x01)
        assertThrows(IOException::class.java) {
            Libp2pWireCodec.readVarint(ByteArrayInputStream(malformedVarint))
        }

        // Reject oversized frame length (> MAX_MESSAGE_BYTES)
        val oversizedHeader = ByteArrayOutputStream()
        Libp2pWireCodec.writeVarint(oversizedHeader, Libp2pWireCodec.MAX_MESSAGE_BYTES + 1)
        assertThrows(IOException::class.java) {
            Libp2pWireCodec.readLengthPrefixedBytes(ByteArrayInputStream(oversizedHeader.toByteArray()))
        }

        // Reject encoding payload > MAX_MESSAGE_BYTES
        assertThrows(IOException::class.java) {
            Libp2pWireCodec.writeLengthPrefixedBytes(
                ByteArrayOutputStream(),
                ByteArray(Libp2pWireCodec.MAX_MESSAGE_BYTES + 1)
            )
        }
    }

    @Test
    fun `multistream-select 1_0_0 accepts supported protocol and sends na for unknown`() {
        // Clean directional pipe pairs: clientToServer & serverToClient
        val clientToServerIn = PipedInputStream(4096)
        val clientToServerOut = PipedOutputStream(clientToServerIn)
        val serverToClientIn = PipedInputStream(4096)
        val serverToClientOut = PipedOutputStream(serverToClientIn)

        val pool = Executors.newSingleThreadExecutor()
        try {
            val serverTask = pool.submit<String?> {
                Libp2pWireCodec.negotiateServer(
                    input = clientToServerIn,
                    output = serverToClientOut,
                    supportedProtocols = setOf(Libp2pWireCodec.PROTOCOL_KAD, Libp2pWireCodec.PROTOCOL_AUTONAT)
                )
            }
            val ok = Libp2pWireCodec.negotiateClient(
                input = serverToClientIn,
                output = clientToServerOut,
                protocolId = Libp2pWireCodec.PROTOCOL_KAD
            )
            assertTrue(ok)
            assertEquals(Libp2pWireCodec.PROTOCOL_KAD, serverTask.get(5, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }

        // Unsupported protocol returns false on client and null on server after "na"
        val cIn2 = PipedInputStream(4096)
        val cOut2 = PipedOutputStream(cIn2)
        val sIn2 = PipedInputStream(4096)
        val sOut2 = PipedOutputStream(sIn2)
        val pool2 = Executors.newSingleThreadExecutor()
        try {
            val serverTask2 = pool2.submit<String?> {
                Libp2pWireCodec.negotiateServer(
                    input = cIn2,
                    output = sOut2,
                    supportedProtocols = setOf(Libp2pWireCodec.PROTOCOL_KAD)
                )
            }
            val rejected = Libp2pWireCodec.negotiateClient(
                input = sIn2,
                output = cOut2,
                protocolId = "/unsupported/proto/9.9.9"
            )
            cOut2.close()
            assertFalse(rejected)
            assertNull(serverTask2.get(5, TimeUnit.SECONDS))
        } finally {
            pool2.shutdownNow()
        }
    }

    @Test
    fun `kad relay and autonat protobuf round-trips preserve all fields`() {
        val peerId = ByteArray(20) { (it + 1).toByte() }
        val key = Libp2pWireCodec.buildKadKey(ByteArray(20) { 0x42 })
        val value = ByteArray(900) { (it and 0xFF).toByte() }
        val rpc = Libp2pWireCodec.KadRpcMessage(
            type = Libp2pWireCodec.KAD_FIND_NODE,
            key = key,
            record = Libp2pWireCodec.KadRecord(key = key, value = value, timeReceived = "2026-11-28T18:00:00Z"),
            closerPeers = listOf(
                Libp2pWireCodec.KadPeerInfo(
                    peerId = peerId,
                    host = "198.51.100.7",
                    port = 4001,
                    relayHost = "203.0.113.9",
                    relayPort = 4002
                )
            )
        )
        val decodedRpc = Libp2pWireCodec.decodeKadRpc(Libp2pWireCodec.encodeKadRpc(rpc))
        assertEquals(Libp2pWireCodec.KAD_FIND_NODE, decodedRpc.type)
        assertArrayEquals(key, decodedRpc.key)
        val rec = decodedRpc.record
        assertNotNull(rec)
        assertArrayEquals(value, rec!!.value)
        assertEquals("2026-11-28T18:00:00Z", rec.timeReceived)
        assertEquals(1, decodedRpc.closerPeers.size)
        assertEquals("198.51.100.7", decodedRpc.closerPeers[0].host)
        assertEquals(4001, decodedRpc.closerPeers[0].port)
        assertEquals("203.0.113.9", decodedRpc.closerPeers[0].relayHost)
        assertEquals(4002, decodedRpc.closerPeers[0].relayPort)

        val hop = Libp2pWireCodec.RelayHopMessage(
            type = Libp2pWireCodec.RELAY_HOP_RESERVE,
            peerId = peerId,
            stopHost = "127.0.0.1",
            stopPort = 41234,
            status = Libp2pWireCodec.RELAY_STATUS_OK
        )
        val decodedHop = Libp2pWireCodec.decodeRelayHopMessage(Libp2pWireCodec.encodeRelayHopMessage(hop))
        assertEquals(hop.type, decodedHop.type)
        assertArrayEquals(hop.peerId, decodedHop.peerId)
        assertEquals(hop.stopHost, decodedHop.stopHost)
        assertEquals(hop.stopPort, decodedHop.stopPort)
        assertEquals(hop.status, decodedHop.status)

        val stop = Libp2pWireCodec.RelayStopMessage(
            type = Libp2pWireCodec.RELAY_STOP_CONNECT,
            peerId = peerId,
            status = Libp2pWireCodec.RELAY_STATUS_OK
        )
        val decodedStop = Libp2pWireCodec.decodeRelayStopMessage(Libp2pWireCodec.encodeRelayStopMessage(stop))
        assertEquals(stop.type, decodedStop.type)
        assertArrayEquals(stop.peerId, decodedStop.peerId)
        assertEquals(stop.status, decodedStop.status)

        val autoNat = Libp2pWireCodec.AutoNatMessage(
            type = Libp2pWireCodec.AUTONAT_DIAL_RESPONSE,
            dialHost = "198.51.100.4",
            dialPort = 4001,
            status = Libp2pWireCodec.AUTONAT_E_DIAL_ERROR,
            observedAddr = "198.51.100.4:4001"
        )
        val decodedAutoNat = Libp2pWireCodec.decodeAutoNatMessage(Libp2pWireCodec.encodeAutoNatMessage(autoNat))
        assertEquals(autoNat, decodedAutoNat)
    }

    @Test
    fun `signed 900B record envelope verifies authentic records and rejects tampering`() {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val unsaltedTarget = Ed25519Engine.computeTarget(kp.publicKey)
        val frame = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        val salt = "pqchat-salt".toByteArray(StandardCharsets.UTF_8)
        val saltedTarget = Ed25519Engine.computeTarget(kp.publicKey, salt)
        val seq = 3L
        val signData = Bencode.encodeBep44SignData(frame, seq, salt)
        val sig = Ed25519Engine.sign(kp.seed, signData)

        // Valid encode & decode with salt bound to Target == SHA-1(pk || salt)
        val encoded = Libp2pWireCodec.encodeSignedRecordValue(frame, seq, kp.publicKey, sig, salt)
        val verified = Libp2pWireCodec.decodeAndVerifySignedRecordValue(saltedTarget, encoded)
        assertNotNull(verified)
        assertArrayEquals(frame, verified!!.v)
        assertEquals(seq, verified.seq)
        assertArrayEquals(salt, verified.salt)

        // Regression: salted record must be REJECTED when checked against unsalted SHA-1(pk)
        assertNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(unsaltedTarget, encoded))

        // Valid encode & decode without salt
        val sigNoSalt = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(frame, 1L, null))
        val encodedNoSalt = Libp2pWireCodec.encodeSignedRecordValue(frame, 1L, kp.publicKey, sigNoSalt, null)
        assertNotNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(unsaltedTarget, encodedNoSalt))
        assertNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(saltedTarget, encodedNoSalt))

        // Reject non-900B frames on encode
        assertThrows(IllegalArgumentException::class.java) {
            Libp2pWireCodec.encodeSignedRecordValue(ByteArray(899), seq, kp.publicKey, sig, salt)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Libp2pWireCodec.encodeSignedRecordValue(ByteArray(901), seq, kp.publicKey, sig, salt)
        }

        // Tamper 1 payload byte -> verification must fail
        val tamperedPayload = encoded.copyOf()
        tamperedPayload[tamperedPayload.size - 10] = (tamperedPayload[tamperedPayload.size - 10].toInt() xor 0xFF).toByte()
        assertNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(saltedTarget, tamperedPayload))

        // Wrong target -> SHA-1(pk [+ salt]) mismatch must fail
        val wrongTarget = CryptoUtils.sha1("wrong".toByteArray())
        assertNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(wrongTarget, encoded))

        // Forged signature -> Ed25519 check must fail
        val forgedSig = sig.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        val encodedForged = Libp2pWireCodec.encodeSignedRecordValue(frame, seq, kp.publicKey, forgedSig, salt)
        assertNull(Libp2pWireCodec.decodeAndVerifySignedRecordValue(saltedTarget, encodedForged))

        // Key namespace parsing
        val kadKey = Libp2pWireCodec.buildKadKey(saltedTarget)
        assertArrayEquals(saltedTarget, Libp2pWireCodec.extractTargetFromKadKey(kadKey))
        assertNull(Libp2pWireCodec.extractTargetFromKadKey("/other/namespace/00".toByteArray()))
    }

    @Test
    fun `signed unchunked direct media envelope verifies valid media and rejects tampering or oversize`() {
        val kp = Ed25519Engine.generateEphemeralKeyPair()
        val target = Ed25519Engine.computeTarget(kp.publicKey)
        val media = CryptoUtils.secureRandomBytes(8_192)
        val seq = 1L
        val sig = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(media, seq, null))

        val encoded = Libp2pWireCodec.encodeSignedMediaRecordValue(media, seq, kp.publicKey, sig, null)
        val decoded = Libp2pWireCodec.decodeAndVerifySignedMediaRecordValue(target, encoded)
        assertNotNull(decoded)
        assertArrayEquals(media, decoded!!.v)
        assertEquals(seq, decoded.seq)

        // Salted PQM1 media record must verify against SHA-1(pk || salt) and reject unsalted SHA-1(pk)
        val salt = "media-salt".toByteArray(StandardCharsets.UTF_8)
        val saltedTarget = Ed25519Engine.computeTarget(kp.publicKey, salt)
        val saltedSig = Ed25519Engine.sign(kp.seed, Bencode.encodeBep44SignData(media, seq, salt))
        val encodedSalted = Libp2pWireCodec.encodeSignedMediaRecordValue(media, seq, kp.publicKey, saltedSig, salt)
        assertNotNull(Libp2pWireCodec.decodeAndVerifySignedMediaRecordValue(saltedTarget, encodedSalted))
        assertNull(Libp2pWireCodec.decodeAndVerifySignedMediaRecordValue(target, encodedSalted))

        // Tamper 1 media byte -> Ed25519 signature check must fail
        val tampered = encoded.copyOf()
        tampered[tampered.size - 15] = (tampered[tampered.size - 15].toInt() xor 0xFF).toByte()
        assertNull(Libp2pWireCodec.decodeAndVerifySignedMediaRecordValue(target, tampered))

        // Oversize > MAX_DIRECT_MEDIA_BYTES rejected
        assertThrows(IllegalArgumentException::class.java) {
            Libp2pWireCodec.encodeSignedMediaRecordValue(
                ByteArray(Libp2pWireCodec.MAX_DIRECT_MEDIA_BYTES + 1),
                seq,
                kp.publicKey,
                sig,
                null
            )
        }
    }
}
