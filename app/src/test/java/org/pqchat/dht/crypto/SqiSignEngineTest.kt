package org.pqchat.dht.crypto

import kotlinx.coroutines.runBlocking
import org.junit.AfterClass
import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.krpc.KrpcMessage

class SqiSignEngineTest {
    @Test
    fun `detached signature has exact length and binds the entire message`() {
        val message = "Authenticated direct text".toByteArray()
        val signature = SqiSignEngine.sign(keyPair, message)
        val publicKey = SqiSignEngine.publicKey(keyPair)
        assertEquals(224, signature.size)
        assertEquals(97, publicKey.size)
        assertTrue(SqiSignEngine.verify(publicKey, message, signature))
        assertFalse(SqiSignEngine.verify(publicKey, message + 0.toByte(), signature))
        assertFalse(SqiSignEngine.verify(publicKey, message, signature + 0.toByte()))
        assertFalse(SqiSignEngine.verify(publicKey, message, signature.copyOf(223)))
        assertFalse(SqiSignEngine.verify(publicKey.copyOf(96), message, signature))
    }

    @Test
    fun `maximum signed reply with TTL fits one standard BEP44 record`() {
        val aadKey = ByteArray(32) { it.toByte() }
        val edSeed = ByteArray(32) { (it + 1).toByte() }
        val edPair = Ed25519Engine.generateKeyPairFromSeed(edSeed)
        val target = Ed25519Engine.computeTarget(edPair.publicKey)
        val aad = BinaryFrameCodec.buildAad(target, "AliceToBob")
        val limit = BinaryFrameCodec.maxTextBytes(hasReply = true, hasTtl = true, signed = true)
        assertEquals(508, limit)
        val text = "🙂".repeat(limit / 4)
        val plaintext = signedText(text, aad)
        val frame = BinaryFrameCodec.packAeadFrame(aadKey, plaintext, aad)
        assertEquals(900, frame.size)
        val sequence = 1L
        val sig = Ed25519Engine.sign(edSeed, Bencode.encodeBep44SignData(frame, sequence))
        val put = KrpcMessage.createBep44PutQuery(ByteArray(20), ByteArray(8), frame, edPair.publicKey, sig, sequence)
        val parsed = KrpcMessage.parse(put.toBencoded()) as KrpcMessage.Query
        val value = parsed.arguments.getValue("v") as ByteArray
        assertEquals(904, Bencode.encode(value).size)
        assertTrue(Bencode.encode(value).size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES)
        assertTrue(Ed25519Engine.verify(edPair.publicKey, Bencode.encodeBep44SignData(value, sequence), sig))

        val message = BinaryFrameCodec.unpackAeadFrame(aadKey, value, aad)
        val decoded = message.payload as BinaryFrameCodec.DecodedPayload.TextMessage
        assertEquals(text, decoded.text)
        assertEquals(1_000L, message.timestampUTC)
        assertEquals(60L, decoded.ephemeralTtlSeconds)
        assertEquals(2, decoded.replyToSeqEpoch)
        assertEquals(3, decoded.replyToSeqNum)
        assertArrayEquals(SqiSignEngine.publicKey(keyPair), decoded.sqiSignPublicKey)
        assertThrows(IllegalArgumentException::class.java) { signedText(text + "a", aad) }
    }

    @Test
    fun `signature rejects changed metadata body and slot even with valid AEAD`() {
        val aesKey = ByteArray(32)
        val target = ByteArray(20)
        val aad = BinaryFrameCodec.buildAad(target, "AliceToBob")
        val plaintext = signedText("A message", aad)
        for (index in listOf(2, 4, 12, 16, 23, 40)) {
            val modified = plaintext.copyOf()
            modified[index] = (modified[index].toInt() xor 1).toByte()
            val frame = BinaryFrameCodec.packAeadFrame(aesKey, modified, aad)
            assertThrows(IllegalArgumentException::class.java) { BinaryFrameCodec.unpackAeadFrame(aesKey, frame, aad) }
        }
        val otherAad = BinaryFrameCodec.buildAad(target, "BobToAlice")
        val frame = BinaryFrameCodec.packAeadFrame(aesKey, plaintext, otherAad)
        assertThrows(IllegalArgumentException::class.java) { BinaryFrameCodec.unpackAeadFrame(aesKey, frame, otherAad) }
    }

    @Test
    fun `legacy text still uses the full unsigned budget and has no SQIsign key`() {
        val key = ByteArray(32)
        val aad = ByteArray(30)
        val text = "a".repeat(BinaryFrameCodec.T2_MAX_TEXT_SIZE)
        val plaintext = BinaryFrameCodec.encodeTextMessage(0, 0, 10, text)
        val frame = BinaryFrameCodec.packAeadFrame(key, plaintext, aad)
        val decoded = BinaryFrameCodec.unpackAeadFrame(key, frame, aad).payload as BinaryFrameCodec.DecodedPayload.TextMessage
        assertEquals(text, decoded.text)
        assertNull(decoded.sqiSignPublicKey)
    }

    @Test
    fun `benchmark measures positive keygen sign and verify averages`() = runBlocking {
        val result = SqiSignEngine.runBenchmark(iterations = 2)
        assertEquals(2, result.iterations)
        assertTrue(result.avgKeyGenMs > 0.0)
        assertTrue(result.avgSignMs > 0.0)
        assertTrue(result.avgVerifyMs > 0.0)
        val summary = result.formatSummary()
        assertTrue(summary.contains("Avg KeyGen:"))
        assertTrue(summary.contains("Sign:"))
        assertTrue(summary.contains("Verify:"))
        assertTrue(summary.contains("(2 runs)"))
    }

    @Test
    fun `benchmark rejects non-positive iteration counts`() {
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { SqiSignEngine.runBenchmark(iterations = 0) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { SqiSignEngine.runBenchmark(iterations = -2) }
        }
    }

    @Test
    fun `benchmark summary uses deterministic US number formatting`() {
        val summary = SqiSignBenchmarkResult(5, 1234.4, 3500.6, 45.2).formatSummary()
        assertEquals("Avg KeyGen: 1234 ms, Sign: 3501 ms, Verify: 45.2 ms (5 runs)", summary)
    }

    private fun signedText(text: String, aad: ByteArray) = BinaryFrameCodec.encodeTextMessage(
        seqNum = 4,
        ackNum = 1,
        timestampUTC = 1_000L,
        text = text,
        ephemeralTtlSeconds = 60L,
        replyToSeqEpoch = 2,
        replyToSeqNum = 3,
        signatureKeyPair = keyPair,
        signatureAad = aad
    )

    companion object {
        private val keyPair = SqiSignEngine.generateKeyPair()

        @AfterClass
        @JvmStatic
        fun wipeKeyPair() = keyPair.fill(0)
    }
}
