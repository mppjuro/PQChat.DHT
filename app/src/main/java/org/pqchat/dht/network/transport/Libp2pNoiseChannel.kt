package org.pqchat.dht.network.transport

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.pqchat.dht.crypto.Ed25519Engine

/**
 * Encrypted, mutually authenticated byte stream established via libp2p's
 * `/noise` (`Noise_XX_25519_ChaChaPoly_SHA256`) handshake.
 */
class NoiseSecureChannel internal constructor(
    rawInput: InputStream,
    rawOutput: OutputStream,
    private val readCipher: Libp2pNoiseChannel.CipherState,
    private val writeCipher: Libp2pNoiseChannel.CipherState,
    /** Verified 32-byte remote Ed25519 identity public key. */
    val remoteIdentityPublicKey: ByteArray,
    /** Canonical libp2p identity-multihash Peer ID bytes for [remoteIdentityPublicKey]. */
    val remotePeerIdBytes: ByteArray
) : Closeable {
    private val rawIn = DataInputStream(rawInput)
    private val rawOut = DataOutputStream(rawOutput)
    private val readLock = Any()
    private val writeLock = Any()
    private var readBuf: ByteArray? = null
    private var readOffset: Int = 0

    @Volatile private var closed = false

    /** Decrypting [InputStream] reading 2-byte big-endian framed Noise transport messages. */
    val inputStream: InputStream = object : InputStream() {
        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n < 0) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (off < 0 || len < 0 || off + len > b.size) {
                throw IndexOutOfBoundsException("Invalid read slice off=$off len=$len size=${b.size}")
            }
            synchronized(readLock) {
                while (true) {
                    val cur = readBuf
                    if (cur != null && readOffset < cur.size) {
                        val copyLen = minOf(len, cur.size - readOffset)
                        System.arraycopy(cur, readOffset, b, off, copyLen)
                        readOffset += copyLen
                        if (readOffset >= cur.size) {
                            cur.fill(0)
                            readBuf = null
                            readOffset = 0
                        }
                        return copyLen
                    }
                    if (closed) return -1
                    val frameLen = try {
                        rawIn.readUnsignedShort()
                    } catch (_: EOFException) {
                        return -1
                    }
                    if (frameLen < Libp2pNoiseChannel.TAG_SIZE) {
                        throw IOException("Truncated Noise transport frame: $frameLen bytes")
                    }
                    val ciphertext = ByteArray(frameLen)
                    try {
                        rawIn.readFully(ciphertext)
                    } catch (_: EOFException) {
                        ciphertext.fill(0)
                        return -1
                    }
                    val plaintext = try {
                        readCipher.decryptWithAd(Libp2pNoiseChannel.EMPTY_BYTES, ciphertext)
                    } finally {
                        ciphertext.fill(0)
                    }
                    if (plaintext.isNotEmpty()) {
                        readBuf = plaintext
                        readOffset = 0
                    }
                }
            }
        }

        override fun close() {
            this@NoiseSecureChannel.close()
        }
    }

    /** Encrypting [OutputStream] writing 2-byte big-endian framed Noise transport messages. */
    val outputStream: OutputStream = object : OutputStream() {
        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len == 0) return
            if (off < 0 || len < 0 || off + len > b.size) {
                throw IndexOutOfBoundsException("Invalid write slice off=$off len=$len size=${b.size}")
            }
            synchronized(writeLock) {
                if (closed) throw IOException("Noise channel is closed")
                var cursor = off
                var remaining = len
                while (remaining > 0) {
                    val chunkLen = minOf(remaining, Libp2pNoiseChannel.MAX_TRANSPORT_PLAINTEXT_BYTES)
                    val chunk = b.copyOfRange(cursor, cursor + chunkLen)
                    val ciphertext = try {
                        writeCipher.encryptWithAd(Libp2pNoiseChannel.EMPTY_BYTES, chunk)
                    } finally {
                        chunk.fill(0)
                    }
                    val wire = ByteArray(2 + ciphertext.size)
                    wire[0] = ((ciphertext.size ushr 8) and 0xFF).toByte()
                    wire[1] = (ciphertext.size and 0xFF).toByte()
                    System.arraycopy(ciphertext, 0, wire, 2, ciphertext.size)
                    try {
                        rawOut.write(wire)
                    } finally {
                        ciphertext.fill(0)
                        wire.fill(0)
                    }
                    cursor += chunkLen
                    remaining -= chunkLen
                }
                rawOut.flush()
            }
        }

        override fun flush() {
            synchronized(writeLock) {
                rawOut.flush()
            }
        }

        override fun close() {
            this@NoiseSecureChannel.close()
        }
    }

    /** Marks this channel closed and securely zeroes both cipher keys and any buffered plaintext. */
    override fun close() {
        if (!closed) {
            closed = true
            synchronized(readLock) {
                readBuf?.fill(0)
                readBuf = null
                readOffset = 0
                readCipher.wipe()
            }
            synchronized(writeLock) {
                writeCipher.wipe()
            }
        }
    }
}

/**
 * Implementation of the official libp2p `/noise` (`Noise_XX_25519_ChaChaPoly_SHA256`)
 * handshake and AEAD transport framing using Bouncy Castle primitives.
 */
object Libp2pNoiseChannel {
    private const val PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256"
    private const val KEY_SIZE = 32
    private const val NONCE_SIZE = 12
    internal const val TAG_SIZE = 16
    private const val MAX_NOISE_MESSAGE_BYTES = 65_535
    internal const val MAX_TRANSPORT_PLAINTEXT_BYTES = MAX_NOISE_MESSAGE_BYTES - TAG_SIZE
    private const val MAX_HANDSHAKE_MESSAGE_BYTES = 16_384
    private const val KEY_TYPE_ED25519 = 1
    private val STATIC_KEY_SIG_PREFIX = "noise-libp2p-static-key:".toByteArray(StandardCharsets.UTF_8)
    internal val EMPTY_BYTES = ByteArray(0)

    /** Mutable ChaCha20-Poly1305 cipher state tracking a 32-byte key and monotonic nonce counter. */
    internal class CipherState {
        private var key: ByteArray? = null
        private var nonceCounter: Long = 0L

        /** Returns `true` if a symmetric key has been installed in this cipher state. */
        fun hasKey(): Boolean = key != null

        /** Installs a fresh 32-byte symmetric key, wiping any previous key and resetting the nonce to 0. */
        fun initializeKey(newKey: ByteArray) {
            require(newKey.size == KEY_SIZE) { "Noise key must be $KEY_SIZE bytes" }
            key?.fill(0)
            key = newKey.copyOf()
            nonceCounter = 0L
        }

        /** Encrypts [plaintext] with associated data [ad] and advances the nonce, or copies raw bytes if unkeyed. */
        fun encryptWithAd(ad: ByteArray, plaintext: ByteArray): ByteArray {
            val k = key ?: return plaintext.copyOf()
            if (nonceCounter < 0L || nonceCounter == Long.MAX_VALUE) {
                throw IOException("Noise nonce space exhausted")
            }
            val nonce = encodeNonce(nonceCounter)
            val cipher = ChaCha20Poly1305()
            return try {
                cipher.init(true, AEADParameters(KeyParameter(k), TAG_SIZE * 8, nonce, ad))
                val out = ByteArray(cipher.getOutputSize(plaintext.size))
                val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
                val finalLen = len + cipher.doFinal(out, len)
                nonceCounter++
                if (finalLen == out.size) out else out.copyOf(finalLen)
            } finally {
                nonce.fill(0)
            }
        }

        /** Decrypts and verifies [ciphertext] with associated data [ad] and advances the nonce, or copies if unkeyed. */
        fun decryptWithAd(ad: ByteArray, ciphertext: ByteArray): ByteArray {
            val k = key ?: return ciphertext.copyOf()
            if (ciphertext.size < TAG_SIZE) {
                throw IOException("Noise ciphertext shorter than Poly1305 tag")
            }
            if (nonceCounter < 0L || nonceCounter == Long.MAX_VALUE) {
                throw IOException("Noise nonce space exhausted")
            }
            val nonce = encodeNonce(nonceCounter)
            val cipher = ChaCha20Poly1305()
            return try {
                cipher.init(false, AEADParameters(KeyParameter(k), TAG_SIZE * 8, nonce, ad))
                val out = ByteArray(cipher.getOutputSize(ciphertext.size))
                val len = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
                val finalLen = len + cipher.doFinal(out, len)
                nonceCounter++
                if (finalLen == out.size) out else out.copyOf(finalLen)
            } catch (e: InvalidCipherTextException) {
                throw IOException("Noise ChaCha20-Poly1305 authentication failed", e)
            } finally {
                nonce.fill(0)
            }
        }

        /** Securely zeroes the symmetric key buffer and resets the nonce counter to 0. */
        fun wipe() {
            key?.fill(0)
            key = null
            nonceCounter = 0L
        }

        private fun encodeNonce(n: Long): ByteArray {
            val nonce = ByteArray(NONCE_SIZE)
            // Bytes 0..3 remain 0x00; bytes 4..11 carry 64-bit little-endian nonce.
            var v = n
            for (i in 4 until 12) {
                nonce[i] = (v and 0xFFL).toByte()
                v = v ushr 8
            }
            return nonce
        }
    }

    private class SymmetricState(protocolName: String) {
        private val cipher = CipherState()
        private var ck: ByteArray
        private var h: ByteArray

        init {
            val nameBytes = protocolName.toByteArray(StandardCharsets.UTF_8)
            h = if (nameBytes.size <= KEY_SIZE) {
                nameBytes.copyOf(KEY_SIZE)
            } else {
                sha256(nameBytes)
            }
            ck = h.copyOf()
        }

        fun mixHash(data: ByteArray) {
            val digest = SHA256Digest()
            digest.update(h, 0, h.size)
            digest.update(data, 0, data.size)
            val next = ByteArray(KEY_SIZE)
            digest.doFinal(next, 0)
            h.fill(0)
            h = next
        }

        fun mixKey(ikm: ByteArray) {
            val (nextCk, tempK) = hkdf2(ck, ikm)
            try {
                ck.fill(0)
                ck = nextCk
                cipher.initializeKey(tempK)
            } finally {
                tempK.fill(0)
            }
        }

        fun encryptAndHash(plaintext: ByteArray): ByteArray {
            val ciphertext = cipher.encryptWithAd(h, plaintext)
            mixHash(ciphertext)
            return ciphertext
        }

        fun decryptAndHash(ciphertext: ByteArray): ByteArray {
            val plaintext = cipher.decryptWithAd(h, ciphertext)
            mixHash(ciphertext)
            return plaintext
        }

        fun split(): Pair<CipherState, CipherState> {
            val (k1, k2) = hkdf2(ck, EMPTY_BYTES)
            return try {
                val c1 = CipherState().apply { initializeKey(k1) }
                val c2 = CipherState().apply { initializeKey(k2) }
                c1 to c2
            } finally {
                k1.fill(0)
                k2.fill(0)
                wipe()
            }
        }

        fun wipe() {
            cipher.wipe()
            ck.fill(0)
            h.fill(0)
        }
    }

    private data class X25519Pair(
        val privateKey: ByteArray,
        val publicKey: ByteArray
    ) {
        fun wipe() {
            privateKey.fill(0)
            publicKey.fill(0)
        }
    }

    /**
     * Performs the initiator-side `Noise_XX_25519_ChaChaPoly_SHA256` handshake and returns a
     * mutually authenticated [NoiseSecureChannel].
     */
    @Throws(IOException::class)
    fun performClientHandshake(
        input: InputStream,
        output: OutputStream,
        localIdentitySeed: ByteArray,
        localIdentityPublicKey: ByteArray,
        random: SecureRandom = SecureRandom()
    ): NoiseSecureChannel {
        require(localIdentitySeed.size == Ed25519Engine.SEED_SIZE)
        require(localIdentityPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE)
        val din = DataInputStream(input)
        val dout = DataOutputStream(output)
        val ss = SymmetricState(PROTOCOL_NAME)
        ss.mixHash(EMPTY_BYTES)

        val eph = generateX25519Pair(random)
        val staticPair = generateX25519Pair(random)
        var dhEe: ByteArray? = null
        var dhEs: ByteArray? = null
        var dhSe: ByteArray? = null
        var remoteEph: ByteArray? = null
        var remoteStatic: ByteArray? = null
        var remotePayload: ByteArray? = null
        var localPayload: ByteArray? = null
        return try {
            // Message 1: -> e
            ss.mixHash(eph.publicKey)
            val msg1Payload = ss.encryptAndHash(EMPTY_BYTES)
            writeHandshakeFrame(dout, eph.publicKey + msg1Payload)

            // Message 2: <- e, ee, s, es
            val msg2 = readHandshakeFrame(din)
            if (msg2.size < KEY_SIZE + KEY_SIZE + TAG_SIZE) {
                throw IOException("Noise XX message 2 too short: ${msg2.size} bytes")
            }
            val re = msg2.copyOfRange(0, KEY_SIZE).also { remoteEph = it }
            ss.mixHash(re)
            dhEe = x25519Agree(eph.privateKey, re)
            ss.mixKey(dhEe)

            val encRsEnd = KEY_SIZE + KEY_SIZE + TAG_SIZE
            val rs = ss.decryptAndHash(msg2.copyOfRange(KEY_SIZE, encRsEnd)).also { remoteStatic = it }
            if (rs.size != KEY_SIZE) throw IOException("Invalid remote Noise static key size: ${rs.size}")
            dhEs = x25519Agree(eph.privateKey, rs)
            ss.mixKey(dhEs)

            val payload2Bytes = ss.decryptAndHash(msg2.copyOfRange(encRsEnd, msg2.size)).also { remotePayload = it }
            val (remoteEdPub, remotePeerId) = verifyNoiseHandshakePayload(payload2Bytes, rs)

            // Message 3: -> s, se
            val encS = ss.encryptAndHash(staticPair.publicKey)
            dhSe = x25519Agree(staticPair.privateKey, re)
            ss.mixKey(dhSe)
            val payload3 = buildNoiseHandshakePayload(localIdentitySeed, localIdentityPublicKey, staticPair.publicKey)
                .also { localPayload = it }
            val encPayload3 = ss.encryptAndHash(payload3)
            writeHandshakeFrame(dout, encS + encPayload3)

            val (initToResp, respToInit) = ss.split()
            NoiseSecureChannel(
                rawInput = input,
                rawOutput = output,
                readCipher = respToInit,
                writeCipher = initToResp,
                remoteIdentityPublicKey = remoteEdPub,
                remotePeerIdBytes = remotePeerId
            )
        } finally {
            eph.wipe()
            staticPair.wipe()
            dhEe?.fill(0)
            dhEs?.fill(0)
            dhSe?.fill(0)
            remoteEph?.fill(0)
            remoteStatic?.fill(0)
            remotePayload?.fill(0)
            localPayload?.fill(0)
            ss.wipe()
        }
    }

    /**
     * Performs the responder-side `Noise_XX_25519_ChaChaPoly_SHA256` handshake and returns a
     * mutually authenticated [NoiseSecureChannel].
     */
    @Throws(IOException::class)
    fun performServerHandshake(
        input: InputStream,
        output: OutputStream,
        localIdentitySeed: ByteArray,
        localIdentityPublicKey: ByteArray,
        random: SecureRandom = SecureRandom()
    ): NoiseSecureChannel {
        require(localIdentitySeed.size == Ed25519Engine.SEED_SIZE)
        require(localIdentityPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE)
        val din = DataInputStream(input)
        val dout = DataOutputStream(output)
        val ss = SymmetricState(PROTOCOL_NAME)
        ss.mixHash(EMPTY_BYTES)

        val eph = generateX25519Pair(random)
        val staticPair = generateX25519Pair(random)
        var dhEe: ByteArray? = null
        var dhEs: ByteArray? = null
        var dhSe: ByteArray? = null
        var remoteEph: ByteArray? = null
        var remoteStatic: ByteArray? = null
        var remotePayload: ByteArray? = null
        var localPayload: ByteArray? = null
        return try {
            // Message 1: -> e
            val msg1 = readHandshakeFrame(din)
            if (msg1.size < KEY_SIZE) {
                throw IOException("Noise XX message 1 too short: ${msg1.size} bytes")
            }
            val ie = msg1.copyOfRange(0, KEY_SIZE).also { remoteEph = it }
            ss.mixHash(ie)
            ss.decryptAndHash(msg1.copyOfRange(KEY_SIZE, msg1.size))

            // Message 2: <- e, ee, s, es
            ss.mixHash(eph.publicKey)
            dhEe = x25519Agree(eph.privateKey, ie)
            ss.mixKey(dhEe)
            val encS = ss.encryptAndHash(staticPair.publicKey)
            dhEs = x25519Agree(staticPair.privateKey, ie)
            ss.mixKey(dhEs)
            val payload2 = buildNoiseHandshakePayload(localIdentitySeed, localIdentityPublicKey, staticPair.publicKey)
                .also { localPayload = it }
            val encPayload2 = ss.encryptAndHash(payload2)
            writeHandshakeFrame(dout, eph.publicKey + encS + encPayload2)

            // Message 3: -> s, se
            val msg3 = readHandshakeFrame(din)
            val encIsEnd = KEY_SIZE + TAG_SIZE
            if (msg3.size < encIsEnd + TAG_SIZE) {
                throw IOException("Noise XX message 3 too short: ${msg3.size} bytes")
            }
            val rs = ss.decryptAndHash(msg3.copyOfRange(0, encIsEnd)).also { remoteStatic = it }
            if (rs.size != KEY_SIZE) throw IOException("Invalid remote Noise static key size: ${rs.size}")
            dhSe = x25519Agree(eph.privateKey, rs)
            ss.mixKey(dhSe)
            val payload3Bytes = ss.decryptAndHash(msg3.copyOfRange(encIsEnd, msg3.size)).also { remotePayload = it }
            val (remoteEdPub, remotePeerId) = verifyNoiseHandshakePayload(payload3Bytes, rs)

            val (initToResp, respToInit) = ss.split()
            NoiseSecureChannel(
                rawInput = input,
                rawOutput = output,
                readCipher = initToResp,
                writeCipher = respToInit,
                remoteIdentityPublicKey = remoteEdPub,
                remotePeerIdBytes = remotePeerId
            )
        } finally {
            eph.wipe()
            staticPair.wipe()
            dhEe?.fill(0)
            dhEs?.fill(0)
            dhSe?.fill(0)
            remoteEph?.fill(0)
            remoteStatic?.fill(0)
            remotePayload?.fill(0)
            localPayload?.fill(0)
            ss.wipe()
        }
    }

    internal fun buildNoiseHandshakePayload(
        identitySeed: ByteArray,
        identityPublicKey: ByteArray,
        staticX25519PublicKey: ByteArray
    ): ByteArray {
        val marshaledPub = marshalEd25519PublicKey(identityPublicKey)
        val signedMsg = ByteArray(STATIC_KEY_SIG_PREFIX.size + staticX25519PublicKey.size)
        System.arraycopy(STATIC_KEY_SIG_PREFIX, 0, signedMsg, 0, STATIC_KEY_SIG_PREFIX.size)
        System.arraycopy(staticX25519PublicKey, 0, signedMsg, STATIC_KEY_SIG_PREFIX.size, staticX25519PublicKey.size)
        val sig = Ed25519Engine.sign(identitySeed, signedMsg)
        val out = ByteArrayOutputStream()
        writeProtoBytesField(out, 1, marshaledPub)
        writeProtoBytesField(out, 2, sig)
        return out.toByteArray()
    }

    internal fun verifyNoiseHandshakePayload(
        payloadBytes: ByteArray,
        remoteStaticX25519PublicKey: ByteArray
    ): Pair<ByteArray, ByteArray> {
        var identityKeyBytes: ByteArray? = null
        var identitySig: ByteArray? = null
        var pos = 0
        while (pos < payloadBytes.size) {
            val (tag, nextPos) = readVarint(payloadBytes, pos)
            pos = nextPos
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (wireType) {
                0 -> {
                    val (_, after) = readVarint(payloadBytes, pos)
                    pos = after
                }

                2 -> {
                    val (len, afterLen) = readVarint(payloadBytes, pos)
                    if (len < 0 || afterLen + len > payloadBytes.size) {
                        throw IOException("Malformed NoiseHandshakePayload protobuf field")
                    }
                    val chunk = payloadBytes.copyOfRange(afterLen, afterLen + len)
                    pos = afterLen + len
                    when (fieldNum) {
                        1 -> identityKeyBytes = chunk
                        2 -> identitySig = chunk
                    }
                }

                else -> throw IOException("Unsupported wire type $wireType in NoiseHandshakePayload")
            }
        }
        val marshaledKey = identityKeyBytes ?: throw IOException("Missing identity_key in NoiseHandshakePayload")
        val sig = identitySig ?: throw IOException("Missing identity_sig in NoiseHandshakePayload")
        val edPub = unmarshalEd25519PublicKey(marshaledKey)
        val signedMsg = ByteArray(STATIC_KEY_SIG_PREFIX.size + remoteStaticX25519PublicKey.size)
        System.arraycopy(STATIC_KEY_SIG_PREFIX, 0, signedMsg, 0, STATIC_KEY_SIG_PREFIX.size)
        System.arraycopy(remoteStaticX25519PublicKey, 0, signedMsg, STATIC_KEY_SIG_PREFIX.size, remoteStaticX25519PublicKey.size)
        if (!Ed25519Engine.verify(edPub, signedMsg, sig)) {
            throw IOException("Noise identity_sig verification failed against remote static X25519 key")
        }
        // libp2p Peer ID for Ed25519 is identity multihash (0x00, len) || marshaled PublicKey
        val peerId = ByteArray(2 + marshaledKey.size)
        peerId[0] = 0x00
        peerId[1] = marshaledKey.size.toByte()
        System.arraycopy(marshaledKey, 0, peerId, 2, marshaledKey.size)
        return edPub to peerId
    }

    internal fun marshalEd25519PublicKey(edPublicKey: ByteArray): ByteArray {
        require(edPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE)
        val out = ByteArrayOutputStream()
        writeProtoVarintField(out, 1, KEY_TYPE_ED25519)
        writeProtoBytesField(out, 2, edPublicKey)
        return out.toByteArray()
    }

    private fun unmarshalEd25519PublicKey(marshaled: ByteArray): ByteArray {
        var keyType = -1
        var keyData: ByteArray? = null
        var pos = 0
        while (pos < marshaled.size) {
            val (tag, nextPos) = readVarint(marshaled, pos)
            pos = nextPos
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (wireType) {
                0 -> {
                    val (v, after) = readVarint(marshaled, pos)
                    pos = after
                    if (fieldNum == 1) keyType = v
                }

                2 -> {
                    val (len, afterLen) = readVarint(marshaled, pos)
                    if (len < 0 || afterLen + len > marshaled.size) {
                        throw IOException("Malformed libp2p PublicKey protobuf")
                    }
                    val chunk = marshaled.copyOfRange(afterLen, afterLen + len)
                    pos = afterLen + len
                    if (fieldNum == 2) keyData = chunk
                }

                else -> throw IOException("Unsupported wire type $wireType in libp2p PublicKey")
            }
        }
        if (keyType != KEY_TYPE_ED25519) {
            throw IOException("Unsupported libp2p Noise identity key type: $keyType (expected Ed25519=1)")
        }
        val data = keyData ?: throw IOException("Missing Ed25519 key bytes in libp2p PublicKey")
        if (data.size != Ed25519Engine.PUBLIC_KEY_SIZE) {
            throw IOException("Invalid Ed25519 identity key length: ${data.size}")
        }
        return data
    }

    private fun generateX25519Pair(random: SecureRandom): X25519Pair {
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(random))
        val kp = gen.generateKeyPair()
        val priv = (kp.private as X25519PrivateKeyParameters).encoded
        val pub = (kp.public as X25519PublicKeyParameters).encoded
        return X25519Pair(priv, pub)
    }

    private fun x25519Agree(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        val priv = X25519PrivateKeyParameters(privateKey, 0)
        val pub = X25519PublicKeyParameters(publicKey, 0)
        val agreement = X25519Agreement()
        agreement.init(priv)
        val out = ByteArray(KEY_SIZE)
        try {
            agreement.calculateAgreement(pub, out, 0)
        } catch (e: IllegalStateException) {
            out.fill(0)
            throw IOException("Noise X25519 agreement rejected low-order public key", e)
        }
        var acc = 0
        for (b in out) acc = acc or (b.toInt() and 0xFF)
        if (acc == 0) {
            out.fill(0)
            throw IOException("Noise X25519 agreement produced all-zero shared secret")
        }
        return out
    }

    private fun sha256(data: ByteArray): ByteArray {
        val d = SHA256Digest()
        d.update(data, 0, data.size)
        val out = ByteArray(KEY_SIZE)
        d.doFinal(out, 0)
        return out
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        val out = ByteArray(KEY_SIZE)
        mac.doFinal(out, 0)
        return out
    }

    private fun hkdf2(chainingKey: ByteArray, ikm: ByteArray): Pair<ByteArray, ByteArray> {
        val tempKey = hmacSha256(chainingKey, ikm)
        return try {
            val out1 = hmacSha256(tempKey, byteArrayOf(0x01))
            val in2 = ByteArray(out1.size + 1)
            System.arraycopy(out1, 0, in2, 0, out1.size)
            in2[out1.size] = 0x02
            val out2 = try {
                hmacSha256(tempKey, in2)
            } finally {
                in2.fill(0)
            }
            out1 to out2
        } finally {
            tempKey.fill(0)
        }
    }

    private fun readHandshakeFrame(din: DataInputStream): ByteArray {
        val len = din.readUnsignedShort()
        if (len > MAX_HANDSHAKE_MESSAGE_BYTES) {
            throw IOException("Oversized Noise handshake message: $len bytes")
        }
        val buf = ByteArray(len)
        din.readFully(buf)
        return buf
    }

    private fun writeHandshakeFrame(dout: DataOutputStream, frame: ByteArray) {
        if (frame.size > MAX_NOISE_MESSAGE_BYTES) {
            throw IOException("Oversized outbound Noise handshake message: ${frame.size} bytes")
        }
        val wire = ByteArray(2 + frame.size)
        wire[0] = ((frame.size ushr 8) and 0xFF).toByte()
        wire[1] = (frame.size and 0xFF).toByte()
        System.arraycopy(frame, 0, wire, 2, frame.size)
        try {
            dout.write(wire)
            dout.flush()
        } finally {
            wire.fill(0)
        }
    }

    private fun writeProtoVarintField(out: ByteArrayOutputStream, fieldNum: Int, value: Int) {
        Libp2pWireCodec.writeVarint(out, (fieldNum shl 3) or 0)
        Libp2pWireCodec.writeVarint(out, value)
    }

    private fun writeProtoBytesField(out: ByteArrayOutputStream, fieldNum: Int, bytes: ByteArray) {
        Libp2pWireCodec.writeVarint(out, (fieldNum shl 3) or 2)
        Libp2pWireCodec.writeVarint(out, bytes.size)
        out.write(bytes)
    }

    private fun readVarint(buf: ByteArray, start: Int): Pair<Int, Int> {
        var result = 0
        var shift = 0
        var pos = start
        for (i in 0 until 5) {
            if (pos >= buf.size) throw IOException("Truncated varint in Noise protobuf")
            val b = buf[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) {
                if (result < 0) throw IOException("Varint overflow in Noise protobuf")
                return result to pos
            }
            shift += 7
        }
        throw IOException("Malformed varint (>5 bytes) in Noise protobuf")
    }
}
