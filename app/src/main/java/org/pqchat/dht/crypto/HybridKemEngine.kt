package org.pqchat.dht.crypto

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom

/**
 * Hybrid Key Encapsulation Mechanism combining ML-KEM-512 (FIPS 203) with classical X25519 ECDH (RFC 7748).
 * Provides dual-defense (IND-CCA2 post-quantum + classical elliptic curve security)
 * behind a negotiable protocol version.
 */
object HybridKemEngine {

    /**
     * Wire protocol version identifier negotiating legacy ML-KEM-only vs. hybrid X25519 + ML-KEM-512 key exchange.
     */
    enum class ProtocolVersion(
        /**
         * Single-byte protocol version identifier transmitted on the wire.
         */
        val wireId: Byte
    ) {
        /**
         * Legacy ML-KEM-512 only handshake (`0x01`).
         */
        V1_MLKEM_ONLY(0x01),
        /**
         * Hybrid X25519 + ML-KEM-512 handshake (`0x02`).
         */
        V2_HYBRID_X25519_MLKEM(0x02);

        /**
         * Factory helpers for decoding [ProtocolVersion] from wire bytes.
         */
        companion object {
            /**
             * Resolves a [ProtocolVersion] from its single-byte [id], throwing [IllegalArgumentException] if unknown.
             */
            fun fromWireId(id: Byte): ProtocolVersion = when (id) {
                0x01.toByte() -> V1_MLKEM_ONLY
                0x02.toByte() -> V2_HYBRID_X25519_MLKEM
                else -> throw IllegalArgumentException("Unknown protocol version wire ID: 0x%02X".format(id))
            }
        }
    }

    /**
     * X25519 public key size in bytes (`32` bytes).
     */
    const val X25519_PUBLIC_KEY_SIZE = 32
    /**
     * X25519 private key size in bytes (`32` bytes).
     */
    const val X25519_PRIVATE_KEY_SIZE = 32
    /**
     * X25519 ECDH shared secret size in bytes (`32` bytes).
     */
    const val X25519_SHARED_SECRET_SIZE = 32

    /**
     * Combined hybrid public key size (`800` B ML-KEM-512 + `32` B X25519 = `832` bytes).
     */
    const val HYBRID_PUBLIC_KEY_SIZE = MLKemEngine.PUBLIC_KEY_SIZE + X25519_PUBLIC_KEY_SIZE // 800 + 32 = 832
    /**
     * Combined hybrid ciphertext size (`768` B ML-KEM-512 + `32` B X25519 ephemeral pk = `800` bytes).
     */
    const val HYBRID_CIPHERTEXT_SIZE = MLKemEngine.CIPHERTEXT_SIZE + X25519_PUBLIC_KEY_SIZE // 768 + 32 = 800
    /**
     * Combined hybrid shared secret size after HKDF-SHA512 mixing (`32` bytes).
     */
    const val SHARED_SECRET_SIZE = 32

    private val HYBRID_KDF_INFO_PREFIX = "Hybrid_X25519_MLKEM512_v3".toByteArray(Charsets.UTF_8)

    /**
     * Checks whether [bytes] consists exclusively of zero bytes in constant time
     * (RFC 7748 Section 6.1 low-order curve point rejection).
     */
    private fun isAllZero(bytes: ByteArray): Boolean {
        var acc = 0
        for (b in bytes) {
            acc = acc or b.toInt()
        }
        return acc == 0
    }

    /**
     * Builds the HKDF `info` parameter binding the static combiner version label to
     * `SHA-256(combinedPublicKey || combinedCiphertext)`.
     */
    fun buildCombinerInfo(combinedPublicKey: ByteArray, combinedCiphertext: ByteArray): ByteArray {
        require(combinedPublicKey.size == HYBRID_PUBLIC_KEY_SIZE) {
            "Invalid hybrid public key size: ${combinedPublicKey.size}, expected $HYBRID_PUBLIC_KEY_SIZE"
        }
        require(combinedCiphertext.size == HYBRID_CIPHERTEXT_SIZE) {
            "Invalid hybrid ciphertext size: ${combinedCiphertext.size}, expected $HYBRID_CIPHERTEXT_SIZE"
        }
        val transcript = ByteArray(HYBRID_PUBLIC_KEY_SIZE + HYBRID_CIPHERTEXT_SIZE)
        val digest = try {
            System.arraycopy(combinedPublicKey, 0, transcript, 0, HYBRID_PUBLIC_KEY_SIZE)
            System.arraycopy(combinedCiphertext, 0, transcript, HYBRID_PUBLIC_KEY_SIZE, HYBRID_CIPHERTEXT_SIZE)
            CryptoUtils.sha256(transcript)
        } finally {
            transcript.fill(0)
        }
        return try {
            val out = ByteArray(HYBRID_KDF_INFO_PREFIX.size + digest.size)
            System.arraycopy(HYBRID_KDF_INFO_PREFIX, 0, out, 0, HYBRID_KDF_INFO_PREFIX.size)
            System.arraycopy(digest, 0, out, HYBRID_KDF_INFO_PREFIX.size, digest.size)
            out
        } finally {
            digest.fill(0)
        }
    }

    /**
     * Combined post-quantum (ML-KEM-512) and classical (X25519) key pair.
     */
    data class HybridKeyPair(
        /**
         * 800-byte ML-KEM-512 public encapsulation key.
         */
        val mlKemPublicKey: ByteArray,
        /**
         * ML-KEM-512 private decapsulation key bytes.
         */
        val mlKemPrivateKey: ByteArray,
        /**
         * 32-byte X25519 public key.
         */
        val x25519PublicKey: ByteArray,
        /**
         * 32-byte X25519 private scalar.
         */
        val x25519PrivateKey: ByteArray
    ) {
        /**
         * Lazily concatenated 832-byte hybrid public key (`mlKemPublicKey || x25519PublicKey`).
         */
        val combinedPublicKey: ByteArray by lazy {
            val combined = ByteArray(HYBRID_PUBLIC_KEY_SIZE)
            System.arraycopy(mlKemPublicKey, 0, combined, 0, MLKemEngine.PUBLIC_KEY_SIZE)
            System.arraycopy(x25519PublicKey, 0, combined, MLKemEngine.PUBLIC_KEY_SIZE, X25519_PUBLIC_KEY_SIZE)
            combined
        }

        /**
         * Zeroes both private key buffers in memory.
         */
        fun wipe() {
            mlKemPrivateKey.fill(0)
            x25519PrivateKey.fill(0)
        }

        /**
         * Compares two [HybridKeyPair] instances by byte-array content equality across all key components.
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is HybridKeyPair) return false
            return mlKemPublicKey.contentEquals(other.mlKemPublicKey) &&
                    mlKemPrivateKey.contentEquals(other.mlKemPrivateKey) &&
                    x25519PublicKey.contentEquals(other.x25519PublicKey) &&
                    x25519PrivateKey.contentEquals(other.x25519PrivateKey)
        }

        /**
         * Computes a content-based hash code across all four key-pair byte arrays.
         */
        override fun hashCode(): Int {
            var result = mlKemPublicKey.contentHashCode()
            result = 31 * result + mlKemPrivateKey.contentHashCode()
            result = 31 * result + x25519PublicKey.contentHashCode()
            result = 31 * result + x25519PrivateKey.contentHashCode()
            return result
        }
    }

    /**
     * Output of hybrid encapsulation containing the combined 32-byte shared secret and 800-byte ciphertext.
     */
    data class HybridEncapsulationResult(
        /**
         * 32-byte HKDF-combined shared secret.
         */
        val sharedSecret: ByteArray,       // 32 bytes
        /**
         * 800-byte combined ciphertext (`768` B ML-KEM-512 ciphertext + `32` B ephemeral X25519 public key).
         */
        val combinedCiphertext: ByteArray  // 800 bytes: ML-KEM ct (768) + X25519 eph pk (32)
    ) {
        /**
         * Zeroes [sharedSecret] in memory.
         */
        fun wipe() {
            sharedSecret.fill(0)
        }

        /**
         * Compares two [HybridEncapsulationResult] instances by byte-array content equality.
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is HybridEncapsulationResult) return false
            return sharedSecret.contentEquals(other.sharedSecret) &&
                    combinedCiphertext.contentEquals(other.combinedCiphertext)
        }

        /**
         * Computes a content-based hash code from [sharedSecret] and [combinedCiphertext].
         */
        override fun hashCode(): Int {
            var result = sharedSecret.contentHashCode()
            result = 31 * result + combinedCiphertext.contentHashCode()
            return result
        }
    }

    /**
     * Generates a combined (ML-KEM-512 + X25519) key pair.
     */
    fun generateKeyPair(random: SecureRandom = CryptoUtils.secureRandom): HybridKeyPair {
        val kemPair = MLKemEngine.generateKeyPair(random)
        var xPriv: ByteArray? = null
        return try {
            val xKeyGen = X25519KeyPairGenerator()
            xKeyGen.init(X25519KeyGenerationParameters(random))
            val xPair = xKeyGen.generateKeyPair()

            val xPub = (xPair.public as X25519PublicKeyParameters).encoded
            val xPrivBytes = (xPair.private as X25519PrivateKeyParameters).encoded.also { xPriv = it }

            HybridKeyPair(
                mlKemPublicKey = kemPair.publicKey,
                mlKemPrivateKey = kemPair.privateKey,
                x25519PublicKey = xPub,
                x25519PrivateKey = xPrivBytes
            )
        } catch (t: Throwable) {
            kemPair.wipe()
            xPriv?.fill(0)
            throw t
        }
    }

    /**
     * Encapsulates a shared secret against a combined recipient public key (832 bytes: 800B ML-KEM + 32B X25519).
     * Rejects low-order X25519 public keys that yield an all-zero shared secret and binds `(pk, ct)` into HKDF.
     */
    fun encapsulate(
        combinedPublicKey: ByteArray,
        random: SecureRandom = CryptoUtils.secureRandom
    ): HybridEncapsulationResult {
        require(combinedPublicKey.size == HYBRID_PUBLIC_KEY_SIZE) {
            "Invalid hybrid public key size: ${combinedPublicKey.size}, expected $HYBRID_PUBLIC_KEY_SIZE"
        }

        val mlKemPk = combinedPublicKey.copyOfRange(0, MLKemEngine.PUBLIC_KEY_SIZE)
        val x25519PkBytes = combinedPublicKey.copyOfRange(MLKemEngine.PUBLIC_KEY_SIZE, HYBRID_PUBLIC_KEY_SIZE)
        var ssKem: ByteArray? = null
        var ssEcdh: ByteArray? = null
        var kdfInfo: ByteArray? = null

        return try {
            // 1. Post-quantum encapsulation
            val mlKemResult = MLKemEngine.encapsulate(mlKemPk, random)
            ssKem = mlKemResult.sharedSecret
            val ctKem = mlKemResult.ciphertext

            // 2. Classical X25519 ephemeral key agreement
            val xKeyGen = X25519KeyPairGenerator()
            xKeyGen.init(X25519KeyGenerationParameters(random))
            val ephPair = xKeyGen.generateKeyPair()
            val ephPub = (ephPair.public as X25519PublicKeyParameters).encoded
            val ephPriv = ephPair.private as X25519PrivateKeyParameters

            val recipientXPub = X25519PublicKeyParameters(x25519PkBytes, 0)
            val agreement = X25519Agreement()
            agreement.init(ephPriv)
            val sharedEcdh = ByteArray(X25519_SHARED_SECRET_SIZE).also { ssEcdh = it }
            try {
                agreement.calculateAgreement(recipientXPub, sharedEcdh, 0)
            } catch (e: IllegalStateException) {
                throw IllegalArgumentException("X25519 low-order public key produced all-zero shared secret", e)
            }
            if (isAllZero(sharedEcdh)) {
                throw IllegalArgumentException("X25519 low-order public key produced all-zero shared secret")
            }

            // 3. Combined ciphertext: 768B ML-KEM ct + 32B X25519 ephemeral pk
            val combinedCt = ByteArray(HYBRID_CIPHERTEXT_SIZE)
            System.arraycopy(ctKem, 0, combinedCt, 0, MLKemEngine.CIPHERTEXT_SIZE)
            System.arraycopy(ephPub, 0, combinedCt, MLKemEngine.CIPHERTEXT_SIZE, X25519_PUBLIC_KEY_SIZE)

            // 4. Combine secrets via HKDF binding (combinedPublicKey || combinedCt)
            val info = buildCombinerInfo(combinedPublicKey, combinedCt).also { kdfInfo = it }
            val combinedSecret = HkdfSha512.derive(
                salt = sharedEcdh,
                ikm = ssKem,
                info = info,
                length = SHARED_SECRET_SIZE
            )

            HybridEncapsulationResult(
                sharedSecret = combinedSecret,
                combinedCiphertext = combinedCt
            )
        } finally {
            mlKemPk.fill(0)
            x25519PkBytes.fill(0)
            ssKem?.fill(0)
            ssEcdh?.fill(0)
            kdfInfo?.fill(0)
        }
    }

    /**
     * Decapsulates combined ciphertext (800 bytes) using recipient's private keys.
     * Rejects low-order ephemeral X25519 public keys and binds `(pk, ct)` into HKDF.
     * When [combinedPublicKey] is supplied, validates it matches the key pair derived from the private keys.
     */
    fun decapsulate(
        mlKemPrivateKey: ByteArray,
        x25519PrivateKey: ByteArray,
        combinedCiphertext: ByteArray,
        combinedPublicKey: ByteArray? = null
    ): ByteArray {
        require(combinedCiphertext.size == HYBRID_CIPHERTEXT_SIZE) {
            "Invalid hybrid ciphertext size: ${combinedCiphertext.size}, expected $HYBRID_CIPHERTEXT_SIZE"
        }

        val ctKem = combinedCiphertext.copyOfRange(0, MLKemEngine.CIPHERTEXT_SIZE)
        val ephXPubBytes = combinedCiphertext.copyOfRange(MLKemEngine.CIPHERTEXT_SIZE, HYBRID_CIPHERTEXT_SIZE)
        var ssKem: ByteArray? = null
        var ssEcdh: ByteArray? = null
        var derivedPk: ByteArray? = null
        var mlKemPk: ByteArray? = null
        var xPubBytes: ByteArray? = null
        var kdfInfo: ByteArray? = null

        return try {
            // 1. Derive recipient combined public key for transcript binding and optional verification
            val recipientPriv = X25519PrivateKeyParameters(x25519PrivateKey, 0)
            val recMlKemPk = MLKemEngine.extractPublicKey(mlKemPrivateKey).also { mlKemPk = it }
            val recXPub = recipientPriv.generatePublicKey().encoded.also { xPubBytes = it }
            val recCombinedPk = ByteArray(HYBRID_PUBLIC_KEY_SIZE).also { derivedPk = it }
            System.arraycopy(recMlKemPk, 0, recCombinedPk, 0, MLKemEngine.PUBLIC_KEY_SIZE)
            System.arraycopy(recXPub, 0, recCombinedPk, MLKemEngine.PUBLIC_KEY_SIZE, X25519_PUBLIC_KEY_SIZE)
            if (combinedPublicKey != null) {
                require(combinedPublicKey.size == HYBRID_PUBLIC_KEY_SIZE && combinedPublicKey.contentEquals(recCombinedPk)) {
                    "Provided hybrid public key does not match private key pair"
                }
            }

            // 2. Decapsulate ML-KEM
            val kemSecret = MLKemEngine.decapsulate(mlKemPrivateKey, ctKem).also { ssKem = it }

            // 3. Classical X25519 agreement with low-order point rejection
            val ephXPub = X25519PublicKeyParameters(ephXPubBytes, 0)
            val agreement = X25519Agreement()
            agreement.init(recipientPriv)
            val sharedEcdh = ByteArray(X25519_SHARED_SECRET_SIZE).also { ssEcdh = it }
            try {
                agreement.calculateAgreement(ephXPub, sharedEcdh, 0)
            } catch (e: IllegalStateException) {
                throw IllegalArgumentException("X25519 low-order public key produced all-zero shared secret", e)
            }
            if (isAllZero(sharedEcdh)) {
                throw IllegalArgumentException("X25519 low-order public key produced all-zero shared secret")
            }

            // 4. Combine secrets via HKDF binding (derivedPk || combinedCiphertext)
            val info = buildCombinerInfo(recCombinedPk, combinedCiphertext).also { kdfInfo = it }
            HkdfSha512.derive(
                salt = sharedEcdh,
                ikm = kemSecret,
                info = info,
                length = SHARED_SECRET_SIZE
            )
        } finally {
            ctKem.fill(0)
            ephXPubBytes.fill(0)
            ssKem?.fill(0)
            ssEcdh?.fill(0)
            derivedPk?.fill(0)
            mlKemPk?.fill(0)
            xPubBytes?.fill(0)
            kdfInfo?.fill(0)
        }
    }
}
