package org.pqchat.dht.crypto

import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.security.SecureRandom

/**
 * ML-KEM-512 (FIPS 203) Post-Quantum Cryptographic Engine.
 *
 * Parameters:
 * - Public Key (pk): 800 bytes
 * - Ciphertext (ct): 768 bytes
 * - Shared Secret (SS): 32 bytes
 */
object MLKemEngine {
    /**
     * ML-KEM-512 encapsulation (public) key size in bytes (`800` bytes).
     */
    const val PUBLIC_KEY_SIZE = 800
    /**
     * ML-KEM-512 ciphertext size in bytes (`768` bytes).
     */
    const val CIPHERTEXT_SIZE = 768
    /**
     * ML-KEM-512 shared secret size in bytes (`32` bytes).
     */
    const val SHARED_SECRET_SIZE = 32

    /**
     * ML-KEM-512 encapsulation and decapsulation key pair.
     */
    data class KeyPair(
        /**
         * 800-byte ML-KEM-512 public encapsulation key.
         */
        val publicKey: ByteArray,
        /**
         * Encoded ML-KEM-512 private decapsulation key.
         */
        val privateKey: ByteArray
    ) {
        /** Zeroes the private decapsulation key bytes in memory. */
        fun wipe() {
            privateKey.fill(0)
        }

        /**
         * Compares two [KeyPair] instances by byte-array content equality of [publicKey] and [privateKey].
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is KeyPair) return false
            return publicKey.contentEquals(other.publicKey) && privateKey.contentEquals(other.privateKey)
        }

        /**
         * Computes a content-based hash code from [publicKey] and [privateKey].
         */
        override fun hashCode(): Int {
            var result = publicKey.contentHashCode()
            result = 31 * result + privateKey.contentHashCode()
            return result
        }
    }

    /**
     * Output of ML-KEM-512 encapsulation containing the derived shared secret and ciphertext.
     */
    data class EncapsulationResult(
        /**
         * 32-byte derived shared secret.
         */
        val sharedSecret: ByteArray, // 32 bytes
        /**
         * 768-byte ML-KEM-512 ciphertext sent to the key holder.
         */
        val ciphertext: ByteArray    // 768 bytes
    ) {
        /** Zeroes the derived shared secret bytes in memory. */
        fun wipe() {
            sharedSecret.fill(0)
        }

        /**
         * Compares two [EncapsulationResult] instances by byte-array content equality.
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncapsulationResult) return false
            return sharedSecret.contentEquals(other.sharedSecret) && ciphertext.contentEquals(other.ciphertext)
        }

        /**
         * Computes a content-based hash code from [sharedSecret] and [ciphertext].
         */
        override fun hashCode(): Int {
            var result = sharedSecret.contentHashCode()
            result = 31 * result + ciphertext.contentHashCode()
            return result
        }
    }

    /**
     * Generates a new ML-KEM-512 (FIPS 203) key pair (pk = 800B).
     */
    fun generateKeyPair(random: SecureRandom = CryptoUtils.secureRandom): KeyPair {
        val keyGenParams = MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_512)
        val generator = MLKEMKeyPairGenerator()
        generator.init(keyGenParams)
        val pair = generator.generateKeyPair()

        val pub = pair.public as MLKEMPublicKeyParameters
        val priv = pair.private as MLKEMPrivateKeyParameters

        val pkBytes = pub.encoded
        val skBytes = priv.encoded

        try {
            require(pkBytes.size == PUBLIC_KEY_SIZE) {
                "ML-KEM-512 public key size mismatch: ${pkBytes.size}, expected $PUBLIC_KEY_SIZE"
            }
        } catch (t: Throwable) {
            skBytes.fill(0)
            throw t
        }

        return KeyPair(pkBytes, skBytes)
    }

    /**
     * Encapsulates a random 32-byte shared secret against the recipient's public key (800B).
     * Returns (SS, ct).
     */
    fun encapsulate(
        recipientPublicKeyBytes: ByteArray,
        random: SecureRandom = CryptoUtils.secureRandom
    ): EncapsulationResult {
        require(recipientPublicKeyBytes.size == PUBLIC_KEY_SIZE) {
            "Invalid public key size: ${recipientPublicKeyBytes.size}, expected $PUBLIC_KEY_SIZE"
        }

        val pubParams = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_512, recipientPublicKeyBytes)
        val kemGen = MLKEMGenerator(random)
        val secEnc = kemGen.generateEncapsulated(pubParams)

        val sharedSecret = secEnc.secret
        val ciphertext = secEnc.encapsulation

        try {
            require(sharedSecret.size == SHARED_SECRET_SIZE) { "Invalid shared secret size" }
            require(ciphertext.size == CIPHERTEXT_SIZE) { "Invalid ciphertext size: ${ciphertext.size}, expected $CIPHERTEXT_SIZE" }
        } catch (t: Throwable) {
            sharedSecret.fill(0)
            throw t
        }

        return EncapsulationResult(sharedSecret, ciphertext)
    }

    /**
     * Decapsulates the ciphertext (768B) using the recipient's private key.
     * Returns the 32-byte shared secret.
     */
    fun decapsulate(privateKeyBytes: ByteArray, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == CIPHERTEXT_SIZE) {
            "Invalid ciphertext size: ${ciphertext.size}, expected $CIPHERTEXT_SIZE"
        }

        val privParams = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_512, privateKeyBytes)
        val kemExt = MLKEMExtractor(privParams)
        val secret = kemExt.extractSecret(ciphertext)

        try {
            require(secret.size == SHARED_SECRET_SIZE) { "Invalid shared secret size" }
        } catch (t: Throwable) {
            secret.fill(0)
            throw t
        }
        return secret
    }

    /**
     * Extracts the 800-byte public key embedded within the ML-KEM-512 private key.
     */
    fun extractPublicKey(privateKeyBytes: ByteArray): ByteArray {
        val privParams = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_512, privateKeyBytes)
        val pk = privParams.publicKey
        require(pk.size == PUBLIC_KEY_SIZE) {
            "Extracted public key size mismatch: ${pk.size}, expected $PUBLIC_KEY_SIZE"
        }
        return pk
    }
}

