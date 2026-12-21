package org.pqchat.dht.crypto

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * Ed25519 digital signature and ephemeral DHT slot key-derivation engine.
 */
object Ed25519Engine {
    /**
     * Ed25519 private seed size in bytes (`32` bytes).
     */
    const val SEED_SIZE = 32
    /**
     * Ed25519 public key size in bytes (`32` bytes).
     */
    const val PUBLIC_KEY_SIZE = 32
    /**
     * Ed25519 detached signature size in bytes (`64` bytes).
     */
    const val SIGNATURE_SIZE = 64

    /**
     * Ed25519 key pair backed by its 32-byte private seed and 32-byte public key.
     */
    data class KeyPair(
        /**
         * 32-byte Ed25519 private key seed.
         */
        val seed: ByteArray,
        /**
         * 32-byte encoded Ed25519 public key.
         */
        val publicKey: ByteArray
    ) {
        /**
         * Compares two [KeyPair] instances by byte-array content equality of [seed] and [publicKey].
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is KeyPair) return false
            return seed.contentEquals(other.seed) && publicKey.contentEquals(other.publicKey)
        }

        /**
         * Computes a content-based hash code from [seed] and [publicKey].
         */
        override fun hashCode(): Int {
            var result = seed.contentHashCode()
            result = 31 * result + publicKey.contentHashCode()
            return result
        }
    }

    /**
     * Generates a deterministic Ed25519 key pair from a 32-byte seed.
     */
    fun generateKeyPairFromSeed(seed: ByteArray): KeyPair {
        require(seed.size == SEED_SIZE) { "Invalid Ed25519 seed size: ${seed.size}, expected $SEED_SIZE" }
        val privParams = Ed25519PrivateKeyParameters(seed, 0)
        val pubParams = privParams.generatePublicKey()
        return KeyPair(seed.copyOf(), pubParams.encoded)
    }

    /**
     * Generates an ephemeral Ed25519 key pair using SecureRandom.
     */
    fun generateEphemeralKeyPair(): KeyPair {
        val seed = CryptoUtils.secureRandomBytes(SEED_SIZE)
        return generateKeyPairFromSeed(seed)
    }

    /**
     * Signs data using the Ed25519 private key seed.
     * Returns a 64-byte signature.
     */
    fun sign(privateKeySeed: ByteArray, data: ByteArray): ByteArray {
        require(privateKeySeed.size == SEED_SIZE) { "Invalid private key seed size" }
        val privParams = Ed25519PrivateKeyParameters(privateKeySeed, 0)
        val signer = Ed25519Signer()
        signer.init(true, privParams)
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    /**
     * Verifies an Ed25519 signature.
     */
    fun verify(publicKeyBytes: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        if (publicKeyBytes.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) {
            return false
        }
        return try {
            val pubParams = Ed25519PublicKeyParameters(publicKeyBytes, 0)
            val signer = Ed25519Signer()
            signer.init(false, pubParams)
            signer.update(data, 0, data.size)
            signer.verifySignature(signature)
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Computes the unsalted BEP-44 DHT Target address: `Target = SHA-1(pk)` in 20 bytes.
     */
    fun computeTarget(publicKeyBytes: ByteArray): ByteArray = computeTarget(publicKeyBytes, null)

    /**
     * Computes the BEP-44 DHT Target address in 20 bytes:
     * `SHA-1(pk || salt)` when [salt] is non-empty, or `SHA-1(pk)` otherwise.
     */
    fun computeTarget(publicKeyBytes: ByteArray, salt: ByteArray?): ByteArray {
        require(publicKeyBytes.size == PUBLIC_KEY_SIZE) { "Invalid public key size" }
        return if (salt != null && salt.isNotEmpty()) {
            CryptoUtils.sha1(publicKeyBytes + salt)
        } else {
            CryptoUtils.sha1(publicKeyBytes)
        }
    }
}
