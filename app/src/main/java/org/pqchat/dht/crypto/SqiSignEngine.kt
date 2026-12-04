package org.pqchat.dht.crypto

import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyGenerationParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyPairGenerator
import org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPrivateKeyParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPublicKeyParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignSigner

/** Detached SQIsign Level 3 signatures for direct text frames. */
object SqiSignEngine {
    /** Size of the encoded SQIsign Level 3 public key in bytes. */
    const val PUBLIC_KEY_SIZE = 97
    /** Size of a detached SQIsign Level 3 signature in bytes. */
    const val SIGNATURE_SIZE = 224
    private const val PRIVATE_KEY_SIZE = 529
    private val parameters = SQIsignParameters.sqisign_lvl3

    /** Returns the private encoding followed by the public key. The caller must wipe it after use. */
    fun generateKeyPair(): ByteArray {
        val generator = SQIsignKeyPairGenerator()
        generator.init(SQIsignKeyGenerationParameters(CryptoUtils.secureRandom, parameters))
        val keys = generator.generateKeyPair()
        val privateKey = (keys.private as SQIsignPrivateKeyParameters).encoded
        return try {
            check(privateKey.size == PRIVATE_KEY_SIZE)
            privateKey + (keys.public as SQIsignPublicKeyParameters).encoded
        } finally {
            privateKey.fill(0)
        }
    }

    /** Returns the public portion of a stored key pair. */
    fun publicKey(keyPair: ByteArray): ByteArray {
        require(keyPair.size == PRIVATE_KEY_SIZE + PUBLIC_KEY_SIZE)
        return keyPair.copyOfRange(PRIVATE_KEY_SIZE, keyPair.size)
    }

    /** Signs [message] using the private portion of [keyPair]. */
    fun sign(keyPair: ByteArray, message: ByteArray): ByteArray {
        require(keyPair.size == PRIVATE_KEY_SIZE + PUBLIC_KEY_SIZE)
        val privateBytes = keyPair.copyOf(PRIVATE_KEY_SIZE)
        return try {
            val key = SQIsignPrivateKeyParameters(parameters, privateBytes)
            val signer = SQIsignSigner()
            signer.init(true, ParametersWithRandom(key, CryptoUtils.secureRandom))
            signer.generateSignature(message).also { check(it.size == SIGNATURE_SIZE) }
        } finally {
            privateBytes.fill(0)
        }
    }

    /** Verifies an exact-length detached signature and rejects malformed key or signature bytes. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) return false
        return try {
            val signer = SQIsignSigner()
            signer.init(false, SQIsignPublicKeyParameters(parameters, publicKey))
            signer.verifySignature(message, signature)
        } catch (_: RuntimeException) {
            false
        }
    }
}
