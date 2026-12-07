package org.pqchat.dht.crypto

import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyGenerationParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyPairGenerator
import org.bouncycastle.pqc.crypto.sqisign.SQIsignParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPrivateKeyParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignPublicKeyParameters
import org.bouncycastle.pqc.crypto.sqisign.SQIsignSigner

/**
 * Average timings from a local SQIsign Level 3 benchmark.
 *
 * @property iterations Number of measured iterations.
 * @property avgKeyGenMs Mean key-pair generation time in milliseconds.
 * @property avgSignMs Mean signing time in milliseconds.
 * @property avgVerifyMs Mean signature verification time in milliseconds.
 */
data class SqiSignBenchmarkResult(
    val iterations: Int,
    val avgKeyGenMs: Double,
    val avgSignMs: Double,
    val avgVerifyMs: Double
) {
    /** Formats mean key generation, signing, and verification times for UI display. */
    fun formatSummary(): String = String.format(
        Locale.US,
        "Avg KeyGen: %.0f ms, Sign: %.0f ms, Verify: %.1f ms (%d runs)",
        avgKeyGenMs,
        avgSignMs,
        avgVerifyMs,
        iterations
    )
}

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

    /** Measures mean key generation, signing, and verification times on [Dispatchers.Default]. */
    suspend fun runBenchmark(iterations: Int = 5): SqiSignBenchmarkResult = withContext(Dispatchers.Default) {
        require(iterations > 0) { "Benchmark iterations must be positive" }
        val message = "PQChat SQIsign Level 3 benchmark payload".toByteArray(Charsets.UTF_8)
        var keyGenNanos = 0L
        var signNanos = 0L
        var verifyNanos = 0L

        repeat(iterations) {
            ensureActive()
            var keyPair: ByteArray? = null
            try {
                val keyGenStart = System.nanoTime()
                val generated = generateKeyPair()
                keyGenNanos += System.nanoTime() - keyGenStart
                keyPair = generated

                ensureActive()
                val signStart = System.nanoTime()
                val signature = sign(generated, message)
                signNanos += System.nanoTime() - signStart

                val pubKey = publicKey(generated)
                ensureActive()
                val verifyStart = System.nanoTime()
                check(verify(pubKey, message, signature)) { "SQIsign benchmark signature verification failed" }
                verifyNanos += System.nanoTime() - verifyStart
            } finally {
                keyPair?.fill(0)
            }
        }

        val divisor = iterations * 1_000_000.0
        SqiSignBenchmarkResult(
            iterations = iterations,
            avgKeyGenMs = keyGenNanos / divisor,
            avgSignMs = signNanos / divisor,
            avgVerifyMs = verifyNanos / divisor
        )
    }
}
