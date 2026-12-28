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
 * Parameter-set metadata for SQIsign Level III across NIST Round 2/3 revisions.
 *
 * SQIsign remains an experimental candidate in the NIST Additional Digital Signature Schemes
 * standardization process (Round 3). Note that `org.bouncycastle:bcprov-jdk18on:1.87` ships
 * SQIsign **v2.0** (`97/224/529`), whereas the SQIsign **3.0** specification (`2026-09-01`,
 * `129/306/417`) is not yet available in a stable Maven Central release of Bouncy Castle.
 *
 * @property wireId Single-byte cryptographic parameter version identifier carried on the wire.
 * @property specVersion Human-readable specification version tag.
 * @property publicKeySize Encoded public key length in bytes.
 * @property signatureSize Detached bare signature length in bytes.
 * @property privateKeySize Encoded private key length in bytes.
 */
enum class SqiSignParamSet(
    val wireId: Byte,
    val specVersion: String,
    val publicKeySize: Int,
    val signatureSize: Int,
    val privateKeySize: Int
) {
    /** SQIsign v2.0 Level III (`pk=97 B`, `sig=224 B`, `sk=529 B`), bundled in Bouncy Castle 1.87. */
    V2_0_LVL3(
        wireId = 0x02,
        specVersion = "SQIsign-v2.0-lvl3",
        publicKeySize = 97,
        signatureSize = 224,
        privateKeySize = 529
    ),

    /** SQIsign v3.0 Level III (`pk=129 B`, `sig=306 B`, `sk=417 B`, NIST Round 3 `2026-09-01`, `p500_27`). */
    V3_0_LVL3(
        wireId = 0x03,
        specVersion = "SQIsign-v3.0-lvl3",
        publicKeySize = 129,
        signatureSize = 306,
        privateKeySize = 417
    );

    /** Keypair byte length (`privateKeySize + publicKeySize`). */
    val keyPairSize: Int get() = privateKeySize + publicKeySize

    /** Lookup helpers for [SqiSignParamSet]. */
    companion object {
        /** Resolves a [SqiSignParamSet] from its single-byte wire [id], or `null` if unknown. */
        fun fromWireId(id: Byte): SqiSignParamSet? = entries.firstOrNull { it.wireId == id }
    }
}

/**
 * Average timings and heap usage deltas from a local SQIsign Level III benchmark.
 *
 * @property iterations Number of measured iterations.
 * @property avgKeyGenMs Mean key-pair generation time in milliseconds.
 * @property avgSignMs Mean signing time in milliseconds.
 * @property avgVerifyMs Mean signature verification time in milliseconds.
 * @property avgKeyGenHeapDeltaBytes Mean non-negative JVM heap delta during key generation in bytes.
 * @property avgSignHeapDeltaBytes Mean non-negative JVM heap delta during signing in bytes.
 * @property avgVerifyHeapDeltaBytes Mean non-negative JVM heap delta during verification in bytes.
 * @property peakHeapUsedBytes Maximum observed JVM heap usage during the benchmark run in bytes.
 */
data class SqiSignBenchmarkResult(
    val iterations: Int,
    val avgKeyGenMs: Double,
    val avgSignMs: Double,
    val avgVerifyMs: Double,
    val avgKeyGenHeapDeltaBytes: Long = 0L,
    val avgSignHeapDeltaBytes: Long = 0L,
    val avgVerifyHeapDeltaBytes: Long = 0L,
    val peakHeapUsedBytes: Long = 0L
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

/**
 * Detached SQIsign Level III signatures for direct text frames and versioned hybrid revocations.
 *
 * SQIsign is an experimental NIST Round 3 additional-signature candidate. This wrapper delegates
 * strictly to Bouncy Castle's verified implementation and never self-implements SQIsign primitives.
 */
object SqiSignEngine {
    /** Size of the legacy v1 (SQIsign v2.0 Level III) encoded public key in bytes (`97` bytes). */
    const val PUBLIC_KEY_SIZE = 97

    /** Size of the legacy v1 (SQIsign v2.0 Level III) detached signature in bytes (`224` bytes). */
    const val SIGNATURE_SIZE = 224

    /** Size of the legacy v1 (SQIsign v2.0 Level III) encoded private key in bytes (`529` bytes). */
    private const val PRIVATE_KEY_SIZE = 529

    private val parameters = SQIsignParameters.sqisign_lvl3

    /**
     * Parameter set actually implemented by the runtime Bouncy Castle library, inspected dynamically
     * from [SQIsignParameters.sqisign_lvl3].
     */
    val activeParamSet: SqiSignParamSet = resolveActiveParamSet(parameters)

    private fun resolveActiveParamSet(params: SQIsignParameters): SqiSignParamSet = when {
        params.publicKeyLength == SqiSignParamSet.V3_0_LVL3.publicKeySize &&
            params.signatureLength == SqiSignParamSet.V3_0_LVL3.signatureSize &&
            params.privateKeyLength == SqiSignParamSet.V3_0_LVL3.privateKeySize -> SqiSignParamSet.V3_0_LVL3

        params.publicKeyLength == SqiSignParamSet.V2_0_LVL3.publicKeySize &&
            params.signatureLength == SqiSignParamSet.V2_0_LVL3.signatureSize &&
            params.privateKeyLength == SqiSignParamSet.V2_0_LVL3.privateKeySize -> SqiSignParamSet.V2_0_LVL3

        else -> error(
            "Unsupported Bouncy Castle SQIsign Level III dimensions: " +
                "pk=${params.publicKeyLength}, sig=${params.signatureLength}, sk=${params.privateKeyLength}"
        )
    }

    /** Returns `true` when the runtime library implements SQIsign v3.0 Level III (`129/306/417`). */
    fun isSqisign30Available(): Boolean = activeParamSet == SqiSignParamSet.V3_0_LVL3

    /** Returns `true` if [paramSet] is backed by the runtime Bouncy Castle library. */
    fun isParamSetSupportedAtRuntime(paramSet: SqiSignParamSet): Boolean = paramSet == activeParamSet

    private fun requireSupported(paramSet: SqiSignParamSet) {
        if (!isParamSetSupportedAtRuntime(paramSet)) {
            throw UnsupportedOperationException(
                "${paramSet.specVersion} (${paramSet.publicKeySize}/${paramSet.signatureSize}/${paramSet.privateKeySize} B) " +
                    "is not available in runtime Bouncy Castle (active: ${activeParamSet.specVersion}). " +
                    "Upgrade to a stable Bouncy Castle release implementing SQIsign 3.0."
            )
        }
    }

    /** Returns the private encoding followed by the public key for the active parameter set. Caller must wipe it. */
    fun generateKeyPair(): ByteArray = generateKeyPair(activeParamSet)

    /** Returns `privateKey || publicKey` for [paramSet], failing closed if unsupported at runtime. */
    fun generateKeyPair(paramSet: SqiSignParamSet): ByteArray {
        requireSupported(paramSet)
        val generator = SQIsignKeyPairGenerator()
        generator.init(SQIsignKeyGenerationParameters(CryptoUtils.secureRandom, parameters))
        val keys = generator.generateKeyPair()
        val privateKey = (keys.private as SQIsignPrivateKeyParameters).encoded
        val publicKey = (keys.public as SQIsignPublicKeyParameters).encoded
        return try {
            check(privateKey.size == paramSet.privateKeySize) {
                "Unexpected SQIsign private key size: ${privateKey.size}, expected ${paramSet.privateKeySize}"
            }
            check(publicKey.size == paramSet.publicKeySize) {
                "Unexpected SQIsign public key size: ${publicKey.size}, expected ${paramSet.publicKeySize}"
            }
            privateKey + publicKey
        } finally {
            privateKey.fill(0)
        }
    }

    /** Returns the public portion of a stored key pair for the active parameter set. */
    fun publicKey(keyPair: ByteArray): ByteArray = publicKey(activeParamSet, keyPair)

    /** Returns the public portion of a stored key pair encoded for [paramSet]. */
    fun publicKey(paramSet: SqiSignParamSet, keyPair: ByteArray): ByteArray {
        require(keyPair.size == paramSet.keyPairSize) {
            "Invalid ${paramSet.specVersion} key pair size: ${keyPair.size}, expected ${paramSet.keyPairSize}"
        }
        return keyPair.copyOfRange(paramSet.privateKeySize, keyPair.size)
    }

    /** Signs [message] using the private portion of [keyPair] with the active parameter set. */
    fun sign(keyPair: ByteArray, message: ByteArray): ByteArray = sign(activeParamSet, keyPair, message)

    /** Signs [message] using the private portion of [keyPair] under [paramSet], failing closed if unsupported. */
    fun sign(paramSet: SqiSignParamSet, keyPair: ByteArray, message: ByteArray): ByteArray {
        requireSupported(paramSet)
        require(keyPair.size == paramSet.keyPairSize) {
            "Invalid ${paramSet.specVersion} key pair size: ${keyPair.size}, expected ${paramSet.keyPairSize}"
        }
        val privateBytes = keyPair.copyOf(paramSet.privateKeySize)
        return try {
            val key = SQIsignPrivateKeyParameters(parameters, privateBytes)
            val signer = SQIsignSigner()
            signer.init(true, ParametersWithRandom(key, CryptoUtils.secureRandom))
            signer.generateSignature(message).also {
                check(it.size == paramSet.signatureSize) {
                    "Unexpected SQIsign signature size: ${it.size}, expected ${paramSet.signatureSize}"
                }
            }
        } finally {
            privateBytes.fill(0)
        }
    }

    /** Verifies an exact-length detached signature under the active parameter set. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean = verify(activeParamSet, publicKey, message, signature)

    /**
     * Verifies an exact-length detached signature under [paramSet].
     * Fails closed (`false`) if [paramSet] is unavailable at runtime or if any length/bytes are invalid.
     */
    fun verify(
        paramSet: SqiSignParamSet,
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray
    ): Boolean {
        if (!isParamSetSupportedAtRuntime(paramSet)) return false
        if (publicKey.size != paramSet.publicKeySize || signature.size != paramSet.signatureSize) return false
        return try {
            val signer = SQIsignSigner()
            signer.init(false, SQIsignPublicKeyParameters(parameters, publicKey))
            signer.verifySignature(message, signature)
        } catch (_: RuntimeException) {
            false
        }
    }

    /** Measures mean key generation, signing, verification times, and JVM heap usage deltas on [Dispatchers.Default]. */
    suspend fun runBenchmark(iterations: Int = 5): SqiSignBenchmarkResult = withContext(Dispatchers.Default) {
        require(iterations > 0) { "Benchmark iterations must be positive" }
        val message = "PQChat SQIsign Level 3 benchmark payload".toByteArray(Charsets.UTF_8)
        val runtime = Runtime.getRuntime()
        fun usedHeapBytes(): Long = runtime.totalMemory() - runtime.freeMemory()

        var keyGenNanos = 0L
        var signNanos = 0L
        var verifyNanos = 0L
        var keyGenHeapSum = 0L
        var signHeapSum = 0L
        var verifyHeapSum = 0L
        var peakHeap = usedHeapBytes()

        repeat(iterations) {
            ensureActive()
            var keyPair: ByteArray? = null
            var signature: ByteArray? = null
            var pubKey: ByteArray? = null
            try {
                val heapBeforeKeyGen = usedHeapBytes()
                val keyGenStart = System.nanoTime()
                val generated = generateKeyPair()
                keyGenNanos += System.nanoTime() - keyGenStart
                val heapAfterKeyGen = usedHeapBytes()
                keyGenHeapSum += maxOf(0L, heapAfterKeyGen - heapBeforeKeyGen)
                peakHeap = maxOf(peakHeap, heapAfterKeyGen)
                keyPair = generated

                ensureActive()
                val heapBeforeSign = usedHeapBytes()
                val signStart = System.nanoTime()
                val sig = sign(generated, message)
                signNanos += System.nanoTime() - signStart
                val heapAfterSign = usedHeapBytes()
                signHeapSum += maxOf(0L, heapAfterSign - heapBeforeSign)
                peakHeap = maxOf(peakHeap, heapAfterSign)
                signature = sig

                val pk = publicKey(generated)
                pubKey = pk
                ensureActive()
                val heapBeforeVerify = usedHeapBytes()
                val verifyStart = System.nanoTime()
                check(verify(pk, message, sig)) { "SQIsign benchmark signature verification failed" }
                verifyNanos += System.nanoTime() - verifyStart
                val heapAfterVerify = usedHeapBytes()
                verifyHeapSum += maxOf(0L, heapAfterVerify - heapBeforeVerify)
                peakHeap = maxOf(peakHeap, heapAfterVerify)
            } finally {
                keyPair?.fill(0)
                signature?.fill(0)
                pubKey?.fill(0)
            }
        }

        val divisor = iterations * 1_000_000.0
        SqiSignBenchmarkResult(
            iterations = iterations,
            avgKeyGenMs = keyGenNanos / divisor,
            avgSignMs = signNanos / divisor,
            avgVerifyMs = verifyNanos / divisor,
            avgKeyGenHeapDeltaBytes = keyGenHeapSum / iterations,
            avgSignHeapDeltaBytes = signHeapSum / iterations,
            avgVerifyHeapDeltaBytes = verifyHeapSum / iterations,
            peakHeapUsedBytes = peakHeap
        )
    }
}
