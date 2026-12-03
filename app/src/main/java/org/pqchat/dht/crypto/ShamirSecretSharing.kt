package org.pqchat.dht.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.Base64
import java.util.zip.CRC32

/**
 * Threshold secret sharing over $GF(256)$ using the AES irreducible polynomial
 * $x^8 + x^4 + x^3 + x + 1$ (`0x11B`) for offline backup of a 32-byte Master Identity Seed.
 *
 * Security properties:
 * - Constant-time finite-field multiplication and inversion (no secret-dependent lookup tables).
 * - Zero cloud or DHT dependency: shares are encoded purely for offline QR/paper storage.
 * - Authenticated share framing with CRC32 and 4-byte SHA-256 `secretId` consistency check.
 */
object ShamirSecretSharing {

    /**
     * Expected byte length of the Master Identity Seed (`32` bytes).
     */
    const val MASTER_IDENTITY_SEED_SIZE = 32
    /**
     * Default Shamir reconstruction threshold `k` (`2` shares).
     */
    const val DEFAULT_THRESHOLD = 2
    /**
     * Default total number of generated shares `n` (`3` shares).
     */
    const val DEFAULT_TOTAL_SHARES = 3
    /**
     * Maximum secret payload size supported by binary share framing (`1024` bytes).
     */
    const val MAX_SECRET_SIZE = 1024
    /**
     * Fixed binary share header size in bytes (`14` bytes: magic + version + k + n + index + secretId + length).
     */
    const val SHARE_HEADER_SIZE = 14 // MAGIC(4) + VER(1) + k(1) + n(1) + idx(1) + secretId(4) + len(2)
    /**
     * Fixed binary share trailer size in bytes (`4`-byte CRC32 checksum).
     */
    const val SHARE_TRAILER_SIZE = 4 // CRC32(4)
    /**
     * URI-like prefix used when encoding Shamir shares into recovery QR strings.
     */
    const val QR_PREFIX = "PQCHAT-SSS-V1:"
    /**
     * Binary share framing protocol version (`0x01`).
     */
    const val SHARE_VERSION: Byte = 0x01

    private val SHARE_MAGIC = byteArrayOf(0x50, 0x51, 0x53, 0x53) // "PQSS"

    /**
     * Single threshold share bound to a secret commitment ([secretId]).
     */
    data class Share(
        /**
         * 1-based evaluation x-coordinate (`1..totalShares`) for this share.
         */
        val index: Int,
        /**
         * Minimum number of distinct shares `k` required to reconstruct the secret.
         */
        val threshold: Int,
        /**
         * Total number of shares `n` generated in this split set.
         */
        val totalShares: Int,
        /**
         * 4-byte truncated SHA-256 commitment identifying the shared secret.
         */
        val secretId: ByteArray,
        /**
         * Share y-coordinate bytes matching the length of the original secret.
         */
        val data: ByteArray
    ) {
        /**
         * Zeroes the sensitive share payload [data] in memory.
         */
        fun zero() {
            data.fill(0)
        }

        /**
         * Serializes this share into its CRC32-authenticated binary wire/backup format.
         */
        fun encodeBinary(): ByteArray {
            require(threshold in 2..255) { "Threshold must be in 2..255" }
            require(totalShares in threshold..255) { "Total shares must be in threshold..255" }
            require(index in 1..totalShares) { "Share index must be in 1..$totalShares" }
            require(secretId.size == 4) { "secretId must be 4 bytes" }
            require(data.size in 1..MAX_SECRET_SIZE) { "Share payload size must be in 1..$MAX_SECRET_SIZE" }

            val totalLen = SHARE_HEADER_SIZE + data.size + SHARE_TRAILER_SIZE
            val bb = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
            bb.put(SHARE_MAGIC)
            bb.put(SHARE_VERSION)
            bb.put(threshold.toByte())
            bb.put(totalShares.toByte())
            bb.put(index.toByte())
            bb.put(secretId)
            bb.putShort(data.size.toShort())
            bb.put(data)

            val rawWithoutCrc = bb.array()
            val crc = CRC32().apply { update(rawWithoutCrc, 0, totalLen - SHARE_TRAILER_SIZE) }.value.toInt()
            bb.putInt(crc)
            return bb.array()
        }

        /**
         * Encodes this share as a URL-safe Base64 string prefixed with [QR_PREFIX] for QR/paper backup.
         */
        fun encodeQrString(): String {
            val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(encodeBinary())
            return QR_PREFIX + encoded
        }

        /**
         * Compares two [Share] instances by metadata fields and byte-array content equality.
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Share) return false
            return index == other.index &&
                threshold == other.threshold &&
                totalShares == other.totalShares &&
                secretId.contentEquals(other.secretId) &&
                data.contentEquals(other.data)
        }

        /**
         * Computes a content-based hash code across all share parameters and byte arrays.
         */
        override fun hashCode(): Int {
            var result = index
            result = 31 * result + threshold
            result = 31 * result + totalShares
            result = 31 * result + secretId.contentHashCode()
            result = 31 * result + data.contentHashCode()
            return result
        }
    }

    // ==================== Constant-Time GF(256) Arithmetic ====================

    internal fun gfAdd(a: Int, b: Int): Int = (a xor b) and 0xFF

    internal fun gfMul(a: Int, b: Int): Int {
        var aa = a and 0xFF
        var bb = b and 0xFF
        var p = 0
        for (i in 0 until 8) {
            val bitMask = -(bb and 1)
            p = (p xor (aa and bitMask)) and 0xFF
            val hiMask = -((aa ushr 7) and 1)
            aa = ((aa shl 1) xor (0x1B and hiMask)) and 0xFF
            bb = bb ushr 1
        }
        return p and 0xFF
    }

    internal fun gfPow(base: Int, exp: Int): Int {
        require(exp >= 0) { "Exponent must be non-negative" }
        var res = 1
        var b = base and 0xFF
        var e = exp
        while (e > 0) {
            if ((e and 1) != 0) {
                res = gfMul(res, b)
            }
            b = gfMul(b, b)
            e = e ushr 1
        }
        return res and 0xFF
    }

    internal fun gfInv(a: Int): Int {
        val norm = a and 0xFF
        require(norm != 0) { "Zero has no multiplicative inverse in GF(256)" }
        return gfPow(norm, 254)
    }

    internal fun gfDiv(a: Int, b: Int): Int = gfMul(a, gfInv(b))

    // ==================== Secret Splitting & Reconstruction ====================

    /**
     * Derives a 16-character uppercase hexadecimal identity fingerprint from a 32-byte [masterSeed].
     */
    fun deriveIdentityFingerprint(masterSeed: ByteArray): String {
        require(masterSeed.size == MASTER_IDENTITY_SEED_SIZE) {
            "Master identity seed must be $MASTER_IDENTITY_SEED_SIZE bytes"
        }
        val tag = "PQCHAT_IDENTITY_FP_V1".toByteArray(Charsets.UTF_8)
        val input = ByteArray(tag.size + masterSeed.size)
        System.arraycopy(tag, 0, input, 0, tag.size)
        System.arraycopy(masterSeed, 0, input, tag.size, masterSeed.size)
        return try {
            val digest = CryptoUtils.sha256(input)
            CryptoUtils.toHex(digest.copyOf(8)).uppercase(java.util.Locale.US)
        } finally {
            input.fill(0)
        }
    }

    /**
     * Splits a 32-byte Master Identity Seed into [totalShares] Shamir shares requiring [threshold] to recover.
     */
    fun splitMasterIdentitySeed(
        masterSeed: ByteArray,
        threshold: Int = DEFAULT_THRESHOLD,
        totalShares: Int = DEFAULT_TOTAL_SHARES,
        random: SecureRandom = CryptoUtils.secureRandom
    ): List<Share> {
        require(masterSeed.size == MASTER_IDENTITY_SEED_SIZE) {
            "Master identity seed must be exactly $MASTER_IDENTITY_SEED_SIZE bytes"
        }
        return split(masterSeed, threshold, totalShares, random)
    }

    /**
     * Splits an arbitrary [secret] (`1..1024` bytes) into [totalShares] shares with threshold [threshold] over GF(256).
     */
    fun split(
        secret: ByteArray,
        threshold: Int = DEFAULT_THRESHOLD,
        totalShares: Int = DEFAULT_TOTAL_SHARES,
        random: SecureRandom = CryptoUtils.secureRandom
    ): List<Share> {
        require(secret.size in 1..MAX_SECRET_SIZE) {
            "Secret size must be in 1..$MAX_SECRET_SIZE bytes (got ${secret.size})"
        }
        require(threshold >= 2) { "Threshold must be at least 2 (got $threshold)" }
        require(totalShares in threshold..255) {
            "Total shares ($totalShares) must be between threshold ($threshold) and 255"
        }

        val secretId = CryptoUtils.sha256(secret).copyOf(4)
        val shareBuffers = Array(totalShares) { ByteArray(secret.size) }
        val coeffs = ByteArray(threshold - 1)

        try {
            for (byteIdx in secret.indices) {
                val a0 = secret[byteIdx].toInt() and 0xFF
                random.nextBytes(coeffs)

                for (xIdx in 0 until totalShares) {
                    val x = xIdx + 1
                    // Horner's evaluation: P(x) = a_0 + x*(a_1 + x*(a_2 + ...))
                    var y = 0
                    for (deg in (threshold - 2) downTo 0) {
                        val c = coeffs[deg].toInt() and 0xFF
                        y = gfAdd(gfMul(y, x), c)
                    }
                    y = gfAdd(gfMul(y, x), a0)
                    shareBuffers[xIdx][byteIdx] = y.toByte()
                }
            }
            return List(totalShares) { idx ->
                Share(
                    index = idx + 1,
                    threshold = threshold,
                    totalShares = totalShares,
                    secretId = secretId.copyOf(),
                    data = shareBuffers[idx]
                )
            }
        } finally {
            coeffs.fill(0)
        }
    }

    /**
     * Reconstructs and verifies a 32-byte Master Identity Seed from at least `k` compatible [shares].
     */
    fun combineMasterIdentitySeed(shares: List<Share>): ByteArray {
        val secret = combine(shares)
        if (secret.size != MASTER_IDENTITY_SEED_SIZE) {
            secret.fill(0)
            throw IllegalArgumentException(
                "Reconstructed secret size (${secret.size} B) does not match $MASTER_IDENTITY_SEED_SIZE B"
            )
        }
        return secret
    }

    /**
     * Reconstructs a secret from [shares] via Lagrange interpolation at zero, cross-checking redundant shares and `secretId`.
     */
    fun combine(shares: List<Share>): ByteArray {
        require(shares.size >= 2) { "At least 2 shares are required to reconstruct a secret" }

        val first = shares[0]
        val k = first.threshold
        val n = first.totalShares
        val secretLen = first.data.size
        require(k >= 2 && n in k..255) { "Invalid threshold parameters k=$k, n=$n" }
        require(secretLen in 1..MAX_SECRET_SIZE) { "Invalid share data length: $secretLen" }
        require(first.secretId.size == 4) { "Invalid secretId length" }
        require(shares.size >= k) { "Insufficient shares: need $k, got ${shares.size}" }

        val seenIndices = HashSet<Int>(shares.size)
        for (s in shares) {
            require(s.threshold == k && s.totalShares == n) { "Share threshold parameters do not match" }
            require(s.data.size == secretLen) { "Share data lengths do not match" }
            require(s.secretId.contentEquals(first.secretId)) {
                "Shares belong to different secrets (secretId mismatch)"
            }
            require(s.index in 1..n) { "Share index out of range: ${s.index}" }
            require(seenIndices.add(s.index)) { "Duplicate share index detected: ${s.index}" }
        }

        val primarySet = shares.subList(0, k)
        val reconstructed = interpolateAtZero(primarySet, secretLen)

        try {
            // Cross-check any redundant extra shares beyond k to detect tampering
            if (shares.size > k) {
                for (extraIdx in k until shares.size) {
                    val altSet = ArrayList<Share>(k)
                    altSet.addAll(primarySet.subList(0, k - 1))
                    altSet.add(shares[extraIdx])
                    val alt = interpolateAtZero(altSet, secretLen)
                    try {
                        if (!alt.contentEquals(reconstructed)) {
                            throw IllegalArgumentException(
                                "Inconsistent share #${shares[extraIdx].index}: shares do not lie on the same polynomial"
                            )
                        }
                    } finally {
                        alt.fill(0)
                    }
                }
            }

            val actualId = CryptoUtils.sha256(reconstructed).copyOf(4)
            if (!actualId.contentEquals(first.secretId)) {
                throw IllegalArgumentException("Reconstructed secret failed SHA-256 secretId verification")
            }
            return reconstructed
        } catch (t: Throwable) {
            reconstructed.fill(0)
            throw t
        }
    }

    private fun interpolateAtZero(shares: List<Share>, secretLen: Int): ByteArray {
        val k = shares.size
        val lagrangeCoeffs = IntArray(k)
        for (i in 0 until k) {
            val xi = shares[i].index
            var num = 1
            var den = 1
            for (m in 0 until k) {
                if (m == i) continue
                val xm = shares[m].index
                num = gfMul(num, xm)
                den = gfMul(den, gfAdd(xm, xi))
            }
            lagrangeCoeffs[i] = gfDiv(num, den)
        }

        val out = ByteArray(secretLen)
        for (byteIdx in 0 until secretLen) {
            var acc = 0
            for (i in 0 until k) {
                val yi = shares[i].data[byteIdx].toInt() and 0xFF
                acc = gfAdd(acc, gfMul(yi, lagrangeCoeffs[i]))
            }
            out[byteIdx] = acc.toByte()
        }
        return out
    }

    // ==================== Binary & QR Serialization ====================

    /**
     * Parses and CRC32-verifies a binary-encoded [Share] from [raw] bytes.
     */
    fun decodeBinary(raw: ByteArray): Share {
        require(raw.size >= SHARE_HEADER_SIZE + 1 + SHARE_TRAILER_SIZE) {
            "Share binary too short (${raw.size} bytes)"
        }
        val bb = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(4).also { bb.get(it) }
        require(magic.contentEquals(SHARE_MAGIC)) { "Invalid Shamir share magic" }

        val version = bb.get()
        require(version == SHARE_VERSION) { "Unsupported Shamir share version: $version" }

        val k = bb.get().toInt() and 0xFF
        val n = bb.get().toInt() and 0xFF
        val index = bb.get().toInt() and 0xFF
        val secretId = ByteArray(4).also { bb.get(it) }
        val dataLen = bb.short.toInt() and 0xFFFF

        require(k >= 2 && n in k..255) { "Invalid Shamir share parameters: k=$k, n=$n" }
        require(index in 1..n) { "Invalid Shamir share index: $index (n=$n)" }
        require(dataLen in 1..MAX_SECRET_SIZE) { "Invalid Shamir data length: $dataLen" }
        require(raw.size == SHARE_HEADER_SIZE + dataLen + SHARE_TRAILER_SIZE) {
            "Unexpected share frame length: ${raw.size}"
        }

        val data = ByteArray(dataLen).also { bb.get(it) }
        val expectedCrc = bb.int
        val actualCrc = CRC32().apply { update(raw, 0, SHARE_HEADER_SIZE + dataLen) }.value.toInt()
        require(actualCrc == expectedCrc) { "Shamir share CRC32 checksum mismatch" }

        return Share(
            index = index,
            threshold = k,
            totalShares = n,
            secretId = secretId,
            data = data
        )
    }

    /**
     * Decodes a [QR_PREFIX]-prefixed Base64 QR recovery string into a verified [Share].
     */
    fun decodeQrString(text: String): Share {
        val trimmed = text.trim()
        require(trimmed.startsWith(QR_PREFIX)) { "Missing $QR_PREFIX header in recovery QR string" }
        val encoded = trimmed.removePrefix(QR_PREFIX).trim()
        val raw = try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (_: Exception) {
            Base64.getDecoder().decode(encoded)
        }
        return decodeBinary(raw)
    }
}
