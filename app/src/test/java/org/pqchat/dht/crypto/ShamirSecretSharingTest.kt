package org.pqchat.dht.crypto

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/**
 * Unit tests for [ShamirSecretSharing] over $GF(256)$ ($k=2, n=3$ default scheme
 * for offline 32-byte Master Identity Seed recovery QR codes).
 */
class ShamirSecretSharingTest {

    @Test
    fun `GF(256) field axioms and multiplicative inverses hold for all non-zero elements`() {
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.gfInv(0)
        }
        for (a in 1..255) {
            val inv = ShamirSecretSharing.gfInv(a)
            assertEquals(1, ShamirSecretSharing.gfMul(a, inv), "a * a^-1 != 1 for a=$a")
            assertEquals(0, ShamirSecretSharing.gfAdd(a, a), "a + a != 0 in char 2")
            assertEquals(a, ShamirSecretSharing.gfMul(a, 1))
            assertEquals(0, ShamirSecretSharing.gfMul(a, 0))
            assertEquals(1, ShamirSecretSharing.gfDiv(a, a))
        }
        // Spot-check AES GF(256) known product: 0x57 * 0x83 == 0xC1
        assertEquals(0xC1, ShamirSecretSharing.gfMul(0x57, 0x83))
    }

    @Test
    fun `2-of-3 split and combine reconstructs exact 32-byte Master Identity Seed for every pair`() {
        val masterSeed = CryptoUtils.secureRandomBytes(ShamirSecretSharing.MASTER_IDENTITY_SEED_SIZE)
        val shares = ShamirSecretSharing.splitMasterIdentitySeed(masterSeed)
        assertEquals(3, shares.size)

        // Single share reveals nothing and must not equal original seed
        for (s in shares) {
            assertTrue(s.index in 1..3)
            assertEquals(2, s.threshold)
            assertEquals(3, s.totalShares)
            assertEquals(32, s.data.size)
            assertFalse(s.data.contentEquals(masterSeed))
            assertThrows(IllegalArgumentException::class.java) {
                ShamirSecretSharing.combineMasterIdentitySeed(listOf(s))
            }
        }

        // Duplicate share must be rejected
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.combineMasterIdentitySeed(listOf(shares[0], shares[0]))
        }

        // Every 2-of-3 subset and full 3-of-3 subset reconstructs identically
        val subsets = listOf(
            listOf(shares[0], shares[1]),
            listOf(shares[0], shares[2]),
            listOf(shares[1], shares[2]),
            listOf(shares[2], shares[0]),
            shares
        )
        for (subset in subsets) {
            val recovered = ShamirSecretSharing.combineMasterIdentitySeed(subset)
            assertArrayEquals(masterSeed, recovered)
        }
    }

    @Test
    fun `edge seeds (all-zeros, all-FF) and 100 random seeds plus 3-of-5 generalize cleanly`() {
        val deterministic = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(42L) }
        val seeds = mutableListOf(
            ByteArray(32) { 0x00 },
            ByteArray(32) { 0xFF.toByte() }
        )
        repeat(100) {
            seeds.add(ByteArray(32).also { deterministic.nextBytes(it) })
        }

        for (seed in seeds) {
            val shares = ShamirSecretSharing.splitMasterIdentitySeed(seed, random = deterministic)
            assertArrayEquals(seed, ShamirSecretSharing.combineMasterIdentitySeed(listOf(shares[0], shares[2])))
        }

        // General threshold k=3, n=5 check
        val secret = CryptoUtils.secureRandomBytes(48)
        val shares3of5 = ShamirSecretSharing.split(secret, threshold = 3, totalShares = 5)
        assertEquals(5, shares3of5.size)
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.combine(listOf(shares3of5[0], shares3of5[1]))
        }
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares3of5[1], shares3of5[3], shares3of5[4])))
    }

    @Test
    fun `binary and QR serialization validate CRC32, secretId consistency, and memory wiping`() {
        val seedA = CryptoUtils.secureRandomBytes(32)
        val seedB = CryptoUtils.secureRandomBytes(32)
        val sharesA = ShamirSecretSharing.splitMasterIdentitySeed(seedA)
        val sharesB = ShamirSecretSharing.splitMasterIdentitySeed(seedB)

        val qrStrings = sharesA.map { it.encodeQrString() }
        for (qr in qrStrings) {
            assertTrue(qr.startsWith(ShamirSecretSharing.QR_PREFIX))
        }

        val parsed1 = ShamirSecretSharing.decodeQrString(qrStrings[0])
        val parsed3 = ShamirSecretSharing.decodeQrString(qrStrings[2])
        assertArrayEquals(seedA, ShamirSecretSharing.combineMasterIdentitySeed(listOf(parsed1, parsed3)))

        // Reject missing QR prefix or corrupted binary CRC32
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.decodeQrString("WRONG:" + qrStrings[0])
        }
        val bin = sharesA[1].encodeBinary()
        bin[bin.size - 1] = (bin[bin.size - 1].toInt() xor 0xFF).toByte()
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.decodeBinary(bin)
        }

        // Reject mixing shares from two different Master Identity Seeds
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.combineMasterIdentitySeed(listOf(sharesA[0], sharesB[1]))
        }

        // Reject tampered redundant share when combining all 3
        val tampered3 = sharesA[2].copy(
            data = sharesA[2].data.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        )
        assertThrows(IllegalArgumentException::class.java) {
            ShamirSecretSharing.combineMasterIdentitySeed(listOf(sharesA[0], sharesA[1], tampered3))
        }

        // Fingerprint determinism and Share.zero() hygiene
        val fp1 = ShamirSecretSharing.deriveIdentityFingerprint(seedA)
        val fp2 = ShamirSecretSharing.deriveIdentityFingerprint(seedB)
        assertEquals(16, fp1.length)
        assertNotEquals(fp1, fp2)

        parsed1.zero()
        assertTrue(parsed1.data.all { it == 0.toByte() })
    }
}
