package org.pqchat.dht.crypto

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.util.test.FixedSecureRandom
import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.protocol.KeyRevocationManager
import java.math.BigInteger
import java.security.KeyFactory
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPrivateKeySpec
import java.security.spec.XECPublicKeySpec
import java.util.Properties
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Independent cryptographic conformance and QR-bound key revocation tests:
 *  1. Published RFC 7748 Section 6.1 X25519 test vectors (byte-for-byte across Bouncy Castle & JDK SunEC)
 *  2. Independent NIST ACVP FIPS 203 ML-KEM-512 deterministic KeyGen / Encap / Decap & implicit rejection vectors
 *  3. Cross-implementation hybrid handshake transcript verification (Bouncy Castle HybridKemEngine vs independent JDK SunEC + JCA HKDF-SHA512)
 *  4. QR-bound key revocation: binding recovery key to first verified QR, new epoch transition, stale revocation rejection,
 *     and group member returning after an offline period.
 */
class AcvpVectorsAndKeyRevocationTest {

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(" ", "").replace("\n", "")
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    /** Independent JCA HKDF-SHA512 implementation (does not call PQChat's HkdfSha512). */
    private fun independentHkdfSha512(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
        val macExtract = Mac.getInstance("HmacSHA512")
        macExtract.init(SecretKeySpec(salt, "HmacSHA512"))
        val prk = macExtract.doFinal(ikm)

        val macExpand = Mac.getInstance("HmacSHA512")
        macExpand.init(SecretKeySpec(prk, "HmacSHA512"))
        macExpand.update(info)
        macExpand.update(0x01.toByte())
        return macExpand.doFinal().copyOf(length)
    }

    /** Independent JDK SunEC X25519 agreement (second implementation vs Bouncy Castle). */
    private fun jdkSunEcX25519(privateKeyBytes: ByteArray, peerPublicKeyBytes: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("X25519")
        val privKey = kf.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, privateKeyBytes))
        // RFC 7748 u-coordinate is little-endian; XECPublicKeySpec expects unsigned BigInteger
        val reversed = peerPublicKeyBytes.reversedArray()
        reversed[0] = (reversed[0].toInt() and 0x7F).toByte()
        val u = BigInteger(1, reversed)
        val pubKey = kf.generatePublic(XECPublicKeySpec(NamedParameterSpec.X25519, u))
        val ka = KeyAgreement.getInstance("X25519")
        ka.init(privKey)
        ka.doPhase(pubKey, true)
        return ka.generateSecret()
    }

    @Test
    fun `RFC 7748 section 6_1 X25519 published test vectors match byte-for-byte in both Bouncy Castle and JDK SunEC`() {
        // Published RFC 7748 Section 6.1 vectors
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePubExpected = hexToBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPubExpected = hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val sharedExpected = hexToBytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

        // 1. Bouncy Castle X25519
        val bcAlicePriv = X25519PrivateKeyParameters(alicePriv, 0)
        val bcBobPriv = X25519PrivateKeyParameters(bobPriv, 0)
        assertArrayEquals("BC Alice X25519 pubkey mismatch", alicePubExpected, bcAlicePriv.generatePublicKey().encoded)
        assertArrayEquals("BC Bob X25519 pubkey mismatch", bobPubExpected, bcBobPriv.generatePublicKey().encoded)

        val bcSharedAB = ByteArray(32)
        X25519Agreement().apply { init(bcAlicePriv); calculateAgreement(X25519PublicKeyParameters(bobPubExpected, 0), bcSharedAB, 0) }
        val bcSharedBA = ByteArray(32)
        X25519Agreement().apply { init(bcBobPriv); calculateAgreement(X25519PublicKeyParameters(alicePubExpected, 0), bcSharedBA, 0) }
        assertArrayEquals("RFC 7748 shared secret mismatch (BC A->B)", sharedExpected, bcSharedAB)
        assertArrayEquals("RFC 7748 shared secret mismatch (BC B->A)", sharedExpected, bcSharedBA)

        // 2. Independent JDK SunEC X25519
        val jdkSharedAB = jdkSunEcX25519(alicePriv, bobPubExpected)
        val jdkSharedBA = jdkSunEcX25519(bobPriv, alicePubExpected)
        assertArrayEquals("RFC 7748 shared secret mismatch (JDK A->B)", sharedExpected, jdkSharedAB)
        assertArrayEquals("RFC 7748 shared secret mismatch (JDK B->A)", sharedExpected, jdkSharedBA)
    }

    private val vectors = Properties().apply {
        checkNotNull(AcvpVectorsAndKeyRevocationTest::class.java.getResourceAsStream("/kat.properties")).use { load(it) }
    }

    private fun vector(name: String): ByteArray = hexToBytes(vectors.getProperty(name))

    @Test
    fun `NIST ACVP FIPS 203 ML-KEM-512 deterministic vectors match byte-for-byte`() {
        val kg = MLKEMKeyPairGenerator()
        val random = FixedSecureRandom(arrayOf(vector("keygen.d"), vector("keygen.z")))
        kg.init(MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_512))
        val pair = kg.generateKeyPair()
        assertArrayEquals(vector("keygen.ek"), (pair.public as MLKEMPublicKeyParameters).encoded)
        assertArrayEquals(vector("keygen.dk"), (pair.private as MLKEMPrivateKeyParameters).encoded)

        // ACVP uses a separate key pair for the encapsulation example.
        val pk = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_512, vector("encap.ek"))
        val result = MLKEMGenerator.internalGenerateEncapsulated(pk, vector("encap.m"))
        assertArrayEquals(vector("encap.c"), result.encapsulation)
        assertArrayEquals(vector("encap.k"), result.secret)
        for (case in listOf("encap", "reject")) {
            val actual = MLKemEngine.decapsulate(vector("$case.dk"), vector("$case.c"))
            assertArrayEquals(vector("$case.k"), actual)
        }
        for (size in listOf(767, 769)) {
            assertThrows(IllegalArgumentException::class.java) {
                MLKemEngine.decapsulate(vector("encap.dk"), vector("encap.c").copyOf(size))
            }
        }
    }

    @Test
    fun `RFC 7748 section 5_2 one X25519 iteration`() {
        val base = ByteArray(32).apply { this[0] = 9 }
        val expected = hexToBytes("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        assertArrayEquals(expected, jdkSunEcX25519(base, base))
        val actual = ByteArray(32)
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(base, 0))
        agreement.calculateAgreement(X25519PublicKeyParameters(base, 0), actual, 0)
        assertArrayEquals(expected, actual)
    }

    @Test
    fun `RFC 8032 section 7_1 Ed25519 test 1 and malformed encodings`() {
        val seed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val pk = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature = hexToBytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        val empty = byteArrayOf()
        assertArrayEquals(pk, Ed25519Engine.generateKeyPairFromSeed(seed).publicKey)
        assertArrayEquals(signature, Ed25519Engine.sign(seed, empty))
        assertTrue(Ed25519Engine.verify(pk, empty, signature))
        assertFalse(Ed25519Engine.verify(pk, byteArrayOf(1), signature))
        assertFalse(Ed25519Engine.verify(pk.copyOf(31), empty, signature))
        assertFalse(Ed25519Engine.verify(pk, empty, signature.copyOf(65)))
    }

    @Test
    fun `Wycheproof HKDF SHA512 case 23 spans two blocks with empty salt`() {
        val expected = vector("hkdf.okm")
        for (salt in listOf(null, byteArrayOf())) {
            val actual = HkdfSha512.derive(salt, vector("hkdf.ikm"), vector("hkdf.info"), 80)
            assertArrayEquals(expected, actual)
        }
        assertThrows(IllegalArgumentException::class.java) {
            HkdfSha512.expand(ByteArray(64), byteArrayOf(), 255 * 64 + 1)
        }
    }

    @Test
    fun `hybrid handshake transcript matches byte-for-byte across two independent implementations`() {
        // Alice (Implementation 1: Bouncy Castle HybridKemEngine) generates hybrid keypair
        val aliceKp = HybridKemEngine.generateKeyPair()
        val initSeed = CryptoUtils.secureRandomBytes(32)

        // Bob (Implementation 2: independent ML-KEM-512 + JDK SunEC X25519 + JCA HmacSHA512 HKDF)
        val mlKemEnc = MLKemEngine.encapsulate(aliceKp.mlKemPublicKey)
        val bobXPrivBytes = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobXPubBytes = hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val ssEcdhJdk = jdkSunEcX25519(bobXPrivBytes, aliceKp.x25519PublicKey)

        val combinedCt = mlKemEnc.ciphertext + bobXPubBytes
        assertEquals(HybridKemEngine.HYBRID_CIPHERTEXT_SIZE, combinedCt.size)
        val transcriptPkCt = aliceKp.combinedPublicKey + combinedCt
        val hybridInfo = "Hybrid_X25519_MLKEM512_v3".toByteArray(Charsets.UTF_8) + CryptoUtils.sha256(transcriptPkCt)
        val bobCombinedSecret = independentHkdfSha512(
            salt = ssEcdhJdk,
            ikm = mlKemEnc.sharedSecret,
            info = hybridInfo,
            length = 32
        )

        // Alice decapsulates with PQChat's HybridKemEngine
        val aliceCombinedSecret = HybridKemEngine.decapsulate(
            mlKemPrivateKey = aliceKp.mlKemPrivateKey,
            x25519PrivateKey = aliceKp.x25519PrivateKey,
            combinedCiphertext = combinedCt,
            combinedPublicKey = aliceKp.combinedPublicKey
        )
        assertArrayEquals(
            "Hybrid shared secret must match byte-for-byte between Bouncy Castle and independent JDK SunEC+JCA",
            bobCombinedSecret,
            aliceCombinedSecret
        )

        // Transcript hash binding (pkA || ct || initSeed || ss) must match byte-for-byte
        val transcriptAlice = CryptoUtils.sha256(aliceKp.combinedPublicKey + combinedCt + initSeed + aliceCombinedSecret)
        val transcriptBob = CryptoUtils.sha256(aliceKp.combinedPublicKey + combinedCt + initSeed + bobCombinedSecret)
        assertArrayEquals("Hybrid handshake transcript hash mismatch", transcriptBob, transcriptAlice)

        // Mismatched combinedPublicKey supplied to decapsulate must be rejected
        val wrongPk = aliceKp.combinedPublicKey.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertThrows(IllegalArgumentException::class.java) {
            HybridKemEngine.decapsulate(
                mlKemPrivateKey = aliceKp.mlKemPrivateKey,
                x25519PrivateKey = aliceKp.x25519PrivateKey,
                combinedCiphertext = combinedCt,
                combinedPublicKey = wrongPk
            )
        }
    }

    @Test
    fun `HybridKemEngine rejects all RFC 7748 low-order X25519 points and binds (pk, ct) into combiner`() {
        // Canonical RFC 7748 Section 6.1 small-order u-coordinates (plus non-canonical equivalents)
        val lowOrderPoints = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000", // 0
            "0100000000000000000000000000000000000000000000000000000000000000", // 1
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p (mod p = 0)
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"  // p + 1 (mod p = 1)
        ).map { hexToBytes(it) }

        val validKp = HybridKemEngine.generateKeyPair()
        val encValid = HybridKemEngine.encapsulate(validKp.combinedPublicKey)
        try {
            for ((idx, badPoint) in lowOrderPoints.withIndex()) {
                val badPk = validKp.combinedPublicKey.copyOf()
                System.arraycopy(badPoint, 0, badPk, MLKemEngine.PUBLIC_KEY_SIZE, 32)
                assertThrows("encapsulate must reject low-order point #$idx", IllegalArgumentException::class.java) {
                    HybridKemEngine.encapsulate(badPk)
                }

                val badCt = encValid.combinedCiphertext.copyOf()
                System.arraycopy(badPoint, 0, badCt, MLKemEngine.CIPHERTEXT_SIZE, 32)
                assertThrows("decapsulate must reject low-order point #$idx", IllegalArgumentException::class.java) {
                    HybridKemEngine.decapsulate(validKp.mlKemPrivateKey, validKp.x25519PrivateKey, badCt)
                }
            }

            // Changing pk or ct changes buildCombinerInfo digest
            val infoBase = HybridKemEngine.buildCombinerInfo(validKp.combinedPublicKey, encValid.combinedCiphertext)
            val alteredPk = validKp.combinedPublicKey.copyOf().also { it[10] = (it[10].toInt() xor 0x80).toByte() }
            val alteredCt = encValid.combinedCiphertext.copyOf().also { it[10] = (it[10].toInt() xor 0x80).toByte() }
            assertFalse(infoBase.contentEquals(HybridKemEngine.buildCombinerInfo(alteredPk, encValid.combinedCiphertext)))
            assertFalse(infoBase.contentEquals(HybridKemEngine.buildCombinerInfo(validKp.combinedPublicKey, alteredCt)))
        } finally {
            validKp.wipe()
            encValid.wipe()
        }
    }

    @Test
    fun `QR-bound key revocation enforces first QR binding, rejects stale revocations, and reconciles offline group member`() {
        val manager = KeyRevocationManager()
        val aliceKpEpoch1 = HybridKemEngine.generateKeyPair()
        val aliceKpEpoch2 = HybridKemEngine.generateKeyPair()
        val aliceKpEpoch3 = HybridKemEngine.generateKeyPair()

        val recoverySeed = CryptoUtils.secureRandomBytes(32)
        val recoveryKp = Ed25519Engine.generateKeyPairFromSeed(recoverySeed)

        // 1. Binding without SAS verification must be rejected
        try {
            manager.bindFirstVerifiedQr("alice", aliceKpEpoch1.combinedPublicKey, recoveryKp.publicKey, sasVerified = false)
            fail("Binding without SAS verification must fail")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // 2. Bind recovery key to first SAS-verified QR
        manager.bindFirstVerifiedQr("alice", aliceKpEpoch1.combinedPublicKey, recoveryKp.publicKey, sasVerified = true)
        assertTrue(manager.isEpochActive("alice", 1L))

        // 3. Rebinding recovery key later must be forbidden
        val attackerKp = Ed25519Engine.generateEphemeralKeyPair()
        try {
            manager.bindFirstVerifiedQr("alice", aliceKpEpoch2.combinedPublicKey, attackerKp.publicKey, sasVerified = true)
            fail("Rebinding recovery key after first verified QR must be forbidden")
        } catch (_: IllegalStateException) {
            // expected
        }

        // 4. Forged revocation signed by non-QR-bound key must be rejected
        val forgedCert = manager.createRevocationCertificate(
            contactId = "alice",
            initialHybridPublicKey = aliceKpEpoch1.combinedPublicKey,
            revokedEpoch = 1L,
            newEpoch = 2L,
            newHybridPublicKey = aliceKpEpoch2.combinedPublicKey,
            recoveryKeySeed = attackerKp.seed
        )
        val forgedRes = manager.applyRevocation(forgedCert)
        assertTrue(forgedRes is KeyRevocationManager.RevocationResult.Rejected)
        assertEquals(1L, manager.getPeerState("alice")!!.currentEpoch)

        // 5. Valid new epoch (1 -> 2) signed by QR-bound recovery key succeeds
        val certEpoch2 = manager.createRevocationCertificate(
            contactId = "alice",
            initialHybridPublicKey = aliceKpEpoch1.combinedPublicKey,
            revokedEpoch = 1L,
            newEpoch = 2L,
            newHybridPublicKey = aliceKpEpoch2.combinedPublicKey,
            recoveryKeySeed = recoverySeed
        )
        val res2 = manager.applyRevocation(certEpoch2)
        assertTrue(res2 is KeyRevocationManager.RevocationResult.AcceptedNewEpoch)
        assertEquals(2L, manager.getPeerState("alice")!!.currentEpoch)
        assertFalse("Revoked epoch 1 must no longer be active", manager.isEpochActive("alice", 1L))
        assertTrue("New epoch 2 must be active", manager.isEpochActive("alice", 2L))

        // 6. Replaying old/stale revocation (1 -> 2) must be rejected
        val staleRes = manager.applyRevocation(certEpoch2)
        assertTrue(staleRes is KeyRevocationManager.RevocationResult.Rejected)
        assertEquals("STALE_OR_REPLAYED_REVOCATION_EPOCH", (staleRes as KeyRevocationManager.RevocationResult.Rejected).reason)

        // 7. Group member returning after an offline period (still at Epoch 1 while group rotated 1 -> 2 -> 3)
        val offlineMemberManager = KeyRevocationManager()
        offlineMemberManager.bindFirstVerifiedQr("alice", aliceKpEpoch1.combinedPublicKey, recoveryKp.publicKey, sasVerified = true)

        val certEpoch3 = manager.createRevocationCertificate(
            contactId = "alice",
            initialHybridPublicKey = aliceKpEpoch1.combinedPublicKey,
            revokedEpoch = 2L,
            newEpoch = 3L,
            newHybridPublicKey = aliceKpEpoch3.combinedPublicKey,
            recoveryKeySeed = recoverySeed
        )

        val recon = offlineMemberManager.reconcileOfflineGroupMember("alice", listOf(certEpoch3, certEpoch2))
        assertTrue(recon.synced)
        assertEquals(1L, recon.previousEpoch)
        assertEquals(3L, recon.reconciledEpoch)
        assertEquals(2, recon.appliedCertificates)
        assertFalse(offlineMemberManager.isEpochActive("alice", 1L))
        assertFalse(offlineMemberManager.isEpochActive("alice", 2L))
        assertTrue(offlineMemberManager.isEpochActive("alice", 3L))
        assertArrayEquals(aliceKpEpoch3.combinedPublicKey, offlineMemberManager.getPeerState("alice")!!.activeHybridPublicKey)
    }
}
