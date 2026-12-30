package org.pqchat.dht.crypto

import kotlinx.coroutines.runBlocking
import org.junit.AfterClass
import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.RekeyCoordinator

/**
 * Conformance tests for SQIsign Level III KAT vectors (v2.0 bundled in Bouncy Castle 1.87),
 * runtime parameter versioning, hybrid Type `0x0F` v2 framing boundaries, dual-signature
 * enforcement, separated 832-byte key transitions, anti-downgrade, and Type `0x04` rekey
 * key confirmation.
 */
class SqiSignKatAndRevocationV2Test {

    private fun hex(s: String): ByteArray {
        val clean = s.replace(" ", "").replace("\n", "")
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun `official SQIsign v2_0 Level III KAT vectors verify and reject tampering`() {
        // Source: bcgit/bc-test-data pqc/crypto/sqisign/kat/sqisign_lvl3.rsp (the-sqisign@nist-v2)
        val katVectors = listOf(
            Triple(
                hex("C32377D6F6D70729884A7F6877EF4791E35D21F751A3E96DE23F9A7A3C01BCD8A5F146DC19E4E2AC63007457F97D8A40EE84AEE7564CA9A7FBE6200FD3E5E55901BFC60EB25C50D39F5C91C96510556BAA22028DF76360841721A601D65E8D0F06"),
                hex("D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556AC8"),
                hex("0868CFBF275B8E7B19BF597D658D62CC913B9B2933E30A297288FBE687F6F6B8AC8AF7AA007F191386BB1A203CDDBC2BDB42792D05DA69A4507073D12B0BDC47E2B36BC4BA45C68791918281E578F2DC14294504726DCD4CA4C4565FBB89A12800048C7B84746A2CBD8247248E248B70B51AE91994957857692A028D8F5CABABFC91E4BF1C5D350219A0189C57DE4A7710D29E0364C79B2188449EC0397359430D594C7B5980CC67551933A902D3C11F0FBD6DC39711D3E1F501159EE7FB85CE81B4CE24E1016006567DF469315D513E73F69F6301664E6449AF9DCEB4000D15D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556AC8")
            ),
            Triple(
                hex("92D7F219CA4D00DB42C9AB761DF9970AB2C2AF76FA3E8DC7ADA29D2E32D773F9A9BFA8D53CF280247E51FFEB39D8F30C214B343A387BD64F1FA87541F6B6ED565266C207E9EE0672D56891C1C321A0D19858D1A26DD7DBF783FABF3A8C20ED1015"),
                hex("225D5CE2CEAC61930A07503FB59F7C2F936A3E075481DA3CA299A80F8C5DF9223A073E7B90E02EBF98CA2227EBA38C1AB2568209E46DBA961869C6F83983B17DCD49"),
                hex("2F467E3147AB46603FBD1B6D68C127AFABA0C7BA7C0E18B4E346D97D4B4447F44F9A628F30406C3BB1EE0E9F2E20A7222671ABE5A235F034DBDC1E6F3CD713244BC9E89C62F42A385C14CCD154BB8A4CCBC4171278356B86BA09922152C7BF290002E5596944226870DF7CD61D03524B4627C6FEDCB1972744C602B42537F4F5547B5C193767C3454C26C4FED3D36B259760E40130FD3F0DC49D7E21E1FBF4DC676920D5FF9E280919CE345E010C7EC81211B3956A64DABFB139E2373B93004885EFDE20780336DB2295D8B5B8394958127E14AAF887CAC09F7EFFA35F000404225D5CE2CEAC61930A07503FB59F7C2F936A3E075481DA3CA299A80F8C5DF9223A073E7B90E02EBF98CA2227EBA38C1AB2568209E46DBA961869C6F83983B17DCD49")
            )
        )

        for ((idx, vector) in katVectors.withIndex()) {
            val (pk, msg, sm) = vector
            assertEquals("KAT #$idx pk length", 97, pk.size)
            assertEquals("KAT #$idx sm prefix", 224 + msg.size, sm.size)
            val sig = sm.copyOfRange(0, 224)
            assertArrayEquals("KAT #$idx signed message suffix", msg, sm.copyOfRange(224, sm.size))
            assertTrue("KAT #$idx must verify", SqiSignEngine.verify(SqiSignParamSet.V2_0_LVL3, pk, msg, sig))
            assertFalse(
                "KAT #$idx must reject flipped pk byte",
                SqiSignEngine.verify(SqiSignParamSet.V2_0_LVL3, pk.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, msg, sig)
            )
            assertFalse(
                "KAT #$idx must reject flipped msg byte",
                SqiSignEngine.verify(SqiSignParamSet.V2_0_LVL3, pk, msg.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, sig)
            )
            assertFalse(
                "KAT #$idx must reject flipped sig byte",
                SqiSignEngine.verify(SqiSignParamSet.V2_0_LVL3, pk, msg, sig.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() })
            )
        }
    }

    @Test
    fun `runtime reports Bouncy Castle 1_87 SQIsign v2_0 and keeps v2 production gate closed`() {
        assertEquals(SqiSignParamSet.V2_0_LVL3, SqiSignEngine.activeParamSet)
        assertFalse(SqiSignEngine.isSqisign30Available())
        assertTrue(SqiSignEngine.isParamSetSupportedAtRuntime(SqiSignParamSet.V2_0_LVL3))
        assertFalse(SqiSignEngine.isParamSetSupportedAtRuntime(SqiSignParamSet.V3_0_LVL3))
        assertFalse(KeyRevocationManager.HYBRID_REVOCATION_V2_PRODUCTION_ENABLED)
        assertFalse(KeyRevocationManager.isHybridRevocationV2ProductionReady())

        assertThrows(UnsupportedOperationException::class.java) {
            SqiSignEngine.generateKeyPair(SqiSignParamSet.V3_0_LVL3)
        }
    }

    @Test
    fun `benchmark reports positive timings and non-negative memory metrics`() = runBlocking {
        val result = SqiSignEngine.runBenchmark(iterations = 2)
        assertEquals(2, result.iterations)
        assertTrue(result.avgKeyGenMs > 0.0)
        assertTrue(result.avgSignMs > 0.0)
        assertTrue(result.avgVerifyMs > 0.0)
        assertTrue(result.avgKeyGenHeapDeltaBytes >= 0L)
        assertTrue(result.avgSignHeapDeltaBytes >= 0L)
        assertTrue(result.avgVerifyHeapDeltaBytes >= 0L)
        assertTrue(result.peakHeapUsedBytes > 0L)
    }

    @Test
    fun `KeyRevocation 0x0F v2 enforces dual signatures and exact 900B boundaries for v2_0 and v3_0`() {
        val aesKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val edSeed = CryptoUtils.secureRandomBytes(32)
        val edKp = Ed25519Engine.generateKeyPairFromSeed(edSeed)
        val compHash = CryptoUtils.sha256("device-compromised".toByteArray(Charsets.UTF_8))
        val newHybridPk = HybridKemEngine.generateKeyPair().combinedPublicKey
        val newPkHash = CryptoUtils.sha256(newHybridPk)

        try {
            // --- v2.0 (97/224, maxNote=160) ---
            val maxId = "a".repeat(BinaryFrameCodec.KEY_REVOCATION_MAX_ID_BYTES)
            val maxNoteV2 = "n".repeat(BinaryFrameCodec.keyRevocationV2MaxNoteBytes(SqiSignParamSet.V2_0_LVL3))
            assertEquals(527, BinaryFrameCodec.keyRevocationV2FixedSize(SqiSignParamSet.V2_0_LVL3))
            assertEquals(160, maxNoteV2.length)

            val ptV2 = BinaryFrameCodec.encodeKeyRevocationV2(
                seqNum = 10,
                ackNum = 2,
                timestampUTC = 1_795_000_000_000L,
                paramSet = SqiSignParamSet.V2_0_LVL3,
                revokedEpoch = 1L,
                newEpoch = 2L,
                compromisedIdentityHash = compHash,
                newHybridPkHash = newPkHash,
                offlineMasterPrivateSeed = edSeed,
                sqiSignRecoveryKeyPair = revocationKeyPair,
                revokedIdentifier = maxId,
                note = maxNoteV2
            )
            assertEquals(BinaryFrameCodec.CIPHERTEXT_SIZE, ptV2.size)
            val frameV2 = BinaryFrameCodec.packAeadFrame(aesKey, ptV2, target, "AliceToBob")
            assertEquals(900, frameV2.size)
            assertEquals(904, Bencode.encode(frameV2).size)
            assertTrue(Bencode.encode(frameV2).size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES)

            val decodedV2 = BinaryFrameCodec.unpackAeadFrame(aesKey, frameV2, target, "AliceToBob")
                .payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
            assertEquals(BinaryFrameCodec.KEY_REVOCATION_VERSION_V2, decodedV2.version)
            assertEquals(SqiSignParamSet.V2_0_LVL3.wireId, decodedV2.cryptoParamVersion)
            assertEquals(1L, decodedV2.revokedEpoch)
            assertEquals(2L, decodedV2.newEpoch)
            assertArrayEquals(newPkHash, decodedV2.newHybridPkHash)
            assertTrue(BinaryFrameCodec.verifyKeyRevocationSignature(decodedV2))

            // Both signatures MUST verify
            val badEdSig = decodedV2.copy(
                offlineMasterSignature = decodedV2.offlineMasterSignature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            )
            val badSqiSig = decodedV2.copy(
                sqiSignRecoverySignature = decodedV2.sqiSignRecoverySignature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            )
            assertFalse("Flipped Ed25519 signature must fail", BinaryFrameCodec.verifyKeyRevocationSignature(badEdSig))
            assertFalse("Flipped SQIsign signature must fail", BinaryFrameCodec.verifyKeyRevocationSignature(badSqiSig))

            // Oversized id/note and invalid fixed field lengths are rejected without silent truncation
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = "", note = ""
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = maxId + "x", note = ""
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = maxId, note = maxNoteV2 + "x"
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    groupId = ByteArray(15), compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = "id", note = ""
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    compromisedIdentityHash = ByteArray(31), newHybridPkHash = newPkHash,
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = "id", note = ""
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = 10, ackNum = 2, timestampUTC = 1L,
                    paramSet = SqiSignParamSet.V2_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    compromisedIdentityHash = compHash, newHybridPkHash = ByteArray(31),
                    offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                    revokedIdentifier = "id", note = ""
                )
            }

            // --- v3.0 (129/306, maxNote=154 -> 641 + 64 + 154 = 859 B exact) ---
            assertEquals(641, BinaryFrameCodec.keyRevocationV2FixedSize(SqiSignParamSet.V3_0_LVL3))
            assertEquals(154, BinaryFrameCodec.keyRevocationV2MaxNoteBytes(SqiSignParamSet.V3_0_LVL3))
            val idBytes64 = maxId.toByteArray(Charsets.UTF_8)
            val noteBytes154 = ByteArray(154) { 'v'.code.toByte() }
            val v3Pk = ByteArray(129) { (it + 1).toByte() }
            val v3Sig = ByteArray(306) { (it + 3).toByte() }
            val v3Transcript = BinaryFrameCodec.buildKeyRevocationV2Transcript(
                version = BinaryFrameCodec.KEY_REVOCATION_VERSION_V2,
                flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
                reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
                cryptoParamVersion = SqiSignParamSet.V3_0_LVL3.wireId,
                revokedEpoch = 1L,
                newEpoch = 2L,
                revokedAtTimestampUtc = 1_795_000_000_000L,
                groupId = ByteArray(16),
                compromisedIdentityHash = compHash,
                newHybridPkHash = newPkHash,
                offlineMasterPublicKey = edKp.publicKey,
                sqiSignRecoveryPublicKey = v3Pk,
                idBytes = idBytes64,
                noteBytes = noteBytes154
            )
            val validEdForV3 = Ed25519Engine.sign(edSeed, v3Transcript)
            val ptV3 = BinaryFrameCodec.encodeKeyRevocationV2WithRawSignatures(
                seqNum = 11,
                ackNum = 2,
                timestampUTC = 1_795_000_000_000L,
                flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
                reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
                paramSet = SqiSignParamSet.V3_0_LVL3,
                revokedEpoch = 1L,
                newEpoch = 2L,
                revokedAtTimestampUtc = 1_795_000_000_000L,
                groupId = ByteArray(16),
                compromisedIdentityHash = compHash,
                newHybridPkHash = newPkHash,
                offlineMasterPublicKey = edKp.publicKey,
                offlineMasterSignature = validEdForV3,
                sqiSignRecoveryPublicKey = v3Pk,
                sqiSignRecoverySignature = v3Sig,
                idBytes = idBytes64,
                noteBytes = noteBytes154
            )
            assertEquals(BinaryFrameCodec.CIPHERTEXT_SIZE, ptV3.size)
            val frameV3 = BinaryFrameCodec.packAeadFrame(aesKey, ptV3, target, "AliceToBob")
            assertEquals(900, frameV3.size)
            assertEquals(904, Bencode.encode(frameV3).size)

            val decodedV3 = BinaryFrameCodec.unpackAeadFrame(aesKey, frameV3, target, "AliceToBob")
                .payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
            assertEquals(SqiSignParamSet.V3_0_LVL3.wireId, decodedV3.cryptoParamVersion)
            assertEquals(129, decodedV3.sqiSignRecoveryPublicKey.size)
            assertEquals(306, decodedV3.sqiSignRecoverySignature.size)
            assertFalse("SQIsign v3.0 must fail closed on BC 1.87", BinaryFrameCodec.verifyKeyRevocationSignature(decodedV3))

            // 155-byte note for v3.0 exceeds 859 B inner payload and must be rejected
            assertThrows(IllegalArgumentException::class.java) {
                BinaryFrameCodec.encodeKeyRevocationV2WithRawSignatures(
                    seqNum = 11, ackNum = 2, timestampUTC = 1L,
                    flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
                    reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
                    paramSet = SqiSignParamSet.V3_0_LVL3, revokedEpoch = 1L, newEpoch = 2L,
                    revokedAtTimestampUtc = 1L, groupId = ByteArray(16),
                    compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                    offlineMasterPublicKey = edKp.publicKey, offlineMasterSignature = validEdForV3,
                    sqiSignRecoveryPublicKey = v3Pk, sqiSignRecoverySignature = v3Sig,
                    idBytes = idBytes64, noteBytes = ByteArray(155) { 'v'.code.toByte() }
                )
            }

            // Manager rejects v3.0 fail-closed with UNAVAILABLE_SQISIGN_3_0_LIBRARY (never falls back to Ed25519-only)
            val managerV3 = KeyRevocationManager()
            managerV3.registerHybridRecoveryBinding(
                contactId = "peer-v3",
                initialHybridPublicKey = newHybridPk,
                ed25519RecoveryPublicKey = edKp.publicKey,
                sqiSignRecoveryPublicKey = v3Pk,
                paramSet = SqiSignParamSet.V3_0_LVL3,
                sasVerified = true
            )
            val v3Res = managerV3.verifyKeyRevocationFrame(decodedV3, "peer-v3", null)
            assertTrue(v3Res is KeyRevocationManager.FrameRevocationVerification.Rejected)
            assertEquals(
                "UNAVAILABLE_SQISIGN_3_0_LIBRARY",
                (v3Res as KeyRevocationManager.FrameRevocationVerification.Rejected).reason
            )

            // Downgrading a v3.0 binding to v2.0 parameter set must be rejected
            val downgradeParamRes = managerV3.verifyKeyRevocationFrame(decodedV2, "peer-v3", null)
            assertTrue(downgradeParamRes is KeyRevocationManager.FrameRevocationVerification.Rejected)
            assertEquals(
                "CRYPTO_PARAM_DOWNGRADE_REJECTED",
                (downgradeParamRes as KeyRevocationManager.FrameRevocationVerification.Rejected).reason
            )
        } finally {
            edKp.seed.fill(0)
            edSeed.fill(0)
        }
    }

    @Test
    fun `KeyRevocationManager enforces key purpose separation, anti-downgrade, and separated 832B key transition`() {
        val manager = KeyRevocationManager()
        val initialKp = HybridKemEngine.generateKeyPair()
        val replacementKp = HybridKemEngine.generateKeyPair()
        val wrongKp = HybridKemEngine.generateKeyPair()
        val edSeed = CryptoUtils.secureRandomBytes(32)
        val edKp = Ed25519Engine.generateKeyPairFromSeed(edSeed)
        val revPk = SqiSignEngine.publicKey(revocationKeyPair)
        val directPk = SqiSignEngine.publicKey(directTextKeyPair)
        val aesKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val compHash = CryptoUtils.sha256("peer-device".toByteArray(Charsets.UTF_8))
        val newPkHash = CryptoUtils.sha256(replacementKp.combinedPublicKey)

        try {
            // Reusing direct-text SQIsign key for revocation recovery must be rejected
            assertThrows(IllegalArgumentException::class.java) {
                manager.registerHybridRecoveryBinding(
                    contactId = "peer-1",
                    initialHybridPublicKey = initialKp.combinedPublicKey,
                    ed25519RecoveryPublicKey = edKp.publicKey,
                    sqiSignRecoveryPublicKey = directPk,
                    paramSet = SqiSignParamSet.V2_0_LVL3,
                    sasVerified = true,
                    directTextSqiSignPublicKey = directPk
                )
            }

            manager.registerHybridRecoveryBinding(
                contactId = "peer-1",
                initialHybridPublicKey = initialKp.combinedPublicKey,
                ed25519RecoveryPublicKey = edKp.publicKey,
                sqiSignRecoveryPublicKey = revPk,
                paramSet = SqiSignParamSet.V2_0_LVL3,
                sasVerified = true,
                directTextSqiSignPublicKey = directPk
            )

            // Silent downgrade to v1 Ed25519-only frame must be rejected
            val v1Plain = BinaryFrameCodec.encodeKeyRevocation(
                seqNum = 1, ackNum = 0, timestampUTC = 100L, revokedEpoch = 1L,
                compromisedIdentityHash = compHash, offlineMasterPrivateSeed = edSeed,
                revokedIdentifier = "peer-1", note = "Downgrade attempt"
            )
            val v1Decoded = BinaryFrameCodec.unpackAeadFrame(
                aesKey, BinaryFrameCodec.packAeadFrame(aesKey, v1Plain, target, "AliceToBob"), target, "AliceToBob"
            ).payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
            val downgradeRes = manager.verifyKeyRevocationFrame(v1Decoded, "peer-1", null)
            assertTrue(downgradeRes is KeyRevocationManager.FrameRevocationVerification.Rejected)
            assertEquals(
                "REVOCATION_AUTH_DOWNGRADE_REJECTED",
                (downgradeRes as KeyRevocationManager.FrameRevocationVerification.Rejected).reason
            )

            // Valid v2 frame commits separated 832 B replacement key hash
            val v2Plain = BinaryFrameCodec.encodeKeyRevocationV2(
                seqNum = 2, ackNum = 0, timestampUTC = 200L,
                paramSet = SqiSignParamSet.V2_0_LVL3,
                revokedEpoch = 1L, newEpoch = 2L,
                compromisedIdentityHash = compHash, newHybridPkHash = newPkHash,
                offlineMasterPrivateSeed = edSeed, sqiSignRecoveryKeyPair = revocationKeyPair,
                revokedIdentifier = "peer-1", note = "Rotated cleanly"
            )
            val v2Decoded = BinaryFrameCodec.unpackAeadFrame(
                aesKey, BinaryFrameCodec.packAeadFrame(aesKey, v2Plain, target, "AliceToBob"), target, "AliceToBob"
            ).payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
            val v2Res = manager.verifyKeyRevocationFrame(v2Decoded, "peer-1", null)
            assertTrue(v2Res is KeyRevocationManager.FrameRevocationVerification.Verified)

            // Mismatched replacement key fails
            val wrongRes = manager.completePendingEpochTransition("peer-1", wrongKp.combinedPublicKey, qrSasReverified = true)
            assertEquals("NEW_HYBRID_PK_HASH_MISMATCH", (wrongRes as KeyRevocationManager.TransitionCompletionResult.Rejected).reason)

            // Matching replacement key without mandatory QR/SAS re-verification fails
            val unverifiedRes = manager.completePendingEpochTransition("peer-1", replacementKp.combinedPublicKey, qrSasReverified = false)
            assertEquals("QR_SAS_REVERIFICATION_REQUIRED", (unverifiedRes as KeyRevocationManager.TransitionCompletionResult.Rejected).reason)

            // Matching replacement key WITH QR/SAS re-verification advances epoch atomically
            val okRes = manager.completePendingEpochTransition("peer-1", replacementKp.combinedPublicKey, qrSasReverified = true)
            assertTrue(okRes is KeyRevocationManager.TransitionCompletionResult.Completed)
            assertEquals(2L, (okRes as KeyRevocationManager.TransitionCompletionResult.Completed).newEpoch)
            assertEquals(2L, manager.getRecoveryBinding("peer-1")?.currentEpoch)
            assertNull(manager.getPendingTransition("peer-1"))
        } finally {
            initialKp.wipe()
            replacementKp.wipe()
            wrongKp.wipe()
            edKp.seed.fill(0)
            edSeed.fill(0)
        }
    }

    @Test
    fun `RekeyCoordinator enforces Type 0x04 key confirmation tag and preserves pending offer on failure`() {
        val msgKey = CryptoUtils.secureRandomBytes(32)
        val revKey = CryptoUtils.secureRandomBytes(32)
        val t1 = CryptoUtils.secureRandomBytes(20)
        val t2 = CryptoUtils.secureRandomBytes(20)

        val (pendingOffer, offerFrame) = RekeyCoordinator.createRekeyOffer(
            epoch = 3L, seqNum = 50, ackNum = 10, msgKey = msgKey, target = t1, direction = "AliceToBob"
        )
        val offerPayload = BinaryFrameCodec.unpackAeadFrame(msgKey, offerFrame, t1, "AliceToBob")
            .payload as BinaryFrameCodec.DecodedPayload.RekeyOffer

        val (bobSecret, respFrame) = RekeyCoordinator.processOfferAndCreateResponse(
            offer = offerPayload, reverseSeqNum = 11, reverseAckNum = 51,
            reverseMsgKey = revKey, reverseTarget = t2, direction = "BobToAlice"
        )
        val respPayload = BinaryFrameCodec.unpackAeadFrame(revKey, respFrame, t2, "BobToAlice")
            .payload as BinaryFrameCodec.DecodedPayload.RekeyResponse
        assertNotNull(respPayload.keyConfirmationTag)
        assertEquals(32, respPayload.keyConfirmationTag!!.size)

        assertEquals(900, offerFrame.size)
        assertEquals(900, respFrame.size)
        assertArrayEquals(pendingOffer.pkNew, offerPayload.hybridPublicKey)
        assertEquals(832, offerPayload.hybridPublicKey.size)
        assertEquals(800, respPayload.hybridCiphertext.size)
        val originalKey = pendingOffer.skNew.copyOf()
        try {
            assertThrows(IllegalArgumentException::class.java) {
                RekeyCoordinator.processResponse(respPayload.copy(rekeyEpoch = 4L), pendingOffer)
            }
            assertThrows(SecurityException::class.java) {
                RekeyCoordinator.processResponse(respPayload.copy(keyConfirmationTag = ByteArray(31)), pendingOffer)
            }
            assertArrayEquals(originalKey, pendingOffer.skNew)
        } finally {
            originalKey.fill(0)
        }

        // Missing confirmation tag rejected; pendingOffer.skNew remains intact
        val stripped = respPayload.copy(keyConfirmationTag = null)
        assertThrows(SecurityException::class.java) { RekeyCoordinator.processResponse(stripped, pendingOffer) }
        assertTrue(pendingOffer.skNew.any { it != 0.toByte() })

        // Forged confirmation tag rejected; pendingOffer.skNew remains intact
        val forged = respPayload.copy(
            keyConfirmationTag = respPayload.keyConfirmationTag.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        )
        assertThrows(SecurityException::class.java) { RekeyCoordinator.processResponse(forged, pendingOffer) }
        assertTrue(pendingOffer.skNew.any { it != 0.toByte() })

        // Corrupted ciphertext rejected; pendingOffer.skNew remains intact
        val corruptedCt = respPayload.copy(
            hybridCiphertext = respPayload.hybridCiphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        )
        assertThrows(SecurityException::class.java) { RekeyCoordinator.processResponse(corruptedCt, pendingOffer) }
        assertTrue(pendingOffer.skNew.any { it != 0.toByte() })

        // Genuine response verifies, matches secret, and wipes skNew
        val aliceSecret = RekeyCoordinator.processResponse(respPayload, pendingOffer)
        assertArrayEquals(bobSecret, aliceSecret)
        assertTrue(pendingOffer.skNew.all { it == 0.toByte() })
    }

    companion object {
        private val revocationKeyPair = SqiSignEngine.generateKeyPair()
        private val directTextKeyPair = SqiSignEngine.generateKeyPair()

        @AfterClass
        @JvmStatic
        fun wipeKeys() {
            revocationKeyPair.fill(0)
            directTextKeyPair.fill(0)
        }
    }
}
