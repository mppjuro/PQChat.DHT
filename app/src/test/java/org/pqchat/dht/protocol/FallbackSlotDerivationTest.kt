package org.pqchat.dht.protocol

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import java.net.InetSocketAddress

class FallbackSlotDerivationTest {

    @Test
    fun `fallback slots are deterministic, disjoint in 3-bit XOR bucket, and zeroize cleanly`() {
        val seed = CryptoUtils.secureRandomBytes(32)
        val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
        val baseTarget = Ed25519Engine.computeTarget(kp.publicKey)

        val fb1a = FallbackSlotDerivation.deriveFallbackSlot(baseTarget, seed, 1)
        val fb1b = FallbackSlotDerivation.deriveFallbackSlot(baseTarget, seed, 1)
        val fb2 = FallbackSlotDerivation.deriveFallbackSlot(baseTarget, seed, 2)

        assertArrayEquals(fb1a.target, fb1b.target)
        assertArrayEquals(fb1a.edPrivateKeySeed, fb1b.edPrivateKeySeed)
        assertFalse(fb1a.target.contentEquals(baseTarget))
        assertFalse(fb2.target.contentEquals(baseTarget))
        assertFalse(fb1a.target.contentEquals(fb2.target))

        val baseBucket = (baseTarget[0].toInt() and 0xFF) ushr 5
        val bucket1 = (fb1a.target[0].toInt() and 0xFF) ushr 5
        val bucket2 = (fb2.target[0].toInt() and 0xFF) ushr 5
        assertEquals(baseBucket xor 1, bucket1)
        assertEquals(baseBucket xor 2, bucket2)

        val kp1 = Ed25519Engine.generateKeyPairFromSeed(fb1a.edPrivateKeySeed)
        assertArrayEquals(fb1a.target, Ed25519Engine.computeTarget(kp1.publicKey))
        assertFalse(kp1.publicKey.contentEquals(kp.publicKey))

        fb1a.zeroSensitiveMemory()
        assertTrue(fb1a.edPrivateKeySeed.all { it == 0.toByte() })
        fb1b.zeroSensitiveMemory()
        fb2.zeroSensitiveMemory()
        kp.seed.fill(0)
        kp1.seed.fill(0)
    }

    @Test
    fun `handshake fallback frame preserves 900B invariant and identical SAS across disjoint slot`() {
        val aliceInit = HandshakeManager.aliceCreateHandshake()
        val bobResult = HandshakeManager.bobProcessQr(aliceInit.qrBytes)

        val (fb1Slot, fb1Frame) = HandshakeManager.bobBuildFallbackFrame(aliceInit.seedInit, bobResult, 1)
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, fb1Frame.size)
        assertFalse(fb1Slot.target.contentEquals(bobResult.target0))

        // Alice polls and finds fallback slot 1 instead of target0
        val aliceFb1 = HandshakeManager.computeFallbackSlot(aliceInit.seedInit, 1)
        assertArrayEquals(fb1Slot.target, aliceFb1.target)

        // Wrong target AAD must fail decryption and leave skA untouched
        var wrongTargetRejected = false
        try {
            HandshakeManager.aliceFinalize(
                skA = aliceInit.skA,
                pkA = aliceInit.pkA,
                seedInit = aliceInit.seedInit,
                frame = fb1Frame,
                expectedTarget = bobResult.target0
            )
        } catch (_: Exception) {
            wrongTargetRejected = true
        }
        assertTrue("Mismatched expectedTarget AAD must reject fallback frame", wrongTargetRejected)
        assertNotEquals(0, aliceInit.skA.count { it != 0.toByte() })

        val session = HandshakeManager.aliceFinalize(
            skA = aliceInit.skA,
            pkA = aliceInit.pkA,
            seedInit = aliceInit.seedInit,
            frame = fb1Frame,
            expectedTarget = aliceFb1.target
        )
        assertEquals(bobResult.sas, session.sas)
        assertEquals(bobResult.fingerprint, session.fingerprint)
        assertArrayEquals(bobResult.chainKeyAtoB, session.chainKeyOut)
        assertArrayEquals(bobResult.chainKeyBtoA, session.chainKeyIn)

        fb1Slot.zeroSensitiveMemory()
        aliceFb1.zeroSensitiveMemory()
        bobResult.destroySensitiveKeys()
        aliceInit.destroySensitiveKeys()
    }

    @Test
    fun `bep44 storage tracks silent-drop peer cooldown and independent verification`() = runBlocking {
        val savedLoopback = DhtLeafNode.isTestLoopbackMode
        DhtLeafNode.isTestLoopbackMode = true
        val node = DhtLeafNode(autoBootstrap = false)
        try {
            val peerAddr = InetSocketAddress("198.51.100.42", 6881)
            assertFalse(node.bep44Storage.isPutPeerPenalized(peerAddr, nowMs = 1_000L))
            node.bep44Storage.penalizePutPeer(peerAddr, nowMs = 1_000L)
            assertTrue(node.bep44Storage.isPutPeerPenalized(peerAddr, nowMs = 2_000L))
            assertFalse(
                node.bep44Storage.isPutPeerPenalized(
                    peerAddr,
                    nowMs = 1_000L + org.pqchat.dht.dht.leaf.Bep44MutableStorage.PUT_PEER_PENALTY_TTL_MS
                )
            )

            val seed = CryptoUtils.secureRandomBytes(32)
            val kp = Ed25519Engine.generateKeyPairFromSeed(seed)
            val target = Ed25519Engine.computeTarget(kp.publicKey)
            val payload = CryptoUtils.secureRandomBytes(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)

            assertFalse(node.verifyMutableStored(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ))
            assertTrue(node.putMutable(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ, null, seed, skipLocalStore = false))
            assertTrue(node.verifyMutableStored(target, payload, DhtClient.DEFAULT_MUTABLE_SEQ))

            seed.fill(0)
            kp.seed.fill(0)
        } finally {
            DhtLeafNode.isTestLoopbackMode = savedLoopback
            node.stop()
        }
    }
}
