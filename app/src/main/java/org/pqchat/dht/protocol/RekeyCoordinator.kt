package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.crypto.HybridKemEngine
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Arrays

/**
 * Coordinates periodic hybrid (`ML-KEM-512` + `X25519`) post-quantum ratchet rekeying
 * using Type `0x03` Rekey Offer and Type `0x04` Rekey Response frames with transcript-bound
 * key confirmation.
 */
object RekeyCoordinator {

    /** Number of messages between automatic periodic post-quantum rekey offers. */
    const val REKEY_INTERVAL = 50

    private val REKEY_TRANSCRIPT_DOMAIN = "PQChat_Rekey_Transcript_v1".toByteArray(Charsets.UTF_8)
    private val REKEY_SS_INFO = "PQChat_Rekey_SS_v1".toByteArray(Charsets.UTF_8)
    private val REKEY_CONFIRM_INFO = "PQChat_Rekey_KeyConfirm_v1".toByteArray(Charsets.UTF_8)

    /**
     * Computes the canonical SHA-256 rekey transcript hash binding
     * `epoch || pkNew (832 B) || ctNew (800 B)`.
     */
    fun buildRekeyTranscript(epoch: Long, pkNew: ByteArray, ctNew: ByteArray): ByteArray {
        require(pkNew.size == HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            "Invalid rekey public key size: ${pkNew.size}, expected ${HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE}"
        }
        require(ctNew.size == HybridKemEngine.HYBRID_CIPHERTEXT_SIZE) {
            "Invalid rekey ciphertext size: ${ctNew.size}, expected ${HybridKemEngine.HYBRID_CIPHERTEXT_SIZE}"
        }
        val buf = ByteBuffer.allocate(
            REKEY_TRANSCRIPT_DOMAIN.size + Long.SIZE_BYTES + pkNew.size + ctNew.size
        ).order(ByteOrder.BIG_ENDIAN)
        buf.put(REKEY_TRANSCRIPT_DOMAIN)
        buf.putLong(epoch)
        buf.put(pkNew)
        buf.put(ctNew)
        val raw = buf.array()
        return try {
            CryptoUtils.sha256(raw)
        } finally {
            raw.fill(0)
        }
    }

    /**
     * Ephemeral hybrid keypair state held by the rekey initiator until the peer's Type `0x04` response arrives.
     */
    data class PendingRekeyOffer(
        /** Monotonic rekey epoch number associated with this offer. */
        val epoch: Long,
        /** Combined 1664-byte ephemeral hybrid private key (`1632 B ML-KEM + 32 B X25519`). */
        val skNew: ByteArray, // 1664 B: 1632 B ML-KEM sk + 32 B X25519 sk
        /** Combined 832-byte ephemeral hybrid public key (`800 B ML-KEM pk + 32 B X25519 pk`). */
        val pkNew: ByteArray, // 832 B: 800 B ML-KEM pk + 32 B X25519 pk
        /** UTC timestamp in milliseconds when this offer was created. */
        val createdAt: Long = System.currentTimeMillis()
    ) {
        /** Zeroes the ephemeral hybrid private key buffer [skNew] in memory. */
        fun destroy() {
            Arrays.fill(skNew, 0.toByte())
        }

        /** Compares two [PendingRekeyOffer] instances by [epoch], key contents, and [createdAt]. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is PendingRekeyOffer) return false
            return epoch == other.epoch &&
                    skNew.contentEquals(other.skNew) &&
                    pkNew.contentEquals(other.pkNew) &&
                    createdAt == other.createdAt
        }

        /** Computes a content-based hash code across [epoch], [skNew], [pkNew], and [createdAt]. */
        override fun hashCode(): Int {
            var result = epoch.hashCode()
            result = 31 * result + skNew.contentHashCode()
            result = 31 * result + pkNew.contentHashCode()
            result = 31 * result + createdAt.hashCode()
            return result
        }
    }

    /**
     * Checks if current sender counter qualifies for initiating a rekey offer.
     */
    fun shouldOfferRekey(counterOut: Int): Boolean {
        return counterOut > 0 && (counterOut % REKEY_INTERVAL == 0)
    }

    /**
     * Sender generates Hybrid (ML-KEM-512 + X25519) key pair and builds Type 0x03 Offer frame.
     */
    fun createRekeyOffer(
        epoch: Long,
        seqNum: Int,
        ackNum: Int,
        msgKey: ByteArray,
        target: ByteArray,
        direction: String
    ): Pair<PendingRekeyOffer, ByteArray> {
        val hybridPair = HybridKemEngine.generateKeyPair()

        val skNew = ByteArray(1632 + 32)
        val pkNew = try {
            System.arraycopy(hybridPair.mlKemPrivateKey, 0, skNew, 0, 1632)
            System.arraycopy(hybridPair.x25519PrivateKey, 0, skNew, 1632, 32)
            hybridPair.combinedPublicKey // 832 bytes
        } finally {
            hybridPair.wipe()
        }

        val plaintext = BinaryFrameCodec.encodeRekeyOffer(
            seqNum = seqNum,
            ackNum = ackNum,
            timestampUTC = System.currentTimeMillis(),
            rekeyEpoch = epoch,
            hybridPublicKey = pkNew,
            obfuscateTimestamp = true
        )

        val frame = try {
            BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, direction)
        } finally {
            plaintext.fill(0)
        }

        val pending = PendingRekeyOffer(
            epoch = epoch,
            skNew = skNew,
            pkNew = pkNew
        )

        return Pair(pending, frame)
    }

    /**
     * Receiver processes Type 0x03 Offer, encapsulates a transcript-bound `SS_rekey`,
     * and builds a Type 0x04 Response frame carrying a 32-byte key-confirmation tag.
     * Returns `(boundSsRekey, frame)`.
     */
    fun processOfferAndCreateResponse(
        offer: BinaryFrameCodec.DecodedPayload.RekeyOffer,
        reverseSeqNum: Int,
        reverseAckNum: Int,
        reverseMsgKey: ByteArray,
        reverseTarget: ByteArray,
        direction: String
    ): Pair<ByteArray, ByteArray> {
        // 1. Encapsulate raw SS_rekey against sender's hybrid pk_new (832 bytes)
        val encResult = HybridKemEngine.encapsulate(offer.hybridPublicKey)
        var rawSsRekey: ByteArray? = null
        var transcript: ByteArray? = null
        var confirmTag: ByteArray? = null
        var plaintext: ByteArray? = null
        return try {
            val rawSs = encResult.sharedSecret.copyOf().also { rawSsRekey = it }
            val ctNew = encResult.combinedCiphertext // 800 bytes
            encResult.wipe()

            val tr = buildRekeyTranscript(offer.rekeyEpoch, offer.hybridPublicKey, ctNew).also { transcript = it }
            val boundSsRekey = HkdfSha512.derive(
                salt = tr,
                ikm = rawSs,
                info = REKEY_SS_INFO,
                length = HybridKemEngine.SHARED_SECRET_SIZE
            )
            val tag = HkdfSha512.derive(
                salt = tr,
                ikm = rawSs,
                info = REKEY_CONFIRM_INFO,
                length = BinaryFrameCodec.T4_CONFIRM_TAG_SIZE
            ).also { confirmTag = it }

            // 2. Build Type 0x04 Response frame for reverse channel with key confirmation tag
            val pt = BinaryFrameCodec.encodeRekeyResponse(
                seqNum = reverseSeqNum,
                ackNum = reverseAckNum,
                timestampUTC = System.currentTimeMillis(),
                rekeyEpoch = offer.rekeyEpoch,
                hybridCiphertext = ctNew,
                keyConfirmationTag = tag,
                obfuscateTimestamp = true
            ).also { plaintext = it }

            val frame = BinaryFrameCodec.packAeadFrame(reverseMsgKey, pt, reverseTarget, direction)
            Pair(boundSsRekey, frame)
        } finally {
            encResult.wipe()
            rawSsRekey?.fill(0)
            transcript?.fill(0)
            confirmTag?.fill(0)
            plaintext?.fill(0)
        }
    }

    /**
     * Sender processes Type 0x04 Response from reverse channel.
     * Decapsulates raw `SS_rekey`, verifies the transcript-bound key-confirmation tag in constant time,
     * derives the bound `SS_rekey`, and destroys ephemeral `sk_new` only after verification succeeds.
     *
     * @throws SecurityException if the confirmation tag is missing or does not match.
     */
    fun processResponse(
        response: BinaryFrameCodec.DecodedPayload.RekeyResponse,
        pendingOffer: PendingRekeyOffer
    ): ByteArray {
        require(response.rekeyEpoch == pendingOffer.epoch) {
            "Rekey epoch mismatch: expected ${pendingOffer.epoch}, got ${response.rekeyEpoch}"
        }

        require(pendingOffer.skNew.size == 1664) {
            "Invalid pending offer private key size: ${pendingOffer.skNew.size}, expected 1664 bytes"
        }

        val receivedTag = response.keyConfirmationTag
            ?: throw SecurityException("Missing rekey key confirmation tag on Type 0x04 response")
        if (receivedTag.size != BinaryFrameCodec.T4_CONFIRM_TAG_SIZE) {
            throw SecurityException("Invalid rekey key confirmation tag size: ${receivedTag.size}")
        }

        val mlKemSk = pendingOffer.skNew.copyOfRange(0, 1632)
        val x25519Sk = pendingOffer.skNew.copyOfRange(1632, 1664)
        var rawSsRekey: ByteArray? = null
        var transcript: ByteArray? = null
        var expectedTag: ByteArray? = null

        return try {
            val rawSs = HybridKemEngine.decapsulate(
                mlKemPrivateKey = mlKemSk,
                x25519PrivateKey = x25519Sk,
                combinedCiphertext = response.hybridCiphertext,
                combinedPublicKey = pendingOffer.pkNew
            ).also { rawSsRekey = it }

            val tr = buildRekeyTranscript(
                epoch = response.rekeyEpoch,
                pkNew = pendingOffer.pkNew,
                ctNew = response.hybridCiphertext
            ).also { transcript = it }

            val expTag = HkdfSha512.derive(
                salt = tr,
                ikm = rawSs,
                info = REKEY_CONFIRM_INFO,
                length = BinaryFrameCodec.T4_CONFIRM_TAG_SIZE
            ).also { expectedTag = it }

            if (!MessageDigest.isEqual(receivedTag, expTag)) {
                throw SecurityException("Invalid rekey key confirmation tag on Type 0x04 response")
            }

            val boundSsRekey = HkdfSha512.derive(
                salt = tr,
                ikm = rawSs,
                info = REKEY_SS_INFO,
                length = HybridKemEngine.SHARED_SECRET_SIZE
            )

            // Wipe ephemeral private key ONLY after verified confirmation tag
            pendingOffer.destroy()
            boundSsRekey
        } finally {
            mlKemSk.fill(0)
            x25519Sk.fill(0)
            rawSsRekey?.fill(0)
            transcript?.fill(0)
            expectedTag?.fill(0)
        }
    }
}
