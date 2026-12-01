package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.crypto.HybridKemEngine
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap

/**
 * QR-Bound Key Revocation & Epoch Transition Manager.
 *
 * Security Invariants:
 * 1. A contact's 32-byte Ed25519 recovery public key (`recoveryPublicKey`) MUST be bound
 *    to the FIRST SAS-verified QR handshake ([FirstVerifiedQrBinding]) and is immutable thereafter.
 * 2. Revocation certificates are domain-separated and signed by the QR-bound recovery key,
 *    binding `contactId || initialQrPkHash || revokedEpoch || newEpoch || SHA-256(newHybridPk)`.
 * 3. Monotonic epoch enforcement: stale or replayed revocations (`newEpoch <= currentEpoch` or
 *    `revokedEpoch < currentEpoch`) are strictly rejected.
 * 4. Offline group members returning after one or more revocations reconcile against the
 *    signed revocation log, verify each step against the QR-bound recovery key, and advance
 *    atomically to the active epoch while rejecting messages from revoked epochs.
 */
class KeyRevocationManager {

    companion object {
        private val REVOCATION_DOMAIN = "PQCHAT_KEY_REVOCATION_V1".toByteArray(Charsets.UTF_8)
        private val OFFLINE_MASTER_SALT = "PQCHAT_OFFLINE_MASTER_KEY_SALT_V1".toByteArray(Charsets.UTF_8)
        private val OFFLINE_MASTER_INFO = "ed25519-offline-revocation-key-v1".toByteArray(Charsets.UTF_8)

        /**
         * Deterministically derives the device's Offline Master Ed25519 key pair from the
         * onboarding 32-byte Master Identity Seed (Shamir-backed backup key).
         * Caller must zero the returned [Ed25519Engine.KeyPair.seed] immediately after signing.
         */
        fun deriveOfflineMasterKeyPair(masterIdentitySeed: ByteArray): Ed25519Engine.KeyPair {
            require(masterIdentitySeed.size == 32) {
                "Master identity seed must be 32 bytes, got ${masterIdentitySeed.size}"
            }
            val derivedSeed = HkdfSha512.derive(
                salt = OFFLINE_MASTER_SALT,
                ikm = masterIdentitySeed,
                info = OFFLINE_MASTER_INFO,
                length = Ed25519Engine.SEED_SIZE
            )
            return try {
                Ed25519Engine.generateKeyPairFromSeed(derivedSeed)
            } finally {
                derivedSeed.fill(0)
            }
        }
    }

    data class FirstVerifiedQrBinding(
        val contactId: String,
        val initialHybridPkHash: ByteArray, // SHA-256 of first verified 832B QR hybrid public key
        val recoveryPublicKey: ByteArray,   // 32B Ed25519 recovery public key bound to first QR
        val sasVerified: Boolean
    )

    data class KeyRevocationCertificate(
        val contactId: String,
        val revokedEpoch: Long,
        val newEpoch: Long,
        val newHybridPublicKey: ByteArray,
        val recoveryPublicKey: ByteArray,
        val signature: ByteArray
    )

    data class PeerEpochState(
        val binding: FirstVerifiedQrBinding,
        val currentEpoch: Long,
        val activeHybridPublicKey: ByteArray,
        val appliedRevocations: List<KeyRevocationCertificate> = emptyList()
    )

    sealed class RevocationResult {
        data class AcceptedNewEpoch(val newEpoch: Long, val activeHybridPk: ByteArray) : RevocationResult()
        data class Rejected(val reason: String) : RevocationResult()
    }

    data class OfflineReconciliationResult(
        val synced: Boolean,
        val previousEpoch: Long,
        val reconciledEpoch: Long,
        val appliedCertificates: Int,
        val rejectedReason: String? = null
    )

    data class VerifiedRevocationAlert(
        val revokedIdentifier: String,
        val associatedContactId: String?,
        val groupId: String?,
        val revokedEpoch: Long,
        val reasonCode: Byte,
        val revokedAtTimestampUtc: Long,
        val offlineMasterPublicKeyHex: String,
        val compromisedIdentityHashHex: String,
        val note: String,
        val requiresQrRehandshake: Boolean = true
    )

    sealed class FrameRevocationVerification {
        data class Verified(val alert: VerifiedRevocationAlert) : FrameRevocationVerification()
        data class Rejected(val reason: String) : FrameRevocationVerification()
    }

    private val peerStates = ConcurrentHashMap<String, PeerEpochState>()
    private val pinnedOfflineMasterKeys = ConcurrentHashMap<String, ByteArray>()
    private val verifiedRevokedEpochs = ConcurrentHashMap<String, Long>()

    fun registerPinnedOfflineMasterKey(identifier: String, offlineMasterPublicKey: ByteArray) {
        require(identifier.isNotBlank()) { "Identifier must not be blank" }
        require(offlineMasterPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE) {
            "Offline Master public key must be ${Ed25519Engine.PUBLIC_KEY_SIZE} bytes"
        }
        pinnedOfflineMasterKeys[identifier] = offlineMasterPublicKey.copyOf()
    }

    fun getPinnedOfflineMasterKey(identifier: String): ByteArray? =
        pinnedOfflineMasterKeys[identifier]?.copyOf()

    fun clearPinnedOfflineMasterKey(identifier: String) {
        pinnedOfflineMasterKeys.remove(identifier)
    }

    fun clearVerifiedRevokedEpoch(identifier: String) {
        verifiedRevokedEpochs.remove(identifier)
    }

    /**
     * Verifies a Type `0x0F` [BinaryFrameCodec.DecodedPayload.KeyRevocation] frame against:
     * 1. Frame version & cryptographic field dimensions
     * 2. Pinned Offline Master Public Key (when bound for [payload.revokedIdentifier] or [contactId])
     * 3. Ed25519 signature over the domain-separated revocation transcript
     * 4. Monotonic revocation epoch against previously verified revocations
     */
    fun verifyKeyRevocationFrame(
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation,
        contactId: String?,
        groupId: String?,
        signerIdentifier: String? = null
    ): FrameRevocationVerification {
        if (payload.version != BinaryFrameCodec.KEY_REVOCATION_VERSION) {
            return FrameRevocationVerification.Rejected("UNSUPPORTED_REVOCATION_VERSION")
        }
        if (payload.revokedIdentifier.isBlank()) {
            return FrameRevocationVerification.Rejected("EMPTY_REVOKED_IDENTIFIER")
        }
        if (payload.offlineMasterPublicKey.size != Ed25519Engine.PUBLIC_KEY_SIZE) {
            return FrameRevocationVerification.Rejected("INVALID_OFFLINE_MASTER_PK_SIZE")
        }
        if (payload.offlineMasterSignature.size != Ed25519Engine.SIGNATURE_SIZE) {
            return FrameRevocationVerification.Rejected("INVALID_OFFLINE_MASTER_SIG_SIZE")
        }
        if (payload.compromisedIdentityHash.size != 32) {
            return FrameRevocationVerification.Rejected("INVALID_COMPROMISED_HASH_SIZE")
        }

        val keyLookupId = signerIdentifier ?: payload.revokedIdentifier
        val pinnedKey = pinnedOfflineMasterKeys[keyLookupId]
            ?: if (signerIdentifier == null) contactId?.let { pinnedOfflineMasterKeys[it] } else null
        if (pinnedKey != null && !payload.offlineMasterPublicKey.contentEquals(pinnedKey)) {
            return FrameRevocationVerification.Rejected("OFFLINE_MASTER_KEY_MISMATCH")
        }

        if (!BinaryFrameCodec.verifyKeyRevocationSignature(payload)) {
            return FrameRevocationVerification.Rejected("INVALID_OFFLINE_MASTER_SIGNATURE")
        }

        val prevEpoch = verifiedRevokedEpochs[payload.revokedIdentifier]
        if (prevEpoch != null && payload.revokedEpoch <= prevEpoch) {
            return FrameRevocationVerification.Rejected("STALE_OR_REPLAYED_REVOCATION_EPOCH")
        }
        verifiedRevokedEpochs[payload.revokedIdentifier] = payload.revokedEpoch

        val resolvedGroupId = groupId ?: if (payload.isGroupScoped && payload.groupId.any { it != 0.toByte() }) {
            try {
                val bb = ByteBuffer.wrap(payload.groupId)
                java.util.UUID(bb.long, bb.long).toString()
            } catch (_: Exception) {
                CryptoUtils.toHex(payload.groupId)
            }
        } else {
            null
        }

        val alert = VerifiedRevocationAlert(
            revokedIdentifier = payload.revokedIdentifier,
            associatedContactId = contactId,
            groupId = resolvedGroupId,
            revokedEpoch = payload.revokedEpoch,
            reasonCode = payload.reasonCode,
            revokedAtTimestampUtc = payload.revokedAtTimestampUtc,
            offlineMasterPublicKeyHex = CryptoUtils.toHex(payload.offlineMasterPublicKey),
            compromisedIdentityHashHex = CryptoUtils.toHex(payload.compromisedIdentityHash),
            note = payload.note,
            requiresQrRehandshake = payload.requiresQrRehandshake
        )
        return FrameRevocationVerification.Verified(alert)
    }

    /**
     * Binds [recoveryPublicKey] immutably to the first SAS-verified QR handshake for [contactId].
     */
    fun bindFirstVerifiedQr(
        contactId: String,
        initialHybridPublicKey: ByteArray,
        recoveryPublicKey: ByteArray,
        sasVerified: Boolean
    ): FirstVerifiedQrBinding {
        require(sasVerified) { "Cannot bind recovery key before SAS verification of the first QR handshake" }
        require(initialHybridPublicKey.size == HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            "Initial hybrid public key must be ${HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE} bytes"
        }
        require(recoveryPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE) {
            "Recovery public key must be ${Ed25519Engine.PUBLIC_KEY_SIZE} bytes"
        }
        check(!peerStates.containsKey(contactId)) {
            "Recovery key already bound to first verified QR for contact '$contactId'; rebinding is forbidden"
        }

        val binding = FirstVerifiedQrBinding(
            contactId = contactId,
            initialHybridPkHash = CryptoUtils.sha256(initialHybridPublicKey),
            recoveryPublicKey = recoveryPublicKey.copyOf(),
            sasVerified = true
        )
        peerStates[contactId] = PeerEpochState(
            binding = binding,
            currentEpoch = 1L,
            activeHybridPublicKey = initialHybridPublicKey.copyOf()
        )
        return binding
    }

    fun getPeerState(contactId: String): PeerEpochState? = peerStates[contactId]

    /**
     * Issues a signed revocation certificate transitioning [contactId] from [revokedEpoch] to [newEpoch].
     */
    fun createRevocationCertificate(
        contactId: String,
        initialHybridPublicKey: ByteArray,
        revokedEpoch: Long,
        newEpoch: Long,
        newHybridPublicKey: ByteArray,
        recoveryKeySeed: ByteArray
    ): KeyRevocationCertificate {
        require(newEpoch > revokedEpoch) { "newEpoch ($newEpoch) must be strictly greater than revokedEpoch ($revokedEpoch)" }
        require(newHybridPublicKey.size == HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            "New hybrid public key must be ${HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE} bytes"
        }
        val kp = Ed25519Engine.generateKeyPairFromSeed(recoveryKeySeed)
        val initialHash = CryptoUtils.sha256(initialHybridPublicKey)
        val transcript = buildRevocationTranscript(contactId, initialHash, revokedEpoch, newEpoch, newHybridPublicKey)
        val sig = Ed25519Engine.sign(kp.seed, transcript)
        kp.seed.fill(0)
        return KeyRevocationCertificate(
            contactId = contactId,
            revokedEpoch = revokedEpoch,
            newEpoch = newEpoch,
            newHybridPublicKey = newHybridPublicKey.copyOf(),
            recoveryPublicKey = kp.publicKey.copyOf(),
            signature = sig
        )
    }

    /**
     * Verifies and applies a revocation certificate against the contact's QR-bound recovery key.
     */
    fun applyRevocation(cert: KeyRevocationCertificate): RevocationResult {
        val state = peerStates[cert.contactId]
            ?: return RevocationResult.Rejected("NO_FIRST_QR_BINDING")

        if (!state.binding.sasVerified) {
            return RevocationResult.Rejected("FIRST_QR_NOT_SAS_VERIFIED")
        }
        if (cert.newHybridPublicKey.size != HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            return RevocationResult.Rejected("INVALID_NEW_HYBRID_PK_SIZE")
        }
        if (!cert.recoveryPublicKey.contentEquals(state.binding.recoveryPublicKey)) {
            return RevocationResult.Rejected("RECOVERY_KEY_MISMATCH_WITH_FIRST_QR")
        }
        if (cert.newEpoch <= state.currentEpoch || cert.revokedEpoch < state.currentEpoch) {
            return RevocationResult.Rejected("STALE_OR_REPLAYED_REVOCATION_EPOCH")
        }

        val transcript = buildRevocationTranscript(
            contactId = cert.contactId,
            initialHybridPkHash = state.binding.initialHybridPkHash,
            revokedEpoch = cert.revokedEpoch,
            newEpoch = cert.newEpoch,
            newHybridPublicKey = cert.newHybridPublicKey
        )
        if (!Ed25519Engine.verify(state.binding.recoveryPublicKey, transcript, cert.signature)) {
            return RevocationResult.Rejected("INVALID_REVOCATION_SIGNATURE")
        }

        val updated = state.copy(
            currentEpoch = cert.newEpoch,
            activeHybridPublicKey = cert.newHybridPublicKey.copyOf(),
            appliedRevocations = state.appliedRevocations + cert
        )
        peerStates[cert.contactId] = updated
        return RevocationResult.AcceptedNewEpoch(updated.currentEpoch, updated.activeHybridPublicKey)
    }

    /**
     * Reconciles a group member returning after an offline period by verifying and applying
     * all pending revocation certificates in epoch order.
     */
    fun reconcileOfflineGroupMember(
        contactId: String,
        pendingCertificates: List<KeyRevocationCertificate>
    ): OfflineReconciliationResult {
        val initialState = peerStates[contactId]
            ?: return OfflineReconciliationResult(false, 0L, 0L, 0, "NO_FIRST_QR_BINDING")

        val startEpoch = initialState.currentEpoch
        var applied = 0
        for (cert in pendingCertificates.sortedBy { it.newEpoch }) {
            val current = peerStates[contactId]!!.currentEpoch
            // Ignore certificates already superseded before offline return, but reject invalid signatures/keys
            if (cert.newEpoch <= current) {
                if (!cert.recoveryPublicKey.contentEquals(initialState.binding.recoveryPublicKey)) {
                    return OfflineReconciliationResult(false, startEpoch, current, applied, "RECOVERY_KEY_MISMATCH_WITH_FIRST_QR")
                }
                continue
            }
            when (val res = applyRevocation(cert)) {
                is RevocationResult.AcceptedNewEpoch -> applied++
                is RevocationResult.Rejected -> {
                    return OfflineReconciliationResult(false, startEpoch, peerStates[contactId]!!.currentEpoch, applied, res.reason)
                }
            }
        }
        val finalEpoch = peerStates[contactId]!!.currentEpoch
        return OfflineReconciliationResult(true, startEpoch, finalEpoch, applied)
    }

    /** Returns true only if a message claims the contact's active (non-revoked) epoch. */
    fun isEpochActive(contactId: String, messageEpoch: Long): Boolean {
        val state = peerStates[contactId] ?: return false
        return messageEpoch == state.currentEpoch
    }

    private fun buildRevocationTranscript(
        contactId: String,
        initialHybridPkHash: ByteArray,
        revokedEpoch: Long,
        newEpoch: Long,
        newHybridPublicKey: ByteArray
    ): ByteArray {
        val contactBytes = contactId.toByteArray(Charsets.UTF_8)
        val newPkHash = CryptoUtils.sha256(newHybridPublicKey)
        val buf = ByteBuffer.allocate(
            REVOCATION_DOMAIN.size + 4 + contactBytes.size + initialHybridPkHash.size + 8 + 8 + newPkHash.size
        )
        buf.put(REVOCATION_DOMAIN)
        buf.putInt(contactBytes.size)
        buf.put(contactBytes)
        buf.put(initialHybridPkHash)
        buf.putLong(revokedEpoch)
        buf.putLong(newEpoch)
        buf.put(newPkHash)
        return buf.array()
    }
}
