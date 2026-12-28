package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.crypto.HybridKemEngine
import org.pqchat.dht.crypto.SqiSignEngine
import org.pqchat.dht.crypto.SqiSignParamSet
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
 * 5. Hybrid `0x0F v2` (`Ed25519 + SQIsign Level III`) remains **disabled for production**
 *    ([HYBRID_REVOCATION_V2_PRODUCTION_ENABLED] = `false`) while Bouncy Castle 1.87 ships
 *    SQIsign v2.0 (`97/224/529`) rather than SQIsign 3.0 (`129/306/417`).
 */
class KeyRevocationManager {

    /**
     * Key-derivation utilities and domain constants for [KeyRevocationManager].
     */
    companion object {
        private val REVOCATION_DOMAIN = "PQCHAT_KEY_REVOCATION_V1".toByteArray(Charsets.UTF_8)
        private val OFFLINE_MASTER_SALT = "PQCHAT_OFFLINE_MASTER_KEY_SALT_V1".toByteArray(Charsets.UTF_8)
        private val OFFLINE_MASTER_INFO = "ed25519-offline-revocation-key-v1".toByteArray(Charsets.UTF_8)

        /**
         * Production activation gate for hybrid `0x0F v2` (`Ed25519 + SQIsign Level III`).
         * Remains `false` until a stable Maven Central Bouncy Castle release ships SQIsign 3.0.
         */
        const val HYBRID_REVOCATION_V2_PRODUCTION_ENABLED = false

        /**
         * Returns `true` only when the runtime Bouncy Castle library supports SQIsign 3.0
         * (`129/306/417`) **and** [HYBRID_REVOCATION_V2_PRODUCTION_ENABLED] is `true`.
         */
        fun isHybridRevocationV2ProductionReady(): Boolean = SqiSignEngine.isSqisign30Available() && HYBRID_REVOCATION_V2_PRODUCTION_ENABLED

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

    /**
     * Immutable trust anchor binding a contact's first SAS-verified QR public key to their Ed25519 recovery key.
     */
    data class FirstVerifiedQrBinding(
        /** Unique local identifier of the verified contact. */
        val contactId: String,
        /** SHA-256 digest of the contact's initial 832-byte hybrid QR public key. */
        val initialHybridPkHash: ByteArray, // SHA-256 of first verified 832B QR hybrid public key
        /** 32-byte Ed25519 recovery public key pinned at first SAS verification. */
        val recoveryPublicKey: ByteArray,   // 32B Ed25519 recovery public key bound to first QR
        /** Whether the initial QR handshake was SAS-verified before binding. */
        val sasVerified: Boolean
    )

    /**
     * Persistent authenticated recovery key binding supporting anti-downgrade checks and
     * separated delivery of the 832-byte replacement hybrid public key.
     */
    data class RecoveryKeyBinding(
        /** Unique contact identifier. */
        val contactId: String,
        /** Cryptographic parameter version (`CRYPTO_PARAM_*`). */
        val cryptoParamVersion: Byte,
        /** Minimum accepted Type `0x0F` wire version (`1` or `2`). */
        val minAcceptedRevocationVersion: Int,
        /** Whether the binding originated from an SAS-verified session. */
        val sasVerified: Boolean,
        /** SHA-256 digest of the initial 832-byte hybrid QR public key. */
        val initialHybridPkHash: ByteArray,
        /** Pinned 32-byte Ed25519 Offline Master public key. */
        val ed25519RecoveryPublicKey: ByteArray,
        /** Pinned dedicated SQIsign Level III recovery public key (null for v1-only bindings). */
        val sqiSignRecoveryPublicKey: ByteArray?,
        /** Currently active monotonic key epoch for this contact. */
        val currentEpoch: Long = 1L,
        /** Highest verified revoked epoch watermark persisted across restarts. */
        val lastVerifiedRevokedEpoch: Long = 0L,
        /** Optional pending replacement key transition committed by a verified `0x0F v2` frame. */
        val pendingTransition: PendingHybridKeyTransition? = null,
        /** UTC epoch millisecond timestamp when this binding was recorded. */
        val boundAtTimestampUtc: Long = System.currentTimeMillis()
    )

    /**
     * Pending epoch rotation committed by a verified `0x0F v2` frame awaiting separated
     * delivery of the full 832-byte `newHybridPublicKey`.
     */
    data class PendingHybridKeyTransition(
        /** Contact identifier whose replacement key is awaited. */
        val contactId: String,
        /** Revoked epoch invalidated by the signed `0x0F v2` frame. */
        val revokedEpoch: Long,
        /** Replacement epoch committed by the signed `0x0F v2` frame. */
        val newEpoch: Long,
        /** 32-byte SHA-256 hash committed to the replacement 832-byte hybrid public key. */
        val expectedNewHybridPkHash: ByteArray,
        /** Whether completing the transition requires fresh QR/SAS re-verification. */
        val requiresQrRehandshake: Boolean
    )

    /** Outcome of completing a separated 832-byte `newHybridPublicKey` transition. */
    sealed class TransitionCompletionResult {
        /** Replacement public key matched the committed hash and advanced the active epoch. */
        data class Completed(
            /** Newly activated epoch number. */
            val newEpoch: Long,
            /** Newly activated 832-byte hybrid public key. */
            val activeHybridPk: ByteArray
        ) : TransitionCompletionResult()

        /** Transition failed validation and was rejected with [reason]. */
        data class Rejected(
            /** Machine-readable rejection reason code. */
            val reason: String
        ) : TransitionCompletionResult()
    }

    /**
     * Signed certificate rotating a contact from [revokedEpoch] to [newEpoch] with [newHybridPublicKey].
     */
    data class KeyRevocationCertificate(
        /** Identifier of the contact whose key epoch is being rotated. */
        val contactId: String,
        /** Key epoch being revoked. */
        val revokedEpoch: Long,
        /** Strictly higher replacement key epoch. */
        val newEpoch: Long,
        /** Replacement 832-byte hybrid (`ML-KEM-512 + X25519`) public key. */
        val newHybridPublicKey: ByteArray,
        /** 32-byte Ed25519 recovery public key used to sign this certificate. */
        val recoveryPublicKey: ByteArray,
        /** 64-byte Ed25519 signature over the domain-separated revocation transcript. */
        val signature: ByteArray
    )

    /**
     * Current verified epoch state and revocation history tracked for a single contact.
     */
    data class PeerEpochState(
        /** Immutable trust binding created at first SAS-verified QR exchange. */
        val binding: FirstVerifiedQrBinding,
        /** Currently active monotonic key epoch for this contact. */
        val currentEpoch: Long,
        /** Currently active 832-byte hybrid public key for this contact. */
        val activeHybridPublicKey: ByteArray,
        /** Ordered list of verified revocation certificates applied to reach [currentEpoch]. */
        val appliedRevocations: List<KeyRevocationCertificate> = emptyList()
    )

    /**
     * Outcome of validating and applying a [KeyRevocationCertificate].
     */
    sealed class RevocationResult {
        /** Certificate verified successfully and advanced the peer to [newEpoch]. */
        data class AcceptedNewEpoch(
            /** Newly activated epoch number. */
            val newEpoch: Long,
            /** Newly activated 832-byte hybrid public key. */
            val activeHybridPk: ByteArray
        ) : RevocationResult()

        /** Certificate failed verification and was rejected with [reason]. */
        data class Rejected(
            /** Machine-readable rejection code explaining why the certificate was discarded. */
            val reason: String
        ) : RevocationResult()
    }

    /**
     * Summary returned after reconciling pending revocation certificates for an offline returning member.
     */
    data class OfflineReconciliationResult(
        /** True if all pending certificates verified cleanly or were already superseded validly. */
        val synced: Boolean,
        /** Contact epoch prior to reconciliation. */
        val previousEpoch: Long,
        /** Contact epoch after reconciliation completed or halted. */
        val reconciledEpoch: Long,
        /** Number of new revocation certificates applied during reconciliation. */
        val appliedCertificates: Int,
        /** Failure code if reconciliation aborted due to an invalid certificate, or null on success. */
        val rejectedReason: String? = null
    )

    /**
     * Verified alert metadata extracted from an inbound Type `0x0F` key-revocation frame.
     */
    data class VerifiedRevocationAlert(
        /** Canonical identifier of the revoked peer or identity. */
        val revokedIdentifier: String,
        /** Local contact identifier associated with the alert, if known. */
        val associatedContactId: String?,
        /** Resolved group UUID or hex identifier if the revocation is group-scoped, or null. */
        val groupId: String?,
        /** Monotonic epoch number marked as revoked. */
        val revokedEpoch: Long,
        /** Protocol reason byte carried inside the revocation frame. */
        val reasonCode: Byte,
        /** UTC timestamp in milliseconds when the revocation was signed. */
        val revokedAtTimestampUtc: Long,
        /** Hexadecimal encoding of the signer's 32-byte Offline Master Ed25519 public key. */
        val offlineMasterPublicKeyHex: String,
        /** Hexadecimal encoding of the 32-byte SHA-256 hash of the compromised identity. */
        val compromisedIdentityHashHex: String,
        /** Optional human-readable revocation note from the frame. */
        val note: String,
        /** Whether peers must complete a fresh QR re-handshake before resuming communication. */
        val requiresQrRehandshake: Boolean = true,
        /** Cryptographic parameter version verifying this alert (`CRYPTO_PARAM_*`). */
        val cryptoParamVersion: Byte = BinaryFrameCodec.CRYPTO_PARAM_ED25519_ONLY_V1,
        /** Replacement epoch committed by a `0x0F v2` frame (`0` for legacy v1 frames). */
        val newEpoch: Long = 0L,
        /** Hex-encoded SHA-256 hash of the separated 832 B replacement key (empty if unset). */
        val newHybridPkHashHex: String = ""
    )

    /**
     * Outcome of verifying an inbound Type `0x0F` key-revocation frame.
     */
    sealed class FrameRevocationVerification {
        /** Frame signature, pinned key, and monotonic epoch checks succeeded. */
        data class Verified(
            /** Verified revocation details produced from the frame payload. */
            val alert: VerifiedRevocationAlert
        ) : FrameRevocationVerification()

        /** Frame failed validation and was rejected with [reason]. */
        data class Rejected(
            /** Machine-readable rejection code describing the failed check. */
            val reason: String
        ) : FrameRevocationVerification()
    }

    private val peerStates = ConcurrentHashMap<String, PeerEpochState>()
    private val pinnedOfflineMasterKeys = ConcurrentHashMap<String, ByteArray>()
    private val verifiedRevokedEpochs = ConcurrentHashMap<String, Long>()
    private val hybridBindings = ConcurrentHashMap<String, RecoveryKeyBinding>()
    private val pendingTransitions = ConcurrentHashMap<String, PendingHybridKeyTransition>()

    /** Pins a 32-byte Ed25519 Offline Master public key for [identifier] to enforce key continuity on Type `0x0F` revocations. */
    fun registerPinnedOfflineMasterKey(identifier: String, offlineMasterPublicKey: ByteArray) {
        require(identifier.isNotBlank()) { "Identifier must not be blank" }
        require(offlineMasterPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE) {
            "Offline Master public key must be ${Ed25519Engine.PUBLIC_KEY_SIZE} bytes"
        }
        pinnedOfflineMasterKeys[identifier] = offlineMasterPublicKey.copyOf()
    }

    /** Returns a defensive copy of the pinned Offline Master public key for [identifier], or null if unpinned. */
    fun getPinnedOfflineMasterKey(identifier: String): ByteArray? =
        pinnedOfflineMasterKeys[identifier]?.copyOf()

    /** Removes any pinned Offline Master public key associated with [identifier]. */
    fun clearPinnedOfflineMasterKey(identifier: String) {
        pinnedOfflineMasterKeys.remove(identifier)
    }

    /** Clears the last recorded revoked epoch watermark for [identifier]. */
    fun clearVerifiedRevokedEpoch(identifier: String) {
        verifiedRevokedEpochs.remove(identifier)
    }

    /**
     * Registers an immutable, SAS-verified hybrid recovery binding (`Ed25519 + SQIsign Level III`)
     * for [contactId], enforcing key-purpose separation against [directTextSqiSignPublicKey]
     * and preventing silent rebinding or parameter downgrade.
     *
     * @throws IllegalArgumentException if inputs are invalid, unverified, or reuse the direct-text SQIsign key.
     * @throws IllegalStateException if [contactId] already has a binding.
     */
    fun registerHybridRecoveryBinding(
        contactId: String,
        initialHybridPublicKey: ByteArray,
        ed25519RecoveryPublicKey: ByteArray,
        sqiSignRecoveryPublicKey: ByteArray,
        paramSet: SqiSignParamSet,
        sasVerified: Boolean,
        directTextSqiSignPublicKey: ByteArray? = null,
        boundAtTimestampUtc: Long = System.currentTimeMillis()
    ): RecoveryKeyBinding {
        require(contactId.isNotBlank()) { "contactId must not be blank" }
        require(sasVerified) { "Cannot bind recovery key before SAS verification" }
        require(initialHybridPublicKey.size == HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            "Initial hybrid public key must be ${HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE} bytes"
        }
        require(ed25519RecoveryPublicKey.size == Ed25519Engine.PUBLIC_KEY_SIZE) {
            "Ed25519 recovery public key must be ${Ed25519Engine.PUBLIC_KEY_SIZE} bytes"
        }
        require(sqiSignRecoveryPublicKey.size == paramSet.publicKeySize) {
            "SQIsign recovery public key must be ${paramSet.publicKeySize} bytes for ${paramSet.specVersion}"
        }
        require(directTextSqiSignPublicKey == null || !directTextSqiSignPublicKey.contentEquals(sqiSignRecoveryPublicKey)) {
            "SQISIGN_KEY_PURPOSE_COLLISION: revocation recovery key must differ from direct-text SQIsign key"
        }
        check(!hybridBindings.containsKey(contactId)) {
            "Hybrid recovery key already bound for contact '$contactId'; silent rebinding is forbidden"
        }

        val initialHash = CryptoUtils.sha256(initialHybridPublicKey)
        val binding = RecoveryKeyBinding(
            contactId = contactId,
            cryptoParamVersion = paramSet.wireId,
            minAcceptedRevocationVersion = BinaryFrameCodec.KEY_REVOCATION_VERSION_V2.toInt(),
            sasVerified = true,
            initialHybridPkHash = initialHash,
            ed25519RecoveryPublicKey = ed25519RecoveryPublicKey.copyOf(),
            sqiSignRecoveryPublicKey = sqiSignRecoveryPublicKey.copyOf(),
            currentEpoch = 1L,
            lastVerifiedRevokedEpoch = 0L,
            pendingTransition = null,
            boundAtTimestampUtc = boundAtTimestampUtc
        )
        hybridBindings[contactId] = binding
        pinnedOfflineMasterKeys[contactId] = ed25519RecoveryPublicKey.copyOf()
        if (!peerStates.containsKey(contactId)) {
            peerStates[contactId] = PeerEpochState(
                binding = FirstVerifiedQrBinding(
                    contactId = contactId,
                    initialHybridPkHash = initialHash.copyOf(),
                    recoveryPublicKey = ed25519RecoveryPublicKey.copyOf(),
                    sasVerified = true
                ),
                currentEpoch = 1L,
                activeHybridPublicKey = initialHybridPublicKey.copyOf()
            )
        }
        return binding
    }

    /** Returns the persistent-backed [RecoveryKeyBinding] for [contactId], or `null` if unbound. */
    fun getRecoveryBinding(contactId: String): RecoveryKeyBinding? = hybridBindings[contactId]

    /** Returns any pending separated 832-byte `newHybridPublicKey` transition for [contactId], or `null`. */
    fun getPendingTransition(contactId: String): PendingHybridKeyTransition? = pendingTransitions[contactId]

    /** Exports defensive copies of all registered recovery bindings for Room persistence. */
    fun exportBindingsSnapshot(): List<RecoveryKeyBinding> = hybridBindings.values.map { binding ->
        binding.copy(
            initialHybridPkHash = binding.initialHybridPkHash.copyOf(),
            ed25519RecoveryPublicKey = binding.ed25519RecoveryPublicKey.copyOf(),
            sqiSignRecoveryPublicKey = binding.sqiSignRecoveryPublicKey?.copyOf(),
            pendingTransition = binding.pendingTransition?.copy(
                expectedNewHybridPkHash = binding.pendingTransition.expectedNewHybridPkHash.copyOf()
            )
        )
    }

    /** Hydrates previously persisted [bindings] from Room into memory (e.g., on process restart). */
    fun restoreBindingsSnapshot(bindings: List<RecoveryKeyBinding>) {
        for (binding in bindings) {
            val copy = binding.copy(
                initialHybridPkHash = binding.initialHybridPkHash.copyOf(),
                ed25519RecoveryPublicKey = binding.ed25519RecoveryPublicKey.copyOf(),
                sqiSignRecoveryPublicKey = binding.sqiSignRecoveryPublicKey?.copyOf(),
                pendingTransition = binding.pendingTransition?.copy(
                    expectedNewHybridPkHash = binding.pendingTransition.expectedNewHybridPkHash.copyOf()
                )
            )
            hybridBindings[copy.contactId] = copy
            pinnedOfflineMasterKeys[copy.contactId] = copy.ed25519RecoveryPublicKey.copyOf()
            if (copy.lastVerifiedRevokedEpoch > 0L) {
                val prev = verifiedRevokedEpochs[copy.contactId] ?: 0L
                if (copy.lastVerifiedRevokedEpoch > prev) {
                    verifiedRevokedEpochs[copy.contactId] = copy.lastVerifiedRevokedEpoch
                }
            }
            if (copy.pendingTransition != null) {
                pendingTransitions[copy.contactId] = copy.pendingTransition
            } else {
                pendingTransitions.remove(copy.contactId)
            }
        }
    }

    /**
     * Completes a separated epoch rotation once the full 832-byte [newHybridPublicKey] arrives,
     * verifying SHA-256 hash equality against the signed `0x0F v2` commitment and enforcing
     * fresh QR/SAS re-verification when required.
     */
    fun completePendingEpochTransition(
        contactId: String,
        newHybridPublicKey: ByteArray,
        qrSasReverified: Boolean
    ): TransitionCompletionResult {
        val pending = pendingTransitions[contactId]
            ?: return TransitionCompletionResult.Rejected("NO_PENDING_KEY_TRANSITION")
        if (newHybridPublicKey.size != HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE) {
            return TransitionCompletionResult.Rejected("INVALID_NEW_HYBRID_PK_SIZE")
        }
        val actualHash = CryptoUtils.sha256(newHybridPublicKey)
        if (!actualHash.contentEquals(pending.expectedNewHybridPkHash)) {
            return TransitionCompletionResult.Rejected("NEW_HYBRID_PK_HASH_MISMATCH")
        }
        if (pending.requiresQrRehandshake && !qrSasReverified) {
            return TransitionCompletionResult.Rejected("QR_SAS_REVERIFICATION_REQUIRED")
        }

        val binding = hybridBindings[contactId]
        if (binding != null) {
            hybridBindings[contactId] = binding.copy(
                currentEpoch = maxOf(binding.currentEpoch, pending.newEpoch),
                pendingTransition = null
            )
        }
        val state = peerStates[contactId]
        if (state != null) {
            peerStates[contactId] = state.copy(
                currentEpoch = maxOf(state.currentEpoch, pending.newEpoch),
                activeHybridPublicKey = newHybridPublicKey.copyOf()
            )
        }
        pendingTransitions.remove(contactId)
        return TransitionCompletionResult.Completed(pending.newEpoch, newHybridPublicKey.copyOf())
    }

    private fun lookupBinding(contactId: String?, signerIdentifier: String?, revokedIdentifier: String): RecoveryKeyBinding? {
        if (contactId != null) {
            hybridBindings[contactId]?.let { return it }
        }
        if (signerIdentifier != null) {
            hybridBindings[signerIdentifier]?.let { return it }
        }
        return hybridBindings[revokedIdentifier]
    }

    /**
     * Verifies a Type `0x0F` [BinaryFrameCodec.DecodedPayload.KeyRevocation] frame against:
     * 1. Frame version, cryptographic parameter version & anti-downgrade floor
     * 2. Pinned Offline Master Ed25519 key (and pinned SQIsign recovery key for v2)
     * 3. Ed25519 signature (v1) or **both** Ed25519 + SQIsign Level III signatures (v2)
     * 4. Monotonic revocation epoch against previously verified revocations
     */
    fun verifyKeyRevocationFrame(
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation,
        contactId: String?,
        groupId: String?,
        signerIdentifier: String? = null
    ): FrameRevocationVerification {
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

        val binding = lookupBinding(contactId, signerIdentifier, payload.revokedIdentifier)
        return when (payload.version) {
            BinaryFrameCodec.KEY_REVOCATION_VERSION ->
                verifyV1Frame(payload, contactId, groupId, signerIdentifier, binding)

            BinaryFrameCodec.KEY_REVOCATION_VERSION_V2 ->
                verifyV2Frame(payload, contactId, groupId, binding)

            else -> FrameRevocationVerification.Rejected("UNSUPPORTED_REVOCATION_VERSION")
        }
    }

    private fun verifyV1Frame(
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation,
        contactId: String?,
        groupId: String?,
        signerIdentifier: String?,
        binding: RecoveryKeyBinding?
    ): FrameRevocationVerification {
        if (binding != null && binding.minAcceptedRevocationVersion >= BinaryFrameCodec.KEY_REVOCATION_VERSION_V2.toInt()) {
            return FrameRevocationVerification.Rejected("REVOCATION_AUTH_DOWNGRADE_REJECTED")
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

        val resolvedGroupId = resolveGroupId(groupId, payload)
        return FrameRevocationVerification.Verified(
            VerifiedRevocationAlert(
                revokedIdentifier = payload.revokedIdentifier,
                associatedContactId = contactId,
                groupId = resolvedGroupId,
                revokedEpoch = payload.revokedEpoch,
                reasonCode = payload.reasonCode,
                revokedAtTimestampUtc = payload.revokedAtTimestampUtc,
                offlineMasterPublicKeyHex = CryptoUtils.toHex(payload.offlineMasterPublicKey),
                compromisedIdentityHashHex = CryptoUtils.toHex(payload.compromisedIdentityHash),
                note = payload.note,
                requiresQrRehandshake = payload.requiresQrRehandshake,
                cryptoParamVersion = BinaryFrameCodec.CRYPTO_PARAM_ED25519_ONLY_V1
            )
        )
    }

    private fun verifyV2Frame(
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation,
        contactId: String?,
        groupId: String?,
        binding: RecoveryKeyBinding?
    ): FrameRevocationVerification {
        if (binding == null || !binding.sasVerified || binding.sqiSignRecoveryPublicKey == null) {
            return FrameRevocationVerification.Rejected("NO_AUTHENTICATED_RECOVERY_BINDING")
        }
        if (payload.cryptoParamVersion < binding.cryptoParamVersion) {
            return FrameRevocationVerification.Rejected("CRYPTO_PARAM_DOWNGRADE_REJECTED")
        }
        val paramSet = SqiSignParamSet.fromWireId(payload.cryptoParamVersion)
            ?: return FrameRevocationVerification.Rejected("UNSUPPORTED_CRYPTO_PARAM_VERSION")
        if (!SqiSignEngine.isParamSetSupportedAtRuntime(paramSet)) {
            val code = if (paramSet == SqiSignParamSet.V3_0_LVL3) {
                "UNAVAILABLE_SQISIGN_3_0_LIBRARY"
            } else {
                "UNAVAILABLE_SQISIGN_PARAM_SET"
            }
            return FrameRevocationVerification.Rejected(code)
        }
        if (payload.newHybridPkHash.size != 32) {
            return FrameRevocationVerification.Rejected("INVALID_NEW_HYBRID_PK_HASH_SIZE")
        }
        if (payload.newEpoch > 0L && payload.newEpoch <= payload.revokedEpoch) {
            return FrameRevocationVerification.Rejected("INVALID_NEW_EPOCH")
        }
        if (!payload.offlineMasterPublicKey.contentEquals(binding.ed25519RecoveryPublicKey)) {
            return FrameRevocationVerification.Rejected("OFFLINE_MASTER_KEY_MISMATCH")
        }
        if (payload.sqiSignRecoveryPublicKey.size != paramSet.publicKeySize ||
            !payload.sqiSignRecoveryPublicKey.contentEquals(binding.sqiSignRecoveryPublicKey)
        ) {
            return FrameRevocationVerification.Rejected("SQISIGN_RECOVERY_KEY_MISMATCH")
        }
        if (!BinaryFrameCodec.verifyKeyRevocationSignature(payload)) {
            return FrameRevocationVerification.Rejected("INVALID_HYBRID_REVOCATION_SIGNATURE")
        }
        val prevWatermark = maxOf(
            verifiedRevokedEpochs[payload.revokedIdentifier] ?: 0L,
            binding.lastVerifiedRevokedEpoch
        )
        if (prevWatermark > 0L && payload.revokedEpoch <= prevWatermark) {
            return FrameRevocationVerification.Rejected("STALE_OR_REPLAYED_REVOCATION_EPOCH")
        }
        verifiedRevokedEpochs[payload.revokedIdentifier] = payload.revokedEpoch
        verifiedRevokedEpochs[binding.contactId] = maxOf(
            verifiedRevokedEpochs[binding.contactId] ?: 0L,
            payload.revokedEpoch
        )

        val hasCommittedNewKey = payload.newHybridPkHash.any { it != 0.toByte() }
        val pending = if (hasCommittedNewKey) {
            val targetEpoch = if (payload.newEpoch > 0L) payload.newEpoch else payload.revokedEpoch + 1L
            PendingHybridKeyTransition(
                contactId = binding.contactId,
                revokedEpoch = payload.revokedEpoch,
                newEpoch = targetEpoch,
                expectedNewHybridPkHash = payload.newHybridPkHash.copyOf(),
                requiresQrRehandshake = payload.requiresQrRehandshake
            ).also { pendingTransitions[binding.contactId] = it }
        } else {
            binding.pendingTransition
        }
        hybridBindings[binding.contactId] = binding.copy(
            lastVerifiedRevokedEpoch = payload.revokedEpoch,
            pendingTransition = pending
        )

        val resolvedGroupId = resolveGroupId(groupId, payload)
        return FrameRevocationVerification.Verified(
            VerifiedRevocationAlert(
                revokedIdentifier = payload.revokedIdentifier,
                associatedContactId = contactId ?: binding.contactId,
                groupId = resolvedGroupId,
                revokedEpoch = payload.revokedEpoch,
                reasonCode = payload.reasonCode,
                revokedAtTimestampUtc = payload.revokedAtTimestampUtc,
                offlineMasterPublicKeyHex = CryptoUtils.toHex(payload.offlineMasterPublicKey),
                compromisedIdentityHashHex = CryptoUtils.toHex(payload.compromisedIdentityHash),
                note = payload.note,
                requiresQrRehandshake = payload.requiresQrRehandshake,
                cryptoParamVersion = payload.cryptoParamVersion,
                newEpoch = payload.newEpoch,
                newHybridPkHashHex = if (hasCommittedNewKey) CryptoUtils.toHex(payload.newHybridPkHash) else ""
            )
        )
    }

    private fun resolveGroupId(
        groupId: String?,
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation
    ): String? = groupId ?: if (payload.isGroupScoped && payload.groupId.any { it != 0.toByte() }) {
        try {
            val bb = ByteBuffer.wrap(payload.groupId)
            java.util.UUID(bb.long, bb.long).toString()
        } catch (_: Exception) {
            CryptoUtils.toHex(payload.groupId)
        }
    } else {
        null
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

    /** Returns the current [PeerEpochState] for [contactId], or null if no first QR binding exists. */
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
