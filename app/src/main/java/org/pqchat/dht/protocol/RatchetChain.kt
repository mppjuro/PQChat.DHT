package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Dual Unidirectional KDF Ratchet & Key Hopping Engine.
 *
 * For each step i:
 * Entropy_i = HKDF-Expand(ChainKey^i, "step" || i, 128)
 * - Bytes 0..31: MsgKey_i (AES-256-GCM symmetric key)
 * - Bytes 32..63: EdSeed_i (Ed25519 deterministic key pair pk_i, sk_i)
 * - Bytes 64..127: ChainKey^{i+1} (Next chain state)
 * - DHT Address: Target_i = SHA-1(pk_i)
 */
object RatchetChain {

    /** Byte length of a unidirectional ratchet chain key (`64` bytes). */
    const val CHAIN_KEY_SIZE = 64

    /** Byte length of a per-message AES-256-GCM key (`32` bytes). */
    const val MSG_KEY_SIZE = 32

    /** Byte length of a per-slot Ed25519 private signing seed (`32` bytes). */
    const val ED_SEED_SIZE = 32

    /** Total HKDF-Expand output bytes derived per ratchet step (`128` bytes). */
    const val TOTAL_ENTROPY_SIZE = 128

    /** Maximum number of ratchet steps permitted in a single [fastForwardChain] invocation. */
    const val MAX_RESYNC_FAST_FORWARD_STEPS = 512

    /** Byte length of an independent Type `0x0E` resync rendezvous root (`64` bytes). */
    const val RESYNC_ROOT_SIZE = 64

    /**
     * Derived keys and DHT rendezvous target for a Type `0x0E` ratchet resynchronization slot.
     */
    data class ResyncSlotParameters(
        /** Rekey epoch bound into this resync rendezvous slot. */
        val rekeyEpoch: Long,
        /** 32-byte AES-256-GCM key protecting the Type `0x0E` resync frame. */
        val msgKey: ByteArray,
        /** 32-byte Ed25519 signing seed for publishing at [target]. */
        val edPrivateKeySeed: ByteArray,
        /** 32-byte Ed25519 public key corresponding to [edPrivateKeySeed]. */
        val edPublicKey: ByteArray,
        /** 20-byte BEP-44 SHA-1 target (`SHA-1(edPublicKey)`). */
        val target: ByteArray
    ) {
        /** Zeroes [msgKey] and [edPrivateKeySeed] in memory. */
        fun zeroSensitiveMemory() {
            msgKey.fill(0)
            edPrivateKeySeed.fill(0)
        }

        /** Compares two [ResyncSlotParameters] instances by [rekeyEpoch] and byte-array contents. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ResyncSlotParameters) return false
            return rekeyEpoch == other.rekeyEpoch &&
                msgKey.contentEquals(other.msgKey) &&
                edPrivateKeySeed.contentEquals(other.edPrivateKeySeed) &&
                edPublicKey.contentEquals(other.edPublicKey) &&
                target.contentEquals(other.target)
        }

        /** Computes a content-based hash code across [rekeyEpoch] and all key/target byte arrays. */
        override fun hashCode(): Int {
            var result = rekeyEpoch.hashCode()
            result = 31 * result + msgKey.contentHashCode()
            result = 31 * result + edPrivateKeySeed.contentHashCode()
            result = 31 * result + edPublicKey.contentHashCode()
            result = 31 * result + target.contentHashCode()
            return result
        }
    }

    /**
     * Derived encryption key, ephemeral Ed25519 identity, DHT target, and next chain key for step [counter].
     */
    data class SlotParameters(
        /** Monotonic step counter for which this slot was derived. */
        val counter: Int,
        /** 32-byte AES-256-GCM key for encrypting or decrypting the frame at [target]. */
        val msgKey: ByteArray,
        /** 32-byte ephemeral Ed25519 private signing seed for publishing at [target]. */
        val edPrivateKeySeed: ByteArray,
        /** 32-byte ephemeral Ed25519 public key corresponding to [edPrivateKeySeed]. */
        val edPublicKey: ByteArray,
        /** 20-byte BEP-44 SHA-1 target (`SHA-1(edPublicKey)`). */
        val target: ByteArray,
        /** 64-byte advanced chain key for step `counter + 1`. */
        val nextChainKey: ByteArray
    ) {
        /** Zeroes [msgKey], [edPrivateKeySeed], and [nextChainKey] in memory. */
        fun zeroSensitiveMemory() {
            msgKey.fill(0)
            edPrivateKeySeed.fill(0)
            nextChainKey.fill(0)
        }

        /** Compares two [SlotParameters] instances by [counter] and byte-array contents. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SlotParameters) return false
            return counter == other.counter &&
                    msgKey.contentEquals(other.msgKey) &&
                    edPrivateKeySeed.contentEquals(other.edPrivateKeySeed) &&
                    edPublicKey.contentEquals(other.edPublicKey) &&
                    target.contentEquals(other.target) &&
                    nextChainKey.contentEquals(other.nextChainKey)
        }

        /** Computes a content-based hash code across [counter] and all derived byte arrays. */
        override fun hashCode(): Int {
            var result = counter
            result = 31 * result + msgKey.contentHashCode()
            result = 31 * result + edPrivateKeySeed.contentHashCode()
            result = 31 * result + edPublicKey.contentHashCode()
            result = 31 * result + target.contentHashCode()
            result = 31 * result + nextChainKey.contentHashCode()
            return result
        }
    }

    /**
     * Build info bytes for HKDF-Expand: "step" || i (as 32-bit big-endian integer)
     */
    private fun buildStepInfo(counter: Int): ByteArray {
        val buffer = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        buffer.put("step".toByteArray(Charsets.UTF_8))
        buffer.putInt(counter)
        return buffer.array()
    }

    /**
     * Derives slot parameters for step i from the current ChainKey.
     */
    fun deriveSlot(chainKey: ByteArray, counter: Int): SlotParameters {
        require(chainKey.size == CHAIN_KEY_SIZE) {
            "Invalid ChainKey size: ${chainKey.size}, expected $CHAIN_KEY_SIZE"
        }

        val info = buildStepInfo(counter)
        val entropy = HkdfSha512.expand(chainKey, info, TOTAL_ENTROPY_SIZE)
        var edKeyPair: Ed25519Engine.KeyPair? = null
        var msgKey: ByteArray? = null
        var edSeed: ByteArray? = null
        var nextChainKey: ByteArray? = null
        var completed = false
        return try {
            val mk = entropy.copyOfRange(0, 32).also { msgKey = it }
            val es = entropy.copyOfRange(32, 64).also { edSeed = it }
            val nck = entropy.copyOfRange(64, 128).also { nextChainKey = it }

            edKeyPair = Ed25519Engine.generateKeyPairFromSeed(es)
            val target = Ed25519Engine.computeTarget(edKeyPair.publicKey)

            SlotParameters(
                counter = counter,
                msgKey = mk,
                edPrivateKeySeed = es,
                edPublicKey = edKeyPair.publicKey,
                target = target,
                nextChainKey = nck
            ).also { completed = true }
        } finally {
            entropy.fill(0)
            edKeyPair?.seed?.fill(0)
            if (!completed) {
                msgKey?.fill(0)
                edSeed?.fill(0)
                nextChainKey?.fill(0)
            }
        }
    }

    /**
     * Computes slots in a lookahead window [fromCounter, fromCounter + windowSize].
     * Useful for checking out-of-order slots on receiver side.
     */
    fun computeLookaheadSlots(
        startChainKey: ByteArray,
        startCounter: Int,
        windowSize: Int = 4
    ): List<SlotParameters> {
        val slots = ArrayList<SlotParameters>(windowSize + 1)
        var currentChain = startChainKey
        var currentCounter = startCounter

        try {
            for (k in 0..windowSize) {
                val slot = deriveSlot(currentChain, currentCounter)
                slots.add(slot)
                currentChain = slot.nextChainKey
                currentCounter++
            }
        } catch (t: Throwable) {
            slots.forEach { it.zeroSensitiveMemory() }
            throw t
        }

        return slots
    }

    /**
     * Injects a new post-quantum shared secret SS_rekey into the current ChainKey:
     * ChainKey = HKDF-Extract(ChainKey, SS_rekey)
     */
    fun injectRekeySecret(currentChainKey: ByteArray, ssRekey: ByteArray): ByteArray {
        require(currentChainKey.size == CHAIN_KEY_SIZE)
        require(ssRekey.size == 32)

        return HkdfSha512.extract(currentChainKey, ssRekey)
    }

    private fun resyncInfo(purpose: String, direction: String, epoch: Long): ByteArray {
        require(direction == "AliceToBob" || direction == "BobToAlice")
        require(epoch >= 0L)
        val label = "PQChat.ResyncV2.$purpose.$direction".toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(label.size + Long.SIZE_BYTES).put(label).putLong(epoch).array()
    }

    /** Derives the resync root independently from both message chains at handshake time. */
    fun deriveHandshakeResyncRoot(masterKey: ByteArray, direction: String): ByteArray =
        HkdfSha512.expand(masterKey, resyncInfo("HandshakeRoot", direction, 0), RESYNC_ROOT_SIZE)

    /** Derives a replacement resync root from fresh hybrid KEM output. */
    fun deriveRekeyResyncRoot(sharedSecret: ByteArray, direction: String, epoch: Long): ByteArray =
        HkdfSha512.derive(null, sharedSecret, resyncInfo("RekeyRoot", direction, epoch), RESYNC_ROOT_SIZE)

    /** Separates a previously persisted rendezvous root from its legacy message-chain value. */
    fun migrateLegacyResyncRoot(legacyRoot: ByteArray, direction: String, epoch: Long): ByteArray {
        require(legacyRoot.size == RESYNC_ROOT_SIZE)
        return HkdfSha512.expand(legacyRoot, resyncInfo("LegacyRoot", direction, epoch), RESYNC_ROOT_SIZE)
    }

    /** Derives the Type 0x0E rendezvous slot from the separate root for this direction and epoch. */
    fun deriveResyncSlot(root: ByteArray, direction: String, rekeyEpoch: Long): ResyncSlotParameters {
        require(root.size == RESYNC_ROOT_SIZE)
        val entropy = HkdfSha512.expand(root, resyncInfo("Slot", direction, rekeyEpoch), MSG_KEY_SIZE + ED_SEED_SIZE)
        var edKeyPair: Ed25519Engine.KeyPair? = null
        var msgKey: ByteArray? = null
        var edSeed: ByteArray? = null
        var completed = false
        return try {
            val mk = entropy.copyOfRange(0, 32).also { msgKey = it }
            val es = entropy.copyOfRange(32, 64).also { edSeed = it }
            edKeyPair = Ed25519Engine.generateKeyPairFromSeed(es)
            val target = Ed25519Engine.computeTarget(edKeyPair.publicKey)
            ResyncSlotParameters(
                rekeyEpoch = rekeyEpoch,
                msgKey = mk,
                edPrivateKeySeed = es,
                edPublicKey = edKeyPair.publicKey,
                target = target
            ).also { completed = true }
        } finally {
            entropy.fill(0)
            edKeyPair?.seed?.fill(0)
            if (!completed) {
                msgKey?.fill(0)
                edSeed?.fill(0)
            }
        }
    }

    /**
     * Advances a unidirectional KDF chain forward from [currentCounter] to [targetCounter],
     * bounded by [maxSteps] (default [MAX_RESYNC_FAST_FORWARD_STEPS]) to prevent DoS CPU exhaustion.
     */
    fun fastForwardChain(
        currentChainKey: ByteArray,
        currentCounter: Int,
        targetCounter: Int,
        maxSteps: Int = MAX_RESYNC_FAST_FORWARD_STEPS
    ): ByteArray {
        require(currentChainKey.size == CHAIN_KEY_SIZE) {
            "Invalid ChainKey size: ${currentChainKey.size}, expected $CHAIN_KEY_SIZE"
        }
        require(targetCounter >= currentCounter) {
            "Cannot fast-forward backwards: targetCounter=$targetCounter < currentCounter=$currentCounter"
        }
        val delta = targetCounter - currentCounter
        require(delta <= maxSteps) {
            "Fast-forward delta $delta exceeds max allowed steps $maxSteps"
        }
        var ck = currentChainKey.copyOf()
        var completed = false
        return try {
            for (c in currentCounter until targetCounter) {
                val prev = ck
                val slot = deriveSlot(prev, c)
                try {
                    ck = slot.nextChainKey
                } finally {
                    prev.fill(0)
                    slot.msgKey.fill(0)
                    slot.edPrivateKeySeed.fill(0)
                }
            }
            ck.also { completed = true }
        } finally {
            if (!completed) {
                ck.fill(0)
            }
        }
    }

    /**
     * Computes in advance the next expected incoming DHT rendezvous address:
     * nextExpectedTarget = SHA-1(pk_in)
     * derived deterministically from the recipient's incoming chain key and counter.
     */
    fun getNextExpectedTarget(chainKeyIn: ByteArray, counterIn: Int): ByteArray {
        val slot = deriveSlot(chainKeyIn, counterIn)
        return try {
            slot.target
        } finally {
            slot.msgKey.fill(0)
            slot.edPrivateKeySeed.fill(0)
            slot.nextChainKey.fill(0)
        }
    }

    /** Derives [SlotParameters] for step [counter] from an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKey]. */
    fun deriveSlot(chainKey: org.pqchat.dht.data.db.EncryptedBlob, counter: Int): SlotParameters =
        deriveSlot(chainKey.raw, counter)

    /** Computes lookahead [SlotParameters] from an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [startChainKey]. */
    fun computeLookaheadSlots(
        startChainKey: org.pqchat.dht.data.db.EncryptedBlob,
        startCounter: Int,
        windowSize: Int = 4
    ): List<SlotParameters> = computeLookaheadSlots(startChainKey.raw, startCounter, windowSize)

    /** Mixes post-quantum [ssRekey] into an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [currentChainKey] via HKDF-Extract. */
    fun injectRekeySecret(currentChainKey: org.pqchat.dht.data.db.EncryptedBlob, ssRekey: ByteArray): ByteArray =
        injectRekeySecret(currentChainKey.raw, ssRekey)

    /** Computes the next expected incoming 20-byte DHT target from an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKeyIn]. */
    fun getNextExpectedTarget(chainKeyIn: org.pqchat.dht.data.db.EncryptedBlob, counterIn: Int): ByteArray =
        getNextExpectedTarget(chainKeyIn.raw, counterIn)

    /**
     * Build info bytes for HKDF-Expand with group target context:
     * "group_target:" || groupId || counter || memberId.
     * Ensures strict mathematical independence of DHT targets and encryption keys across
     * all group members, eliminating Group Follower Correlation and Tombstone Collisions.
     *
     * Rationale: Same-target for all members allows a DHT observer
     * to correlate N recipients via parallel GETs to the same slot, breaking
     * group communication privacy.
     */
    fun buildGroupTargetInfo(
        groupId: ByteArray,
        counter: Int,
        memberId: ByteArray
    ): ByteArray {
        val prefix = "group_target:".toByteArray(Charsets.UTF_8)
        val gId = if (groupId.size == 16) groupId else groupId.copyOf(16)
        val mId = if (memberId.size == 16) memberId else memberId.copyOf(16)
        val buffer = ByteBuffer.allocate(prefix.size + 16 + 4 + 16).order(ByteOrder.BIG_ENDIAN)
        buffer.put(prefix)
        buffer.put(gId)
        buffer.putInt(counter)
        buffer.put(mId)
        return buffer.array()
    }

    /** String-ID overload converting [groupId] and [memberId] via [uuidStringToBytes] before building group target info. */
    fun buildGroupTargetInfo(
        groupId: String,
        counter: Int,
        memberId: String
    ): ByteArray = buildGroupTargetInfo(uuidStringToBytes(groupId), counter, uuidStringToBytes(memberId))

    /**
     * Backward-compatible helper retaining 4-tuple signature while using "group_target:" context.
     */
    fun buildGroupRecipientInfo(
        groupId: ByteArray,
        senderMemberId: ByteArray,
        recipientMemberId: ByteArray,
        seqNum: Int
    ): ByteArray {
        return buildGroupTargetInfo(groupId, seqNum, recipientMemberId)
    }

    /**
     * Derives an individual, indexed recipient slot for a group message.
     * Context: "group_target:" || groupId || counter || memberId.
     *
     * The sender's ratchet chain advances via base step (counter), yielding nextChainKey.
     * The recipient-specific target, Ed25519 seed, and msgKey are derived via HKDF-Expand
     * with context "group_target:" || groupId || counter || memberId. This guarantees that:
     * 1. No two members poll the same DHT Target (eliminates Group Follower Correlation).
     * 2. When a member fetches their message, they can safely write a 900B tombstone without
     *    affecting any other member's slot.
     */
    fun deriveGroupRecipientSlot(
        chainKey: ByteArray,
        counter: Int,
        groupId: ByteArray,
        memberId: ByteArray
    ): SlotParameters {
        require(chainKey.size == CHAIN_KEY_SIZE) {
            "Invalid ChainKey size: ${chainKey.size}, expected $CHAIN_KEY_SIZE"
        }

        // Base step to advance the ratchet chain for the sender
        val baseInfo = buildStepInfo(counter)
        val baseEntropy = HkdfSha512.expand(chainKey, baseInfo, TOTAL_ENTROPY_SIZE)
        val nextChainKey = try {
            baseEntropy.copyOfRange(64, 128)
        } finally {
            baseEntropy.fill(0)
        }

        // Recipient-specific derivation: context "group_target:" || groupId || counter || memberId
        var edKeyPair: Ed25519Engine.KeyPair? = null
        var recipientEntropy: ByteArray? = null
        var msgKey: ByteArray? = null
        var edSeed: ByteArray? = null
        var completed = false
        return try {
            val recipientInfo = buildGroupTargetInfo(groupId, counter, memberId)
            val entropy = HkdfSha512.expand(chainKey, recipientInfo, 64).also { recipientEntropy = it }
            val mk = entropy.copyOfRange(0, 32).also { msgKey = it }
            val es = entropy.copyOfRange(32, 64).also { edSeed = it }

            edKeyPair = Ed25519Engine.generateKeyPairFromSeed(es)
            val target = Ed25519Engine.computeTarget(edKeyPair.publicKey)

            SlotParameters(
                counter = counter,
                msgKey = mk,
                edPrivateKeySeed = es,
                edPublicKey = edKeyPair.publicKey,
                target = target,
                nextChainKey = nextChainKey
            ).also { completed = true }
        } finally {
            recipientEntropy?.fill(0)
            edKeyPair?.seed?.fill(0)
            if (!completed) {
                nextChainKey.fill(0)
                msgKey?.fill(0)
                edSeed?.fill(0)
            }
        }
    }

    /** Backward-compatible overload accepting [senderMemberId] and delegating to [deriveGroupRecipientSlot]. */
    fun deriveGroupRecipientSlot(
        chainKey: ByteArray,
        counter: Int,
        groupId: ByteArray,
        senderMemberId: ByteArray,
        recipientMemberId: ByteArray
    ): SlotParameters = deriveGroupRecipientSlot(chainKey, counter, groupId, recipientMemberId)

    /** Overload accepting an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKey] and binary [groupId]/[memberId]. */
    fun deriveGroupRecipientSlot(
        chainKey: org.pqchat.dht.data.db.EncryptedBlob,
        counter: Int,
        groupId: ByteArray,
        memberId: ByteArray
    ): SlotParameters = deriveGroupRecipientSlot(chainKey.raw, counter, groupId, memberId)

    /** Backward-compatible overload accepting an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKey] and [senderMemberId]. */
    fun deriveGroupRecipientSlot(
        chainKey: org.pqchat.dht.data.db.EncryptedBlob,
        counter: Int,
        groupId: ByteArray,
        senderMemberId: ByteArray,
        recipientMemberId: ByteArray
    ): SlotParameters = deriveGroupRecipientSlot(chainKey.raw, counter, groupId, recipientMemberId)

    /** Converts a UUID string [idStr] into 16 big-endian bytes, falling back to truncated SHA-256 for non-UUID strings. */
    fun uuidStringToBytes(idStr: String): ByteArray {
        return try {
            val u = java.util.UUID.fromString(idStr)
            val bb = java.nio.ByteBuffer.allocate(16).order(java.nio.ByteOrder.BIG_ENDIAN)
            bb.putLong(u.mostSignificantBits)
            bb.putLong(u.leastSignificantBits)
            bb.array()
        } catch (_: Throwable) {
            CryptoUtils.sha256(idStr.toByteArray(Charsets.UTF_8)).copyOf(16)
        }
    }

    /** String-ID overload converting [groupId] and [memberId] to 16-byte identifiers before slot derivation. */
    fun deriveGroupRecipientSlot(
        chainKey: ByteArray,
        counter: Int,
        groupId: String,
        memberId: String
    ): SlotParameters = deriveGroupRecipientSlot(
        chainKey,
        counter,
        uuidStringToBytes(groupId),
        uuidStringToBytes(memberId)
    )

    /** Backward-compatible string-ID overload accepting [senderMemberId] and delegating to [deriveGroupRecipientSlot]. */
    fun deriveGroupRecipientSlot(
        chainKey: ByteArray,
        counter: Int,
        groupId: String,
        senderMemberId: String,
        recipientMemberId: String
    ): SlotParameters = deriveGroupRecipientSlot(
        chainKey,
        counter,
        uuidStringToBytes(groupId),
        uuidStringToBytes(recipientMemberId)
    )

    /** Overload accepting an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKey] and string [groupId]/[memberId]. */
    fun deriveGroupRecipientSlot(
        chainKey: org.pqchat.dht.data.db.EncryptedBlob,
        counter: Int,
        groupId: String,
        memberId: String
    ): SlotParameters = deriveGroupRecipientSlot(
        chainKey.raw,
        counter,
        uuidStringToBytes(groupId),
        uuidStringToBytes(memberId)
    )

    /** Backward-compatible overload accepting an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [chainKey] and string [senderMemberId]. */
    fun deriveGroupRecipientSlot(
        chainKey: org.pqchat.dht.data.db.EncryptedBlob,
        counter: Int,
        groupId: String,
        senderMemberId: String,
        recipientMemberId: String
    ): SlotParameters = deriveGroupRecipientSlot(
        chainKey.raw,
        counter,
        uuidStringToBytes(groupId),
        uuidStringToBytes(recipientMemberId)
    )

    /** Derives the 32-byte HKDF entropy used as group target context material for [memberId] at [counter]. */
    fun deriveGroupMemberTargetEntropy(
        chainKey: ByteArray,
        counter: Int,
        groupId: ByteArray,
        memberId: ByteArray
    ): ByteArray {
        val recipientInfo = buildGroupTargetInfo(groupId, counter, memberId)
        return HkdfSha512.expand(chainKey, recipientInfo, 32)
    }

    /** Derives only the 20-byte BEP-44 DHT target for group member [memberId] at [counter], zeroing key material. */
    fun deriveGroupMemberTarget(
        chainKey: ByteArray,
        counter: Int,
        groupId: ByteArray,
        memberId: ByteArray
    ): ByteArray {
        val slot = deriveGroupRecipientSlot(chainKey, counter, groupId, memberId)
        return try {
            slot.target
        } finally {
            slot.msgKey.fill(0)
            slot.edPrivateKeySeed.fill(0)
            slot.nextChainKey.fill(0)
        }
    }

    /** String-ID overload returning the 20-byte BEP-44 DHT target for group member [memberId] at [counter], zeroing key material. */
    fun deriveGroupMemberTarget(
        chainKey: ByteArray,
        counter: Int,
        groupId: String,
        memberId: String
    ): ByteArray = deriveGroupMemberTarget(
        chainKey,
        counter,
        uuidStringToBytes(groupId),
        uuidStringToBytes(memberId)
    )

    /**
     * Deterministically derives a per-member 64-byte Sender ChainKey from the root group seed
     * and member ID within a group.
     *
     * In decentralized star-topology groups where participants might not all have pairwise
     * 1-on-1 contact channels with each other (e.g. Alice invited Bob and Charlie, but Bob and Charlie
     * have no direct pairwise channel), this allows all group members to immediately and deterministically
     * pre-populate the Sender Keys and RatchetChains for all participants upon group creation or
     * invite processing, eliminating any race conditions or multi-hop relay dependencies.
     */
    fun deriveGroupMemberSenderKey(
        groupSeed: ByteArray,
        groupId: ByteArray,
        memberId: ByteArray
    ): ByteArray {
        require(groupSeed.size == CHAIN_KEY_SIZE) {
            "Invalid groupSeed size: ${groupSeed.size}, expected $CHAIN_KEY_SIZE"
        }
        val info = "group_member_sender_key:".toByteArray(Charsets.UTF_8) + groupId + memberId
        return HkdfSha512.expand(groupSeed, info, CHAIN_KEY_SIZE)
    }

    /** String-ID overload deriving a per-member 64-byte Sender ChainKey from [groupSeed]. */
    fun deriveGroupMemberSenderKey(
        groupSeed: ByteArray,
        groupId: String,
        memberId: String
    ): ByteArray = deriveGroupMemberSenderKey(
        groupSeed,
        uuidStringToBytes(groupId),
        uuidStringToBytes(memberId)
    )

    /**
     * Computes group slots in a lookahead window [fromCounter, fromCounter + windowSize] for a given recipient.
     * Useful for checking out-of-order slots on receiver side in group chats.
     */
    fun computeGroupLookaheadSlots(
        startChainKey: ByteArray,
        startCounter: Int,
        groupId: ByteArray,
        recipientMemberId: ByteArray,
        windowSize: Int = 4
    ): List<SlotParameters> {
        val slots = ArrayList<SlotParameters>(windowSize + 1)
        var currentChain = startChainKey
        var currentCounter = startCounter

        try {
            for (k in 0..windowSize) {
                val slot = deriveGroupRecipientSlot(currentChain, currentCounter, groupId, recipientMemberId)
                slots.add(slot)
                currentChain = slot.nextChainKey
                currentCounter++
            }
        } catch (t: Throwable) {
            slots.forEach { it.zeroSensitiveMemory() }
            throw t
        }

        return slots
    }

    /** Backward-compatible overload accepting [senderMemberId] and delegating to [computeGroupLookaheadSlots]. */
    fun computeGroupLookaheadSlots(
        startChainKey: ByteArray,
        startCounter: Int,
        groupId: ByteArray,
        senderMemberId: ByteArray,
        recipientMemberId: ByteArray,
        windowSize: Int = 4
    ): List<SlotParameters> = computeGroupLookaheadSlots(
        startChainKey = startChainKey,
        startCounter = startCounter,
        groupId = groupId,
        recipientMemberId = recipientMemberId,
        windowSize = windowSize
    )

    /** Overload computing group lookahead slots from an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [startChainKey]. */
    fun computeGroupLookaheadSlots(
        startChainKey: org.pqchat.dht.data.db.EncryptedBlob,
        startCounter: Int,
        groupId: ByteArray,
        recipientMemberId: ByteArray,
        windowSize: Int = 4
    ): List<SlotParameters> = computeGroupLookaheadSlots(startChainKey.raw, startCounter, groupId, recipientMemberId, windowSize)

    /** Backward-compatible overload accepting an [org.pqchat.dht.data.db.EncryptedBlob]-wrapped [startChainKey] and [senderMemberId]. */
    fun computeGroupLookaheadSlots(
        startChainKey: org.pqchat.dht.data.db.EncryptedBlob,
        startCounter: Int,
        groupId: ByteArray,
        senderMemberId: ByteArray,
        recipientMemberId: ByteArray,
        windowSize: Int = 4
    ): List<SlotParameters> = computeGroupLookaheadSlots(startChainKey.raw, startCounter, groupId, recipientMemberId, windowSize)
}
