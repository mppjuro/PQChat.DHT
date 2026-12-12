package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512

/**
 * Derives deterministic, unlinkable alternate BEP-44 rendezvous slots placed in disjoint
 * 3-bit Kademlia XOR neighborhoods from the primary slot.
 *
 * Used when the primary target's closest DHT nodes reject `put` requests, silently drop
 * stored items, or fail independent read-back verification. Each fallback slot uses a fresh
 * Ed25519 keypair (`salt = null`) derived via domain-separated HKDF-SHA512 so observers
 * cannot correlate fallback slots with the primary target.
 */
object FallbackSlotDerivation {

    /** Maximum number of deterministic fallback slots (`1..MAX_FALLBACK_SLOTS`). */
    const val MAX_FALLBACK_SLOTS = 2

    private const val ADDRESS_SEARCH_LIMIT = 256
    private const val BUCKET_SHIFT = 5
    private val DOMAIN_LABEL = "PQChat_FallbackSlot_v1".toByteArray(Charsets.UTF_8)

    /**
     * Derived fallback BEP-44 slot consisting of its 1-based [attempt] index, 20-byte SHA-1
     * [target], and 32-byte Ed25519 signing seed [edPrivateKeySeed].
     */
    data class FallbackSlot(
        /** 1-based fallback attempt index (`1..MAX_FALLBACK_SLOTS`). */
        val attempt: Int,
        /** 20-byte BEP-44 SHA-1 target derived from [edPrivateKeySeed]'s public key. */
        val target: ByteArray,
        /** 32-byte ephemeral Ed25519 signing seed for publishing at [target]. */
        val edPrivateKeySeed: ByteArray
    ) {
        /** Overwrites the sensitive [edPrivateKeySeed] bytes in memory with zeros. */
        fun zeroSensitiveMemory() {
            edPrivateKeySeed.fill(0)
        }

        /** Compares two [FallbackSlot] instances by [attempt] and byte-array contents. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is FallbackSlot) return false
            return attempt == other.attempt &&
                target.contentEquals(other.target) &&
                edPrivateKeySeed.contentEquals(other.edPrivateKeySeed)
        }

        /** Computes a content-based hash code across [attempt], [target], and [edPrivateKeySeed]. */
        override fun hashCode(): Int {
            var result = attempt
            result = 31 * result + target.contentHashCode()
            result = 31 * result + edPrivateKeySeed.contentHashCode()
            return result
        }
    }

    /**
     * Deterministically derives fallback slot [attempt] (`1..MAX_FALLBACK_SLOTS`) from
     * [baseTarget] (20 bytes) and [baseEdSeed] (32 bytes).
     *
     * Searches up to 256 domain-separated HKDF outputs to place the fallback target inside the
     * Kademlia 3-bit prefix bucket `((baseTarget[0] ushr 5) and 0x07) xor attempt`, falling back
     * to candidate `0` if none matches within the bound.
     */
    fun deriveFallbackSlot(
        baseTarget: ByteArray,
        baseEdSeed: ByteArray,
        attempt: Int
    ): FallbackSlot {
        require(baseTarget.size == 20) { "baseTarget must be 20 bytes (got ${baseTarget.size})" }
        require(baseEdSeed.size == 32) { "baseEdSeed must be 32 bytes (got ${baseEdSeed.size})" }
        require(attempt in 1..MAX_FALLBACK_SLOTS) {
            "attempt must be in 1..$MAX_FALLBACK_SLOTS (got $attempt)"
        }

        val desiredBucket = ((baseTarget[0].toInt() and 0xFF) ushr BUCKET_SHIFT) xor attempt
        var fallbackCandidateSeed: ByteArray? = null
        var fallbackCandidateTarget: ByteArray? = null

        val info = ByteArray(DOMAIN_LABEL.size + baseTarget.size + 2)
        System.arraycopy(DOMAIN_LABEL, 0, info, 0, DOMAIN_LABEL.size)
        System.arraycopy(baseTarget, 0, info, DOMAIN_LABEL.size, baseTarget.size)
        info[DOMAIN_LABEL.size + baseTarget.size] = attempt.toByte()

        try {
            for (tryIdx in 0 until ADDRESS_SEARCH_LIMIT) {
                info[info.size - 1] = tryIdx.toByte()
                val candidateSeed = HkdfSha512.expand(baseEdSeed, info, 32)
                var pair: Ed25519Engine.KeyPair? = null
                var keepSeed = false
                try {
                    pair = Ed25519Engine.generateKeyPairFromSeed(candidateSeed)
                    val target = Ed25519Engine.computeTarget(pair.publicKey)
                    val bucket = (target[0].toInt() and 0xFF) ushr BUCKET_SHIFT
                    if (bucket == desiredBucket) {
                        fallbackCandidateSeed?.fill(0)
                        fallbackCandidateSeed = null
                        keepSeed = true
                        return FallbackSlot(attempt, target, candidateSeed)
                    }
                    if (fallbackCandidateSeed == null) {
                        fallbackCandidateSeed = candidateSeed
                        fallbackCandidateTarget = target
                        keepSeed = true
                    }
                } finally {
                    pair?.seed?.fill(0)
                    if (!keepSeed) {
                        candidateSeed.fill(0)
                    }
                }
            }

            val finalSeed = checkNotNull(fallbackCandidateSeed)
            val finalTarget = checkNotNull(fallbackCandidateTarget)
            fallbackCandidateSeed = null
            return FallbackSlot(attempt, finalTarget, finalSeed)
        } finally {
            info.fill(0)
            fallbackCandidateSeed?.fill(0)
        }
    }
}
