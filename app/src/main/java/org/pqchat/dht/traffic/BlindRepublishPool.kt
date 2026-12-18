package org.pqchat.dht.traffic

import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode

/**
 * Raw BEP 44 mutable data tuple for Blind Cooperative Republishing.
 *
 * Stores strictly the raw cryptographic parameters required to execute a BEP 44 `put` query.
 * Must NEVER hold any user identity, contact reference, Room entity, or decrypted data.
 * @property target 20-byte BEP 44 target hash (`SHA-1(publicKey || salt)`).
 * @property publicKey 32-byte Ed25519 public key used to verify the mutable record.
 * @property seq Monotonic BEP 44 sequence number.
 * @property v Raw encrypted payload bytes (up to 1000 bytes).
 * @property sig 64-byte Ed25519 signature over the bencoded BEP 44 payload.
 * @property salt Optional BEP 44 salt bytes associated with the mutable record.
 * @property addedAt Timestamp in milliseconds when this entry was cached in the pool.
 */
data class BlindRepublishEntry(
    val target: ByteArray,
    val publicKey: ByteArray,
    val seq: Long,
    val v: ByteArray,
    val sig: ByteArray,
    val salt: ByteArray? = null,
    val addedAt: Long = System.currentTimeMillis()
) {
    /** Compares entries by target, public key, sequence number, value, signature, and salt contents. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BlindRepublishEntry) return false
        return target.contentEquals(other.target) &&
                publicKey.contentEquals(other.publicKey) &&
                seq == other.seq &&
                v.contentEquals(other.v) &&
                sig.contentEquals(other.sig) &&
                ((salt == null && other.salt == null) || (salt != null && other.salt != null && salt.contentEquals(other.salt)))
    }

    /** Computes content-based hash code over all byte arrays and [seq]. */
    override fun hashCode(): Int {
        var result = target.contentHashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + seq.hashCode()
        result = 31 * result + v.contentHashCode()
        result = 31 * result + sig.contentHashCode()
        result = 31 * result + (salt?.contentHashCode() ?: 0)
        return result
    }
}

/**
 * Thread-safe LRU cache with TTL eviction for Blind Cooperative Republishing (P2P Relay).
 *
 * Caches third-party encrypted, authentic BEP 44 packets intercepted during DHT lookups,
 * decoy queries, or mailbox sweeps. These packets are periodically republished as substitute
 * for synthetic Poisson decoy traffic, assisting offline users in packet retention without
 * incurring synthetic traffic overhead or revealing message metadata.
 * @property maxCapacity Maximum number of entries retained in the LRU cache.
 * @property ttlMs Time-to-live in milliseconds before cached entries are evicted.
 */
class BlindRepublishPool(
    val maxCapacity: Int = DEFAULT_MAX_CAPACITY,
    val ttlMs: Long = DEFAULT_TTL_MS
) {
    /** Enables or disables caching and sampling within this pool. */
    @Volatile
    var isEnabled: Boolean = true

    /** Optional callback invoked with `(target, seq, poolSize)` whenever a verified entry is cached. */
    @Volatile
    var onEntryCached: ((target: ByteArray, seq: Long, poolSize: Int) -> Unit)? = null

    private val lock = Any()

    // Access-ordered LinkedHashMap for true LRU eviction (accessOrder = true)
    private val storage = object : LinkedHashMap<String, BlindRepublishEntry>(maxCapacity, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, BlindRepublishEntry>?): Boolean {
            return size > maxCapacity
        }
    }

    /**
     * Verifies Ed25519 signature of incoming BEP 44 mutable record and adds to LRU cache.
     * Rejects packets with invalid signatures, incorrect sizes, or downgraded sequence numbers.
     *
     * @return true if accepted and cached, false if rejected.
     */
    fun verifyAndAdd(
        target: ByteArray,
        publicKey: ByteArray,
        seq: Long,
        v: ByteArray,
        sig: ByteArray,
        salt: ByteArray? = null,
        now: Long = System.currentTimeMillis()
    ): Boolean {
        if (!isEnabled) return false
        // 1. Structural validation
        if (target.size != 20 || publicKey.size != 32 || sig.size != 64 || v.isEmpty() || v.size > 1000) {
            return false
        }

        // 2. Cryptographic signature verification over BEP 44 bencoded signData
        val signData = try {
            Bencode.encodeBep44SignData(v, seq, salt)
        } catch (_: Exception) {
            return false
        }

        if (!Ed25519Engine.verify(publicKey, signData, sig)) {
            return false
        }

        val targetHex = CryptoUtils.toHex(target)
        val entry = BlindRepublishEntry(
            target = target.copyOf(),
            publicKey = publicKey.copyOf(),
            seq = seq,
            v = v.copyOf(),
            sig = sig.copyOf(),
            salt = salt?.copyOf(),
            addedAt = now
        )

        val updatedSize = synchronized(lock) {
            pruneExpiredLocked(now)

            val existing = storage[targetHex]
            if (existing != null && seq < existing.seq) {
                // Do not downgrade sequence number
                return false
            }

            storage[targetHex] = entry
            while (storage.size > maxCapacity) {
                val eldestKey = storage.keys.firstOrNull() ?: break
                storage.remove(eldestKey)
            }
            storage.size
        }

        onEntryCached?.invoke(entry.target.copyOf(), entry.seq, updatedSize)
        return true
    }

    /**
     * Verifies and inserts a pre-constructed [BlindRepublishEntry] into the pool.
     *
     * @param entry Candidate BEP 44 record entry to verify and store.
     * @param now Current timestamp in milliseconds for TTL evaluation.
     * @return `true` if accepted and cached, `false` if rejected.
     */
    fun verifyAndAdd(entry: BlindRepublishEntry, now: Long = System.currentTimeMillis()): Boolean {
        return verifyAndAdd(
            target = entry.target,
            publicKey = entry.publicKey,
            seq = entry.seq,
            v = entry.v,
            sig = entry.sig,
            salt = entry.salt,
            now = now
        )
    }

    /**
     * Samples an entry at random from current valid, unexpired entries in the pool.
     * Returns null if pool is empty or all items expired.
     */
    fun sampleRandomEntry(now: Long = System.currentTimeMillis()): BlindRepublishEntry? {
        if (!isEnabled) return null
        synchronized(lock) {
            pruneExpiredLocked(now)
            if (storage.isEmpty()) return null
            val entries = storage.values.toList()
            val randomIndex = CryptoUtils.secureRandom.nextInt(entries.size)
            // Trigger LRU touch on sampled entry
            val selected = entries[randomIndex]
            val key = CryptoUtils.toHex(selected.target)
            return storage[key] ?: selected
        }
    }

    /**
     * Retrieves a cached entry matching [target] after pruning expired entries.
     *
     * @param target 20-byte BEP 44 target hash.
     * @param now Current timestamp in milliseconds for TTL evaluation.
     * @return Matching [BlindRepublishEntry], or `null` if absent or expired.
     */
    fun getEntry(target: ByteArray, now: Long = System.currentTimeMillis()): BlindRepublishEntry? {
        val targetHex = CryptoUtils.toHex(target)
        synchronized(lock) {
            pruneExpiredLocked(now)
            return storage[targetHex]
        }
    }

    /**
     * Returns all currently unexpired entries in the pool.
     *
     * @param now Current timestamp in milliseconds for TTL evaluation.
     * @return Snapshot list of valid [BlindRepublishEntry] instances.
     */
    fun getAllEntries(now: Long = System.currentTimeMillis()): List<BlindRepublishEntry> {
        synchronized(lock) {
            pruneExpiredLocked(now)
            return storage.values.toList()
        }
    }

    /**
     * Returns the number of unexpired entries currently stored in the pool.
     *
     * @param now Current timestamp in milliseconds for TTL evaluation.
     * @return Count of active entries.
     */
    fun size(now: Long = System.currentTimeMillis()): Int {
        synchronized(lock) {
            pruneExpiredLocked(now)
            return storage.size
        }
    }

    /**
     * Evicts all entries whose age exceeds [ttlMs] relative to [now].
     *
     * @param now Current timestamp in milliseconds.
     * @return Number of expired entries removed.
     */
    fun pruneExpired(now: Long = System.currentTimeMillis()): Int {
        synchronized(lock) {
            return pruneExpiredLocked(now)
        }
    }

    private fun pruneExpiredLocked(now: Long): Int {
        val iterator = storage.entries.iterator()
        var pruned = 0
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (now - entry.addedAt > ttlMs) {
                iterator.remove()
                pruned++
            }
        }
        return pruned
    }

    /** Removes all cached entries from the pool. */
    fun clear() {
        synchronized(lock) {
            storage.clear()
        }
    }

    /** Default pool configuration and singleton instance. */
    companion object {
        /** Default maximum number of cached third-party BEP 44 entries. */
        const val DEFAULT_MAX_CAPACITY = 50

        /** Default cache retention window in milliseconds (2 hours). */
        const val DEFAULT_TTL_MS = 120 * 60 * 1000L // 120 minutes (2 hours)

        /** Global singleton pool instance */
        val defaultInstance = BlindRepublishPool()
    }
}
