package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.leaf.DhtLeafNode

/**
 * Thread-safe incremental assembler for single-GET adaptive polling (`pollConstantBatch`) so
 * Reed-Solomon coded records recover across cycles while strictly keeping 1 physical GET per task.
 */
internal class WholeRecordShardCache {
    /** Outcome of feeding a base or alias physical BEP-44 record into the cache. */
    sealed class IngestResult {
        /** A complete logical record is ready (either plain uncoded or recovered via RS). */
        data class Ready(
            /** Reconstructed or raw logical DHT mutable item. */
            val item: DhtLeafNode.MutableItem,
            /** `true` when recovered from authenticated whole-record RS shards. */
            val isCoded: Boolean,
            /** Data shard count `k` (`1` when uncoded). */
            val dataShards: Int = 1,
            /** Total shard count `n` (`1` when uncoded). */
            val totalShards: Int = 1,
            /** Number of distinct authenticated shards combined. */
            val receivedShards: Int = 1,
            /** `true` if parity shards were required for recovery. */
            val usedParity: Boolean = false
        ) : IngestResult()

        /** An authenticated shard was cached, but fewer than `k` matching shards exist so far. */
        data class Partial(
            /** Total distinct shards currently cached for this slot. */
            val collectedShards: Int,
            /** Data shard threshold `k` reported by the shard. */
            val dataShards: Int,
            /** Total shard count `n` reported by the shard. */
            val totalShards: Int
        ) : IngestResult()

        /** The shard belongs to a publication sequence that was already recovered and delivered. */
        object AlreadyCompleted : IngestResult()

        /** The record did not authenticate as an RS shard for the expected target and index. */
        object NotCoded : IngestResult()
    }

    /** Planned shard indices to schedule for an upcoming single-GET adaptive poll cycle. */
    data class ProbePlan(
        /** Alias shard indices (0..7) eligible for probing. */
        val indices: List<Int>,
        /** `true` when at least one authenticated shard was already seen for this slot. */
        val isKnownCoded: Boolean
    )

    private class SlotState(
        var knownDataShards: Int? = null,
        var knownTotalShards: Int? = null,
        var consecutiveBaseMisses: Int = 0,
        var blindProbeCursor: Int = 1,
        var lastTouchedMs: Long = System.currentTimeMillis(),
        val shardsByIndex: MutableMap<Int, WholeRecordCoding.AuthenticatedShard> = LinkedHashMap()
    ) {
        fun closeAllShards() {
            shardsByIndex.values.forEach { it.close() }
            shardsByIndex.clear()
        }
    }

    private val lock = Any()
    private val slotStates = LinkedHashMap<String, SlotState>()
    private val completedSeqByTarget = LinkedHashMap<String, Long>()
    private val discoveredTotalShardsByTarget = LinkedHashMap<String, Int>()

    /** Attempts to decode `item` at base shard `0`; falls back to plain uncoded `Ready`. */
    fun ingestBase(
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        item: DhtLeafNode.MutableItem
    ): IngestResult {
        val baseHex = CryptoUtils.toHex(baseTarget)
        val decoded = WholeRecordCoding.decodeAt(baseTarget, baseSeed, baseTarget, 0, item)
        if (decoded == null) {
            synchronized(lock) {
                slotStates.remove(baseHex)?.closeAllShards()
            }
            return IngestResult.Ready(item = item, isCoded = false)
        }
        return ingestAuthenticatedShard(baseHex, decoded)
    }

    /** Attempts to decode an alias shard at `shardIndex` and combine it toward recovery. */
    fun ingestShard(
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        shardIndex: Int,
        physicalTarget: ByteArray,
        item: DhtLeafNode.MutableItem
    ): IngestResult {
        val baseHex = CryptoUtils.toHex(baseTarget)
        val decoded = WholeRecordCoding.decodeAt(baseTarget, baseSeed, physicalTarget, shardIndex, item)
            ?: return IngestResult.NotCoded
        return ingestAuthenticatedShard(baseHex, decoded)
    }

    private fun ingestAuthenticatedShard(
        baseHex: String,
        shard: WholeRecordCoding.AuthenticatedShard
    ): IngestResult {
        synchronized(lock) {
            val now = System.currentTimeMillis()
            pruneExpiredLocked(now)
            val completedSeq = completedSeqByTarget[baseHex]
            if (completedSeq != null && shard.seq <= completedSeq) {
                shard.close()
                return IngestResult.AlreadyCompleted
            }
            val state = getOrCreateSlotLocked(baseHex, now)
            state.shardsByIndex.put(shard.index, shard)?.close()
            state.knownDataShards = shard.dataShards
            state.knownTotalShards = shard.totalShards
            state.lastTouchedMs = now
            rememberTotalShardsLocked(baseHex, shard.totalShards)

            val recovered = WholeRecordCoding.recover(state.shardsByIndex.values)
            if (recovered != null) {
                putBoundedLocked(completedSeqByTarget, baseHex, recovered.seq, MAX_REMEMBERED_TARGETS)
                rememberTotalShardsLocked(baseHex, recovered.totalShards)
                slotStates.remove(baseHex)?.closeAllShards()
                val assembledItem = DhtLeafNode.MutableItem(
                    v = recovered.v,
                    seq = recovered.seq,
                    k = ByteArray(0),
                    sig = ByteArray(0),
                    salt = null,
                    token = null,
                    nodesQueried = recovered.nodesQueried,
                    nodesResponded = recovered.nodesResponded,
                    lookupHops = recovered.lookupHops
                )
                return IngestResult.Ready(
                    item = assembledItem,
                    isCoded = true,
                    dataShards = recovered.dataShards,
                    totalShards = recovered.totalShards,
                    receivedShards = recovered.receivedShards,
                    usedParity = recovered.usedParity
                )
            }
            return IngestResult.Partial(
                collectedShards = state.shardsByIndex.size,
                dataShards = shard.dataShards,
                totalShards = shard.totalShards
            )
        }
    }

    /** Records that polling base target `0` returned no item in the current cycle. */
    fun recordBaseMiss(baseTarget: ByteArray) {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            val now = System.currentTimeMillis()
            pruneExpiredLocked(now)
            val state = getOrCreateSlotLocked(baseHex, now)
            state.consecutiveBaseMisses = (state.consecutiveBaseMisses + 1).coerceAtMost(1_000_000)
            state.lastTouchedMs = now
        }
    }

    /**
     * Computes which shard indices to schedule for `baseTarget` in the next constant-budget poll.
     * When the slot is already known to be RS-coded, returns all missing shards up to `n - 1`
     * (plus `0` if not yet missed). Otherwise, when `includeBlindDiscovery` is enabled and base
     * `0` has missed at least once, returns exactly one rotating alias index in `1..7`.
     */
    @Suppress("UNUSED_PARAMETER")
    fun nextProbePlan(
        baseTarget: ByteArray,
        receiverCoding: AttachmentCoding,
        includeBlindDiscovery: Boolean
    ): ProbePlan {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            val now = System.currentTimeMillis()
            pruneExpiredLocked(now)
            val state = slotStates[baseHex]
            val knownTotal = state?.knownTotalShards
            if (state != null && knownTotal != null) {
                state.lastTouchedMs = now
                val missing = ArrayList<Int>(knownTotal)
                for (index in 1 until knownTotal) {
                    if (!state.shardsByIndex.containsKey(index)) {
                        missing.add(index)
                    }
                }
                if (!state.shardsByIndex.containsKey(0) && state.consecutiveBaseMisses == 0) {
                    missing.add(0)
                }
                return ProbePlan(indices = missing, isKnownCoded = true)
            }
            if (includeBlindDiscovery && state != null && state.consecutiveBaseMisses >= 1) {
                val index = state.blindProbeCursor
                state.lastTouchedMs = now
                return ProbePlan(indices = listOf(index), isKnownCoded = false)
            }
            return ProbePlan(indices = emptyList(), isKnownCoded = false)
        }
    }

    /** Advances the rotating blind-discovery cursor after `shardIndex` was actually probed and missed. */
    fun recordShardMiss(baseTarget: ByteArray, shardIndex: Int) {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            val now = System.currentTimeMillis()
            pruneExpiredLocked(now)
            val state = slotStates[baseHex] ?: return
            if (state.knownTotalShards == null && state.blindProbeCursor == shardIndex) {
                state.blindProbeCursor = if (shardIndex >= WholeRecordCoding.MAX_SHARDS - 1) 1 else shardIndex + 1
                state.lastTouchedMs = now
            }
        }
    }

    /** Records completed recovery of `seq` (`totalShards`) and zeroes any partial shards for `baseTarget`. */
    fun markRecovered(baseTarget: ByteArray, seq: Long, totalShards: Int) {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            putBoundedLocked(completedSeqByTarget, baseHex, seq, MAX_REMEMBERED_TARGETS)
            rememberTotalShardsLocked(baseHex, totalShards)
            slotStates.remove(baseHex)?.closeAllShards()
        }
    }

    /** Remembers the maximum observed `totalShards` for `baseTarget` so tombstones cover all shards. */
    fun rememberTotalShards(baseTarget: ByteArray, totalShards: Int) {
        if (totalShards <= 1) return
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            rememberTotalShardsLocked(baseHex, totalShards)
        }
    }

    /** Returns the remembered `totalShards` (> 1) for `baseTarget`, or `null` if unknown. */
    fun knownTotalShards(baseTarget: ByteArray): Int? {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            return discoveredTotalShardsByTarget[baseHex]
        }
    }

    /** Clears and zeroes any cached partial shards for `baseTarget`. */
    fun clearTarget(baseTarget: ByteArray) {
        val baseHex = CryptoUtils.toHex(baseTarget)
        synchronized(lock) {
            slotStates.remove(baseHex)?.closeAllShards()
        }
    }

    /** Zeroes all cached shard buffers and clears all tracking tables (used on close / duress wipe). */
    fun clearAll() {
        synchronized(lock) {
            slotStates.values.forEach { it.closeAllShards() }
            slotStates.clear()
            completedSeqByTarget.clear()
            discoveredTotalShardsByTarget.clear()
        }
    }

    private fun getOrCreateSlotLocked(baseHex: String, nowMs: Long): SlotState {
        slotStates[baseHex]?.let { return it }
        while (slotStates.size >= MAX_TRACKED_SLOTS) {
            val eldestKey = slotStates.entries.firstOrNull()?.key ?: break
            slotStates.remove(eldestKey)?.closeAllShards()
        }
        return SlotState(lastTouchedMs = nowMs).also { slotStates[baseHex] = it }
    }

    private fun rememberTotalShardsLocked(baseHex: String, totalShards: Int) {
        if (totalShards <= 1) return
        val merged = maxOf(discoveredTotalShardsByTarget[baseHex] ?: 1, totalShards)
        putBoundedLocked(discoveredTotalShardsByTarget, baseHex, merged, MAX_REMEMBERED_TARGETS)
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        val iter = slotStates.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (nowMs - entry.value.lastTouchedMs > SLOT_TTL_MS) {
                entry.value.closeAllShards()
                iter.remove()
            }
        }
    }

    private fun <V> putBoundedLocked(map: LinkedHashMap<String, V>, key: String, value: V, maxSize: Int) {
        map.remove(key)
        while (map.size >= maxSize) {
            val eldestKey = map.entries.firstOrNull()?.key ?: break
            map.remove(eldestKey)
        }
        map[key] = value
    }

    /** Bounds and TTL constants for [WholeRecordShardCache]. */
    companion object {
        internal const val MAX_TRACKED_SLOTS = 256
        internal const val SLOT_TTL_MS = 30 * 60 * 1000L
        internal const val MAX_REMEMBERED_TARGETS = 512
    }
}
