package org.pqchat.dht.protocol

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.pqchat.dht.crypto.AesGcmEngine
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.dht.leaf.TorTransportMode
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.TransportPacketType
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.ConcurrentLinkedQueue

/** Adds redundancy to a complete logical BEP 44 value without changing its inner framing. */
object WholeRecordCoding {
    /** Maximum total shards supported for whole-record redundancy encoding. */
    const val MAX_SHARDS = 8
    private const val LOGICAL_BYTES = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
    private const val MAGIC = 0x50514352
    private const val VERSION: Byte = 1
    private const val DIGEST_BYTES = 32
    private const val BUCKET_SHIFT = 5
    private const val ADDRESS_ATTEMPTS = 256

    /**
     * Pre-encoded and ready-to-sign physical BEP-44 shard prepared for publication or tombstone replacement.
     */
    data class WriteShard(
        /** Zero-based shard index (`0` corresponds to the base rendezvous slot). */
        val index: Int,
        /** 20-byte BEP-44 SHA-1 target address for this shard. */
        val target: ByteArray,
        /** 900-byte encrypted shard payload (or random tombstone payload). */
        val value: ByteArray,
        /** Monotonic BEP-44 sequence number used when publishing this shard. */
        val seq: Long,
        /** 32-byte Ed25519 private signing seed for [target]. */
        val signingSeed: ByteArray
    ) : AutoCloseable {
        /** Zeroes the ephemeral [signingSeed] buffer in memory. */
        override fun close() { signingSeed.fill(0) }
    }

    /**
     * Verified and decrypted whole-record shard recovered from an inbound BEP-44 [DhtLeafNode.MutableItem].
     */
    class AuthenticatedShard internal constructor(
        /** Zero-based shard index verified against the shard header and target. */
        val index: Int,
        /** Number of systematic data shards required for recovery. */
        val dataShards: Int,
        /** Total number of data and parity shards in this coded publication. */
        val totalShards: Int,
        /** BEP-44 sequence number authenticated inside the shard header. */
        val seq: Long,
        internal val commitment: ByteArray,
        internal val bytes: ByteArray,
        internal val item: DhtLeafNode.MutableItem
    ) : AutoCloseable {
        /** Zeroes decrypted shard bytes and SHA-256 commitment material in memory. */
        override fun close() {
            bytes.fill(0)
            commitment.fill(0)
        }
    }

    /**
     * Reconstructed 900-byte logical BEP-44 record along with transport lookup and parity telemetry.
     */
    data class LogicalRecord(
        /** Reconstructed 900-byte logical BEP-44 frame payload. */
        val v: ByteArray,
        /** BEP-44 sequence number of the recovered publication. */
        val seq: Long,
        /** Maximum peer query count observed across recovered shards. */
        val nodesQueried: Int,
        /** Maximum responder count observed across recovered shards. */
        val nodesResponded: Int,
        /** Maximum iterative lookup hop count observed across recovered shards. */
        val lookupHops: Int,
        /** Original uncoded DHT item when the slot held a plain single-record publication, or null for coded recovery. */
        val originalItem: DhtLeafNode.MutableItem? = null,
        /** Number of data shards configured for this publication (`1` when uncoded). */
        val dataShards: Int = 1,
        /** Total number of shards configured for this publication (`1` when uncoded). */
        val totalShards: Int = 1,
        /** Number of distinct shards received and authenticated during recovery. */
        val receivedShards: Int = 1,
        /** True if parity shards were required because at least one systematic data shard was missing. */
        val usedParity: Boolean = false
    )

    /** Returns true if `(dataShards, totalShards)` represents either uncoded `(1, 1)` or a valid `(k, n)` profile within [MAX_SHARDS]. */
    fun validProfile(dataShards: Int, totalShards: Int): Boolean =
        (dataShards == 1 && totalShards == 1) || (dataShards in 2 until totalShards && totalShards <= MAX_SHARDS)

    /** Derives one private alias. Index zero is the ordinary rendezvous target. */
    fun target(baseTarget: ByteArray, baseSeed: ByteArray, index: Int): ByteArray {
        val (seed, target) = address(baseTarget, baseSeed, index)
        seed.fill(0)
        return target
    }

    /** Materializes immutable values once for a publication that may need the same-sequence retry. */
    fun encode(
        frame: ByteArray,
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        seq: Long,
        dataShards: Int,
        totalShards: Int
    ): List<WriteShard> {
        require(frame.size == LOGICAL_BYTES && seq >= 0 && validProfile(dataShards, totalShards))
        validateAddress(baseTarget, baseSeed)
        require(publicTarget(baseSeed).contentEquals(baseTarget))
        if (totalShards == 1) return listOf(WriteShard(0, baseTarget.copyOf(), frame.copyOf(), seq, baseSeed.copyOf()))

        val pieces = ErasureCodingEngine.encode(frame, dataShards, totalShards)
        val commitment = CryptoUtils.sha256(frame)
        val output = ArrayList<WriteShard>(totalShards)
        try {
            for ((index, piece) in pieces.withIndex()) {
                val (seed, target) = address(baseTarget, baseSeed, index)
                var accepted = false
                try {
                    val key = shardKey(baseSeed, baseTarget, index)
                    val plaintext = CryptoUtils.secureRandomBytes(BinaryFrameCodec.CIPHERTEXT_SIZE)
                    try {
                        ByteBuffer.wrap(plaintext)
                            .putInt(MAGIC).put(VERSION).put(dataShards.toByte()).put(totalShards.toByte())
                            .put(index.toByte()).putLong(seq).put(commitment).put(piece)
                        val payload = BinaryFrameCodec.packAeadFrame(key, plaintext, aad(baseTarget, target, index))
                        output.add(WriteShard(index, target, payload, seq, seed))
                        accepted = true
                    } finally {
                        plaintext.fill(0)
                        key.fill(0)
                    }
                } finally {
                    if (!accepted) seed.fill(0)
                }
            }
            return output
        } catch (error: Throwable) {
            output.forEach { it.close() }
            throw error
        } finally {
            pieces.forEach { it.fill(0) }
            commitment.fill(0)
        }
    }

    /** Accepts only an authenticated, bounded shard signed at its expected target. */
    fun decode(
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        index: Int,
        item: DhtLeafNode.MutableItem
    ): AuthenticatedShard? = decodeAt(baseTarget, baseSeed, target(baseTarget, baseSeed, index), index, item)

    internal fun decodeAt(
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        target: ByteArray,
        index: Int,
        item: DhtLeafNode.MutableItem
    ): AuthenticatedShard? {
        if (item.v.size != LOGICAL_BYTES || item.salt != null || item.seq < 0 || item.k.size != 32 || item.sig.size != 64) return null
        if (!Ed25519Engine.computeTarget(item.k).contentEquals(target)) return null
        val ivEnd = AesGcmEngine.IV_SIZE_BYTES
        val tagEnd = ivEnd + AesGcmEngine.TAG_SIZE_BYTES
        val key = shardKey(baseSeed, baseTarget, index)
        val plaintext = try {
            AesGcmEngine.decrypt(
                key, item.v.copyOfRange(0, ivEnd), item.v.copyOfRange(ivEnd, tagEnd),
                item.v.copyOfRange(tagEnd, item.v.size), aad(baseTarget, target, index)
            )
        } catch (_: java.security.GeneralSecurityException) {
            return null
        } finally {
            key.fill(0)
        }

        try {
            val input = ByteBuffer.wrap(plaintext)
            if (input.int != MAGIC || input.get() != VERSION) return null
            val k = input.get().toInt() and 0xff
            val n = input.get().toInt() and 0xff
            val embeddedIndex = input.get().toInt() and 0xff
            if (n == 1 || !validProfile(k, n) || embeddedIndex != index || index >= n || input.long != item.seq) return null
            val signed = Bencode.encodeBep44SignData(item.v, item.seq, null)
            if (!Ed25519Engine.verify(item.k, signed, item.sig)) return null
            val commitment = ByteArray(DIGEST_BYTES).also { input.get(it) }
            val piece = ByteArray((LOGICAL_BYTES + k - 1) / k).also { input.get(it) }
            return AuthenticatedShard(index, k, n, item.seq, commitment, piece, item)
        } finally {
            plaintext.fill(0)
        }
    }

    /** Recovers one complete publication. An alias signature is never returned as the logical signature. */
    fun recover(shards: Collection<AuthenticatedShard>): LogicalRecord? {
        val newestFirst = shards.sortedByDescending { it.seq }
        for (reference in newestFirst) {
            val candidates = newestFirst.filter {
                it.seq == reference.seq && it.dataShards == reference.dataShards &&
                    it.totalShards == reference.totalShards && MessageDigest.isEqual(it.commitment, reference.commitment)
            }.distinctBy { it.index }
            if (candidates.size < reference.dataShards) continue
            val pieces = arrayOfNulls<ByteArray>(reference.totalShards)
            for (shard in candidates) pieces[shard.index] = shard.bytes
            val recovered = ErasureCodingEngine.recover(pieces.asList(), reference.dataShards, reference.totalShards, LOGICAL_BYTES)
                ?: continue
            val recoveredHash = CryptoUtils.sha256(recovered)
            val matches = MessageDigest.isEqual(recoveredHash, reference.commitment)
            recoveredHash.fill(0)
            if (matches) {
                val usedParity = (0 until reference.dataShards).any { req -> candidates.none { it.index == req } }
                return LogicalRecord(
                    recovered, reference.seq,
                    candidates.maxOf { it.item.nodesQueried },
                    candidates.maxOf { it.item.nodesResponded },
                    candidates.maxOf { it.item.lookupHops },
                    originalItem = null,
                    dataShards = reference.dataShards,
                    totalShards = reference.totalShards,
                    receivedShards = candidates.size,
                    usedParity = usedParity
                )
            }
            recovered.fill(0)
        }
        return null
    }

    /** Generates independent 900-byte random tombstones for the base target and any alias shards. */
    fun tombstones(
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        seq: Long,
        totalShards: Int
    ): List<WriteShard> {
        require(seq >= 0 && totalShards in 1..MAX_SHARDS)
        validateAddress(baseTarget, baseSeed)
        require(publicTarget(baseSeed).contentEquals(baseTarget))
        val output = ArrayList<WriteShard>(totalShards)
        try {
            for (index in 0 until totalShards) {
                val (seed, target) = address(baseTarget, baseSeed, index)
                output.add(WriteShard(index, target, BinaryFrameCodec.createTombstonePayload(), seq, seed))
            }
            return output
        } catch (error: Throwable) {
            output.forEach { it.close() }
            throw error
        }
    }

    /** Uses one normal GET on an ordinary hit, with staged early-stopping discovery for coded shards. */
    suspend fun get(
        dht: DhtClient,
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        discoveryEnabled: Boolean,
        timeoutMs: Long,
        minSeq: Long = -1L,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        maxMissingProbesBeforeHit: Int = MAX_SHARDS - 1,
        skipBase: Boolean = false
    ): LogicalRecord? {
        validateAddress(baseTarget, baseSeed)
        if (dht.torTransportMode == TorTransportMode.BLOCKED_ERROR) return null
        val original = if (skipBase) {
            null
        } else if (dht is DualStackDhtClient) {
            dht.getMutableForPacketType(baseTarget, skipLocalStore = skipLocalStore, timeoutMs = timeoutMs, minSeq = minSeq, packetType = packetType)
        } else {
            dht.getMutable(baseTarget, skipLocalStore = skipLocalStore, timeoutMs = timeoutMs, minSeq = minSeq)
        }
        val root = original?.let { decodeAt(baseTarget, baseSeed, baseTarget, 0, it) }
        if (root == null && original != null) {
            return LogicalRecord(original.v, original.seq, original.nodesQueried, original.nodesResponded, original.lookupHops, original)
        }
        if (root == null && !discoveryEnabled) return null

        val received = ConcurrentLinkedQueue<AuthenticatedShard>()
        if (root != null) received.add(root)
        suspend fun fetchIndices(indices: List<Int>) {
            if (indices.isEmpty()) return
            coroutineScope {
                indices.map { index ->
                    async {
                        val target = target(baseTarget, baseSeed, index)
                        try {
                            val item = if (dht is DualStackDhtClient) {
                                dht.getMutableForPacketType(target, skipLocalStore = skipLocalStore, timeoutMs = timeoutMs, minSeq = minSeq, packetType = packetType)
                            } else {
                                dht.getMutable(target, skipLocalStore = skipLocalStore, timeoutMs = timeoutMs, minSeq = minSeq)
                            }
                            if (item != null) decodeAt(baseTarget, baseSeed, target, index, item)?.let(received::add)
                        } catch (error: CancellationException) {
                            throw error
                        } catch (_: Exception) {
                            // A failed alias lookup does not cancel other shards in the same wave.
                        }
                    }
                }.awaitAll()
            }
        }
        return try {
            if (root != null) {
                fetchIndices((1 until root.dataShards).toList())
                recover(received)?.let { return it }
                fetchIndices((root.dataShards until root.totalShards).toList())
                return recover(received)
            }
            val probeCeiling = maxMissingProbesBeforeHit.coerceIn(0, MAX_SHARDS - 1)
            if (probeCeiling == 0) return null
            val probed = HashSet<Int>()
            val wave1 = (1..minOf(2, probeCeiling)).toList()
            probed.addAll(wave1)
            fetchIndices(wave1)
            if (received.isNotEmpty()) {
                recover(received)?.let { return it }
                val targetN = received.maxByOrNull { it.seq }?.totalShards ?: MAX_SHARDS
                fetchIndices((1 until targetN).filter { it !in probed })
                return recover(received)
            }
            if (probeCeiling > 2) {
                val wave2 = (3..probeCeiling).toList()
                probed.addAll(wave2)
                fetchIndices(wave2)
                if (received.isNotEmpty()) {
                    recover(received)?.let { return it }
                    val targetN = received.maxByOrNull { it.seq }?.totalShards ?: MAX_SHARDS
                    fetchIndices((1 until targetN).filter { it !in probed })
                    return recover(received)
                }
            }
            null
        } finally {
            received.forEach { it.close() }
        }
    }

    /**
     * Outcome of publishing a whole value or enough authenticated fragments to reconstruct it.
     *
     * @property success Whether the configured publication threshold was met.
     * @property directDeliveryConfirmed Whether enough successful writes had a direct-stream peer acknowledgment.
     */
    data class Publication(val success: Boolean, val directDeliveryConfirmed: Boolean = false)

    /** Publishes immutable shard bytes at their authenticated sequence, including on retries. */
    internal suspend fun publishShard(
        dht: DhtClient,
        shard: WriteShard,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Publication {
        val pair = Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
        return try {
            val signature = Ed25519Engine.sign(
                shard.signingSeed,
                Bencode.encodeBep44SignData(shard.value, shard.seq, null)
            )
            // A seed-based Mainline PUT can advance the outer BEP-44 sequence.
            // That would invalidate the authenticated inner shard header.
            if (dht is DualStackDhtClient) {
                val result = dht.putMutablePreSignedForPacketType(
                    target = shard.target,
                    v = shard.value,
                    seq = shard.seq,
                    pk = pair.publicKey,
                    sig = signature,
                    skipLocalStore = skipLocalStore,
                    packetType = packetType
                )
                Publication(result.success, result.success && result.usedDirectLibp2p)
            } else {
                Publication(
                    dht.putMutablePreSigned(
                        target = shard.target,
                        v = shard.value,
                        seq = shard.seq,
                        pk = pair.publicKey,
                        sig = signature,
                        skipLocalStore = skipLocalStore
                    )
                )
            }
        } finally {
            pair.seed.fill(0)
        }
    }

    /** Publishes one round. The caller budgets each physical shard attempt. */
    suspend fun put(
        dht: DhtClient,
        frame: ByteArray,
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        seq: Long,
        dataShards: Int,
        totalShards: Int,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Boolean = publish(dht, frame, baseTarget, baseSeed, seq, dataShards, totalShards, skipLocalStore, packetType).success

    /** Publishes one round and retains direct-stream acknowledgments from this operation. */
    suspend fun publish(
        dht: DhtClient,
        frame: ByteArray,
        baseTarget: ByteArray,
        baseSeed: ByteArray,
        seq: Long,
        dataShards: Int,
        totalShards: Int,
        skipLocalStore: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Publication {
        require(frame.size == LOGICAL_BYTES && seq >= 0 && validProfile(dataShards, totalShards))
        validateAddress(baseTarget, baseSeed)
        if (dht.torTransportMode == TorTransportMode.BLOCKED_ERROR) return Publication(false)

        if (dataShards == 1 && totalShards == 1) {
            return if (dht is DualStackDhtClient) {
                val result = dht.putMutableForPacketType(
                    target = baseTarget,
                    v = frame,
                    seq = seq,
                    sk = baseSeed,
                    skipLocalStore = skipLocalStore,
                    packetType = packetType
                )
                Publication(result.success, result.success && result.usedDirectLibp2p)
            } else {
                Publication(dht.putMutable(baseTarget, frame, seq, sk = baseSeed, skipLocalStore = skipLocalStore))
            }
        }
        val shards = encode(frame, baseTarget, baseSeed, seq, dataShards, totalShards)
        return try {
            coroutineScope {
                val results = shards.map { shard ->
                    async {
                        try {
                            publishShard(dht, shard, skipLocalStore, packetType)
                        } catch (error: CancellationException) {
                            throw error
                        } catch (_: Exception) {
                            Publication(false)
                        }
                    }
                }.awaitAll()
                Publication(
                    success = results.count { it.success } >= dataShards,
                    directDeliveryConfirmed = results.count { it.directDeliveryConfirmed } >= dataShards
                )
            }
        } finally {
            shards.forEach { it.close() }
        }
    }

    private fun validateAddress(baseTarget: ByteArray, baseSeed: ByteArray) {
        require(baseTarget.size == 20 && baseSeed.size == 32)
    }

    private fun address(baseTarget: ByteArray, baseSeed: ByteArray, index: Int): Pair<ByteArray, ByteArray> {
        validateAddress(baseTarget, baseSeed)
        require(index in 0 until MAX_SHARDS)
        if (index == 0) return baseSeed.copyOf() to baseTarget.copyOf()
        val bucket = ((baseTarget[0].toInt() and 0xff) ushr BUCKET_SHIFT) xor index
        for (attempt in 0 until ADDRESS_ATTEMPTS) {
            val seed = HkdfSha512.expand(baseSeed, info("pqchat record coding signing v1", baseTarget, index, attempt), 32)
            val target = try {
                publicTarget(seed)
            } catch (error: Throwable) {
                seed.fill(0)
                throw error
            }
            if (((target[0].toInt() and 0xff) ushr BUCKET_SHIFT) == bucket) return seed to target
            seed.fill(0)
        }
        error("Unable to derive a record shard target")
    }

    private fun publicTarget(seed: ByteArray): ByteArray {
        val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
        return try {
            Ed25519Engine.computeTarget(pair.publicKey)
        } finally {
            pair.seed.fill(0)
        }
    }

    private fun shardKey(baseSeed: ByteArray, baseTarget: ByteArray, index: Int): ByteArray = HkdfSha512.expand(baseSeed, info("pqchat record coding encryption v1", baseTarget, index), 32)

    private fun aad(baseTarget: ByteArray, target: ByteArray, index: Int): ByteArray = info("pqchat record coding aad v1", baseTarget + target, index)

    private fun info(label: String, target: ByteArray, index: Int, attempt: Int = 0): ByteArray {
        val domain = label.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(domain.size + target.size + 8).put(domain).put(target).putInt(index).putInt(attempt).array()
    }
}
