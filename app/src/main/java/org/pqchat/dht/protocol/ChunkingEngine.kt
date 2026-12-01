package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.*
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Handles large binary payloads (such as PNG images or documents)
 * by splitting them into 900-byte chunks and deriving deterministic sub-keys.
 */
object ChunkingEngine {

    const val CHUNK_SIZE = 800 // bytes per segment
    const val MAX_LEGACY_CHUNKS = 256
    const val MAX_LEGACY_ATTACHMENT_BYTES = MAX_LEGACY_CHUNKS * CHUNK_SIZE
    private const val CODING_HEADER_BYTES = 6
    private const val TARGET_BUCKET_SHIFT = 5
    val PNG_MAGIC = byteArrayOf(0x89.toByte(), 0x50.toByte(), 0x4E.toByte(), 0x47.toByte())

    data class CodedShard(val plan: AttachmentCodingPlan, val bytes: ByteArray)

    data class ChunkItem(
        val transferId: ByteArray,
        val chunkIndex: Int,
        val totalChunks: Int,
        val target: ByteArray,
        val edPrivateKeySeed: ByteArray,
        val frame: ByteArray
    ) {
        @Deprecated("Use frame instead", ReplaceWith("frame"))
        val frame1000: ByteArray get() = frame
    }

    /**
     * Splits data into chunks and encodes each into an AEAD Type 0x05 frame.
     */
    fun splitData(
        data: ByteArray,
        currentEdSeed: ByteArray,
        currentMsgKey: ByteArray,
        seqNum: Int,
        ackNum: Int,
        direction: String,
        transferId: ByteArray = CryptoUtils.secureRandomBytes(16),
        lastReceivedSeq: Int = ackNum
    ): List<ChunkItem> {
        val totalChunks = (data.size + CHUNK_SIZE - 1) / CHUNK_SIZE
        val chunks = ArrayList<ChunkItem>(totalChunks)

        for (j in 0 until totalChunks) {
            val offset = j * CHUNK_SIZE
            val len = minOf(CHUNK_SIZE, data.size - offset)
            val chunkBytes = data.copyOfRange(offset, offset + len)

            val subEdSeed = deriveChunkEdSeed(currentEdSeed, j)
            val subKeyPair = Ed25519Engine.generateKeyPairFromSeed(subEdSeed)
            val subTarget = Ed25519Engine.computeTarget(subKeyPair.publicKey)

            val subMsgKey = deriveChunkMsgKey(currentMsgKey, j)

            // Encode into AEAD frame with piggybacked last_received_seq
            val plaintext = BinaryFrameCodec.encodeChunkData(
                seqNum = seqNum,
                ackNum = lastReceivedSeq,
                timestampUTC = System.currentTimeMillis(),
                transferId = transferId,
                chunkIndex = j,
                totalChunks = totalChunks,
                chunkData = chunkBytes,
                obfuscateTimestamp = true
            )
            val frame = BinaryFrameCodec.packAeadFrame(subMsgKey, plaintext, subTarget, direction)

            chunks.add(
                ChunkItem(
                    transferId = transferId,
                    chunkIndex = j,
                    totalChunks = totalChunks,
                    target = subTarget,
                    edPrivateKeySeed = subEdSeed,
                    frame = frame
                )
            )
        }

        return chunks
    }

    /**
     * Reassembles chunks into original data.
     */
    fun assembleChunks(chunks: List<BinaryFrameCodec.DecodedPayload.ChunkData>): ByteArray {
        require(chunks.isNotEmpty()) { "Chunks list is empty" }
        val total = chunks[0].totalChunks
        require(chunks.size == total) { "Incomplete chunks: have ${chunks.size}, expected $total" }

        val sorted = chunks.sortedBy { it.chunkIndex }
        val baos = ByteArrayOutputStream()

        for (i in 0 until total) {
            require(sorted[i].chunkIndex == i) { "Missing chunk at index $i" }
            baos.write(sorted[i].data)
        }

        return baos.toByteArray()
    }

    /**
     * Keeps the existing 0x05 frame and uses a separate key/target domain. Every shard
     * carries the authenticated coding parameters, so there is no separate manifest to lose.
     */
    fun splitCoded(
        data: ByteArray,
        plan: AttachmentCodingPlan,
        slot: RatchetChain.SlotParameters,
        ackNum: Int,
        direction: String
    ): List<ChunkItem> {
        require(data.size == plan.payloadBytes)
        val transferId = CryptoUtils.secureRandomBytes(BinaryFrameCodec.T5_TRANSFER_ID_SIZE)
        val chunks = ArrayList<ChunkItem>(plan.initialRecords)
        val timestamp = System.currentTimeMillis()
        try {
            for (stripe in 0 until plan.stripeCount) {
                val offset = stripe * plan.dataShards * CHUNK_SIZE
                val part = data.copyOfRange(offset, offset + plan.stripeBytes(stripe))
                val shards = try {
                    ErasureCodingEngine.encode(part, plan.dataShards, plan.totalShards)
                } finally {
                    part.fill(0)
                }
                try {
                    for ((j, shard) in shards.withIndex()) {
                        val index = stripe * plan.totalShards + j
                        val body = ByteBuffer.allocate(CODING_HEADER_BYTES + shard.size)
                            .put(plan.dataShards.toByte()).put(plan.totalShards.toByte())
                            .putInt(plan.payloadBytes).put(shard).array()
                        val seedAndTarget = deriveCodedAddress(slot.edPrivateKeySeed, slot.target, index)
                        val (seed, target) = seedAndTarget
                        val messageKey = deriveCodedKey(slot.msgKey, index)
                        var keepSeed = false
                        try {
                            val plaintext = BinaryFrameCodec.encodeChunkData(
                                seqNum = slot.counter and 0xFFFF,
                                ackNum = ackNum and 0xFFFF,
                                timestampUTC = timestamp,
                                transferId = transferId,
                                chunkIndex = index,
                                totalChunks = plan.initialRecords,
                                chunkData = body,
                                obfuscateTimestamp = true
                            )
                            val frame = try {
                                BinaryFrameCodec.packAeadFrame(messageKey, plaintext, target, direction)
                            } finally {
                                plaintext.fill(0)
                            }
                            chunks.add(ChunkItem(transferId, index, plan.initialRecords, target, seed, frame))
                            keepSeed = true
                        } finally {
                            messageKey.fill(0)
                            body.fill(0)
                            if (!keepSeed) seed.fill(0)
                        }
                    }
                } finally {
                    shards.forEach { it.fill(0) }
                }
            }
            return chunks
        } catch (error: Throwable) {
            chunks.forEach { it.edPrivateKeySeed.fill(0) }
            throw error
        }
    }

    fun decodeCodedShard(chunk: BinaryFrameCodec.DecodedPayload.ChunkData): CodedShard? {
        if (chunk.data.size < CODING_HEADER_BYTES || chunk.ephemeralTtlSeconds != 0L) return null
        val bytes = ByteBuffer.wrap(chunk.data)
        val k = bytes.get().toInt() and 0xFF
        val n = bytes.get().toInt() and 0xFF
        val plan = AttachmentCodingPlan.create(bytes.int, k, n) ?: return null
        if (chunk.totalChunks != plan.initialRecords || chunk.chunkIndex !in 0 until plan.initialRecords ||
            bytes.remaining() != plan.shardBytes(chunk.chunkIndex)
        ) return null
        return CodedShard(plan, chunk.data.copyOfRange(CODING_HEADER_BYTES, chunk.data.size))
    }

    fun recoverCoded(plan: AttachmentCodingPlan, shards: Map<Int, ByteArray>): ByteArray? {
        if (shards.size < plan.dataShards * plan.stripeCount ||
            shards.any { (index, bytes) -> index !in 0 until plan.initialRecords || bytes.size != plan.shardBytes(index) }
        ) return null
        for (stripe in 0 until plan.stripeCount) {
            if ((0 until plan.totalShards).count { stripe * plan.totalShards + it in shards } < plan.dataShards) return null
        }
        val output = ByteArray(plan.payloadBytes)
        var offset = 0
        for (stripe in 0 until plan.stripeCount) {
            val batch = List(plan.totalShards) { shards[stripe * plan.totalShards + it] }
            val part = ErasureCodingEngine.recover(batch, plan.dataShards, plan.totalShards, plan.stripeBytes(stripe))
            if (part == null) {
                output.fill(0)
                return null
            }
            part.copyInto(output, offset)
            offset += part.size
            part.fill(0)
        }
        return output
    }

    fun deriveCodedTarget(baseSeed: ByteArray, slotTarget: ByteArray, index: Int): ByteArray {
        val (seed, target) = deriveCodedAddress(baseSeed, slotTarget, index)
        seed.fill(0)
        return target
    }

    fun deriveCodedKey(baseKey: ByteArray, index: Int): ByteArray =
        HkdfSha512.expand(baseKey, shardInfo("pqchat attachment shard key v1", index), 32)

    private fun deriveCodedAddress(baseSeed: ByteArray, slotTarget: ByteArray, index: Int): Pair<ByteArray, ByteArray> {
        require(slotTarget.size == 20 && index in 0 until AttachmentCodingPlan.MAX_RECORDS_PER_ATTACHMENT)
        val desiredBucket = ((slotTarget[0].toInt() and 0xFF) ushr TARGET_BUCKET_SHIFT) xor (index % 8)
        for (attempt in 0 until 256) {
            val seed = HkdfSha512.expand(baseSeed, shardInfo("pqchat attachment shard signing v1", index, attempt), 32)
            val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
            pair.seed.fill(0)
            val target = Ed25519Engine.computeTarget(pair.publicKey)
            if ((target[0].toInt() and 0xFF) ushr TARGET_BUCKET_SHIFT == desiredBucket) return seed to target
            seed.fill(0)
        }
        error("Unable to derive an attachment shard target")
    }

    private fun shardInfo(label: String, index: Int, attempt: Int = 0): ByteArray {
        val domain = label.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(domain.size + 8).put(domain).putInt(index).putInt(attempt).array()
    }

    /**
     * Checks if byte array starts with PNG magic bytes.
     */
    fun isPngImage(data: ByteArray): Boolean {
        if (data.size < 4) return false
        return data[0] == PNG_MAGIC[0] &&
                data[1] == PNG_MAGIC[1] &&
                data[2] == PNG_MAGIC[2] &&
                data[3] == PNG_MAGIC[3]
    }

    fun deriveChunkEdSeed(baseEdSeed: ByteArray, chunkIndex: Int): ByteArray {
        val buffer = ByteBuffer.allocate(10 + 4).order(ByteOrder.BIG_ENDIAN)
        buffer.put("chunk_seed".toByteArray(Charsets.UTF_8))
        buffer.putInt(chunkIndex)

        val hmac64 = CryptoUtils.hmacSha512(baseEdSeed, buffer.array())
        return hmac64.copyOfRange(0, 32)
    }

    @Deprecated("Use deriveChunkEdSeed without transferId", ReplaceWith("deriveChunkEdSeed(baseEdSeed, chunkIndex)"))
    fun deriveChunkEdSeed(baseEdSeed: ByteArray, transferId: ByteArray, chunkIndex: Int): ByteArray {
        return deriveChunkEdSeed(baseEdSeed, chunkIndex)
    }

    fun deriveChunkMsgKey(baseMsgKey: ByteArray, chunkIndex: Int): ByteArray {
        val buffer = ByteBuffer.allocate(9 + 4).order(ByteOrder.BIG_ENDIAN)
        buffer.put("chunk_key".toByteArray(Charsets.UTF_8))
        buffer.putInt(chunkIndex)

        return HkdfSha512.expand(baseMsgKey, buffer.array(), 32)
    }

    fun deriveChunkTarget(baseEdSeed: ByteArray, chunkIndex: Int): ByteArray {
        val subEdSeed = deriveChunkEdSeed(baseEdSeed, chunkIndex)
        val subKeyPair = Ed25519Engine.generateKeyPairFromSeed(subEdSeed)
        return Ed25519Engine.computeTarget(subKeyPair.publicKey)
    }
}
