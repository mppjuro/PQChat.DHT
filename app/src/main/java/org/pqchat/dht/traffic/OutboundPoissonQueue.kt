package org.pqchat.dht.traffic

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.TransportPacketType
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentLinkedDeque

/**
 * Priority classes for outbound traffic shaping per AGENTS.md.
 * 1: Urgent Rekey / Handshake (strict priority, weight 8)
 * 2: 1-on-1 direct messages, reactions, location pins (weight 4)
 * 3: Group messages (weight 2)
 * 4: PNG8 image chunks (weight 1)
 * 5: Cover ACK / Blind Republish / Decoy (weight 1)
 * @property priority Numeric priority rank where lower values are dispatched first.
 * @property weight Relative slot weight in the Weighted Fair Queuing schedule.
 */
enum class PacketClass(val priority: Int, val weight: Int) {
    URGENT_CONTROL(1, 8),          // 1: urgent Rekey/Handshake/Canary
    DIRECT_MESSAGE(2, 4),          // 2: 1-on-1 messages and reactions
    GROUP_MESSAGE(3, 2),           // 3: group messages and polls
    IMAGE_CHUNK(4, 1),             // 4: PNG8 image chunks
    BACKGROUND_COVER(5, 1);        // 5: Cover ACK / Blind Republish / Decoy

    /** Companion factory mapping protocol message types to [PacketClass]. */
    companion object {
        /**
         * Maps a wire frame message type byte and group context flag to its WFQ [PacketClass].
         *
         * @param msgType Protocol frame type byte (`0x01`..`0x0E`).
         * @param isGroup Whether the frame belongs to a group conversation.
         * @return Corresponding [PacketClass] for outbound scheduling.
         */
        fun fromType(msgType: Byte, isGroup: Boolean = false): PacketClass {
            return when (msgType) {
                0x01.toByte(), 0x03.toByte(), 0x04.toByte(), 0x06.toByte(), 0x0B.toByte(), 0x0D.toByte(), 0x0E.toByte() -> URGENT_CONTROL
                0x05.toByte() -> IMAGE_CHUNK
                0x0A.toByte() -> GROUP_MESSAGE
                0x02.toByte(), 0x07.toByte(), 0x08.toByte(), 0x09.toByte() -> if (isGroup) GROUP_MESSAGE else DIRECT_MESSAGE
                else -> DIRECT_MESSAGE
            }
        }
    }
}

/**
 * Data holder for a 900-byte pre-packed wire frame queued for emission
 * strictly on Poisson process ticks (Strict Poisson Traffic Shaping).
 * @property target 20-byte BEP 44 target hash where the record will be stored.
 * @property payload Wire frame bytes (900 bytes for standard BEP 44 frames).
 * @property seq Monotonic BEP 44 sequence number.
 * @property salt Optional BEP 44 salt bytes.
 * @property sk 32-byte Ed25519 private key seed used to sign the mutable item (empty if pre-signed).
 * @property skipLocalStore Whether to skip persisting this record in local DHT storage.
 * @property seqNum Application-level ratchet sequence number associated with the frame.
 * @property messageId Optional Room message ID linked to this outbound frame.
 * @property contactId Optional contact or group identifier associated with this frame.
 * @property timestamp Obfuscated frame timestamp in milliseconds.
 * @property isDummyCover `true` if this frame carries synthetic decoy noise.
 * @property packetClass WFQ traffic class governing scheduling priority.
 * @property isCoverAck `true` if this frame carries a cover-traffic acknowledgment.
 * @property isBlindRepublish `true` if this frame republishes a cached third-party BEP 44 item.
 * @property preSignedPublicKey Optional 32-byte Ed25519 public key for pre-signed records.
 * @property preSignedSig Optional 64-byte Ed25519 signature for pre-signed records.
 * @property transportPacketType Transport-layer classification used for dual-stack routing.
 * @property forceDhtFallback When `true`, routes pre-signed chunk records directly to Mainline BEP-44 DHT without retrying direct libp2p streams.
 * @property requirePoissonTick Whether the frame must wait for a tick even when global shaping is disabled.
 * @property beforeSend Optional suspending guard invoked immediately before transmission; returning `false` aborts send.
 * @property onSent Optional suspending callback invoked with transmission success status.
 * @property onDhtFallbackStarted Optional measurement callback invoked before the first fallback chunk attempt.
 * @property onDhtFallbackCompleted Optional consumer of the timing sample after the chunk attempt returns.
 */
data class OutboundPoissonFrame(
    val target: ByteArray,
    val payload: ByteArray,
    val seq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
    val salt: ByteArray? = null,
    val sk: ByteArray,
    val skipLocalStore: Boolean = true,
    val seqNum: Int = 0,
    val messageId: Long? = null,
    val contactId: String? = null,
    val timestamp: Long = org.pqchat.dht.crypto.BinaryFrameCodec.obfuscateTimestamp(System.currentTimeMillis()),
    val isDummyCover: Boolean = false,
    val packetClass: PacketClass = if (isDummyCover) PacketClass.BACKGROUND_COVER else PacketClass.DIRECT_MESSAGE,
    val isCoverAck: Boolean = false,
    val isBlindRepublish: Boolean = false,
    val preSignedPublicKey: ByteArray? = null,
    val preSignedSig: ByteArray? = null,
    val transportPacketType: TransportPacketType = TransportPacketType.fromPacketClass(packetClass),
    val forceDhtFallback: Boolean = false,
    val beforeSend: (suspend () -> Boolean)? = null,
    val onSent: (suspend (success: Boolean) -> Unit)? = null,
    val onDhtFallbackStarted: (() -> org.pqchat.dht.network.transport.TransportFallbackTiming?)? = null,
    val onDhtFallbackCompleted: ((org.pqchat.dht.network.transport.TransportFallbackTiming) -> Unit)? = null,
    val requirePoissonTick: Boolean = false
) {
    internal var enqueuedAtNanos: Long? = null

    /** Overwrites the private key seed [sk] and [payload] buffers with zeros. */
    fun zeroSensitiveMemory() {
        sk.fill(0)
        payload.fill(0)
    }

    /** Compares frames by target, payload, sequence numbers, signing seed, metadata, and packet class. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OutboundPoissonFrame) return false
        return target.contentEquals(other.target) &&
                payload.contentEquals(other.payload) &&
                seq == other.seq &&
                sk.contentEquals(other.sk) &&
                seqNum == other.seqNum &&
                messageId == other.messageId &&
                contactId == other.contactId &&
                isDummyCover == other.isDummyCover &&
                packetClass == other.packetClass
    }

    /** Computes content-based hash code matching [equals]. */
    override fun hashCode(): Int {
        var result = target.contentHashCode()
        result = 31 * result + payload.contentHashCode()
        result = 31 * result + seq.hashCode()
        result = 31 * result + sk.contentHashCode()
        result = 31 * result + seqNum
        result = 31 * result + (messageId?.hashCode() ?: 0)
        result = 31 * result + (contactId?.hashCode() ?: 0)
        result = 31 * result + isDummyCover.hashCode()
        result = 31 * result + packetClass.hashCode()
        return result
    }
}

internal suspend fun DhtClient.putScheduledFrame(
    frame: OutboundPoissonFrame,
    uniformCoverTransport: Boolean = false
): Boolean {
    if (frame.beforeSend?.invoke() == false) return false
    val publicKey = frame.preSignedPublicKey
    val signature = frame.preSignedSig
    val effectivePacketType = if (uniformCoverTransport) {
        TransportPacketType.COVER_AND_BACKGROUND
    } else {
        frame.transportPacketType
    }
    return if (this is DualStackDhtClient) {
        if (frame.forceDhtFallback && publicKey != null && signature != null) {
            val timing = frame.onDhtFallbackStarted?.invoke()
            val result = putFallbackChunkToDht(
                target = frame.target,
                v = frame.payload,
                seq = frame.seq,
                salt = frame.salt,
                pk = publicKey,
                sig = signature,
                skipLocalStore = frame.skipLocalStore,
                packetType = effectivePacketType
            )
            timing?.let { frame.onDhtFallbackCompleted?.invoke(it) }
            result.success
        } else if (publicKey != null && signature != null) {
            putMutablePreSignedForPacketType(
                target = frame.target,
                v = frame.payload,
                seq = frame.seq,
                salt = frame.salt,
                pk = publicKey,
                sig = signature,
                skipLocalStore = frame.skipLocalStore,
                packetType = effectivePacketType
            ).success
        } else {
            putMutableForPacketType(
                target = frame.target,
                v = frame.payload,
                seq = frame.seq,
                salt = frame.salt,
                sk = frame.sk,
                skipLocalStore = frame.skipLocalStore,
                packetType = effectivePacketType
            ).success
        }
    } else if (publicKey != null && signature != null) {
        putMutablePreSigned(frame.target, frame.payload, frame.seq, frame.salt, publicKey, signature, frame.skipLocalStore)
    } else {
        putMutable(frame.target, frame.payload, frame.seq, frame.salt, frame.sk, frame.skipLocalStore)
    }
}

/**
 * Thread-safe queue buffering outgoing user messages, rekey frames, or image chunks
 * to be emitted strictly on Poisson process ticks (Strict Poisson Traffic Shaping),
 * implementing Weighted Fair Queuing (WFQ) / prioritized interleaving of 5 packet classes
 * to eliminate Head-of-Line Blocking for 1-on-1 chats while keeping strictly exponential
 * Poisson departures on UDP output.
 */
class OutboundPoissonQueue {
    private val _enqueueCount = MutableStateFlow(0L)
    internal val enqueueCount = _enqueueCount.asStateFlow()

    /** Disables dummy cover injection and interleaving delays when enabled for tests. */
    @Volatile
    var isFastMode: Boolean = false

    private val classQueues = mapOf(
        PacketClass.URGENT_CONTROL to ConcurrentLinkedDeque<OutboundPoissonFrame>(),
        PacketClass.DIRECT_MESSAGE to ConcurrentLinkedDeque<OutboundPoissonFrame>(),
        PacketClass.GROUP_MESSAGE to ConcurrentLinkedDeque<OutboundPoissonFrame>(),
        PacketClass.IMAGE_CHUNK to ConcurrentLinkedDeque<OutboundPoissonFrame>(),
        PacketClass.BACKGROUND_COVER to ConcurrentLinkedDeque<OutboundPoissonFrame>()
    )

    /** WFQ schedule constants and dummy cover frame factory for [OutboundPoissonQueue]. */
    companion object {
        /** 8-slot fair schedule cycle: Direct (50%), Group (25%), Image (12.5%), Cover (12.5%). */
        val WFQ_CYCLE = listOf(
            PacketClass.DIRECT_MESSAGE,
            PacketClass.GROUP_MESSAGE,
            PacketClass.DIRECT_MESSAGE,
            PacketClass.IMAGE_CHUNK,
            PacketClass.DIRECT_MESSAGE,
            PacketClass.GROUP_MESSAGE,
            PacketClass.DIRECT_MESSAGE,
            PacketClass.BACKGROUND_COVER
        )

        /**
         * Generates a 900-byte CSPRNG dummy cover frame signed with a fresh ephemeral Ed25519 keypair.
         *
         * @return Newly constructed [OutboundPoissonFrame] classified as [PacketClass.BACKGROUND_COVER].
         */
        fun createDummyFrame(): OutboundPoissonFrame {
            val dummySeed = org.pqchat.dht.crypto.CryptoUtils.secureRandomBytes(32)
            var dummyKeyPair: org.pqchat.dht.crypto.Ed25519Engine.KeyPair? = null
            return try {
                dummyKeyPair = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(dummySeed)
                val target = org.pqchat.dht.crypto.Ed25519Engine.computeTarget(dummyKeyPair.publicKey)
                val payload = org.pqchat.dht.crypto.CryptoUtils.secureRandomBytes(org.pqchat.dht.crypto.BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
                OutboundPoissonFrame(
                    target = target,
                    payload = payload,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = dummySeed,
                    skipLocalStore = true,
                    isDummyCover = true,
                    packetClass = PacketClass.BACKGROUND_COVER
                )
            } finally {
                dummyKeyPair?.seed?.fill(0)
            }
        }
    }

    private var currentScheduleIndex = 0

    /**
     * Appends an outbound frame to its respective class queue in WFQ.
     */
    fun enqueue(frame: OutboundPoissonFrame) {
        synchronized(this) {
            frame.enqueuedAtNanos = System.nanoTime()
            classQueues[frame.packetClass]!!.addLast(frame)
        }
        _enqueueCount.update { it + 1 }
    }

    /**
     * Enqueues multiple frames with deterministic interleaving to eliminate
     * fan-out burstiness (Group Fan-Out Burst).
     */
    fun enqueueInterleaved(
        frames: List<OutboundPoissonFrame>,
        dummyFactory: (() -> OutboundPoissonFrame)? = null
    ) {
        if (frames.isEmpty()) return
        val effectiveDummyFactory = if (isFastMode) null else dummyFactory
        synchronized(this) {
            val enqueuedAtNanos = System.nanoTime()
            val isUrgent = frames.all { it.packetClass == PacketClass.URGENT_CONTROL }
            val targetClass = if (isUrgent) PacketClass.URGENT_CONTROL else PacketClass.GROUP_MESSAGE
            val targetQueue = classQueues[targetClass]!!
            fun forQueue(frame: OutboundPoissonFrame) = frame.copy(packetClass = targetClass).also {
                it.enqueuedAtNanos = enqueuedAtNanos
            }
            if (frames.size == 1 && effectiveDummyFactory == null) {
                targetQueue.addLast(forQueue(frames[0]))
                return@synchronized
            }

            val existing = ArrayList<OutboundPoissonFrame>(targetQueue.size)
            while (true) {
                val f = targetQueue.pollFirst() ?: break
                existing.add(f)
            }

            val interleaved = ArrayList<OutboundPoissonFrame>(existing.size + frames.size * 2)

            if (existing.isEmpty()) {
                // If queue is empty, space out group frames with dummy cover frames
                for (i in frames.indices) {
                    if (i > 0 && effectiveDummyFactory != null) {
                        interleaved.add(effectiveDummyFactory.invoke())
                    }
                    interleaved.add(forQueue(frames[i]))
                }
            } else {
                // Interleave frames across existing queue items with deterministic stride
                val totalSlots = existing.size + frames.size
                var frameIdx = 0
                var existingIdx = 0
                val stride = totalSlots.toDouble() / frames.size
                var lastWasGroupFrame = false

                for (pos in 0 until totalSlots) {
                    val shouldPlaceGroupFrame = frameIdx < frames.size &&
                            (pos >= (frameIdx * stride).toInt() || existingIdx >= existing.size)

                    if (shouldPlaceGroupFrame) {
                        if (effectiveDummyFactory != null && lastWasGroupFrame) {
                            interleaved.add(effectiveDummyFactory.invoke())
                        }
                        interleaved.add(forQueue(frames[frameIdx++]))
                        lastWasGroupFrame = true
                    } else if (existingIdx < existing.size) {
                        interleaved.add(existing[existingIdx++])
                        lastWasGroupFrame = false
                    }
                }

                while (frameIdx < frames.size) {
                    if (effectiveDummyFactory != null && lastWasGroupFrame) {
                        interleaved.add(effectiveDummyFactory.invoke())
                    }
                    interleaved.add(forQueue(frames[frameIdx++]))
                    lastWasGroupFrame = true
                }

                while (existingIdx < existing.size) {
                    interleaved.add(existing[existingIdx++])
                    lastWasGroupFrame = false
                }
            }

            for (f in interleaved) {
                targetQueue.addLast(f)
            }
        }
        _enqueueCount.update { it + 1 }
    }

    /**
     * Pushes an outbound frame to the head of its class queue.
     */
    fun pushFront(frame: OutboundPoissonFrame) {
        synchronized(this) {
            if (frame.enqueuedAtNanos == null) frame.enqueuedAtNanos = System.nanoTime()
            classQueues[frame.packetClass]!!.addFirst(frame)
        }
        _enqueueCount.update { it + 1 }
    }

    /**
     * Polls the next queued frame according to the WFQ schedule without a fallback cover provider.
     *
     * @return Next [OutboundPoissonFrame] to transmit, or `null` if all queues are empty.
     */
    fun poll(): OutboundPoissonFrame? = poll(null)

    /**
     * Polls the next frame using Weighted Fair Queuing (WFQ).
     * Class 1 (Urgent Rekey/Handshake) has strict priority.
     * Classes 2..5 are interleaved according to the 8-slot WFQ cycle.
     */
    fun poll(coverProvider: (() -> OutboundPoissonFrame?)? = null): OutboundPoissonFrame? =
        poll(coverProvider, tickOnly = null)

    /** Polls frames eligible for direct dispatch when global strict shaping is disabled. */
    internal fun pollImmediate(): OutboundPoissonFrame? = poll(null, tickOnly = false)

    /** Polls an individually shaped frame when global strict shaping is disabled. */
    internal fun pollTickOnly(): OutboundPoissonFrame? = poll(null, tickOnly = true)

    private fun poll(
        coverProvider: (() -> OutboundPoissonFrame?)?,
        tickOnly: Boolean?
    ): OutboundPoissonFrame? {
        val effectiveCoverProvider = if (isFastMode) null else coverProvider
        fun take(packetClass: PacketClass): OutboundPoissonFrame? {
            val queue = classQueues.getValue(packetClass)
            if (tickOnly == null) return queue.pollFirst()
            val iterator = queue.iterator()
            while (iterator.hasNext()) {
                val frame = iterator.next()
                if (frame.requirePoissonTick == tickOnly) {
                    iterator.remove()
                    return frame
                }
            }
            return null
        }
        synchronized(this) {
            val urgent = take(PacketClass.URGENT_CONTROL)
            if (urgent != null) return urgent

            var coverQueried = false
            for (step in 0 until WFQ_CYCLE.size) {
                val slotIdx = (currentScheduleIndex + step) % WFQ_CYCLE.size
                val targetClass = WFQ_CYCLE[slotIdx]
                val frame = take(targetClass)
                if (frame != null) {
                    currentScheduleIndex = (slotIdx + 1) % WFQ_CYCLE.size
                    return frame
                } else if (targetClass == PacketClass.BACKGROUND_COVER && effectiveCoverProvider != null && !coverQueried) {
                    coverQueried = true
                    val coverFrame = effectiveCoverProvider.invoke()
                    if (coverFrame != null) {
                        currentScheduleIndex = (slotIdx + 1) % WFQ_CYCLE.size
                        return coverFrame
                    }
                }
            }

            return if (!coverQueried) effectiveCoverProvider?.invoke() else null
        }
    }

    /**
     * Peeks at the next frame that would be returned by [poll] without removing it.
     *
     * @return Next [OutboundPoissonFrame] in WFQ priority order, or `null` if empty.
     */
    fun peek(): OutboundPoissonFrame? {
        synchronized(this) {
            val urgent = classQueues[PacketClass.URGENT_CONTROL]!!.peekFirst()
            if (urgent != null) return urgent
            for (step in 0 until WFQ_CYCLE.size) {
                val slotIdx = (currentScheduleIndex + step) % WFQ_CYCLE.size
                val targetClass = WFQ_CYCLE[slotIdx]
                val f = classQueues[targetClass]!!.peekFirst()
                if (f != null) return f
            }
            return null
        }
    }

    /** Total number of frames currently buffered across all priority class queues. */
    val size: Int
        get() = synchronized(this) {
            classQueues.values.sumOf { it.size }
        }

    /** Returns `true` if no outbound frames are currently buffered in any class queue. */
    fun isEmpty(): Boolean = size == 0

    /** Removes and zeroes all queued frames across all classes and resets the WFQ schedule cursor. */
    fun clear() {
        synchronized(this) {
            classQueues.values.forEach { q ->
                while (true) {
                    val frame = q.pollFirst() ?: break
                    frame.zeroSensitiveMemory()
                }
            }
            currentScheduleIndex = 0
        }
    }

    /**
     * Alias for [removeForMessageId] that removes all queued frames linked to [messageId].
     *
     * @param messageId Room message identifier to purge.
     * @return `true` if at least one frame was removed.
     */
    fun removeForMessage(messageId: Long): Boolean = removeForMessageId(messageId)

    /**
     * Removes and zeroes all queued frames whose [OutboundPoissonFrame.messageId] equals [messageId].
     *
     * @param messageId Room message identifier to purge.
     * @return `true` if at least one frame was removed.
     */
    fun removeForMessageId(messageId: Long): Boolean {
        synchronized(this) {
            var removed = false
            for (q in classQueues.values) {
                val iter = q.iterator()
                while (iter.hasNext()) {
                    val frame = iter.next()
                    if (frame.messageId == messageId) {
                        iter.remove()
                        frame.zeroSensitiveMemory()
                        removed = true
                    }
                }
            }
            return removed
        }
    }

    /**
     * Removes and zeroes all queued frames whose [OutboundPoissonFrame.contactId] equals [contactId].
     *
     * @param contactId Contact or group identifier to purge.
     * @return Number of frames removed and wiped.
     */
    fun removeForContact(contactId: String): Int {
        synchronized(this) {
            var removed = 0
            for (q in classQueues.values) {
                val iter = q.iterator()
                while (iter.hasNext()) {
                    val frame = iter.next()
                    if (frame.contactId == contactId) {
                        iter.remove()
                        frame.zeroSensitiveMemory()
                        removed++
                    }
                }
            }
            return removed
        }
    }

    /**
     * Returns a non-destructive snapshot of all queued frames ordered according to WFQ dispatch.
     *
     * @return List of buffered [OutboundPoissonFrame] instances in scheduled emission order.
     */
    fun getAll(): List<OutboundPoissonFrame> {
        synchronized(this) {
            val result = mutableListOf<OutboundPoissonFrame>()
            result.addAll(classQueues[PacketClass.URGENT_CONTROL]!!)

            val dDirect = ArrayDeque(classQueues[PacketClass.DIRECT_MESSAGE]!!)
            val dGroup = ArrayDeque(classQueues[PacketClass.GROUP_MESSAGE]!!)
            val dImage = ArrayDeque(classQueues[PacketClass.IMAGE_CHUNK]!!)
            val dCover = ArrayDeque(classQueues[PacketClass.BACKGROUND_COVER]!!)

            val tempQueues = mapOf(
                PacketClass.DIRECT_MESSAGE to dDirect,
                PacketClass.GROUP_MESSAGE to dGroup,
                PacketClass.IMAGE_CHUNK to dImage,
                PacketClass.BACKGROUND_COVER to dCover
            )

            var simIndex = currentScheduleIndex
            while (dDirect.isNotEmpty() || dGroup.isNotEmpty() || dImage.isNotEmpty() || dCover.isNotEmpty()) {
                var found = false
                for (step in 0 until WFQ_CYCLE.size) {
                    val slotIdx = (simIndex + step) % WFQ_CYCLE.size
                    val targetClass = WFQ_CYCLE[slotIdx]
                    val q = tempQueues[targetClass]
                    if (q != null && q.isNotEmpty()) {
                        result.add(q.removeFirst())
                        simIndex = (slotIdx + 1) % WFQ_CYCLE.size
                        found = true
                        break
                    }
                }
                if (!found) {
                    for (q in tempQueues.values) {
                        if (q.isNotEmpty()) {
                            result.add(q.removeFirst())
                            break
                        }
                    }
                }
            }
            return result
        }
    }
}
