package org.pqchat.dht.traffic

import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Data holder for a pending acknowledgment waiting to be transmitted
 * inside background cover traffic or piggybacked onto an outgoing user message.
 * @property contactId Identifier of the peer contact whose message is being acknowledged.
 * @property messageId Unique protocol message identifier being acknowledged.
 * @property seqNum Ratchet sequence number of the acknowledged message.
 * @property timestamp Creation timestamp in milliseconds when the ACK was queued.
 * @property readBaseSeq Optional base sequence number for a piggybacked read-receipt bitmap.
 * @property readSeqBitmap 64-bit read-receipt bitmask anchored at [readBaseSeq].
 * @property dhtSeq BEP 44 sequence number used when publishing the cover ACK record.
 * @property selectiveAckBaseSeq Optional base sequence number for a piggybacked selective delivery ACK bitmap.
 * @property selectiveAckBitmap 64-bit selective delivery ACK bitmask anchored at [selectiveAckBaseSeq].
 */
class PendingAck(
    val contactId: String,
    val messageId: String,
    ratchetKey: ByteArray,
    val seqNum: Int,
    val timestamp: Long = System.currentTimeMillis(),
    val readBaseSeq: Int? = null,
    val readSeqBitmap: Long = 0L,
    val dhtSeq: Long = org.pqchat.dht.dht.leaf.DhtClient.DEFAULT_MUTABLE_SEQ,
    val selectiveAckBaseSeq: Int? = null,
    val selectiveAckBitmap: Long = 0L
) {
    /** Defensive copy of the symmetric ratchet key used to derive the ACK slot and payload. */
    val ratchetKey: ByteArray = ratchetKey.copyOf()

    /** Zeroes the cached [ratchetKey] buffer in memory after emission or replacement. */
    fun zeroSensitiveMemory() {
        ratchetKey.fill(0)
    }

    /**
     * Returns a new [PendingAck] copy enriched with read-receipt bitmap metadata.
     *
     * @param readBaseSeq Base sequence number for the read bitmap.
     * @param readSeqBitmap Bitmask of read message sequence offsets.
     * @return Updated [PendingAck] instance.
     */
    fun withReadReceipt(readBaseSeq: Int, readSeqBitmap: Long): PendingAck = PendingAck(
        contactId = contactId,
        messageId = messageId,
        ratchetKey = ratchetKey,
        seqNum = seqNum,
        timestamp = timestamp,
        readBaseSeq = readBaseSeq,
        readSeqBitmap = readSeqBitmap,
        dhtSeq = dhtSeq,
        selectiveAckBaseSeq = selectiveAckBaseSeq,
        selectiveAckBitmap = selectiveAckBitmap
    )

    /** Compares pending ACKs by contact, message ID, ratchet key, sequence number, and receipt fields. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PendingAck) return false
        return contactId == other.contactId &&
            messageId == other.messageId &&
            ratchetKey.contentEquals(other.ratchetKey) &&
            seqNum == other.seqNum &&
            readBaseSeq == other.readBaseSeq &&
            readSeqBitmap == other.readSeqBitmap &&
            dhtSeq == other.dhtSeq &&
            selectiveAckBaseSeq == other.selectiveAckBaseSeq &&
            selectiveAckBitmap == other.selectiveAckBitmap
    }

    /** Computes content-based hash code matching [equals]. */
    override fun hashCode(): Int {
        var result = contactId.hashCode()
        result = 31 * result + messageId.hashCode()
        result = 31 * result + ratchetKey.contentHashCode()
        result = 31 * result + seqNum
        result = 31 * result + (readBaseSeq ?: 0)
        result = 31 * result + readSeqBitmap.hashCode()
        result = 31 * result + dhtSeq.hashCode()
        result = 31 * result + (selectiveAckBaseSeq ?: 0)
        result = 31 * result + selectiveAckBitmap.hashCode()
        return result
    }
}

/**
 * Thread-safe queue buffering message acknowledgments for cover-traffic emission.
 */
class PendingAckQueue {
    private val queue = ConcurrentLinkedQueue<PendingAck>()

    /**
     * Appends a [PendingAck] to the FIFO cover-traffic acknowledgment queue.
     *
     * @param ack Pending acknowledgment to queue.
     */
    fun enqueue(ack: PendingAck) {
        queue.add(ack)
    }

    /** Removes and returns the oldest queued [PendingAck], or `null` if empty. */
    fun poll(): PendingAck? = queue.poll()

    /** Returns the oldest queued [PendingAck] without removing it, or `null` if empty. */
    fun peek(): PendingAck? = queue.peek()

    /** Number of pending acknowledgments currently in the queue. */
    val size: Int get() = queue.size

    /** Returns `true` if no pending acknowledgments are queued. */
    fun isEmpty(): Boolean = queue.isEmpty()

    /** Removes and zeroes all pending acknowledgments from the queue. */
    fun clear() {
        while (true) {
            val item = queue.poll() ?: break
            item.zeroSensitiveMemory()
        }
    }

    /**
     * Removes and zeroes all pending ACKs for a contact where seqNum <= upToSeqNum.
     * When a user sends a normal response, the received sequence is piggybacked directly,
     * so dedicated cover-traffic ACKs for those messages are cancelled.
     *
     * @return Number of ACKs removed from the queue.
     */
    fun removeForContact(contactId: String, upToSeqNum: Int = Int.MAX_VALUE): Int {
        var removed = 0
        val iterator = queue.iterator()
        while (iterator.hasNext()) {
            val item = iterator.next()
            if (item.contactId == contactId && item.seqNum <= upToSeqNum) {
                iterator.remove()
                item.zeroSensitiveMemory()
                removed++
            }
        }
        return removed
    }

    /**
     * Removes and zeroes all pending ACKs whose age relative to [now] meets or exceeds [maxAgeMs].
     *
     * @return Number of expired ACKs purged from the queue.
     */
    fun purgeExpired(now: Long = System.currentTimeMillis(), maxAgeMs: Long): Int {
        var removed = 0
        val iterator = queue.iterator()
        while (iterator.hasNext()) {
            val item = iterator.next()
            if ((now - item.timestamp).coerceAtLeast(0L) >= maxAgeMs) {
                iterator.remove()
                item.zeroSensitiveMemory()
                removed++
            }
        }
        return removed
    }

    /**
     * Attaches or updates a zero-overhead read receipt bitmap on any queued ACKs for [contactId].
     *
     * @return Number of queued ACKs updated in place.
     */
    @Synchronized
    fun attachReadReceiptForContact(contactId: String, readBaseSeq: Int, readSeqBitmap: Long): Int {
        if (queue.isEmpty() || readSeqBitmap == 0L) return 0
        var updated = 0
        val snapshot = ArrayList<PendingAck>(queue.size)
        var current: PendingAck? = null
        try {
            while (true) {
                val item = queue.poll() ?: break
                current = item
                if (item.contactId == contactId) {
                    val upgraded = item.withReadReceipt(readBaseSeq, readSeqBitmap)
                    item.zeroSensitiveMemory()
                    snapshot.add(upgraded)
                    updated++
                } else {
                    snapshot.add(item)
                }
                current = null
            }
        } catch (t: Throwable) {
            current?.let { snapshot.add(it) }
            throw t
        } finally {
            snapshot.forEach { queue.add(it) }
        }
        return updated
    }

    /**
     * Returns a snapshot list of all currently queued [PendingAck] items.
     *
     * @return List of queued acknowledgments.
     */
    fun getAll(): List<PendingAck> = queue.toList()
}
