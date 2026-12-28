package org.pqchat.dht.dht

import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.TorTransportMode
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Test wrapper around any [DhtClient] that records exact timestamps and metadata for every
 * outbound write (`putMutable`, `putMutablePreSigned`, and `sendCoverTrafficDummy`), and
 * supports simulating dynamic Tor fail-closed transitions via [torModeOverride].
 */
class RecordingDhtClient(
    private val delegate: DhtClient,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val nanoClock: () -> Long = { System.nanoTime() }
) : DhtClient by delegate {

    /** Metadata captured for a single DHT write attempt that reached the transport boundary. */
    data class RecordedWrite(
        val timestampMs: Long,
        val nanoTime: Long,
        val method: String,
        val targetHex: String,
        val seq: Long,
        val payloadSize: Int,
        val success: Boolean,
        val torMode: TorTransportMode
    )

    private val writes = CopyOnWriteArrayList<RecordedWrite>()

    /** Optional override simulating [TorTransportMode.BLOCKED_ERROR] or proxy transitions. */
    @Volatile
    var torModeOverride: TorTransportMode? = null

    override val torTransportMode: TorTransportMode
        get() = torModeOverride ?: delegate.torTransportMode

    /** Total number of outbound writes that passed the Tor fail-closed gate. */
    val writeCount: Int
        get() = writes.size

    /** Immutable snapshot of all recorded writes in chronological order. */
    fun writesSnapshot(): List<RecordedWrite> = writes.toList()

    /** Writes whose [RecordedWrite.timestampMs] lies within `[startMs, endMs]`. */
    fun writesBetween(startMs: Long, endMs: Long): List<RecordedWrite> =
        writes.filter { it.timestampMs in startMs..endMs }

    /** Clears all recorded write entries without modifying the underlying [delegate] storage. */
    fun clearRecordedWrites() {
        writes.clear()
    }

    /** Throws [AssertionError] if any recorded write payload deviates from 900 bytes. */
    fun assertAllPayloads900Bytes() {
        for (write in writes) {
            if (write.payloadSize != 900) {
                throw AssertionError(
                    "Expected 900-byte payload for ${write.method} target=${write.targetHex}, got ${write.payloadSize}"
                )
            }
        }
    }

    override suspend fun putMutable(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        sk: ByteArray,
        skipLocalStore: Boolean
    ): Boolean {
        val mode = torTransportMode
        if (mode == TorTransportMode.BLOCKED_ERROR) return false
        val ok = delegate.putMutable(target, v, seq, salt, sk, skipLocalStore)
        writes.add(
            RecordedWrite(
                timestampMs = clockMs(),
                nanoTime = nanoClock(),
                method = "putMutable",
                targetHex = CryptoUtils.toHex(target),
                seq = seq,
                payloadSize = v.size,
                success = ok,
                torMode = mode
            )
        )
        return ok
    }

    override suspend fun putMutablePreSigned(
        target: ByteArray,
        v: ByteArray,
        seq: Long,
        salt: ByteArray?,
        pk: ByteArray,
        sig: ByteArray,
        skipLocalStore: Boolean
    ): Boolean {
        val mode = torTransportMode
        if (mode == TorTransportMode.BLOCKED_ERROR) return false
        val ok = delegate.putMutablePreSigned(target, v, seq, salt, pk, sig, skipLocalStore)
        writes.add(
            RecordedWrite(
                timestampMs = clockMs(),
                nanoTime = nanoClock(),
                method = "putMutablePreSigned",
                targetHex = CryptoUtils.toHex(target),
                seq = seq,
                payloadSize = v.size,
                success = ok,
                torMode = mode
            )
        )
        return ok
    }

    override suspend fun sendCoverTrafficDummy(): ByteArray? {
        val mode = torTransportMode
        if (mode == TorTransportMode.BLOCKED_ERROR) return null
        val target = delegate.sendCoverTrafficDummy()
        writes.add(
            RecordedWrite(
                timestampMs = clockMs(),
                nanoTime = nanoClock(),
                method = "sendCoverTrafficDummy",
                targetHex = target?.let(CryptoUtils::toHex).orEmpty(),
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                payloadSize = 900,
                success = target != null,
                torMode = mode
            )
        )
        return target
    }
}
