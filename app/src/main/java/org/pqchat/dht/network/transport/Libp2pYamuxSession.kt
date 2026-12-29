package org.pqchat.dht.network.transport

import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Minimal single-stream `/yamux/1.0.0` session multiplexer running atop an encrypted
 * [NoiseSecureChannel] (or any reliable ordered byte stream).
 *
 * Implements the 12-byte big-endian Yamux header, flow-control `WINDOW_UPDATE`
 * replenishment, `PING` echo responses, `GO_AWAY` handling, and clean `FIN`/`RST`
 * stream termination compatible with `go-libp2p`'s `go-yamux` implementation.
 */
class Libp2pYamuxSession(
    rawInput: InputStream,
    rawOutput: OutputStream
) : Closeable {

    /** Yamux protocol constants and frame type/flag definitions. */
    companion object {
        /** Yamux protocol version byte. */
        const val VERSION: Int = 0

        /** Yamux frame carrying stream payload bytes. */
        const val TYPE_DATA: Int = 0

        /** Yamux frame updating flow-control receive window or carrying stream SYN/ACK. */
        const val TYPE_WINDOW_UPDATE: Int = 1

        /** Yamux keepalive ping/pong frame. */
        const val TYPE_PING: Int = 2

        /** Yamux session termination frame. */
        const val TYPE_GO_AWAY: Int = 3

        /** Opens a new stream (or initiates a ping). */
        const val FLAG_SYN: Int = 0x0001

        /** Acknowledges a SYN stream open or ping. */
        const val FLAG_ACK: Int = 0x0002

        /** Half-closes the sender's write side of a stream. */
        const val FLAG_FIN: Int = 0x0004

        /** Immediately resets a stream. */
        const val FLAG_RST: Int = 0x0008

        /** Initial per-stream flow-control window specified by Yamux (256 KiB). */
        const val INITIAL_WINDOW_SIZE: Int = 256 * 1024

        /** Maximum chunk size emitted per outbound `DATA` frame. */
        const val MAX_DATA_CHUNK_BYTES: Int = 16 * 1024

        /** Upper bound enforced on any inbound `DATA` frame length to prevent OOM. */
        const val MAX_INBOUND_FRAME_BYTES: Int = 1024 * 1024

        /** Normal `GO_AWAY` termination code. */
        const val GO_AWAY_NORMAL: Int = 0

        /** Receive window replenishment threshold (send `WINDOW_UPDATE` once half consumed). */
        private const val WINDOW_REPLENISH_THRESHOLD: Int = 64 * 1024
    }

    /**
     * Bidirectional byte stream multiplexed inside a [Libp2pYamuxSession].
     */
    inner class YamuxStream internal constructor(
        /** Unique Yamux stream identifier (odd for client-initiated, even for server-initiated). */
        val streamId: Int,
        initialData: ByteArray? = null
    ) : Closeable {
        private val closed = AtomicBoolean(false)
        private val remoteEof = AtomicBoolean(false)
        private val localWriteClosed = AtomicBoolean(false)
        private val sendWindow = AtomicInteger(INITIAL_WINDOW_SIZE)
        private var unackedReceivedBytes: Int = 0
        private var pendingChunk: ByteArray? = initialData?.takeIf { it.isNotEmpty() }
        private var pendingOffset: Int = 0
        private val controlChunks = LinkedBlockingQueue<ByteArray>()

        /** Stream input view reading demultiplexed `DATA` payloads for [streamId]. */
        val inputStream: InputStream = object : InputStream() {
            override fun read(): Int {
                val single = ByteArray(1)
                val n = read(single, 0, 1)
                return if (n < 0) -1 else (single[0].toInt() and 0xFF)
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                if (off < 0 || len < 0 || off + len > b.size) {
                    throw IndexOutOfBoundsException("Invalid read slice off=$off len=$len size=${b.size}")
                }
                while (true) {
                    val cur = pendingChunk
                    if (cur != null && pendingOffset < cur.size) {
                        val toCopy = minOf(len, cur.size - pendingOffset)
                        System.arraycopy(cur, pendingOffset, b, off, toCopy)
                        pendingOffset += toCopy
                        if (pendingOffset >= cur.size) {
                            pendingChunk = null
                            pendingOffset = 0
                        }
                        maybeReplenishWindow(toCopy)
                        return toCopy
                    }
                    val queued = controlChunks.poll()
                    if (queued != null) {
                        pendingChunk = queued
                        pendingOffset = 0
                        continue
                    }
                    if (remoteEof.get() || closed.get() || sessionClosed.get()) {
                        return -1
                    }
                    val frameData = readUntilStreamData(streamId) ?: return -1
                    pendingChunk = frameData
                    pendingOffset = 0
                }
            }

            override fun close() {
                this@YamuxStream.close()
            }
        }

        /** Stream output view framing bytes as Yamux `DATA` packets for [streamId]. */
        val outputStream: OutputStream = object : OutputStream() {
            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len == 0) return
                if (off < 0 || len < 0 || off + len > b.size) {
                    throw IndexOutOfBoundsException("Invalid write slice off=$off len=$len size=${b.size}")
                }
                if (localWriteClosed.get() || closed.get() || sessionClosed.get()) {
                    throw IOException("Yamux stream $streamId is closed for writing")
                }
                var cursor = off
                var remaining = len
                while (remaining > 0) {
                    val availableWindow = awaitSendWindow()
                    val chunkLen = minOf(remaining, MAX_DATA_CHUNK_BYTES, availableWindow)
                    writeFrame(
                        type = TYPE_DATA,
                        flags = 0,
                        streamId = streamId,
                        length = chunkLen,
                        payload = b,
                        payloadOffset = cursor
                    )
                    sendWindow.addAndGet(-chunkLen)
                    cursor += chunkLen
                    remaining -= chunkLen
                }
            }

            override fun flush() {
                synchronized(writeLock) {
                    output.flush()
                }
            }

            override fun close() {
                closeWrite()
            }
        }

        internal fun addSendWindow(delta: Int) {
            if (delta > 0) {
                sendWindow.addAndGet(delta)
            }
        }

        internal fun markRemoteEof() {
            remoteEof.set(true)
        }

        private fun awaitSendWindow(): Int {
            while (true) {
                val win = sendWindow.get()
                if (win > 0) return win
                if (closed.get() || sessionClosed.get()) {
                    throw IOException("Yamux stream $streamId closed while waiting for send window")
                }
                val extra = readUntilStreamData(streamId, returnOnWindowUpdate = true)
                if (extra != null && extra.isNotEmpty()) {
                    controlChunks.add(extra)
                } else if (extra == null && (remoteEof.get() || sessionClosed.get())) {
                    throw IOException("Yamux remote closed while waiting for send window")
                }
            }
        }

        private fun maybeReplenishWindow(consumedBytes: Int) {
            unackedReceivedBytes += consumedBytes
            if (unackedReceivedBytes >= WINDOW_REPLENISH_THRESHOLD && !remoteEof.get() && !sessionClosed.get()) {
                val delta = unackedReceivedBytes
                unackedReceivedBytes = 0
                try {
                    writeFrame(TYPE_WINDOW_UPDATE, 0, streamId, delta)
                } catch (_: IOException) {
                    // Best effort when peer is tearing down
                }
            }
        }

        /** Half-closes the outbound write direction of this Yamux stream with `FLAG_FIN`. */
        fun closeWrite() {
            if (localWriteClosed.compareAndSet(false, true) && !sessionClosed.get()) {
                try {
                    writeFrame(TYPE_DATA, FLAG_FIN, streamId, 0)
                } catch (_: IOException) {
                }
            }
        }

        /** Marks this Yamux stream closed and half-closes its outbound write direction with `FLAG_FIN`. */
        override fun close() {
            if (closed.compareAndSet(false, true)) {
                closeWrite()
            }
        }
    }

    private data class YamuxFrame(
        val type: Int,
        val flags: Int,
        val streamId: Int,
        val length: Int,
        val payload: ByteArray
    )

    private val input = DataInputStream(rawInput)
    private val output = rawOutput
    private val writeLock = Any()
    private val readLock = Any()
    private val sessionClosed = AtomicBoolean(false)

    @Volatile private var activeStream: YamuxStream? = null

    /**
     * Opens the client-initiated Yamux stream (`streamId = 1`) by sending `WINDOW_UPDATE(SYN)`.
     */
    @Throws(IOException::class)
    fun openClientStream(streamId: Int = 1): YamuxStream {
        require(streamId > 0 && (streamId and 1) == 1) { "Client Yamux stream ID must be positive odd: $streamId" }
        val stream = YamuxStream(streamId)
        activeStream = stream
        writeFrame(TYPE_WINDOW_UPDATE, FLAG_SYN, streamId, 0)
        return stream
    }

    /**
     * Waits for the remote client to open a Yamux stream (`FLAG_SYN`), replies with `FLAG_ACK`,
     * and returns the accepted [YamuxStream] (retaining any initial payload piggybacked on SYN).
     */
    @Throws(IOException::class)
    fun acceptServerStream(): YamuxStream {
        while (!sessionClosed.get()) {
            val frame = readFrame()
            when (frame.type) {
                TYPE_PING -> handlePing(frame)

                TYPE_GO_AWAY -> {
                    sessionClosed.set(true)
                    throw EOFException("Yamux session terminated by remote GO_AWAY (${frame.length})")
                }

                TYPE_DATA, TYPE_WINDOW_UPDATE -> {
                    if (frame.streamId != 0 && (frame.flags and FLAG_SYN) != 0) {
                        val stream = YamuxStream(
                            streamId = frame.streamId,
                            initialData = if (frame.type == TYPE_DATA && frame.payload.isNotEmpty()) frame.payload else null
                        )
                        if ((frame.flags and (FLAG_FIN or FLAG_RST)) != 0) {
                            stream.markRemoteEof()
                        }
                        activeStream = stream
                        writeFrame(TYPE_WINDOW_UPDATE, FLAG_ACK, frame.streamId, 0)
                        return stream
                    }
                }
            }
        }
        throw EOFException("Yamux session closed before stream accepted")
    }

    private fun readUntilStreamData(
        expectedStreamId: Int,
        returnOnWindowUpdate: Boolean = false
    ): ByteArray? {
        while (!sessionClosed.get()) {
            val frame = try {
                readFrame()
            } catch (_: EOFException) {
                activeStream?.markRemoteEof()
                sessionClosed.set(true)
                return null
            }
            when (frame.type) {
                TYPE_PING -> handlePing(frame)

                TYPE_GO_AWAY -> {
                    activeStream?.markRemoteEof()
                    sessionClosed.set(true)
                    return null
                }

                TYPE_WINDOW_UPDATE -> {
                    if (frame.streamId == expectedStreamId) {
                        activeStream?.addSendWindow(frame.length)
                        if ((frame.flags and (FLAG_FIN or FLAG_RST)) != 0) {
                            activeStream?.markRemoteEof()
                            return null
                        }
                        if (returnOnWindowUpdate) {
                            return ByteArray(0)
                        }
                    } else if ((frame.flags and FLAG_SYN) != 0 && frame.streamId != 0) {
                        // Single-stream session: refuse unexpected concurrent streams cleanly.
                        try {
                            writeFrame(TYPE_WINDOW_UPDATE, FLAG_RST, frame.streamId, 0)
                        } catch (_: IOException) {
                        }
                    }
                }

                TYPE_DATA -> {
                    if (frame.streamId == expectedStreamId) {
                        if ((frame.flags and (FLAG_FIN or FLAG_RST)) != 0) {
                            activeStream?.markRemoteEof()
                        }
                        if (frame.payload.isNotEmpty()) {
                            return frame.payload
                        }
                        if ((frame.flags and (FLAG_FIN or FLAG_RST)) != 0) {
                            return null
                        }
                    } else if ((frame.flags and FLAG_SYN) != 0 && frame.streamId != 0) {
                        try {
                            writeFrame(TYPE_WINDOW_UPDATE, FLAG_RST, frame.streamId, 0)
                        } catch (_: IOException) {
                        }
                    }
                }
            }
        }
        return null
    }

    private fun handlePing(frame: YamuxFrame) {
        if ((frame.flags and FLAG_SYN) != 0) {
            try {
                writeFrame(TYPE_PING, FLAG_ACK, 0, frame.length)
            } catch (_: IOException) {
            }
        }
    }

    /** Sends a session-level `PING(SYN)` frame carrying [opaqueValue]. */
    @Throws(IOException::class)
    fun sendPing(opaqueValue: Int = 1) {
        writeFrame(TYPE_PING, FLAG_SYN, 0, opaqueValue)
    }

    @Throws(IOException::class)
    private fun readFrame(): YamuxFrame = synchronized(readLock) {
        val ver = input.readUnsignedByte()
        if (ver != VERSION) {
            throw IOException("Unsupported Yamux version: $ver")
        }
        val type = input.readUnsignedByte()
        val flags = input.readUnsignedShort()
        val streamId = input.readInt()
        val length = input.readInt()
        val payload = if (type == TYPE_DATA && length > 0) {
            if (length > MAX_INBOUND_FRAME_BYTES) {
                throw IOException("Yamux DATA frame exceeds max size: $length")
            }
            val buf = ByteArray(length)
            input.readFully(buf)
            buf
        } else if (type == TYPE_DATA && length < 0) {
            throw IOException("Negative Yamux DATA frame length: $length")
        } else {
            ByteArray(0)
        }
        YamuxFrame(type = type, flags = flags, streamId = streamId, length = length, payload = payload)
    }

    @Throws(IOException::class)
    private fun writeFrame(
        type: Int,
        flags: Int,
        streamId: Int,
        length: Int,
        payload: ByteArray? = null,
        payloadOffset: Int = 0
    ) {
        val hasPayload = payload != null && length > 0
        val buf = ByteArray(12 + if (hasPayload) length else 0)
        buf[0] = VERSION.toByte()
        buf[1] = type.toByte()
        buf[2] = ((flags ushr 8) and 0xFF).toByte()
        buf[3] = (flags and 0xFF).toByte()
        buf[4] = ((streamId ushr 24) and 0xFF).toByte()
        buf[5] = ((streamId ushr 16) and 0xFF).toByte()
        buf[6] = ((streamId ushr 8) and 0xFF).toByte()
        buf[7] = (streamId and 0xFF).toByte()
        buf[8] = ((length ushr 24) and 0xFF).toByte()
        buf[9] = ((length ushr 16) and 0xFF).toByte()
        buf[10] = ((length ushr 8) and 0xFF).toByte()
        buf[11] = (length and 0xFF).toByte()
        if (payload != null && length > 0) {
            System.arraycopy(payload, payloadOffset, buf, 12, length)
        }
        synchronized(writeLock) {
            output.write(buf)
            output.flush()
        }
    }

    /** Marks the session closed and sends a normal `GO_AWAY` frame to the peer. */
    override fun close() {
        if (sessionClosed.compareAndSet(false, true)) {
            try {
                writeFrame(TYPE_GO_AWAY, 0, 0, GO_AWAY_NORMAL)
            } catch (_: IOException) {
            }
        }
    }
}
