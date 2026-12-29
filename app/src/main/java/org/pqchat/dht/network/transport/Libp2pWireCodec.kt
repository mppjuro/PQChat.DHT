package org.pqchat.dht.network.transport

import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

/**
 * Lightweight, zero-reflection wire codec implementing:
 * - libp2p `/multistream/1.0.0` protocol negotiation
 * - `/ipfs/kad/1.0.0` Kademlia DHT protobuf messages (`PUT_VALUE`, `GET_VALUE`, `FIND_NODE`, `PING`)
 * - `/libp2p/circuit/relay/0.2.0/hop` and `/libp2p/circuit/relay/0.2.0/stop` reservation & tunneling
 * - `/libp2p/autonat/1.0.0` reachability dial probes
 * - Authenticated 900-byte BEP-44 record envelope bound to `Target == SHA-1(pk [+ salt])` and Ed25519 signature
 *
 * Strictly enforces [MAX_MESSAGE_BYTES] and rigid 900-byte frame bounds on every decode path.
 */
object Libp2pWireCodec {
    /** Multistream-select 1.0 protocol identifier. */
    const val PROTOCOL_MULTISTREAM = "/multistream/1.0.0"

    /** libp2p Kademlia DHT RPC protocol identifier. */
    const val PROTOCOL_KAD = "/ipfs/kad/1.0.0"

    /** Circuit Relay v2 hop-side control protocol identifier. */
    const val PROTOCOL_RELAY_HOP = "/libp2p/circuit/relay/0.2.0/hop"

    /** Circuit Relay v2 stop-side incoming connection protocol identifier. */
    const val PROTOCOL_RELAY_STOP = "/libp2p/circuit/relay/0.2.0/stop"

    /** libp2p AutoNAT dial-back reachability protocol identifier. */
    const val PROTOCOL_AUTONAT = "/libp2p/autonat/1.0.0"

    /** PQChat direct-stream frame push protocol identifier. */
    const val PROTOCOL_DIRECT_STREAM = "/pqchat/direct/1.0.0"

    /** libp2p Noise secure channel protocol identifier. */
    const val PROTOCOL_NOISE = "/noise"

    /** libp2p Yamux stream multiplexer protocol identifier. */
    const val PROTOCOL_YAMUX = "/yamux/1.0.0"

    /** Multistream-select response token indicating an unsupported protocol. */
    const val MULTISTREAM_NA = "na"

    /** Maximum permitted length in bytes for any decoded libp2p wire message. */
    const val MAX_MESSAGE_BYTES = 65_536

    /** Maximum permitted encrypted payload size in bytes for an unchunked direct media stream frame. */
    const val MAX_DIRECT_MEDIA_BYTES = 262_144

    /** Maximum wire message size in bytes enclosing an unchunked direct media stream record. */
    const val MAX_DIRECT_MEDIA_MESSAGE_BYTES = MAX_DIRECT_MEDIA_BYTES + 4096

    /** Maximum number of 900-byte frames accepted in a single direct-stream batch. */
    const val MAX_DIRECT_STREAM_FRAMES = 256

    /** Key namespace prefix wrapping 20-byte SHA-1 BEP-44 targets inside Kademlia keys. */
    const val KEY_NAMESPACE_PREFIX = "/pqchat/bep44/"

    /** Maximum permitted BEP-44 salt length in bytes. */
    const val MAX_SALT_BYTES = 64

    // Magic "PQL1" identifying PQChat 900-byte signed BEP-44 record envelope inside libp2p KadRecord.value
    private val RECORD_MAGIC = byteArrayOf(0x50, 0x51, 0x4C, 0x31)

    // Magic "PQM1" identifying variable-size signed media envelope carried exclusively on /pqchat/direct/1.0.0
    private val MEDIA_RECORD_MAGIC = byteArrayOf(0x50, 0x51, 0x4D, 0x31)

    // Protobuf wire types
    private const val WIRE_VARINT = 0
    private const val WIRE_FIXED64 = 1
    private const val WIRE_BYTES = 2
    private const val WIRE_FIXED32 = 5

    // /ipfs/kad/1.0.0 Message.MessageType

    /** Kademlia RPC type for storing a signed mutable BEP-44 record. */
    const val KAD_PUT_VALUE = 0

    /** Kademlia RPC type for retrieving a signed mutable BEP-44 record. */
    const val KAD_GET_VALUE = 1

    /** Kademlia RPC type for querying closer peers near a target key. */
    const val KAD_FIND_NODE = 4

    /** Kademlia RPC type for peer liveness ping. */
    const val KAD_PING = 5

    // /libp2p/circuit/relay/0.2.0/hop HopMessage.Type & Status

    /** Circuit Relay v2 hop message requesting a relay reservation. */
    const val RELAY_HOP_RESERVE = 0

    /** Circuit Relay v2 hop message requesting a relayed connection to a peer. */
    const val RELAY_HOP_CONNECT = 1

    /** Circuit Relay v2 hop response carrying reservation or connection status. */
    const val RELAY_HOP_STATUS = 2

    /** Circuit Relay v2 stop message notifying a target peer of an incoming relayed stream. */
    const val RELAY_STOP_CONNECT = 0

    /** Circuit Relay v2 stop acknowledgment carrying connection acceptance status. */
    const val RELAY_STOP_STATUS = 1

    /** Circuit Relay v2 status code indicating success. */
    const val RELAY_STATUS_OK = 100

    /** Circuit Relay v2 status code indicating a rejected reservation request. */
    const val RELAY_STATUS_RESERVATION_REFUSED = 200

    /** Circuit Relay v2 status code indicating the target peer holds no active reservation. */
    const val RELAY_STATUS_NO_RESERVATION = 204

    /** Circuit Relay v2 status code indicating failure to connect to the target peer. */
    const val RELAY_STATUS_CONNECTION_FAILED = 400

    // /libp2p/autonat/1.0.0 Message.MessageType & ResponseStatus

    /** AutoNAT message requesting a dial-back reachability probe. */
    const val AUTONAT_DIAL = 0

    /** AutoNAT response reporting the dial-back outcome and observed remote address. */
    const val AUTONAT_DIAL_RESPONSE = 1

    /** AutoNAT response status indicating the peer is publicly reachable. */
    const val AUTONAT_OK = 0

    /** AutoNAT response status indicating the dial-back attempt failed. */
    const val AUTONAT_E_DIAL_ERROR = 100

    /** AutoNAT response status indicating an internal error on the responder. */
    const val AUTONAT_E_INTERNAL_ERROR = 300

    // /pqchat/direct/1.0.0 DirectStreamMessage.Type & Status

    /** Direct-stream message pushing an authenticated 900-byte frame. */
    const val DIRECT_STREAM_PUSH = 0

    /** Direct-stream acknowledgment reporting batch acceptance status and count. */
    const val DIRECT_STREAM_ACK = 1

    /** Direct-stream message pushing an unchunked signed encrypted media payload. */
    const val DIRECT_STREAM_MEDIA_PUSH = 2

    /** Direct-stream status code indicating all pushed frames were verified and accepted. */
    const val DIRECT_STATUS_OK = 100

    /** Direct-stream status code indicating malformed payload framing or dimensions. */
    const val DIRECT_STATUS_REJECTED_PAYLOAD = 400

    /** Direct-stream status code indicating failed Ed25519 signature or target verification. */
    const val DIRECT_STATUS_REJECTED_SIGNATURE = 401

    /** Direct-stream status code indicating the receiver is unavailable. */
    const val DIRECT_STATUS_UNAVAILABLE = 503

    /**
     * Verified components decoded from a `PQL1` signed BEP-44 record envelope.
     */
    data class DecodedSignedRecord(
        /** Rigid 900-byte BEP-44 payload value. */
        val v: ByteArray,
        /** Monotonic BEP-44 sequence number. */
        val seq: Long,
        /** 32-byte Ed25519 public key whose SHA-1 equals the DHT target. */
        val pk: ByteArray,
        /** 64-byte Ed25519 signature over the BEP-44 signing payload. */
        val sig: ByteArray,
        /** Optional BEP-44 salt bytes, or null when unsalted. */
        val salt: ByteArray?
    )

    /**
     * Wire representation of a closer peer returned in Kademlia RPC responses.
     */
    data class KadPeerInfo(
        /** 20-byte Kademlia peer identifier. */
        val peerId: ByteArray,
        /** Direct TCP hostname or IP address. */
        val host: String,
        /** Direct TCP port. */
        val port: Int,
        /** Optional Circuit Relay v2 hop hostname. */
        val relayHost: String? = null,
        /** Optional Circuit Relay v2 hop port. */
        val relayPort: Int? = null
    )

    /**
     * Wire representation of a Kademlia DHT key-value record.
     */
    data class KadRecord(
        /** Namespaced Kademlia record key. */
        val key: ByteArray,
        /** Encoded `PQL1` signed record envelope bytes. */
        val value: ByteArray,
        /** Optional RFC3339 timestamp string indicating when the record was received. */
        val timeReceived: String = ""
    )

    /**
     * Protobuf-encoded `/ipfs/kad/1.0.0` RPC message.
     */
    data class KadRpcMessage(
        /** Kademlia message type constant (such as [KAD_PUT_VALUE] or [KAD_GET_VALUE]). */
        val type: Int,
        /** Target Kademlia key bytes. */
        val key: ByteArray = ByteArray(0),
        /** Optional record payload carried by `PUT_VALUE` requests or `GET_VALUE` responses. */
        val record: KadRecord? = null,
        /** Closer peers suggested for iterative Kademlia lookup. */
        val closerPeers: List<KadPeerInfo> = emptyList()
    )

    /**
     * Protobuf-encoded `/libp2p/circuit/relay/0.2.0/hop` message.
     */
    data class RelayHopMessage(
        /** Hop message type ([RELAY_HOP_RESERVE], [RELAY_HOP_CONNECT], or [RELAY_HOP_STATUS]). */
        val type: Int,
        /** 20-byte peer identifier associated with the reservation or dial target. */
        val peerId: ByteArray = ByteArray(0),
        /** Advertised stop-side hostname for incoming relay connections. */
        val stopHost: String = "",
        /** Advertised stop-side TCP port for incoming relay connections. */
        val stopPort: Int = 0,
        /** Relay status code (such as [RELAY_STATUS_OK]). */
        val status: Int = RELAY_STATUS_OK
    )

    /**
     * Protobuf-encoded `/libp2p/circuit/relay/0.2.0/stop` message.
     */
    data class RelayStopMessage(
        /** Stop message type ([RELAY_STOP_CONNECT] or [RELAY_STOP_STATUS]). */
        val type: Int,
        /** 20-byte peer identifier of the connecting or accepting peer. */
        val peerId: ByteArray = ByteArray(0),
        /** Relay status code (such as [RELAY_STATUS_OK]). */
        val status: Int = RELAY_STATUS_OK
    )

    /**
     * Protobuf-encoded `/libp2p/autonat/1.0.0` message.
     */
    data class AutoNatMessage(
        /** AutoNAT message type ([AUTONAT_DIAL] or [AUTONAT_DIAL_RESPONSE]). */
        val type: Int,
        /** Advertised hostname to probe during a dial-back request. */
        val dialHost: String = "",
        /** Advertised TCP port to probe during a dial-back request. */
        val dialPort: Int = 0,
        /** AutoNAT response status code (such as [AUTONAT_OK]). */
        val status: Int = AUTONAT_OK,
        /** Remote socket address string observed by the responder. */
        val observedAddr: String = ""
    )

    /**
     * Protobuf-encoded `/pqchat/direct/1.0.0` direct-stream frame push or acknowledgment.
     */
    data class DirectStreamMessage(
        /** Direct-stream message type ([DIRECT_STREAM_PUSH] or [DIRECT_STREAM_ACK]). */
        val type: Int,
        /** Wire code identifying the logical [TransportPacketType]. */
        val packetTypeCode: Int = TransportPacketType.SMALL_TEXT.wireCode,
        /** Total number of frames in the direct-stream batch. */
        val totalFrames: Int = 1,
        /** Zero-based index of this frame within the batch. */
        val frameIndex: Int = 0,
        /** 20-byte BEP-44 SHA-1 target of the pushed frame. */
        val target: ByteArray = ByteArray(0),
        /** Encoded `PQL1` signed record envelope for this frame. */
        val recordValue: ByteArray = ByteArray(0),
        /** Direct-stream status code returned in [DIRECT_STREAM_ACK]. */
        val status: Int = DIRECT_STATUS_OK,
        /** Number of frames accepted by the receiver in the current batch. */
        val acceptedCount: Int = 0
    )

    // ==================== Bound-Safe Varint & Frame I/O ====================

    /** Encodes a non-negative integer as an unsigned LEB128 varint onto [out]. */
    fun writeVarint(out: OutputStream, value: Int) {
        require(value >= 0) { "Unsigned varint cannot be negative: $value" }
        var v = value
        while ((v and 0x7F.inv()) != 0) {
            out.write((v and 0x7F) or 0x80)
            v = v ushr 7
        }
        out.write(v and 0x7F)
    }

    /** Reads an unsigned LEB128 32-bit varint from [input], rejecting overflow or EOF. */
    fun readVarint(input: InputStream): Int {
        var result = 0
        var shift = 0
        for (i in 0 until 5) {
            val b = input.read()
            if (b < 0) throw EOFException("Unexpected EOF reading varint")
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) {
                if (result < 0) throw IOException("Varint overflow")
                return result
            }
            shift += 7
        }
        throw IOException("Malformed varint (>5 bytes)")
    }

    /** Writes a varint length prefix followed by [payload] as a single atomic write and flushes [out], enforcing [maxLen]. */
    fun writeLengthPrefixedBytes(out: OutputStream, payload: ByteArray, maxLen: Int = MAX_MESSAGE_BYTES) {
        if (payload.size > maxLen) {
            throw IOException("libp2p frame exceeds MAX_MESSAGE_BYTES: ${payload.size}")
        }
        val frame = ByteArrayOutputStream(payload.size + 5).also {
            writeVarint(it, payload.size)
            it.write(payload)
        }.toByteArray()
        out.write(frame)
        out.flush()
    }

    /** Reads a varint-prefixed frame from [input], enforcing [maxLen]. */
    fun readLengthPrefixedBytes(input: InputStream, maxLen: Int = MAX_MESSAGE_BYTES): ByteArray {
        val len = readVarint(input)
        if (len < 0 || len > maxLen) {
            throw IOException("Invalid libp2p frame length: $len (max=$maxLen)")
        }
        val buf = ByteArray(len)
        var offset = 0
        while (offset < len) {
            val read = input.read(buf, offset, len - offset)
            if (read < 0) throw EOFException("Unexpected EOF reading $len-byte libp2p frame")
            offset += read
        }
        return buf
    }

    private fun readMultistreamLine(input: InputStream): String {
        val raw = readLengthPrefixedBytes(input, maxLen = 512)
        return String(raw, StandardCharsets.UTF_8).trimEnd('\n', '\r')
    }

    private fun writeMultistreamLine(out: OutputStream, line: String) {
        val payload = (line + "\n").toByteArray(StandardCharsets.UTF_8)
        writeLengthPrefixedBytes(out, payload)
    }

    /**
     * Initiator-side `/multistream/1.0.0` negotiation for a target protocol stream.
     */
    fun negotiateClient(input: InputStream, output: OutputStream, protocolId: String): Boolean {
        writeMultistreamLine(output, PROTOCOL_MULTISTREAM)
        val serverHeader = readMultistreamLine(input)
        if (serverHeader != PROTOCOL_MULTISTREAM) {
            return false
        }
        writeMultistreamLine(output, protocolId)
        val ack = readMultistreamLine(input)
        return ack == protocolId
    }

    /**
     * Responder-side `/multistream/1.0.0` negotiation returning the selected protocol ID or null.
     */
    fun negotiateServer(
        input: InputStream,
        output: OutputStream,
        supportedProtocols: Set<String>
    ): String? {
        val clientHeader = readMultistreamLine(input)
        if (clientHeader != PROTOCOL_MULTISTREAM) {
            return null
        }
        writeMultistreamLine(output, PROTOCOL_MULTISTREAM)
        for (attempt in 0 until 8) {
            val requested = try {
                readMultistreamLine(input)
            } catch (_: EOFException) {
                return null
            }
            if (requested in supportedProtocols) {
                writeMultistreamLine(output, requested)
                return requested
            }
            writeMultistreamLine(output, MULTISTREAM_NA)
        }
        return null
    }

    // ==================== 900B Authenticated Record Envelope ====================

    /** Builds the namespaced Kademlia record key (`/pqchat/bep44/<hex>`) for a 20-byte [target]. */
    fun buildKadKey(target: ByteArray): ByteArray {
        require(target.size == 20) { "Target must be 20-byte SHA-1 hash" }
        return (KEY_NAMESPACE_PREFIX + CryptoUtils.toHex(target)).toByteArray(StandardCharsets.UTF_8)
    }

    /** Extracts the 20-byte SHA-1 target from a `/pqchat/bep44/<hex>` Kademlia key, or returns null if invalid. */
    fun extractTargetFromKadKey(key: ByteArray): ByteArray? {
        val str = String(key, StandardCharsets.UTF_8)
        if (!str.startsWith(KEY_NAMESPACE_PREFIX)) return null
        val hex = str.removePrefix(KEY_NAMESPACE_PREFIX)
        if (hex.length != 40) return null
        return try {
            val bytes = CryptoUtils.fromHex(hex)
            if (bytes.size == 20) bytes else null
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Compare peer distance to the binary target of one signed record. Attachment
     * shards have separate targets and are looked up independently by both transports.
     */
    internal fun compareKadDistance(target: ByteArray, leftPeer: ByteArray, rightPeer: ByteArray): Int {
        require(target.size == 20 && leftPeer.size >= 20 && rightPeer.size >= 20)
        for (index in target.indices) {
            val left = (leftPeer[index].toInt() xor target[index].toInt()) and 0xFF
            val right = (rightPeer[index].toInt() xor target[index].toInt()) and 0xFF
            if (left != right) return left.compareTo(right)
        }
        return 0
    }

    /**
     * Encapsulates a rigid 900-byte BEP-44 payload alongside its sequence number, Ed25519
     * public key, and signature so every libp2p peer can verify record authenticity independently.
     */
    fun encodeSignedRecordValue(
        v: ByteArray,
        seq: Long,
        pk: ByteArray,
        sig: ByteArray,
        salt: ByteArray? = null
    ): ByteArray {
        require(v.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
            "Record payload must be exactly ${BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES} bytes (got ${v.size})"
        }
        require(pk.size == Ed25519Engine.PUBLIC_KEY_SIZE) { "Invalid Ed25519 pk size: ${pk.size}" }
        require(sig.size == Ed25519Engine.SIGNATURE_SIZE) { "Invalid Ed25519 sig size: ${sig.size}" }
        val saltLen = salt?.size ?: 0
        require(saltLen <= MAX_SALT_BYTES) { "Salt exceeds $MAX_SALT_BYTES bytes: $saltLen" }

        val totalLen = 4 + 8 + 32 + 64 + 2 + saltLen + 2 + v.size
        val bb = ByteBuffer.allocate(totalLen)
        bb.put(RECORD_MAGIC)
        bb.putLong(seq)
        bb.put(pk)
        bb.put(sig)
        bb.putShort(saltLen.toShort())
        if (salt != null && saltLen > 0) {
            bb.put(salt)
        }
        bb.putShort(v.size.toShort())
        bb.put(v)
        return bb.array()
    }

    /**
     * Decodes a libp2p BEP-44 record envelope and strictly verifies:
     * 1. Rigid 900-byte frame size
     * 2. `Target == SHA-1(pk [+ salt])`
     * 3. Authentic Ed25519 signature over `Bencode.encodeBep44SignData(v, seq, salt)`
     */
    fun decodeAndVerifySignedRecordValue(expectedTarget: ByteArray, raw: ByteArray): DecodedSignedRecord? {
        if (expectedTarget.size != 20) return null
        val minLen = 4 + 8 + 32 + 64 + 2 + 2 + BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
        if (raw.size < minLen || raw.size > minLen + MAX_SALT_BYTES) return null

        val bb = ByteBuffer.wrap(raw)
        val magic = ByteArray(4)
        bb.get(magic)
        if (!magic.contentEquals(RECORD_MAGIC)) return null

        val seq = bb.long
        if (seq < 0L) return null
        val pk = ByteArray(Ed25519Engine.PUBLIC_KEY_SIZE)
        bb.get(pk)
        val sig = ByteArray(Ed25519Engine.SIGNATURE_SIZE)
        bb.get(sig)

        val saltLen = bb.short.toInt() and 0xFFFF
        if (saltLen > MAX_SALT_BYTES || bb.remaining() < saltLen + 2) return null
        val salt = if (saltLen > 0) ByteArray(saltLen).also { bb.get(it) } else null

        val vLen = bb.short.toInt() and 0xFFFF
        if (vLen != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES || bb.remaining() != vLen) return null
        val v = ByteArray(vLen)
        bb.get(v)

        val computedTarget = Ed25519Engine.computeTarget(pk, salt)
        if (!computedTarget.contentEquals(expectedTarget)) return null

        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        if (!Ed25519Engine.verify(pk, signData, sig)) return null

        return DecodedSignedRecord(v = v, seq = seq, pk = pk, sig = sig, salt = salt)
    }

    /**
     * Encapsulates a variable-size unchunked encrypted media payload (up to [MAX_DIRECT_MEDIA_BYTES])
     * alongside its sequence number, Ed25519 public key, and signature for direct `/pqchat/direct/1.0.0`
     * delivery without passing through Kademlia DHT storage.
     */
    fun encodeSignedMediaRecordValue(
        v: ByteArray,
        seq: Long,
        pk: ByteArray,
        sig: ByteArray,
        salt: ByteArray? = null
    ): ByteArray {
        require(v.size in 1..MAX_DIRECT_MEDIA_BYTES) {
            "Media payload must be between 1 and $MAX_DIRECT_MEDIA_BYTES bytes (got ${v.size})"
        }
        require(pk.size == Ed25519Engine.PUBLIC_KEY_SIZE) { "Invalid Ed25519 pk size: ${pk.size}" }
        require(sig.size == Ed25519Engine.SIGNATURE_SIZE) { "Invalid Ed25519 sig size: ${sig.size}" }
        val saltLen = salt?.size ?: 0
        require(saltLen <= MAX_SALT_BYTES) { "Salt exceeds $MAX_SALT_BYTES bytes: $saltLen" }

        val totalLen = 4 + 8 + 32 + 64 + 2 + saltLen + 4 + v.size
        val bb = ByteBuffer.allocate(totalLen)
        bb.put(MEDIA_RECORD_MAGIC)
        bb.putLong(seq)
        bb.put(pk)
        bb.put(sig)
        bb.putShort(saltLen.toShort())
        if (salt != null && saltLen > 0) {
            bb.put(salt)
        }
        bb.putInt(v.size)
        bb.put(v)
        return bb.array()
    }

    /**
     * Decodes a `PQM1` signed media record envelope carried on `/pqchat/direct/1.0.0` and verifies
     * its length bounds, `Target == SHA-1(pk [+ salt])`, and Ed25519 signature over `(salt, seq, v)`.
     */
    fun decodeAndVerifySignedMediaRecordValue(expectedTarget: ByteArray, raw: ByteArray): DecodedSignedRecord? {
        if (expectedTarget.size != 20) return null
        val headerMinLen = 4 + 8 + 32 + 64 + 2 + 4
        if (raw.size < headerMinLen + 1 || raw.size > headerMinLen + MAX_SALT_BYTES + MAX_DIRECT_MEDIA_BYTES) {
            return null
        }

        val bb = ByteBuffer.wrap(raw)
        val magic = ByteArray(4)
        bb.get(magic)
        if (!magic.contentEquals(MEDIA_RECORD_MAGIC)) return null

        val seq = bb.long
        if (seq < 0L) return null
        val pk = ByteArray(Ed25519Engine.PUBLIC_KEY_SIZE)
        bb.get(pk)
        val sig = ByteArray(Ed25519Engine.SIGNATURE_SIZE)
        bb.get(sig)

        val saltLen = bb.short.toInt() and 0xFFFF
        if (saltLen > MAX_SALT_BYTES || bb.remaining() < saltLen + 4) return null
        val salt = if (saltLen > 0) ByteArray(saltLen).also { bb.get(it) } else null

        val vLen = bb.int
        if (vLen !in 1..MAX_DIRECT_MEDIA_BYTES || bb.remaining() != vLen) return null
        val v = ByteArray(vLen)
        bb.get(v)

        val computedTarget = Ed25519Engine.computeTarget(pk, salt)
        if (!computedTarget.contentEquals(expectedTarget)) return null

        val signData = Bencode.encodeBep44SignData(v, seq, salt)
        if (!Ed25519Engine.verify(pk, signData, sig)) return null

        return DecodedSignedRecord(v = v, seq = seq, pk = pk, sig = sig, salt = salt)
    }

    // ==================== Minimal Protobuf Encode / Decode Helpers ====================

    private fun writeTag(out: ByteArrayOutputStream, fieldNumber: Int, wireType: Int) {
        writeVarint(out, (fieldNumber shl 3) or wireType)
    }

    private fun writeBytesField(out: ByteArrayOutputStream, fieldNumber: Int, data: ByteArray) {
        if (data.isEmpty()) return
        writeTag(out, fieldNumber, WIRE_BYTES)
        writeVarint(out, data.size)
        out.write(data)
    }

    private fun writeStringField(out: ByteArrayOutputStream, fieldNumber: Int, value: String) {
        if (value.isEmpty()) return
        writeBytesField(out, fieldNumber, value.toByteArray(StandardCharsets.UTF_8))
    }

    private fun writeVarintField(out: ByteArrayOutputStream, fieldNumber: Int, value: Int, writeZero: Boolean = false) {
        if (value == 0 && !writeZero) return
        writeTag(out, fieldNumber, WIRE_VARINT)
        writeVarint(out, value)
    }

    private class ProtoReader(private val buf: ByteArray) {
        private var pos = 0

        fun hasNext(): Boolean = pos < buf.size

        fun readVarint32(): Int {
            var res = 0
            var shift = 0
            for (i in 0 until 5) {
                if (pos >= buf.size) throw IOException("Truncated protobuf varint")
                val b = buf[pos++].toInt() and 0xFF
                res = res or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) {
                    if (res < 0) throw IOException("Negative protobuf varint")
                    return res
                }
                shift += 7
            }
            throw IOException("Malformed protobuf varint (>5 bytes)")
        }

        fun readVarint64(): Long {
            var res = 0L
            var shift = 0
            for (i in 0 until 10) {
                if (pos >= buf.size) throw IOException("Truncated protobuf varint64")
                val b = buf[pos++].toInt() and 0xFF
                res = res or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return res
                shift += 7
            }
            throw IOException("Malformed protobuf varint64")
        }

        fun readBytes(): ByteArray {
            val len = readVarint32()
            if (len < 0 || pos + len > buf.size) {
                throw IOException("Truncated protobuf bytes field: len=$len, remaining=${buf.size - pos}")
            }
            val out = ByteArray(len)
            System.arraycopy(buf, pos, out, 0, len)
            pos += len
            return out
        }

        fun skipField(wireType: Int) {
            when (wireType) {
                WIRE_VARINT -> readVarint64()

                WIRE_FIXED64 -> {
                    if (pos + 8 > buf.size) throw IOException("Truncated fixed64 field")
                    pos += 8
                }

                WIRE_BYTES -> {
                    val len = readVarint32()
                    if (len < 0 || pos + len > buf.size) throw IOException("Truncated delimited field")
                    pos += len
                }

                WIRE_FIXED32 -> {
                    if (pos + 4 > buf.size) throw IOException("Truncated fixed32 field")
                    pos += 4
                }

                else -> throw IOException("Unsupported protobuf wire type: $wireType")
            }
        }
    }

    // ==================== /ipfs/kad/1.0.0 Message Codec ====================

    /** Encodes a [KadRpcMessage] into its protobuf wire bytes. */
    fun encodeKadRpc(msg: KadRpcMessage): ByteArray {
        val out = ByteArrayOutputStream()
        writeVarintField(out, 1, msg.type, writeZero = true)
        writeBytesField(out, 2, msg.key)
        msg.record?.let { rec ->
            val recOut = ByteArrayOutputStream()
            writeBytesField(recOut, 1, rec.key)
            writeBytesField(recOut, 2, rec.value)
            writeStringField(recOut, 5, rec.timeReceived)
            writeBytesField(out, 3, recOut.toByteArray())
        }
        for (peer in msg.closerPeers) {
            writeBytesField(out, 8, encodeKadPeerInfo(peer))
        }
        return out.toByteArray()
    }

    private fun encodeKadPeerInfo(peer: KadPeerInfo): ByteArray {
        val out = ByteArrayOutputStream()
        writeBytesField(out, 1, peer.peerId)
        val endpoint = if (peer.relayHost != null && peer.relayPort != null) {
            "${peer.host}:${peer.port}|relay=${peer.relayHost}:${peer.relayPort}"
        } else {
            "${peer.host}:${peer.port}"
        }
        writeStringField(out, 2, endpoint)
        return out.toByteArray()
    }

    /** Decodes a protobuf-encoded `/ipfs/kad/1.0.0` [KadRpcMessage] from [data]. */
    fun decodeKadRpc(data: ByteArray): KadRpcMessage {
        if (data.size > MAX_MESSAGE_BYTES) throw IOException("KadRpc exceeds MAX_MESSAGE_BYTES")
        val reader = ProtoReader(data)
        var type = 0
        var key = ByteArray(0)
        var record: KadRecord? = null
        val closerPeers = mutableListOf<KadPeerInfo>()

        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid wire type for Kad type")
                    type = reader.readVarint32()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid wire type for Kad key")
                    key = reader.readBytes()
                }

                3 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid wire type for Kad record")
                    record = decodeKadRecord(reader.readBytes())
                }

                8 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid wire type for closerPeer")
                    decodeKadPeerInfo(reader.readBytes())?.let { closerPeers.add(it) }
                }

                else -> reader.skipField(wireType)
            }
        }
        return KadRpcMessage(type = type, key = key, record = record, closerPeers = closerPeers)
    }

    private fun decodeKadRecord(data: ByteArray): KadRecord {
        val reader = ProtoReader(data)
        var key = ByteArray(0)
        var value = ByteArray(0)
        var timeReceived = ""
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid record key wire type")
                    key = reader.readBytes()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid record value wire type")
                    value = reader.readBytes()
                }

                5 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid timeReceived wire type")
                    timeReceived = String(reader.readBytes(), StandardCharsets.UTF_8)
                }

                else -> reader.skipField(wireType)
            }
        }
        return KadRecord(key = key, value = value, timeReceived = timeReceived)
    }

    private fun decodeKadPeerInfo(data: ByteArray): KadPeerInfo? {
        val reader = ProtoReader(data)
        var peerId = ByteArray(0)
        var endpoint = ""
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid peer id wire type")
                    peerId = reader.readBytes()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid peer endpoint wire type")
                    endpoint = String(reader.readBytes(), StandardCharsets.UTF_8)
                }

                else -> reader.skipField(wireType)
            }
        }
        if (peerId.size != 20 || endpoint.isBlank()) return null
        val mainAndRelay = endpoint.split("|relay=", limit = 2)
        val (host, port) = parseHostPort(mainAndRelay[0]) ?: return null
        val relayPair = mainAndRelay.getOrNull(1)?.let { parseHostPort(it) }
        return KadPeerInfo(
            peerId = peerId,
            host = host,
            port = port,
            relayHost = relayPair?.first,
            relayPort = relayPair?.second
        )
    }

    private fun parseHostPort(raw: String): Pair<String, Int>? {
        val idx = raw.lastIndexOf(':')
        if (idx <= 0 || idx >= raw.length - 1) return null
        val host = raw.substring(0, idx)
        val port = raw.substring(idx + 1).toIntOrNull() ?: return null
        if (port < 0 || port > 65535) return null
        return host to port
    }

    // ==================== /libp2p/circuit/relay/0.2.0/* Codec ====================

    /** Encodes a [RelayHopMessage] into its protobuf wire bytes. */
    fun encodeRelayHopMessage(msg: RelayHopMessage): ByteArray {
        val out = ByteArrayOutputStream()
        writeVarintField(out, 1, msg.type, writeZero = true)
        writeBytesField(out, 2, msg.peerId)
        if (msg.stopHost.isNotEmpty() || msg.stopPort > 0) {
            writeStringField(out, 3, "${msg.stopHost}:${msg.stopPort}")
        }
        writeVarintField(out, 4, msg.status, writeZero = true)
        return out.toByteArray()
    }

    /** Decodes a protobuf-encoded `/libp2p/circuit/relay/0.2.0/hop` [RelayHopMessage] from [data]. */
    fun decodeRelayHopMessage(data: ByteArray): RelayHopMessage {
        if (data.size > MAX_MESSAGE_BYTES) throw IOException("RelayHopMessage exceeds MAX_MESSAGE_BYTES")
        val reader = ProtoReader(data)
        var type = 0
        var peerId = ByteArray(0)
        var stopHost = ""
        var stopPort = 0
        var status = RELAY_STATUS_OK
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid RelayHop type wire type")
                    type = reader.readVarint32()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid RelayHop peerId wire type")
                    peerId = reader.readBytes()
                }

                3 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid RelayHop addr wire type")
                    val parsed = parseHostPort(String(reader.readBytes(), StandardCharsets.UTF_8))
                    if (parsed != null) {
                        stopHost = parsed.first
                        stopPort = parsed.second
                    }
                }

                4 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid RelayHop status wire type")
                    status = reader.readVarint32()
                }

                else -> reader.skipField(wireType)
            }
        }
        return RelayHopMessage(type, peerId, stopHost, stopPort, status)
    }

    /** Encodes a [RelayStopMessage] into its protobuf wire bytes. */
    fun encodeRelayStopMessage(msg: RelayStopMessage): ByteArray {
        val out = ByteArrayOutputStream()
        writeVarintField(out, 1, msg.type, writeZero = true)
        writeBytesField(out, 2, msg.peerId)
        writeVarintField(out, 3, msg.status, writeZero = true)
        return out.toByteArray()
    }

    /** Decodes a protobuf-encoded `/libp2p/circuit/relay/0.2.0/stop` [RelayStopMessage] from [data]. */
    fun decodeRelayStopMessage(data: ByteArray): RelayStopMessage {
        if (data.size > MAX_MESSAGE_BYTES) throw IOException("RelayStopMessage exceeds MAX_MESSAGE_BYTES")
        val reader = ProtoReader(data)
        var type = 0
        var peerId = ByteArray(0)
        var status = RELAY_STATUS_OK
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid RelayStop type wire type")
                    type = reader.readVarint32()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid RelayStop peerId wire type")
                    peerId = reader.readBytes()
                }

                3 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid RelayStop status wire type")
                    status = reader.readVarint32()
                }

                else -> reader.skipField(wireType)
            }
        }
        return RelayStopMessage(type, peerId, status)
    }

    // ==================== /libp2p/autonat/1.0.0 Codec ====================

    /** Encodes an [AutoNatMessage] into its protobuf wire bytes. */
    fun encodeAutoNatMessage(msg: AutoNatMessage): ByteArray {
        val out = ByteArrayOutputStream()
        writeVarintField(out, 1, msg.type, writeZero = true)
        if (msg.dialHost.isNotEmpty() || msg.dialPort > 0) {
            writeStringField(out, 2, "${msg.dialHost}:${msg.dialPort}")
        }
        writeVarintField(out, 3, msg.status, writeZero = true)
        writeStringField(out, 4, msg.observedAddr)
        return out.toByteArray()
    }

    /** Decodes a protobuf-encoded `/libp2p/autonat/1.0.0` [AutoNatMessage] from [data]. */
    fun decodeAutoNatMessage(data: ByteArray): AutoNatMessage {
        if (data.size > MAX_MESSAGE_BYTES) throw IOException("AutoNatMessage exceeds MAX_MESSAGE_BYTES")
        val reader = ProtoReader(data)
        var type = 0
        var dialHost = ""
        var dialPort = 0
        var status = AUTONAT_OK
        var observedAddr = ""
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid AutoNat type wire type")
                    type = reader.readVarint32()
                }

                2 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid AutoNat dialAddr wire type")
                    val parsed = parseHostPort(String(reader.readBytes(), StandardCharsets.UTF_8))
                    if (parsed != null) {
                        dialHost = parsed.first
                        dialPort = parsed.second
                    }
                }

                3 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid AutoNat status wire type")
                    status = reader.readVarint32()
                }

                4 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid AutoNat observedAddr wire type")
                    observedAddr = String(reader.readBytes(), StandardCharsets.UTF_8)
                }

                else -> reader.skipField(wireType)
            }
        }
        return AutoNatMessage(type, dialHost, dialPort, status, observedAddr)
    }

    // ==================== /pqchat/direct/1.0.0 Direct Stream Codec ====================

    /** Encodes a [DirectStreamMessage] into its protobuf wire bytes. */
    fun encodeDirectStreamMessage(msg: DirectStreamMessage): ByteArray {
        val out = ByteArrayOutputStream()
        writeVarintField(out, 1, msg.type, writeZero = true)
        writeVarintField(out, 2, msg.packetTypeCode, writeZero = true)
        writeVarintField(out, 3, msg.totalFrames, writeZero = true)
        writeVarintField(out, 4, msg.frameIndex, writeZero = true)
        writeBytesField(out, 5, msg.target)
        writeBytesField(out, 6, msg.recordValue)
        writeVarintField(out, 7, msg.status, writeZero = true)
        writeVarintField(out, 8, msg.acceptedCount, writeZero = true)
        return out.toByteArray()
    }

    /** Decodes a protobuf-encoded `/pqchat/direct/1.0.0` [DirectStreamMessage] from [data], enforcing [maxBytes]. */
    fun decodeDirectStreamMessage(data: ByteArray, maxBytes: Int = MAX_MESSAGE_BYTES): DirectStreamMessage {
        if (data.size > maxBytes) throw IOException("DirectStreamMessage exceeds maxBytes: ${data.size} > $maxBytes")
        val reader = ProtoReader(data)
        var type = 0
        var packetTypeCode = TransportPacketType.SMALL_TEXT.wireCode
        var totalFrames = 1
        var frameIndex = 0
        var target = ByteArray(0)
        var recordValue = ByteArray(0)
        var status = DIRECT_STATUS_OK
        var acceptedCount = 0
        while (reader.hasNext()) {
            val tag = reader.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNum) {
                1 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream type wire type")
                    type = reader.readVarint32()
                }

                2 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream packetTypeCode wire type")
                    packetTypeCode = reader.readVarint32()
                }

                3 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream totalFrames wire type")
                    totalFrames = reader.readVarint32()
                }

                4 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream frameIndex wire type")
                    frameIndex = reader.readVarint32()
                }

                5 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid DirectStream target wire type")
                    target = reader.readBytes()
                }

                6 -> {
                    if (wireType != WIRE_BYTES) throw IOException("Invalid DirectStream recordValue wire type")
                    recordValue = reader.readBytes()
                }

                7 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream status wire type")
                    status = reader.readVarint32()
                }

                8 -> {
                    if (wireType != WIRE_VARINT) throw IOException("Invalid DirectStream acceptedCount wire type")
                    acceptedCount = reader.readVarint32()
                }

                else -> reader.skipField(wireType)
            }
        }
        return DirectStreamMessage(
            type = type,
            packetTypeCode = packetTypeCode,
            totalFrames = totalFrames,
            frameIndex = frameIndex,
            target = target,
            recordValue = recordValue,
            status = status,
            acceptedCount = acceptedCount
        )
    }
}
