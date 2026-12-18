package org.pqchat.dht.dht.krpc

import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.dht.bencode.Bencode
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets

/**
 * BitTorrent Mainline DHT KRPC protocol message (BEP-5 / BEP-43 / BEP-44).
 *
 * Represents inbound and outbound KRPC queries (`"q"`), responses (`"r"`),
 * and errors (`"e"`), along with canonical Bencode serialization and parsing.
 */
sealed class KrpcMessage {
    /** Opaque transaction identifier correlating KRPC responses and errors to requests. */
    abstract val transactionId: ByteArray

    /**
     * Outbound or inbound KRPC query (`y = "q"`).
     *
     * @property transactionId Opaque transaction identifier bytes.
     * @property method KRPC query method name (such as `"ping"`, `"find_node"`, `"get"`, `"put"`).
     * @property arguments Dictionary of query arguments keyed by parameter name.
     * @property readOnly Whether the BEP-43 read-only leaf flag (`ro = 1`) is included.
     */
    data class Query(
        /** Opaque transaction identifier bytes. */
        override val transactionId: ByteArray,
        /** KRPC query method name (such as `"ping"`, `"find_node"`, `"get"`, `"put"`). */
        val method: String,
        /** Dictionary of query arguments keyed by parameter name. */
        val arguments: Map<String, Any>,
        /** Whether the BEP-43 read-only leaf flag (`ro = 1`) is included. */
        val readOnly: Boolean = true
    ) : KrpcMessage() {
        /**
         * Encodes this KRPC query into canonical Bencode wire bytes.
         */
        fun toBencoded(): ByteArray {
            val map = LinkedHashMap<String, Any>()
            map["t"] = transactionId
            map["y"] = "q"
            map["q"] = method
            map["a"] = arguments
            if (readOnly) {
                map["ro"] = 1L
            }
            return Bencode.encode(map)
        }
    }

    /**
     * KRPC success response (`y = "r"`).
     *
     * @property transactionId Opaque transaction identifier echoed from the corresponding query.
     * @property responseData Dictionary of response payload fields under `"r"`.
     */
    data class Response(
        /** Opaque transaction identifier echoed from the corresponding query. */
        override val transactionId: ByteArray,
        /** Dictionary of response payload fields under `"r"`. */
        val responseData: Map<String, Any>
    ) : KrpcMessage() {
        /**
         * Encodes this KRPC response into canonical Bencode wire bytes.
         */
        fun toBencoded(): ByteArray {
            val map = LinkedHashMap<String, Any>()
            map["t"] = transactionId
            map["y"] = "r"
            map["r"] = responseData
            return Bencode.encode(map)
        }
    }

    /**
     * KRPC error message (`y = "e"`).
     *
     * @property transactionId Opaque transaction identifier echoed from the corresponding query.
     * @property code Numeric KRPC error code (for example `201` Generic, `203` Protocol).
     * @property message Human-readable error description returned by the remote node.
     */
    data class Error(
        /** Opaque transaction identifier echoed from the corresponding query. */
        override val transactionId: ByteArray,
        /** Numeric KRPC error code (for example `201` Generic, `203` Protocol). */
        val code: Int,
        /** Human-readable error description returned by the remote node. */
        val message: String
    ) : KrpcMessage() {
        /**
         * Encodes this KRPC error into canonical Bencode wire bytes.
         */
        fun toBencoded(): ByteArray {
            val map = LinkedHashMap<String, Any>()
            map["t"] = transactionId
            map["y"] = "e"
            map["e"] = listOf(code.toLong(), message.toByteArray(StandardCharsets.UTF_8))
            return Bencode.encode(map)
        }
    }

    /**
     * Parser and factory helpers for constructing standard BEP-5 and BEP-44 KRPC messages.
     */
    companion object {
        /**
         * Parses and validates a Bencoded KRPC packet into a [Query], [Response], or [Error].
         *
         * @throws IllegalArgumentException if the packet is malformed or violates KRPC structural rules.
         */
        fun parse(bytes: ByteArray): KrpcMessage {
            val decoded = try {
                Bencode.decode(bytes) as? Map<*, *>
            } catch (e: Exception) {
                throw IllegalArgumentException("Malformed bencoded KRPC message: ${e.message}", e)
            } ?: throw IllegalArgumentException("KRPC message must be a dictionary")

            val t = (decoded["t"] as? ByteArray)
                ?: throw IllegalArgumentException("Missing or invalid transaction ID 't'")
            if (t.isEmpty() || t.size > 256) {
                throw IllegalArgumentException("Invalid transaction ID length (${t.size} B)")
            }

            val yBytes = decoded["y"] as? ByteArray
            val y = yBytes?.let { String(it, StandardCharsets.UTF_8) }
                ?: (decoded["y"] as? String)
                ?: throw IllegalArgumentException("Missing or invalid message type 'y'")

            return when (y) {
                "q" -> {
                    val qRaw = decoded["q"]
                    val q = when (qRaw) {
                        is ByteArray -> String(qRaw, StandardCharsets.UTF_8)
                        is String -> qRaw
                        else -> throw IllegalArgumentException("Missing or invalid query method 'q'")
                    }
                    if (q.isEmpty() || q.length > 64) {
                        throw IllegalArgumentException("Invalid query method name '$q'")
                    }

                    val aRaw = decoded["a"]
                    val a = if (aRaw is Map<*, *>) {
                        val safeMap = LinkedHashMap<String, Any>()
                        for ((k, v) in aRaw) {
                            val keyStr = when (k) {
                                is String -> k
                                is ByteArray -> String(k, StandardCharsets.UTF_8)
                                else -> throw IllegalArgumentException("Non-string argument key in query '$q'")
                            }
                            if (v != null) safeMap[keyStr] = v
                        }
                        safeMap
                    } else if (aRaw == null) {
                        emptyMap()
                    } else {
                        throw IllegalArgumentException("Query arguments 'a' must be a dictionary")
                    }

                    val ro = when (val roVal = decoded["ro"]) {
                        is Long -> roVal == 1L
                        is Int -> roVal == 1
                        is Number -> roVal.toLong() == 1L
                        else -> false
                    }
                    Query(t, q, a, ro)
                }

                "r" -> {
                    val rRaw = decoded["r"]
                    val r = if (rRaw is Map<*, *>) {
                        val safeMap = LinkedHashMap<String, Any>()
                        for ((k, v) in rRaw) {
                            val keyStr = when (k) {
                                is String -> k
                                is ByteArray -> String(k, StandardCharsets.UTF_8)
                                else -> throw IllegalArgumentException("Non-string key in response dictionary")
                            }
                            if (v != null) safeMap[keyStr] = v
                        }
                        safeMap
                    } else if (rRaw == null) {
                        emptyMap()
                    } else {
                        throw IllegalArgumentException("Response data 'r' must be a dictionary")
                    }
                    Response(t, r)
                }

                "e" -> {
                    val e = (decoded["e"] as? List<*>)
                        ?: throw IllegalArgumentException("KRPC error element 'e' must be a list")
                    if (e.size < 2) {
                        throw IllegalArgumentException("KRPC error list 'e' must have at least [code, message]")
                    }
                    val code = (e[0] as? Number)?.toInt()
                        ?: throw IllegalArgumentException("KRPC error code must be numeric")
                    val msgBytes = e[1] as? ByteArray
                    val msg = msgBytes?.let { String(it, StandardCharsets.UTF_8) }
                        ?: (e[1] as? String)
                        ?: e[1]?.toString()
                        ?: "Unknown error"
                    Error(t, code, msg)
                }

                else -> throw IllegalArgumentException("Unknown KRPC message type 'y': '$y'")
            }
        }

        // ==========================================
        // Helper factory methods
        // ==========================================

        /**
         * Creates a BEP-5 `ping` query carrying [myNodeId].
         */
        fun createPingQuery(myNodeId: ByteArray, txId: ByteArray = CryptoUtils.secureRandomBytes(2)): Query {
            val args = mapOf("id" to myNodeId)
            return Query(txId, "ping", args)
        }

        /**
         * Creates a BEP-5 `ping` response echoing [txId] and advertising [myNodeId].
         */
        fun createPingResponse(myNodeId: ByteArray, txId: ByteArray): Response {
            return Response(txId, mapOf("id" to myNodeId))
        }

        /**
         * Creates a BEP-5 `find_node` query searching for nodes closest to [targetId].
         */
        fun createFindNodeQuery(
            myNodeId: ByteArray,
            targetId: ByteArray,
            txId: ByteArray = CryptoUtils.secureRandomBytes(4)
        ): Query {
            val args = mapOf(
                "id" to myNodeId,
                "target" to targetId
            )
            return Query(txId, "find_node", args)
        }

        /**
         * Creates a BEP-5 `get_peers` query for [infoHash] (used as a write-token fallback).
         */
        fun createGetPeersQuery(
            myNodeId: ByteArray,
            infoHash: ByteArray,
            txId: ByteArray = CryptoUtils.secureRandomBytes(4)
        ): Query {
            val args = LinkedHashMap<String, Any>()
            args["id"] = myNodeId
            args["info_hash"] = infoHash
            return Query(txId, "get_peers", args)
        }

        /**
         * Creates a BEP-51 `sample_infohashes` read-only query requesting stored 20-byte target hashes near [targetId].
         */
        fun createSampleInfohashesQuery(
            myNodeId: ByteArray,
            targetId: ByteArray = CryptoUtils.secureRandomBytes(20),
            txId: ByteArray = CryptoUtils.secureRandomBytes(4)
        ): Query {
            val args = LinkedHashMap<String, Any>()
            args["id"] = myNodeId
            args["target"] = targetId
            return Query(txId, "sample_infohashes", args, readOnly = true)
        }

        /**
         * Creates a BEP-44 `get` query for mutable item [targetSha1], optionally filtering by sequence [seq].
         */
        fun createBep44GetQuery(
            myNodeId: ByteArray,
            targetSha1: ByteArray,
            txId: ByteArray = CryptoUtils.secureRandomBytes(4),
            seq: Long? = null
        ): Query {
            val args = LinkedHashMap<String, Any>()
            args["id"] = myNodeId
            args["target"] = targetSha1
            if (seq != null) {
                args["seq"] = seq
            }
            return Query(txId, "get", args)
        }

        /**
         * Creates a BEP-44 `put` query to publish an Ed25519-signed mutable item [v].
         *
         * @param myNodeId Local 20-byte DHT node identifier.
         * @param token Write token previously obtained from the target DHT node.
         * @param v Mutable item payload bytes (up to 900 bytes in PQChat).
         * @param k 32-byte Ed25519 public key.
         * @param sig 64-byte Ed25519 signature over the Bencoded `(salt, seq, v)` payload.
         * @param seq Monotonic BEP-44 sequence number.
         * @param salt Optional salt bytes included in target derivation and signature.
         * @param cas Optional compare-and-swap sequence number guard.
         * @param readOnly Whether to set the BEP-43 `ro` flag (defaults to `false` for `put`).
         * @param txId Opaque transaction identifier bytes.
         */
        fun createBep44PutQuery(
            myNodeId: ByteArray,
            token: ByteArray,
            v: ByteArray,
            k: ByteArray,
            sig: ByteArray,
            seq: Long,
            salt: ByteArray? = null,
            cas: Long? = null,
            readOnly: Boolean = false,
            txId: ByteArray = CryptoUtils.secureRandomBytes(4)
        ): Query {
            val args = LinkedHashMap<String, Any>()
            if (cas != null) {
                args["cas"] = cas
            }
            args["id"] = myNodeId
            args["k"] = k
            if (salt != null && salt.isNotEmpty()) {
                args["salt"] = salt
            }
            args["seq"] = seq
            args["sig"] = sig
            args["token"] = token
            args["v"] = v
            // ro=1 in get, find_node, and ping remains unchanged (leaf node BEP 43),
            // but BEP 44 put queries with ro=1 may be rejected by some Mainline DHT nodes.
            // Therefore, readOnly is configurable and defaults to false for put queries.
            return Query(txId, "put", args, readOnly = readOnly)
        }
    }
}
