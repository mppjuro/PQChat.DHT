package org.pqchat.dht.protocol

import org.pqchat.dht.crypto.CryptoUtils

/**
 * Payload helper for Type 0x0C Compressed Micro-Doc (Markdown / code notes),
 * stored inside encrypted `MessageEntity.textContent` without altering the Room DB schema.
 */
data class CompressedMicroDocData(
    /** Document title shown in the chat card header. */
    val title: String,
    /** Markdown-formatted body text of the micro-document. */
    val markdownBody: String
) {
    /** Serializes this micro-document into the `pqdoc:v1:` hex-encoded payload string. */
    fun toPayloadText(): String {
        val titleHex = CryptoUtils.toHex(title.toByteArray(Charsets.UTF_8))
        val bodyHex = CryptoUtils.toHex(markdownBody.toByteArray(Charsets.UTF_8))
        return "$PREFIX$titleHex:$bodyHex"
    }

    /**
     * Wire-format parser for [CompressedMicroDocData].
     */
    companion object {
        private const val PREFIX = "pqdoc:v1:"

        /** Parses a `pqdoc:v1:` payload string into [CompressedMicroDocData], or returns null if invalid. */
        fun parse(text: String?): CompressedMicroDocData? {
            if (text == null || !text.startsWith(PREFIX)) return null
            val payload = text.removePrefix(PREFIX)
            val sepIdx = payload.indexOf(':')
            if (sepIdx < 0) return null
            val titleHex = payload.substring(0, sepIdx)
            val bodyHex = payload.substring(sepIdx + 1)
            return try {
                val title = String(CryptoUtils.fromHex(titleHex), Charsets.UTF_8)
                val body = String(CryptoUtils.fromHex(bodyHex), Charsets.UTF_8)
                CompressedMicroDocData(title = title, markdownBody = body)
            } catch (_: Exception) {
                null
            }
        }
    }
}

/**
 * Payload helper for Type 0x0C Trusted Contact Introducer cards (`pk_C || Seed_init`),
 * stored inside encrypted `MessageEntity.textContent` without altering the Room DB schema.
 */
data class ContactIntroducerData(
    /** Display name of the introduced contact. */
    val introducedName: String,
    /** 864-byte handshake QR payload (`pk_C || Seed_init`) for the introduced contact. */
    val qrPayload: ByteArray
) {
    /** Colon-separated hex preview of the first 8 bytes of `SHA-256(qrPayload)`. */
    val fingerprintPreview: String
        get() {
            val hash = CryptoUtils.sha256(qrPayload)
            return CryptoUtils.toHex(hash.copyOfRange(0, 8)).chunked(4).joinToString(":")
        }

    /** Serializes this contact introducer card into the `pqintro:v1:` hex-encoded payload string. */
    fun toPayloadText(): String {
        val nameHex = CryptoUtils.toHex(introducedName.toByteArray(Charsets.UTF_8))
        val qrHex = CryptoUtils.toHex(qrPayload)
        return "$PREFIX$nameHex:$qrHex"
    }

    /** Compares two [ContactIntroducerData] instances by [introducedName] and byte-wise [qrPayload] equality. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ContactIntroducerData) return false
        return introducedName == other.introducedName && qrPayload.contentEquals(other.qrPayload)
    }

    /** Computes a content-based hash code from [introducedName] and [qrPayload]. */
    override fun hashCode(): Int = 31 * introducedName.hashCode() + qrPayload.contentHashCode()

    /**
     * Wire-format parser for [ContactIntroducerData].
     */
    companion object {
        private const val PREFIX = "pqintro:v1:"

        /** Parses a `pqintro:v1:` payload string into [ContactIntroducerData], or returns null if malformed. */
        fun parse(text: String?): ContactIntroducerData? {
            if (text == null || !text.startsWith(PREFIX)) return null
            val payload = text.removePrefix(PREFIX)
            val sepIdx = payload.indexOf(':')
            if (sepIdx < 0) return null
            val nameHex = payload.substring(0, sepIdx)
            val qrHex = payload.substring(sepIdx + 1)
            return try {
                val name = String(CryptoUtils.fromHex(nameHex), Charsets.UTF_8)
                val qr = CryptoUtils.fromHex(qrHex)
                if (qr.size != HandshakeManager.QR_DATA_SIZE) return null
                ContactIntroducerData(introducedName = name, qrPayload = qr)
            } catch (_: Exception) {
                null
            }
        }
    }
}
