package org.pqchat.dht.debug

import android.util.Log
import org.pqchat.dht.BuildConfig
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Custom OPSEC logging tree abstraction for PQChat.DHT.
 *
 * Every log message and throwable passes through [SecureLog.redactAndHash] before
 * reaching any downstream sink so plaintext messages, cryptographic keys, seeds,
 * raw buffer dumps, and pairing QR payloads can never reach Android logcat or stdout.
 */
abstract class LogTree {
    /**
     * Returns whether a log record at [priority] with [tag] should be sanitized and emitted.
     */
    open fun isLoggable(priority: Int, tag: String): Boolean = true

    /**
     * Sanitizes [message] and [throwable] via [SecureLog] and delegates emission to [emit] if loggable.
     *
     * @param priority Android [Log] priority level.
     * @param tag Log tag identifying the source subsystem.
     * @param message Raw log message to redact before output.
     * @param throwable Optional exception whose message will be redacted before output.
     */
    fun log(priority: Int, tag: String, message: String, throwable: Throwable? = null) {
        if (!isLoggable(priority, tag)) return
        val sanitizedMessage = SecureLog.redactAndHash(message)
        val sanitizedThrowable = SecureLog.sanitizeThrowable(throwable)
        emit(priority, tag, sanitizedMessage, sanitizedThrowable)
    }

    protected abstract fun emit(
        priority: Int,
        tag: String,
        sanitizedMessage: String,
        sanitizedThrowable: Throwable?
    )
}

/**
 * Global OPSEC logging facade and SHA-256 redacting tree manager.
 *
 * Intercepts static log calls across the application, replacing raw buffers,
 * labeled secrets, PEM blocks, hex/Base64 key material, and message payloads
 * with deterministic truncated SHA-256 digests (`sha256:<16hex>(len=<N>)`).
 */
object SecureLog {

    private val trees = CopyOnWriteArrayList<LogTree>()

    private val PEM_BLOCK_REGEX = Regex(
        """-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"""
    )

    private const val SENSITIVE_FIELD_NAMES =
        "privateKey|secretKey|masterKey|chainKey|msgKey|edSeed|seedInit|" +
            "sharedSecret|mlKemSecret|x25519Private|senderKey|target0|target|targetHex|" +
            "ed25519PublicKeyHex|senderEd25519PublicKeyHex|contactId|plaintext|text|" +
            "message|messagePreview|body|note|question|groupName|emoji|qrPayload|" +
            "payload|buffer|bytes|seed|nonce|iv|ciphertext"

    private val JSON_SENSITIVE_FIELD_REGEX = Regex(
        """("($SENSITIVE_FIELD_NAMES)"\s*:\s*)"((?:[^"\\]|\\.)*)"""",
        RegexOption.IGNORE_CASE
    )

    private val KV_SENSITIVE_FIELD_REGEX = Regex(
        """\b($SENSITIVE_FIELD_NAMES)\b(\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^\s,;\]\}\)]+))""",
        RegexOption.IGNORE_CASE
    )

    private val BYTE_ARRAY_DUMP_REGEX = Regex(
        """\[(?:\s*-?\d+\s*,){3,}\s*-?\d+\s*]"""
    )

    private val LONG_HEX_REGEX = Regex(
        """(?<!sha256:)\b[0-9a-fA-F]{32,}\b"""
    )

    private val LONG_BASE64_REGEX = Regex(
        """(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{44,}={0,2})(?![A-Za-z0-9+/=])"""
    )

    private val defaultAndroidSink: (Int, String, String, Throwable?) -> Unit = { priority, tag, msg, tr ->
        try {
            when (priority) {
                Log.VERBOSE -> if (tr != null) Log.v(tag, msg, tr) else Log.v(tag, msg)

                Log.DEBUG -> if (tr != null) Log.d(tag, msg, tr) else Log.d(tag, msg)

                Log.INFO -> if (tr != null) Log.i(tag, msg, tr) else Log.i(tag, msg)

                Log.WARN -> if (tr != null) Log.w(tag, msg, tr) else Log.w(tag, msg)

                Log.ERROR -> if (tr != null) Log.e(tag, msg, tr) else Log.e(tag, msg)

                else -> {
                    val body = if (tr != null) "$msg (${tr.javaClass.simpleName}: ${tr.message})" else msg
                    Log.println(priority, tag, body)
                }
            }
        } catch (_: Throwable) {
            // Pure JVM unit test fallback when android.util.Log is stubbed/unmocked
            val stream = if (priority >= Log.WARN) System.err else System.out
            stream.println("[$tag] $msg")
            if (tr != null) {
                stream.println("[$tag] ${tr.javaClass.simpleName}: ${tr.message}")
            }
        }
    }

    /**
     * Default production/debug OPSEC tree that hashes all sensitive payloads via SHA-256
     * and suppresses VERBOSE/DEBUG logs in non-debug builds.
     */
    open class OpsecSha256RedactingTree(
        private val sink: (Int, String, String, Throwable?) -> Unit = defaultAndroidSink
    ) : LogTree() {
        /**
         * Enables emission for all log levels in debug builds and `INFO` or higher in release builds.
         */
        override fun isLoggable(priority: Int, tag: String): Boolean {
            return BuildConfig.DEBUG || priority >= Log.INFO
        }

        override fun emit(
            priority: Int,
            tag: String,
            sanitizedMessage: String,
            sanitizedThrowable: Throwable?
        ) {
            sink(priority, tag, sanitizedMessage, sanitizedThrowable)
        }
    }

    private class SanitizedLogException(
        message: String,
        stackTrace: Array<StackTraceElement>
    ) : RuntimeException(message) {
        init {
            this.stackTrace = stackTrace
        }
    }

    init {
        trees.add(OpsecSha256RedactingTree())
    }

    /**
     * Registers [tree] as an active log sink if not already planted.
     */
    fun plant(tree: LogTree) {
        trees.addIfAbsent(tree)
    }

    /**
     * Removes a previously planted [tree] from the active log sinks.
     */
    fun uproot(tree: LogTree) {
        trees.remove(tree)
    }

    /**
     * Removes all currently planted [LogTree] instances.
     */
    fun uprootAll() {
        trees.clear()
    }

    /**
     * Replaces all planted trees with a fresh [OpsecSha256RedactingTree] instance.
     */
    fun resetToDefaultTree() {
        trees.clear()
        trees.add(OpsecSha256RedactingTree())
    }

    /**
     * Dispatches a `VERBOSE` log message through all planted [LogTree] sinks after OPSEC redaction.
     */
    fun v(tag: String, message: String, throwable: Throwable? = null) {
        dispatch(Log.VERBOSE, tag, message, throwable)
    }

    /**
     * Dispatches a `DEBUG` log message through all planted [LogTree] sinks after OPSEC redaction.
     */
    fun d(tag: String, message: String, throwable: Throwable? = null) {
        dispatch(Log.DEBUG, tag, message, throwable)
    }

    /**
     * Dispatches an `INFO` log message through all planted [LogTree] sinks after OPSEC redaction.
     */
    fun i(tag: String, message: String, throwable: Throwable? = null) {
        dispatch(Log.INFO, tag, message, throwable)
    }

    /**
     * Dispatches a `WARN` log message through all planted [LogTree] sinks after OPSEC redaction.
     */
    fun w(tag: String, message: String, throwable: Throwable? = null) {
        dispatch(Log.WARN, tag, message, throwable)
    }

    /**
     * Dispatches an `ERROR` log message through all planted [LogTree] sinks after OPSEC redaction.
     */
    fun e(tag: String, message: String, throwable: Throwable? = null) {
        dispatch(Log.ERROR, tag, message, throwable)
    }

    /**
     * Logs a binary buffer exclusively by its SHA-256 digest token and byte length.
     */
    fun logBuffer(tag: String, label: String, buffer: ByteArray, priority: Int = Log.DEBUG) {
        dispatch(priority, tag, "$label=${sha256Token(buffer)}", null)
    }

    /**
     * Logs an arbitrary string value exclusively by its SHA-256 digest token and byte length.
     */
    fun logRedacted(tag: String, label: String, value: CharSequence, priority: Int = Log.DEBUG) {
        dispatch(priority, tag, "$label=${sha256Token(value)}", null)
    }

    private fun dispatch(priority: Int, tag: String, message: String, throwable: Throwable?) {
        for (tree in trees) {
            tree.log(priority, tag, message, throwable)
        }
    }

    /**
     * Computes full lowercase hex SHA-256 digest for [bytes].
     */
    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            hex.append(HEX_CHARS[v ushr 4])
            hex.append(HEX_CHARS[v and 0x0F])
        }
        return hex.toString()
    }

    /**
     * Returns a compact OPSEC digest token `sha256:<16hex>(len=<N>)` for [bytes].
     */
    fun sha256Token(bytes: ByteArray): String {
        val shortHex = sha256Hex(bytes).substring(0, 16)
        return "sha256:$shortHex(len=${bytes.size})"
    }

    /**
     * Returns a compact OPSEC digest token `sha256:<16hex>(len=<N>)` for UTF-8 encoded [value].
     */
    fun sha256Token(value: CharSequence): String {
        val bytes = value.toString().toByteArray(Charsets.UTF_8)
        return sha256Token(bytes)
    }

    /**
     * Globally redacts and SHA-256 hashes sensitive fields, buffers, PEM keys,
     * hex key dumps, and Base64 key/pairing payloads inside [input].
     */
    fun redactAndHash(input: String): String {
        if (input.isEmpty()) return input

        var result = PEM_BLOCK_REGEX.replace(input) { match ->
            "[REDACTED_PEM:${sha256Token(match.value)}]"
        }

        result = JSON_SENSITIVE_FIELD_REGEX.replace(result) { match ->
            val prefix = match.groupValues[1]
            val value = match.groupValues[3]
            if (value.startsWith("sha256:")) {
                match.value
            } else {
                "$prefix\"${sha256Token(value)}\""
            }
        }

        result = KV_SENSITIVE_FIELD_REGEX.replace(result) { match ->
            val key = match.groupValues[1]
            val sep = match.groupValues[2]
            val rawVal = match.groupValues[3].ifEmpty {
                match.groupValues[4].ifEmpty { match.groupValues[5] }
            }
            if (rawVal.startsWith("sha256:")) {
                match.value
            } else {
                "$key$sep${sha256Token(rawVal)}"
            }
        }

        result = BYTE_ARRAY_DUMP_REGEX.replace(result) { match ->
            val shortHex = sha256Hex(match.value.toByteArray(Charsets.UTF_8)).substring(0, 16)
            "sha256:$shortHex(buf)"
        }

        result = LONG_HEX_REGEX.replace(result) { match ->
            val shortHex = sha256Hex(match.value.toByteArray(Charsets.UTF_8)).substring(0, 16)
            "sha256:$shortHex(hexLen=${match.value.length})"
        }

        result = LONG_BASE64_REGEX.replace(result) { match ->
            val token = match.groupValues[1]
            val looksLikeEncodedPayload =
                token.length >= 64 || token.any { it.isDigit() || it == '+' || it == '/' || it == '=' }
            if (!looksLikeEncodedPayload) {
                match.value
            } else {
                val shortHex = sha256Hex(token.toByteArray(Charsets.UTF_8)).substring(0, 16)
                "sha256:$shortHex(b64Len=${token.length})"
            }
        }

        return result
    }

    /**
     * Redacts any sensitive data inside [throwable]'s message without preserving
     * raw plaintext or key material.
     */
    fun sanitizeThrowable(throwable: Throwable?): Throwable? {
        if (throwable == null) return null
        val rawMsg = throwable.message ?: return throwable
        val sanitizedMsg = redactAndHash(rawMsg)
        if (sanitizedMsg == rawMsg) return throwable
        return SanitizedLogException(
            message = "${throwable.javaClass.name}: $sanitizedMsg",
            stackTrace = throwable.stackTrace
        )
    }

    private const val HEX_CHARS = "0123456789abcdef"
}

/**
 * Extension helper to convert a raw byte buffer into a truncated SHA-256 OPSEC token.
 */
fun ByteArray.toOpsecSha256(): String = SecureLog.sha256Token(this)

/**
 * Extension helper to convert a sensitive character sequence into a truncated SHA-256 OPSEC token.
 */
fun CharSequence.toOpsecSha256(): String = SecureLog.sha256Token(this)
