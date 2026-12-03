package org.pqchat.dht.data.db

import androidx.room.TypeConverter
import javax.crypto.AEADBadTagException
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.KeystoreCrypto

/**
 * Encrypted byte array wrapper for Room database storage.
 * Automatically encrypted with Android Keystore AES-256-GCM and bound to table+id when persisted.
 */
data class EncryptedBlob(
    /** Unencrypted binary payload in memory. */
    val raw: ByteArray,
    /** Target database table name bound into Keystore AAD, or `null` if unbound. */
    val boundTable: String? = null,
    /** Target row identifier bound into Keystore AAD, or `null` if unbound. */
    val boundId: String? = null,
    /** Target column name bound into Keystore AAD, or `null` if unbound. */
    val boundColumn: String? = null
) {
    /** Byte length of `raw`. */
    val size: Int get() = raw.size

    /** Returns a defensive copy of `raw`. */
    fun copyOf(): ByteArray = raw.copyOf()

    /**
     * Overwrites the wrapped plaintext/key bytes in memory with zeroes.
     */
    fun zeroSensitiveMemory() {
        raw.fill(0)
    }

    /**
     * Validates that this ciphertext was bound to the expected table, row ID, and column.
     * Throws [AEADBadTagException] if a row-swap, table-swap, or column-swap attack occurred.
     */
    fun validateRowBinding(
        expectedTable: String,
        expectedId: String,
        expectedColumn: String? = null,
        fieldName: String = "field"
    ) {
        if (boundTable != expectedTable || boundId != expectedId || (expectedColumn != null && boundColumn != expectedColumn)) {
            throw AEADBadTagException(
                "Row/column binding mismatch on $fieldName: expected table='$expectedTable', id='$expectedId', column='$expectedColumn', " +
                "but got table='${boundTable ?: "<unbound>"}', id='${boundId ?: "<unbound>"}', column='${boundColumn ?: "<unbound>"}'"
            )
        }
    }

    /** Compares byte contents with another `EncryptedBlob` or `ByteArray`. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other is EncryptedBlob) return raw.contentEquals(other.raw)
        if (other is ByteArray) return raw.contentEquals(other)
        return false
    }

    /** Returns the content hash code of `raw`. */
    override fun hashCode(): Int = raw.contentHashCode()

    /** Returns a redacted representation containing only the SHA-256 token and byte length. */
    override fun toString(): String =
        "EncryptedBlob(sha256=${org.pqchat.dht.debug.SecureLog.sha256Token(raw)}, bytes=${raw.size})"
}

/**
 * Encrypted string wrapper for Room database storage.
 * Automatically encrypted with Android Keystore AES-256-GCM and bound to table+id+column when persisted.
 */
data class EncryptedText(
    /** Unencrypted string value in memory. */
    val raw: String,
    /** Target database table name bound into Keystore AAD, or `null` if unbound. */
    val boundTable: String? = null,
    /** Target row identifier bound into Keystore AAD, or `null` if unbound. */
    val boundId: String? = null,
    /** Target column name bound into Keystore AAD, or `null` if unbound. */
    val boundColumn: String? = null
) : CharSequence by raw {
    /** Returns the wrapped plaintext string `raw`. */
    override fun toString(): String = raw

    /**
     * Validates that this ciphertext was bound to the expected table, row ID, and column.
     * Throws [AEADBadTagException] if a row-swap, table-swap, or column-swap attack occurred.
     */
    fun validateRowBinding(
        expectedTable: String,
        expectedId: String,
        expectedColumn: String? = null,
        fieldName: String = "field"
    ) {
        if (boundTable != expectedTable || boundId != expectedId || (expectedColumn != null && boundColumn != expectedColumn)) {
            throw AEADBadTagException(
                "Row/column binding mismatch on $fieldName: expected table='$expectedTable', id='$expectedId', column='$expectedColumn', " +
                "but got table='${boundTable ?: "<unbound>"}', id='${boundId ?: "<unbound>"}', column='${boundColumn ?: "<unbound>"}'"
            )
        }
    }

    /** Returns the first `n` characters of `raw`. */
    fun take(n: Int): String = raw.take(n)

    /** Returns `raw` converted to uppercase using the default locale. */
    fun uppercase(): String = raw.uppercase()

    /** Returns `raw` converted to lowercase using the default locale. */
    fun lowercase(): String = raw.lowercase()

    /** Returns `raw` if non-empty, or the result of `defaultValue` otherwise. */
    fun ifEmpty(defaultValue: () -> String): String = raw.ifEmpty(defaultValue)

    /** Returns `true` if `raw` is empty or consists solely of whitespace characters. */
    fun isBlank(): Boolean = raw.isBlank()

    /** Returns `true` if `raw` contains at least one non-whitespace character. */
    fun isNotBlank(): Boolean = raw.isNotBlank()

    /** Returns `true` if `raw` has zero length. */
    fun isEmpty(): Boolean = raw.isEmpty()

    /** Returns `true` if `raw` has non-zero length. */
    fun isNotEmpty(): Boolean = raw.isNotEmpty()

    /** Compares string equality against another `EncryptedText` or `CharSequence`. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other is EncryptedText) return raw == other.raw
        if (other is CharSequence) return raw == other.toString()
        return false
    }

    /** Returns the hash code of `raw`. */
    override fun hashCode(): Int = raw.hashCode()
}

/**
 * Encrypted 64-bit Long wrapper for Room database storage.
 * Automatically encrypted with Android Keystore AES-256-GCM and bound to table+id+column (MAGIC_ROW_BOUND_V2) when persisted.
 */
data class EncryptedLong(
    /** Unencrypted 64-bit integer value in memory. */
    val raw: Long,
    /** Target database table name bound into Keystore AAD, or `null` if unbound. */
    val boundTable: String? = null,
    /** Target row identifier bound into Keystore AAD, or `null` if unbound. */
    val boundId: String? = null,
    /** Target column name bound into Keystore AAD, or `null` if unbound. */
    val boundColumn: String? = null
) : Comparable<EncryptedLong> {
    /** Compares `raw` numerically against `other.raw`. */
    override fun compareTo(other: EncryptedLong): Int = raw.compareTo(other.raw)

    /** Compares `raw` numerically against a `Long` value. */
    operator fun compareTo(other: Long): Int = raw.compareTo(other)

    /** Compares `raw` numerically against an `Int` value. */
    operator fun compareTo(other: Int): Int = raw.compareTo(other.toLong())

    /** Multiplies `raw` by a `Long` operand. */
    operator fun times(other: Long): Long = raw * other

    /** Multiplies `raw` by an `Int` operand. */
    operator fun times(other: Int): Long = raw * other.toLong()

    /** Adds a `Long` operand to `raw`. */
    operator fun plus(other: Long): Long = raw + other

    /** Subtracts a `Long` operand from `raw`. */
    operator fun minus(other: Long): Long = raw - other

    /** Returns `raw` as a `Long`. */
    fun toLong(): Long = raw

    /** Returns `raw` narrowed to an `Int`. */
    fun toInt(): Int = raw.toInt()

    /**
     * Validates that this ciphertext was bound to the expected table, row ID, and column.
     * Throws [AEADBadTagException] if a row-swap, table-swap, or column-swap attack occurred.
     */
    fun validateRowBinding(
        expectedTable: String,
        expectedId: String,
        expectedColumn: String? = null,
        fieldName: String = "field"
    ) {
        if (boundTable != expectedTable || boundId != expectedId || (expectedColumn != null && boundColumn != expectedColumn)) {
            throw AEADBadTagException(
                "Row/column binding mismatch on $fieldName: expected table='$expectedTable', id='$expectedId', column='$expectedColumn', " +
                "but got table='${boundTable ?: "<unbound>"}', id='${boundId ?: "<unbound>"}', column='${boundColumn ?: "<unbound>"}'"
            )
        }
    }

    /** Compares numeric equality against another `EncryptedLong` or `Number`. */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other is EncryptedLong) return raw == other.raw
        if (other is Number) return raw == other.toLong()
        return false
    }

    /** Returns the hash code of `raw`. */
    override fun hashCode(): Int = raw.hashCode()

    /** Returns the decimal string representation of `raw`. */
    override fun toString(): String = raw.toString()
}

/**
 * Room TypeConverters providing transparent Android Keystore encryption
 * with row-bound and column-bound AAD for sensitive fields per AGENTS.md §2.
 */
class KeystoreConverters {

    /**
     * Encrypts an `EncryptedBlob` with `MAGIC_ROW_BOUND_V2` AAD for persistence in a SQLite `BLOB` column.
     */
    @TypeConverter
    fun toDatabaseBlob(encrypted: EncryptedBlob?): ByteArray? {
        if (encrypted == null) return null
        require(encrypted.boundTable != null && encrypted.boundId != null && encrypted.boundColumn != null) {
            "EncryptedBlob must be bound with MAGIC_ROW_BOUND_V2 (boundTable, boundId, boundColumn must be non-null)"
        }
        return KeystoreCrypto.encrypt(encrypted.raw, encrypted.boundTable, encrypted.boundId, encrypted.boundColumn)
    }

    /**
     * Decrypts a SQLite `BLOB` column into an `EncryptedBlob`, verifying `MAGIC_ROW_BOUND_V2` AAD metadata.
     */
    @TypeConverter
    fun fromDatabaseBlob(blob: ByteArray?): EncryptedBlob? {
        if (blob == null) return null
        val result = KeystoreCrypto.decryptRowBoundV2(blob)
        val plain = result.plaintext
            ?: throw AEADBadTagException("Decrypted blob payload is null")
        val table = result.table
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 table binding in blob column")
        val id = result.id
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 row ID binding in blob column")
        val column = result.column
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 column binding in blob column")
        return EncryptedBlob(plain, table, id, column)
    }

    /**
     * Encrypts an `EncryptedText` with `MAGIC_ROW_BOUND_V2` AAD and hex-encodes it for a SQLite `TEXT` column.
     */
    @TypeConverter
    fun toDatabaseText(encrypted: EncryptedText?): String? {
        if (encrypted == null) return null
        require(encrypted.boundTable != null && encrypted.boundId != null && encrypted.boundColumn != null) {
            "EncryptedText must be bound with MAGIC_ROW_BOUND_V2 (boundTable, boundId, boundColumn must be non-null)"
        }
        val bytes = KeystoreCrypto.encrypt(encrypted.raw.toByteArray(Charsets.UTF_8), encrypted.boundTable, encrypted.boundId, encrypted.boundColumn)
            ?: return null
        return CryptoUtils.toHex(bytes)
    }

    /**
     * Decrypts a hex-encoded SQLite `TEXT` column into an `EncryptedText`, verifying `MAGIC_ROW_BOUND_V2` AAD metadata.
     */
    @TypeConverter
    fun fromDatabaseText(textHex: String?): EncryptedText? {
        if (textHex == null) return null
        val bytes = CryptoUtils.fromHex(textHex)
        val result = KeystoreCrypto.decryptRowBoundV2(bytes)
        val plain = result.plaintext
            ?: throw AEADBadTagException("Decrypted text payload is null")
        val table = result.table
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 table binding in text column")
        val id = result.id
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 row ID binding in text column")
        val column = result.column
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 column binding in text column")
        return EncryptedText(String(plain, Charsets.UTF_8), table, id, column)
    }

    /**
     * Encrypts an 8-byte big-endian `EncryptedLong` with `MAGIC_ROW_BOUND_V2` AAD and hex-encodes it for SQLite `TEXT`.
     */
    @TypeConverter
    fun toDatabaseLong(encrypted: EncryptedLong?): String? {
        if (encrypted == null) return null
        require(encrypted.boundTable != null && encrypted.boundId != null && encrypted.boundColumn != null) {
            "EncryptedLong must be bound with MAGIC_ROW_BOUND_V2 (boundTable, boundId, boundColumn must be non-null)"
        }
        val buffer = java.nio.ByteBuffer.allocate(8).putLong(encrypted.raw).array()
        val bytes = KeystoreCrypto.encrypt(buffer, encrypted.boundTable, encrypted.boundId, encrypted.boundColumn)
            ?: return null
        return CryptoUtils.toHex(bytes)
    }

    /**
     * Decrypts a hex-encoded SQLite `TEXT` column into an `EncryptedLong`, verifying `MAGIC_ROW_BOUND_V2` AAD metadata.
     */
    @TypeConverter
    fun fromDatabaseLong(textHex: String?): EncryptedLong? {
        if (textHex == null) return null
        val bytes = CryptoUtils.fromHex(textHex)
        val result = KeystoreCrypto.decryptRowBoundV2(bytes)
        val plain = result.plaintext
            ?: throw AEADBadTagException("Decrypted long payload is null")
        if (plain.size < 8) {
            throw AEADBadTagException("Corrupted EncryptedLong payload length (${plain.size} < 8 bytes)")
        }
        val table = result.table
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 table binding in long column")
        val id = result.id
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 row ID binding in long column")
        val column = result.column
            ?: throw AEADBadTagException("Missing MAGIC_ROW_BOUND_V2 column binding in long column")
        val longVal = java.nio.ByteBuffer.wrap(plain).long
        return EncryptedLong(longVal, table, id, column)
    }
}
