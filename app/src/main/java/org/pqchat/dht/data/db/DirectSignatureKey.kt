package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import javax.crypto.AEADBadTagException

/**
 * Per-contact SQIsign keys, loaded only when signing or verifying a direct message.
 *
 * @property contactId Local contact owning this key row.
 * @property inbound Whether the row holds a pinned remote verification key or a local signing keypair.
 * @property keyBytes Row-bound encrypted encoding of the key material for the chosen direction.
 */
@Entity(
    tableName = "direct_signature_keys",
    primaryKeys = ["contactId", "inbound"],
    foreignKeys = [ForeignKey(
        entity = ContactEntity::class,
        parentColumns = ["id"],
        childColumns = ["contactId"],
        onDelete = ForeignKey.CASCADE
    )]
)
data class DirectSignatureKey(
    val contactId: String,
    val inbound: Boolean,
    val keyBytes: EncryptedBlob
) {
    init {
        validateRowBinding()
    }

    /** Verifies the contact, direction and column binding before the key can be used. */
    fun validateRowBinding() {
        try {
            keyBytes.validateRowBinding(TABLE, rowId(contactId, inbound), COLUMN)
        } catch (error: AEADBadTagException) {
            keyBytes.zeroSensitiveMemory()
            throw error
        }
    }

    /** Creates key rows bound to a contact and message direction. */
    companion object {
        private const val TABLE = "direct_signature_keys"
        private const val COLUMN = "keyBytes"

        private fun rowId(contactId: String, inbound: Boolean) = "${contactId}_${inbound}"

        internal fun bind(contactId: String, inbound: Boolean, bytes: ByteArray) =
            DirectSignatureKey(contactId, inbound, EncryptedBlob(bytes, TABLE, rowId(contactId, inbound), COLUMN))
    }
}

/** Stores outgoing SQIsign keypairs and pins incoming verification keys by contact. */
@Dao
interface DirectSignatureKeyDao {
    /** Loads the key for the contact and direction, or returns null if no key has been stored. */
    @Query("SELECT * FROM direct_signature_keys WHERE contactId = :contactId AND inbound = :inbound")
    suspend fun get(contactId: String, inbound: Boolean): DirectSignatureKey?

    /** Returns the contact's SAS verification state, or null if the contact no longer exists. */
    @Query("SELECT isVerified FROM contacts WHERE id = :contactId")
    suspend fun isContactVerified(contactId: String): Boolean?

    /** Returns all stored direct-signature key rows matching the requested [inbound] direction. */
    @Query("SELECT * FROM direct_signature_keys WHERE inbound = :inbound")
    suspend fun getAllByDirection(inbound: Boolean): List<DirectSignatureKey>

    /** Returns the inserted row ID, or -1 if a key already exists for the same contact and direction. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(key: DirectSignatureKey): Long
}
