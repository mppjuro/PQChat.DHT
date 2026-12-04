package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import javax.crypto.AEADBadTagException

/** Per-contact SQIsign keys, loaded only when signing or verifying a direct message. */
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

    companion object {
        private const val TABLE = "direct_signature_keys"
        private const val COLUMN = "keyBytes"

        private fun rowId(contactId: String, inbound: Boolean) = "${contactId}_${inbound}"

        internal fun bind(contactId: String, inbound: Boolean, bytes: ByteArray) =
            DirectSignatureKey(contactId, inbound, EncryptedBlob(bytes, TABLE, rowId(contactId, inbound), COLUMN))
    }
}

@Dao
interface DirectSignatureKeyDao {
    @Query("SELECT * FROM direct_signature_keys WHERE contactId = :contactId AND inbound = :inbound")
    suspend fun get(contactId: String, inbound: Boolean): DirectSignatureKey?

    @Query("SELECT isVerified FROM contacts WHERE id = :contactId")
    suspend fun isContactVerified(contactId: String): Boolean?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(key: DirectSignatureKey): Long
}
