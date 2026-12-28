package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import javax.crypto.AEADBadTagException

/**
 * Persistent, row-bound authenticated recovery key binding for a verified contact.
 *
 * Stores the pinned Ed25519 Offline Master public key and (for hybrid `0x0F v2` contacts)
 * a dedicated SQIsign Level III recovery public key strictly separated from `direct_signature_keys`,
 * together with the anti-downgrade floor, monotonic revocation watermark, and any pending
 * separated `newHybridPublicKey` (832 B) commitment hash.
 */
@Entity(
    tableName = "revocation_recovery_bindings",
    foreignKeys = [
        ForeignKey(
            entity = ContactEntity::class,
            parentColumns = ["id"],
            childColumns = ["contactId"],
            onDelete = ForeignKey.CASCADE
        )
    ]
)
data class RevocationRecoveryBindingEntity(
    /** Unique contact identifier owning this revocation recovery binding. */
    @PrimaryKey
    val contactId: String,
    /** Negotiated cryptographic parameter version (`1` = Ed25519 v1, `2` = SQIsign v2.0 lvl3, `3` = SQIsign v3.0 lvl3). */
    val cryptoParamVersion: Int,
    /** Minimum accepted Type `0x0F` frame version (`1` or `2`) preventing silent authentication downgrade. */
    val minAcceptedRevocationVersion: Int,
    /** Whether the recovery key binding was established under an SAS-verified handshake. */
    val sasVerified: Boolean,
    /** Row-bound encrypted SHA-256 hash (32 B) of the contact's initial 832-byte hybrid QR public key. */
    val initialHybridPkHash: EncryptedBlob,
    /** Row-bound encrypted 32-byte Ed25519 Offline Master recovery public key. */
    val ed25519RecoveryPublicKey: EncryptedBlob,
    /** Optional row-bound encrypted SQIsign Level III recovery public key (`97 B` or `129 B`). */
    val sqiSignRecoveryPublicKey: EncryptedBlob?,
    /** Currently active monotonic key epoch for this contact. */
    val currentEpoch: Long,
    /** Highest verified revoked epoch watermark persisted across restarts. */
    val lastVerifiedRevokedEpoch: Long,
    /** Target replacement epoch committed by a verified `0x0F v2` certificate awaiting 832 B key delivery. */
    val pendingNewEpoch: Long?,
    /** Optional row-bound encrypted 32-byte SHA-256 hash of the pending replacement hybrid public key. */
    val pendingNewHybridPkHash: EncryptedBlob?,
    /** Whether completing the pending epoch transition requires fresh QR/SAS re-verification. */
    val requiresQrRehandshake: Boolean,
    /** UTC epoch millisecond timestamp when this binding was anchored. */
    val boundAtTimestampUtc: Long
) {
    init {
        validateRowBinding()
    }

    /** Validates `MAGIC_ROW_BOUND_V2` table/row/column bindings across all encrypted columns. */
    fun validateRowBinding() {
        try {
            initialHybridPkHash.validateRowBinding(TABLE, contactId, COL_INITIAL_PK_HASH)
            ed25519RecoveryPublicKey.validateRowBinding(TABLE, contactId, COL_ED25519_PK)
            sqiSignRecoveryPublicKey?.validateRowBinding(TABLE, contactId, COL_SQISIGN_PK)
            pendingNewHybridPkHash?.validateRowBinding(TABLE, contactId, COL_PENDING_PK_HASH)
        } catch (error: AEADBadTagException) {
            initialHybridPkHash.zeroSensitiveMemory()
            ed25519RecoveryPublicKey.zeroSensitiveMemory()
            sqiSignRecoveryPublicKey?.zeroSensitiveMemory()
            pendingNewHybridPkHash?.zeroSensitiveMemory()
            throw error
        }
    }

    /** Row-binding constants and factory helpers for [RevocationRecoveryBindingEntity]. */
    companion object {
        /** Room table name storing revocation recovery bindings. */
        const val TABLE = "revocation_recovery_bindings"
        private const val COL_INITIAL_PK_HASH = "initialHybridPkHash"
        private const val COL_ED25519_PK = "ed25519RecoveryPublicKey"
        private const val COL_SQISIGN_PK = "sqiSignRecoveryPublicKey"
        private const val COL_PENDING_PK_HASH = "pendingNewHybridPkHash"

        /** Creates a row-bound [RevocationRecoveryBindingEntity] encrypting all key and hash fields. */
        fun create(
            contactId: String,
            cryptoParamVersion: Int,
            minAcceptedRevocationVersion: Int,
            sasVerified: Boolean,
            initialHybridPkHash: ByteArray,
            ed25519RecoveryPublicKey: ByteArray,
            sqiSignRecoveryPublicKey: ByteArray?,
            currentEpoch: Long,
            lastVerifiedRevokedEpoch: Long,
            pendingNewEpoch: Long?,
            pendingNewHybridPkHash: ByteArray?,
            requiresQrRehandshake: Boolean,
            boundAtTimestampUtc: Long
        ): RevocationRecoveryBindingEntity = RevocationRecoveryBindingEntity(
            contactId = contactId,
            cryptoParamVersion = cryptoParamVersion,
            minAcceptedRevocationVersion = minAcceptedRevocationVersion,
            sasVerified = sasVerified,
            initialHybridPkHash = EncryptedBlob(initialHybridPkHash, TABLE, contactId, COL_INITIAL_PK_HASH),
            ed25519RecoveryPublicKey = EncryptedBlob(ed25519RecoveryPublicKey, TABLE, contactId, COL_ED25519_PK),
            sqiSignRecoveryPublicKey = sqiSignRecoveryPublicKey?.let {
                EncryptedBlob(it, TABLE, contactId, COL_SQISIGN_PK)
            },
            currentEpoch = currentEpoch,
            lastVerifiedRevokedEpoch = lastVerifiedRevokedEpoch,
            pendingNewEpoch = pendingNewEpoch,
            pendingNewHybridPkHash = pendingNewHybridPkHash?.let {
                EncryptedBlob(it, TABLE, contactId, COL_PENDING_PK_HASH)
            },
            requiresQrRehandshake = requiresQrRehandshake,
            boundAtTimestampUtc = boundAtTimestampUtc
        )
    }
}

/**
 * Stores the local device's dedicated SQIsign revocation recovery keypair strictly separated
 * from `direct_signature_keys` (which hold direct-text signing keys).
 */
@Entity(tableName = "local_revocation_keys")
data class LocalRevocationKeyEntity(
    /** Key purpose identifier (for example, `revocation_recovery`). */
    @PrimaryKey
    val purpose: String,
    /** SQIsign wire parameter version (`2` = v2.0 lvl3, `3` = v3.0 lvl3). */
    val cryptoParamVersion: Int,
    /** Row-bound encrypted `privateKey || publicKey` bytes. */
    val keyBytes: EncryptedBlob
) {
    init {
        validateRowBinding()
    }

    /** Validates `MAGIC_ROW_BOUND_V2` binding for `local_revocation_keys.keyBytes`. */
    fun validateRowBinding() {
        try {
            keyBytes.validateRowBinding(TABLE, purpose, COL_KEY_BYTES)
        } catch (error: AEADBadTagException) {
            keyBytes.zeroSensitiveMemory()
            throw error
        }
    }

    /** Row-binding constants and factory helpers for [LocalRevocationKeyEntity]. */
    companion object {
        /** Room table name storing local revocation recovery keypairs. */
        const val TABLE = "local_revocation_keys"

        /** Canonical purpose key for the device's dedicated SQIsign revocation recovery keypair. */
        const val PURPOSE_REVOCATION_RECOVERY = "revocation_recovery"
        private const val COL_KEY_BYTES = "keyBytes"

        /** Creates a row-bound [LocalRevocationKeyEntity]. */
        fun bind(purpose: String, cryptoParamVersion: Int, bytes: ByteArray): LocalRevocationKeyEntity = LocalRevocationKeyEntity(
            purpose = purpose,
            cryptoParamVersion = cryptoParamVersion,
            keyBytes = EncryptedBlob(bytes, TABLE, purpose, COL_KEY_BYTES)
        )
    }
}

/** DAO for persisted contact revocation recovery bindings and local dedicated revocation keys. */
@Dao
interface RevocationRecoveryBindingDao {
    /** Returns the persisted revocation recovery binding for [contactId], or `null` if absent. */
    @Query("SELECT * FROM revocation_recovery_bindings WHERE contactId = :contactId")
    suspend fun getBinding(contactId: String): RevocationRecoveryBindingEntity?

    /** Returns all persisted contact revocation recovery bindings. */
    @Query("SELECT * FROM revocation_recovery_bindings")
    suspend fun getAllBindings(): List<RevocationRecoveryBindingEntity>

    /** Inserts or replaces a contact revocation recovery [binding]. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertBinding(binding: RevocationRecoveryBindingEntity)

    /** Deletes any persisted revocation recovery binding for [contactId]. */
    @Query("DELETE FROM revocation_recovery_bindings WHERE contactId = :contactId")
    suspend fun deleteBinding(contactId: String)

    /** Returns the local SQIsign revocation keypair for [purpose], or `null` if not yet generated. */
    @Query("SELECT * FROM local_revocation_keys WHERE purpose = :purpose")
    suspend fun getLocalRecoveryKey(purpose: String): LocalRevocationKeyEntity?

    /** Inserts or replaces a local SQIsign revocation [key]. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertLocalRecoveryKey(key: LocalRevocationKeyEntity)

    /** Deletes the local SQIsign revocation keypair for [purpose]. */
    @Query("DELETE FROM local_revocation_keys WHERE purpose = :purpose")
    suspend fun deleteLocalRecoveryKey(purpose: String)
}
