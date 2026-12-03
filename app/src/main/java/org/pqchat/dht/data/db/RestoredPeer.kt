package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

/** A saved pairing prompt, stored separately from any contact eligible for DHT traffic. */
@Entity(tableName = "restored_peers", primaryKeys = ["backupContactId"])
data class RestoredPeer(
    /** Backup contact identifier from the restored shamir/backup payload. */
    val backupContactId: String,
    /** Encrypted display name bound to `restored_peers` and `backupContactId`. */
    val name: EncryptedText
) {
    init {
        validateRowBinding()
    }

    /** Verifies that `name` carries valid row- and column-bound Keystore AAD for this row. */
    fun validateRowBinding() {
        name.validateRowBinding("restored_peers", backupContactId, "name", "name")
    }

    /** Plaintext display name unwrapped from `name`. */
    val displayName: String get() = name.raw
}

/**
 * Room DAO for managing pending peer pairing prompts in `restored_peers`.
 */
@Dao
interface RestoredPeerDao {
    /** Observes all restored peers that have not yet been paired into active `contacts`. */
    @Query("""
        SELECT * FROM restored_peers
        WHERE NOT EXISTS (SELECT 1 FROM contacts WHERE contacts.id = restored_peers.backupContactId)
        ORDER BY backupContactId
    """)
    fun observe(): Flow<List<RestoredPeer>>

    /** Returns `true` if a restored peer entry exists for `id`. */
    @Query("SELECT EXISTS(SELECT 1 FROM restored_peers WHERE backupContactId = :id)")
    suspend fun exists(id: String): Boolean

    /** Returns `true` if `id` already exists as an active row in `contacts`. */
    @Query("SELECT EXISTS(SELECT 1 FROM contacts WHERE id = :id)")
    suspend fun isActiveContact(id: String): Boolean

    /** Inserts restored peer entries, ignoring any rows whose `backupContactId` already exists. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(peers: List<RestoredPeer>): List<Long>

    /** Deletes the restored peer entry for `id`. */
    @Query("DELETE FROM restored_peers WHERE backupContactId = :id")
    suspend fun delete(id: String)
}
