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
    val backupContactId: String,
    val name: EncryptedText
) {
    init {
        validateRowBinding()
    }

    fun validateRowBinding() {
        name.validateRowBinding("restored_peers", backupContactId, "name", "name")
    }

    val displayName: String get() = name.raw
}

@Dao
interface RestoredPeerDao {
    @Query("""
        SELECT * FROM restored_peers
        WHERE NOT EXISTS (SELECT 1 FROM contacts WHERE contacts.id = restored_peers.backupContactId)
        ORDER BY backupContactId
    """)
    fun observe(): Flow<List<RestoredPeer>>

    @Query("SELECT EXISTS(SELECT 1 FROM restored_peers WHERE backupContactId = :id)")
    suspend fun exists(id: String): Boolean

    @Query("SELECT EXISTS(SELECT 1 FROM contacts WHERE id = :id)")
    suspend fun isActiveContact(id: String): Boolean

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(peers: List<RestoredPeer>): List<Long>

    @Query("DELETE FROM restored_peers WHERE backupContactId = :id")
    suspend fun delete(id: String)
}
