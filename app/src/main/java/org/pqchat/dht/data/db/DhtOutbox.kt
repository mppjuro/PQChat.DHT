package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Transaction
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode

@Entity(tableName = "dht_outbox", primaryKeys = ["id"], indices = [Index("messageId"), Index("nextAttemptAt")])
data class DhtOutboxRecord(
    val id: String,
    val messageId: Long?,
    val target: ByteArray,
    val value: EncryptedBlob,
    val seq: Long,
    val publicKey: ByteArray,
    val signature: ByteArray,
    val packetClass: String,
    val nextAttemptAt: Long,
    val deadline: Long,
    val remainingAttempts: Int
) {
    init {
        require(value.raw.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        validateRowBinding()
    }

    fun validateRowBinding() {
        value.validateRowBinding("dht_outbox", id, "value", "value")
    }

    companion object {
        fun signed(
            id: String,
            messageId: Long?,
            target: ByteArray,
            value: ByteArray,
            seq: Long,
            seed: ByteArray,
            packetClass: String,
            nextAttemptAt: Long,
            deadline: Long,
            remainingAttempts: Int = 1
        ): DhtOutboxRecord {
            val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
            pair.seed.fill(0)
            require(Ed25519Engine.computeTarget(pair.publicKey).contentEquals(target))
            val signature = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(value, seq, null))
            return DhtOutboxRecord(
                id, messageId, target, EncryptedBlob(value, "dht_outbox", id, "value"),
                seq, pair.publicKey, signature, packetClass, nextAttemptAt, deadline, remainingAttempts
            )
        }
    }
}

@Entity(tableName = "attachment_budgets", primaryKeys = ["id"], indices = [Index(value = ["contactId", "outgoing", "expiresAt"])])
data class AttachmentBudgetReservation(
    val id: String,
    val contactId: String,
    val outgoing: Boolean,
    val records: Int,
    val expiresAt: Long
)

@Dao
interface DhtOutboxDao {
    @Insert
    suspend fun insertAll(records: List<DhtOutboxRecord>)

    @Query("""
        SELECT * FROM dht_outbox
        WHERE nextAttemptAt <= :now AND deadline > :now AND remainingAttempts > 0
        ORDER BY
            CASE packetClass
                WHEN 'URGENT_CONTROL' THEN 0
                WHEN 'DIRECT_MESSAGE' THEN 1
                WHEN 'GROUP_MESSAGE' THEN 2
                WHEN 'IMAGE_CHUNK' THEN 3
                ELSE 4
            END,
            nextAttemptAt,
            id
        LIMIT :limit
    """)
    suspend fun getDue(now: Long, limit: Int): List<DhtOutboxRecord>

    @Query("""
        UPDATE dht_outbox SET remainingAttempts = remainingAttempts - 1, nextAttemptAt = :nextAttemptAt
        WHERE id = :id AND remainingAttempts > 0 AND deadline > :now AND nextAttemptAt <= :now
    """)
    suspend fun claim(id: String, now: Long, nextAttemptAt: Long): Int

    @Query("UPDATE dht_outbox SET nextAttemptAt = :nextAttemptAt WHERE id = :id")
    suspend fun defer(id: String, nextAttemptAt: Long)

    @Query("UPDATE dht_outbox SET nextAttemptAt = :nextAttemptAt WHERE id LIKE :idPrefix AND nextAttemptAt <= :now")
    suspend fun deferByIdPrefix(idPrefix: String, now: Long, nextAttemptAt: Long)

    @Query("UPDATE messages SET status = 'SENT_DHT' WHERE id = :id AND status IN ('SENDING', 'QUEUED_POISSON')")
    suspend fun markGroupPublished(id: Long)

    @Query("DELETE FROM dht_outbox WHERE id = :id")
    suspend fun delete(id: String)

    @Query("DELETE FROM dht_outbox WHERE messageId = :messageId")
    suspend fun deleteForMessage(messageId: Long)

    @Query("DELETE FROM dht_outbox WHERE deadline <= :now OR remainingAttempts <= 0")
    suspend fun purgeUnavailable(now: Long)
}

@Dao
interface AttachmentBudgetDao {
    @Query("SELECT * FROM attachment_budgets WHERE id = :id")
    suspend fun find(id: String): AttachmentBudgetReservation?

    @Query("SELECT * FROM chunks WHERE transferId = :id AND chunkIndex = -1 LIMIT 1")
    suspend fun findIncomingDescriptor(id: String): ChunkEntity?

    @Query("SELECT COALESCE(SUM(records), 0) FROM attachment_budgets WHERE contactId = :contactId AND outgoing = :outgoing AND expiresAt > :now")
    suspend fun getReservedRecords(contactId: String, outgoing: Boolean, now: Long): Int

    @Insert
    suspend fun insert(reservation: AttachmentBudgetReservation)

    @Query("DELETE FROM chunks WHERE transferId IN (SELECT id FROM attachment_budgets WHERE outgoing = 0 AND expiresAt <= :now)")
    suspend fun deleteExpiredIncomingChunks(now: Long)

    @Query("DELETE FROM attachment_budgets WHERE expiresAt <= :now")
    suspend fun deleteExpiredReservations(now: Long)

    @Transaction
    suspend fun purgeExpired(now: Long) {
        deleteExpiredIncomingChunks(now)
        deleteExpiredReservations(now)
    }
}
