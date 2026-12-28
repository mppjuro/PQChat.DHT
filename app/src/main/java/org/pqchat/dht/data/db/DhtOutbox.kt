package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.dht.bencode.Bencode

/**
 * Persisted outbound BEP-44 packet awaiting scheduled Poisson transmission over the DHT.
 */
@Entity(tableName = "dht_outbox", primaryKeys = ["id"], indices = [Index("messageId"), Index("nextAttemptAt")])
data class DhtOutboxRecord(
    /** Unique outbox record identifier used for claiming, deferral, and Keystore row binding. */
    val id: String,
    /** Associated row ID in `messages`, or `null` for standalone control/cover packets. */
    val messageId: Long?,
    /** 20-byte SHA-1 DHT target address derived from the slot's Ed25519 public key. */
    val target: ByteArray,
    /** Encrypted 900-byte BEP-44 frame payload bound to `dht_outbox` and `id`. */
    val value: EncryptedBlob,
    /** BEP-44 mutable item sequence number. */
    val seq: Long,
    /** 32-byte ephemeral Ed25519 public key for the BEP-44 mutable slot. */
    val publicKey: ByteArray,
    /** 64-byte Ed25519 signature over the BEP-44 signing payload. */
    val signature: ByteArray,
    /** Priority queue class name (e.g., `URGENT_CONTROL`, `DIRECT_MESSAGE`, `GROUP_MESSAGE`, `IMAGE_CHUNK`). */
    val packetClass: String,
    /** Epoch millisecond timestamp when this record becomes eligible for the next send attempt. */
    val nextAttemptAt: Long,
    /** Epoch millisecond expiration deadline after which the record is purged. */
    val deadline: Long,
    /** Remaining transmission attempts allowed before the record is discarded. */
    val remainingAttempts: Int
) {
    init {
        require(value.raw.size == BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES)
        validateRowBinding()
    }

    /** Verifies that `value` carries valid row- and column-bound Keystore AAD for this outbox row. */
    fun validateRowBinding() {
        value.validateRowBinding("dht_outbox", id, "value", "value")
    }

    /** Factory helpers for constructing signed `DhtOutboxRecord` instances. */
    companion object {
        /**
         * Derives the Ed25519 key pair from `seed`, verifies `target` matches the public key,
         * signs the BEP-44 mutable payload, and returns a row-bound `DhtOutboxRecord`.
         */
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

/**
 * Tracks a per-contact attachment slot budget reservation for incoming or outgoing multi-chunk transfers.
 */
@Entity(tableName = "attachment_budgets", primaryKeys = ["id"], indices = [Index(value = ["contactId", "outgoing", "expiresAt"])])
data class AttachmentBudgetReservation(
    /** Transfer or reservation identifier. */
    val id: String,
    /** Contact identifier against whose attachment quota this reservation is accounted. */
    val contactId: String,
    /** `true` for outgoing attachment uploads; `false` for incoming downloads. */
    val outgoing: Boolean,
    /** Number of DHT chunk/shard records reserved by this transfer. */
    val records: Int,
    /** Epoch millisecond timestamp when this budget reservation expires. */
    val expiresAt: Long
)

/**
 * Room DAO for scheduling, claiming, deferring, and purging `DhtOutboxRecord` entries.
 */
@Dao
interface DhtOutboxDao {
    /** Inserts a batch of outbound DHT records into `dht_outbox`. */
    @Insert
    suspend fun insertAll(records: List<DhtOutboxRecord>)

    /** Inserts outbound DHT records while ignoring primary-key conflicts for idempotent tombstones. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAllIgnoreConflicts(records: List<DhtOutboxRecord>)

    /** Returns up to `limit` eligible outbox records ordered by packet priority class, active group epoch, `nextAttemptAt`, and `id`. */
    @Query("""
        SELECT * FROM dht_outbox
        WHERE nextAttemptAt <= :now AND deadline > :now AND remainingAttempts > 0
          AND (:poissonOnly IS NULL OR (id LIKE 'out/%/poisson/%') = :poissonOnly)
        ORDER BY
            CASE
                WHEN packetClass = 'URGENT_CONTROL' THEN 0
                WHEN packetClass = 'DIRECT_MESSAGE' THEN 1
                WHEN packetClass = 'GROUP_MESSAGE' AND EXISTS (
                    SELECT 1 FROM groups g
                    WHERE substr(dht_outbox.id, 1, 11 + length(g.groupId) + 1) = ('group-data/' || g.groupId || '/')
                      AND substr(dht_outbox.id, 1, 11 + length(g.groupId) + 1 + length(CAST(g.groupEpoch AS TEXT)) + 1) != ('group-data/' || g.groupId || '/' || CAST(g.groupEpoch AS TEXT) || '/')
                ) THEN 4
                WHEN packetClass = 'GROUP_MESSAGE' THEN 2
                WHEN packetClass = 'IMAGE_CHUNK' THEN 3
                ELSE 5
            END,
            nextAttemptAt,
            id
        LIMIT :limit
    """)
    suspend fun getDue(now: Long, limit: Int, poissonOnly: Boolean? = null): List<DhtOutboxRecord>

    /** Atomically decrements `remainingAttempts` and advances `nextAttemptAt` if the record `id` is still claimable at `now`. */
    @Query("""
        UPDATE dht_outbox SET remainingAttempts = remainingAttempts - 1, nextAttemptAt = :nextAttemptAt
        WHERE id = :id AND remainingAttempts > 0 AND deadline > :now AND nextAttemptAt <= :now
    """)
    suspend fun claim(id: String, now: Long, nextAttemptAt: Long): Int

    /** Updates `nextAttemptAt` for a single outbox record `id`. */
    @Query("UPDATE dht_outbox SET nextAttemptAt = :nextAttemptAt WHERE id = :id")
    suspend fun defer(id: String, nextAttemptAt: Long)

    /** Pushes `nextAttemptAt` forward to at least `nextAttemptAt` for all outbox records matching `idPrefix`. */
    @Query("UPDATE dht_outbox SET nextAttemptAt = MAX(nextAttemptAt, :nextAttemptAt) WHERE id LIKE :idPrefix")
    suspend fun deferByIdPrefix(idPrefix: String, nextAttemptAt: Long)

    /** Activates a dormant fallback outbox record (`nextAttemptAt = Long.MAX_VALUE`) so it is published at `now`. */
    @Query("UPDATE dht_outbox SET nextAttemptAt = :now WHERE id = :id AND nextAttemptAt = 9223372036854775807")
    suspend fun activateFallbackIfDormant(id: String, now: Long)

    /** Marks a group message row `id` in `messages` as `SENT_DHT` if still in `SENDING` or `QUEUED_POISSON`. */
    @Query("UPDATE messages SET status = 'SENT_DHT' WHERE id = :id AND status IN ('SENDING', 'QUEUED_POISSON')")
    suspend fun markGroupPublished(id: Long)

    /** Deletes the outbox record with `id`. */
    @Query("DELETE FROM dht_outbox WHERE id = :id")
    suspend fun delete(id: String)

    /** Deletes all outbox records associated with `messageId`. */
    @Query("DELETE FROM dht_outbox WHERE messageId = :messageId")
    suspend fun deleteForMessage(messageId: Long)

    /** Removes outbox records whose `deadline` has passed or whose `remainingAttempts` is exhausted at `now`. */
    @Query("DELETE FROM dht_outbox WHERE deadline <= :now OR remainingAttempts <= 0")
    suspend fun purgeUnavailable(now: Long)
}

/**
 * Room DAO for querying, reserving, and purging per-contact attachment transfer budgets.
 */
@Dao
interface AttachmentBudgetDao {
    /** Finds the budget reservation with transfer/reservation `id`, or `null` if absent. */
    @Query("SELECT * FROM attachment_budgets WHERE id = :id")
    suspend fun find(id: String): AttachmentBudgetReservation?

    /** Finds the incoming attachment descriptor chunk (`chunkIndex = -1`) for transfer `id`, if stored. */
    @Query("SELECT * FROM chunks WHERE transferId = :id AND chunkIndex = -1 LIMIT 1")
    suspend fun findIncomingDescriptor(id: String): ChunkEntity?

    /** Returns the sum of active reserved `records` for `contactId` and direction `outgoing` as of `now`. */
    @Query("SELECT COALESCE(SUM(records), 0) FROM attachment_budgets WHERE contactId = :contactId AND outgoing = :outgoing AND expiresAt > :now")
    suspend fun getReservedRecords(contactId: String, outgoing: Boolean, now: Long): Int

    /** Inserts a new `AttachmentBudgetReservation` row. */
    @Insert
    suspend fun insert(reservation: AttachmentBudgetReservation)

    /** Deletes stored chunks belonging to expired incoming attachment budget reservations as of `now`. */
    @Query("DELETE FROM chunks WHERE transferId IN (SELECT id FROM attachment_budgets WHERE outgoing = 0 AND expiresAt <= :now)")
    suspend fun deleteExpiredIncomingChunks(now: Long)

    /** Deletes attachment budget reservation rows whose `expiresAt` has elapsed as of `now`. */
    @Query("DELETE FROM attachment_budgets WHERE expiresAt <= :now")
    suspend fun deleteExpiredReservations(now: Long)

    /** Atomically deletes expired incoming chunks and their expired budget reservations as of `now`. */
    @Transaction
    suspend fun purgeExpired(now: Long) {
        deleteExpiredIncomingChunks(now)
        deleteExpiredReservations(now)
    }
}
