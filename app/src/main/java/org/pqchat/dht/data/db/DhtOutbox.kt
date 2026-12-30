package org.pqchat.dht.data.db

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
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
    val remainingAttempts: Int,
    /** Minimum shards `k` required before the logical frame is considered published. */
    val requiredShards: Int = 1,
    /** Total shards `n` encoded for this logical frame. */
    val totalShards: Int = 1,
    /** Epoch millisecond timestamp of the first successful PUT for this physical record, or `0`. */
    val publishedAt: Long = 0L,
    /** Optional group recipient member UUID associated with this outbound frame. */
    val recipientId: String? = null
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
            remainingAttempts: Int = 1,
            requiredShards: Int = 1,
            totalShards: Int = 1,
            recipientId: String? = null
        ): DhtOutboxRecord {
            val pair = Ed25519Engine.generateKeyPairFromSeed(seed)
            pair.seed.fill(0)
            require(Ed25519Engine.computeTarget(pair.publicKey).contentEquals(target))
            val signature = Ed25519Engine.sign(seed, Bencode.encodeBep44SignData(value, seq, null))
            return DhtOutboxRecord(
                id = id,
                messageId = messageId,
                target = target,
                value = EncryptedBlob(value, "dht_outbox", id, "value"),
                seq = seq,
                publicKey = pair.publicKey,
                signature = signature,
                packetClass = packetClass,
                nextAttemptAt = nextAttemptAt,
                deadline = deadline,
                remainingAttempts = remainingAttempts,
                requiredShards = requiredShards,
                totalShards = totalShards,
                publishedAt = 0L,
                recipientId = recipientId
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

    /** Records the first successful publish timestamp for outbox row `id`. */
    @Query("UPDATE dht_outbox SET publishedAt = CASE WHEN publishedAt = 0 THEN :now ELSE publishedAt END WHERE id = :id")
    suspend fun markPublished(id: String, now: Long)

    /** Returns RS threshold/progress metadata for all `group-data/` records of `messageId`. */
    @Query("SELECT id, recipientId, requiredShards, totalShards, publishedAt FROM dht_outbox WHERE messageId = :messageId AND id LIKE 'group-data/%'")
    suspend fun getGroupPublishProgressForMessage(messageId: Long): List<GroupOutboxProgressRow>

    /** Returns the maximum configured `totalShards` across outbox records for `messageId`. */
    @Query("SELECT MAX(totalShards) FROM dht_outbox WHERE messageId = :messageId")
    suspend fun getMaxTotalShardsForMessage(messageId: Long): Int?

    /** Returns outbox records belonging to a specific `(messageId, recipientId)` pair. */
    @Query("SELECT * FROM dht_outbox WHERE messageId = :messageId AND recipientId = :recipientId ORDER BY id ASC")
    suspend fun getOutboxRecordsForMessageRecipient(messageId: Long, recipientId: String): List<DhtOutboxRecord>

    /** Deletes outbox records belonging to a specific `(messageId, recipientId)` pair. */
    @Query("DELETE FROM dht_outbox WHERE messageId = :messageId AND recipientId = :recipientId")
    suspend fun deleteForMessageRecipient(messageId: Long, recipientId: String)

    /** Marks a group message row `id` as `PARTIALLY_PUBLISHED` if still sending or queued. */
    @Query("UPDATE messages SET status = 'PARTIALLY_PUBLISHED' WHERE id = :id AND status IN ('SENDING', 'QUEUED_POISSON')")
    suspend fun markGroupPartiallyPublished(id: Long)

    /** Marks a group message row `id` in `messages` as `SENT_DHT` if still sending, queued, or partially published. */
    @Query("UPDATE messages SET status = 'SENT_DHT' WHERE id = :id AND status IN ('SENDING', 'QUEUED_POISSON', 'PARTIALLY_PUBLISHED')")
    suspend fun markGroupPublished(id: Long)

    /** Marks a group message row `id` as `DELIVERED` once every recipient confirms receipt. */
    @Query("UPDATE messages SET status = 'DELIVERED' WHERE id = :id AND status IN ('SENDING', 'QUEUED_POISSON', 'PARTIALLY_PUBLISHED', 'SENT_DHT')")
    suspend fun markGroupDelivered(id: Long)

    /** Deletes the outbox record with `id`. */
    @Query("DELETE FROM dht_outbox WHERE id = :id")
    suspend fun delete(id: String)

    /** Deletes all outbox records associated with `messageId`. */
    @Query("DELETE FROM dht_outbox WHERE messageId = :messageId")
    suspend fun deleteForMessage(messageId: Long)

    /** Deletes all outbox records whose primary-key `id` matches the SQL LIKE pattern `idPrefix`. */
    @Query("DELETE FROM dht_outbox WHERE id LIKE :idPrefix")
    suspend fun deleteByIdPrefix(idPrefix: String)

    /** Removes outbox records whose `deadline` has passed or whose `remainingAttempts` is exhausted at `now`. */
    @Query("DELETE FROM dht_outbox WHERE deadline <= :now OR remainingAttempts <= 0")
    suspend fun purgeUnavailable(now: Long)
}

/** Lightweight projection of group outbox publication progress for threshold evaluation. */
data class GroupOutboxProgressRow(
    /** Outbox row ID (including `/s<index>` shard suffix when RS-coded). */
    val id: String,
    /** Group recipient member UUID, or `null` if self/untargeted. */
    val recipientId: String?,
    /** Minimum shards `k` required before the logical frame is considered published. */
    val requiredShards: Int,
    /** Total shards `n` encoded for this logical frame. */
    val totalShards: Int,
    /** Epoch millisecond timestamp of the first successful PUT, or `0`. */
    val publishedAt: Long
)

/**
 * Tracks publication (`publishStatus`) separately from peer-confirmed receipt (`deliveryStatus`)
 * for each recipient of an outgoing group message.
 */
@Entity(
    tableName = "group_recipient_deliveries",
    primaryKeys = ["messageId", "recipientMemberId"],
    indices = [Index("groupId"), Index("messageId")],
    foreignKeys = [
        ForeignKey(
            entity = MessageEntity::class,
            parentColumns = ["id"],
            childColumns = ["messageId"],
            onDelete = ForeignKey.CASCADE
        )
    ]
)
data class GroupRecipientDeliveryEntity(
    /** Foreign key referencing `messages.id`. */
    val messageId: Long,
    /** UUID of the owning group chat. */
    val groupId: String,
    /** UUID of the target group recipient member. */
    val recipientMemberId: String,
    /** Publication state (`PENDING` or `SENT_DHT`). */
    val publishStatus: String = "PENDING",
    /** Delivery confirmation state (`UNCONFIRMED` or `DELIVERED`). */
    val deliveryStatus: String = "UNCONFIRMED",
    /** Epoch millisecond timestamp when all logical frames for this recipient reached threshold `k`. */
    val publishedAt: Long = 0L,
    /** Epoch millisecond timestamp when recipient receipt was confirmed via signed tombstone. */
    val confirmedAt: Long = 0L
)

/** Room DAO for managing per-recipient group publication and delivery status rows. */
@Dao
interface GroupRecipientDeliveryDao {
    /** Inserts initial pending delivery rows, ignoring conflicts for idempotency. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(rows: List<GroupRecipientDeliveryEntity>)

    /** Returns all recipient tracking rows for `messageId`. */
    @Query("SELECT * FROM group_recipient_deliveries WHERE messageId = :messageId ORDER BY recipientMemberId ASC")
    suspend fun getForMessage(messageId: Long): List<GroupRecipientDeliveryEntity>

    /** Returns rows for `groupId` that have met publish threshold `k` but lack recipient confirmation. */
    @Query("SELECT * FROM group_recipient_deliveries WHERE groupId = :groupId AND publishStatus = 'SENT_DHT' AND deliveryStatus = 'UNCONFIRMED'")
    suspend fun getUnconfirmedPublishedForGroup(groupId: String): List<GroupRecipientDeliveryEntity>

    /** Marks a recipient's frames as published (`SENT_DHT`) without modifying `deliveryStatus`. */
    @Query(
        "UPDATE group_recipient_deliveries SET publishStatus = 'SENT_DHT', " +
            "publishedAt = CASE WHEN publishedAt = 0 THEN :now ELSE publishedAt END " +
            "WHERE messageId = :messageId AND recipientMemberId = :recipientMemberId"
    )
    suspend fun markRecipientPublished(messageId: Long, recipientMemberId: String, now: Long)

    /** Marks a recipient as confirmed `DELIVERED`. */
    @Query(
        "UPDATE group_recipient_deliveries SET deliveryStatus = 'DELIVERED', " +
            "confirmedAt = CASE WHEN confirmedAt = 0 THEN :now ELSE confirmedAt END " +
            "WHERE messageId = :messageId AND recipientMemberId = :recipientMemberId"
    )
    suspend fun markRecipientDelivered(messageId: Long, recipientMemberId: String, now: Long)

    /** Counts total recipient tracking rows for `messageId`. */
    @Query("SELECT COUNT(*) FROM group_recipient_deliveries WHERE messageId = :messageId")
    suspend fun countForMessage(messageId: Long): Int

    /** Counts recipient tracking rows for `messageId` that are not yet `DELIVERED`. */
    @Query("SELECT COUNT(*) FROM group_recipient_deliveries WHERE messageId = :messageId AND deliveryStatus != 'DELIVERED'")
    suspend fun countUndeliveredForMessage(messageId: Long): Int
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
