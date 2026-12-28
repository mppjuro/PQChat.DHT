package org.pqchat.dht.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Room database for `PQChat.DHT` storing contacts, encrypted messages, attachment chunks,
 * group state, DHT outbox records, node cache, and restored pairing prompts.
 */
@Database(
    entities = [
        ContactEntity::class,
        MessageEntity::class,
        ChunkEntity::class,
        PendingChunkTransferEntity::class,
        DhtNodeCacheEntity::class,
        PendingRekeyOfferEntity::class,
        SkippedKeyEntity::class,
        GroupEntity::class,
        GroupMemberEntity::class,
        PollEntity::class,
        PollVoteEntity::class,
        DhtOutboxRecord::class,
        AttachmentBudgetReservation::class,
        RestoredPeer::class,
        DirectSignatureKey::class,
        GroupRecipientDeliveryEntity::class,
        RevocationRecoveryBindingEntity::class,
        LocalRevocationKeyEntity::class
    ],
    version = 24,
    exportSchema = true
)
@TypeConverters(KeystoreConverters::class)
abstract class AppDatabase : RoomDatabase() {
    /** Returns the DAO for 1-on-1 contacts and ratchet state. */
    abstract fun contactDao(): ContactDao

    /** Returns the DAO for direct and group messages. */
    abstract fun messageDao(): MessageDao

    /** Returns the DAO for multi-chunk attachment storage and resumption state. */
    abstract fun chunkDao(): ChunkDao

    /** Returns the DAO for the cached Mainline DHT bootstrap/routing nodes. */
    abstract fun dhtNodeCacheDao(): DhtNodeCacheDao

    /** Returns the DAO for in-flight post-quantum rekey offers. */
    abstract fun pendingRekeyOfferDao(): PendingRekeyOfferDao

    /** Returns the DAO for skipped out-of-order ratchet message keys. */
    abstract fun skippedKeyDao(): SkippedKeyDao

    /** Returns the DAO for group chat metadata and outbound sender chains. */
    abstract fun groupDao(): GroupDao

    /** Returns the DAO for group membership and per-member inbound chains. */
    abstract fun groupMemberDao(): GroupMemberDao

    /** Returns the DAO for group polls and votes. */
    abstract fun pollDao(): PollDao

    /** Returns the DAO for scheduled outbound BEP-44 DHT records. */
    abstract fun dhtOutboxDao(): DhtOutboxDao

    /** Returns the DAO for per-contact attachment upload/download budget reservations. */
    abstract fun attachmentBudgetDao(): AttachmentBudgetDao

    /** Returns the DAO for restored pairing prompts pending reconnection. */
    abstract fun restoredPeerDao(): RestoredPeerDao

    /** Returns the DAO for row-bound SQIsign signing keys and peer pins. */
    abstract fun directSignatureKeyDao(): DirectSignatureKeyDao

    /** Returns the DAO for per-recipient group publication and delivery status rows. */
    abstract fun groupRecipientDeliveryDao(): GroupRecipientDeliveryDao

    /** Returns the DAO for persistent revocation recovery bindings and local dedicated revocation keys. */
    abstract fun revocationRecoveryBindingDao(): RevocationRecoveryBindingDao

    /** Database singleton factory and schema migration definitions. */
    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        /** Adds `status`, `retryCount`, and `lastAttemptTimestamp` columns to `messages`. */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN status TEXT NOT NULL DEFAULT 'CONFIRMED_DHT'")
                db.execSQL("ALTER TABLE messages ADD COLUMN retryCount INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN lastAttemptTimestamp INTEGER NOT NULL DEFAULT 0")
            }
        }

        /** Adds `rekeyEpoch` to `contacts` and creates the `pending_rekey_offers` table. */
        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE contacts ADD COLUMN rekeyEpoch INTEGER NOT NULL DEFAULT 0")
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_rekey_offers (
                        contactId TEXT NOT NULL PRIMARY KEY,
                        epoch INTEGER NOT NULL,
                        skNew BLOB NOT NULL,
                        pkNew BLOB NOT NULL,
                        offerSeqNum INTEGER NOT NULL,
                        createdAt INTEGER NOT NULL
                    )
                """.trimIndent())
            }
        }

        /** Adds sliding-window replay bitmap columns, `seqEpoch` indexing, and the `skipped_keys` table. */
        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE contacts ADD COLUMN receivedBitmapBase INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE contacts ADD COLUMN receivedBitmap BLOB NOT NULL DEFAULT (zeroblob(128))")
                db.execSQL("ALTER TABLE messages ADD COLUMN seqEpoch INTEGER NOT NULL DEFAULT 0")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_contactId_seqEpoch_seqNum ON messages (contactId, seqEpoch, seqNum)")
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS skipped_keys (
                        contactId TEXT NOT NULL,
                        slotIndex INTEGER NOT NULL,
                        msgKey BLOB NOT NULL,
                        target BLOB NOT NULL,
                        edPrivateKeySeed BLOB NOT NULL,
                        createdAt INTEGER NOT NULL,
                        expiresAt INTEGER NOT NULL,
                        PRIMARY KEY (contactId, slotIndex)
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_skipped_keys_expiresAt ON skipped_keys (expiresAt)")
            }
        }

        /** Adds `isInitiator`, `sas`, and `fingerprint` columns to `contacts`. */
        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE contacts ADD COLUMN isInitiator INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE contacts ADD COLUMN sas TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE contacts ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''")
            }
        }

        /** Adds ACK and slot metadata columns (`ackTarget`, `ackRatchetKey`, `slotTarget`, `slotEdSeed`) to `messages`. */
        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN ackTarget BLOB")
                db.execSQL("ALTER TABLE messages ADD COLUMN ackRatchetKey BLOB")
                db.execSQL("ALTER TABLE messages ADD COLUMN slotTarget BLOB")
                db.execSQL("ALTER TABLE messages ADD COLUMN slotEdSeed BLOB")
            }
        }

        /** Encrypts existing `skipped_keys`, `pending_rekey_offers`, and `chunks` sensitive columns at rest with Keystore. */
        val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // 1. Encrypt existing plain data in skipped_keys (msgKey, edPrivateKeySeed)
                val cursorSkipped = db.query("SELECT contactId, slotIndex, msgKey, edPrivateKeySeed FROM skipped_keys")
                while (cursorSkipped.moveToNext()) {
                    val contactId = cursorSkipped.getString(0)
                    val slotIndex = cursorSkipped.getInt(1)
                    val msgKey = cursorSkipped.getBlob(2)
                    val edPrivateKeySeed = cursorSkipped.getBlob(3)
                    val rowId = "${contactId}_${slotIndex}"
                    val encMsgKey = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(msgKey, "skipped_keys", rowId)
                    val encEdSeed = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(edPrivateKeySeed, "skipped_keys", rowId)
                    if (encMsgKey != null && encEdSeed != null) {
                        db.execSQL(
                            "UPDATE skipped_keys SET msgKey = ?, edPrivateKeySeed = ? WHERE contactId = ? AND slotIndex = ?",
                            arrayOf(encMsgKey, encEdSeed, contactId, slotIndex)
                        )
                    }
                }
                cursorSkipped.close()

                // 2. Encrypt existing plain data in pending_rekey_offers (skNew)
                val cursorOffers = db.query("SELECT contactId, skNew FROM pending_rekey_offers")
                while (cursorOffers.moveToNext()) {
                    val contactId = cursorOffers.getString(0)
                    val skNew = cursorOffers.getBlob(1)
                    val encSkNew = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(skNew, "pending_rekey_offers", contactId)
                    if (encSkNew != null) {
                        db.execSQL(
                            "UPDATE pending_rekey_offers SET skNew = ? WHERE contactId = ?",
                            arrayOf(encSkNew, contactId)
                        )
                    }
                }
                cursorOffers.close()

                // 3. Encrypt existing plain data in chunks (data)
                val cursorChunks = db.query("SELECT transferId, chunkIndex, data FROM chunks")
                while (cursorChunks.moveToNext()) {
                    val transferId = cursorChunks.getString(0)
                    val chunkIndex = cursorChunks.getInt(1)
                    val data = cursorChunks.getBlob(2)
                    val rowId = "${transferId}_${chunkIndex}"
                    val encData = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(data, "chunks", rowId)
                    if (encData != null) {
                        db.execSQL(
                            "UPDATE chunks SET data = ? WHERE transferId = ? AND chunkIndex = ?",
                            arrayOf(encData, transferId, chunkIndex)
                        )
                    }
                }
                cursorChunks.close()
            }
        }

        /** Adds the `isVerified` SAS verification flag to `contacts`. */
        val MIGRATION_7_8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE contacts ADD COLUMN isVerified INTEGER NOT NULL DEFAULT 0")
            }
        }

        /** Creates the `pending_chunk_transfers` table and its indices for resumable multi-chunk transfers. */
        val MIGRATION_8_9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_chunk_transfers (
                        transferId TEXT NOT NULL PRIMARY KEY,
                        contactId TEXT NOT NULL,
                        seqNum INTEGER NOT NULL,
                        totalChunks INTEGER NOT NULL,
                        missingIndices TEXT NOT NULL,
                        baseEdSeed BLOB NOT NULL,
                        baseMsgKey BLOB NOT NULL,
                        direction TEXT NOT NULL,
                        isSelf INTEGER NOT NULL DEFAULT 0,
                        ackNum INTEGER NOT NULL DEFAULT 0,
                        timestampUTC INTEGER NOT NULL,
                        createdAt INTEGER NOT NULL,
                        expiresAt INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_chunk_transfers_contactId ON pending_chunk_transfers (contactId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_chunk_transfers_expiresAt ON pending_chunk_transfers (expiresAt)")
            }
        }

        /** Creates `groups` and `group_members` tables and adds sender identity columns to `messages`. */
        val MIGRATION_9_10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS groups (
                        groupId TEXT NOT NULL PRIMARY KEY,
                        groupName TEXT NOT NULL,
                        myMemberId TEXT NOT NULL,
                        myChainKeyOut BLOB NOT NULL,
                        myCounterOut INTEGER NOT NULL,
                        groupEpoch INTEGER NOT NULL DEFAULT 0,
                        createdAt INTEGER NOT NULL,
                        lastActive INTEGER NOT NULL,
                        isActive INTEGER NOT NULL DEFAULT 1
                    )
                """.trimIndent())
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS group_members (
                        groupId TEXT NOT NULL,
                        memberId TEXT NOT NULL,
                        contactId TEXT,
                        memberName TEXT NOT NULL,
                        chainKeyIn BLOB NOT NULL,
                        counterIn INTEGER NOT NULL,
                        receivedBitmapBase INTEGER NOT NULL DEFAULT 0,
                        receivedBitmap BLOB NOT NULL,
                        joinedAt INTEGER NOT NULL,
                        isActive INTEGER NOT NULL DEFAULT 1,
                        PRIMARY KEY (groupId, memberId)
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_members_groupId ON group_members (groupId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_members_contactId ON group_members (contactId)")
                db.execSQL("ALTER TABLE messages ADD COLUMN senderMemberId TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN senderName TEXT")
            }
        }

        /** Upgrades sensitive columns across all tables to `MAGIC_ROW_BOUND_V2` row- and column-bound Keystore AAD. */
        val MIGRATION_10_11 = object : Migration(10, 11) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // 1. Re-encrypt contacts:
                // - chainKeyOut and chainKeyIn from v1 (table+id) to v2 (table+id+column)
                // - encrypt plain metadata fields: name, sas, fingerprint
                val cursorContacts = db.query("SELECT id, name, chainKeyOut, chainKeyIn, sas, fingerprint FROM contacts")
                while (cursorContacts.moveToNext()) {
                    val id = cursorContacts.getString(0)
                    val rawName = cursorContacts.getString(1) ?: ""
                    val oldChainKeyOut = cursorContacts.getBlob(2)
                    val oldChainKeyIn = cursorContacts.getBlob(3)
                    val rawSas = cursorContacts.getString(4) ?: ""
                    val rawFingerprint = cursorContacts.getString(5) ?: ""

                    val plainChainKeyOut = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldChainKeyOut, "contacts", id) ?: oldChainKeyOut
                    } catch (_: Throwable) { oldChainKeyOut }
                    val plainChainKeyIn = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldChainKeyIn, "contacts", id) ?: oldChainKeyIn
                    } catch (_: Throwable) { oldChainKeyIn }

                    val newChainKeyOut = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainChainKeyOut, "contacts", id, "chainKeyOut")
                    val newChainKeyIn = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainChainKeyIn, "contacts", id, "chainKeyIn")

                    val encName = org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawName, "contacts", id, "name")
                    val encSas = org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawSas, "contacts", id, "sas")
                    val encFingerprint = org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawFingerprint, "contacts", id, "fingerprint")

                    db.execSQL(
                        "UPDATE contacts SET name = ?, chainKeyOut = ?, chainKeyIn = ?, sas = ?, fingerprint = ? WHERE id = ?",
                        arrayOf(encName, newChainKeyOut, newChainKeyIn, encSas, encFingerprint, id)
                    )
                }
                cursorContacts.close()

                // 2. Re-encrypt groups:
                // - groupName (plain text -> v2 EncryptedText)
                // - myChainKeyOut -> v2 ("groups", groupId, "myChainKeyOut")
                val cursorGroups = db.query("SELECT groupId, groupName, myChainKeyOut FROM groups")
                while (cursorGroups.moveToNext()) {
                    val groupId = cursorGroups.getString(0)
                    val rawGroupName = cursorGroups.getString(1) ?: ""
                    val oldKeyOut = cursorGroups.getBlob(2)

                    val plainKeyOut = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldKeyOut, "groups", groupId) ?: oldKeyOut
                    } catch (_: Throwable) { oldKeyOut }

                    val newKeyOut = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainKeyOut, "groups", groupId, "myChainKeyOut")
                    val encGroupName = org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawGroupName, "groups", groupId, "groupName")

                    db.execSQL(
                        "UPDATE groups SET groupName = ?, myChainKeyOut = ? WHERE groupId = ?",
                        arrayOf(encGroupName, newKeyOut, groupId)
                    )
                }
                cursorGroups.close()

                // 3. Re-encrypt group_members:
                // - memberName (plain text -> v2 EncryptedText)
                // - chainKeyIn -> v2 ("group_members", "${groupId}_${memberId}", "chainKeyIn")
                val cursorMembers = db.query("SELECT groupId, memberId, memberName, chainKeyIn FROM group_members")
                while (cursorMembers.moveToNext()) {
                    val groupId = cursorMembers.getString(0)
                    val memberId = cursorMembers.getString(1)
                    val rawMemberName = cursorMembers.getString(2) ?: ""
                    val oldKeyIn = cursorMembers.getBlob(3)
                    val rowId = "${groupId}_${memberId}"

                    val plainKeyIn = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldKeyIn, "group_members", rowId) ?: oldKeyIn
                    } catch (_: Throwable) { oldKeyIn }

                    val newKeyIn = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainKeyIn, "group_members", rowId, "chainKeyIn")
                    val encMemberName = org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawMemberName, "group_members", rowId, "memberName")

                    db.execSQL(
                        "UPDATE group_members SET memberName = ?, chainKeyIn = ? WHERE groupId = ? AND memberId = ?",
                        arrayOf(encMemberName, newKeyIn, groupId, memberId)
                    )
                }
                cursorMembers.close()

                // 4. Re-encrypt messages:
                // - bind textContent, imageBytes, ackRatchetKey, slotEdSeed, senderMemberId, senderName
                //   to rowId: "${contactId}_${seqEpoch}_${seqNum}_${isOutgoing}" and column name
                val cursorMessages = db.query("SELECT id, contactId, isOutgoing, seqEpoch, seqNum, textContent, imageBytes, ackRatchetKey, slotEdSeed, senderMemberId, senderName FROM messages")
                while (cursorMessages.moveToNext()) {
                    val id = cursorMessages.getLong(0)
                    val contactId = cursorMessages.getString(1)
                    val isOutgoing = cursorMessages.getInt(2) != 0
                    val seqEpoch = cursorMessages.getInt(3)
                    val seqNum = cursorMessages.getInt(4)
                    val oldTextContent = cursorMessages.getString(5)
                    val oldImageBytes = cursorMessages.getBlob(6)
                    val oldAckRatchetKey = cursorMessages.getBlob(7)
                    val oldSlotEdSeed = cursorMessages.getBlob(8)
                    val rawSenderMemberId = cursorMessages.getString(9)
                    val rawSenderName = cursorMessages.getString(10)

                    val newRowId = MessageEntity.computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing)

                    val newTextContentHex = if (oldTextContent != null) {
                        val plainText = try {
                            org.pqchat.dht.crypto.KeystoreCrypto.decryptString(oldTextContent) ?: oldTextContent
                        } catch (_: Throwable) { oldTextContent }
                        org.pqchat.dht.crypto.KeystoreCrypto.encryptString(plainText, "messages", newRowId, "textContent")
                    } else null

                    val newImageBytes = if (oldImageBytes != null) {
                        val plainImg = try {
                            org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldImageBytes) ?: oldImageBytes
                        } catch (_: Throwable) { oldImageBytes }
                        org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainImg, "messages", newRowId, "imageBytes")
                    } else null

                    val newAckRatchetKey = if (oldAckRatchetKey != null) {
                        val plainAck = try {
                            org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldAckRatchetKey) ?: oldAckRatchetKey
                        } catch (_: Throwable) { oldAckRatchetKey }
                        org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainAck, "messages", newRowId, "ackRatchetKey")
                    } else null

                    val newSlotEdSeed = if (oldSlotEdSeed != null) {
                        val plainSlot = try {
                            org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldSlotEdSeed) ?: oldSlotEdSeed
                        } catch (_: Throwable) { oldSlotEdSeed }
                        org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainSlot, "messages", newRowId, "slotEdSeed")
                    } else null

                    val encSenderMemberId = if (rawSenderMemberId != null) {
                        org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawSenderMemberId, "messages", newRowId, "senderMemberId")
                    } else null

                    val encSenderName = if (rawSenderName != null) {
                        org.pqchat.dht.crypto.KeystoreCrypto.encryptString(rawSenderName, "messages", newRowId, "senderName")
                    } else null

                    db.execSQL(
                        "UPDATE messages SET textContent = ?, imageBytes = ?, ackRatchetKey = ?, slotEdSeed = ?, senderMemberId = ?, senderName = ? WHERE id = ?",
                        arrayOf(newTextContentHex, newImageBytes, newAckRatchetKey, newSlotEdSeed, encSenderMemberId, encSenderName, id)
                    )
                }
                cursorMessages.close()

                // 5. Re-encrypt skipped_keys:
                // msgKey and edPrivateKeySeed with column binding
                val cursorSkipped = db.query("SELECT contactId, slotIndex, msgKey, edPrivateKeySeed FROM skipped_keys")
                while (cursorSkipped.moveToNext()) {
                    val contactId = cursorSkipped.getString(0)
                    val slotIndex = cursorSkipped.getInt(1)
                    val oldMsgKey = cursorSkipped.getBlob(2)
                    val oldEdSeed = cursorSkipped.getBlob(3)
                    val rowId = "${contactId}_${slotIndex}"

                    val plainMsgKey = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldMsgKey, "skipped_keys", rowId) ?: oldMsgKey
                    } catch (_: Throwable) { oldMsgKey }
                    val plainEdSeed = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldEdSeed, "skipped_keys", rowId) ?: oldEdSeed
                    } catch (_: Throwable) { oldEdSeed }

                    val newMsgKey = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainMsgKey, "skipped_keys", rowId, "msgKey")
                    val newEdSeed = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainEdSeed, "skipped_keys", rowId, "edPrivateKeySeed")

                    db.execSQL(
                        "UPDATE skipped_keys SET msgKey = ?, edPrivateKeySeed = ? WHERE contactId = ? AND slotIndex = ?",
                        arrayOf(newMsgKey, newEdSeed, contactId, slotIndex)
                    )
                }
                cursorSkipped.close()

                // 6. Re-encrypt pending_rekey_offers:
                // skNew with column binding "skNew"
                val cursorOffers = db.query("SELECT contactId, skNew FROM pending_rekey_offers")
                while (cursorOffers.moveToNext()) {
                    val contactId = cursorOffers.getString(0)
                    val oldSkNew = cursorOffers.getBlob(1)

                    val plainSkNew = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldSkNew, "pending_rekey_offers", contactId) ?: oldSkNew
                    } catch (_: Throwable) { oldSkNew }

                    val newSkNew = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainSkNew, "pending_rekey_offers", contactId, "skNew")

                    db.execSQL(
                        "UPDATE pending_rekey_offers SET skNew = ? WHERE contactId = ?",
                        arrayOf(newSkNew, contactId)
                    )
                }
                cursorOffers.close()

                // 7. Re-encrypt chunks:
                // data with column binding "data"
                val cursorChunks = db.query("SELECT transferId, chunkIndex, data FROM chunks")
                while (cursorChunks.moveToNext()) {
                    val transferId = cursorChunks.getString(0)
                    val chunkIndex = cursorChunks.getInt(1)
                    val oldData = cursorChunks.getBlob(2)
                    val rowId = "${transferId}_${chunkIndex}"

                    val plainData = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldData, "chunks", rowId) ?: oldData
                    } catch (_: Throwable) { oldData }

                    val newData = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainData, "chunks", rowId, "data")

                    db.execSQL(
                        "UPDATE chunks SET data = ? WHERE transferId = ? AND chunkIndex = ?",
                        arrayOf(newData, transferId, chunkIndex)
                    )
                }
                cursorChunks.close()

                // 8. Re-encrypt pending_chunk_transfers:
                // baseEdSeed and baseMsgKey with column names
                val cursorPendingTransfers = db.query("SELECT transferId, baseEdSeed, baseMsgKey FROM pending_chunk_transfers")
                while (cursorPendingTransfers.moveToNext()) {
                    val transferId = cursorPendingTransfers.getString(0)
                    val oldEdSeed = cursorPendingTransfers.getBlob(1)
                    val oldMsgKey = cursorPendingTransfers.getBlob(2)

                    val plainEdSeed = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldEdSeed, "pending_chunk_transfers", "${transferId}_seed") ?: oldEdSeed
                    } catch (_: Throwable) { oldEdSeed }
                    val plainMsgKey = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldMsgKey, "pending_chunk_transfers", "${transferId}_key") ?: oldMsgKey
                    } catch (_: Throwable) { oldMsgKey }

                    val newEdSeed = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainEdSeed, "pending_chunk_transfers", "${transferId}_seed", "baseEdSeed")
                    val newMsgKey = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainMsgKey, "pending_chunk_transfers", "${transferId}_key", "baseMsgKey")

                    db.execSQL(
                        "UPDATE pending_chunk_transfers SET baseEdSeed = ?, baseMsgKey = ? WHERE transferId = ?",
                        arrayOf(newEdSeed, newMsgKey, transferId)
                    )
                }
                cursorPendingTransfers.close()
            }
        }

        /** Adds `ephemeralTtlSeconds`, `expiresAtTimestamp`, and its index to `messages`. */
        val MIGRATION_11_12 = object : Migration(11, 12) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN ephemeralTtlSeconds INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN expiresAtTimestamp INTEGER")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_expiresAtTimestamp ON messages (expiresAtTimestamp)")
            }
        }

        /** Adds the `reaction` column to `messages`. */
        val MIGRATION_12_13 = object : Migration(12, 13) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN reaction TEXT")
            }
        }

        /** Encrypts message expiration/reaction fields, `pending_chunk_transfers.missingIndices`, and column-bound chunk data. */
        val MIGRATION_13_14 = object : Migration(13, 14) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // 1. Recreate messages table with TEXT columns for ephemeralTtlSeconds, expiresAtTimestamp, reaction
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS messages_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        contactId TEXT NOT NULL,
                        isOutgoing INTEGER NOT NULL,
                        seqEpoch INTEGER NOT NULL,
                        seqNum INTEGER NOT NULL,
                        ackNum INTEGER NOT NULL,
                        timestamp INTEGER NOT NULL,
                        textContent TEXT,
                        imageBytes BLOB,
                        status TEXT NOT NULL,
                        retryCount INTEGER NOT NULL,
                        lastAttemptTimestamp INTEGER NOT NULL,
                        ackTarget BLOB,
                        ackRatchetKey BLOB,
                        slotTarget BLOB,
                        slotEdSeed BLOB,
                        senderMemberId TEXT,
                        senderName TEXT,
                        ephemeralTtlSeconds TEXT NOT NULL,
                        expiresAtTimestamp TEXT,
                        reaction TEXT
                    )
                """.trimIndent())

                val converters = KeystoreConverters()

                val cursorMessages = db.query("""
                    SELECT id, contactId, isOutgoing, seqEpoch, seqNum, ackNum, timestamp,
                           textContent, imageBytes, status, retryCount, lastAttemptTimestamp,
                           ackTarget, ackRatchetKey, slotTarget, slotEdSeed,
                           senderMemberId, senderName, ephemeralTtlSeconds, expiresAtTimestamp, reaction
                    FROM messages
                """.trimIndent())

                while (cursorMessages.moveToNext()) {
                    val id = cursorMessages.getLong(0)
                    val contactId = cursorMessages.getString(1)
                    val isOutgoing = cursorMessages.getInt(2)
                    val seqEpoch = cursorMessages.getInt(3)
                    val seqNum = cursorMessages.getInt(4)
                    val ackNum = cursorMessages.getInt(5)
                    val timestamp = cursorMessages.getLong(6)
                    val textContent = if (cursorMessages.isNull(7)) null else cursorMessages.getString(7)
                    val imageBytes = if (cursorMessages.isNull(8)) null else cursorMessages.getBlob(8)
                    val status = cursorMessages.getString(9)
                    val retryCount = cursorMessages.getInt(10)
                    val lastAttemptTimestamp = cursorMessages.getLong(11)
                    val ackTarget = if (cursorMessages.isNull(12)) null else cursorMessages.getBlob(12)
                    val ackRatchetKey = if (cursorMessages.isNull(13)) null else cursorMessages.getBlob(13)
                    val slotTarget = if (cursorMessages.isNull(14)) null else cursorMessages.getBlob(14)
                    val slotEdSeed = if (cursorMessages.isNull(15)) null else cursorMessages.getBlob(15)
                    val senderMemberId = if (cursorMessages.isNull(16)) null else cursorMessages.getString(16)
                    val senderName = if (cursorMessages.isNull(17)) null else cursorMessages.getString(17)

                    val ephemeralTtlRaw = if (cursorMessages.isNull(18)) 0L else cursorMessages.getLong(18)
                    val expiresAtRaw = if (cursorMessages.isNull(19)) null else cursorMessages.getLong(19)
                    val reactionRaw = if (cursorMessages.isNull(20)) null else cursorMessages.getString(20)

                    val rowId = MessageEntity.computeMessageRowId(contactId, seqEpoch, seqNum, isOutgoing != 0)

                    val encEphemeralTtlHex = converters.toDatabaseLong(
                        EncryptedLong(ephemeralTtlRaw, "messages", rowId, "ephemeralTtlSeconds")
                    )!!

                    val encExpiresAtHex = expiresAtRaw?.let {
                        converters.toDatabaseLong(
                            EncryptedLong(it, "messages", rowId, "expiresAtTimestamp")
                        )
                    }

                    val encReactionHex = reactionRaw?.let {
                        val plainReaction = try {
                            val dec = org.pqchat.dht.crypto.KeystoreCrypto.decryptString(it, "messages", rowId, "reaction")
                            dec ?: it
                        } catch (_: Throwable) {
                            it
                        }
                        converters.toDatabaseText(
                            EncryptedText(plainReaction, "messages", rowId, "reaction")
                        )
                    }

                    db.execSQL("""
                        INSERT INTO messages_new (
                            id, contactId, isOutgoing, seqEpoch, seqNum, ackNum, timestamp,
                            textContent, imageBytes, status, retryCount, lastAttemptTimestamp,
                            ackTarget, ackRatchetKey, slotTarget, slotEdSeed,
                            senderMemberId, senderName, ephemeralTtlSeconds, expiresAtTimestamp, reaction
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(), arrayOf(
                        id, contactId, isOutgoing, seqEpoch, seqNum, ackNum, timestamp,
                        textContent, imageBytes, status, retryCount, lastAttemptTimestamp,
                        ackTarget, ackRatchetKey, slotTarget, slotEdSeed,
                        senderMemberId, senderName, encEphemeralTtlHex, encExpiresAtHex, encReactionHex
                    ))
                }
                cursorMessages.close()

                db.execSQL("DROP TABLE messages")
                db.execSQL("ALTER TABLE messages_new RENAME TO messages")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_contactId_seqEpoch_seqNum ON messages (contactId, seqEpoch, seqNum)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_timestamp ON messages (timestamp)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_expiresAtTimestamp ON messages (expiresAtTimestamp)")

                // 2. Encrypt missingIndices in pending_chunk_transfers
                val cursorTransfers = db.query("SELECT transferId, missingIndices FROM pending_chunk_transfers")
                while (cursorTransfers.moveToNext()) {
                    val transferId = cursorTransfers.getString(0)
                    val rawMissing = cursorTransfers.getString(1)
                    val plainMissing = try {
                        val dec = org.pqchat.dht.crypto.KeystoreCrypto.decryptString(rawMissing, "pending_chunk_transfers", transferId, "missingIndices")
                        dec ?: rawMissing
                    } catch (_: Throwable) {
                        rawMissing
                    }
                    val encMissingHex = converters.toDatabaseText(
                        EncryptedText(plainMissing, "pending_chunk_transfers", transferId, "missingIndices")
                    )
                    db.execSQL(
                        "UPDATE pending_chunk_transfers SET missingIndices = ? WHERE transferId = ?",
                        arrayOf(encMissingHex, transferId)
                    )
                }
                cursorTransfers.close()

                // 3. Ensure chunks.data is encrypted with MAGIC_ROW_BOUND_V2 (table+id+column)
                val cursorChunks = db.query("SELECT transferId, chunkIndex, data FROM chunks")
                while (cursorChunks.moveToNext()) {
                    val transferId = cursorChunks.getString(0)
                    val chunkIndex = cursorChunks.getInt(1)
                    val oldData = cursorChunks.getBlob(2)
                    val rowId = "${transferId}_${chunkIndex}"

                    val plainData = try {
                        org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldData, "chunks", rowId, "data") ?: oldData
                    } catch (_: Throwable) {
                        try {
                            org.pqchat.dht.crypto.KeystoreCrypto.decrypt(oldData, "chunks", rowId) ?: oldData
                        } catch (_: Throwable) {
                            oldData
                        }
                    }

                    val newData = org.pqchat.dht.crypto.KeystoreCrypto.encrypt(plainData, "chunks", rowId, "data")
                    db.execSQL(
                        "UPDATE chunks SET data = ? WHERE transferId = ? AND chunkIndex = ?",
                        arrayOf(newData, transferId, chunkIndex)
                    )
                }
                cursorChunks.close()
            }
        }

        /** Adds `voiceBytes` and `voiceDurationMs` columns to `messages` for LPC-10 voice notes. */
        val MIGRATION_14_15 = object : Migration(14, 15) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN voiceBytes BLOB")
                db.execSQL("ALTER TABLE messages ADD COLUMN voiceDurationMs INTEGER NOT NULL DEFAULT 0")
            }
        }

        /** Adds `pollId` to `messages` and creates the `polls` and `poll_votes` tables. */
        val MIGRATION_15_16 = object : Migration(15, 16) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN pollId TEXT")
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS polls (
                        pollId TEXT NOT NULL PRIMARY KEY,
                        groupId TEXT NOT NULL,
                        creatorMemberId TEXT NOT NULL,
                        creatorName TEXT NOT NULL,
                        question TEXT NOT NULL,
                        optionsJson TEXT NOT NULL,
                        isMultiChoice INTEGER NOT NULL,
                        expirationTimestamp INTEGER NOT NULL,
                        createdAt INTEGER NOT NULL,
                        isClosed INTEGER NOT NULL DEFAULT 0
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_polls_groupId ON polls (groupId)")
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS poll_votes (
                        pollId TEXT NOT NULL,
                        memberId TEXT NOT NULL,
                        memberName TEXT NOT NULL,
                        selectedBitmask INTEGER NOT NULL,
                        voteTimestamp INTEGER NOT NULL,
                        PRIMARY KEY (pollId, memberId)
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_poll_votes_pollId ON poll_votes (pollId)")
            }
        }

        /** Re-encrypts `polls` and recreates `poll_votes` with `MAGIC_ROW_BOUND_V2` encrypted vote fields. */
        val MIGRATION_16_17 = object : Migration(16, 17) {
            override fun migrate(db: SupportSQLiteDatabase) {
                val converters = KeystoreConverters()

                fun decryptIfV2Hex(hex: String, table: String, rowId: String, col: String): String {
                    return try {
                        val raw = org.pqchat.dht.crypto.KeystoreCrypto.decryptString(hex, table, rowId, col)
                        raw ?: hex
                    } catch (_: Throwable) {
                        hex
                    }
                }

                // 1. Re-encrypt sensitive columns in `polls` using MAGIC_ROW_BOUND_V2 (table+id+column)
                val cursorPolls = db.query(
                    "SELECT pollId, creatorMemberId, creatorName, question, optionsJson FROM polls"
                )
                while (cursorPolls.moveToNext()) {
                    val pollId = cursorPolls.getString(0)
                    val plainCreatorId = decryptIfV2Hex(cursorPolls.getString(1), "polls", pollId, "creatorMemberId")
                    val plainCreatorName = decryptIfV2Hex(cursorPolls.getString(2), "polls", pollId, "creatorName")
                    val plainQuestion = decryptIfV2Hex(cursorPolls.getString(3), "polls", pollId, "question")
                    val plainOptionsJson = decryptIfV2Hex(cursorPolls.getString(4), "polls", pollId, "optionsJson")

                    val encCreatorId = converters.toDatabaseText(EncryptedText(plainCreatorId, "polls", pollId, "creatorMemberId"))!!
                    val encCreatorName = converters.toDatabaseText(EncryptedText(plainCreatorName, "polls", pollId, "creatorName"))!!
                    val encQuestion = converters.toDatabaseText(EncryptedText(plainQuestion, "polls", pollId, "question"))!!
                    val encOptionsJson = converters.toDatabaseText(EncryptedText(plainOptionsJson, "polls", pollId, "optionsJson"))!!

                    db.execSQL(
                        "UPDATE polls SET creatorMemberId = ?, creatorName = ?, question = ?, optionsJson = ? WHERE pollId = ?",
                        arrayOf(encCreatorId, encCreatorName, encQuestion, encOptionsJson, pollId)
                    )
                }
                cursorPolls.close()

                // 2. Recreate `poll_votes` with TEXT columns for encrypted memberName, selectedBitmask, voteTimestamp
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS poll_votes_new (
                        pollId TEXT NOT NULL,
                        memberId TEXT NOT NULL,
                        memberName TEXT NOT NULL,
                        selectedBitmask TEXT NOT NULL,
                        voteTimestamp TEXT NOT NULL,
                        PRIMARY KEY (pollId, memberId)
                    )
                """.trimIndent())

                val cursorVotes = db.query(
                    "SELECT pollId, memberId, memberName, selectedBitmask, voteTimestamp FROM poll_votes"
                )
                while (cursorVotes.moveToNext()) {
                    val pollId = cursorVotes.getString(0)
                    val memberId = cursorVotes.getString(1)
                    val voteRowId = PollVoteEntity.computeVoteRowId(pollId, memberId)
                    val plainMemberName = decryptIfV2Hex(cursorVotes.getString(2), "poll_votes", voteRowId, "memberName")
                    val bitmaskVal = cursorVotes.getLong(3)
                    val voteTsVal = cursorVotes.getLong(4)

                    val encMemberName = converters.toDatabaseText(
                        EncryptedText(plainMemberName, "poll_votes", voteRowId, "memberName")
                    )!!
                    val encBitmask = converters.toDatabaseLong(
                        EncryptedLong(bitmaskVal, "poll_votes", voteRowId, "selectedBitmask")
                    )!!
                    val encVoteTs = converters.toDatabaseLong(
                        EncryptedLong(voteTsVal, "poll_votes", voteRowId, "voteTimestamp")
                    )!!

                    db.execSQL(
                        "INSERT INTO poll_votes_new (pollId, memberId, memberName, selectedBitmask, voteTimestamp) VALUES (?, ?, ?, ?, ?)",
                        arrayOf(pollId, memberId, encMemberName, encBitmask, encVoteTs)
                    )
                }
                cursorVotes.close()

                db.execSQL("DROP TABLE poll_votes")
                db.execSQL("ALTER TABLE poll_votes_new RENAME TO poll_votes")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_poll_votes_pollId ON poll_votes (pollId)")
            }
        }

        /** Adds ratchet resynchronization root keys to `contacts` and reply-reference columns to `messages`. */
        val MIGRATION_17_18 = object : Migration(17, 18) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE contacts ADD COLUMN resyncRootKeyOut BLOB")
                db.execSQL("ALTER TABLE contacts ADD COLUMN resyncRootKeyIn BLOB")
                db.execSQL("ALTER TABLE messages ADD COLUMN replyToSeqEpoch TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN replyToSeqNum TEXT")
            }
        }

        /** Creates the `dht_outbox` and `attachment_budgets` tables and their indices. */
        val MIGRATION_18_19 = object : Migration(18, 19) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("""
                    CREATE TABLE dht_outbox (
                        id TEXT NOT NULL PRIMARY KEY, messageId INTEGER, target BLOB NOT NULL,
                        value BLOB NOT NULL, seq INTEGER NOT NULL, publicKey BLOB NOT NULL,
                        signature BLOB NOT NULL, packetClass TEXT NOT NULL, nextAttemptAt INTEGER NOT NULL,
                        deadline INTEGER NOT NULL, remainingAttempts INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX index_dht_outbox_messageId ON dht_outbox (messageId)")
                db.execSQL("CREATE INDEX index_dht_outbox_nextAttemptAt ON dht_outbox (nextAttemptAt)")
                db.execSQL("""
                    CREATE TABLE attachment_budgets (
                        id TEXT NOT NULL PRIMARY KEY, contactId TEXT NOT NULL, outgoing INTEGER NOT NULL,
                        records INTEGER NOT NULL, expiresAt INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX index_attachment_budgets_contactId_outgoing_expiresAt ON attachment_budgets (contactId, outgoing, expiresAt)")
            }
        }

        /** Creates the `restored_peers` table for storing restored pairing prompts. */
        val MIGRATION_20_21 = object : Migration(20, 21) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE restored_peers (backupContactId TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL)")
            }
        }

        /** Adds direct signature keys and initializes existing messages as unsigned. */
        val MIGRATION_21_22 = object : Migration(21, 22) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN sqiSignRequested INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE messages ADD COLUMN sqiSignVerified INTEGER NOT NULL DEFAULT 0")
                db.execSQL("""
                    CREATE TABLE direct_signature_keys (
                        contactId TEXT NOT NULL, inbound INTEGER NOT NULL, keyBytes BLOB NOT NULL,
                        PRIMARY KEY(contactId, inbound),
                        FOREIGN KEY(contactId) REFERENCES contacts(id) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                """.trimIndent())
            }
        }

        /** Adds RS shard-threshold/recipient columns to `dht_outbox` and creates `group_recipient_deliveries`. */
        val MIGRATION_22_23 = object : Migration(22, 23) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE dht_outbox ADD COLUMN requiredShards INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE dht_outbox ADD COLUMN totalShards INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE dht_outbox ADD COLUMN publishedAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE dht_outbox ADD COLUMN recipientId TEXT")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `group_recipient_deliveries` (
                        `messageId` INTEGER NOT NULL,
                        `groupId` TEXT NOT NULL,
                        `recipientMemberId` TEXT NOT NULL,
                        `publishStatus` TEXT NOT NULL,
                        `deliveryStatus` TEXT NOT NULL,
                        `publishedAt` INTEGER NOT NULL,
                        `confirmedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`messageId`, `recipientMemberId`),
                        FOREIGN KEY(`messageId`) REFERENCES `messages`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_group_recipient_deliveries_groupId` ON `group_recipient_deliveries` (`groupId`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_group_recipient_deliveries_messageId` ON `group_recipient_deliveries` (`messageId`)")
            }
        }

        /** Creates persistent row-bound revocation recovery bindings and separate local SQIsign revocation keys. */
        val MIGRATION_23_24 = object : Migration(23, 24) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `revocation_recovery_bindings` (
                        `contactId` TEXT NOT NULL,
                        `cryptoParamVersion` INTEGER NOT NULL,
                        `minAcceptedRevocationVersion` INTEGER NOT NULL,
                        `sasVerified` INTEGER NOT NULL,
                        `initialHybridPkHash` BLOB NOT NULL,
                        `ed25519RecoveryPublicKey` BLOB NOT NULL,
                        `sqiSignRecoveryPublicKey` BLOB,
                        `currentEpoch` INTEGER NOT NULL,
                        `lastVerifiedRevokedEpoch` INTEGER NOT NULL,
                        `pendingNewEpoch` INTEGER,
                        `pendingNewHybridPkHash` BLOB,
                        `requiresQrRehandshake` INTEGER NOT NULL,
                        `boundAtTimestampUtc` INTEGER NOT NULL,
                        PRIMARY KEY(`contactId`),
                        FOREIGN KEY(`contactId`) REFERENCES `contacts`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `local_revocation_keys` (
                        `purpose` TEXT NOT NULL,
                        `cryptoParamVersion` INTEGER NOT NULL,
                        `keyBytes` BLOB NOT NULL,
                        PRIMARY KEY(`purpose`)
                    )
                    """.trimIndent()
                )
            }
        }

        /**
         * Returns the singleton `AppDatabase` instance configured with all schema migrations (`1..24`).
         */
        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "pqchat_dht.db"
                )
                    .addMigrations(
                        MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5,
                        MIGRATION_5_6, MIGRATION_6_7, MIGRATION_7_8, MIGRATION_8_9,
                        MIGRATION_9_10, MIGRATION_10_11, MIGRATION_11_12, MIGRATION_12_13,
                        MIGRATION_13_14, MIGRATION_14_15, MIGRATION_15_16, MIGRATION_16_17,
                        MIGRATION_17_18, MIGRATION_18_19, MigrationResyncKeys, MIGRATION_20_21,
                        MIGRATION_21_22, MIGRATION_22_23, MIGRATION_23_24
                    )
                    .fallbackToDestructiveMigrationOnDowngrade(true)
                    .build()
                INSTANCE = instance
                instance
            }
        }
    }
}
