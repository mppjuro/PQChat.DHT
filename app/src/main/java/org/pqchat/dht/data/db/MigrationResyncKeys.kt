package org.pqchat.dht.data.db

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import org.pqchat.dht.crypto.KeystoreCrypto
import org.pqchat.dht.protocol.RatchetChain

/** Separates persisted legacy rendezvous keys from the message ratchet. */
internal object MigrationResyncKeys : Migration(19, 20) {
    /**
     * Migrates legacy per-contact resynchronization root keys in `contacts` to direction- and
     * epoch-scoped root keys re-encrypted with row- and column-bound Keystore AAD.
     */
    override fun migrate(db: SupportSQLiteDatabase) {
        db.query(
            "SELECT id, isInitiator, rekeyEpoch, resyncRootKeyOut, resyncRootKeyIn FROM contacts " +
                "WHERE resyncRootKeyOut IS NOT NULL OR resyncRootKeyIn IS NOT NULL"
        ).use { rows ->
            while (rows.moveToNext()) {
                val id = rows.getString(0)
                val isInitiator = rows.getInt(1) != 0
                val epoch = rows.getLong(2)
                val oldOut = if (rows.isNull(3)) null else rows.getBlob(3)
                val oldIn = if (rows.isNull(4)) null else rows.getBlob(4)
                val rootOut = migrateRoot(oldOut, id, "resyncRootKeyOut", if (isInitiator) "AliceToBob" else "BobToAlice", epoch)
                val rootIn = migrateRoot(oldIn, id, "resyncRootKeyIn", if (isInitiator) "BobToAlice" else "AliceToBob", epoch)
                db.execSQL("UPDATE contacts SET resyncRootKeyOut = ?, resyncRootKeyIn = ? WHERE id = ?", arrayOf(rootOut, rootIn, id))
            }
        }
    }

    private fun migrateRoot(ciphertext: ByteArray?, id: String, column: String, direction: String, epoch: Long): ByteArray? {
        val legacyRoot = KeystoreCrypto.decrypt(ciphertext, "contacts", id, column) ?: return null
        return try {
            val root = RatchetChain.migrateLegacyResyncRoot(legacyRoot, direction, epoch)
            try {
                KeystoreCrypto.encrypt(root, "contacts", id, column)
            } finally {
                root.fill(0)
            }
        } finally {
            legacyRoot.fill(0)
        }
    }
}
