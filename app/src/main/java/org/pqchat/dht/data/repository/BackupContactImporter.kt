package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.EncryptedText
import org.pqchat.dht.data.db.RestoredPeer
import org.pqchat.dht.data.db.RestoredPeerDao
import org.pqchat.dht.media.StegoIdentityBackup.ContactBackupRecord

/**
 * Imports backed-up contacts into the restored-peers staging table and promotes them to active
 * contacts once a fresh verified pairing completes.
 */
internal class BackupContactImporter(private val database: AppDatabase, private val restoredPeers: RestoredPeerDao) {
    /**
     * Persists unique non-self contacts from `contacts` into the restored-peers staging table
     * if they are not already active contacts, returning the number of newly inserted records.
     */
    suspend fun importContacts(contacts: List<ContactBackupRecord>): Int = database.withTransaction {
        require(contacts.all { it.id.isNotBlank() }) {
            "Invalid contact metadata in backup"
        }
        val saved = contacts.distinctBy { it.id }.filter { record ->
            record.id != ChatRepository.SELF_CONTACT_ID && !restoredPeers.isActiveContact(record.id)
        }.map { record ->
            RestoredPeer(record.id, EncryptedText(record.name, "restored_peers", record.id, "name"))
        }
        if (saved.isEmpty()) 0 else restoredPeers.insert(saved).count { it != -1L }
    }

    /**
     * Promotes a staged restored peer to an active `contact` after a fresh verified handshake
     * (`counterOut == 0`, `counterIn == 0`, `rekeyEpoch == 0`), returning `true` if promoted.
     */
    suspend fun completePairing(contact: ContactEntity): Boolean = database.withTransaction {
        require(contact.isVerified && contact.counterOut == 0 && contact.counterIn == 0 && contact.rekeyEpoch == 0L) {
            "Restored contacts require a fresh verified session"
        }
        val id = contact.id
        if (!restoredPeers.exists(id) || restoredPeers.isActiveContact(id)) return@withTransaction false
        database.contactDao().insertOrUpdate(contact)
        restoredPeers.delete(id)
        true
    }
}
