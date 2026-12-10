package org.pqchat.dht.data.repository

import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeContactDao
import org.pqchat.dht.test.BaseFakeMessageDao
import java.security.Security

class ChatRepositoryReactionTest {
    companion object {
        @JvmStatic
        @BeforeClass
        fun setupProviders() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    @Test
    fun reactionsDistinguishTheTwoMessagesNumberedZero() = runBlocking {
        verifyReactionTargets(seqNum = 0)
    }

    @Test
    fun reactionsUseTheFullCounterEvenWithAStaleStoredEpoch() = runBlocking {
        verifyReactionTargets(seqNum = 65536)
    }

    private suspend fun verifyReactionTargets(seqNum: Int) {
        val aliceMessages = BaseFakeMessageDao()
        val bobMessages = BaseFakeMessageDao()
        FakeDht().use { dht ->
            dht.start()
            ChatRepository(BaseFakeContactDao(), aliceMessages, BaseFakeChunkDao(), dht).apply {
                delayedPutMaxMs = 0L
                decoyPutSlotsCount = 0
                enableDecoyGets = false
            }.use { alice ->
                ChatRepository(BaseFakeContactDao(), bobMessages, BaseFakeChunkDao(), dht).apply {
                    delayedPutMaxMs = 0L
                    decoyPutSlotsCount = 0
                    enableDecoyGets = false
                }.use { bob ->
                    val aliceToBob = CryptoUtils.secureRandomBytes(64)
                    val bobToAlice = CryptoUtils.secureRandomBytes(64)
                    alice.addContact(ContactEntity("bob", "Bob", aliceToBob, bobToAlice, seqNum, seqNum))
                    bob.addContact(ContactEntity("alice", "Alice", bobToAlice, aliceToBob, seqNum, seqNum, isInitiator = false))

                    assertTrue(alice.sendTextMessage("bob", "Alice's message"))
                    assertTrue(bob.sendTextMessage("alice", "Bob's message"))
                    alice.pollContactIncoming("bob")
                    bob.pollContactIncoming("alice")

                    val aliceIncoming = aliceMessages.messages.single { !it.isOutgoing }
                    val aliceOutgoing = aliceMessages.messages.single { it.isOutgoing }
                    val bobIncoming = bobMessages.messages.single { !it.isOutgoing }
                    val bobOutgoing = bobMessages.messages.single { it.isOutgoing }
                    assertEquals(listOf(seqNum, seqNum, seqNum, seqNum),
                        listOf(aliceIncoming.seqNum, aliceOutgoing.seqNum, bobIncoming.seqNum, bobOutgoing.seqNum))
                    assertFalse(alice.sendReaction("bob", aliceIncoming.seqEpoch, seqNum, "❤️"))

                    if (seqNum == 65536) {
                        // Resending across the boundary can change seqNum while leaving seqEpoch at zero.
                        aliceMessages.replaceWithStaleEpoch(aliceOutgoing)
                        bobMessages.replaceWithStaleEpoch(bobOutgoing)
                    }

                    assertTrue(alice.sendReaction("bob", aliceIncoming, "👍"))
                    bob.pollContactIncoming("alice")
                    assertEquals("👍", aliceMessages.getMessageById(aliceIncoming.id)?.rawReaction)
                    assertEquals("👍", bobMessages.getMessageById(bobOutgoing.id)?.rawReaction)
                    assertNull(aliceMessages.getMessageById(aliceOutgoing.id)?.rawReaction)
                    assertNull(bobMessages.getMessageById(bobIncoming.id)?.rawReaction)

                    assertTrue(alice.sendReaction("bob", aliceOutgoing, "🔥"))
                    bob.pollContactIncoming("alice")
                    assertEquals("🔥", aliceMessages.getMessageById(aliceOutgoing.id)?.rawReaction)
                    assertEquals("🔥", bobMessages.getMessageById(bobIncoming.id)?.rawReaction)
                    assertEquals("👍", aliceMessages.getMessageById(aliceIncoming.id)?.rawReaction)
                    assertEquals("👍", bobMessages.getMessageById(bobOutgoing.id)?.rawReaction)
                }
            }
        }
    }

    private fun BaseFakeMessageDao.replaceWithStaleEpoch(message: MessageEntity) {
        messages[messages.indexOfFirst { it.id == message.id }] = MessageEntity(
            id = message.id,
            contactId = message.contactId,
            isOutgoing = message.isOutgoing,
            seqEpoch = 0,
            seqNum = message.seqNum,
            textContent = message.rawTextContent,
            status = "DELIVERED"
        )
    }
}
