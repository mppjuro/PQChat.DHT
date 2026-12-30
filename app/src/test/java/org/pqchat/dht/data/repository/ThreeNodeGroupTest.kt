package org.pqchat.dht.data.repository

import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.*
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.traffic.*
import java.security.Security

class ThreeNodeGroupTest {

    companion object {
        @JvmStatic
        @BeforeAll
        fun setup() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    @BeforeEach
    fun setUp() {
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
    }

    @AfterEach
    fun tearDown() {
        PollingWorker.clearRepublishTasks()
        BlindRepublishPool.defaultInstance.clear()
        DecoyTargetPool.defaultInstance.clear()
    }

    private class FakeContactDao : ContactDao {
        val contacts = mutableMapOf<String, ContactEntity>()
        val flow = MutableStateFlow<List<ContactEntity>>(emptyList())

        override fun getAllContactsFlow(): Flow<List<ContactEntity>> = flow
        override suspend fun getContactById(id: String): ContactEntity? = contacts[id]
        override suspend fun insertOrUpdate(contact: ContactEntity) {
            contacts[contact.id] = contact
            flow.value = contacts.values.toList()
        }
        override suspend fun updateOutgoingState(id: String, counterOut: Int, chainKeyOut: EncryptedBlob) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateOutgoingStateAndEpoch(id: String, counterOut: Int, chainKeyOut: EncryptedBlob, rekeyEpoch: Long) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterOut = counterOut, chainKeyOut = chainKeyOut, rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingState(id: String, counterIn: Int, chainKeyIn: EncryptedBlob) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, bitmapBase: Int, bitmap: ByteArray) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateAndEpoch(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateIncomingStateAndEpochWithBitmap(id: String, counterIn: Int, chainKeyIn: EncryptedBlob, rekeyEpoch: Long, bitmapBase: Int, bitmap: ByteArray) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, rekeyEpoch = rekeyEpoch, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateRekeyEpoch(id: String, rekeyEpoch: Long) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(rekeyEpoch = rekeyEpoch)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyOut = resyncRootKeyOut, resyncRootKeyIn = resyncRootKeyIn)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyOut = resyncRootKeyOut)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(resyncRootKeyIn = resyncRootKeyIn)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateVerifiedStatus(id: String, isVerified: Boolean) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(isVerified = isVerified)
            flow.value = contacts.values.toList()
        }
        override suspend fun updateContactName(id: String, name: EncryptedText) {
            val c = contacts[id] ?: return
            contacts[id] = c.copy(name = name)
            flow.value = contacts.values.toList()
        }
        override suspend fun deleteContact(id: String) {
            contacts.remove(id)
            flow.value = contacts.values.toList()
        }
    }

    private class FakeMessageDao : org.pqchat.dht.test.BaseFakeMessageDao()
    private class FakeChunkDao : org.pqchat.dht.test.BaseFakeChunkDao()

    private class FakeSkippedKeyDao : SkippedKeyDao {
        private val keys = java.util.concurrent.ConcurrentHashMap<String, MutableMap<Int, SkippedKeyEntity>>()
        private fun SkippedKeyEntity.snapshot() = copy(
            msgKey = msgKey.copy(raw = msgKey.raw.copyOf()),
            edPrivateKeySeed = edPrivateKeySeed.copy(raw = edPrivateKeySeed.raw.copyOf())
        )

        override suspend fun getSkippedKeysForContact(contactId: String): List<SkippedKeyEntity> =
            keys[contactId]?.values?.sortedBy { it.slotIndex }?.map { it.snapshot() } ?: emptyList()

        override suspend fun getSkippedKey(contactId: String, slotIndex: Int): SkippedKeyEntity? =
            keys[contactId]?.get(slotIndex)?.snapshot()

        override suspend fun insertOrUpdate(skippedKey: SkippedKeyEntity) {
            keys.computeIfAbsent(skippedKey.contactId) { java.util.concurrent.ConcurrentHashMap() }[skippedKey.slotIndex] = skippedKey.snapshot()
        }

        override suspend fun deleteSkippedKey(contactId: String, slotIndex: Int) {
            keys[contactId]?.remove(slotIndex)?.destroy()
        }

        override suspend fun deleteExpiredKeys(now: Long) {
            keys.values.forEach { map ->
                val expired = map.entries.filter { it.value.expiresAt < now }.map { it.key }
                expired.forEach { map.remove(it)?.destroy() }
            }
        }

        override suspend fun countSkippedKeys(contactId: String): Int =
            keys[contactId]?.size ?: 0

        override suspend fun deleteOldestSkippedKeys(contactId: String, count: Int) {
            val map = keys[contactId] ?: return
            map.values.sortedBy { it.createdAt }.take(count).forEach { map.remove(it.slotIndex)?.destroy() }
        }

        override suspend fun deleteSkippedKeysForContact(contactId: String) {
            keys.remove(contactId)?.values?.forEach { it.destroy() }
        }
    }

    private class FakePendingRekeyOfferDao : PendingRekeyOfferDao {
        val offers = java.util.concurrent.ConcurrentHashMap<String, PendingRekeyOfferEntity>()
        val offersFlow = MutableStateFlow<Map<String, PendingRekeyOfferEntity>>(emptyMap())

        override suspend fun getPendingOffer(contactId: String): PendingRekeyOfferEntity? = offers[contactId]
        override fun getPendingOfferFlow(contactId: String): Flow<PendingRekeyOfferEntity?> = offersFlow.map { it[contactId] }
        override fun isRekeyPendingFlow(contactId: String): Flow<Boolean> = offersFlow.map { it.containsKey(contactId) }
        override suspend fun insertOrUpdate(offer: PendingRekeyOfferEntity) {
            offers[offer.contactId] = offer
            offersFlow.value = HashMap(offers)
        }
        override suspend fun deletePendingOffer(contactId: String) {
            offers.remove(contactId)
            offersFlow.value = HashMap(offers)
        }
    }

    private class FakeGroupDao : GroupDao {
        val groups = mutableMapOf<String, GroupEntity>()
        val flow = MutableStateFlow<List<GroupEntity>>(emptyList())

        override fun getAllGroupsFlow(): Flow<List<GroupEntity>> = flow
        override suspend fun getAllActiveGroups(): List<GroupEntity> = groups.values.filter { it.isActive }
        override suspend fun getGroupById(groupId: String): GroupEntity? = groups[groupId]
        override suspend fun insertOrUpdate(group: GroupEntity) {
            groups[group.groupId] = group
            flow.value = groups.values.toList()
        }
        override suspend fun updateOutgoingState(groupId: String, counterOut: Int, chainKeyOut: EncryptedBlob, lastActive: Long) {
            val g = groups[groupId] ?: return
            val bound = if (chainKeyOut.boundColumn == null) EncryptedBlob(chainKeyOut.raw, "groups", groupId, "myChainKeyOut") else chainKeyOut
            groups[groupId] = g.copy(myCounterOut = counterOut, myChainKeyOut = bound, lastActive = lastActive)
            flow.value = groups.values.toList()
        }
        override suspend fun updateRekeyedState(groupId: String, epoch: Long, counterOut: Int, chainKeyOut: EncryptedBlob, lastActive: Long) {
            val g = groups[groupId] ?: return
            val bound = if (chainKeyOut.boundColumn == null) EncryptedBlob(chainKeyOut.raw, "groups", groupId, "myChainKeyOut") else chainKeyOut
            groups[groupId] = g.copy(myCounterOut = counterOut, myChainKeyOut = bound, groupEpoch = epoch, lastActive = lastActive)
            flow.value = groups.values.toList()
        }
        override suspend fun updateActiveStatus(groupId: String, isActive: Boolean) {
            val g = groups[groupId] ?: return
            groups[groupId] = g.copy(isActive = isActive)
            flow.value = groups.values.toList()
        }
        override suspend fun deleteGroup(groupId: String) {
            groups.remove(groupId)
            flow.value = groups.values.toList()
        }
    }

    private class FakeGroupMemberDao : GroupMemberDao {
        val members = mutableMapOf<String, MutableMap<String, GroupMemberEntity>>()
        val flows = mutableMapOf<String, MutableStateFlow<List<GroupMemberEntity>>>()

        private fun getFlow(groupId: String): MutableStateFlow<List<GroupMemberEntity>> {
            return flows.getOrPut(groupId) {
                MutableStateFlow(members[groupId]?.values?.filter { it.isActive } ?: emptyList())
            }
        }

        override fun getMembersForGroupFlow(groupId: String): Flow<List<GroupMemberEntity>> = getFlow(groupId)
        override suspend fun getMembersForGroup(groupId: String): List<GroupMemberEntity> = members[groupId]?.values?.filter { it.isActive } ?: emptyList()
        override suspend fun getMember(groupId: String, memberId: String): GroupMemberEntity? = members[groupId]?.get(memberId)
        override suspend fun insertOrUpdate(member: GroupMemberEntity) {
            val groupMap = members.getOrPut(member.groupId) { mutableMapOf() }
            groupMap[member.memberId] = member
            getFlow(member.groupId).value = groupMap.values.filter { it.isActive }
        }
        override suspend fun insertOrUpdateAll(members: List<GroupMemberEntity>) {
            for (m in members) {
                insertOrUpdate(m)
            }
        }
        override suspend fun updateMemberIncomingStateWithBitmap(
            groupId: String,
            memberId: String,
            counterIn: Int,
            chainKeyIn: EncryptedBlob,
            bitmapBase: Int,
            bitmap: ByteArray
        ) {
            val m = members[groupId]?.get(memberId) ?: return
            val updated = m.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap)
            members[groupId]!![memberId] = updated
            getFlow(groupId).value = members[groupId]!!.values.filter { it.isActive }
        }
        override suspend fun markMemberInactive(groupId: String, memberId: String) {
            val m = members[groupId]?.get(memberId) ?: return
            members[groupId]!![memberId] = m.copy(isActive = false)
            getFlow(groupId).value = members[groupId]!!.values.filter { it.isActive }
        }
        override suspend fun deleteMember(groupId: String, memberId: String) {
            members[groupId]?.remove(memberId)
            getFlow(groupId).value = members[groupId]?.values?.filter { it.isActive } ?: emptyList()
        }
        override suspend fun deleteMembersForGroup(groupId: String) {
            members.remove(groupId)
            getFlow(groupId).value = emptyList()
        }
    }

    @Test
    fun testThreeNodeGroupFullInviteAndMessaging() = runBlocking {
        val dhtNode = FakeDht()

        // Alice Repo
        val aliceContactDao = FakeContactDao()
        val aliceMessageDao = FakeMessageDao()
        val aliceChunkDao = FakeChunkDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = aliceMessageDao,
            chunkDao = aliceChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        )

        // Bob Repo
        val bobContactDao = FakeContactDao()
        val bobMessageDao = FakeMessageDao()
        val bobChunkDao = FakeChunkDao()
        val bobGroupDao = FakeGroupDao()
        val bobGroupMemberDao = FakeGroupMemberDao()
        val bobRepo = ChatRepository(
            contactDao = bobContactDao,
            messageDao = bobMessageDao,
            chunkDao = bobChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = bobGroupDao,
            groupMemberDao = bobGroupMemberDao
        )

        // Charlie Repo
        val charlieContactDao = FakeContactDao()
        val charlieMessageDao = FakeMessageDao()
        val charlieChunkDao = FakeChunkDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = charlieMessageDao,
            chunkDao = charlieChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        )

        // Pairwise channels: Alice <-> Bob (Alice is initiator, Bob is responder)
        val abKey = CryptoUtils.secureRandomBytes(64)
        val baKey = CryptoUtils.secureRandomBytes(64)
        val aliceBob = ContactEntity(id = "bob", name = "Bob", chainKeyOut = abKey, chainKeyIn = baKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true)
        val bobAlice = ContactEntity(id = "alice", name = "Alice", chainKeyOut = baKey, chainKeyIn = abKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true)
        aliceContactDao.insertOrUpdate(aliceBob)
        bobContactDao.insertOrUpdate(bobAlice)

        // Pairwise channels: Alice <-> Charlie (Alice is initiator, Charlie is responder)
        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        val aliceCharlie = ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true)
        val charlieAlice = ContactEntity(id = "alice", name = "Alice", chainKeyOut = caKey, chainKeyIn = acKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true)
        aliceContactDao.insertOrUpdate(aliceCharlie)
        charlieContactDao.insertOrUpdate(charlieAlice)

        // Phase 3: Alice creates group with Bob and Charlie
        println("Alice abKey target: ${RatchetChain.deriveSlot(abKey, 0).target.joinToString("") { "%02x".format(it) }}")
        println("Alice acKey target: ${RatchetChain.deriveSlot(acKey, 0).target.joinToString("") { "%02x".format(it) }}")
        val group = aliceRepo.createGroup("PQ_MultiNode_Group", listOf("bob", "charlie"))
        val groupId = group.groupId

        // Verify Alice's local members
        val aliceMembersInit = aliceGroupMemberDao.getMembersForGroup(groupId)
        println("Alice initial members: ${aliceMembersInit.map { it.rawMemberName + " (" + it.memberId + ", contact=" + it.contactId + ", active=" + it.isActive + ")" }}")
        assertEquals(3, aliceMembersInit.size)

        println("DHT Storage keys: ${dhtNode.storage.keys}")
        println("Bob looking for target: ${RatchetChain.deriveSlot(abKey, 0).target.joinToString("") { "%02x".format(it) }}")
        println("Bob contact alice: chainKeyIn=${bobAlice.chainKeyIn.raw.joinToString("") { "%02x".format(it) }} counterIn=${bobAlice.counterIn}")
        // Phase 4: Bob polls incoming invite on 1-on-1 channel from Alice
        val bobReceivedInvite = bobRepo.pollContactIncoming("alice")
        assertTrue("Bob must receive group invite from Alice", bobReceivedInvite)
        val bobGroup = bobGroupDao.getGroupById(groupId)
        assertNotNull("Bob must have group created", bobGroup)
        val bobMembersInit = bobGroupMemberDao.getMembersForGroup(groupId)
        println("Bob members after invite: ${bobMembersInit.map { it.rawMemberName + " (" + it.memberId + ", key=" + it.rawChainKeyIn.any { b -> b != 0.toByte() } + ")" }}")

        // Phase 4: Charlie polls incoming invite on 1-on-1 channel from Alice
        val charlieReceivedInvite = charlieRepo.pollContactIncoming("alice")
        assertTrue("Charlie must receive group invite from Alice", charlieReceivedInvite)
        val charlieGroup = charlieGroupDao.getGroupById(groupId)
        assertNotNull("Charlie must have group created", charlieGroup)
        val charlieMembersInit = charlieGroupMemberDao.getMembersForGroup(groupId)
        println("Charlie members after invite: ${charlieMembersInit.map { it.rawMemberName + " (" + it.memberId + ", key=" + it.rawChainKeyIn.any { b -> b != 0.toByte() } + ")" }}")

        // Alice polls incoming: receives Bob's REKEY and Charlie's REKEY
        println("Alice running pollConstantBatch(groupId)...")
        var aliceAttempts = 0
        while (aliceAttempts < 5 && aliceGroupMemberDao.getMembersForGroup(groupId).any { it.isActive && it.rawChainKeyIn.all { b -> b == 0.toByte() } }) {
            aliceRepo.pollConstantBatch(groupId)
            aliceAttempts++
        }

        val aliceMembersAfterRekey = aliceGroupMemberDao.getMembersForGroup(groupId)
        println("Alice members after rekeys: ${aliceMembersAfterRekey.map { it.rawMemberName + " (" + it.memberId + ", contact=" + it.contactId + ", active=" + it.isActive + ", hasKey=" + it.rawChainKeyIn.any { b -> b != 0.toByte() } + ")" }}")
        assertTrue("All Alice group members must have keys after rekey polling", aliceMembersAfterRekey.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Does Bob receive Charlie's rekey relayed by Alice?
        var bobAttempts = 0
        while (bobAttempts < 3 && bobGroupMemberDao.getMembersForGroup(groupId).any { it.isActive && it.rawChainKeyIn.all { b -> b == 0.toByte() } }) {
            bobRepo.pollContactIncoming("alice")
            bobAttempts++
        }
        val bobMembersAfterRelay = bobGroupMemberDao.getMembersForGroup(groupId)
        println("Bob members after relay: ${bobMembersAfterRelay.map { it.rawMemberName + " (" + it.memberId + ", hasKey=" + it.rawChainKeyIn.any { b -> b != 0.toByte() } + ")" }}")
        assertTrue("All Bob group members must have keys after relay", bobMembersAfterRelay.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Does Charlie receive Bob's rekey relayed by Alice?
        var charlieAttempts = 0
        while (charlieAttempts < 3 && charlieGroupMemberDao.getMembersForGroup(groupId).any { it.isActive && it.rawChainKeyIn.all { b -> b == 0.toByte() } }) {
            charlieRepo.pollContactIncoming("alice")
            charlieAttempts++
        }
        val charlieMembersAfterRelay = charlieGroupMemberDao.getMembersForGroup(groupId)
        println("Charlie members after relay: ${charlieMembersAfterRelay.map { it.rawMemberName + " (" + it.memberId + ", hasKey=" + it.rawChainKeyIn.any { b -> b != 0.toByte() } + ")" }}")
        assertTrue("All Charlie group members must have keys after relay", charlieMembersAfterRelay.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Turn 1: Alice sends group message
        val aliceSent1 = aliceRepo.sendGroupMessage(groupId, "Hello_Group_from_Alice_all_3_nodes")
        assertTrue("Alice must succeed sending group message", aliceSent1)

        val bobRecvMsg1 = bobRepo.pollGroupIncoming(groupId)
        assertTrue("Bob must receive Alice's msg1", bobRecvMsg1)
        val charlieRecvMsg1 = charlieRepo.pollGroupIncoming(groupId)
        assertTrue("Charlie must receive Alice's msg1", charlieRecvMsg1)
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == "Hello_Group_from_Alice_all_3_nodes" && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == "Hello_Group_from_Alice_all_3_nodes" && !it.isOutgoing })

        // Turn 2: Bob sends group message
        val bobSent2 = bobRepo.sendGroupMessage(groupId, "Bob_reporting_in_PQ_MultiNode_Group")
        assertTrue("Bob must succeed sending group message", bobSent2)

        val aliceRecvMsg2 = aliceRepo.pollGroupIncoming(groupId)
        assertTrue("Alice must receive Bob's msg2", aliceRecvMsg2)
        val charlieRecvMsg2 = charlieRepo.pollGroupIncoming(groupId)
        assertTrue("Charlie must receive Bob's msg2", charlieRecvMsg2)
        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Bob_reporting_in_PQ_MultiNode_Group" && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == "Bob_reporting_in_PQ_MultiNode_Group" && !it.isOutgoing })

        // Turn 3: Charlie sends group message
        val charlieSent3 = charlieRepo.sendGroupMessage(groupId, "Charlie_here_group_pqc_confirmed")
        assertTrue("Charlie must succeed sending group message", charlieSent3)

        val aliceRecvMsg3 = aliceRepo.pollGroupIncoming(groupId)
        assertTrue("Alice must receive Charlie's msg3", aliceRecvMsg3)
        val bobRecvMsg3 = bobRepo.pollGroupIncoming(groupId)
        assertTrue("Bob must receive Charlie's msg3", bobRecvMsg3)
        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Charlie_here_group_pqc_confirmed" && !it.isOutgoing })
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == "Charlie_here_group_pqc_confirmed" && !it.isOutgoing })
    }

    @Test
    fun testThreeNodeStarTopologyImmediateMultiTurnMessagingWithoutRelay() = runBlocking {
        val dhtNode = FakeDht()

        // Alice Repo
        val aliceContactDao = FakeContactDao()
        val aliceMessageDao = FakeMessageDao()
        val aliceChunkDao = FakeChunkDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = aliceMessageDao,
            chunkDao = aliceChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        )

        // Bob Repo (no Charlie pairwise contact)
        val bobContactDao = FakeContactDao()
        val bobMessageDao = FakeMessageDao()
        val bobChunkDao = FakeChunkDao()
        val bobGroupDao = FakeGroupDao()
        val bobGroupMemberDao = FakeGroupMemberDao()
        val bobRepo = ChatRepository(
            contactDao = bobContactDao,
            messageDao = bobMessageDao,
            chunkDao = bobChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = bobGroupDao,
            groupMemberDao = bobGroupMemberDao
        )

        // Charlie Repo (no Bob pairwise contact)
        val charlieContactDao = FakeContactDao()
        val charlieMessageDao = FakeMessageDao()
        val charlieChunkDao = FakeChunkDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = charlieMessageDao,
            chunkDao = charlieChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        )

        // Pairwise star channels: Alice <-> Bob only
        val abKey = CryptoUtils.secureRandomBytes(64)
        val baKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "bob", name = "Bob", chainKeyOut = abKey, chainKeyIn = baKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        bobContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = baKey, chainKeyIn = abKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Pairwise star channels: Alice <-> Charlie only
        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        charlieContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = caKey, chainKeyIn = acKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Step 1: Alice creates group with Bob and Charlie
        val group = aliceRepo.createGroup("PQ_MultiNode_Group", listOf("bob", "charlie"))
        val groupId = group.groupId

        // Verify Alice's members are all initialized immediately with non-zero sender keys
        val aliceMembers = aliceGroupMemberDao.getMembersForGroup(groupId)
        assertEquals(3, aliceMembers.size)
        assertTrue("All Alice group members must have non-zero keys immediately",
            aliceMembers.all { it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Step 2: Bob and Charlie receive group invite from Alice over pairwise channel
        assertTrue("Bob receives invite", bobRepo.pollContactIncoming("alice"))
        assertTrue("Charlie receives invite", charlieRepo.pollContactIncoming("alice"))

        // Verify Bob's members (Alice, Bob, Charlie) all have non-zero keys immediately without relay!
        val bobMembers = bobGroupMemberDao.getMembersForGroup(groupId)
        assertEquals(3, bobMembers.size)
        assertTrue("All Bob group members must have non-zero keys immediately without relay",
            bobMembers.all { it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Verify Charlie's members (Alice, Bob, Charlie) all have non-zero keys immediately without relay!
        val charlieMembers = charlieGroupMemberDao.getMembersForGroup(groupId)
        assertEquals(3, charlieMembers.size)
        assertTrue("All Charlie group members must have non-zero keys immediately without relay",
            charlieMembers.all { it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Turn 1: Alice sends group message -> Bob and Charlie receive
        val msg1 = "Hello_Group_from_Alice_all_3_nodes"
        assertTrue("Alice sends Msg 1", aliceRepo.sendGroupMessage(groupId, msg1))
        assertTrue("Bob receives Msg 1", bobRepo.pollGroupIncoming(groupId))
        assertTrue("Charlie receives Msg 1", charlieRepo.pollGroupIncoming(groupId))
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == msg1 && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == msg1 && !it.isOutgoing })

        // Turn 2: Bob sends group message -> Alice and Charlie receive
        val msg2 = "Bob_reporting_in_PQ_MultiNode_Group"
        assertTrue("Bob sends Msg 2", bobRepo.sendGroupMessage(groupId, msg2))
        assertTrue("Alice receives Msg 2", aliceRepo.pollGroupIncoming(groupId))
        assertTrue("Charlie receives Msg 2", charlieRepo.pollGroupIncoming(groupId))
        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == msg2 && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == msg2 && !it.isOutgoing })

        // Turn 3: Charlie sends group message -> Alice and Bob receive
        val msg3 = "Charlie_here_group_pqc_confirmed"
        assertTrue("Charlie sends Msg 3", charlieRepo.sendGroupMessage(groupId, msg3))
        assertTrue("Alice receives Msg 3", aliceRepo.pollGroupIncoming(groupId))
        assertTrue("Bob receives Msg 3", bobRepo.pollGroupIncoming(groupId))
        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == msg3 && !it.isOutgoing })
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == msg3 && !it.isOutgoing })

        // Verify all 3 nodes have 3 messages total in the conversation (1 outgoing + 2 incoming)
        assertEquals(3, aliceMessageDao.messages.count { it.contactId == groupId })
        assertEquals(3, bobMessageDao.messages.count { it.contactId == groupId })
        assertEquals(3, charlieMessageDao.messages.count { it.contactId == groupId })
    }

    @Test
    fun testFourNodeGroupStarTopologyFullSyncAndMessaging() = runBlocking {
        val dhtNode = FakeDht()

        // Alice Repo
        val aliceContactDao = FakeContactDao()
        val aliceMessageDao = FakeMessageDao()
        val aliceChunkDao = FakeChunkDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = aliceMessageDao,
            chunkDao = aliceChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        )

        // Bob Repo
        val bobContactDao = FakeContactDao()
        val bobMessageDao = FakeMessageDao()
        val bobChunkDao = FakeChunkDao()
        val bobGroupDao = FakeGroupDao()
        val bobGroupMemberDao = FakeGroupMemberDao()
        val bobRepo = ChatRepository(
            contactDao = bobContactDao,
            messageDao = bobMessageDao,
            chunkDao = bobChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = bobGroupDao,
            groupMemberDao = bobGroupMemberDao
        )

        // Charlie Repo
        val charlieContactDao = FakeContactDao()
        val charlieMessageDao = FakeMessageDao()
        val charlieChunkDao = FakeChunkDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = charlieMessageDao,
            chunkDao = charlieChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        )

        // Dave Repo
        val daveContactDao = FakeContactDao()
        val daveMessageDao = FakeMessageDao()
        val daveChunkDao = FakeChunkDao()
        val daveGroupDao = FakeGroupDao()
        val daveGroupMemberDao = FakeGroupMemberDao()
        val daveRepo = ChatRepository(
            contactDao = daveContactDao,
            messageDao = daveMessageDao,
            chunkDao = daveChunkDao,
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = daveGroupDao,
            groupMemberDao = daveGroupMemberDao
        )

        // Star topology channels:
        // Alice <-> Bob
        val abKey = CryptoUtils.secureRandomBytes(64)
        val baKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "bob", name = "Bob", chainKeyOut = abKey, chainKeyIn = baKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        bobContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = baKey, chainKeyIn = abKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Alice <-> Charlie
        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        charlieContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = caKey, chainKeyIn = acKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Alice <-> Dave
        val adKey = CryptoUtils.secureRandomBytes(64)
        val daKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "dave", name = "Dave", chainKeyOut = adKey, chainKeyIn = daKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        daveContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = daKey, chainKeyIn = adKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Note: Bob, Charlie, and Dave have NO direct contacts with each other (Pure Star Topology).

        // Step 1: Alice creates group with Bob, Charlie, and Dave
        val group = aliceRepo.createGroup("PQ_MultiNode_Group", listOf("bob", "charlie", "dave"))
        val groupId = group.groupId
        assertEquals(4, aliceGroupMemberDao.getMembersForGroup(groupId).size)

        // Step 2: Participants poll incoming invite from Alice on their 1-on-1 channels
        assertTrue("Bob must receive group invite from Alice", bobRepo.pollContactIncoming("alice"))
        assertNotNull("Bob must have group created", bobGroupDao.getGroupById(groupId))

        assertTrue("Charlie must receive group invite from Alice", charlieRepo.pollContactIncoming("alice"))
        assertNotNull("Charlie must have group created", charlieGroupDao.getGroupById(groupId))

        assertTrue("Dave must receive group invite from Alice", daveRepo.pollContactIncoming("alice"))
        assertNotNull("Dave must have group created", daveGroupDao.getGroupById(groupId))

        // Step 3: Alice polls incoming 1-on-1 channels (or via pollGroupIncoming) to receive REKEYs from Bob, Charlie, Dave
        var aliceAttempts = 0
        while (aliceAttempts < 5 && aliceGroupMemberDao.getMembersForGroup(groupId).any { it.isActive && it.rawChainKeyIn.all { b -> b == 0.toByte() } }) {
            aliceRepo.pollGroupIncoming(groupId)
            aliceAttempts++
        }
        val aliceMembers = aliceGroupMemberDao.getMembersForGroup(groupId)
        assertTrue("All 4 Alice group members must have keys after rekey polling",
            aliceMembers.size == 4 && aliceMembers.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Alice relays keys to Bob, Charlie, and Dave
        aliceRepo.relayMissingGroupKeys(groupId, force = true)

        // Step 4: Bob, Charlie, and Dave poll to ingest relayed keys from Alice
        for (i in 0 until 3) {
            bobRepo.pollGroupIncoming(groupId)
            charlieRepo.pollGroupIncoming(groupId)
            daveRepo.pollGroupIncoming(groupId)
        }

        val bobMembers = bobGroupMemberDao.getMembersForGroup(groupId)
        val charlieMembers = charlieGroupMemberDao.getMembersForGroup(groupId)
        val daveMembers = daveGroupMemberDao.getMembersForGroup(groupId)

        assertTrue("All 4 Bob group members must have keys after relay",
            bobMembers.size == 4 && bobMembers.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })
        assertTrue("All 4 Charlie group members must have keys after relay",
            charlieMembers.size == 4 && charlieMembers.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })
        assertTrue("All 4 Dave group members must have keys after relay",
            daveMembers.size == 4 && daveMembers.all { !it.isActive || it.rawChainKeyIn.any { b -> b != 0.toByte() } })

        // Turn 1: Alice sends message -> Bob, Charlie, Dave receive
        val aliceSent1 = aliceRepo.sendGroupMessage(groupId, "Hello_Group_from_Alice_all_4_nodes")
        assertTrue("Alice must succeed sending Turn 1 group message", aliceSent1)

        assertTrue("Bob must receive Alice's Turn 1 msg", bobRepo.pollGroupIncoming(groupId))
        assertTrue("Charlie must receive Alice's Turn 1 msg", charlieRepo.pollGroupIncoming(groupId))
        assertTrue("Dave must receive Alice's Turn 1 msg", daveRepo.pollGroupIncoming(groupId))

        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == "Hello_Group_from_Alice_all_4_nodes" && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == "Hello_Group_from_Alice_all_4_nodes" && !it.isOutgoing })
        assertEquals(1, daveMessageDao.messages.count { it.textContent?.raw == "Hello_Group_from_Alice_all_4_nodes" && !it.isOutgoing })

        // Turn 2: Bob sends message -> Alice, Charlie, Dave receive
        val bobSent2 = bobRepo.sendGroupMessage(groupId, "Bob_reporting_in_PQ_MultiNode_Group")
        assertTrue("Bob must succeed sending Turn 2 group message", bobSent2)

        assertTrue("Alice must receive Bob's Turn 2 msg", aliceRepo.pollGroupIncoming(groupId))
        assertTrue("Charlie must receive Bob's Turn 2 msg", charlieRepo.pollGroupIncoming(groupId))
        assertTrue("Dave must receive Bob's Turn 2 msg", daveRepo.pollGroupIncoming(groupId))

        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Bob_reporting_in_PQ_MultiNode_Group" && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == "Bob_reporting_in_PQ_MultiNode_Group" && !it.isOutgoing })
        assertEquals(1, daveMessageDao.messages.count { it.textContent?.raw == "Bob_reporting_in_PQ_MultiNode_Group" && !it.isOutgoing })

        // Turn 3: Charlie sends message -> Alice, Bob, Dave receive
        val charlieSent3 = charlieRepo.sendGroupMessage(groupId, "Charlie_here_group_pqc_confirmed")
        assertTrue("Charlie must succeed sending Turn 3 group message", charlieSent3)

        assertTrue("Alice must receive Charlie's Turn 3 msg", aliceRepo.pollGroupIncoming(groupId))
        assertTrue("Bob must receive Charlie's Turn 3 msg", bobRepo.pollGroupIncoming(groupId))
        assertTrue("Dave must receive Charlie's Turn 3 msg", daveRepo.pollGroupIncoming(groupId))

        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Charlie_here_group_pqc_confirmed" && !it.isOutgoing })
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == "Charlie_here_group_pqc_confirmed" && !it.isOutgoing })
        assertEquals(1, daveMessageDao.messages.count { it.textContent?.raw == "Charlie_here_group_pqc_confirmed" && !it.isOutgoing })

        // Turn 4: Dave sends message -> Alice, Bob, Charlie receive
        val daveSent4 = daveRepo.sendGroupMessage(groupId, "Dave_standing_by_for_pqc_mesh")
        assertTrue("Dave must succeed sending Turn 4 group message", daveSent4)

        assertTrue("Alice must receive Dave's Turn 4 msg", aliceRepo.pollGroupIncoming(groupId))
        assertTrue("Bob must receive Dave's Turn 4 msg", bobRepo.pollGroupIncoming(groupId))
        assertTrue("Charlie must receive Dave's Turn 4 msg", charlieRepo.pollGroupIncoming(groupId))

        assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Dave_standing_by_for_pqc_mesh" && !it.isOutgoing })
        assertEquals(1, bobMessageDao.messages.count { it.textContent?.raw == "Dave_standing_by_for_pqc_mesh" && !it.isOutgoing })
        assertEquals(1, charlieMessageDao.messages.count { it.textContent?.raw == "Dave_standing_by_for_pqc_mesh" && !it.isOutgoing })
    }

    private fun testUuidStringToBytes(uuidStr: String): ByteArray {
        return try {
            val u = java.util.UUID.fromString(uuidStr)
            val bb = java.nio.ByteBuffer.allocate(16)
            bb.putLong(u.mostSignificantBits)
            bb.putLong(u.leastSignificantBits)
            bb.array()
        } catch (_: Exception) {
            val hash = CryptoUtils.sha256(uuidStr.toByteArray(Charsets.UTF_8))
            hash.copyOf(16)
        }
    }

    @Test
    fun testEarlyRekeyBufferedAndReplayedUponInviteArrival() = runBlocking {
        val dhtNode = FakeDht()

        val aliceContactDao = FakeContactDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = FakeMessageDao(),
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        )

        val charlieContactDao = FakeContactDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = FakeMessageDao(),
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        )

        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        charlieContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = caKey, chainKeyIn = acKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        // Alice creates group
        val group = aliceRepo.createGroup("TestEarlyRekeyGroup", listOf("charlie"))
        val groupId = group.groupId
        val groupIdBytes = testUuidStringToBytes(groupId)

        // Simulate an early REKEY arriving at Charlie BEFORE Charlie processes the invite
        val bobMemberId = java.util.UUID.randomUUID().toString()
        val bobMemberIdBytes = testUuidStringToBytes(bobMemberId)
        val bobSenderKey = CryptoUtils.secureRandomBytes(64)
        val earlyRekeyControl = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
            controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
            groupId = groupIdBytes,
            groupEpoch = 1L,
            senderMemberId = bobMemberIdBytes,
            senderGroupChainKey = bobSenderKey,
            currentCounter = 0L,
            groupName = "TestEarlyRekeyGroup",
            members = emptyList(),
            memberKeys = emptyList()
        )

        // Charlie receives REKEY before invite: group does not exist yet in charlieGroupDao
        assertNull("Charlie group must not exist yet", charlieGroupDao.getGroupById(groupId))
        charlieRepo.processIncomingGroupControl("alice", earlyRekeyControl)
        assertNull("Charlie group still null after early rekey", charlieGroupDao.getGroupById(groupId))

        // Now Charlie receives INVITE
        assertTrue("Charlie polls and receives group invite", charlieRepo.pollContactIncoming("alice"))
        assertNotNull("Charlie group created after invite", charlieGroupDao.getGroupById(groupId))

        // Verify Bob's early rekey was replayed from buffer and Bob's sender key is present on Charlie
        val charlieMembers = charlieGroupMemberDao.getMembersForGroup(groupId)
        val bobMemberOnCharlie = charlieMembers.firstOrNull { it.memberId == bobMemberId }
        assertNotNull("Bob member must be registered on Charlie from replayed early control", bobMemberOnCharlie)
        assertArrayEquals("Bob's sender key must match replayed key", bobSenderKey, bobMemberOnCharlie!!.rawChainKeyIn)
    }

    @Test
    fun testBroadcastMyGroupSenderKeySkipsMembersWithPendingInvite() = runBlocking {
        val dhtNode = FakeDht()
        val aliceContactDao = FakeContactDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = FakeMessageDao(),
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        )

        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))

        // Alice creates group with Charlie
        val group = aliceRepo.createGroup("TestPendingInviteSkip", listOf("charlie"))
        val charlieContactBefore = aliceContactDao.getContactById("charlie")!!
        val counterOutAfterInvite = charlieContactBefore.counterOut

        // Invite is pending in pendingGroupControls for Charlie
        val pendingInvites = aliceRepo.getPendingGroupControls().filter {
            it.groupId == group.groupId && it.contactId == "charlie" && it.controlSubType == org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_INVITE
        }
        assertTrue("Invite must be registered in pendingGroupControls", pendingInvites.isNotEmpty())

        // Alice invokes broadcastMyGroupSenderKey
        aliceRepo.broadcastMyGroupSenderKey(group.groupId)

        // Charlie's contact counterOut must NOT advance because REKEY was skipped while invite was pending
        val charlieContactAfter = aliceContactDao.getContactById("charlie")!!
        assertEquals("counterOut must not advance because rekey was skipped for pending invite", counterOutAfterInvite, charlieContactAfter.counterOut)
    }

    private data class ThreeNodeFixture(
        val aliceContactDao: FakeContactDao,
        val aliceMessageDao: FakeMessageDao,
        val aliceGroupDao: FakeGroupDao,
        val aliceGroupMemberDao: FakeGroupMemberDao,
        val aliceRekeyDao: FakePendingRekeyOfferDao,
        val aliceRepo: ChatRepository,
        val bobContactDao: FakeContactDao,
        val bobMessageDao: FakeMessageDao,
        val bobGroupDao: FakeGroupDao,
        val bobGroupMemberDao: FakeGroupMemberDao,
        val bobRekeyDao: FakePendingRekeyOfferDao,
        val bobRepo: ChatRepository,
        val charlieContactDao: FakeContactDao,
        val charlieMessageDao: FakeMessageDao,
        val charlieGroupDao: FakeGroupDao,
        val charlieGroupMemberDao: FakeGroupMemberDao,
        val charlieRekeyDao: FakePendingRekeyOfferDao,
        val charlieRepo: ChatRepository
    )

    private suspend fun createThreeNodeFixture(dhtNode: FakeDht): ThreeNodeFixture {
        val aliceContactDao = FakeContactDao()
        val aliceMessageDao = FakeMessageDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRekeyDao = FakePendingRekeyOfferDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = aliceMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = aliceRekeyDao,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        ).apply {
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val bobContactDao = FakeContactDao()
        val bobMessageDao = FakeMessageDao()
        val bobGroupDao = FakeGroupDao()
        val bobGroupMemberDao = FakeGroupMemberDao()
        val bobRekeyDao = FakePendingRekeyOfferDao()
        val bobRepo = ChatRepository(
            contactDao = bobContactDao,
            messageDao = bobMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = bobRekeyDao,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = bobGroupDao,
            groupMemberDao = bobGroupMemberDao
        ).apply {
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val charlieContactDao = FakeContactDao()
        val charlieMessageDao = FakeMessageDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRekeyDao = FakePendingRekeyOfferDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = charlieMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = charlieRekeyDao,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        ).apply {
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val abKey = CryptoUtils.secureRandomBytes(64)
        val baKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "bob", name = "Bob", chainKeyOut = abKey, chainKeyIn = baKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        bobContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = baKey, chainKeyIn = abKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        val acKey = CryptoUtils.secureRandomBytes(64)
        val caKey = CryptoUtils.secureRandomBytes(64)
        aliceContactDao.insertOrUpdate(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acKey, chainKeyIn = caKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true))
        charlieContactDao.insertOrUpdate(ContactEntity(id = "alice", name = "Alice", chainKeyOut = caKey, chainKeyIn = acKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true))

        return ThreeNodeFixture(
            aliceContactDao, aliceMessageDao, aliceGroupDao, aliceGroupMemberDao, aliceRekeyDao, aliceRepo,
            bobContactDao, bobMessageDao, bobGroupDao, bobGroupMemberDao, bobRekeyDao, bobRepo,
            charlieContactDao, charlieMessageDao, charlieGroupDao, charlieGroupMemberDao, charlieRekeyDao, charlieRepo
        )
    }

    @Test
    fun testThreeNodeGroupInviteAfterPqcRekeyAndPendingRekey() = runBlocking {
        // Case A: Alice initiates rekey (0x03), Bob processes 0x03 and publishes 0x04,
        // and Alice calls createGroup before polling 0x04.
        val dhtA = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtA.start()
        val fA = createThreeNodeFixture(dhtA)
        try {
            assertTrue(fA.aliceRepo.sendTextMessage("bob", "DM_Alice_to_Bob"))
            assertTrue(fA.bobRepo.pollContactIncoming("alice"))
            assertTrue(fA.bobRepo.sendTextMessage("alice", "DM_Bob_to_Alice"))
            assertTrue(fA.aliceRepo.pollContactIncoming("bob"))

            assertTrue("Alice must initiate rekey", fA.aliceRepo.initiateRekey("bob"))
            assertNotNull("Pending rekey offer must exist on Alice", fA.aliceRekeyDao.getPendingOffer("bob"))

            assertTrue("Bob must process 0x03 offer", fA.bobRepo.pollContactIncoming("alice") || fA.bobRepo.getContact("alice")!!.rekeyEpoch >= 1L)
            assertEquals(1L, fA.bobRepo.getContact("alice")!!.rekeyEpoch)

            // Alice has not polled 0x04 yet, and creates the group
            assertEquals(0L, fA.aliceRepo.getContact("bob")!!.rekeyEpoch)
            val groupA = fA.aliceRepo.createGroup("PQ_Group_CaseA", listOf("bob", "charlie"))

            assertEquals("Alice must auto-poll 0x04 and reach epoch 1 before sending invite", 1L, fA.aliceRepo.getContact("bob")!!.rekeyEpoch)
            assertNull("Pending rekey offer must be cleared", fA.aliceRekeyDao.getPendingOffer("bob"))

            assertTrue("Bob must receive group invite on post-rekey chain", fA.bobRepo.pollContactIncoming("alice") || fA.bobGroupDao.getGroupById(groupA.groupId) != null)
            assertTrue("Charlie must receive group invite", fA.charlieRepo.pollContactIncoming("alice"))
            assertNotNull("Bob group must be created", fA.bobGroupDao.getGroupById(groupA.groupId))
            assertNotNull("Charlie group must be created", fA.charlieGroupDao.getGroupById(groupA.groupId))

            assertTrue(fA.aliceRepo.sendGroupMessage(groupA.groupId, "CaseA_Alice_Msg"))
            assertTrue(fA.bobRepo.pollGroupIncoming(groupA.groupId))
            assertTrue(fA.charlieRepo.pollGroupIncoming(groupA.groupId))
            assertEquals(1, fA.bobMessageDao.messages.count { it.textContent?.raw == "CaseA_Alice_Msg" && !it.isOutgoing })
            assertEquals(1, fA.charlieMessageDao.messages.count { it.textContent?.raw == "CaseA_Alice_Msg" && !it.isOutgoing })

            assertTrue(fA.bobRepo.sendGroupMessage(groupA.groupId, "CaseA_Bob_Msg"))
            assertTrue(fA.aliceRepo.pollGroupIncoming(groupA.groupId))
            assertTrue(fA.charlieRepo.pollGroupIncoming(groupA.groupId))
            assertEquals(1, fA.aliceMessageDao.messages.count { it.textContent?.raw == "CaseA_Bob_Msg" && !it.isOutgoing })
            assertEquals(1, fA.charlieMessageDao.messages.count { it.textContent?.raw == "CaseA_Bob_Msg" && !it.isOutgoing })
        } finally {
            fA.aliceRepo.close()
            fA.bobRepo.close()
            fA.charlieRepo.close()
            dhtA.stop()
        }

        // Case B: Alice initiates rekey (0x03) with Bob and immediately calls createGroup
        // BEFORE Bob has even polled 0x03.
        val dhtB = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtB.start()
        val fB = createThreeNodeFixture(dhtB)
        try {
            assertTrue(fB.aliceRepo.sendTextMessage("bob", "DM_CaseB_1"))
            assertTrue(fB.bobRepo.pollContactIncoming("alice"))
            assertTrue(fB.bobRepo.sendTextMessage("alice", "DM_CaseB_2"))
            assertTrue(fB.aliceRepo.pollContactIncoming("bob"))

            assertTrue("Alice must initiate rekey", fB.aliceRepo.initiateRekey("bob"))
            val aliceBobCounterOutAfterOffer = fB.aliceRepo.getContact("bob")!!.counterOut

            // Bob has NOT polled 0x03 yet when Alice creates the group
            val groupB = fB.aliceRepo.createGroup("PQ_Group_CaseB", listOf("bob", "charlie"))

            // Bob's invite was deferred; counterOut for Bob must NOT have advanced on pre-rekey chain
            assertEquals("Bob's counterOut must not advance while rekey is pending", aliceBobCounterOutAfterOffer, fB.aliceRepo.getContact("bob")!!.counterOut)
            assertTrue("Charlie must still receive group invite immediately", fB.charlieRepo.pollContactIncoming("alice"))
            assertNotNull("Charlie group must be created", fB.charlieGroupDao.getGroupById(groupB.groupId))
            assertNull("Bob group must not exist yet", fB.bobGroupDao.getGroupById(groupB.groupId))

            // Bob now polls 0x03 and responds with 0x04
            assertTrue("Bob must process 0x03 offer", fB.bobRepo.pollContactIncoming("alice") || fB.bobRepo.getContact("alice")!!.rekeyEpoch >= 1L)
            assertEquals(1L, fB.bobRepo.getContact("alice")!!.rekeyEpoch)

            // Alice polls 0x04, completes rekey, and automatically drains the deferred group invite
            assertTrue("Alice must process 0x04 response", fB.aliceRepo.pollContactIncoming("bob") || fB.aliceRepo.getContact("bob")!!.rekeyEpoch >= 1L)
            assertEquals(1L, fB.aliceRepo.getContact("bob")!!.rekeyEpoch)
            assertNull("Pending rekey offer must be cleared", fB.aliceRekeyDao.getPendingOffer("bob"))
            assertTrue("Alice counterOut for Bob must advance after deferred invite drain", fB.aliceRepo.getContact("bob")!!.counterOut > aliceBobCounterOutAfterOffer)

            // Bob polls Alice and receives the deferred group invite on the post-rekey chain
            assertTrue("Bob must receive deferred group invite after rekey", fB.bobRepo.pollContactIncoming("alice") || fB.bobGroupDao.getGroupById(groupB.groupId) != null)
            assertNotNull("Bob group must be created after deferred invite", fB.bobGroupDao.getGroupById(groupB.groupId))

            // Group messaging across all 3 nodes succeeds
            assertTrue(fB.aliceRepo.sendGroupMessage(groupB.groupId, "CaseB_Alice_Msg"))
            assertTrue(fB.bobRepo.pollGroupIncoming(groupB.groupId))
            assertTrue(fB.charlieRepo.pollGroupIncoming(groupB.groupId))
            assertEquals(1, fB.bobMessageDao.messages.count { it.textContent?.raw == "CaseB_Alice_Msg" && !it.isOutgoing })
            assertEquals(1, fB.charlieMessageDao.messages.count { it.textContent?.raw == "CaseB_Alice_Msg" && !it.isOutgoing })

            assertTrue(fB.bobRepo.sendGroupMessage(groupB.groupId, "CaseB_Bob_Msg"))
            assertTrue(fB.aliceRepo.pollGroupIncoming(groupB.groupId))
            assertTrue(fB.charlieRepo.pollGroupIncoming(groupB.groupId))
            assertEquals(1, fB.aliceMessageDao.messages.count { it.textContent?.raw == "CaseB_Bob_Msg" && !it.isOutgoing })
            assertEquals(1, fB.charlieMessageDao.messages.count { it.textContent?.raw == "CaseB_Bob_Msg" && !it.isOutgoing })
        } finally {
            fB.aliceRepo.close()
            fB.bobRepo.close()
            fB.charlieRepo.close()
            dhtB.stop()
        }
    }

    @Test
    fun testFourNodeStarTopologyWithRepeatedBroadcastsAndPollConstantBatch() = runBlocking {
        val dhtNode = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtNode.start()

        val aliceContactDao = FakeContactDao()
        val aliceMessageDao = FakeMessageDao()
        val aliceSkippedKeyDao = FakeSkippedKeyDao()
        val aliceGroupDao = FakeGroupDao()
        val aliceGroupMemberDao = FakeGroupMemberDao()
        val aliceRepo = ChatRepository(
            contactDao = aliceContactDao,
            messageDao = aliceMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = aliceSkippedKeyDao,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = aliceGroupDao,
            groupMemberDao = aliceGroupMemberDao
        ).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val bobContactDao = FakeContactDao()
        val bobMessageDao = FakeMessageDao()
        val bobGroupDao = FakeGroupDao()
        val bobGroupMemberDao = FakeGroupMemberDao()
        val bobRepo = ChatRepository(
            contactDao = bobContactDao,
            messageDao = bobMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = bobGroupDao,
            groupMemberDao = bobGroupMemberDao
        ).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val charlieContactDao = FakeContactDao()
        val charlieMessageDao = FakeMessageDao()
        val charlieGroupDao = FakeGroupDao()
        val charlieGroupMemberDao = FakeGroupMemberDao()
        val charlieRepo = ChatRepository(
            contactDao = charlieContactDao,
            messageDao = charlieMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = charlieGroupDao,
            groupMemberDao = charlieGroupMemberDao
        ).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        val daveContactDao = FakeContactDao()
        val daveMessageDao = FakeMessageDao()
        val daveGroupDao = FakeGroupDao()
        val daveGroupMemberDao = FakeGroupMemberDao()
        val daveRepo = ChatRepository(
            contactDao = daveContactDao,
            messageDao = daveMessageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = daveGroupDao,
            groupMemberDao = daveGroupMemberDao
        ).apply {
            isFastTestMode = true
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
            enableDecoyGets = false
            intraBatchJitterMinMs = 0L
            intraBatchJitterMaxMs = 0L
        }

        try {
            // Seed pre-existing skipped keys on Alice across her 3 direct contacts to verify
            // GroupMemberSlotPollTask is never starved in pollConstantBatch when keys are present.
            val contactNames = listOf("bob" to "Bob", "charlie" to "Charlie", "dave" to "Dave")
            for ((cid, cname) in contactNames) {
                val outKey = CryptoUtils.secureRandomBytes(64)
                val inKey = CryptoUtils.secureRandomBytes(64)
                aliceContactDao.insertOrUpdate(
                    ContactEntity(id = cid, name = cname, chainKeyOut = outKey, chainKeyIn = inKey, counterOut = 0, counterIn = 0, isInitiator = true, isVerified = true)
                )
                val targetDao = when (cid) {
                    "bob" -> bobContactDao
                    "charlie" -> charlieContactDao
                    else -> daveContactDao
                }
                targetDao.insertOrUpdate(
                    ContactEntity(id = "alice", name = "Alice", chainKeyOut = inKey, chainKeyIn = outKey, counterOut = 0, counterIn = 0, isInitiator = false, isVerified = true)
                )
                for (skIdx in 1..3) {
                    aliceSkippedKeyDao.insertOrUpdate(
                        SkippedKeyEntity(
                            contactId = cid,
                            slotIndex = 100 + skIdx,
                            msgKey = CryptoUtils.secureRandomBytes(32),
                            target = CryptoUtils.secureRandomBytes(20),
                            edPrivateKeySeed = CryptoUtils.secureRandomBytes(32)
                        )
                    )
                }
            }

            // 1. Alice creates group and opens chat (simulating repeated UI selectContact calls)
            val group = aliceRepo.createGroup("PQ_4Node_Broadcast_Star", listOf("bob", "charlie", "dave"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)

            aliceRepo.broadcastMyGroupSenderKey(groupId)
            aliceRepo.broadcastMyGroupSenderKey(groupId)
            aliceRepo.relayMissingGroupKeys(groupId, force = false)

            // 2. Bob, Charlie, Dave receive invites and simulate repeated selectContact broadcasts
            assertTrue(bobRepo.pollContactIncoming("alice"))
            assertTrue(charlieRepo.pollContactIncoming("alice"))
            assertTrue(daveRepo.pollContactIncoming("alice"))

            bobRepo.broadcastMyGroupSenderKey(groupId)
            bobRepo.broadcastMyGroupSenderKey(groupId)
            charlieRepo.broadcastMyGroupSenderKey(groupId)
            charlieRepo.broadcastMyGroupSenderKey(groupId)
            daveRepo.broadcastMyGroupSenderKey(groupId)
            daveRepo.broadcastMyGroupSenderKey(groupId)

            // Alice ingests initial controls via pollGroupIncoming
            aliceRepo.pollGroupIncoming(groupId)
            aliceRepo.relayMissingGroupKeys(groupId, force = false)
            bobRepo.pollGroupIncoming(groupId)
            charlieRepo.pollGroupIncoming(groupId)
            daveRepo.pollGroupIncoming(groupId)

            // Turn 1: Alice sends to group -> Bob, Charlie, Dave receive
            assertTrue(aliceRepo.sendGroupMessage(groupId, "Turn1_Alice"))
            assertTrue(bobRepo.pollGroupIncoming(groupId))
            assertTrue(charlieRepo.pollGroupIncoming(groupId))
            assertTrue(daveRepo.pollGroupIncoming(groupId))

            // Turn 2: Bob sends -> Alice receives via pollConstantBatch despite 9 skipped keys!
            assertTrue(bobRepo.sendGroupMessage(groupId, "Turn2_Bob"))
            assertTrue("Alice pollConstantBatch must receive Bob's Turn 2 message", aliceRepo.pollConstantBatch(groupId))
            assertTrue(charlieRepo.pollGroupIncoming(groupId))
            assertTrue(daveRepo.pollGroupIncoming(groupId))

            // Turn 3: Charlie sends -> Alice receives via pollGroupIncoming immediately
            assertTrue(charlieRepo.sendGroupMessage(groupId, "Turn3_Charlie"))
            assertTrue("Alice pollGroupIncoming must receive Charlie's Turn 3 message", aliceRepo.pollGroupIncoming(groupId))
            assertTrue(bobRepo.pollGroupIncoming(groupId))
            assertTrue(daveRepo.pollGroupIncoming(groupId))

            // Turn 4: Dave sends -> Alice receives via pollConstantBatch
            assertTrue(daveRepo.sendGroupMessage(groupId, "Turn4_Dave"))
            assertTrue("Alice pollConstantBatch must receive Dave's Turn 4 message", aliceRepo.pollConstantBatch(groupId))
            assertTrue(bobRepo.pollGroupIncoming(groupId))
            assertTrue(charlieRepo.pollGroupIncoming(groupId))

            assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Turn2_Bob" && !it.isOutgoing })
            assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Turn3_Charlie" && !it.isOutgoing })
            assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Turn4_Dave" && !it.isOutgoing })

            // Verify stale GROUP_SUBTYPE_REKEY / GROUP_SUBTYPE_KEY_BUNDLE with counter=0 does not rewind counterIn > 0
            val bobMemberId = bobGroupDao.getGroupById(groupId)!!.myMemberId
            val bobInitialKey = bobGroupDao.getGroupById(groupId)!!.let {
                // Re-derive Epoch 1 counter=0 key from Alice's original seed via control or compare counterIn stays at 1
                aliceGroupMemberDao.getMember(groupId, bobMemberId)!!
            }
            assertEquals(1, bobInitialKey.counterIn)

            // Reconstruct Bob's initial counter=0 key using the same deterministic seed
            val staleBobKey0 = org.pqchat.dht.protocol.RatchetChain.deriveGroupMemberSenderKey(
                group.rawMyChainKeyOut,
                groupIdBytes,
                testUuidStringToBytes(bobMemberId)
            )
            aliceRepo.processIncomingGroupControl(
                contactId = "bob",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupId = groupIdBytes,
                    groupEpoch = 1L,
                    senderMemberId = testUuidStringToBytes(bobMemberId),
                    senderGroupChainKey = staleBobKey0,
                    currentCounter = 0L,
                    groupName = "PQ_4Node_Broadcast_Star",
                    members = emptyList(),
                    memberKeys = emptyList()
                )
            )
            aliceRepo.processIncomingGroupControl(
                contactId = "bob",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE,
                    groupId = groupIdBytes,
                    groupEpoch = 1L,
                    senderMemberId = testUuidStringToBytes(bobMemberId),
                    senderGroupChainKey = ByteArray(64),
                    currentCounter = 0L,
                    groupName = "PQ_4Node_Broadcast_Star",
                    members = emptyList(),
                    memberKeys = listOf(
                        org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupMemberKey(
                            memberId = testUuidStringToBytes(bobMemberId),
                            counter = 0L,
                            chainKey = staleBobKey0
                        )
                    )
                )
            )

            val bobMemberAfterStale = aliceGroupMemberDao.getMember(groupId, bobMemberId)!!
            assertEquals("Stale REKEY/KEY_BUNDLE must not rewind Alice's counterIn for Bob", 1, bobMemberAfterStale.counterIn)
            assertArrayEquals("Stale REKEY/KEY_BUNDLE must not rewind Alice's chainKeyIn for Bob", bobInitialKey.rawChainKeyIn, bobMemberAfterStale.rawChainKeyIn)

            // Bob's second group message (counter=1) must still decrypt cleanly on Alice!
            assertTrue(bobRepo.sendGroupMessage(groupId, "Turn5_Bob_AfterStaleControl"))
            assertTrue("Alice must decrypt Bob's counter=1 message after stale control rejection", aliceRepo.pollGroupIncoming(groupId))
            assertEquals(1, aliceMessageDao.messages.count { it.textContent?.raw == "Turn5_Bob_AfterStaleControl" && !it.isOutgoing })
        } finally {
            aliceRepo.close()
            bobRepo.close()
            charlieRepo.close()
            daveRepo.close()
            dhtNode.stop()
        }
    }

    private data class RegressionPeerHarness(
        val contactDao: FakeContactDao,
        val messageDao: FakeMessageDao,
        val groupDao: FakeGroupDao,
        val groupMemberDao: FakeGroupMemberDao,
        val repo: ChatRepository
    )

    private fun createRegressionPeer(dhtNode: org.pqchat.dht.dht.leaf.DhtClient): RegressionPeerHarness {
        val contactDao = FakeContactDao()
        val messageDao = FakeMessageDao()
        val groupDao = FakeGroupDao()
        val groupMemberDao = FakeGroupMemberDao()
        val repo = ChatRepository(
            contactDao = contactDao,
            messageDao = messageDao,
            chunkDao = FakeChunkDao(),
            pendingRekeyOfferDao = null,
            skippedKeyDao = null,
            dhtLeafNode = dhtNode,
            pendingAckQueue = PendingAckQueue(),
            groupDao = groupDao,
            groupMemberDao = groupMemberDao
        )
        return RegressionPeerHarness(contactDao, messageDao, groupDao, groupMemberDao, repo)
    }

    private suspend fun setupRegressionPairwiseChannel(
        initiator: RegressionPeerHarness,
        responder: RegressionPeerHarness,
        initiatorIdInResponder: String,
        initiatorNameInResponder: String,
        responderIdInInitiator: String,
        responderNameInInitiator: String
    ) {
        val outKey = CryptoUtils.secureRandomBytes(64)
        val inKey = CryptoUtils.secureRandomBytes(64)
        initiator.contactDao.insertOrUpdate(
            ContactEntity(
                id = responderIdInInitiator,
                name = responderNameInInitiator,
                chainKeyOut = outKey,
                chainKeyIn = inKey,
                counterOut = 0,
                counterIn = 0,
                isInitiator = true,
                isVerified = true
            )
        )
        responder.contactDao.insertOrUpdate(
            ContactEntity(
                id = initiatorIdInResponder,
                name = initiatorNameInResponder,
                chainKeyOut = inKey,
                chainKeyIn = outKey,
                counterOut = 0,
                counterIn = 0,
                isInitiator = false,
                isVerified = true
            )
        )
    }

    @Test
    fun testAdvancedKeyBundleAndRekeyDoNotSkipUnreceivedMessageZeroOnSameChain() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val dave = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, dave, "alice", "Alice", "dave", "Dave")

            val group = alice.repo.createGroup("Advanced_Bundle_Guard_Group", listOf("dave"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)
            val aliceMemberId = group.myMemberId
            val aliceMemberIdBytes = testUuidStringToBytes(aliceMemberId)

            assertTrue("Dave must ingest Alice's group invite", dave.repo.pollContactIncoming("alice"))
            val daveAliceInitial = dave.groupMemberDao.getMember(groupId, aliceMemberId)!!
            assertEquals(0, daveAliceInitial.counterIn)
            val aliceKey0 = daveAliceInitial.rawChainKeyIn.copyOf()

            // Alice sends Turn 1 (counter=0) while Dave has not polled the group yet, advancing Alice's local chain to counter=1
            assertTrue("Alice must send counter=0 group message", alice.repo.sendGroupMessage(groupId, "Turn1_Msg0_InFlight"))
            val aliceAdvancedGroup = alice.groupDao.getGroupById(groupId)!!
            assertEquals(1, aliceAdvancedGroup.myCounterOut)
            val aliceKey1 = aliceAdvancedGroup.rawMyChainKeyOut.copyOf()

            // Simulate delayed Alice KEY_BUNDLE and REKEY arriving with Alice's already-advanced state (counter=1)
            dave.repo.processIncomingGroupControl(
                contactId = "alice",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE,
                    groupId = groupIdBytes,
                    groupEpoch = 1L,
                    senderMemberId = aliceMemberIdBytes,
                    senderGroupChainKey = ByteArray(64),
                    currentCounter = 0L,
                    groupName = "Advanced_Bundle_Guard_Group",
                    members = emptyList(),
                    memberKeys = listOf(
                        org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupMemberKey(
                            memberId = aliceMemberIdBytes,
                            counter = 1L,
                            chainKey = aliceKey1
                        )
                    )
                )
            )
            dave.repo.processIncomingGroupControl(
                contactId = "alice",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupId = groupIdBytes,
                    groupEpoch = 1L,
                    senderMemberId = aliceMemberIdBytes,
                    senderGroupChainKey = aliceKey1,
                    currentCounter = 1L,
                    groupName = "Advanced_Bundle_Guard_Group",
                    members = emptyList(),
                    memberKeys = emptyList()
                )
            )

            // Same-chain advanced counter=1 control must NOT skip Dave's unreceived counter=0 slot
            val daveAliceAfterRelay = dave.groupMemberDao.getMember(groupId, aliceMemberId)!!
            assertEquals("Dave counterIn must remain at 0 for unreceived message 0", 0, daveAliceAfterRelay.counterIn)
            assertArrayEquals("Dave chainKeyIn must remain at chain(0)", aliceKey0, daveAliceAfterRelay.rawChainKeyIn)

            // Dave must still decrypt the in-flight counter=0 message
            assertTrue("Dave must poll and decrypt Alice's message 0", dave.repo.pollGroupIncoming(groupId))
            assertEquals(1, dave.messageDao.messages.count { it.textContent?.raw == "Turn1_Msg0_InFlight" && !it.isOutgoing })
        } finally {
            alice.repo.close()
            dave.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testOlderEpochRekeyDoesNotOverwriteNewerEpochMemberKey() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")

            val group = alice.repo.createGroup("Epoch_Monotonicity_Group", listOf("bob"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)
            assertTrue(bob.repo.pollContactIncoming("alice"))
            val bobMemberId = bob.groupDao.getGroupById(groupId)!!.myMemberId
            val bobMemberIdBytes = testUuidStringToBytes(bobMemberId)

            val epoch2Key = CryptoUtils.secureRandomBytes(64)
            alice.repo.processIncomingGroupControl(
                contactId = "bob",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupId = groupIdBytes,
                    groupEpoch = 2L,
                    senderMemberId = bobMemberIdBytes,
                    senderGroupChainKey = epoch2Key,
                    currentCounter = 0L,
                    groupName = "Epoch_Monotonicity_Group",
                    members = emptyList(),
                    memberKeys = emptyList()
                )
            )
            val afterEpoch2 = alice.groupMemberDao.getMember(groupId, bobMemberId)!!
            assertArrayEquals("Epoch 2 REKEY must update member key", epoch2Key, afterEpoch2.rawChainKeyIn)

            // Deliver stale Epoch 1 REKEY with a higher counter
            val epoch1StaleKey = CryptoUtils.secureRandomBytes(64)
            alice.repo.processIncomingGroupControl(
                contactId = "bob",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupId = groupIdBytes,
                    groupEpoch = 1L,
                    senderMemberId = bobMemberIdBytes,
                    senderGroupChainKey = epoch1StaleKey,
                    currentCounter = 5L,
                    groupName = "Epoch_Monotonicity_Group",
                    members = emptyList(),
                    memberKeys = emptyList()
                )
            )
            val afterStaleEpoch1 = alice.groupMemberDao.getMember(groupId, bobMemberId)!!
            assertArrayEquals("Stale Epoch 1 REKEY must never overwrite Epoch 2 key", epoch2Key, afterStaleEpoch1.rawChainKeyIn)
            assertEquals(0, afterStaleEpoch1.counterIn)
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testRepublishRecentGroupMessagesSkipsTombstoneAndRepublishesEvictedSlot() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")

            val group = alice.repo.createGroup("Republish_Tombstone_Guard", listOf("bob", "charlie"))
            val groupId = group.groupId
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))

            val keysBeforeSend = dhtNode.storage.keys.toSet()
            assertTrue(alice.repo.sendGroupMessage(groupId, "Msg_For_Bob_And_Charlie"))
            val newSlots = dhtNode.storage.keys - keysBeforeSend
            assertEquals("Sending to Bob & Charlie must create 2 recipient slots", 2, newSlots.size)

            // Bob polls and tombstones his slot
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            val bobTombstonedKey = newSlots.single { (dhtNode.storage[it]?.item?.seq ?: 0L) > 1L }
            val charliePendingKey = newSlots.single { it != bobTombstonedKey }
            val bobTombstoneEntry = dhtNode.storage[bobTombstonedKey]!!.item
            val bobTombstoneSeq = bobTombstoneEntry.seq
            val bobTombstoneBytes = bobTombstoneEntry.v.copyOf()

            // Simulate DHT eviction of Charlie's unconsumed slot
            dhtNode.storage.remove(charliePendingKey)

            // Republish must leave Bob's tombstone untouched and restore Charlie's evicted slot
            val republished = alice.repo.republishRecentGroupMessages(groupId, force = true)
            assertEquals("Only Charlie's unconsumed slot should be republished", 1, republished)

            val bobAfterRepublish = dhtNode.storage[bobTombstonedKey]!!.item
            assertEquals("Bob tombstone seq must remain unchanged", bobTombstoneSeq, bobAfterRepublish.seq)
            assertArrayEquals("Bob tombstone noise bytes must not be overwritten", bobTombstoneBytes, bobAfterRepublish.v)

            assertNotNull("Charlie's evicted slot must be restored on DHT", dhtNode.storage[charliePendingKey])
            assertTrue("Charlie must receive message after republish", charlie.repo.pollGroupIncoming(groupId))
            assertEquals(1, charlie.messageDao.messages.count { it.textContent?.raw == "Msg_For_Bob_And_Charlie" && !it.isOutgoing })
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testGroup50MessageAutoRekeyResetsBitmapAndContinuesDelivery() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")

            val group = alice.repo.createGroup("Auto_Rekey_50_Group", listOf("bob", "charlie"))
            val groupId = group.groupId
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))

            // First message at Epoch 1, Counter 0 sets bit 0 in Bob's and Charlie's bitmaps
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_Counter0"))
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertTrue(charlie.repo.pollGroupIncoming(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Epoch1_Counter0" && !it.isOutgoing })
            assertEquals(1, charlie.messageDao.messages.count { it.textContent?.raw == "Epoch1_Counter0" && !it.isOutgoing })

            // Send counters 1..49 in Epoch 1 (total 50 messages -> myCounterOut hits 50)
            for (idx in 1 until org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL) {
                assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_Msg_$idx"))
            }
            val groupBeforeRekey = alice.groupDao.getGroupById(groupId)!!
            assertEquals(1L, groupBeforeRekey.groupEpoch)
            assertEquals(org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL, groupBeforeRekey.myCounterOut)

            // Message #51 must automatically rotate sender keys to Epoch 2 and transmit at new Counter 0
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_Counter0_After_50"))
            val groupAfterRekey = alice.groupDao.getGroupById(groupId)!!
            assertEquals("Group epoch must auto-increment to 2 after 50 messages", 2L, groupAfterRekey.groupEpoch)
            assertEquals("New epoch counterOut must advance from 0 to 1", 1, groupAfterRekey.myCounterOut)

            // Bob and Charlie ingest GROUP_SUBTYPE_REKEY and must NOT skip Epoch 2 Counter 0 via stale Epoch 1 bitmap
            assertTrue("Bob must ingest Epoch 2 REKEY control frame", bob.repo.pollContactIncoming("alice"))
            assertTrue("Charlie must ingest Epoch 2 REKEY control frame", charlie.repo.pollContactIncoming("alice"))
            assertTrue("Bob must decrypt Epoch 2 Counter 0 message", bob.repo.pollGroupIncoming(groupId))
            assertTrue("Charlie must decrypt Epoch 2 Counter 0 message", charlie.repo.pollGroupIncoming(groupId))
            assertEquals(
                1,
                bob.messageDao.messages.count { it.textContent?.raw == "Epoch2_Counter0_After_50" && !it.isOutgoing }
            )
            assertEquals(
                1,
                charlie.messageDao.messages.count { it.textContent?.raw == "Epoch2_Counter0_After_50" && !it.isOutgoing }
            )
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testPollConstantBatchDoesNotOverwriteConcurrentGroupRekeyState() = runBlocking {
        val baseDht = FakeDht()
        val intercepted = java.util.concurrent.atomic.AtomicBoolean(false)
        val fetchedInFlight = kotlinx.coroutines.CompletableDeferred<Unit>()
        val releaseInFlight = kotlinx.coroutines.CompletableDeferred<Unit>()
        var watchedTarget: ByteArray? = null

        val hookedDhtForBob = object : org.pqchat.dht.dht.leaf.DhtClient by baseDht {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): org.pqchat.dht.dht.leaf.DhtLeafNode.MutableItem? {
                val result = baseDht.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
                val watched = watchedTarget
                if (watched != null && target.contentEquals(watched) && result != null && intercepted.compareAndSet(false, true)) {
                    fetchedInFlight.complete(Unit)
                    releaseInFlight.await()
                }
                return result
            }
        }

        val alice = createRegressionPeer(baseDht)
        val bob = createRegressionPeer(hookedDhtForBob)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            val group = alice.repo.createGroup("Concurrent_Rekey_Race_Group", listOf("bob"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)

            assertTrue(bob.repo.pollContactIncoming("alice"))
            val bobGroup = bob.groupDao.getGroupById(groupId)!!
            val aliceInBobBefore = bob.groupMemberDao.getMember(groupId, group.myMemberId)!!
            assertEquals(0, aliceInBobBefore.counterIn)
            val epoch1Key0 = aliceInBobBefore.rawChainKeyIn.copyOf()

            // Publish Epoch 1 Counter 0 message and arm hook so pollConstantBatch stalls after fetching it
            val slot0Target = RatchetChain.deriveGroupRecipientSlot(
                chainKey = epoch1Key0,
                counter = 0,
                groupId = groupIdBytes,
                senderMemberId = testUuidStringToBytes(group.myMemberId),
                recipientMemberId = testUuidStringToBytes(bobGroup.myMemberId)
            ).target
            watchedTarget = slot0Target
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_InFlight_Msg0"))

            val batchJob = this@runBlocking.async(kotlinx.coroutines.Dispatchers.Default) {
                bob.repo.pollConstantBatch(groupId)
            }
            kotlinx.coroutines.withTimeout(10_000L) {
                fetchedInFlight.await()
            }

            // While pollConstantBatch holds the stale Epoch 1 snapshot in-flight, advance Alice to Epoch 2
            for (idx in 1 until org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL) {
                assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_Filler_$idx"))
            }
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_PostRace_Msg0"))
            assertTrue("Bob must ingest Epoch 2 REKEY concurrently", bob.repo.pollContactIncoming("alice"))

            val aliceInBobEpoch2 = bob.groupMemberDao.getMember(groupId, group.myMemberId)!!
            assertEquals(0, aliceInBobEpoch2.counterIn)
            val epoch2Key0 = aliceInBobEpoch2.rawChainKeyIn.copyOf()
            assertFalse("Bob must now hold rotated Epoch 2 key", epoch2Key0.contentEquals(epoch1Key0))

            // Release the stale Epoch 1 pollConstantBatch task and verify Epoch 2 state is preserved
            releaseInFlight.complete(Unit)
            batchJob.await()

            val aliceInBobAfterBatch = bob.groupMemberDao.getMember(groupId, group.myMemberId)!!
            assertEquals("Stale Epoch 1 task must not advance Epoch 2 counterIn", 0, aliceInBobAfterBatch.counterIn)
            assertArrayEquals("Stale Epoch 1 task must not overwrite Epoch 2 chainKeyIn", epoch2Key0, aliceInBobAfterBatch.rawChainKeyIn)

            assertTrue("Bob must decrypt Epoch 2 message cleanly", bob.repo.pollGroupIncoming(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Epoch2_PostRace_Msg0" && !it.isOutgoing })
            assertEquals(1, bob.groupMemberDao.getMember(groupId, group.myMemberId)!!.counterIn)
        } finally {
            releaseInFlight.complete(Unit)
            alice.repo.close()
            bob.repo.close()
            baseDht.stop()
        }
    }

    @Test
    fun testGroupLookaheadGapFillSkipsTombstonedLookaheadSlotCleanly() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            val group = alice.repo.createGroup("Lookahead_Gap_Skip_Group", listOf("bob"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)

            assertTrue(bob.repo.pollContactIncoming("alice"))
            val bobGroup = bob.groupDao.getGroupById(groupId)!!
            val aliceInBob = bob.groupMemberDao.getMember(groupId, group.myMemberId)!!
            val slot0TargetHex = CryptoUtils.toHex(
                RatchetChain.deriveGroupRecipientSlot(
                    chainKey = aliceInBob.rawChainKeyIn,
                    counter = 0,
                    groupId = groupIdBytes,
                    senderMemberId = testUuidStringToBytes(group.myMemberId),
                    recipientMemberId = testUuidStringToBytes(bobGroup.myMemberId)
                ).target
            )

            // Alice sends 3 messages; temporarily withhold counter=0 so lookahead delivers 1 & 2 and tombstones them
            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Msg_0"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Msg_1"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Msg_2"))

            val withheldEntry0 = dhtNode.storage.remove(slot0TargetHex)
            assertNotNull("Slot 0 must exist before out-of-order simulation", withheldEntry0)

            assertTrue("Lookahead batch must receive counters 1 and 2", bob.repo.pollConstantBatch(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Gap_Msg_1" && !it.isOutgoing })
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Gap_Msg_2" && !it.isOutgoing })
            assertEquals("counterIn stays at missing slot 0", 0, bob.groupMemberDao.getMember(groupId, group.myMemberId)!!.counterIn)

            // Restore slot 0; pollGroupIncoming must gap-fill 0 and skip self-tombstoned 1 & 2 directly to counter 3
            dhtNode.storage[slot0TargetHex] = withheldEntry0!!
            assertTrue("Bob must receive gap-filled slot 0", bob.repo.pollGroupIncoming(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Gap_Msg_0" && !it.isOutgoing })
            assertEquals("counterIn must jump over tombstoned lookahead slots to 3", 3, bob.groupMemberDao.getMember(groupId, group.myMemberId)!!.counterIn)

            // Subsequent counter=3 message must decrypt without stalling on old tombstones
            assertTrue(alice.repo.sendGroupMessage(groupId, "Post_Gap_Msg_3"))
            assertTrue("Bob must decrypt counter 3 after gap fill", bob.repo.pollGroupIncoming(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Post_Gap_Msg_3" && !it.isOutgoing })
            assertEquals(4, bob.groupMemberDao.getMember(groupId, group.myMemberId)!!.counterIn)
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testPollConstantBatchSkipsAlreadyReceivedLookaheadGroupSlots() = runBlocking {
        val dhtNode = FakeDht()
        val queriedTargets = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val recordingBobDht = object : org.pqchat.dht.dht.leaf.DhtClient by dhtNode {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): org.pqchat.dht.dht.leaf.DhtLeafNode.MutableItem? {
                queriedTargets.add(CryptoUtils.toHex(target))
                return dhtNode.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            }
        }
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(recordingBobDht)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            val group = alice.repo.createGroup("Skip_Received_Lookahead_Group", listOf("bob"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)

            assertTrue(bob.repo.pollContactIncoming("alice"))
            val bobGroup = bob.groupDao.getGroupById(groupId)!!
            val aliceInBob = bob.groupMemberDao.getMember(groupId, group.myMemberId)!!
            fun slotHex(counter: Int): String = CryptoUtils.toHex(
                RatchetChain.deriveGroupRecipientSlot(
                    chainKey = aliceInBob.rawChainKeyIn,
                    counter = counter,
                    groupId = groupIdBytes,
                    senderMemberId = testUuidStringToBytes(group.myMemberId),
                    recipientMemberId = testUuidStringToBytes(bobGroup.myMemberId)
                ).target
            )
            val slot0Hex = slotHex(0)
            val slot1Hex = slotHex(1)
            val slot2Hex = slotHex(2)

            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Skip_0"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Skip_1"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Gap_Skip_2"))

            // Withhold slot 0 so lookahead delivers and marks slots 1 & 2 received while counterIn stays at 0.
            val withheld0 = dhtNode.storage.remove(slot0Hex)
            assertNotNull(withheld0)

            assertTrue(bob.repo.pollConstantBatch(groupId))
            assertEquals(0, bob.groupMemberDao.getMember(groupId, group.myMemberId)!!.counterIn)
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Gap_Skip_1" && !it.isOutgoing })
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Gap_Skip_2" && !it.isOutgoing })

            queriedTargets.clear()
            bob.repo.pollConstantBatch(groupId)

            assertTrue("Missing counter 0 slot must still be polled", slot0Hex in queriedTargets)
            assertFalse("Already-received lookahead slot 1 must not be re-polled", slot1Hex in queriedTargets)
            assertFalse("Already-received lookahead slot 2 must not be re-polled", slot2Hex in queriedTargets)
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testPollGroupIncomingIngestsEpoch2RekeyEvenDuringActiveEpoch1Burst() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")

            val group = alice.repo.createGroup("Burst_Rekey_Unstarved_Group", listOf("bob", "charlie"))
            val groupId = group.groupId
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))

            // Alice sends a 50-message Epoch 1 burst and auto-rekeys to Epoch 2 with Msg #51
            for (idx in 0 until org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL) {
                assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_Burst_$idx"))
            }
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_During_Burst"))

            // Bob calls ONLY pollGroupIncoming (unread Epoch 1 frames exist, so anyReceived == true),
            // yet pollGroupIncoming must still poll 1-on-1 contacts, ingest REKEY, and decrypt Epoch 2
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertEquals(
                "Bob must ingest Epoch 2 REKEY and decrypt Epoch 2 message despite Epoch 1 burst",
                1,
                bob.messageDao.messages.count { it.textContent?.raw == "Epoch2_During_Burst" && !it.isOutgoing }
            )
            assertTrue(charlie.repo.pollGroupIncoming(groupId))
            assertEquals(
                1,
                charlie.messageDao.messages.count { it.textContent?.raw == "Epoch2_During_Burst" && !it.isOutgoing }
            )
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testFourNode50MessageAutoRekeyWithLaggingPeersAndRelayKeys() = runBlocking {
        val dhtNode = FakeDht()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)
        val dave = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")
            setupRegressionPairwiseChannel(alice, dave, "alice", "Alice", "dave", "Dave")

            val group = alice.repo.createGroup("PQ_MultiNode_Group", listOf("bob", "charlie", "dave"))
            val groupId = group.groupId
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))
            assertTrue(dave.repo.pollContactIncoming("alice"))

            // Alice sends 50 Epoch-1 messages while Bob, Charlie, and Dave lag without polling
            for (idx in 0 until org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL) {
                assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_LagBurst_$idx"))
            }

            // Msg #51 triggers automatic Epoch 2 rotation (counter 0), Msg #52 is verification (counter 1)
            assertTrue(alice.repo.sendGroupMessage(groupId, "R65"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_AutoRekey_Verified_4N"))

            val aliceGroupAfter = alice.groupDao.getGroupById(groupId)!!
            assertEquals(2L, aliceGroupAfter.groupEpoch)
            assertEquals(2, aliceGroupAfter.myCounterOut)

            // Calling relayMissingGroupKeys right after auto-rekey must not emit a skipping KEY_BUNDLE
            alice.repo.relayMissingGroupKeys(groupId, force = false)

            assertTrue("Bob must decrypt Epoch 2 verification on single poll", bob.repo.pollGroupIncoming(groupId))
            assertTrue("Charlie must decrypt Epoch 2 verification on single poll", charlie.repo.pollGroupIncoming(groupId))
            assertTrue("Dave must decrypt Epoch 2 verification on single poll", dave.repo.pollGroupIncoming(groupId))

            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Epoch2_AutoRekey_Verified_4N" && !it.isOutgoing })
            assertEquals(1, charlie.messageDao.messages.count { it.textContent?.raw == "Epoch2_AutoRekey_Verified_4N" && !it.isOutgoing })
            assertEquals(1, dave.messageDao.messages.count { it.textContent?.raw == "Epoch2_AutoRekey_Verified_4N" && !it.isOutgoing })
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dave.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testOutOfOrderKeyBundleThenRekeySelfHealsSkippedEpochStart() = runBlocking {
        val dhtNode = FakeDht()
        val blockedBobTargets = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val bobDht = object : org.pqchat.dht.dht.leaf.DhtClient by dhtNode {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): org.pqchat.dht.dht.leaf.DhtLeafNode.MutableItem? {
                if (CryptoUtils.toHex(target) in blockedBobTargets) return null
                return dhtNode.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            }
        }
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(bobDht)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")

            val group = alice.repo.createGroup("Self_Heal_OutOfOrder_Rekey", listOf("bob"))
            val groupId = group.groupId
            val groupIdBytes = testUuidStringToBytes(groupId)
            val aliceMemberId = group.myMemberId
            val aliceMemberIdBytes = testUuidStringToBytes(aliceMemberId)

            assertTrue(bob.repo.pollContactIncoming("alice"))

            // Withhold Alice's next 1-on-1 slot (Epoch 2 REKEY) so background lookahead polling
            // cannot ingest REKEY(epoch=2, counter=0) before KEY_BUNDLE(epoch=2, counter=2) arrives.
            val bobAliceContact = bob.contactDao.getContactById("alice")!!
            val aliceRekeySlot = RatchetChain.deriveSlot(bobAliceContact.chainKeyIn, bobAliceContact.counterIn)
            try {
                blockedBobTargets.add(CryptoUtils.toHex(aliceRekeySlot.target))
            } finally {
                aliceRekeySlot.msgKey.fill(0)
                aliceRekeySlot.edPrivateKeySeed.fill(0)
                aliceRekeySlot.nextChainKey.fill(0)
            }

            // Alice rotates to Epoch 2 and captures Epoch 2 chainKey(0)
            assertTrue(alice.repo.rotateGroupSenderKey(groupId))
            val epoch2GroupAtZero = alice.groupDao.getGroupById(groupId)!!
            assertEquals(2L, epoch2GroupAtZero.groupEpoch)
            assertEquals(0, epoch2GroupAtZero.myCounterOut)
            val epoch2Key0 = epoch2GroupAtZero.rawMyChainKeyOut.copyOf()

            assertTrue(alice.repo.sendGroupMessage(groupId, "R65_Counter0"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_AutoRekey_Verified_4N"))
            val epoch2GroupAtTwo = alice.groupDao.getGroupById(groupId)!!
            assertEquals(2, epoch2GroupAtTwo.myCounterOut)
            val epoch2Key2 = epoch2GroupAtTwo.rawMyChainKeyOut.copyOf()

            // Deliver out-of-order KEY_BUNDLE(epoch=2, counter=2) BEFORE REKEY(epoch=2, counter=0)
            bob.repo.processIncomingGroupControl(
                contactId = "alice",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE,
                    groupId = groupIdBytes,
                    groupEpoch = 2L,
                    senderMemberId = aliceMemberIdBytes,
                    senderGroupChainKey = ByteArray(64),
                    currentCounter = 0L,
                    groupName = "Self_Heal_OutOfOrder_Rekey",
                    members = emptyList(),
                    memberKeys = listOf(
                        org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupMemberKey(
                            memberId = aliceMemberIdBytes,
                            counter = 2L,
                            chainKey = epoch2Key2
                        )
                    )
                )
            )
            assertEquals(2, bob.groupMemberDao.getMember(groupId, aliceMemberId)!!.counterIn)

            // Delayed REKEY(epoch=2, counter=0) arrives and must self-heal counterIn back to 0
            bob.repo.processIncomingGroupControl(
                contactId = "alice",
                control = org.pqchat.dht.crypto.BinaryFrameCodec.DecodedPayload.GroupControl(
                    controlSubType = org.pqchat.dht.crypto.BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupId = groupIdBytes,
                    groupEpoch = 2L,
                    senderMemberId = aliceMemberIdBytes,
                    senderGroupChainKey = epoch2Key0,
                    currentCounter = 0L,
                    groupName = "Self_Heal_OutOfOrder_Rekey",
                    members = emptyList(),
                    memberKeys = emptyList()
                )
            )
            val bobAliceHealed = bob.groupMemberDao.getMember(groupId, aliceMemberId)!!
            assertEquals("Out-of-order REKEY(counter=0) must rewind skipped Epoch 2 start", 0, bobAliceHealed.counterIn)
            assertArrayEquals(epoch2Key0, bobAliceHealed.rawChainKeyIn)

            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "R65_Counter0" && !it.isOutgoing })
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "Epoch2_AutoRekey_Verified_4N" && !it.isOutgoing })
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testFourNodeGroupInviteUnderDualStackWithBobAfterDirectChat() = runBlocking {
        val baseDht = FakeDht()
        val bobInviteDrop = java.util.concurrent.atomic.AtomicBoolean(false)
        val droppedInviteTargets = java.util.Collections.synchronizedSet(mutableSetOf<String>())
        var watchedBobSlot1Hex: String? = null

        val primaryInterceptedForAlice = object : org.pqchat.dht.dht.leaf.DhtClient by baseDht {
            override suspend fun putMutable(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                sk: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                val targetHex = CryptoUtils.toHex(target)
                if (bobInviteDrop.get() && targetHex == watchedBobSlot1Hex) {
                    droppedInviteTargets.add(targetHex)
                    return false
                }
                return baseDht.putMutable(target, v, seq, salt, sk, skipLocalStore)
            }
        }
        val dualStackForAlice = org.pqchat.dht.network.transport.DualStackDhtClient(
            primaryDht = primaryInterceptedForAlice,
            secondaryLibp2p = FakeDht(),
            initialMode = org.pqchat.dht.network.transport.TransportMode.MAINLINE_BEP44_ONLY
        )

        val alice = createRegressionPeer(dualStackForAlice)
        val bob = createRegressionPeer(baseDht)
        val charlie = createRegressionPeer(baseDht)
        val dave = createRegressionPeer(baseDht)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")
            setupRegressionPairwiseChannel(alice, dave, "alice", "Alice", "dave", "Dave")

            // Mirror Nightly Phase 2: Alice <-> Bob direct messaging advances Bob to counter=1
            assertTrue(alice.repo.sendTextMessage("bob", "Hello_Bob_PQ_Direct_Message"))
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(bob.repo.sendTextMessage("alice", "Hello_Alice_Direct_ACK_PQC"))
            assertTrue(alice.repo.pollContactIncoming("bob"))

            val aliceBobContact = alice.contactDao.getContactById("bob")!!
            assertEquals(1, aliceBobContact.counterOut)
            assertEquals(1, aliceBobContact.counterIn)

            // Predict Bob's next 1-on-1 slot (counter=1) and fail its initial PUT during createGroup
            watchedBobSlot1Hex = CryptoUtils.toHex(RatchetChain.deriveSlot(aliceBobContact.chainKeyOut, 1).target)
            bobInviteDrop.set(true)

            val group = alice.repo.createGroup("PQ_MultiNode_Group", listOf("bob", "charlie", "dave"))
            val groupId = group.groupId
            assertTrue("Dropped Bob invite PUT must be observed", droppedInviteTargets.contains(watchedBobSlot1Hex))

            // Charlie and Dave receive invite right away; Bob does not yet have it
            assertTrue(charlie.repo.pollContactIncoming("alice"))
            assertTrue(dave.repo.pollContactIncoming("alice"))
            assertFalse(bob.repo.pollContactIncoming("alice"))
            assertNull(bob.groupDao.getGroupById(groupId))

            // Restore network for Bob's slot and run unconfirmed control retransmission (sync)
            bobInviteDrop.set(false)
            val retransmitted = alice.repo.retransmitUnconfirmedGroupControls(
                currentTimeMs = System.currentTimeMillis() + 60_000L
            )
            assertTrue("Expected at least one retransmitted invite control", retransmitted >= 1)

            assertTrue("Bob must receive retransmitted group invite", bob.repo.pollContactIncoming("alice"))
            assertNotNull("Bob must join PQ_MultiNode_Group", bob.groupDao.getGroupById(groupId))
            assertNotNull("Charlie must join PQ_MultiNode_Group", charlie.groupDao.getGroupById(groupId))
            assertNotNull("Dave must join PQ_MultiNode_Group", dave.groupDao.getGroupById(groupId))
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dave.repo.close()
            dualStackForAlice.stop()
            baseDht.stop()
        }
    }

    @Test
    fun testConcurrentPeerRekeyPollingDoesNotDeadlockContactMutexes() = runBlocking {
        val dhtNode = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtNode.start()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")

            val group = alice.repo.createGroup("Concurrent_Rekey_No_Deadlock", listOf("bob", "charlie"))
            val groupId = group.groupId

            // Both peers join and concurrently publish their GROUP_SUBTYPE_REKEY controls to Alice
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))

            // Alice polls Bob and Charlie concurrently inside pollGroupIncoming; previously this deadlocked
            // for 40s in an AB-BA lock inversion between contactMutex("bob") and contactMutex("charlie").
            // pollGroupIncoming returns false here because only control REKEY frames (no group data frames) exist yet.
            withTimeout(5_000L) {
                alice.repo.pollGroupIncoming(groupId)
            }
            val aliceMembersAfterPoll = alice.groupMemberDao.getMembersForGroup(groupId)
            assertEquals(3, aliceMembersAfterPoll.size)
            assertTrue(
                "Alice must synchronize all 3 member keys without deadlock",
                aliceMembersAfterPoll.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
            )

            // Both Bob and Charlie receive each other's relayed sender keys cleanly
            bob.repo.pollContactIncoming("alice")
            charlie.repo.pollContactIncoming("alice")

            val bobGroup = bob.groupDao.getGroupById(groupId)!!
            val charlieGroup = charlie.groupDao.getGroupById(groupId)!!

            assertTrue(bob.repo.sendGroupMessage(groupId, "Bob_No_Deadlock"))
            assertTrue(charlie.repo.pollGroupIncoming(groupId))
            assertEquals(1, charlie.messageDao.messages.count { it.textContent?.raw == "Bob_No_Deadlock" && !it.isOutgoing })
            assertNotNull(charlie.groupMemberDao.getMember(groupId, bobGroup.myMemberId))
            assertNotNull(bob.groupMemberDao.getMember(groupId, charlieGroup.myMemberId))
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testPollGroupIncomingDrainsOver25BurstMessagesInSinglePass() = runBlocking {
        val dhtNode = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtNode.start()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")

            val group = alice.repo.createGroup("Single_Pass_Burst_35", listOf("bob"))
            val groupId = group.groupId
            val aliceMemberId = group.myMemberId

            assertTrue(bob.repo.pollContactIncoming("alice"))

            for (i in 0 until 35) {
                assertTrue("Failed to send burst msg $i", alice.repo.sendGroupMessage(groupId, "BurstMsg_$i"))
            }

            assertTrue("Bob must receive burst messages in a single pollGroupIncoming pass", bob.repo.pollGroupIncoming(groupId))
            assertEquals(35, bob.groupMemberDao.getMember(groupId, aliceMemberId)!!.counterIn)
            assertEquals(35, bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing })
            assertEquals(1, bob.messageDao.messages.count { it.textContent?.raw == "BurstMsg_34" && !it.isOutgoing })
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testRepublishRecentGroupMessagesSkipsIntactSlotsWhenNotForced() = runBlocking {
        val dhtNode = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtNode.start()
        var countedPutCalls = 0
        val countedGetCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val countingAliceDht = object : org.pqchat.dht.dht.leaf.DhtClient by dhtNode {
            override suspend fun getMutable(
                target: ByteArray,
                salt: ByteArray?,
                skipLocalStore: Boolean,
                timeoutMs: Long,
                probeAllReplicas: Boolean,
                minSeq: Long
            ): org.pqchat.dht.dht.leaf.DhtLeafNode.MutableItem? {
                countedGetCalls.incrementAndGet()
                return dhtNode.getMutable(target, salt, skipLocalStore, timeoutMs, probeAllReplicas, minSeq)
            }

            override suspend fun putMutable(
                target: ByteArray,
                v: ByteArray,
                seq: Long,
                salt: ByteArray?,
                sk: ByteArray,
                skipLocalStore: Boolean
            ): Boolean {
                countedPutCalls++
                return dhtNode.putMutable(target, v, seq, salt, sk, skipLocalStore)
            }
        }
        val alice = createRegressionPeer(countingAliceDht)
        val bob = createRegressionPeer(dhtNode)
        val charlie = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")
            setupRegressionPairwiseChannel(alice, charlie, "alice", "Alice", "charlie", "Charlie")

            val group = alice.repo.createGroup("Intact_Skip_Group", listOf("bob", "charlie"))
            val groupId = group.groupId
            assertTrue(bob.repo.pollContactIncoming("alice"))
            assertTrue(charlie.repo.pollContactIncoming("alice"))

            val keysBeforeSend = dhtNode.storage.keys.toSet()
            assertTrue(alice.repo.sendGroupMessage(groupId, "Intact_Vs_Evicted"))
            val newSlots = (dhtNode.storage.keys - keysBeforeSend).toList()
            assertEquals("Must create 2 per-recipient DHT slots", 2, newSlots.size)

            // Evict only the second slot (first remains intact on DHT); unforced republish must skip the intact slot
            val intactKey = newSlots[0]
            val evictedKey = newSlots[1]
            dhtNode.storage.remove(evictedKey)

            countedPutCalls = 0
            countedGetCalls.set(0)
            val republished = alice.repo.republishRecentGroupMessages(
                groupId = groupId,
                force = false,
                currentTimeMs = System.currentTimeMillis() + 15_000L
            )
            assertEquals("Unforced republish must skip intact slot and only republish evicted slot", 1, republished)
            assertEquals("OFF republish checks must issue exactly 1 GET per frame (no 3x shard discovery)", 2, countedGetCalls.get())
            assertEquals("Only evicted slot should trigger putMutable", 1, countedPutCalls)
            assertNotNull("Intact slot must remain stored", dhtNode.storage[intactKey])
            assertNotNull("Evicted slot must be restored on DHT", dhtNode.storage[evictedKey])

            // Forced republish should still republish when explicitly requested
            val forced = alice.repo.republishRecentGroupMessages(groupId, force = true)
            assertEquals("Forced republish must still process recent slots", 2, forced)
        } finally {
            alice.repo.close()
            bob.repo.close()
            charlie.repo.close()
            dhtNode.stop()
        }
    }

    @Test
    fun testPollGroupIncomingReceivesOutOfOrderEpoch2SlotViaLookahead() = runBlocking {
        fun uuidToBytes(uuidStr: String): ByteArray {
            val u = java.util.UUID.fromString(uuidStr)
            return java.nio.ByteBuffer.allocate(16)
                .putLong(u.mostSignificantBits)
                .putLong(u.leastSignificantBits)
                .array()
        }

        val dhtNode = FakeDht(minDelayMs = 0L, maxDelayMs = 0L)
        dhtNode.start()
        val alice = createRegressionPeer(dhtNode)
        val bob = createRegressionPeer(dhtNode)

        try {
            setupRegressionPairwiseChannel(alice, bob, "alice", "Alice", "bob", "Bob")

            val group = alice.repo.createGroup("Epoch2_Lookahead_Group", listOf("bob"))
            val groupId = group.groupId
            val aliceMemberId = group.myMemberId

            assertTrue(bob.repo.pollContactIncoming("alice"))
            val bobGroup = bob.groupDao.getGroupById(groupId)!!

            // Advance Alice through 50 Epoch 1 messages so the 51st message auto-rotates to Epoch 2.
            for (i in 0 until 50) {
                assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch1_$i"))
            }
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertEquals(50, bob.groupMemberDao.getMember(groupId, aliceMemberId)!!.counterIn)

            // Trigger Epoch 2 rotation and send 4 messages in Epoch 2 (counters 0, 1, 2, 3).
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_Msg_0"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_Msg_1"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_Msg_2"))
            assertTrue(alice.repo.sendGroupMessage(groupId, "Epoch2_AutoRekey_Verified"))

            // Bob ingests the Epoch 2 REKEY control (counterIn reset to 0 on Alice's member state).
            assertTrue(bob.repo.pollContactIncoming("alice"))
            val aliceOnBob = bob.groupMemberDao.getMember(groupId, aliceMemberId)!!
            assertEquals(0, aliceOnBob.counterIn)

            val groupIdBytes = uuidToBytes(groupId)
            val aliceMemberIdBytes = uuidToBytes(aliceMemberId)
            val bobMemberIdBytes = uuidToBytes(bobGroup.myMemberId)
            val lookaheadSlots = RatchetChain.computeGroupLookaheadSlots(
                startChainKey = aliceOnBob.rawChainKeyIn,
                startCounter = 0,
                groupId = groupIdBytes,
                senderMemberId = aliceMemberIdBytes,
                recipientMemberId = bobMemberIdBytes,
                windowSize = 4
            )
            assertEquals(5, lookaheadSlots.size)

            // Temporarily remove Epoch 2 slots 0, 1, 2 from DHT so only counter=3 is reachable.
            val withheld = linkedMapOf<String, FakeDht.StoredEntry>()
            for (idx in 0..2) {
                val key = CryptoUtils.toHex(lookaheadSlots[idx].target)
                withheld[key] = checkNotNull(dhtNode.storage.remove(key)) { "Missing DHT entry for slot $idx" }
            }

            // Lookahead in pollGroupIncoming must deliver counter=3 immediately despite earlier gap.
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertEquals(
                1,
                bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing && it.textContent?.raw == "Epoch2_AutoRekey_Verified" }
            )

            // Once slots 0, 1, 2 appear on DHT, Bob catches up without duplicating counter=3.
            withheld.forEach { (k, v) -> dhtNode.storage[k] = v }
            assertTrue(bob.repo.pollGroupIncoming(groupId))
            assertEquals(4, bob.groupMemberDao.getMember(groupId, aliceMemberId)!!.counterIn)
            assertEquals(1, bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing && it.textContent?.raw == "Epoch2_Msg_0" })
            assertEquals(1, bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing && it.textContent?.raw == "Epoch2_Msg_1" })
            assertEquals(1, bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing && it.textContent?.raw == "Epoch2_Msg_2" })
            assertEquals(1, bob.messageDao.messages.count { it.contactId == groupId && !it.isOutgoing && it.textContent?.raw == "Epoch2_AutoRekey_Verified" })
        } finally {
            alice.repo.close()
            bob.repo.close()
            dhtNode.stop()
        }
    }
}
