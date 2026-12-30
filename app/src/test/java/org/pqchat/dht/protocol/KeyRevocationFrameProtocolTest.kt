package org.pqchat.dht.protocol

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.*
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeMessageDao
import java.security.Security

/**
 * Protocol and repository integration tests for Type `0x0F` (`TYPE_KEY_REVOCATION`),
 * Offline Master Key signature verification, Verified Compromise Warnings, group rejection
 * propagation with Sender Key rotation, and mandatory QR re-handshake clearing.
 */
class KeyRevocationFrameProtocolTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupBouncyCastle() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private lateinit var fakeDht: FakeDht

    @Before
    fun setUp() {
        fakeDht = FakeDht()
        fakeDht.start()
    }

    @After
    fun tearDown() {
        fakeDht.stop()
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
        override suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?) {}
        override suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?) {}
        override suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?) {}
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

    private class FakePendingRekeyOfferDao : PendingRekeyOfferDao {
        private val offers = mutableMapOf<String, PendingRekeyOfferEntity>()
        private val flow = MutableStateFlow<Map<String, PendingRekeyOfferEntity>>(emptyMap())
        override suspend fun getPendingOffer(contactId: String): PendingRekeyOfferEntity? = offers[contactId]
        override fun getPendingOfferFlow(contactId: String): Flow<PendingRekeyOfferEntity?> = flow.map { it[contactId] }
        override fun isRekeyPendingFlow(contactId: String): Flow<Boolean> = flow.map { it.containsKey(contactId) }
        override suspend fun insertOrUpdate(offer: PendingRekeyOfferEntity) {
            offers[offer.contactId] = offer
            flow.value = HashMap(offers)
        }
        override suspend fun deletePendingOffer(contactId: String) {
            offers.remove(contactId)
            flow.value = HashMap(offers)
        }
    }

    private class FakeSkippedKeyDao : SkippedKeyDao {
        private val keys = mutableMapOf<String, MutableMap<Int, SkippedKeyEntity>>()
        private fun SkippedKeyEntity.snapshot() = copy(
            msgKey = msgKey.copy(raw = msgKey.raw.copyOf()),
            edPrivateKeySeed = edPrivateKeySeed.copy(raw = edPrivateKeySeed.raw.copyOf())
        )
        override suspend fun getSkippedKeysForContact(contactId: String): List<SkippedKeyEntity> =
            keys[contactId]?.values?.sortedBy { it.slotIndex }?.map { it.snapshot() } ?: emptyList()
        override suspend fun getSkippedKey(contactId: String, slotIndex: Int): SkippedKeyEntity? =
            keys[contactId]?.get(slotIndex)?.snapshot()
        override suspend fun insertOrUpdate(skippedKey: SkippedKeyEntity) {
            keys.getOrPut(skippedKey.contactId) { mutableMapOf() }[skippedKey.slotIndex] = skippedKey.snapshot()
        }
        override suspend fun deleteSkippedKey(contactId: String, slotIndex: Int) {
            keys[contactId]?.remove(slotIndex)?.destroy()
        }
        override suspend fun deleteExpiredKeys(now: Long) {}
        override suspend fun countSkippedKeys(contactId: String): Int = keys[contactId]?.size ?: 0
        override suspend fun deleteOldestSkippedKeys(contactId: String, count: Int) {}
        override suspend fun deleteSkippedKeysForContact(contactId: String) {
            keys.remove(contactId)?.values?.forEach { it.destroy() }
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
            groups[groupId] = g.copy(myCounterOut = counterOut, myChainKeyOut = chainKeyOut, lastActive = lastActive)
            flow.value = groups.values.toList()
        }
        override suspend fun updateRekeyedState(groupId: String, epoch: Long, counterOut: Int, chainKeyOut: EncryptedBlob, lastActive: Long) {
            val g = groups[groupId] ?: return
            groups[groupId] = g.copy(groupEpoch = epoch, myCounterOut = counterOut, myChainKeyOut = chainKeyOut, lastActive = lastActive)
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
        private fun getFlow(groupId: String): MutableStateFlow<List<GroupMemberEntity>> =
            flows.getOrPut(groupId) { MutableStateFlow(members[groupId]?.values?.filter { it.isActive } ?: emptyList()) }
        override fun getMembersForGroupFlow(groupId: String): Flow<List<GroupMemberEntity>> = getFlow(groupId)
        override suspend fun getMembersForGroup(groupId: String): List<GroupMemberEntity> =
            members[groupId]?.values?.filter { it.isActive } ?: emptyList()
        override suspend fun getMember(groupId: String, memberId: String): GroupMemberEntity? = members[groupId]?.get(memberId)
        override suspend fun insertOrUpdate(member: GroupMemberEntity) {
            val map = members.getOrPut(member.groupId) { mutableMapOf() }
            map[member.memberId] = member
            getFlow(member.groupId).value = map.values.filter { it.isActive }
        }
        override suspend fun insertOrUpdateAll(members: List<GroupMemberEntity>) {
            members.forEach { insertOrUpdate(it) }
        }
        override suspend fun updateMemberIncomingStateWithBitmap(groupId: String, memberId: String, counterIn: Int, chainKeyIn: EncryptedBlob, bitmapBase: Int, bitmap: ByteArray) {
            val m = members[groupId]?.get(memberId) ?: return
            members[groupId]!![memberId] = m.copy(counterIn = counterIn, chainKeyIn = chainKeyIn, receivedBitmapBase = bitmapBase, receivedBitmap = bitmap)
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

    private fun createRepo(): Triple<ChatRepository, FakeContactDao, BaseFakeMessageDao> {
        val contactDao = FakeContactDao()
        val msgDao = object : BaseFakeMessageDao() {}
        val chunkDao = object : BaseFakeChunkDao() {}
        val repo = ChatRepository(
            contactDao = contactDao,
            messageDao = msgDao,
            chunkDao = chunkDao,
            pendingRekeyOfferDao = FakePendingRekeyOfferDao(),
            skippedKeyDao = FakeSkippedKeyDao(),
            dhtLeafNode = fakeDht,
            groupDao = FakeGroupDao(),
            groupMemberDao = FakeGroupMemberDao()
        ).apply {
            isFastTestMode = true
            enableDecoyGets = false
            delayedPutMaxMs = 0L
            decoyPutSlotsCount = 0
        }
        return Triple(repo, contactDao, msgDao)
    }

    @Test
    fun `Type 0x0F KeyRevocation encodes to exact 900B BEP44 frame and rejects tampered or mismatched signatures`() {
        val masterIdentitySeed = CryptoUtils.secureRandomBytes(32)
        val offlineMasterKp = KeyRevocationManager.deriveOfflineMasterKeyPair(masterIdentitySeed)
        val key = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val compHash = CryptoUtils.sha256("compromised-alice".toByteArray(Charsets.UTF_8))

        val plaintext = BinaryFrameCodec.encodeKeyRevocation(
            seqNum = 7,
            ackNum = 3,
            timestampUTC = 1_795_000_000_000L,
            flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE,
            reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
            revokedEpoch = 2L,
            revokedAtTimestampUtc = 1_795_000_000_000L,
            groupId = ByteArray(16),
            compromisedIdentityHash = compHash,
            offlineMasterPrivateSeed = offlineMasterKp.seed,
            revokedIdentifier = "alice-device-1",
            note = "Phone seized at border"
        )
        assertEquals(BinaryFrameCodec.CIPHERTEXT_SIZE, plaintext.size)

        val frame = BinaryFrameCodec.packAeadFrame(key, plaintext, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, frame.size)
        assertTrue(Bencode.encode(frame).size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES)

        val decoded = BinaryFrameCodec.unpackAeadFrame(key, frame, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.TYPE_KEY_REVOCATION, decoded.msgType)
        val payload = decoded.payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
        assertEquals("alice-device-1", payload.revokedIdentifier)
        assertEquals("Phone seized at border", payload.note)
        assertEquals(2L, payload.revokedEpoch)
        assertTrue(payload.requiresQrRehandshake)
        assertFalse(payload.isGroupScoped)
        assertTrue(BinaryFrameCodec.verifyKeyRevocationSignature(payload))

        // Tampering note invalidates Ed25519 signature
        val tampered = payload.copy(note = "Tampered note")
        assertFalse(BinaryFrameCodec.verifyKeyRevocationSignature(tampered))

        // Manager verification with pinned key accepts genuine and rejects wrong key / replay
        val manager = KeyRevocationManager()
        manager.registerPinnedOfflineMasterKey("alice-device-1", offlineMasterKp.publicKey)
        assertTrue(manager.verifyKeyRevocationFrame(payload, "alice-contact", null) is KeyRevocationManager.FrameRevocationVerification.Verified)

        // Replay of same epoch must be rejected
        val replay = manager.verifyKeyRevocationFrame(payload, "alice-contact", null)
        assertTrue(replay is KeyRevocationManager.FrameRevocationVerification.Rejected)
        assertEquals("STALE_OR_REPLAYED_REVOCATION_EPOCH", (replay as KeyRevocationManager.FrameRevocationVerification.Rejected).reason)

        // Attacker key mismatch must be rejected
        val attackerSeed = CryptoUtils.secureRandomBytes(32)
        val attackerPlain = BinaryFrameCodec.encodeKeyRevocation(
            seqNum = 8,
            ackNum = 3,
            timestampUTC = 1_795_000_005_000L,
            reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
            revokedEpoch = 3L,
            compromisedIdentityHash = compHash,
            offlineMasterPrivateSeed = attackerSeed,
            revokedIdentifier = "alice-device-1",
            note = "Spoofed revocation"
        )
        val attackerFrame = BinaryFrameCodec.packAeadFrame(key, attackerPlain, target, "AliceToBob")
        val attackerDecoded = BinaryFrameCodec.unpackAeadFrame(key, attackerFrame, target, "AliceToBob").payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
        val forgedRes = manager.verifyKeyRevocationFrame(attackerDecoded, "alice-contact", null)
        assertTrue(forgedRes is KeyRevocationManager.FrameRevocationVerification.Rejected)
        assertEquals("OFFLINE_MASTER_KEY_MISMATCH", (forgedRes as KeyRevocationManager.FrameRevocationVerification.Rejected).reason)

        offlineMasterKp.seed.fill(0)
        masterIdentitySeed.fill(0)
        attackerSeed.fill(0)
    }

    @Test
    fun `1-on-1 KeyRevocation triggers Verified Warning, blocks communication fail-closed, and clears on QR re-handshake`() = runBlocking {
        val (aliceRepo, _, _) = createRepo()
        val (bobRepo, _, bobMsgs) = createRepo()

        val aliceMasterSeed = CryptoUtils.secureRandomBytes(32)
        val aliceOfflineKp = KeyRevocationManager.deriveOfflineMasterKeyPair(aliceMasterSeed)
        try {
            val ckAtoB = CryptoUtils.secureRandomBytes(64)
            val ckBtoA = CryptoUtils.secureRandomBytes(64)
            aliceRepo.addContact(ContactEntity(id = "bob", name = "Bob", chainKeyOut = ckAtoB, chainKeyIn = ckBtoA, counterOut = 0, counterIn = 0, isInitiator = true))
            bobRepo.addContact(ContactEntity(id = "alice", name = "Alice", chainKeyOut = ckBtoA, chainKeyIn = ckAtoB, counterOut = 0, counterIn = 0, isInitiator = false))

            bobRepo.registerContactOfflineMasterKey("alice", aliceOfflineKp.publicKey)

            // Alice broadcasts 0x0F key revocation over DHT
            val sent = aliceRepo.sendKeyRevocationFrame(
                contactId = "bob",
                revokedIdentifier = "alice",
                reasonCode = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
                offlineMasterSeed = aliceOfflineKp.seed,
                note = "Lost hardware device"
            )
            assertTrue(sent)

            // Bob polls DHT and verifies 0x0F frame
            assertTrue(bobRepo.pollContactIncoming("alice"))
            assertTrue("Bob must flag alice as revoked", bobRepo.isIdentifierRevoked("alice"))
            val alert = bobRepo.getRevocationAlert("alice")
            assertNotNull(alert)
            assertEquals("Lost hardware device", alert!!.note)

            val msgs = bobMsgs.getMessagesForContactFlow("alice").first()
            assertTrue(msgs.any { it.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true })

            // Fail-closed blocking: Bob cannot send messages to revoked contact
            assertFalse(
                "Outbound text to revoked contact must be blocked fail-closed",
                bobRepo.sendTextMessage("alice", "Should be blocked")
            )

            // Incoming message from compromised Alice is also dropped
            assertTrue(aliceRepo.sendTextMessage("bob", "Attacker injected message"))
            bobRepo.pollContactIncoming("alice")
            val msgsAfterAttack = bobMsgs.getMessagesForContactFlow("alice").first()
            assertFalse(
                "Messages from compromised device must not be stored",
                msgsAfterAttack.any { it.rawTextContent == "Attacker injected message" }
            )

            // Completing a fresh QR handshake clears the revocation lock
            bobRepo.clearRevocationAfterQrRehandshake("alice")
            assertFalse(bobRepo.isIdentifierRevoked("alice"))
            assertTrue(bobRepo.sendTextMessage("alice", "Fresh post-QR message"))
        } finally {
            aliceOfflineKp.seed.fill(0)
            aliceMasterSeed.fill(0)
            aliceRepo.close()
            bobRepo.close()
        }
    }

    @Test
    fun `Group KeyRevocation by any member blocks compromised peer, rotates Sender Keys, and excludes from future fan-out`() = runBlocking {
        val (aliceRepo, _, _) = createRepo()
        val (bobRepo, _, bobMsgs) = createRepo()
        val (charlieRepo, _, charlieMsgs) = createRepo()

        val aliceMasterSeed = CryptoUtils.secureRandomBytes(32)
        val aliceOfflineKp = KeyRevocationManager.deriveOfflineMasterKeyPair(aliceMasterSeed)
        try {
            // Establish pairwise 1-on-1 channels: Alice<->Bob and Alice<->Charlie
            val abOut = CryptoUtils.secureRandomBytes(64)
            val abIn = CryptoUtils.secureRandomBytes(64)
            val acOut = CryptoUtils.secureRandomBytes(64)
            val acIn = CryptoUtils.secureRandomBytes(64)

            aliceRepo.addContact(ContactEntity(id = "bob_c", name = "Bob", chainKeyOut = abOut, chainKeyIn = abIn, counterOut = 0, counterIn = 0, isInitiator = true))
            bobRepo.addContact(ContactEntity(id = "alice_c", name = "Alice", chainKeyOut = abIn, chainKeyIn = abOut, counterOut = 0, counterIn = 0, isInitiator = false))

            aliceRepo.addContact(ContactEntity(id = "charlie_c", name = "Charlie", chainKeyOut = acOut, chainKeyIn = acIn, counterOut = 0, counterIn = 0, isInitiator = true))
            charlieRepo.addContact(ContactEntity(id = "alice_c", name = "Alice", chainKeyOut = acIn, chainKeyIn = acOut, counterOut = 0, counterIn = 0, isInitiator = false))

            // Alice creates 3-node group and invites Bob & Charlie
            val group = aliceRepo.createGroup("IncidentOps", listOf("bob_c", "charlie_c"))
            assertTrue(bobRepo.pollContactIncoming("alice_c"))
            assertTrue(charlieRepo.pollContactIncoming("alice_c"))

            val charlieMemberId = aliceRepo.getGroupMembers(group.groupId).first { it.contactId == "charlie_c" }.memberId

            // Alice rejects Charlie via Type 0x0F Group Key Revocation signed with Offline Master Key
            val revokedOk = aliceRepo.broadcastGroupKeyRevocation(
                groupId = group.groupId,
                revokedMemberId = charlieMemberId,
                revokedContactId = "charlie_c",
                offlineMasterSeed = aliceOfflineKp.seed,
                note = "Charlie phone compromised"
            )
            assertTrue(revokedOk)
            assertTrue(aliceRepo.isIdentifierRevoked(charlieMemberId))
            assertTrue(aliceRepo.isIdentifierRevoked("charlie_c"))

            // Bob polls 1-on-1 (receives rekey) and group (receives 0x0F revocation frame)
            assertTrue(bobRepo.pollContactIncoming("alice_c"))
            assertTrue("Bob group poll must complete cleanly without mutex deadlock", bobRepo.pollGroupIncoming(group.groupId))
            assertEquals("Bob must rotate his own group sender key epoch after revocation", 2L, bobRepo.getGroup(group.groupId)?.groupEpoch)

            assertTrue("Bob must block compromised memberId", bobRepo.isIdentifierRevoked(charlieMemberId))
            val bobGroupMsgs = bobMsgs.getMessagesForContactFlow(group.groupId).first()
            assertTrue(bobGroupMsgs.any { it.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true })

            // Alice sends a confidential post-revocation group message; Bob receives it, compromised Charlie CANNOT
            assertTrue(aliceRepo.sendGroupMessage(group.groupId, "Post-revocation secret coordinate"))
            assertTrue(bobRepo.pollGroupIncoming(group.groupId))
            val bobAfter = bobMsgs.getMessagesForContactFlow(group.groupId).first()
            assertTrue(bobAfter.any { it.rawTextContent == "Post-revocation secret coordinate" })

            charlieRepo.pollContactIncoming("alice_c")
            charlieRepo.pollGroupIncoming(group.groupId)
            val charlieAfter = charlieMsgs.getMessagesForContactFlow(group.groupId).first()
            assertFalse(
                "Compromised member Charlie must NOT receive post-revocation group messages",
                charlieAfter.any { it.rawTextContent == "Post-revocation secret coordinate" }
            )
        } finally {
            aliceOfflineKp.seed.fill(0)
            aliceMasterSeed.fill(0)
            aliceRepo.close()
            bobRepo.close()
            charlieRepo.close()
        }
    }
}
