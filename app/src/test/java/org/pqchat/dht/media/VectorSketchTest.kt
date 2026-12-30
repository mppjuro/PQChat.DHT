package org.pqchat.dht.media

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
import org.pqchat.dht.data.db.*
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.FakeDht
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.media.VectorSketchCodec.SketchPoint
import org.pqchat.dht.media.VectorSketchCodec.SketchStroke
import org.pqchat.dht.media.VectorSketchCodec.VectorSketch
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.test.BaseFakeChunkDao
import org.pqchat.dht.test.BaseFakeMessageDao
import java.security.Security
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Tests for single-frame hand-drawn vector sketches ([VectorSketchCodec]):
 * 1. Budget-constrained RDP & nibble/DEFLATE encoding into <= 600B binary / 1 BEP-44 frame.
 * 2. Worst-case adversarial drawing (12,000 points across 80 dense jagged strokes).
 * 3. Backwards compatibility with legacy clients supporting only `TYPE_TEXT_MESSAGE`.
 * 4. Strictly 1 DHT mutable record per recipient in both 1-on-1 and 3-node group chats.
 * 5. Direct byte & DHT-record cost comparison against chunked [Png8Compressor] transfer.
 */
class VectorSketchTest {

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
        override suspend fun updateRekeyEpoch(id: String, rekeyEpoch: Long) {}
        override suspend fun updateResyncRootKeys(id: String, resyncRootKeyOut: EncryptedBlob?, resyncRootKeyIn: EncryptedBlob?) {}
        override suspend fun updateResyncRootKeyOut(id: String, resyncRootKeyOut: EncryptedBlob?) {}
        override suspend fun updateResyncRootKeyIn(id: String, resyncRootKeyIn: EncryptedBlob?) {}
        override suspend fun updateVerifiedStatus(id: String, isVerified: Boolean) {}
        override suspend fun updateContactName(id: String, name: EncryptedText) {}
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
        override suspend fun updateActiveStatus(groupId: String, isActive: Boolean) {}
        override suspend fun deleteGroup(groupId: String) {}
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
        override suspend fun deleteMember(groupId: String, memberId: String) {}
        override suspend fun deleteMembersForGroup(groupId: String) {}
    }

    private fun createRepo(): Pair<ChatRepository, BaseFakeMessageDao> {
        val msgDao = object : BaseFakeMessageDao() {}
        val repo = ChatRepository(
            contactDao = FakeContactDao(),
            messageDao = msgDao,
            chunkDao = object : BaseFakeChunkDao() {},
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
        return repo to msgDao
    }

    private fun buildHouseAndSunSketch(): VectorSketch {
        // Multi-stroke colored illustration (house + roof + door + spiral sun)
        val houseWalls = SketchStroke(
            colorIndex = 0,
            widthIndex = 1,
            points = listOf(
                SketchPoint(0.25f, 0.50f),
                SketchPoint(0.25f, 0.88f),
                SketchPoint(0.65f, 0.88f),
                SketchPoint(0.65f, 0.50f),
                SketchPoint(0.25f, 0.50f)
            )
        )
        val roof = SketchStroke(
            colorIndex = 4,
            widthIndex = 2,
            points = listOf(
                SketchPoint(0.20f, 0.52f),
                SketchPoint(0.45f, 0.22f),
                SketchPoint(0.70f, 0.52f)
            )
        )
        val door = SketchStroke(
            colorIndex = 3,
            widthIndex = 1,
            points = listOf(
                SketchPoint(0.41f, 0.88f),
                SketchPoint(0.41f, 0.66f),
                SketchPoint(0.49f, 0.66f),
                SketchPoint(0.49f, 0.88f)
            )
        )
        val sunPts = (0..36).map { step ->
            val angle = (2.0 * PI * step) / 36.0
            SketchPoint(
                x = (0.82f + 0.09f * cos(angle)).toFloat(),
                y = (0.20f + 0.11f * sin(angle)).toFloat()
            )
        }
        val sun = SketchStroke(colorIndex = 3, widthIndex = 1, points = sunPts)
        return VectorSketch(strokes = listOf(houseWalls, roof, door, sun))
    }

    private fun buildWorstCaseAdversarialSketch(): VectorSketch {
        // 80 dense high-entropy zig-zag strokes x 150 points = 12,000 points across entire canvas
        val strokes = (0 until 80).map { sIdx ->
            val baseY = (sIdx + 0.5f) / 80f
            val pts = (0 until 150).map { pIdx ->
                val x = pIdx / 149f
                val jitter = (((sIdx * 31 + pIdx * 17) % 19) - 9) * 0.009f
                SketchPoint(
                    x = x.coerceIn(0f, 1f),
                    y = (baseY + jitter).coerceIn(0f, 1f)
                )
            }
            SketchStroke(
                colorIndex = sIdx % VectorSketchCodec.PALETTE_ARGB.size,
                widthIndex = sIdx % VectorSketchCodec.STROKE_WIDTHS_PX.size,
                points = pts
            )
        }
        return VectorSketch(strokes = strokes)
    }

    @Test
    fun `hand-drawn vector sketch round-trips cleanly within single 900B BEP44 frame`() {
        val sketch = buildHouseAndSunSketch()
        val encoded = VectorSketchCodec.simplifyAndEncodeToBudget(sketch)

        assertTrue(encoded.binarySizeBytes in 10..VectorSketchCodec.MAX_BINARY_BUDGET_BYTES)
        assertTrue(encoded.remainingBinaryBytes >= 0)
        assertTrue(encoded.wireTextBytes <= VectorSketchCodec.MAX_WIRE_TEXT_BYTES)
        assertTrue(encoded.qualityScorePercent >= 80)
        assertTrue(VectorSketchCodec.isVectorSketchWireText(encoded.wireText))

        val key = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val plaintext = BinaryFrameCodec.encodeTextMessage(1, 0, System.currentTimeMillis(), encoded.wireText)
        val frame = BinaryFrameCodec.packAeadFrame(key, plaintext, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, frame.size)
        assertTrue(Bencode.encode(frame).size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES)

        val decodedMsg = BinaryFrameCodec.unpackAeadFrame(key, frame, target, "AliceToBob").payload
            as BinaryFrameCodec.DecodedPayload.TextMessage
        val parsed = VectorSketchCodec.parseWireText(decodedMsg.text)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.strokes.size)
    }

    @Test
    fun `worst-case permissible drawing of 12000 high-entropy points still fits strictly in single 900B DHT frame`() {
        val adversarialSketch = buildWorstCaseAdversarialSketch()
        val rawTotalPoints = adversarialSketch.strokes.sumOf { it.points.size }
        assertEquals(12_000, rawTotalPoints)

        val encoded = VectorSketchCodec.simplifyAndEncodeToBudget(adversarialSketch)
        assertEquals(12_000, encoded.originalPointCount)
        assertTrue(
            "Binary payload (${encoded.binarySizeBytes} B) must fit <= ${VectorSketchCodec.MAX_BINARY_BUDGET_BYTES} B",
            encoded.binarySizeBytes <= VectorSketchCodec.MAX_BINARY_BUDGET_BYTES
        )
        assertTrue("remainingBinaryBytes must be non-negative", encoded.remainingBinaryBytes >= 0)
        assertTrue(
            "Wire text (${encoded.wireTextBytes} B) must fit <= ${VectorSketchCodec.MAX_WIRE_TEXT_BYTES} B",
            encoded.wireTextBytes <= VectorSketchCodec.MAX_WIRE_TEXT_BYTES
        )
        assertTrue("Encoded preview must retain at least 1 stroke", encoded.decodedPreview.strokes.isNotEmpty())
        assertTrue("Compressed point count must shrink drastically", encoded.encodedPointCount < rawTotalPoints)
        assertTrue("Quality score must be bounded 1..100", encoded.qualityScorePercent in 1..100)

        // Verify it packs cleanly into a single BEP-44 frame even with Micro-Reply & ephemeral TTL headers
        val key = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val plaintext = BinaryFrameCodec.encodeTextMessage(
            seqNum = 99,
            ackNum = 12,
            timestampUTC = System.currentTimeMillis(),
            text = encoded.wireText,
            ephemeralTtlSeconds = 3600L,
            replyToSeqEpoch = 0,
            replyToSeqNum = 5
        )
        val frame = BinaryFrameCodec.packAeadFrame(key, plaintext, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, frame.size)
        val unpacked = BinaryFrameCodec.unpackAeadFrame(key, frame, target, "AliceToBob").payload
            as BinaryFrameCodec.DecodedPayload.TextMessage
        val parsed = VectorSketchCodec.parseWireText(unpacked.text)
        assertNotNull(parsed)
        assertEquals(encoded.encodedStrokeCount, parsed!!.strokes.size)
    }

    @Test
    fun `a highly compressible drawing still fits the receiver inflation limit`() {
        val stroke = SketchStroke(1, 1, List(80) { index ->
            SketchPoint(index / 79f, if (index % 2 == 0) 0.1f else 0.9f)
        })
        val sketch = VectorSketch(strokes = List(150) { stroke })
        val encoded = VectorSketchCodec.simplifyAndEncodeToBudget(sketch)

        assertTrue(encoded.binarySizeBytes <= VectorSketchCodec.MAX_BINARY_BUDGET_BYTES)
        val decoded = VectorSketchCodec.parseWireText(encoded.wireText)
        assertNotNull(decoded)
        assertTrue(decoded!!.strokes.isNotEmpty())
    }

    @Test
    fun `older client compatibility decrypts vector sketch as normal text without desync`() = runBlocking {
        val (aliceRepo, _) = createRepo()
        val ckAtoB = CryptoUtils.secureRandomBytes(64)
        val ckBtoA = CryptoUtils.secureRandomBytes(64)
        aliceRepo.addContact(ContactEntity(id = "legacy_bob", name = "LegacyBob", chainKeyOut = ckAtoB, chainKeyIn = ckBtoA, counterOut = 0, counterIn = 0, isInitiator = true))

        // Alice sends a Vector Sketch (counter 0) followed by a regular text message (counter 1)
        assertTrue(aliceRepo.sendVectorSketch("legacy_bob", buildHouseAndSunSketch()))
        assertTrue(aliceRepo.sendTextMessage("legacy_bob", "Follow-up message after sketch"))

        // Simulated older client that only knows TYPE_TEXT_MESSAGE (zero VectorSketchCodec handling)
        val legacySlot0 = RatchetChain.deriveSlot(ckAtoB, 0)
        val item0 = fakeDht.getMutable(legacySlot0.target)
        assertNotNull("Slot 0 must contain sketch frame", item0)
        val frame0 = BinaryFrameCodec.unpackAeadFrame(legacySlot0.msgKey, item0!!.v, legacySlot0.target, "AliceToBob")
        assertEquals(BinaryFrameCodec.TYPE_TEXT_MESSAGE, frame0.msgType)
        val text0 = (frame0.payload as BinaryFrameCodec.DecodedPayload.TextMessage).text
        assertTrue("Older client must see readable [Vector Sketch] prefix", text0.startsWith("[Vector Sketch]\npqsketch:v1:"))

        // Verify older client's ratchet continues smoothly to counter 1
        val legacySlot1 = RatchetChain.deriveSlot(legacySlot0.nextChainKey, 1)
        val item1 = fakeDht.getMutable(legacySlot1.target)
        assertNotNull("Slot 1 must contain follow-up frame", item1)
        val frame1 = BinaryFrameCodec.unpackAeadFrame(legacySlot1.msgKey, item1!!.v, legacySlot1.target, "AliceToBob")
        val text1 = (frame1.payload as BinaryFrameCodec.DecodedPayload.TextMessage).text
        assertEquals("Follow-up message after sketch", text1)
    }

    @Test
    fun `vector sketch writes strictly 1 DHT record per recipient in 1-on-1 and 3-node group`() = runBlocking {
        val (aliceRepo, _) = createRepo()
        val (bobRepo, bobMsgs) = createRepo()
        val (charlieRepo, charlieMsgs) = createRepo()

        val abOut = CryptoUtils.secureRandomBytes(64)
        val abIn = CryptoUtils.secureRandomBytes(64)
        val acOut = CryptoUtils.secureRandomBytes(64)
        val acIn = CryptoUtils.secureRandomBytes(64)

        aliceRepo.addContact(ContactEntity(id = "bob", name = "Bob", chainKeyOut = abOut, chainKeyIn = abIn, counterOut = 0, counterIn = 0, isInitiator = true))
        bobRepo.addContact(ContactEntity(id = "alice", name = "Alice", chainKeyOut = abIn, chainKeyIn = abOut, counterOut = 0, counterIn = 0, isInitiator = false))

        aliceRepo.addContact(ContactEntity(id = "charlie", name = "Charlie", chainKeyOut = acOut, chainKeyIn = acIn, counterOut = 0, counterIn = 0, isInitiator = true))
        charlieRepo.addContact(ContactEntity(id = "alice", name = "Alice", chainKeyOut = acIn, chainKeyIn = acOut, counterOut = 0, counterIn = 0, isInitiator = false))

        val sketch = buildHouseAndSunSketch()

        // 1-on-1 test: strictly 1 putMutable call for 1 recipient
        val putsBefore1v1 = fakeDht.putCalls.get()
        assertTrue(aliceRepo.sendVectorSketch("bob", sketch))
        val putsAfter1v1 = fakeDht.putCalls.get()
        assertEquals("1-on-1 vector sketch MUST write strictly 1 DHT record", 1, putsAfter1v1 - putsBefore1v1)

        assertTrue(bobRepo.pollContactIncoming("alice"))
        val bobDirectMsgs = bobMsgs.getMessagesForContactFlow("alice").first()
        val receivedDirect = bobDirectMsgs.last().rawTextContent
        assertTrue(VectorSketchCodec.isVectorSketchWireText(receivedDirect))
        assertNotNull(VectorSketchCodec.parseWireText(receivedDirect))

        // 3-node group test (Alice -> Bob & Charlie): strictly 1 DHT record per recipient (2 puts total)
        val group = aliceRepo.createGroup("DesignSync", listOf("bob", "charlie"))
        // Poll pairwise channels; Bob's async lookahead from the 1-on-1 sketch may already have
        // ingested the slot-1 group invite before this explicit poll acquires the contact mutex.
        bobRepo.pollContactIncoming("alice")
        charlieRepo.pollContactIncoming("alice")
        assertNotNull("Bob must have received group invite from Alice", bobRepo.getGroup(group.groupId))
        assertNotNull("Charlie must have received group invite from Alice", charlieRepo.getGroup(group.groupId))

        val putsBeforeGroup = fakeDht.putCalls.get()
        assertTrue(aliceRepo.sendGroupVectorSketch(group.groupId, sketch))
        val putsAfterGroup = fakeDht.putCalls.get()
        assertEquals(
            "3-node group vector sketch MUST write strictly 1 DHT record per recipient (2 peers)",
            2,
            putsAfterGroup - putsBeforeGroup
        )

        assertTrue(bobRepo.pollGroupIncoming(group.groupId))
        assertTrue(charlieRepo.pollGroupIncoming(group.groupId))

        val bobGroupSketch = bobMsgs.getMessagesForContactFlow(group.groupId).first().last().rawTextContent
        val charlieGroupSketch = charlieMsgs.getMessagesForContactFlow(group.groupId).first().last().rawTextContent
        assertTrue(VectorSketchCodec.isVectorSketchWireText(bobGroupSketch))
        assertEquals(bobGroupSketch, charlieGroupSketch)
        assertEquals(4, VectorSketchCodec.parseWireText(bobGroupSketch)!!.strokes.size)
    }

    @Test
    fun `cost comparison demonstrates massive DHT record and byte savings versus raster PNG8`() {
        val simpleSketch = VectorSketch(
            strokes = listOf(
                SketchStroke(
                    colorIndex = 0,
                    widthIndex = 2,
                    points = listOf(SketchPoint(0.1f, 0.2f), SketchPoint(0.85f, 0.80f))
                )
            )
        )
        val mediumSketch = buildHouseAndSunSketch()
        val complexSketch = VectorSketch(
            strokes = (0 until 14).map { idx ->
                val pts = (0..18).map { k ->
                    val t = k / 18f
                    SketchPoint(
                        x = t,
                        y = (0.08f + idx * 0.06f + 0.04f * sin(t * 10.0 + idx)).toFloat().coerceIn(0f, 1f)
                    )
                }
                SketchStroke(colorIndex = idx % 8, widthIndex = idx % 4, points = pts)
            }
        )

        val dummyEdSeed = CryptoUtils.secureRandomBytes(32)
        val dummyMsgKey = CryptoUtils.secureRandomBytes(32)

        val cases = listOf(
            Triple("Simple", simpleSketch, 256 to 192),
            Triple("Medium (256x192)", mediumSketch, 256 to 192),
            Triple("Medium (512x384)", mediumSketch, 512 to 384),
            Triple("Complex (256x192)", complexSketch, 256 to 192),
            Triple("Complex (512x384)", complexSketch, 512 to 384)
        )

        val report = StringBuilder("\n[VectorSketch vs PNG8 DHT Cost Benchmark]\n")
        for ((name, sketch, dims) in cases) {
            val (w, h) = dims
            val comparison = VectorSketchCodec.compareCostWithPng(sketch, width = w, height = h)
            val pngPixels = VectorSketchCodec.rasterizeToArgbPixels(sketch, width = w, height = h)
            val pngBytes = Png8Compressor.encodePng8(w, h, pngPixels, maxColors = 16)
            val actualChunks = ChunkingEngine.splitData(
                data = pngBytes,
                currentEdSeed = dummyEdSeed,
                currentMsgKey = dummyMsgKey,
                seqNum = 1,
                ackNum = 0,
                direction = "AliceToBob"
            )

            assertEquals(1, comparison.vectorDhtRecords)
            assertEquals(900, comparison.vectorDhtPayloadBytes)
            assertEquals(actualChunks.size, comparison.pngDhtRecords)
            assertTrue(
                "$name sketch binary (${comparison.vectorBinaryBytes} B) and wire (${comparison.vectorWireBytes} B) must be smaller than PNG8 (${comparison.pngBytes} B)",
                comparison.vectorBinaryBytes < comparison.pngBytes && comparison.vectorWireBytes < comparison.pngBytes
            )
            if (name.startsWith("Complex") || (name.startsWith("Medium") && w >= 512)) {
                assertTrue(
                    "$name raster PNG8 (${pngBytes.size} B, ${comparison.pngDhtRecords} chunks) should require >= 2 DHT records",
                    comparison.pngDhtRecords >= 2
                )
                assertTrue(comparison.dhtRecordSavingsFactor >= 2.0)
            }

            report.append(
                String.format(
                    Locale.US,
                    "%-18s | Vector: %3d B bin / %3d B wire (1 DHT rec = 900 B) | PNG8: %5d B (%2d DHT rec = %5d B) | Savings: %.1fx records (%.1f%% bytes)\n",
                    name,
                    comparison.vectorBinaryBytes,
                    comparison.vectorWireBytes,
                    comparison.pngBytes,
                    comparison.pngDhtRecords,
                    comparison.pngDhtPayloadBytes,
                    comparison.dhtRecordSavingsFactor,
                    comparison.byteSavingsPercent
                )
            )
        }
        println(report.toString())
        dummyEdSeed.fill(0)
        dummyMsgKey.fill(0)
    }
}
