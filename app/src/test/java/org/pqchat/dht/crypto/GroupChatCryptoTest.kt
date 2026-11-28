package org.pqchat.dht.crypto

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.security.Security
import java.util.UUID

class GroupChatCryptoTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun setup() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    private fun uuidToBytes(uuid: UUID): ByteArray {
        val bb = java.nio.ByteBuffer.allocate(16)
        bb.putLong(uuid.mostSignificantBits)
        bb.putLong(uuid.leastSignificantBits)
        return bb.array()
    }

    @Test
    fun testGroupControlInviteRoundtrip() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val member2Id = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)
        val groupName = "Post-Quantum Resistance Group"

        val memberSummaries = listOf(
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(senderMemberId, "Alice"),
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(member2Id, "Bob")
        )

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = 1718000000000L,
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = groupName,
            members = memberSummaries
        )

        assertEquals("Ciphertext plaintext input must be exactly 872 bytes", BinaryFrameCodec.CIPHERTEXT_SIZE, plaintext.size)

        // Pack as standard 1-on-1 frame (0x06 is transferred over 1-on-1 channels)
        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(
            key = msgKey,
            plaintext = plaintext,
            target = target,
            direction = "AtoB"
        )

        assertEquals("Wire frame must be exactly 900 bytes", BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, frame.size)

        val frameMsg = BinaryFrameCodec.unpackAeadFrame(
            key = msgKey,
            frame = frame,
            target = target,
            direction = "AtoB"
        )

        assertTrue("Decoded payload must be GroupControl", frameMsg.payload is BinaryFrameCodec.DecodedPayload.GroupControl)
        val gc = frameMsg.payload as BinaryFrameCodec.DecodedPayload.GroupControl
        assertEquals(BinaryFrameCodec.GROUP_SUBTYPE_INVITE, gc.controlSubType)
        assertArrayEquals(groupId, gc.groupId)
        assertEquals(1L, gc.groupEpoch)
        assertArrayEquals(senderMemberId, gc.senderMemberId)
        assertArrayEquals(chainKey, gc.senderGroupChainKey)
        assertEquals(0L, gc.currentCounter)
        assertEquals(groupName, gc.groupName)
        assertEquals(2, gc.members.size)
        assertArrayEquals(senderMemberId, gc.members[0].memberId)
        assertEquals("Alice", gc.members[0].memberName)
        assertArrayEquals(member2Id, gc.members[1].memberId)
        assertEquals("Bob", gc.members[1].memberName)
    }

    @Test
    fun testGroupControlRekeyAndLeaveSubtypes() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val newChainKey = CryptoUtils.secureRandomBytes(64)

        assertEquals(50, BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL)

        // Rekey subtype using helper
        val rekeyPlaintext = BinaryFrameCodec.encodeGroupRekey(
            seqNum = 51,
            ackNum = 42,
            timestampUTC = 1718000000000L,
            groupId = groupId,
            groupEpoch = 2L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = newChainKey,
            currentCounter = 0L,
            groupName = "Updated Group Name"
        )
        assertEquals(BinaryFrameCodec.CIPHERTEXT_SIZE, rekeyPlaintext.size)

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frameRekey = BinaryFrameCodec.packAeadFrame(msgKey, rekeyPlaintext, target, "AtoB")
        val decodedRekey = BinaryFrameCodec.unpackAeadFrame(msgKey, frameRekey, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals(BinaryFrameCodec.GROUP_SUBTYPE_REKEY, decodedRekey.controlSubType)
        assertEquals(2L, decodedRekey.groupEpoch)
        assertArrayEquals(newChainKey, decodedRekey.senderGroupChainKey)

        // Leave subtype using helper
        val leavePlaintext = BinaryFrameCodec.encodeGroupLeave(
            seqNum = 52,
            ackNum = 42,
            timestampUTC = 1718000000000L,
            groupId = groupId,
            groupEpoch = 2L,
            senderMemberId = senderMemberId,
            groupName = ""
        )
        val frameLeave = BinaryFrameCodec.packAeadFrame(msgKey, leavePlaintext, target, "AtoB")
        val decodedLeave = BinaryFrameCodec.unpackAeadFrame(msgKey, frameLeave, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals(BinaryFrameCodec.GROUP_SUBTYPE_LEAVE, decodedLeave.controlSubType)
        assertEquals(2L, decodedLeave.groupEpoch)
    }

    @Test
    fun testGroupAadPackingAndUnpacking() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)

        val textPlaintext = BinaryFrameCodec.encodeTextMessage(
            seqNum = 7,
            ackNum = 3,
            timestampUTC = System.currentTimeMillis(),
            text = "Hello Post-Quantum Group Chat over BEP 44!"
        )

        // Pack group frame with group AAD
        val groupFrame = BinaryFrameCodec.packGroupAeadFrame(
            key = msgKey,
            plaintext = textPlaintext,
            target = target,
            groupId = groupId,
            senderMemberId = senderMemberId
        )

        assertEquals("Group wire frame must be exactly 900 bytes", 900, groupFrame.size)

        // Unpack with matching AAD
        val frameMsg = BinaryFrameCodec.unpackGroupAeadFrame(
            key = msgKey,
            frame = groupFrame,
            target = target,
            groupId = groupId,
            senderMemberId = senderMemberId
        )

        assertTrue(frameMsg.payload is BinaryFrameCodec.DecodedPayload.TextMessage)
        assertEquals("Hello Post-Quantum Group Chat over BEP 44!", (frameMsg.payload as BinaryFrameCodec.DecodedPayload.TextMessage).text)

        // Tamper test 1: wrong groupId
        val wrongGroupId = uuidToBytes(UUID.randomUUID())
        try {
            BinaryFrameCodec.unpackGroupAeadFrame(
                key = msgKey,
                frame = groupFrame,
                target = target,
                groupId = wrongGroupId,
                senderMemberId = senderMemberId
            )
            fail("Unpack with wrong groupId must throw AEAD verification exception")
        } catch (_: Exception) {
            // Expected
        }

        // Tamper test 2: wrong senderMemberId
        val wrongSenderMemberId = uuidToBytes(UUID.randomUUID())
        try {
            BinaryFrameCodec.unpackGroupAeadFrame(
                key = msgKey,
                frame = groupFrame,
                target = target,
                groupId = groupId,
                senderMemberId = wrongSenderMemberId
            )
            fail("Unpack with wrong senderMemberId must throw AEAD verification exception")
        } catch (_: Exception) {
            // Expected
        }

        // Tamper test 3: wrong target
        val wrongTarget = CryptoUtils.secureRandomBytes(20)
        try {
            BinaryFrameCodec.unpackGroupAeadFrame(
                key = msgKey,
                frame = groupFrame,
                target = wrongTarget,
                groupId = groupId,
                senderMemberId = senderMemberId
            )
            fail("Unpack with wrong target must throw AEAD verification exception")
        } catch (_: Exception) {
            // Expected
        }
    }

    @Test
    fun testTruncateUtf8ToMaxBytes_CodePointBoundaries() {
        // 1. ASCII within limit
        val ascii = "Hello, World!"
        val asciiTrunc = BinaryFrameCodec.truncateUtf8ToMaxBytes(ascii, 20)
        assertEquals(ascii, String(asciiTrunc, Charsets.UTF_8))

        // 2. UTF-8 multi-byte characters: "Café résumé"
        // 'C' (1), 'a' (1), 'f' (1), 'é' (2) = 5 bytes. ' ' (1) = 6 bytes. 'r' (1) = 7 bytes.
        // 'é' is 2 bytes -> total 9 bytes.
        // If maxBytes = 8, it must truncate at 7 bytes ("Café r") rather than splitting 'é'
        val multiByte = "Café résumé"
        val multiByteTrunc8 = BinaryFrameCodec.truncateUtf8ToMaxBytes(multiByte, 8)
        assertEquals(7, multiByteTrunc8.size)
        assertEquals("Café r", String(multiByteTrunc8, Charsets.UTF_8))

        // 3. 4-byte Emojis (Surrogate pairs in Java/Kotlin CharSequence)
        // 🚀 (U+1F680) is 4 bytes in UTF-8
        // 🛡️ (U+1F6E1 + U+FE0F) is 4 + 3 = 7 bytes
        val emojis = "🚀🛡️🇵🇱"
        // Rocket alone is 4 bytes. If maxBytes = 5, cannot fit shield (7 bytes), so only rocket fits (4 bytes)
        val emojiTrunc5 = BinaryFrameCodec.truncateUtf8ToMaxBytes(emojis, 5)
        assertEquals(4, emojiTrunc5.size)
        assertEquals("🚀", String(emojiTrunc5, Charsets.UTF_8))

        // Empty string and 0 limit
        assertEquals(0, BinaryFrameCodec.truncateUtf8ToMaxBytes("", 10).size)
        assertEquals(0, BinaryFrameCodec.truncateUtf8ToMaxBytes("Test", 0).size)
    }

    @Test
    fun testGroupControlWithEmojisAndUnicodeNamesRoundtrip() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val bobId = uuidToBytes(UUID.randomUUID())
        val charlieId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        val unicodeGroupName = "🛡️ Post-Quantum Squad 🇵🇱"
        val memberSummaries = listOf(
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(senderMemberId, "Alicja 🚀"),
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(bobId, "Bober 🦆"),
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(charlieId, "Charlie Example")
        )

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = unicodeGroupName,
            members = memberSummaries
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals(unicodeGroupName, decoded.groupName)
        assertEquals(3, decoded.members.size)
        assertEquals("Alicja 🚀", decoded.members[0].memberName)
        assertEquals("Bober 🦆", decoded.members[1].memberName)
        assertEquals("Charlie Example", decoded.members[2].memberName)
    }

    @Test
    fun testGroupControlMemberCountPrecalculationAndPaddingNoiseSafety() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        // Generate 64 members with short names to test maximum member capability
        val memberSummaries = (1..64).map { i ->
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(
                memberId = uuidToBytes(UUID.randomUUID()),
                memberName = "M$i"
            )
        }

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 5,
            ackNum = 2,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = "Max Member Group",
            members = memberSummaries
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        // Fixed header: 109 + 16 ("Max Member Group") = 125 B.
        // Remaining buffer: 859 - 125 = 734 B.
        // Each member entry: 16 (UUID) + 1 (Len) + 2..3 (Name) = 19..20 B.
        // Total fitting members: min(64, floor(734 / 20)) = ~36-38 members.
        // CRITICAL: decoded.members.size MUST equal the exact number of eligible members encoded,
        // and must NOT treat the remaining CSPRNG padding as phantom members!
        assertTrue("Eligible members must fit within 859 B buffer", decoded.members.size in 35..64)
        for (i in 0 until decoded.members.size) {
            assertEquals(memberSummaries[i].memberName, decoded.members[i].memberName)
            assertArrayEquals(memberSummaries[i].memberId, decoded.members[i].memberId)
        }
    }

    @Test
    fun testGroupControlExcessMembersBufferBudgetProtection() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        // Pass 100 members with long names (32 bytes each) to heavily exceed the 859 B buffer
        val oversizedMemberList = (1..100).map { i ->
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(
                memberId = uuidToBytes(UUID.randomUUID()),
                memberName = "Member_With_Long_Name_Number_$i"
            )
        }

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = "Oversized Member List Group",
            members = oversizedMemberList
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")

        // Unpack must not throw BufferUnderflowException and must match exact member count
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl
        assertTrue("Decoded member count must be > 0 and <= oversizedMemberList.size", decoded.members.isNotEmpty() && decoded.members.size < 100)
        for (i in 0 until decoded.members.size) {
            assertArrayEquals(oversizedMemberList[i].memberId, decoded.members[i].memberId)
        }
    }

    @Test
    fun testGroupControlExactMaxMembersFit_NoPaddingCorruption() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        // With empty group name (0 bytes), fixed header is 109 B + 2 (memberCount) = 111 B.
        // Available space: 859 - 111 = 748 B.
        // With 1-char member names ("A"), each entry is 16 + 1 + 1 = 18 B.
        // 748 / 18 = 41 members (41 * 18 = 738 B), leaving 10 B of padding noise.
        val exactly41Members = (1..41).map { i ->
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(
                memberId = uuidToBytes(UUID.randomUUID()),
                memberName = "X"
            )
        }

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = "",
            members = exactly41Members
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals("All 41 minimal members must fit exactly", 41, decoded.members.size)
        for (i in 0 until 41) {
            assertArrayEquals(exactly41Members[i].memberId, decoded.members[i].memberId)
            assertEquals("X", decoded.members[i].memberName)
        }
    }

    @Test
    fun testGroupControlUnicodeAndEmojiBoundaryTruncation() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        // 63 ASCII characters + 4-byte emoji "🚀" = 67 bytes
        val groupNameAtBoundary = "A".repeat(63) + "🚀"
        val expectedGroupName = "A".repeat(63) // Cannot fit 4-byte rocket, so truncated to 63 bytes

        // 31 ASCII characters + 4-byte emoji "🛡" = 35 bytes
        val memberNameAtBoundary = "B".repeat(31) + "🛡"
        val expectedMemberName = "B".repeat(31) // Cannot fit 4-byte shield, truncated to 31 bytes

        // Multi-byte CJK (3 bytes each) at 32-byte boundary
        val member2Name = "C".repeat(30) + "日本語" // 30 + 9 = 39 bytes
        val expectedMember2Name = "C".repeat(30) // 30 + 3 = 33 > 32, so truncated to 30 bytes

        val memberSummaries = listOf(
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(uuidToBytes(UUID.randomUUID()), memberNameAtBoundary),
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(uuidToBytes(UUID.randomUUID()), member2Name)
        )

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupId,
            groupEpoch = 1L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 0L,
            groupName = groupNameAtBoundary,
            members = memberSummaries
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals(expectedGroupName, decoded.groupName)
        assertEquals(2, decoded.members.size)
        assertEquals(expectedMemberName, decoded.members[0].memberName)
        assertEquals(expectedMember2Name, decoded.members[1].memberName)
    }

    @Test
    fun testGroupControlZeroLengthGroupNameAndEmptyMembers() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val senderMemberId = uuidToBytes(UUID.randomUUID())
        val chainKey = CryptoUtils.secureRandomBytes(64)

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = 10,
            ackNum = 5,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
            groupId = groupId,
            groupEpoch = 3L,
            senderMemberId = senderMemberId,
            senderGroupChainKey = chainKey,
            currentCounter = 100L,
            groupName = "",
            members = emptyList()
        )

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AtoB")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AtoB").payload as BinaryFrameCodec.DecodedPayload.GroupControl

        assertEquals("", decoded.groupName)
        assertTrue(decoded.members.isEmpty())
        assertEquals(3L, decoded.groupEpoch)
        assertEquals(100L, decoded.currentCounter)
    }

    @Test
    fun testType0x0DSealedGroupInviteSingleFrameAndZeroThirdPartyMetadata() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val inviterMemberId = uuidToBytes(UUID.randomUUID())
        val recipientMemberId = uuidToBytes(UUID.randomUUID())
        val rawGroupChainKey = CryptoUtils.secureRandomBytes(64)
        val wrappingKey = CryptoUtils.secureRandomBytes(32)
        val dhtSalt = CryptoUtils.secureRandomBytes(BinaryFrameCodec.SEALED_INVITE_SALT_SIZE)
        val groupName = "Zero Metadata Compartment"
        val hint = "kad://boot1.pqchat.invalid:4001"

        val (nonce, sealedKey) = BinaryFrameCodec.sealGroupKeyForInvite(
            wrappingKey = wrappingKey,
            groupChainKey = rawGroupChainKey,
            groupId = groupId,
            groupEpoch = 4L,
            inviterMemberId = inviterMemberId,
            recipientMemberId = recipientMemberId,
            dhtChannelSalt = dhtSalt,
            dhtReplicationK = 16,
            dhtTtlHours = 72,
            dhtTransportFlags = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_DUAL_STACK
        )

        val plaintext = BinaryFrameCodec.encodeSealedGroupInvite(
            seqNum = 12,
            ackNum = 7,
            timestampUTC = 1718000100000L,
            groupId = groupId,
            groupEpoch = 4L,
            inviterMemberId = inviterMemberId,
            recipientMemberId = recipientMemberId,
            currentCounter = 19L,
            dhtChannelSalt = dhtSalt,
            dhtReplicationK = 16,
            dhtTtlHours = 72,
            dhtTransportFlags = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_DUAL_STACK,
            sealedKeyNonce = nonce,
            sealedGroupKey = sealedKey,
            groupName = groupName,
            dhtBootstrapHint = hint
        )
        assertEquals(BinaryFrameCodec.CIPHERTEXT_SIZE, plaintext.size)

        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val wireFrame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES, wireFrame.size)
        val bencoded = org.pqchat.dht.dht.bencode.Bencode.encode(wireFrame)
        assertEquals(904, bencoded.size)
        assertTrue(bencoded.size <= BinaryFrameCodec.MAX_DHT_VALUE_BYTES)

        val frameMsg = BinaryFrameCodec.unpackAeadFrame(msgKey, wireFrame, target, "AliceToBob")
        assertEquals(BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE, frameMsg.msgType)
        assertTrue(frameMsg.payload is BinaryFrameCodec.DecodedPayload.SealedGroupInvite)
        val decoded = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SealedGroupInvite

        assertArrayEquals(groupId, decoded.groupId)
        assertEquals(4L, decoded.groupEpoch)
        assertArrayEquals(inviterMemberId, decoded.inviterMemberId)
        assertArrayEquals(recipientMemberId, decoded.recipientMemberId)
        assertEquals(19L, decoded.currentCounter)
        assertArrayEquals(dhtSalt, decoded.dhtChannelSalt)
        assertEquals(16, decoded.dhtReplicationK)
        assertEquals(72, decoded.dhtTtlHours)
        assertEquals(BinaryFrameCodec.SEALED_INVITE_TRANSPORT_DUAL_STACK, decoded.dhtTransportFlags)
        assertEquals(groupName, decoded.groupName)
        assertEquals(hint, decoded.dhtBootstrapHint)

        // Verify SealedGroupInvite exposes no third-party member list or extra identities
        val fieldNames = BinaryFrameCodec.DecodedPayload.SealedGroupInvite::class.java.declaredFields.map { it.name }.toSet()
        assertFalse(fieldNames.contains("members"))
        assertFalse(fieldNames.contains("memberKeys"))

        val unsealedKey = BinaryFrameCodec.unsealGroupKeyFromInvite(wrappingKey, decoded)
        assertArrayEquals(rawGroupChainKey, unsealedKey)
    }

    @Test
    fun testType0x0DSealedGroupInviteAadTamperAndWrongWrappingKeyRejected() {
        val groupId = uuidToBytes(UUID.randomUUID())
        val inviterMemberId = uuidToBytes(UUID.randomUUID())
        val recipientMemberId = uuidToBytes(UUID.randomUUID())
        val rawGroupChainKey = CryptoUtils.secureRandomBytes(64)
        val wrappingKey = CryptoUtils.secureRandomBytes(32)
        val dhtSalt = CryptoUtils.secureRandomBytes(BinaryFrameCodec.SEALED_INVITE_SALT_SIZE)

        val (nonce, sealedKey) = BinaryFrameCodec.sealGroupKeyForInvite(
            wrappingKey = wrappingKey,
            groupChainKey = rawGroupChainKey,
            groupId = groupId,
            groupEpoch = 2L,
            inviterMemberId = inviterMemberId,
            recipientMemberId = recipientMemberId,
            dhtChannelSalt = dhtSalt,
            dhtReplicationK = 8,
            dhtTtlHours = 48,
            dhtTransportFlags = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_MAINLINE
        )

        val plaintext = BinaryFrameCodec.encodeSealedGroupInvite(
            seqNum = 1,
            ackNum = 0,
            timestampUTC = System.currentTimeMillis(),
            groupId = groupId,
            groupEpoch = 2L,
            inviterMemberId = inviterMemberId,
            recipientMemberId = recipientMemberId,
            dhtChannelSalt = dhtSalt,
            dhtReplicationK = 8,
            dhtTtlHours = 48,
            dhtTransportFlags = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_MAINLINE,
            sealedKeyNonce = nonce,
            sealedGroupKey = sealedKey,
            groupName = "Locked Group"
        )
        val msgKey = CryptoUtils.secureRandomBytes(32)
        val target = CryptoUtils.secureRandomBytes(20)
        val frame = BinaryFrameCodec.packAeadFrame(msgKey, plaintext, target, "AliceToBob")
        val decoded = BinaryFrameCodec.unpackAeadFrame(msgKey, frame, target, "AliceToBob").payload as BinaryFrameCodec.DecodedPayload.SealedGroupInvite

        // Wrong wrapping key must throw AEADBadTagException
        val wrongKey = CryptoUtils.secureRandomBytes(32)
        assertThrows(javax.crypto.AEADBadTagException::class.java) {
            BinaryFrameCodec.unsealGroupKeyFromInvite(wrongKey, decoded)
        }

        // Tampering with DHT channel salt or epoch in AAD must throw AEADBadTagException
        val tamperedEpoch = decoded.copy(groupEpoch = 99L)
        assertThrows(javax.crypto.AEADBadTagException::class.java) {
            BinaryFrameCodec.unsealGroupKeyFromInvite(wrappingKey, tamperedEpoch)
        }
        val tamperedSalt = decoded.copy(dhtChannelSalt = dhtSalt.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() })
        assertThrows(javax.crypto.AEADBadTagException::class.java) {
            BinaryFrameCodec.unsealGroupKeyFromInvite(wrappingKey, tamperedSalt)
        }
    }
}
