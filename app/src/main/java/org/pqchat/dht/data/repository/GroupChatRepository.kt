package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.crypto.HkdfSha512
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.EncryptedBlob
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.data.db.GroupRecipientDeliveryEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.PollEntity
import org.pqchat.dht.data.db.PollVoteEntity
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.media.voice.VoiceCodec
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.protocol.CompressedMicroDocData
import org.pqchat.dht.protocol.ContactIntroducerData
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.LocationPinData
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PollingWorker
import org.pqchat.dht.traffic.RepublishPolicy
import java.util.Collections
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Manages decentralized sender-key group chats: creation, invitations (`0x06`/`0x0D`),
 * key synchronization & epoch rotation, group messages/media/polls (`0x0A`), and group polling.
 */
internal class GroupChatRepository(
    private val ctx: ChatRepositoryContext
) {
    private companion object {
        const val GROUP_DELIVERY_WINDOW_MS = 48 * 60 * 60 * 1_000L
        const val GROUP_DELIVERY_MAX_ATTEMPTS = 256
        const val GROUP_POLL_LOOKAHEAD_WINDOW = 6
        val SHARD_SUFFIX_REGEX = Regex("/s\\d+$")
    }

    private enum class GroupSlotStepStatus {
        PROCESSED,
        STALE_RETRY,
        FAILED
    }

    private data class IncomingChainResolution(
        val sameOrOlder: Boolean,
        val isNewEpochChain: Boolean,
        val shouldRewindSkippedStart: Boolean
    )

    private data class PendingGroupRekeyBroadcast(
        val groupId: String,
        val groupName: String,
        val myMemberId: String,
        val newEpoch: Long,
        val newChainKeyOut: ByteArray
    )

    private fun isGroupMemberRevoked(member: GroupMemberEntity): Boolean =
        ctx.isIdentifierRevoked(member.memberId) ||
            (member.contactId != null && ctx.isIdentifierRevoked(member.contactId))

    private suspend fun putGroupControlFrameWithLiveRetry(
        target: ByteArray,
        frame: ByteArray,
        edPrivateKeySeed: ByteArray,
        localTimeoutMs: Long = 20_000L
    ): Boolean {
        val isLiveDht = ctx.isLiveMainlineDht
        val maxAttempts = if (ctx.isFastTestMode || isLiveDht) 3 else 1
        val attemptTimeoutMs = when {
            ctx.isFastLocalTestbedMode -> minOf(localTimeoutMs, 6_000L)
            ctx.isFastTestMode && !DhtLeafNode.isLocalTestbedActive() -> 25_000L
            ctx.isFastTestMode -> localTimeoutMs
            else -> 25_000L
        }
        var success = false
        for (attempt in 1..maxAttempts) {
            success = withTimeoutOrNull(attemptTimeoutMs) {
                ctx.putCodedRecord(
                    target = target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = edPrivateKeySeed,
                    skipLocalStore = true,
                    packetType = TransportPacketType.HANDSHAKE
                )
            } ?: false
            if (success) {
                val putAcks = ctx.dhtLeafNode.lastOperationMetrics.putNodesSucceeded
                if (isLiveDht && putAcks in 1..2 && attempt < maxAttempts) {
                    delay(1000L * attempt)
                    withTimeoutOrNull(25_000L) {
                        ctx.putCodedRecord(
                            target = target,
                            frame = frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            seed = edPrivateKeySeed,
                            skipLocalStore = true,
                            packetType = TransportPacketType.HANDSHAKE
                        )
                    }
                }
                break
            }
            if (attempt < maxAttempts) {
                delay(if (isLiveDht) 1500L * attempt else 500L)
            }
        }
        return success
    }

    private fun scheduleBackgroundControlRepublishes(
        controlTaskId: Long,
        target: ByteArray,
        frame: ByteArray,
        edPrivateKeySeed: ByteArray,
        intervals: List<Long>
    ) {
        val targetCopy = target.copyOf()
        val frameCopy = frame.copyOf()
        val seedCopy = edPrivateKeySeed.copyOf()
        ctx.repositoryScope.launch {
            try {
                for (intv in intervals) {
                    val jitter = CryptoUtils.secureRandom.nextInt(600).toLong()
                    delay(intv + jitter)
                    if (!ctx.pendingGroupControls.containsKey(controlTaskId)) break
                    try {
                        if (ctx.isStrictPoissonShaping()) {
                            if (ctx.queuedGroupControlRetransmits.add(controlTaskId)) {
                                ctx.enqueueCodedFrame(
                                    target = targetCopy.copyOf(),
                                    frame = frameCopy.copyOf(),
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = seedCopy.copyOf(),
                                    skipLocalStore = true,
                                    contactId = null,
                                    packetClass = PacketClass.URGENT_CONTROL,
                                    transportPacketType = TransportPacketType.HANDSHAKE,
                                    beforeSend = { ctx.pendingGroupControls.containsKey(controlTaskId) },
                                    onSent = { ok ->
                                        ctx.queuedGroupControlRetransmits.remove(controlTaskId)
                                        if (ok) {
                                            ctx.pendingGroupControls[controlTaskId]?.let { rec ->
                                                rec.maxPublishedSeq = maxOf(rec.maxPublishedSeq, DhtClient.DEFAULT_MUTABLE_SEQ)
                                            }
                                        }
                                    }
                                )
                            }
                        } else {
                            withTimeoutOrNull(20_000L) {
                                ctx.putCodedRecord(
                                    target = targetCopy,
                                    frame = frameCopy,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = seedCopy,
                                    skipLocalStore = true,
                                    packetType = TransportPacketType.HANDSHAKE
                                )
                            }
                        }
                    } catch (_: Exception) {
                        ctx.queuedGroupControlRetransmits.remove(controlTaskId)
                    }
                }
            } finally {
                seedCopy.fill(0)
            }
        }
    }

    private suspend fun retransmitPendingControlTasks(
        previousTasks: List<ChatRepository.PendingGroupControlRecord>
    ): Boolean {
        val isLiveDht = ctx.isLiveMainlineDht
        val putTimeoutMs = if (isLiveDht) 25_000L else 12_000L
        var allSuccess = true
        for (task in previousTasks) {
            if (!ctx.pendingGroupControls.containsKey(task.taskId)) continue
            val retransmitSeq = DhtClient.DEFAULT_MUTABLE_SEQ
            val ok = if (ctx.isStrictPoissonShaping()) {
                if (ctx.queuedGroupControlRetransmits.add(task.taskId)) {
                    ctx.enqueueCodedFrame(
                        target = task.slotTarget.copyOf(),
                        frame = task.payload.copyOf(),
                        seq = retransmitSeq,
                        seed = task.slotEdSeed.copyOf(),
                        skipLocalStore = true,
                        seqNum = task.seqNum,
                        contactId = task.contactId,
                        packetClass = PacketClass.URGENT_CONTROL,
                        transportPacketType = TransportPacketType.HANDSHAKE,
                        beforeSend = { ctx.pendingGroupControls.containsKey(task.taskId) },
                        onSent = { success ->
                            ctx.queuedGroupControlRetransmits.remove(task.taskId)
                            if (success) {
                                task.maxPublishedSeq = maxOf(task.maxPublishedSeq, retransmitSeq)
                                ctx.decoyTargetPool.registerPopulatedTarget(task.slotTarget)
                            }
                        }
                    )
                    true
                } else {
                    false
                }
            } else {
                var success = withTimeoutOrNull(putTimeoutMs) {
                    ctx.putCodedRecord(
                        target = task.slotTarget,
                        frame = task.payload,
                        seq = retransmitSeq,
                        seed = task.slotEdSeed,
                        skipLocalStore = true
                    )
                } ?: false
                if (!success && isLiveDht) {
                    delay(1000L)
                    if (!ctx.pendingGroupControls.containsKey(task.taskId)) continue
                    success = withTimeoutOrNull(putTimeoutMs) {
                        ctx.putCodedRecord(
                            target = task.slotTarget,
                            frame = task.payload,
                            seq = retransmitSeq,
                            seed = task.slotEdSeed,
                            skipLocalStore = true
                        )
                    } ?: false
                }
                if (success) {
                    task.maxPublishedSeq = maxOf(task.maxPublishedSeq, retransmitSeq)
                    ctx.decoyTargetPool.registerPopulatedTarget(task.slotTarget)
                }
                success
            }
            if (!ok) allSuccess = false
        }
        return allSuccess
    }

    private fun resolveIncomingMemberChainTransition(
        existingMember: GroupMemberEntity,
        incomingGroupEpoch: Long,
        knownEpoch: Long,
        incomingChainKey: ByteArray,
        incomingCounter: Int
    ): IncomingChainResolution {
        val hasExistingKey = !existingMember.rawChainKeyIn.all { b -> b == 0.toByte() }
        val staleEpoch = hasExistingKey && incomingGroupEpoch < knownEpoch
        val rawSameOrOlder = staleEpoch || isSameOrOlderChainState(
            existingChainKey = existingMember.rawChainKeyIn,
            existingCounter = existingMember.counterIn,
            incomingChainKey = incomingChainKey,
            incomingCounter = incomingCounter
        )
        val bitmap = SlidingWindowBitmap(
            existingMember.receivedBitmapBase,
            1024,
            existingMember.receivedBitmap
        )
        val shouldRewindSkippedStart = !staleEpoch &&
            incomingGroupEpoch == knownEpoch &&
            incomingCounter in 0 until existingMember.counterIn &&
            (existingMember.counterIn - incomingCounter) <= 128 &&
            stepChainForward(incomingChainKey, incomingCounter, existingMember.counterIn)
                .contentEquals(existingMember.rawChainKeyIn) &&
            !bitmap.isReceived(incomingCounter)
        val effectiveSameOrOlder = if (shouldRewindSkippedStart) false else rawSameOrOlder
        val isNewEpochChain = !effectiveSameOrOlder && !shouldRewindSkippedStart && (
            incomingGroupEpoch > knownEpoch ||
                incomingCounter < existingMember.counterIn
            )
        return IncomingChainResolution(
            sameOrOlder = effectiveSameOrOlder,
            isNewEpochChain = isNewEpochChain,
            shouldRewindSkippedStart = shouldRewindSkippedStart
        )
    }

    /** Returns a cold `Flow` of all persisted groups, emitting an empty list on error. */
    fun getAllGroupsFlow(): Flow<List<GroupEntity>> =
        (ctx.groupDao?.getAllGroupsFlow() ?: flowOf(emptyList())).catch { emit(emptyList()) }

    /** Returns a cold `Flow` of members belonging to `groupId`, emitting an empty list on error. */
    fun getGroupMembersFlow(groupId: String): Flow<List<GroupMemberEntity>> =
        (ctx.groupMemberDao?.getMembersForGroupFlow(groupId) ?: flowOf(emptyList())).catch { emit(emptyList()) }

    /** Retrieves the group entity for `groupId`, or `null` if not found. */
    suspend fun getGroup(groupId: String): GroupEntity? = withContext(Dispatchers.IO) {
        ctx.groupDao?.getGroupById(groupId)
    }

    /** Retrieves all member entities currently stored for `groupId`. */
    suspend fun getGroupMembers(groupId: String): List<GroupMemberEntity> = withContext(Dispatchers.IO) {
        ctx.groupMemberDao?.getMembersForGroup(groupId) ?: emptyList()
    }

    /** Returns a cold `Flow` observing the poll identified by `pollId`. */
    fun getPollFlow(pollId: String): Flow<PollEntity?> =
        (ctx.pollDao?.getPollFlow(pollId) ?: flowOf(null)).catch { emit(null) }

    /** Returns a cold `Flow` observing all recorded votes for `pollId`. */
    fun getPollVotesFlow(pollId: String): Flow<List<PollVoteEntity>> =
        (ctx.pollDao?.getVotesForPollFlow(pollId) ?: flowOf(emptyList())).catch { emit(emptyList()) }

    /** Returns a cold `Flow` observing all polls belonging to `groupId`. */
    fun getPollsForGroupFlow(groupId: String): Flow<List<PollEntity>> =
        (ctx.pollDao?.getPollsForGroupFlow(groupId) ?: flowOf(emptyList())).catch { emit(emptyList()) }

    /** Retrieves the poll entity for `pollId`, or `null` if not found. */
    suspend fun getPoll(pollId: String): PollEntity? = withContext(Dispatchers.IO) {
        ctx.pollDao?.getPoll(pollId)
    }

    /** Retrieves all vote entities recorded for `pollId`. */
    suspend fun getVotesForPoll(pollId: String): List<PollVoteEntity> = withContext(Dispatchers.IO) {
        ctx.pollDao?.getVotesForPoll(pollId) ?: emptyList()
    }

    /**
     * Creates a new sender-key group named `groupName`, derives deterministic per-member sender
     * keys, persists the local group and member rows, and sends Type `0x06` invites to all
     * contacts in `invitedContactIds`.
     */
    suspend fun createGroup(
        groupName: String,
        invitedContactIds: List<String>
    ): GroupEntity = withContext(Dispatchers.IO) {
        val groupId = UUID.randomUUID().toString()
        ctx.activeGroupCreations.add(groupId)
        try {
            val myMemberId = UUID.randomUUID().toString()
            val groupSeed = CryptoUtils.secureRandomBytes(64)
            val myChainKeyOut = groupSeed
            val group = GroupEntity(
                groupId = groupId,
                groupName = groupName,
                myMemberId = myMemberId,
                myChainKeyOut = myChainKeyOut,
                myCounterOut = 0,
                groupEpoch = 1L,
                createdAt = System.currentTimeMillis(),
                lastActive = System.currentTimeMillis(),
                isActive = true
            )
            ctx.groupDao?.insertOrUpdate(group)

            val groupIdBytes = ctx.uuidStringToBytes(groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(myMemberId)

            val membersSummary = mutableListOf<BinaryFrameCodec.DecodedPayload.GroupMemberSummary>()
            membersSummary.add(BinaryFrameCodec.DecodedPayload.GroupMemberSummary(myMemberIdBytes, "Me"))

            val memberEntities = mutableListOf<GroupMemberEntity>()
            memberEntities.add(
                GroupMemberEntity(
                    groupId = groupId,
                    memberId = myMemberId,
                    contactId = null,
                    memberName = "Me",
                    chainKeyIn = myChainKeyOut,
                    counterIn = 0,
                    joinedAt = System.currentTimeMillis(),
                    isActive = true
                )
            )
            for (contactId in invitedContactIds) {
                val contact = ctx.contactDao.getContactById(contactId) ?: continue
                val memberId = UUID.randomUUID().toString()
                val memberIdBytes = ctx.uuidStringToBytes(memberId)
                val memberName = contact.rawName
                membersSummary.add(BinaryFrameCodec.DecodedPayload.GroupMemberSummary(memberIdBytes, memberName))
                val memberSenderKey = RatchetChain.deriveGroupMemberSenderKey(groupSeed, groupIdBytes, memberIdBytes)
                memberEntities.add(
                    GroupMemberEntity(
                        groupId = groupId,
                        memberId = memberId,
                        contactId = contactId,
                        memberName = memberName,
                        chainKeyIn = memberSenderKey,
                        counterIn = 0,
                        joinedAt = System.currentTimeMillis(),
                        isActive = true
                    )
                )
            }
            if (memberEntities.isNotEmpty()) {
                ctx.groupMemberDao?.insertOrUpdateAll(memberEntities)
            }

            val allActiveMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive } ?: emptyList()
            val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
            if (allKeysReady) {
                ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
            }

            val shuffledContactIds = if (invitedContactIds.size > 1) {
                invitedContactIds.shuffled(CryptoUtils.secureRandom)
            } else {
                invitedContactIds
            }
            val inviteFrames = Collections.synchronizedList(mutableListOf<OutboundPoissonFrame>())
            coroutineScope {
                shuffledContactIds.mapIndexed { idx, contactId ->
                    async {
                        try {
                            if (idx > 0 && ctx.isLiveMainlineDht) {
                                delay(idx * 350L)
                            }
                            val recipientMemberId = memberEntities.firstOrNull { it.contactId == contactId }?.memberId
                            val recipientSummary = membersSummary.firstOrNull {
                                recipientMemberId != null && it.memberId.contentEquals(ctx.uuidStringToBytes(recipientMemberId))
                            }
                            val inviteMembers = if (recipientSummary != null) {
                                listOf(membersSummary.first(), recipientSummary) +
                                    membersSummary.drop(1).filterNot {
                                        it.memberId.contentEquals(recipientSummary.memberId)
                                    }
                            } else {
                                membersSummary
                            }
                            sendGroupControlInvite(
                                contactId = contactId,
                                groupIdBytes = groupIdBytes,
                                groupEpoch = 1L,
                                myMemberIdBytes = myMemberIdBytes,
                                myChainKeyOut = myChainKeyOut,
                                currentCounter = 0L,
                                groupName = groupName,
                                membersSummary = inviteMembers,
                                outboundCollector = if (ctx.isStrictPoissonShaping()) inviteFrames else null
                            )
                        } catch (_: Exception) {}
                    }
                }.awaitAll()
            }
            if (inviteFrames.isNotEmpty()) {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(inviteFrames))
            }

            group
        } finally {
            ctx.activeGroupCreations.remove(groupId)
        }
    }

    internal suspend fun drainDeferredGroupControlsInternal(contactId: String) {
        if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) return
        val actions = ctx.deferredGroupControls.remove(contactId) ?: return
        if (actions.isEmpty()) return

        for (idx in actions.indices) {
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                val remaining = ctx.deferredGroupControls.computeIfAbsent(contactId) {
                    CopyOnWriteArrayList()
                }
                remaining.addAll(0, actions.subList(idx, actions.size))
                break
            }
            when (val action = actions[idx] ?: continue) {
                is ChatRepositoryContext.DeferredGroupControlAction.Invite -> {
                    sendGroupControlInviteInternal(
                        contactId = contactId,
                        groupIdBytes = action.groupIdBytes,
                        groupEpoch = action.groupEpoch,
                        myMemberIdBytes = action.myMemberIdBytes,
                        myChainKeyOut = action.myChainKeyOut,
                        currentCounter = action.currentCounter,
                        groupName = action.groupName,
                        membersSummary = action.membersSummary,
                        outboundCollector = null
                    )
                }

                is ChatRepositoryContext.DeferredGroupControlAction.RekeyOrControl -> {
                    sendGroupControlRekeyOrInviteInternal(
                        contactId = contactId,
                        controlSubType = action.controlSubType,
                        groupIdBytes = action.groupIdBytes,
                        groupEpoch = action.groupEpoch,
                        myMemberIdBytes = action.myMemberIdBytes,
                        myChainKeyOut = action.myChainKeyOut,
                        currentCounter = action.currentCounter,
                        groupName = action.groupName,
                        outboundCollector = null
                    )
                }

                is ChatRepositoryContext.DeferredGroupControlAction.KeysBundle -> {
                    sendGroupControlKeysBundleInternal(
                        contactId = contactId,
                        groupIdBytes = action.groupIdBytes,
                        groupEpoch = action.groupEpoch,
                        myMemberIdBytes = action.myMemberIdBytes,
                        memberKeys = action.memberKeys,
                        groupName = action.groupName,
                        outboundCollector = null
                    )
                }
            }
        }
    }

    private suspend fun sendGroupControlInvite(
        contactId: String,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        myChainKeyOut: ByteArray,
        currentCounter: Long,
        groupName: String,
        membersSummary: List<BinaryFrameCodec.DecodedPayload.GroupMemberSummary>,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        return ctx.getContactMutex(contactId).withLock {
            sendGroupControlInviteInternal(
                contactId = contactId,
                groupIdBytes = groupIdBytes,
                groupEpoch = groupEpoch,
                myMemberIdBytes = myMemberIdBytes,
                myChainKeyOut = myChainKeyOut,
                currentCounter = currentCounter,
                groupName = groupName,
                membersSummary = membersSummary,
                outboundCollector = outboundCollector
            )
        }
    }

    private suspend fun sendGroupControlInviteInternal(
        contactId: String,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        myChainKeyOut: ByteArray,
        currentCounter: Long,
        groupName: String,
        membersSummary: List<BinaryFrameCodec.DecodedPayload.GroupMemberSummary>,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        if (!ctx.handshakeRepo.resolvePendingRekeyBeforeControlSendInternal(contactId)) {
            ctx.deferredGroupControls.computeIfAbsent(contactId) {
                CopyOnWriteArrayList()
            }.add(
                ChatRepositoryContext.DeferredGroupControlAction.Invite(
                    groupId = ctx.bytesToUuidString(groupIdBytes),
                    groupIdBytes = groupIdBytes,
                    groupEpoch = groupEpoch,
                    myMemberIdBytes = myMemberIdBytes,
                    myChainKeyOut = myChainKeyOut,
                    currentCounter = currentCounter,
                    groupName = groupName,
                    membersSummary = membersSummary
                )
            )
            return true
        }

        val contact = ctx.contactDao.getContactById(contactId) ?: return false
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)

        val plaintext = BinaryFrameCodec.encodeGroupControl(
            seqNum = contact.counterOut and 0xFFFF,
            ackNum = contact.receivedBitmapBase and 0xFFFF,
            timestampUTC = System.currentTimeMillis(),
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
            groupId = groupIdBytes,
            groupEpoch = groupEpoch,
            senderMemberId = myMemberIdBytes,
            senderGroupChainKey = myChainKeyOut,
            currentCounter = currentCounter,
            groupName = groupName,
            members = membersSummary,
            obfuscateTimestamp = true
        )

        val frame = BinaryFrameCodec.packAeadFrame(
            key = slot.msgKey,
            plaintext = plaintext,
            target = slot.target,
            direction = contact.outboundDirection
        )

        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")
        val controlTaskId = ctx.nextControlTaskId.decrementAndGet()

        if (!isSelf) {
            val republishTask = PollingWorker.RepublishTask(
                messageId = controlTaskId,
                contactId = contactId,
                target = slot.target,
                payload = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                initialSentTimestamp = System.currentTimeMillis()
            )
            PollingWorker.registerRepublishTask(republishTask)
            ctx.pendingGroupControls[controlTaskId] = ChatRepository.PendingGroupControlRecord(
                taskId = controlTaskId,
                groupId = ctx.bytesToUuidString(groupIdBytes),
                contactId = contactId,
                controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
                groupEpoch = groupEpoch,
                targetAck = targetAck.copyOf(),
                ackRatchetKey = slot.msgKey.copyOf(),
                seqNum = contact.counterOut,
                slotTarget = slot.target.copyOf(),
                slotEdSeed = slot.edPrivateKeySeed.copyOf(),
                payload = frame.copyOf()
            )
            ctx.onRepublishTaskUpdated?.invoke()
        }

        if (ctx.isStrictPoissonShaping()) {
            withContext(NonCancellable) {
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
            }
            val outboundFrame = OutboundPoissonFrame(
                target = slot.target.copyOf(),
                payload = frame.copyOf(),
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = slot.edPrivateKeySeed.copyOf(),
                skipLocalStore = true,
                seqNum = contact.counterOut,
                contactId = contactId,
                packetClass = PacketClass.URGENT_CONTROL,
                beforeSend = if (!isSelf) {
                    { ctx.pendingGroupControls.containsKey(controlTaskId) }
                } else {
                    null
                },
                onSent = { success ->
                    if (success) {
                        ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    }
                }
            )
            if (outboundCollector != null) {
                outboundCollector.add(outboundFrame)
            } else {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(listOf(outboundFrame)))
            }
            return true
        }

        var success = false
        val isLiveDht = ctx.isLiveMainlineDht
        withContext(NonCancellable) {
            success = putGroupControlFrameWithLiveRetry(
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                localTimeoutMs = 10_000L
            )

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )
            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
            }
        }

        if (!isSelf) {
            val intervals = if (ctx.isFastTestMode && isLiveDht) {
                listOf(3000L, 7000L, 13000L, 20000L)
            } else if (ctx.isFastTestMode) {
                listOf(1500L, 4000L, 8000L, 14000L)
            } else {
                listOf(3000L, 8000L, 18000L)
            }
            scheduleBackgroundControlRepublishes(
                controlTaskId = controlTaskId,
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                intervals = intervals
            )
        }
        return success
    }

    internal fun deriveSealedInviteWrappingKey(ratchetMsgKey: ByteArray): ByteArray {
        val salt = "PQChat_Sealed_Invite_Wrap_V1".toByteArray(Charsets.UTF_8)
        return HkdfSha512.derive(
            salt = salt,
            ikm = ratchetMsgKey,
            info = "sealed-group-invite-key".toByteArray(Charsets.UTF_8),
            length = 32
        )
    }

    /**
     * Sends a single-frame zero-metadata Type `0x0D` (`TYPE_SEALED_GROUP_INVITE`) invitation for
     * `groupId` to `contactId` with the sender's current group chain key sealed under the 1-on-1
     * ratchet slot.
     */
    suspend fun sendSealedGroupInvite(
        contactId: String,
        groupId: String,
        recipientMemberId: String = UUID.randomUUID().toString(),
        dhtChannelSalt: ByteArray = CryptoUtils.secureRandomBytes(BinaryFrameCodec.SEALED_INVITE_SALT_SIZE),
        dhtReplicationK: Int = ctx.dhtLeafNode.replicationK.coerceIn(1, 64),
        dhtTtlHours: Int = 48,
        dhtTransportFlags: Byte = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_DUAL_STACK,
        dhtBootstrapHint: String = ""
    ): Boolean = withContext(Dispatchers.IO) {
        val group = ctx.groupDao?.getGroupById(groupId) ?: return@withContext false
        val groupIdBytes = ctx.uuidStringToBytes(groupId)
        val inviterMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)
        val recipientMemberIdBytes = ctx.uuidStringToBytes(recipientMemberId)

        ctx.getContactMutex(contactId).withLock {
            if (!ctx.handshakeRepo.resolvePendingRekeyBeforeControlSendInternal(contactId)) {
                return@withContext false
            }
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withContext false
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val wrappingKey = deriveSealedInviteWrappingKey(slot.msgKey)
            val frame = try {
                val (nonce, sealedKey) = BinaryFrameCodec.sealGroupKeyForInvite(
                    wrappingKey = wrappingKey,
                    groupChainKey = group.rawMyChainKeyOut,
                    groupId = groupIdBytes,
                    groupEpoch = group.groupEpoch,
                    inviterMemberId = inviterMemberIdBytes,
                    recipientMemberId = recipientMemberIdBytes,
                    dhtChannelSalt = dhtChannelSalt,
                    dhtReplicationK = dhtReplicationK,
                    dhtTtlHours = dhtTtlHours,
                    dhtTransportFlags = dhtTransportFlags
                )
                val plaintext = BinaryFrameCodec.encodeSealedGroupInvite(
                    seqNum = contact.counterOut and 0xFFFF,
                    ackNum = contact.receivedBitmapBase and 0xFFFF,
                    timestampUTC = System.currentTimeMillis(),
                    groupId = groupIdBytes,
                    groupEpoch = group.groupEpoch,
                    inviterMemberId = inviterMemberIdBytes,
                    recipientMemberId = recipientMemberIdBytes,
                    currentCounter = group.myCounterOut.toLong(),
                    dhtChannelSalt = dhtChannelSalt,
                    dhtReplicationK = dhtReplicationK,
                    dhtTtlHours = dhtTtlHours,
                    dhtTransportFlags = dhtTransportFlags,
                    sealedKeyNonce = nonce,
                    sealedGroupKey = sealedKey,
                    groupName = group.rawGroupName,
                    dhtBootstrapHint = dhtBootstrapHint,
                    obfuscateTimestamp = true
                )
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } finally {
                wrappingKey.fill(0)
            }

            if (ctx.isStrictPoissonShaping()) {
                withContext(NonCancellable) {
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = contact.counterOut + 1,
                        chainKeyOut = slot.nextChainKey
                    )
                }
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    contactId = contactId,
                    packetClass = PacketClass.URGENT_CONTROL
                )
                return@withContext true
            }

            val ok = withContext(NonCancellable) {
                val putOk = withTimeoutOrNull(20_000L) {
                    ctx.putCodedRecord(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true
                    )
                } ?: false
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
                if (putOk) {
                    ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                }
                putOk
            }
            ok
        }
    }

    /**
     * Unseals an incoming Type `0x0D` (`TYPE_SEALED_GROUP_INVITE`) payload from `contactId` using
     * `ratchetMsgKey` and initializes or updates the local group and inviter member state.
     */
    suspend fun processIncomingSealedGroupInvite(
        contactId: String,
        invite: BinaryFrameCodec.DecodedPayload.SealedGroupInvite,
        ratchetMsgKey: ByteArray
    ): Boolean = withContext(Dispatchers.IO) {
        val wrappingKey = deriveSealedInviteWrappingKey(ratchetMsgKey)
        val unsealedGroupKey = try {
            BinaryFrameCodec.unsealGroupKeyFromInvite(wrappingKey, invite)
        } catch (e: Exception) {
            ctx.logW("GroupKeySync", "Rejected Type 0x0D sealed group invite from $contactId: ${e.message}")
            return@withContext false
        } finally {
            wrappingKey.fill(0)
        }

        val groupId = ctx.bytesToUuidString(invite.groupId)
        val inviterMemberId = ctx.bytesToUuidString(invite.inviterMemberId)
        val recipientMemberId = ctx.bytesToUuidString(invite.recipientMemberId)
        val senderContact = ctx.contactDao.getContactById(contactId)
        val senderName = senderContact?.rawName ?: "Participant"

        return@withContext try {
            ctx.getGroupMemberStateLock(groupId).withLock {
                val existingGroup = ctx.groupDao?.getGroupById(groupId)
                if (existingGroup == null) {
                    val myChainKeyOut = RatchetChain.deriveGroupMemberSenderKey(
                        unsealedGroupKey,
                        invite.groupId,
                        invite.recipientMemberId
                    )
                    ctx.groupDao?.insertOrUpdate(
                        GroupEntity(
                            groupId = groupId,
                            groupName = invite.groupName,
                            myMemberId = recipientMemberId,
                            myChainKeyOut = myChainKeyOut,
                            myCounterOut = 0,
                            groupEpoch = invite.groupEpoch,
                            createdAt = System.currentTimeMillis(),
                            lastActive = System.currentTimeMillis(),
                            isActive = true
                        )
                    )
                    ctx.groupMemberDao?.insertOrUpdate(
                        GroupMemberEntity(
                            groupId = groupId,
                            memberId = inviterMemberId,
                            contactId = contactId,
                            memberName = senderName,
                            chainKeyIn = unsealedGroupKey,
                            counterIn = invite.currentCounter.toInt(),
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                    )
                    ctx.groupMemberDao?.insertOrUpdate(
                        GroupMemberEntity(
                            groupId = groupId,
                            memberId = recipientMemberId,
                            contactId = null,
                            memberName = "Me",
                            chainKeyIn = myChainKeyOut,
                            counterIn = 0,
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                    )
                    ctx.groupMemberLastRekeyEpoch["${groupId}_${inviterMemberId}"] = invite.groupEpoch
                } else {
                    ctx.groupMemberDao?.insertOrUpdate(
                        GroupMemberEntity(
                            groupId = groupId,
                            memberId = inviterMemberId,
                            contactId = contactId,
                            memberName = senderName,
                            chainKeyIn = unsealedGroupKey,
                            counterIn = invite.currentCounter.toInt(),
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                    )
                }
                true
            }
        } finally {
            unsealedGroupKey.fill(0)
        }
    }

    private suspend fun sendGroupControlRekeyOrInvite(
        contactId: String,
        controlSubType: Byte,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        myChainKeyOut: ByteArray,
        currentCounter: Long,
        groupName: String,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        return ctx.getContactMutex(contactId).withLock {
            sendGroupControlRekeyOrInviteInternal(
                contactId,
                controlSubType,
                groupIdBytes,
                groupEpoch,
                myMemberIdBytes,
                myChainKeyOut,
                currentCounter,
                groupName,
                outboundCollector
            )
        }
    }

    private suspend fun sendGroupControlRekeyOrInviteInternal(
        contactId: String,
        controlSubType: Byte,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        myChainKeyOut: ByteArray,
        currentCounter: Long,
        groupName: String,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        if (!ctx.handshakeRepo.resolvePendingRekeyBeforeControlSendInternal(contactId)) {
            ctx.deferredGroupControls.computeIfAbsent(contactId) {
                CopyOnWriteArrayList()
            }.add(
                ChatRepositoryContext.DeferredGroupControlAction.RekeyOrControl(
                    groupId = ctx.bytesToUuidString(groupIdBytes),
                    controlSubType = controlSubType,
                    groupIdBytes = groupIdBytes,
                    groupEpoch = groupEpoch,
                    myMemberIdBytes = myMemberIdBytes,
                    myChainKeyOut = myChainKeyOut,
                    currentCounter = currentCounter,
                    groupName = groupName
                )
            )
            return true
        }

        val contact = ctx.contactDao.getContactById(contactId) ?: return false
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)

        val plaintext = when (controlSubType) {
            BinaryFrameCodec.GROUP_SUBTYPE_REKEY -> BinaryFrameCodec.encodeGroupRekey(
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = System.currentTimeMillis(),
                groupId = groupIdBytes,
                groupEpoch = groupEpoch,
                senderMemberId = myMemberIdBytes,
                senderGroupChainKey = myChainKeyOut,
                currentCounter = currentCounter,
                groupName = groupName,
                obfuscateTimestamp = true
            )

            BinaryFrameCodec.GROUP_SUBTYPE_LEAVE -> BinaryFrameCodec.encodeGroupLeave(
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = System.currentTimeMillis(),
                groupId = groupIdBytes,
                groupEpoch = groupEpoch,
                senderMemberId = myMemberIdBytes,
                groupName = groupName,
                obfuscateTimestamp = true
            )

            else -> BinaryFrameCodec.encodeGroupControl(
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = System.currentTimeMillis(),
                controlSubType = controlSubType,
                groupId = groupIdBytes,
                groupEpoch = groupEpoch,
                senderMemberId = myMemberIdBytes,
                senderGroupChainKey = myChainKeyOut,
                currentCounter = currentCounter,
                groupName = groupName,
                members = emptyList(),
                obfuscateTimestamp = true
            )
        }

        val frame = BinaryFrameCodec.packAeadFrame(
            key = slot.msgKey,
            plaintext = plaintext,
            target = slot.target,
            direction = contact.outboundDirection
        )

        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")
        val controlTaskId = ctx.nextControlTaskId.decrementAndGet()

        if (!isSelf && controlSubType != BinaryFrameCodec.GROUP_SUBTYPE_LEAVE) {
            val republishTask = PollingWorker.RepublishTask(
                messageId = controlTaskId,
                contactId = contactId,
                target = slot.target,
                payload = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                initialSentTimestamp = System.currentTimeMillis()
            )
            PollingWorker.registerRepublishTask(republishTask)
            ctx.pendingGroupControls[controlTaskId] = ChatRepository.PendingGroupControlRecord(
                taskId = controlTaskId,
                groupId = ctx.bytesToUuidString(groupIdBytes),
                contactId = contactId,
                controlSubType = controlSubType,
                groupEpoch = groupEpoch,
                targetAck = targetAck.copyOf(),
                ackRatchetKey = slot.msgKey.copyOf(),
                seqNum = contact.counterOut,
                slotTarget = slot.target.copyOf(),
                slotEdSeed = slot.edPrivateKeySeed.copyOf(),
                payload = frame.copyOf()
            )
            ctx.onRepublishTaskUpdated?.invoke()
        }

        if (ctx.isStrictPoissonShaping()) {
            withContext(NonCancellable) {
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
            }
            val outboundFrame = OutboundPoissonFrame(
                target = slot.target.copyOf(),
                payload = frame.copyOf(),
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = slot.edPrivateKeySeed.copyOf(),
                skipLocalStore = true,
                seqNum = contact.counterOut,
                contactId = contactId,
                packetClass = PacketClass.URGENT_CONTROL,
                beforeSend = if (!isSelf) {
                    { ctx.pendingGroupControls.containsKey(controlTaskId) }
                } else {
                    null
                },
                onSent = { success ->
                    if (success) {
                        ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    }
                }
            )
            if (outboundCollector != null) {
                outboundCollector.add(outboundFrame)
            } else {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(listOf(outboundFrame)))
            }
            return true
        }

        var success = false
        val isLiveDht = ctx.isLiveMainlineDht
        withContext(NonCancellable) {
            success = putGroupControlFrameWithLiveRetry(
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                localTimeoutMs = 20_000L
            )

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
            }
        }

        if (!isSelf && controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_REKEY) {
            val intervals = when {
                isLiveDht -> listOf(2500L, 6000L, 12000L, 20000L)
                ctx.isFastTestMode -> listOf(1500L, 4000L, 8000L)
                else -> listOf(2500L, 8000L)
            }
            scheduleBackgroundControlRepublishes(
                controlTaskId = controlTaskId,
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                intervals = intervals
            )
        }
        return success
    }

    private suspend fun sendGroupControlKeysBundle(
        contactId: String,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        memberKeys: List<BinaryFrameCodec.DecodedPayload.GroupMemberKey>,
        groupName: String,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        return ctx.getContactMutex(contactId).withLock {
            sendGroupControlKeysBundleInternal(
                contactId,
                groupIdBytes,
                groupEpoch,
                myMemberIdBytes,
                memberKeys,
                groupName,
                outboundCollector
            )
        }
    }

    private suspend fun sendGroupControlKeysBundleInternal(
        contactId: String,
        groupIdBytes: ByteArray,
        groupEpoch: Long,
        myMemberIdBytes: ByteArray,
        memberKeys: List<BinaryFrameCodec.DecodedPayload.GroupMemberKey>,
        groupName: String,
        outboundCollector: MutableList<OutboundPoissonFrame>? = null
    ): Boolean {
        if (!ctx.handshakeRepo.resolvePendingRekeyBeforeControlSendInternal(contactId)) {
            ctx.deferredGroupControls.computeIfAbsent(contactId) {
                CopyOnWriteArrayList()
            }.add(
                ChatRepositoryContext.DeferredGroupControlAction.KeysBundle(
                    groupId = ctx.bytesToUuidString(groupIdBytes),
                    groupIdBytes = groupIdBytes,
                    groupEpoch = groupEpoch,
                    myMemberIdBytes = myMemberIdBytes,
                    memberKeys = memberKeys,
                    groupName = groupName
                )
            )
            return true
        }

        val contact = ctx.contactDao.getContactById(contactId) ?: return false
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)

        val plaintext = BinaryFrameCodec.encodeGroupKeysBundle(
            seqNum = contact.counterOut and 0xFFFF,
            ackNum = contact.receivedBitmapBase and 0xFFFF,
            timestampUTC = System.currentTimeMillis(),
            groupId = groupIdBytes,
            groupEpoch = groupEpoch,
            senderMemberId = myMemberIdBytes,
            memberKeys = memberKeys,
            groupName = groupName,
            obfuscateTimestamp = true
        )

        val frame = BinaryFrameCodec.packAeadFrame(
            key = slot.msgKey,
            plaintext = plaintext,
            target = slot.target,
            direction = contact.outboundDirection
        )

        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")
        val controlTaskId = ctx.nextControlTaskId.decrementAndGet()

        if (!isSelf) {
            val republishTask = PollingWorker.RepublishTask(
                messageId = controlTaskId,
                contactId = contactId,
                target = slot.target,
                payload = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                initialSentTimestamp = System.currentTimeMillis()
            )
            PollingWorker.registerRepublishTask(republishTask)
            ctx.pendingGroupControls[controlTaskId] = ChatRepository.PendingGroupControlRecord(
                taskId = controlTaskId,
                groupId = ctx.bytesToUuidString(groupIdBytes),
                contactId = contactId,
                controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE,
                groupEpoch = groupEpoch,
                targetAck = targetAck.copyOf(),
                ackRatchetKey = slot.msgKey.copyOf(),
                seqNum = contact.counterOut,
                slotTarget = slot.target.copyOf(),
                slotEdSeed = slot.edPrivateKeySeed.copyOf(),
                payload = frame.copyOf()
            )
            ctx.onRepublishTaskUpdated?.invoke()
        }

        if (ctx.isStrictPoissonShaping()) {
            withContext(NonCancellable) {
                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
            }
            val outboundFrame = OutboundPoissonFrame(
                target = slot.target.copyOf(),
                payload = frame.copyOf(),
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                salt = null,
                sk = slot.edPrivateKeySeed.copyOf(),
                skipLocalStore = true,
                seqNum = contact.counterOut,
                contactId = contactId,
                packetClass = PacketClass.URGENT_CONTROL,
                beforeSend = if (!isSelf) {
                    { ctx.pendingGroupControls.containsKey(controlTaskId) }
                } else {
                    null
                },
                onSent = { success ->
                    if (success) {
                        ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    }
                }
            )
            if (outboundCollector != null) {
                outboundCollector.add(outboundFrame)
            } else {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(listOf(outboundFrame)))
            }
            return true
        }

        var success = false
        val isLiveDht = ctx.isLiveMainlineDht
        withContext(NonCancellable) {
            success = putGroupControlFrameWithLiveRetry(
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                localTimeoutMs = 20_000L
            )

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
            }
        }

        if (success && (ctx.isFastTestMode || isLiveDht) && !isSelf) {
            scheduleBackgroundControlRepublishes(
                controlTaskId = controlTaskId,
                target = slot.target,
                frame = frame,
                edPrivateKeySeed = slot.edPrivateKeySeed,
                intervals = listOf(2500L)
            )
        }
        return success
    }

    /**
     * Retransmits a pending Type `0x06` group invite for `groupId` to `memberContactId`, or
     * constructs and sends a fresh invite if no pending record exists.
     */
    suspend fun retransmitGroupInviteToOfflineMember(groupId: String, memberContactId: String): Boolean {
        val previousTasks = ctx.pendingGroupControls.values.filter {
            it.groupId == groupId && it.contactId == memberContactId && it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_INVITE
        }
        if (previousTasks.isNotEmpty()) {
            return retransmitPendingControlTasks(previousTasks)
        }

        val group = ctx.groupDao?.getGroupById(groupId) ?: return false
        val groupIdBytes = ctx.uuidStringToBytes(groupId)
        val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)
        val allMembers = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: emptyList()
        val membersSummary = allMembers.map { m ->
            BinaryFrameCodec.DecodedPayload.GroupMemberSummary(
                ctx.uuidStringToBytes(m.memberId),
                m.rawMemberName
            )
        }

        return sendGroupControlInvite(
            contactId = memberContactId,
            groupIdBytes = groupIdBytes,
            groupEpoch = group.groupEpoch,
            myMemberIdBytes = myMemberIdBytes,
            myChainKeyOut = group.rawMyChainKeyOut,
            currentCounter = group.myCounterOut.toLong(),
            groupName = group.rawGroupName,
            membersSummary = membersSummary
        )
    }

    /**
     * Retransmits a pending Type `0x06` group rekey frame for `groupId` to `memberContactId`, or
     * dispatches a fresh rekey control message with the current sender key.
     */
    suspend fun retransmitGroupRekeyToOfflineMember(groupId: String, memberContactId: String): Boolean {
        val previousTasks = ctx.pendingGroupControls.values.filter {
            it.groupId == groupId && it.contactId == memberContactId && it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_REKEY
        }
        if (previousTasks.isNotEmpty()) {
            return retransmitPendingControlTasks(previousTasks)
        }

        val group = ctx.groupDao?.getGroupById(groupId) ?: return false
        val groupIdBytes = ctx.uuidStringToBytes(groupId)
        val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)

        return sendGroupControlRekeyOrInvite(
            contactId = memberContactId,
            controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
            groupIdBytes = groupIdBytes,
            groupEpoch = group.groupEpoch,
            myMemberIdBytes = myMemberIdBytes,
            myChainKeyOut = group.rawMyChainKeyOut,
            currentCounter = group.myCounterOut.toLong(),
            groupName = group.rawGroupName
        )
    }

    /**
     * Retransmits any pending Type `0x06` key-bundle control frame for `groupId` addressed to
     * `memberContactId`.
     */
    suspend fun retransmitGroupKeysBundleToOfflineMember(groupId: String, memberContactId: String): Boolean {
        val previousTasks = ctx.pendingGroupControls.values.filter {
            it.groupId == groupId && it.contactId == memberContactId && it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE
        }
        if (previousTasks.isNotEmpty()) {
            return retransmitPendingControlTasks(previousTasks)
        }
        return false
    }

    /**
     * Retransmits the first pending group control record (invite, rekey, or key bundle) for
     * `groupId` and `memberContactId`.
     */
    suspend fun retransmitGroupControlToOfflineMember(groupId: String, memberContactId: String): Boolean {
        val record = ctx.pendingGroupControls.values.firstOrNull {
            it.groupId == groupId && it.contactId == memberContactId
        } ?: return false
        return when (record.controlSubType) {
            BinaryFrameCodec.GROUP_SUBTYPE_INVITE -> retransmitGroupInviteToOfflineMember(groupId, memberContactId)
            BinaryFrameCodec.GROUP_SUBTYPE_REKEY -> retransmitGroupRekeyToOfflineMember(groupId, memberContactId)
            BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE -> retransmitGroupKeysBundleToOfflineMember(groupId, memberContactId)
            else -> false
        }
    }

    /**
     * Drains deferred group controls whose 1-on-1 PQC rekey completed and republishes
     * unconfirmed pending group control frames due under `policy` at `currentTimeMs`.
     */
    suspend fun retransmitUnconfirmedGroupControls(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext 0
        var retransmittedCount = 0
        val deferredContactIds = (ctx.deferredGroupControls.keys + ctx.pendingRekeyOfferFrames.keys).toSet()
        for (contactId in deferredContactIds) {
            val hasDeferred = ctx.deferredGroupControls[contactId]?.isNotEmpty() == true
            val pendingOffer = ctx.pendingRekeyOfferDao?.getPendingOffer(contactId)
            if (pendingOffer != null) {
                ctx.pendingRekeyOfferFrames[contactId]?.let { offerFrame ->
                    try {
                        if (ctx.isStrictPoissonShaping()) {
                            if (ctx.queuedRekeyOfferContacts.add(contactId)) {
                                ctx.enqueueCodedFrame(
                                    target = offerFrame.target,
                                    frame = offerFrame.frame,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = offerFrame.edSeed,
                                    skipLocalStore = true,
                                    contactId = contactId,
                                    packetClass = PacketClass.URGENT_CONTROL,
                                    transportPacketType = TransportPacketType.HANDSHAKE,
                                    beforeSend = { ctx.pendingRekeyOfferDao.getPendingOffer(contactId) != null },
                                    onSent = { ctx.queuedRekeyOfferContacts.remove(contactId) }
                                )
                                retransmittedCount++
                            }
                        } else {
                            val ok = ctx.putCodedRecord(
                                target = offerFrame.target,
                                frame = offerFrame.frame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                seed = offerFrame.edSeed,
                                skipLocalStore = true
                            )
                            if (ok) retransmittedCount++
                        }
                    } catch (_: Exception) {
                        ctx.queuedRekeyOfferContacts.remove(contactId)
                    }
                }
                if (hasDeferred) {
                    try {
                        ctx.directMessageRepo.pollContactIncoming(contactId)
                    } catch (_: Exception) {}
                }
            } else if (hasDeferred) {
                ctx.getContactMutex(contactId).withLock {
                    drainDeferredGroupControlsInternal(contactId)
                }
                retransmittedCount++
            }
        }

        val effectivePolicy = if ((ctx.isFastTestMode || DhtLeafNode.isLocalTestbedActive()) && policy == RepublishPolicy()) {
            RepublishPolicy(
                tier1IntervalMs = 8_000L,
                tier1ThresholdMs = 40_000L,
                tier2IntervalMs = 20_000L,
                tier2ThresholdMs = 80_000L,
                tier3IntervalMs = 40_000L,
                maxTtlMs = 600_000L
            )
        } else {
            policy
        }
        val unconfirmed = ctx.pendingGroupControls.values.toList()
        if (unconfirmed.isEmpty()) return@withContext retransmittedCount

        for (record in unconfirmed) {
            if (!ctx.pendingGroupControls.containsKey(record.taskId)) continue
            val age = (currentTimeMs - record.timestamp).coerceAtLeast(0L)
            if (effectivePolicy.isExpired(age)) {
                PollingWorker.unregisterRepublishTask(record.taskId)?.zeroSensitiveMemory()
                ctx.pendingGroupControls.remove(record.taskId)?.zeroSensitiveMemory()
                continue
            }

            if (record.currentAttempts >= 40) {
                PollingWorker.unregisterRepublishTask(record.taskId)?.zeroSensitiveMemory()
                ctx.pendingGroupControls.remove(record.taskId)?.zeroSensitiveMemory()
                continue
            }

            val interval = effectivePolicy.getIntervalForAge(age)
            val timeSinceLast = if (record.lastRepublishedTimestamp == 0L) {
                Long.MAX_VALUE
            } else {
                (currentTimeMs - record.lastRepublishedTimestamp).coerceAtLeast(0L)
            }

            if (timeSinceLast >= interval) {
                val success = when (record.controlSubType) {
                    BinaryFrameCodec.GROUP_SUBTYPE_INVITE,
                    BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE -> retransmitPendingControlTasks(listOf(record))

                    else -> false
                }
                if (success) {
                    record.lastRepublishedTimestamp = currentTimeMs
                    record.currentAttempts++
                    retransmittedCount++
                }
            }
        }
        retransmittedCount
    }

    internal fun stepChainForward(
        startKey: ByteArray,
        startCounter: Int,
        targetCounter: Int
    ): ByteArray {
        var ck = startKey.copyOf()
        var completed = false
        return try {
            for (c in startCounter until targetCounter) {
                val prev = ck
                val slot = RatchetChain.deriveSlot(prev, c)
                try {
                    ck = slot.nextChainKey
                } finally {
                    prev.fill(0)
                    slot.msgKey.fill(0)
                    slot.edPrivateKeySeed.fill(0)
                }
            }
            ck.also { completed = true }
        } finally {
            if (!completed) {
                ck.fill(0)
            }
        }
    }

    private fun isSameOrOlderChainState(
        existingChainKey: ByteArray,
        existingCounter: Int,
        incomingChainKey: ByteArray,
        incomingCounter: Int
    ): Boolean {
        if (existingChainKey.all { it == 0.toByte() }) return false
        if (incomingCounter == existingCounter) {
            return existingChainKey.contentEquals(incomingChainKey)
        }
        if (incomingCounter in 0 until existingCounter && (existingCounter - incomingCounter) <= 128) {
            return stepChainForward(incomingChainKey, incomingCounter, existingCounter).contentEquals(existingChainKey)
        }
        if (existingCounter in 0 until incomingCounter && (incomingCounter - existingCounter) <= 128) {
            return stepChainForward(existingChainKey, existingCounter, incomingCounter).contentEquals(incomingChainKey)
        }
        return false
    }

    private fun confirmPendingGroupInvitesForContact(groupId: String, contactId: String) {
        var removedAny = false
        val it = ctx.pendingGroupControls.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            val rec = entry.value
            if (rec.groupId == groupId && rec.contactId == contactId && rec.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_INVITE) {
                PollingWorker.unregisterRepublishTask(rec.taskId)?.zeroSensitiveMemory()
                it.remove()
                rec.zeroSensitiveMemory()
                removedAny = true
            }
        }
        if (removedAny) {
            ctx.onRepublishTaskUpdated?.invoke()
        }
    }

    private fun invalidateRelayedMemberKey(groupId: String, memberId: String) {
        val prefix = "${groupId}_"
        for (cacheKey in ctx.relayedGroupMemberKeys.keys) {
            if (cacheKey.startsWith(prefix)) {
                ctx.relayedGroupMemberKeys.computeIfPresent(cacheKey) { _, existing -> existing - memberId }
            }
        }
    }

    /**
     * Relays known member sender keys for `groupId` via Type `0x06` key-bundle frames to direct
     * contacts that have not yet received them, respecting cooldown limits unless `force` is `true`.
     */
    suspend fun relayMissingGroupKeys(
        groupId: String,
        force: Boolean = false,
        currentLockedContactId: String? = null
    ) = withContext(Dispatchers.IO) {
        if (ctx.activeGroupCreations.contains(groupId)) return@withContext
        val group = ctx.groupDao?.getGroupById(groupId) ?: return@withContext
        val allMembers = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: return@withContext
        val activeMembers = allMembers.filter { it.isActive }
        val groupIdBytes = ctx.uuidStringToBytes(groupId)

        val directContacts = activeMembers.filter { it.contactId != null }
        if (directContacts.isEmpty()) return@withContext

        if (!force) {
            val cooldownMs = if (ctx.isFastTestMode) 1500L else 4000L
            val now = System.currentTimeMillis()
            val last = ctx.groupKeyRelayTimestamps[groupId] ?: 0L
            val count = ctx.groupKeyRelayCounts[groupId] ?: 0
            if (now - last < cooldownMs || (!ctx.isFastTestMode && count >= 8)) return@withContext
        } else {
            ctx.groupKeyRelayTimestamps[groupId] = System.currentTimeMillis()
            ctx.groupKeyRelayCounts[groupId] = 0
        }

        val membersWithKeys = activeMembers.filter { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
        var anyBundleSent = false

        for (recipient in directContacts) {
            val recipientContactId = recipient.contactId ?: continue
            if (!force) {
                val hasPendingInvite = ctx.pendingGroupControls.values.any {
                    it.groupId == groupId && it.contactId == recipientContactId && it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_INVITE
                } || ctx.deferredGroupControls[recipientContactId]?.any {
                    it is ChatRepositoryContext.DeferredGroupControlAction.Invite && it.groupId == groupId
                } == true
                if (hasPendingInvite) continue
            }

            val relayCacheKey = "${groupId}_${group.groupEpoch}_${recipientContactId}"
            val alreadyRelayed = ctx.relayedGroupMemberKeys[relayCacheKey] ?: emptySet()

            val keysToRelay = mutableListOf<BinaryFrameCodec.DecodedPayload.GroupMemberKey>()
            val newlyRelayedMemberIds = mutableSetOf<String>()
            for (sender in membersWithKeys) {
                if (sender.memberId == recipient.memberId) continue
                if (alreadyRelayed.contains(sender.memberId) && !force) continue
                if (sender.memberId == group.myMemberId && group.myCounterOut > 0) {
                    val hasPendingSelfRekey = ctx.pendingGroupControls.values.any {
                        it.groupId == groupId &&
                            it.contactId == recipientContactId &&
                            it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_REKEY &&
                            it.groupEpoch == group.groupEpoch
                    }
                    if (hasPendingSelfRekey) continue
                }

                val senderMemberIdBytes = ctx.uuidStringToBytes(sender.memberId)
                val senderCounter = if (sender.memberId == group.myMemberId) {
                    group.myCounterOut.toLong()
                } else {
                    sender.counterIn.toLong()
                }
                val senderChainKey = if (sender.memberId == group.myMemberId) {
                    group.rawMyChainKeyOut
                } else {
                    sender.rawChainKeyIn
                }
                keysToRelay.add(
                    BinaryFrameCodec.DecodedPayload.GroupMemberKey(
                        memberId = senderMemberIdBytes,
                        counter = senderCounter,
                        chainKey = senderChainKey
                    )
                )
                newlyRelayedMemberIds.add(sender.memberId)
            }

            if (keysToRelay.isNotEmpty()) {
                try {
                    val sentOk = if (recipientContactId == currentLockedContactId) {
                        sendGroupControlKeysBundleInternal(
                            contactId = recipientContactId,
                            groupIdBytes = groupIdBytes,
                            groupEpoch = group.groupEpoch,
                            myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId),
                            memberKeys = keysToRelay,
                            groupName = group.rawGroupName
                        )
                    } else {
                        sendGroupControlKeysBundle(
                            contactId = recipientContactId,
                            groupIdBytes = groupIdBytes,
                            groupEpoch = group.groupEpoch,
                            myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId),
                            memberKeys = keysToRelay,
                            groupName = group.rawGroupName
                        )
                    }
                    if (sentOk) {
                        anyBundleSent = true
                        ctx.relayedGroupMemberKeys[relayCacheKey] = alreadyRelayed + newlyRelayedMemberIds
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    ctx.logW("GroupKeySync", "Failed to relay key bundle to " + recipientContactId + ": " + e.message)
                }
            }
        }

        if (!force && anyBundleSent) {
            ctx.groupKeyRelayTimestamps[groupId] = System.currentTimeMillis()
            ctx.groupKeyRelayCounts[groupId] = (ctx.groupKeyRelayCounts[groupId] ?: 0) + 1
        }
    }

    /**
     * Processes an incoming Type `0x06` `control` frame (invite, rekey, key bundle, or leave)
     * received from `contactId`, updating group membership and sender keys or deferring
     * cross-contact actions when `deferCrossContactActions` is `true`.
     */
    suspend fun processIncomingGroupControl(
        contactId: String,
        control: BinaryFrameCodec.DecodedPayload.GroupControl,
        deferCrossContactActions: Boolean = false
    ): Unit = withContext(Dispatchers.IO) {
        val groupId = ctx.bytesToUuidString(control.groupId)
        val senderMemberId = ctx.bytesToUuidString(control.senderMemberId)
        val senderContact = ctx.contactDao.getContactById(contactId)
        val senderName = senderContact?.rawName ?: "Participant"

        when (control.controlSubType) {
            BinaryFrameCodec.GROUP_SUBTYPE_KEY_BUNDLE -> {
                var bufferedEarly = false
                val anyNewKeys = ctx.getGroupMemberStateLock(groupId).withLock {
                    val existingGroup = ctx.groupDao?.getGroupById(groupId)
                    if (existingGroup == null) {
                        ctx.logI("GroupKeySync", "Buffering early KEY_BUNDLE for unknown group=$groupId from contact=$contactId")
                        ctx.pendingEarlyGroupControls.computeIfAbsent(groupId) { CopyOnWriteArrayList() }.add(control)
                        bufferedEarly = true
                        return@withLock false
                    }
                    var changed = false
                    for (mk in control.memberKeys) {
                        val mkMemberId = ctx.bytesToUuidString(mk.memberId)
                        if (mkMemberId == existingGroup.myMemberId) continue
                        val existingMember = ctx.groupMemberDao?.getMember(groupId, mkMemberId)
                        val allMembers = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: emptyList()
                        val placeholderMember = allMembers.firstOrNull { it.memberId == mkMemberId || (it.contactId == null && it.rawChainKeyIn.all { b -> b == 0.toByte() }) }

                        if (existingMember != null) {
                            val memberEpochKey = "${groupId}_${mkMemberId}"
                            val knownEpoch = ctx.groupMemberLastRekeyEpoch[memberEpochKey] ?: 0L
                            val hasExistingKey = !existingMember.rawChainKeyIn.all { b -> b == 0.toByte() }
                            val staleEpoch = knownEpoch > 0L && control.groupEpoch < knownEpoch && hasExistingKey
                            val transition = resolveIncomingMemberChainTransition(
                                existingMember = existingMember,
                                incomingGroupEpoch = control.groupEpoch,
                                knownEpoch = knownEpoch,
                                incomingChainKey = mk.chainKey,
                                incomingCounter = mk.counter.toInt()
                            )
                            val sameOrOlder = staleEpoch || transition.sameOrOlder
                            val isNewEpochChain = transition.isNewEpochChain
                            if (!staleEpoch && control.groupEpoch > 0L) {
                                ctx.groupMemberLastRekeyEpoch[memberEpochKey] = maxOf(knownEpoch, control.groupEpoch)
                            }
                            if (!sameOrOlder) {
                                changed = true
                                val updated = existingMember.copy(
                                    chainKeyIn = EncryptedBlob(mk.chainKey, "group_members", "${groupId}_${mkMemberId}", "chainKeyIn"),
                                    counterIn = mk.counter.toInt(),
                                    receivedBitmapBase = if (isNewEpochChain) 0 else existingMember.receivedBitmapBase,
                                    receivedBitmap = if (isNewEpochChain) ByteArray(128) else existingMember.receivedBitmap,
                                    isActive = true
                                )
                                ctx.groupMemberDao.insertOrUpdate(updated)
                                invalidateRelayedMemberKey(groupId, mkMemberId)
                            } else if (!existingMember.isActive) {
                                ctx.groupMemberDao.insertOrUpdate(existingMember.copy(isActive = true))
                            }
                        } else if (placeholderMember != null) {
                            changed = true
                            if (control.groupEpoch > 0L) {
                                val memberEpochKey = "${groupId}_${mkMemberId}"
                                ctx.groupMemberLastRekeyEpoch[memberEpochKey] = maxOf(ctx.groupMemberLastRekeyEpoch[memberEpochKey] ?: 0L, control.groupEpoch)
                            }
                            if (placeholderMember.memberId != mkMemberId) {
                                ctx.groupMemberDao?.deleteMember(groupId, placeholderMember.memberId)
                            }
                            val updated = GroupMemberEntity(
                                groupId = groupId,
                                memberId = mkMemberId,
                                contactId = placeholderMember.contactId,
                                memberName = placeholderMember.rawMemberName,
                                chainKeyIn = mk.chainKey,
                                counterIn = mk.counter.toInt(),
                                joinedAt = placeholderMember.joinedAt,
                                isActive = true
                            )
                            ctx.groupMemberDao?.insertOrUpdate(updated)
                            invalidateRelayedMemberKey(groupId, mkMemberId)
                        } else {
                            changed = true
                            if (control.groupEpoch > 0L) {
                                val memberEpochKey = "${groupId}_${mkMemberId}"
                                ctx.groupMemberLastRekeyEpoch[memberEpochKey] = maxOf(ctx.groupMemberLastRekeyEpoch[memberEpochKey] ?: 0L, control.groupEpoch)
                            }
                            val newMember = GroupMemberEntity(
                                groupId = groupId,
                                memberId = mkMemberId,
                                contactId = null,
                                memberName = "Participant",
                                chainKeyIn = mk.chainKey,
                                counterIn = mk.counter.toInt(),
                                joinedAt = System.currentTimeMillis(),
                                isActive = true
                            )
                            ctx.groupMemberDao?.insertOrUpdate(newMember)
                            invalidateRelayedMemberKey(groupId, mkMemberId)
                        }
                        ctx.logI("GroupKeySync", "GroupKeySync: Ingested sender key for member=$mkMemberId in group=$groupId")
                    }

                    val allActiveMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive } ?: emptyList()
                    val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
                    if (allKeysReady) {
                        ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
                    }
                    changed
                }
                if (bufferedEarly) return@withContext
                confirmPendingGroupInvitesForContact(groupId, contactId)

                if (anyNewKeys) {
                    if (deferCrossContactActions) {
                        ctx.pendingPostUnlockGroupKeyRelays
                            .computeIfAbsent(contactId) { ConcurrentHashMap.newKeySet() }
                            .add(groupId)
                    } else {
                        relayMissingGroupKeys(groupId, force = false, currentLockedContactId = contactId)
                    }
                }
            }

            BinaryFrameCodec.GROUP_SUBTYPE_INVITE -> {
                var rekeyResponseKeys: Pair<ByteArray, ByteArray>? = null
                val earlyControls = ctx.getGroupMemberStateLock(groupId).withLock {
                    val existingGroup = ctx.groupDao?.getGroupById(groupId)
                    val groupSeed = control.senderGroupChainKey
                    if (existingGroup == null) {
                        val assignedMemberId = control.members
                            .firstOrNull { !it.memberId.contentEquals(control.senderMemberId) }
                            ?.memberId
                        val myMemberId = assignedMemberId?.let(ctx::bytesToUuidString)
                            ?: UUID.randomUUID().toString()
                        val myMemberIdBytes = ctx.uuidStringToBytes(myMemberId)
                        val myChainKeyOut = RatchetChain.deriveGroupMemberSenderKey(groupSeed, control.groupId, myMemberIdBytes)
                        val newGroup = GroupEntity(
                            groupId = groupId,
                            groupName = control.groupName,
                            myMemberId = myMemberId,
                            myChainKeyOut = myChainKeyOut,
                            myCounterOut = 0,
                            groupEpoch = control.groupEpoch,
                            createdAt = System.currentTimeMillis(),
                            lastActive = System.currentTimeMillis(),
                            isActive = true
                        )
                        ctx.groupDao?.insertOrUpdate(newGroup)

                        val senderMember = GroupMemberEntity(
                            groupId = groupId,
                            memberId = senderMemberId,
                            contactId = contactId,
                            memberName = senderName,
                            chainKeyIn = control.senderGroupChainKey,
                            counterIn = control.currentCounter.toInt(),
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                        ctx.groupMemberDao?.insertOrUpdate(senderMember)
                        ctx.groupMemberLastRekeyEpoch["${groupId}_${senderMemberId}"] = control.groupEpoch

                        val myMember = GroupMemberEntity(
                            groupId = groupId,
                            memberId = myMemberId,
                            contactId = null,
                            memberName = "Me",
                            chainKeyIn = myChainKeyOut,
                            counterIn = 0,
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                        ctx.groupMemberDao?.insertOrUpdate(myMember)

                        for (m in control.members) {
                            val mId = ctx.bytesToUuidString(m.memberId)
                            if (mId != senderMemberId && mId != myMemberId) {
                                val mSenderKey = RatchetChain.deriveGroupMemberSenderKey(groupSeed, control.groupId, m.memberId)
                                val existing = ctx.groupMemberDao?.getMember(groupId, mId)
                                if (existing == null) {
                                    ctx.groupMemberDao?.insertOrUpdate(
                                        GroupMemberEntity(
                                            groupId = groupId,
                                            memberId = mId,
                                            contactId = null,
                                            memberName = m.memberName,
                                            chainKeyIn = mSenderKey,
                                            counterIn = 0,
                                            joinedAt = System.currentTimeMillis(),
                                            isActive = true
                                        )
                                    )
                                    if (control.groupEpoch > 0L) {
                                        ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] = control.groupEpoch
                                    }
                                } else if (existing.rawChainKeyIn.all { b -> b == 0.toByte() }) {
                                    ctx.groupMemberDao.insertOrUpdate(
                                        existing.copy(
                                            chainKeyIn = EncryptedBlob(mSenderKey, "group_members", "${groupId}_${mId}", "chainKeyIn")
                                        )
                                    )
                                    if (control.groupEpoch > 0L) {
                                        ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] = maxOf(ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] ?: 0L, control.groupEpoch)
                                    }
                                }
                            }
                        }

                        val allActiveMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive } ?: emptyList()
                        val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
                        if (allKeysReady) {
                            ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
                        }

                        rekeyResponseKeys = Pair(myMemberIdBytes, myChainKeyOut)
                    } else {
                        val existingSender = ctx.groupMemberDao?.getMember(groupId, senderMemberId)
                        val memberEpochKey = "${groupId}_${senderMemberId}"
                        val knownEpoch = ctx.groupMemberLastRekeyEpoch[memberEpochKey] ?: 0L
                        val staleEpoch = existingSender != null &&
                            !existingSender.rawChainKeyIn.all { b -> b == 0.toByte() } &&
                            control.groupEpoch < knownEpoch
                        val sameOrOlderSender = existingSender != null && (
                            staleEpoch || isSameOrOlderChainState(
                                existingChainKey = existingSender.rawChainKeyIn,
                                existingCounter = existingSender.counterIn,
                                incomingChainKey = control.senderGroupChainKey,
                                incomingCounter = control.currentCounter.toInt()
                            )
                        )
                        if (!staleEpoch) {
                            ctx.groupMemberLastRekeyEpoch[memberEpochKey] = maxOf(knownEpoch, control.groupEpoch)
                        }
                        if (existingSender == null || !sameOrOlderSender || !existingSender.isActive || existingSender.contactId == null) {
                            val member = GroupMemberEntity(
                                groupId = groupId,
                                memberId = senderMemberId,
                                contactId = existingSender?.contactId ?: contactId,
                                memberName = senderName,
                                chainKeyIn = if (!sameOrOlderSender) control.senderGroupChainKey else existingSender.rawChainKeyIn,
                                counterIn = if (!sameOrOlderSender) control.currentCounter.toInt() else existingSender.counterIn,
                                receivedBitmapBase = existingSender?.receivedBitmapBase ?: 0,
                                receivedBitmap = existingSender?.receivedBitmap ?: ByteArray(128),
                                joinedAt = existingSender?.joinedAt ?: System.currentTimeMillis(),
                                isActive = true
                            )
                            ctx.groupMemberDao?.insertOrUpdate(member)
                        }

                        for (m in control.members) {
                            val mId = ctx.bytesToUuidString(m.memberId)
                            if (mId != senderMemberId && mId != existingGroup.myMemberId) {
                                val mSenderKey = RatchetChain.deriveGroupMemberSenderKey(groupSeed, control.groupId, m.memberId)
                                val existing = ctx.groupMemberDao?.getMember(groupId, mId)
                                if (existing == null) {
                                    ctx.groupMemberDao?.insertOrUpdate(
                                        GroupMemberEntity(
                                            groupId = groupId,
                                            memberId = mId,
                                            contactId = null,
                                            memberName = m.memberName,
                                            chainKeyIn = mSenderKey,
                                            counterIn = 0,
                                            joinedAt = System.currentTimeMillis(),
                                            isActive = true
                                        )
                                    )
                                    if (control.groupEpoch > 0L) {
                                        ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] = control.groupEpoch
                                    }
                                } else if (existing.rawChainKeyIn.all { b -> b == 0.toByte() }) {
                                    ctx.groupMemberDao.insertOrUpdate(
                                        existing.copy(
                                            chainKeyIn = EncryptedBlob(mSenderKey, "group_members", "${groupId}_${mId}", "chainKeyIn")
                                        )
                                    )
                                    if (control.groupEpoch > 0L) {
                                        ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] = maxOf(ctx.groupMemberLastRekeyEpoch["${groupId}_${mId}"] ?: 0L, control.groupEpoch)
                                    }
                                }
                            }
                        }

                        val allActiveMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive } ?: emptyList()
                        val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
                        if (allKeysReady) {
                            ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
                        }
                    }

                    ctx.pendingEarlyGroupControls.remove(groupId)
                }

                if (!earlyControls.isNullOrEmpty()) {
                    ctx.logI("GroupKeySync", "Replaying ${earlyControls.size} early group controls for newly created group=$groupId")
                    for ((idx, early) in earlyControls.withIndex()) {
                        try {
                            processIncomingGroupControl(
                                contactId = contactId,
                                control = early,
                                deferCrossContactActions = deferCrossContactActions
                            )
                        } catch (e: CancellationException) {
                            val remaining = earlyControls.subList(idx, earlyControls.size)
                            ctx.pendingEarlyGroupControls
                                .computeIfAbsent(groupId) { CopyOnWriteArrayList() }
                                .addAll(0, remaining)
                            throw e
                        } catch (e: Exception) {
                            ctx.logW("GroupKeySync", "Failed to replay early group control: ${e.message}")
                        }
                    }
                }

                rekeyResponseKeys?.let { (myMemberIdBytes, myChainKeyOut) ->
                    val rekeySent = sendGroupControlRekeyOrInviteInternal(
                        contactId = contactId,
                        controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                        groupIdBytes = control.groupId,
                        groupEpoch = control.groupEpoch,
                        myMemberIdBytes = myMemberIdBytes,
                        myChainKeyOut = myChainKeyOut,
                        currentCounter = 0L,
                        groupName = control.groupName
                    )
                    if (rekeySent) {
                        ctx.broadcastedGroupSenderKeyEpochs["${groupId}_${contactId}"] = control.groupEpoch
                    }
                }
            }

            BinaryFrameCodec.GROUP_SUBTYPE_REKEY -> {
                val processedRekey = ctx.getGroupMemberStateLock(groupId).withLock {
                    val existingGroup = ctx.groupDao?.getGroupById(groupId)
                    if (existingGroup == null) {
                        ctx.logI("GroupKeySync", "Buffering early REKEY for unknown group=$groupId from contact=$contactId")
                        ctx.pendingEarlyGroupControls.computeIfAbsent(groupId) { CopyOnWriteArrayList() }.add(control)
                        return@withLock false
                    }
                    val existingMember = ctx.groupMemberDao?.getMember(groupId, senderMemberId)
                    val allMembers = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: emptyList()
                    val placeholderMember = allMembers.firstOrNull { it.contactId == contactId && it.memberId != senderMemberId && it.rawChainKeyIn.all { b -> b == 0.toByte() } }

                    if (existingMember != null) {
                        val memberEpochKey = "${groupId}_${senderMemberId}"
                        val knownEpoch = ctx.groupMemberLastRekeyEpoch[memberEpochKey] ?: 0L
                        val hasExistingKey = !existingMember.rawChainKeyIn.all { b -> b == 0.toByte() }
                        val staleEpoch = hasExistingKey && control.groupEpoch < knownEpoch
                        val transition = resolveIncomingMemberChainTransition(
                            existingMember = existingMember,
                            incomingGroupEpoch = control.groupEpoch,
                            knownEpoch = knownEpoch,
                            incomingChainKey = control.senderGroupChainKey,
                            incomingCounter = control.currentCounter.toInt()
                        )
                        val sameOrOlder = transition.sameOrOlder
                        val isNewEpochChain = transition.isNewEpochChain
                        if (!staleEpoch) {
                            ctx.groupMemberLastRekeyEpoch[memberEpochKey] = maxOf(knownEpoch, control.groupEpoch)
                        }
                        if (!sameOrOlder || !existingMember.isActive || existingMember.contactId == null) {
                            val updated = existingMember.copy(
                                contactId = existingMember.contactId ?: contactId,
                                chainKeyIn = if (!sameOrOlder) {
                                    EncryptedBlob(control.senderGroupChainKey, "group_members", "${groupId}_${senderMemberId}", "chainKeyIn")
                                } else {
                                    existingMember.chainKeyIn
                                },
                                counterIn = if (!sameOrOlder) control.currentCounter.toInt() else existingMember.counterIn,
                                receivedBitmapBase = if (isNewEpochChain) 0 else existingMember.receivedBitmapBase,
                                receivedBitmap = if (isNewEpochChain) ByteArray(128) else existingMember.receivedBitmap,
                                isActive = true
                            )
                            ctx.groupMemberDao.insertOrUpdate(updated)
                            if (!sameOrOlder) {
                                invalidateRelayedMemberKey(groupId, senderMemberId)
                            }
                        }
                    } else if (placeholderMember != null) {
                        ctx.groupMemberLastRekeyEpoch["${groupId}_${senderMemberId}"] = control.groupEpoch
                        ctx.groupMemberDao?.deleteMember(groupId, placeholderMember.memberId)
                        val updated = GroupMemberEntity(
                            groupId = groupId,
                            memberId = senderMemberId,
                            contactId = placeholderMember.contactId ?: contactId,
                            memberName = placeholderMember.rawMemberName,
                            chainKeyIn = control.senderGroupChainKey,
                            counterIn = control.currentCounter.toInt(),
                            joinedAt = placeholderMember.joinedAt,
                            isActive = true
                        )
                        ctx.groupMemberDao?.insertOrUpdate(updated)
                        invalidateRelayedMemberKey(groupId, senderMemberId)
                    } else {
                        ctx.groupMemberLastRekeyEpoch["${groupId}_${senderMemberId}"] = control.groupEpoch
                        val newMember = GroupMemberEntity(
                            groupId = groupId,
                            memberId = senderMemberId,
                            contactId = contactId,
                            memberName = senderName,
                            chainKeyIn = control.senderGroupChainKey,
                            counterIn = control.currentCounter.toInt(),
                            joinedAt = System.currentTimeMillis(),
                            isActive = true
                        )
                        ctx.groupMemberDao?.insertOrUpdate(newMember)
                        invalidateRelayedMemberKey(groupId, senderMemberId)
                    }

                    ctx.logI("GroupKeySync", "GroupKeySync: Ingested sender key for member=$senderMemberId in group=$groupId")
                    val allActiveMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive } ?: emptyList()
                    val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
                    if (allKeysReady) {
                        ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
                    }
                    true
                }
                if (!processedRekey) return@withContext
                confirmPendingGroupInvitesForContact(groupId, contactId)
                if (deferCrossContactActions) {
                    ctx.pendingPostUnlockGroupKeyRelays
                        .computeIfAbsent(contactId) { ConcurrentHashMap.newKeySet() }
                        .add(groupId)
                } else {
                    relayMissingGroupKeys(groupId, force = false, currentLockedContactId = contactId)
                }
            }

            BinaryFrameCodec.GROUP_SUBTYPE_LEAVE -> {
                ctx.getGroupMemberStateLock(groupId).withLock {
                    ctx.groupMemberDao?.markMemberInactive(groupId, senderMemberId)
                }
                if (deferCrossContactActions) {
                    ctx.pendingPostUnlockGroupLeaveRotations
                        .computeIfAbsent(contactId) { ConcurrentHashMap.newKeySet() }
                        .add(groupId)
                } else {
                    ctx.getGroupMutex(groupId).withLock {
                        val existingGroup = ctx.groupDao?.getGroupById(groupId)
                        if (existingGroup != null && existingGroup.isActive) {
                            rotateGroupSenderKeyInternal(existingGroup)
                        }
                    }
                }
            }
        }
    }

    /**
     * Executes group-wide rotations and key relays queued while holding [contactId]'s mutex,
     * after the contact mutex has been released to prevent AB-BA contact mutex deadlocks.
     */
    internal suspend fun drainPostUnlockGroupActions(contactId: String) = withContext(Dispatchers.IO) {
        val leaveGroups = ctx.pendingPostUnlockGroupLeaveRotations.remove(contactId)?.toList().orEmpty()
        for (groupId in leaveGroups) {
            try {
                val pendingRekey = ctx.getGroupMutex(groupId).withLock {
                    val existingGroup = ctx.groupDao?.getGroupById(groupId)
                    if (existingGroup != null && existingGroup.isActive) {
                        rotateGroupSenderKeyStateLocked(existingGroup)
                    } else {
                        null
                    }
                }
                if (pendingRekey != null) {
                    broadcastGroupRekeyControls(pendingRekey)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ctx.logW("GroupKeySync", "Failed post-unlock leave key rotation for group=$groupId: ${e.message}")
            }
        }

        val relayGroups = ctx.pendingPostUnlockGroupKeyRelays.remove(contactId)?.toList().orEmpty()
        for (groupId in relayGroups) {
            try {
                relayMissingGroupKeys(groupId, force = false)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ctx.logW("GroupKeySync", "Failed post-unlock key relay for group=$groupId: ${e.message}")
            }
        }
    }

    private suspend fun reserveGroupOutbox(
        group: GroupEntity,
        counterUsed: Int,
        nextCounter: Int,
        nextChainKey: ByteArray,
        frames: List<ChatRepository.CachedGroupOutboundFrame>,
        outboxTag: String,
        expiresAtTimestamp: Long? = null,
        coding: AttachmentCoding = ctx.currentRecordCoding(),
        localWrite: suspend () -> Long?
    ): Long? {
        val database = ctx.database
        suspend fun store(): Long? {
            val id = localWrite()
            val now = System.currentTimeMillis()
            if (database != null) {
                val deadline = minOf(expiresAtTimestamp ?: Long.MAX_VALUE, now + GROUP_DELIVERY_WINDOW_MS)
                database.dhtOutboxDao().insertAll(frames.flatMapIndexed { part, frame ->
                    ctx.buildCodedOutboxRecords(
                        baseId = "group-data/${group.groupId}/${group.groupEpoch}/$counterUsed/$part$outboxTag",
                        messageId = id,
                        target = frame.target,
                        frame = frame.frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = frame.signingKey,
                        packetClass = PacketClass.GROUP_MESSAGE.name,
                        nextAttemptAt = now,
                        deadline = deadline,
                        remainingAttempts = GROUP_DELIVERY_MAX_ATTEMPTS,
                        coding = coding,
                        recipientId = frame.recipientMemberId
                    )
                })
                if (id != null && id > 0L) {
                    val recipientRows = frames.mapNotNull { it.recipientMemberId }
                        .distinct()
                        .map { recipientMemberId ->
                            GroupRecipientDeliveryEntity(
                                messageId = id,
                                groupId = group.groupId,
                                recipientMemberId = recipientMemberId
                            )
                        }
                    if (recipientRows.isNotEmpty()) {
                        database.groupRecipientDeliveryDao().insertAll(recipientRows)
                    }
                }
            }
            checkNotNull(ctx.groupDao).updateOutgoingState(group.groupId, nextCounter, nextChainKey, now)
            return id
        }
        return if (database == null) store() else database.withTransaction { store() }
    }

    private suspend fun reserveGroupMessage(
        group: GroupEntity,
        message: MessageEntity,
        nextCounter: Int,
        nextChainKey: ByteArray,
        frames: List<ChatRepository.CachedGroupOutboundFrame>,
        outboxTag: String = "",
        coding: AttachmentCoding = ctx.currentRecordCoding()
    ): Long = checkNotNull(
        reserveGroupOutbox(
            group = group,
            counterUsed = message.seqNum,
            nextCounter = nextCounter,
            nextChainKey = nextChainKey,
            frames = frames,
            outboxTag = outboxTag,
            expiresAtTimestamp = message.rawExpiresAtTimestamp,
            coding = coding,
            localWrite = { ctx.messageDao.insertMessage(message) }
        )
    )

    private fun RatchetChain.SlotParameters.clearGroupSlot() {
        msgKey.fill(0)
        edPrivateKeySeed.fill(0)
        nextChainKey.fill(0)
    }

    private data class PreparedGroupSingleCounterDispatch(
        val groupId: String,
        val msgId: Long?,
        val durable: Boolean,
        val strictlyQueuedPoisson: Boolean,
        val cachedFrames: List<ChatRepository.CachedGroupOutboundFrame>
    )

    private fun cacheRecentGroupOutboundFrames(
        groupId: String,
        frames: List<ChatRepository.CachedGroupOutboundFrame>
    ) {
        val cachedList = ctx.recentGroupOutboundFrames.getOrPut(groupId) {
            Collections.synchronizedList(mutableListOf())
        }
        synchronized(cachedList) {
            cachedList.addAll(frames)
            while (cachedList.size > 30) {
                cachedList.removeAt(0)
            }
        }
    }

    private suspend fun dispatchNonDurableGroupFrames(
        cachedFrames: List<ChatRepository.CachedGroupOutboundFrame>,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Int = withContext(NonCancellable) {
        if (ctx.isFastTestMode) {
            val results = coroutineScope {
                cachedFrames.mapIndexed { idx, cached ->
                    async {
                        if (idx > 0) delay(idx * 40L)
                        val success = ctx.pollingCoordinator.putGroupFrameWithRetries(
                            target = cached.target,
                            frame = cached.frame,
                            signingKey = cached.signingKey,
                            packetType = packetType,
                            coding = cached.coding
                        )
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(cached.target)
                        }
                        success
                    }
                }.awaitAll()
            }
            results.count { it }
        } else {
            var succeededCount = 0
            for ((idx, cached) in cachedFrames.withIndex()) {
                if (idx > 0) {
                    val jitterMs = 40L + (CryptoUtils.secureRandomBytes(1)[0].toInt() and 0x7F)
                    delay(jitterMs)
                }
                val success = ctx.pollingCoordinator.putGroupFrameWithRetries(
                    target = cached.target,
                    frame = cached.frame,
                    signingKey = cached.signingKey,
                    packetType = packetType,
                    coding = cached.coding
                )
                if (success) {
                    ctx.decoyTargetPool.registerPopulatedTarget(cached.target)
                    succeededCount++
                }
            }
            succeededCount
        }
    }

    private suspend fun prepareAndQueueGroupSingleCounterPayloadLocked(
        group: GroupEntity,
        plaintext: ByteArray,
        timestampMs: Long,
        outboxTag: String,
        expiresAtTimestamp: Long? = null,
        shuffleRecipients: Boolean = false,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        localWrite: suspend () -> Long?
    ): PreparedGroupSingleCounterDispatch {
        val durable = ctx.database != null
        val strictPoisson = ctx.isStrictPoissonShaping()
        val coding = ctx.currentRecordCoding()
        val groupId = group.groupId
        val baseSlot = RatchetChain.deriveSlot(group.rawMyChainKeyOut, group.myCounterOut)
        val groupIdBytes = ctx.uuidStringToBytes(groupId)
        val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)

        val activeMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter {
            it.memberId != group.myMemberId && it.isActive && !isGroupMemberRevoked(it)
        } ?: emptyList()

        val orderedMembers = if (shuffleRecipients && activeMembers.size > 1) {
            activeMembers.shuffled(CryptoUtils.secureRandom)
        } else {
            activeMembers
        }

        val targetEntries = if (orderedMembers.isNotEmpty()) {
            orderedMembers.map { member ->
                val recipientMemberIdBytes = ctx.uuidStringToBytes(member.memberId)
                member.memberId to RatchetChain.deriveGroupRecipientSlot(
                    chainKey = group.rawMyChainKeyOut,
                    counter = group.myCounterOut,
                    groupId = groupIdBytes,
                    senderMemberId = myMemberIdBytes,
                    recipientMemberId = recipientMemberIdBytes
                )
            }
        } else {
            listOf(null to baseSlot)
        }

        val cachedFrames = mutableListOf<ChatRepository.CachedGroupOutboundFrame>()
        val msgId = try {
            for ((recipientMemberId, slot) in targetEntries) {
                val frame = BinaryFrameCodec.packGroupAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    groupId = groupIdBytes,
                    senderMemberId = myMemberIdBytes
                )
                cachedFrames.add(
                    ChatRepository.CachedGroupOutboundFrame(
                        target = slot.target,
                        frame = frame,
                        signingKey = slot.edPrivateKeySeed.copyOf(),
                        timestamp = timestampMs,
                        recipientMemberId = recipientMemberId,
                        coding = coding
                    )
                )
            }
            reserveGroupOutbox(
                group = group,
                counterUsed = group.myCounterOut,
                nextCounter = group.myCounterOut + 1,
                nextChainKey = baseSlot.nextChainKey,
                frames = cachedFrames,
                outboxTag = outboxTag,
                expiresAtTimestamp = expiresAtTimestamp,
                coding = coding,
                localWrite = localWrite
            )
        } finally {
            plaintext.fill(0)
            targetEntries.forEach { it.second.clearGroupSlot() }
            baseSlot.clearGroupSlot()
            if (durable) {
                cachedFrames.forEach { it.signingKey.fill(0) }
            }
        }

        if (durable) {
            return PreparedGroupSingleCounterDispatch(
                groupId = groupId,
                msgId = msgId,
                durable = true,
                strictlyQueuedPoisson = false,
                cachedFrames = emptyList()
            )
        }

        cacheRecentGroupOutboundFrames(groupId, cachedFrames)
        if (strictPoisson) {
            val framesRemaining = AtomicInteger(cachedFrames.size)
            val succeededFrames = AtomicInteger(0)
            val outboundFrames = cachedFrames.map { cached ->
                OutboundPoissonFrame(
                    target = cached.target,
                    payload = cached.frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = cached.signingKey.copyOf(),
                    skipLocalStore = true,
                    seqNum = group.myCounterOut,
                    messageId = msgId,
                    contactId = groupId,
                    timestamp = cached.timestamp,
                    packetClass = PacketClass.GROUP_MESSAGE,
                    transportPacketType = packetType,
                    onSent = if (msgId != null && msgId >= 0L) {
                        { success ->
                            if (success) {
                                succeededFrames.incrementAndGet()
                                ctx.decoyTargetPool.registerPopulatedTarget(cached.target)
                            }
                            if (framesRemaining.decrementAndGet() == 0) {
                                val done = succeededFrames.get()
                                when {
                                    done == cachedFrames.size && done > 0 -> ctx.messageDao.updateStatus(msgId, "SENT_DHT")
                                    done in 1 until cachedFrames.size -> ctx.messageDao.updateStatus(msgId, "PARTIALLY_PUBLISHED")
                                }
                            }
                        }
                    } else null
                )
            }
            ctx.outboundPoissonQueue.enqueueInterleaved(
                ctx.expandCodedFramesForPoisson(outboundFrames, coding = coding),
                dummyFactory = { OutboundPoissonQueue.createDummyFrame() }
            )
            return PreparedGroupSingleCounterDispatch(
                groupId = groupId,
                msgId = msgId,
                durable = false,
                strictlyQueuedPoisson = true,
                cachedFrames = emptyList()
            )
        }

        return PreparedGroupSingleCounterDispatch(
            groupId = groupId,
            msgId = msgId,
            durable = false,
            strictlyQueuedPoisson = false,
            cachedFrames = cachedFrames
        )
    }

    private suspend fun completeGroupSingleCounterDispatch(
        pendingRekey: PendingGroupRekeyBroadcast?,
        dispatch: PreparedGroupSingleCounterDispatch,
        updateMessageStatusOnSuccess: Boolean = false,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Boolean {
        pendingRekey?.let { rekey ->
            withContext(NonCancellable) {
                broadcastGroupRekeyControls(rekey)
            }
        }
        if (dispatch.durable) {
            ctx.outboxPublisher.pushDue()
            return true
        }
        if (dispatch.strictlyQueuedPoisson) {
            return true
        }
        val succeededCount = dispatchNonDurableGroupFrames(dispatch.cachedFrames, packetType)
        if (updateMessageStatusOnSuccess) {
            dispatch.msgId?.let { id ->
                if (id >= 0L) {
                    when {
                        succeededCount == dispatch.cachedFrames.size && succeededCount > 0 ->
                            ctx.messageDao.updateStatus(id, "SENT_DHT")

                        succeededCount in 1 until dispatch.cachedFrames.size ->
                            ctx.messageDao.updateStatus(id, "PARTIALLY_PUBLISHED")
                    }
                }
            }
        }
        return succeededCount > 0
    }

    /**
     * Simplifies and encodes `sketch` into the wire-text budget and broadcasts it to `groupId`
     * via `sendGroupMessage`, returning `false` if `sketch` has no strokes.
     */
    suspend fun sendGroupVectorSketch(
        groupId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean {
        if (sketch.strokes.isEmpty()) return false
        val encoded = org.pqchat.dht.media.VectorSketchCodec.simplifyAndEncodeToBudget(sketch)
        return sendGroupMessage(
            groupId = groupId,
            text = encoded.wireText,
            ephemeralTtlSeconds = ephemeralTtlSeconds,
            replyToSeqEpoch = replyToSeqEpoch,
            replyToSeqNum = replyToSeqNum
        )
    }

    /**
     * Encrypts and fans out a group text message to all active non-revoked members of `groupId`,
     * rotating the sender key every 50 messages and persisting outbox records when durable storage
     * is available.
     */
    suspend fun sendGroupMessage(
        groupId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = withContext(Dispatchers.IO) {
        val durable = ctx.database != null
        var immediateReturn: Boolean? = null
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatchPair: Pair<Long, List<ChatRepository.CachedGroupOutboundFrame>>? = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId)
            if (group == null || !group.isActive) {
                immediateReturn = false
                return@withLock null
            }

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val coding = ctx.currentRecordCoding()

            val baseSlot = RatchetChain.deriveSlot(currentGroup.rawMyChainKeyOut, currentGroup.myCounterOut)
            val groupIdBytes = ctx.uuidStringToBytes(groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(currentGroup.myMemberId)
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null

            val plaintext = BinaryFrameCodec.encodeTextMessage(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = System.currentTimeMillis(),
                text = text,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                obfuscateTimestamp = true,
                replyToSeqEpoch = replyToSeqEpoch,
                replyToSeqNum = replyToSeqNum
            )

            val activeMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter {
                it.memberId != currentGroup.myMemberId && it.isActive && !isGroupMemberRevoked(it)
            } ?: emptyList()

            val shuffledMembers = if (activeMembers.size > 1) {
                activeMembers.shuffled(CryptoUtils.secureRandom)
            } else {
                activeMembers
            }

            val targetEntries = if (shuffledMembers.isNotEmpty()) {
                shuffledMembers.map { member ->
                    val recipientMemberIdBytes = ctx.uuidStringToBytes(member.memberId)
                    member.memberId to RatchetChain.deriveGroupRecipientSlot(
                        chainKey = currentGroup.rawMyChainKeyOut,
                        counter = currentGroup.myCounterOut,
                        groupId = groupIdBytes,
                        senderMemberId = myMemberIdBytes,
                        recipientMemberId = recipientMemberIdBytes
                    )
                }
            } else {
                listOf(null to baseSlot)
            }

            val message = MessageEntity(
                contactId = groupId,
                isOutgoing = true,
                seqEpoch = currentGroup.myCounterOut / 65536,
                seqNum = currentGroup.myCounterOut,
                ackNum = 0,
                timestamp = System.currentTimeMillis(),
                textContent = text,
                status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                senderMemberId = currentGroup.myMemberId,
                senderName = "You",
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                expiresAtTimestamp = expiresAt,
                replyToSeqEpoch = replyToSeqEpoch,
                replyToSeqNum = replyToSeqNum
            )

            val isVector = VectorSketchCodec.isVectorSketchWireText(text)
            val groupPacketType = if (isVector) TransportPacketType.VECTOR_GRAPHIC else TransportPacketType.SMALL_TEXT
            val cachedFrames = mutableListOf<ChatRepository.CachedGroupOutboundFrame>()
            val msgId = try {
                for ((recipientMemberId, slot) in targetEntries) {
                    val frame = BinaryFrameCodec.packGroupAeadFrame(
                        key = slot.msgKey,
                        plaintext = plaintext,
                        target = slot.target,
                        groupId = groupIdBytes,
                        senderMemberId = myMemberIdBytes
                    )
                    MessageDebugLogger.logOutgoingTextMessage(
                        contactId = groupId,
                        textLength = text.toByteArray(Charsets.UTF_8).size,
                        slot = slot,
                        seqNum = currentGroup.myCounterOut,
                        ackNum = 0,
                        frame = frame
                    )
                    cachedFrames.add(
                        ChatRepository.CachedGroupOutboundFrame(
                            target = slot.target,
                            frame = frame,
                            signingKey = slot.edPrivateKeySeed.copyOf(),
                            timestamp = System.currentTimeMillis(),
                            recipientMemberId = recipientMemberId,
                            coding = coding
                        )
                    )
                }
                reserveGroupMessage(
                    group = currentGroup,
                    message = message,
                    nextCounter = currentGroup.myCounterOut + 1,
                    nextChainKey = baseSlot.nextChainKey,
                    frames = cachedFrames,
                    outboxTag = if (isVector) "/vector" else "",
                    coding = coding
                )
            } finally {
                plaintext.fill(0)
                if (durable) {
                    cachedFrames.forEach { it.signingKey.fill(0) }
                    targetEntries.forEach { it.second.clearGroupSlot() }
                    baseSlot.clearGroupSlot()
                }
            }
            if (durable) {
                immediateReturn = true
                return@withLock null
            }
            val cachedList = ctx.recentGroupOutboundFrames.getOrPut(groupId) { Collections.synchronizedList(mutableListOf()) }
            synchronized(cachedList) {
                cachedList.addAll(cachedFrames)
                while (cachedList.size > 30) {
                    cachedList.removeAt(0)
                }
            }

            val framesRemaining = AtomicInteger(targetEntries.size)
            val succeededFrames = AtomicInteger(0)

            if (ctx.isStrictPoissonShaping()) {
                val outboundFrames = targetEntries.mapIndexed { idx, (_, slot) ->
                    val frame = cachedFrames[idx].frame
                    OutboundPoissonFrame(
                        target = slot.target,
                        payload = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        sk = slot.edPrivateKeySeed.copyOf(),
                        skipLocalStore = true,
                        seqNum = currentGroup.myCounterOut,
                        messageId = msgId,
                        contactId = groupId,
                        packetClass = PacketClass.GROUP_MESSAGE,
                        transportPacketType = groupPacketType,
                        onSent = { success ->
                            if (success) {
                                succeededFrames.incrementAndGet()
                                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            }
                            if (framesRemaining.decrementAndGet() == 0) {
                                val done = succeededFrames.get()
                                when {
                                    done == cachedFrames.size && done > 0 -> ctx.messageDao.updateStatus(msgId, "SENT_DHT")
                                    done in 1 until cachedFrames.size -> ctx.messageDao.updateStatus(msgId, "PARTIALLY_PUBLISHED")
                                }
                            }
                        }
                    )
                }
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(outboundFrames, coding = coding))
                immediateReturn = true
                return@withLock null
            }

            Pair(msgId, cachedFrames)
        }

        pendingRekey?.let { rekey ->
            withContext(NonCancellable) {
                broadcastGroupRekeyControls(rekey)
            }
        }

        if (durable && immediateReturn == true) ctx.outboxPublisher.pushDue()

        val (msgId, cachedFrames) = dispatchPair ?: return@withContext (immediateReturn ?: false)

        val fanOutStartMs = System.currentTimeMillis()
        var firstCompletionMs = 0L
        var lastCompletionMs = 0L
        var succeededCount = 0
        withContext(NonCancellable) {
            if (ctx.isFastTestMode) {
                val results = coroutineScope {
                    cachedFrames.mapIndexed { idx, cached ->
                        async {
                            if (idx > 0) delay(idx * 40L)
                            val putStart = System.currentTimeMillis()
                            val success = ctx.pollingCoordinator.putGroupFrameWithRetries(
                                target = cached.target,
                                frame = cached.frame,
                                signingKey = cached.signingKey,
                                packetType = if (VectorSketchCodec.isVectorSketchWireText(text)) {
                                    TransportPacketType.VECTOR_GRAPHIC
                                } else {
                                    TransportPacketType.SMALL_TEXT
                                },
                                coding = cached.coding
                            )
                            val putRtt = System.currentTimeMillis() - putStart
                            ctx.researchTelemetry?.recordPacketEvent(
                                role = PacketRole.GROUP_FAN_OUT,
                                target = cached.target,
                                payloadBytes = cached.frame.size,
                                rttMs = putRtt,
                                nodesQueried = ctx.dhtLeafNode.lastNodesQueried,
                                nodesResponded = ctx.dhtLeafNode.lastNodesResponded,
                                lookupHops = ctx.dhtLeafNode.lastLookupHops,
                                success = success
                            )
                            if (success) {
                                ctx.decoyTargetPool.registerPopulatedTarget(cached.target)
                            }
                            success
                        }
                    }.awaitAll()
                }
                succeededCount = results.count { it }
                lastCompletionMs = System.currentTimeMillis()
                firstCompletionMs = fanOutStartMs
            } else {
                for ((idx, cached) in cachedFrames.withIndex()) {
                    if (idx > 0) {
                        val jitterMs = 40L + (CryptoUtils.secureRandomBytes(1)[0].toInt() and 0x7F)
                        delay(jitterMs)
                    }
                    val putStart = System.currentTimeMillis()
                    val success = ctx.pollingCoordinator.putGroupFrameWithRetries(
                        target = cached.target,
                        frame = cached.frame,
                        signingKey = cached.signingKey,
                        packetType = if (VectorSketchCodec.isVectorSketchWireText(text)) {
                            TransportPacketType.VECTOR_GRAPHIC
                        } else {
                            TransportPacketType.SMALL_TEXT
                        },
                        coding = cached.coding
                    )
                    val doneMs = System.currentTimeMillis()
                    if (firstCompletionMs == 0L) firstCompletionMs = doneMs
                    lastCompletionMs = doneMs
                    ctx.researchTelemetry?.recordPacketEvent(
                        role = PacketRole.GROUP_FAN_OUT,
                        target = cached.target,
                        payloadBytes = cached.frame.size,
                        rttMs = doneMs - putStart,
                        nodesQueried = ctx.dhtLeafNode.lastNodesQueried,
                        nodesResponded = ctx.dhtLeafNode.lastNodesResponded,
                        lookupHops = ctx.dhtLeafNode.lastLookupHops,
                        success = success
                    )
                    if (success) {
                        ctx.decoyTargetPool.registerPopulatedTarget(cached.target)
                        succeededCount++
                    }
                }
            }
        }

        when {
            succeededCount == cachedFrames.size && succeededCount > 0 -> ctx.messageDao.updateStatus(msgId, "SENT_DHT")
            succeededCount in 1 until cachedFrames.size -> ctx.messageDao.updateStatus(msgId, "PARTIALLY_PUBLISHED")
        }
        if (succeededCount > 0) {
            if (ctx.researchTelemetry?.isEnabled == true) {
                val uniqueTargets = cachedFrames.map { CryptoUtils.toHex(it.target).take(8) }.distinct().size
                val totalLatency = (lastCompletionMs - fanOutStartMs).coerceAtLeast(1L)
                val skew = if (cachedFrames.size > 1 && lastCompletionMs >= firstCompletionMs) {
                    lastCompletionMs - firstCompletionMs
                } else 0L
                ctx.researchTelemetry?.recordGroupMessageDelivery(
                    groupId = ctx.uuidStringToBytes(groupId),
                    groupSizeM = cachedFrames.size,
                    latencyMs = totalLatency,
                    fanOutSkewMs = skew,
                    uniqueTargetCount = uniqueTargets,
                    interleavedCoverCount = 0
                )
            }
        }
        succeededCount > 0
    }

    /**
     * Updates the local reaction on `targetMessage` and broadcasts a Type `0x07` group reaction
     * frame to `groupId`.
     */
    suspend fun sendGroupReaction(
        groupId: String,
        targetMessage: MessageEntity,
        emoji: String
    ): Boolean = sendGroupReaction(groupId, targetMessage.seqEpoch, targetMessage.seqNum, emoji)

    /**
     * Updates the local reaction for the message at `targetSeqEpoch` and `targetSeqNum` in
     * `groupId` and broadcasts a Type `0x07` group reaction frame to active members.
     */
    suspend fun sendGroupReaction(
        groupId: String,
        targetSeqEpoch: Int,
        targetSeqNum: Int,
        emoji: String
    ): Boolean = withContext(Dispatchers.IO) {
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val now = System.currentTimeMillis()
            val plaintext = BinaryFrameCodec.encodeReaction(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = now,
                targetSeqEpoch = targetSeqEpoch,
                targetSeqNum = targetSeqNum,
                emoji = emoji,
                obfuscateTimestamp = true
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = now,
                outboxTag = "/reaction",
                localWrite = {
                    ctx.messageDao.updateMessageReactionAnyDirection(groupId, targetSeqEpoch, targetSeqNum, emoji)
                    null
                }
            )
        } ?: return@withContext false

        completeGroupSingleCounterDispatch(pendingRekey, dispatch)
    }

    /**
     * Encrypts and broadcasts a Type `0x08` location pin to all active non-revoked members of
     * `groupId`.
     */
    suspend fun sendGroupLocationPin(
        groupId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = withContext(Dispatchers.IO) {
        val locText = LocationPinData(
            latitude = latitude,
            longitude = longitude,
            altitude = altitude,
            accuracy = accuracy,
            note = note
        ).toPayloadText()
        val durable = ctx.database != null
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val now = System.currentTimeMillis()
            val expiresAt = if (ephemeralTtlSeconds > 0L) now + ephemeralTtlSeconds * 1000L else null

            val plaintext = BinaryFrameCodec.encodeLocationPin(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = now,
                latitude = latitude,
                longitude = longitude,
                altitude = altitude,
                accuracy = accuracy,
                note = note,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                obfuscateTimestamp = true
            )

            val message = MessageEntity(
                contactId = groupId,
                isOutgoing = true,
                seqEpoch = currentGroup.myCounterOut / 65536,
                seqNum = currentGroup.myCounterOut,
                ackNum = 0,
                timestamp = now,
                textContent = locText,
                status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                senderMemberId = currentGroup.myMemberId,
                senderName = "Me",
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                expiresAtTimestamp = expiresAt
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = now,
                outboxTag = "/location",
                expiresAtTimestamp = expiresAt,
                localWrite = { ctx.messageDao.insertMessage(message) }
            )
        } ?: return@withContext false

        completeGroupSingleCounterDispatch(pendingRekey, dispatch, updateMessageStatusOnSuccess = true)
    }

    /**
     * Compresses and broadcasts a Type `0x0C` Markdown micro-document with `title` and
     * `markdownBody` to all active non-revoked members of `groupId`.
     */
    suspend fun sendGroupCompressedMicroDoc(
        groupId: String,
        title: String,
        markdownBody: String,
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = withContext(Dispatchers.IO) {
        val docText = CompressedMicroDocData(title, markdownBody).toPayloadText()
        val durable = ctx.database != null
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val now = System.currentTimeMillis()
            val expiresAt = if (ephemeralTtlSeconds > 0L) now + ephemeralTtlSeconds * 1000L else null

            val plaintext = BinaryFrameCodec.encodeCompressedMicroDoc(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = now,
                title = title,
                markdownBody = markdownBody,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                obfuscateTimestamp = true
            )

            val message = MessageEntity(
                contactId = groupId,
                isOutgoing = true,
                seqEpoch = currentGroup.myCounterOut / 65536,
                seqNum = currentGroup.myCounterOut,
                ackNum = 0,
                timestamp = now,
                textContent = docText,
                status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                senderMemberId = currentGroup.myMemberId,
                senderName = "Me",
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                expiresAtTimestamp = expiresAt
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = now,
                outboxTag = "/microdoc",
                expiresAtTimestamp = expiresAt,
                localWrite = { ctx.messageDao.insertMessage(message) }
            )
        } ?: return@withContext false

        completeGroupSingleCounterDispatch(pendingRekey, dispatch, updateMessageStatusOnSuccess = true)
    }

    /**
     * Encodes `pcm16Samples` with the LPC-10 voice codec and broadcasts the resulting voice note
     * to `groupId`.
     */
    suspend fun sendGroupVoiceNote(
        groupId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = withContext(Dispatchers.IO) {
        val durationMs = (pcm16Samples.size * 1000L / VoiceCodec.SAMPLE_RATE).toInt()
        val voiceBytes = VoiceCodec.encode(pcm16Samples)
        sendGroupVoiceNote(groupId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    }

    /**
     * Splits pre-encoded `voiceBytes` into 1-3 Type `0x09` voice segments and fans them out to
     * active non-revoked members of `groupId`, rotating the sender key when due.
     */
    suspend fun sendGroupVoiceNote(
        groupId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = withContext(Dispatchers.IO) {
        if (voiceBytes.isEmpty()) return@withContext false
        val hasReply = replyToSeqEpoch != null && replyToSeqNum != null
        val maxSegmentSize = if (hasReply) {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY
        } else {
            BinaryFrameCodec.T9_MAX_VOICE_SIZE
        }
        if (voiceBytes.size > VoiceCodec.MAX_VOICE_NOTE_SEGMENTS * maxSegmentSize || durationMs <= 0) {
            return@withContext false
        }
        val totalSegments = (voiceBytes.size + maxSegmentSize - 1) / maxSegmentSize
        val voiceClipId = CryptoUtils.secureRandom.nextLong()
        val durable = ctx.database != null
        var pendingRekey: PendingGroupRekeyBroadcast? = null

        val accepted = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock false
            if (!group.isActive) return@withLock false

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                if (durable) pendingRekey = rotateGroupSenderKeyStateLocked(group) else rotateGroupSenderKeyInternal(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val coding = ctx.currentRecordCoding()

            val groupIdBytes = ctx.uuidStringToBytes(groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(currentGroup.myMemberId)
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null

            val initialCounter = currentGroup.myCounterOut
            val seqEpoch = initialCounter / 65536

            val message = MessageEntity(
                contactId = groupId,
                isOutgoing = true,
                seqEpoch = seqEpoch,
                seqNum = initialCounter,
                ackNum = 0,
                timestamp = System.currentTimeMillis(),
                voiceBytes = voiceBytes,
                voiceDurationMs = durationMs,
                status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                senderMemberId = currentGroup.myMemberId,
                senderName = "Me",
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                expiresAtTimestamp = expiresAt,
                replyToSeqEpoch = replyToSeqEpoch,
                replyToSeqNum = replyToSeqNum
            )

            var currentCounter = initialCounter
            var currentChainKey = currentGroup.rawMyChainKeyOut
            val segmentDurationMs = (durationMs / totalSegments).coerceAtLeast(1)

            val activeMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter {
                it.memberId != currentGroup.myMemberId && it.isActive && !isGroupMemberRevoked(it)
            } ?: emptyList()

            val shuffledMembers = if (activeMembers.size > 1) {
                activeMembers.shuffled(CryptoUtils.secureRandom)
            } else {
                activeMembers
            }

            val cachedFrames = mutableListOf<ChatRepository.CachedGroupOutboundFrame>()
            val pendingFrames = mutableListOf<Triple<RatchetChain.SlotParameters, ByteArray, Int>>()
            val derivedSlots = mutableListOf<RatchetChain.SlotParameters>()

            val msgId = try {
                for (segIdx in 0 until totalSegments) {
                    val offset = segIdx * maxSegmentSize
                    val len = (voiceBytes.size - offset).coerceAtMost(maxSegmentSize)
                    val segBytes = voiceBytes.copyOfRange(offset, offset + len)
                    val thisSegDuration = if (segIdx == totalSegments - 1) {
                        durationMs - segmentDurationMs * (totalSegments - 1)
                    } else {
                        segmentDurationMs
                    }

                    val baseSlot = RatchetChain.deriveSlot(currentChainKey, currentCounter)
                    if (durable) derivedSlots.add(baseSlot)
                    val targetEntries = if (shuffledMembers.isNotEmpty()) {
                        shuffledMembers.map { member ->
                            val recipientMemberIdBytes = ctx.uuidStringToBytes(member.memberId)
                            member.memberId to RatchetChain.deriveGroupRecipientSlot(
                                chainKey = currentChainKey,
                                counter = currentCounter,
                                groupId = groupIdBytes,
                                senderMemberId = myMemberIdBytes,
                                recipientMemberId = recipientMemberIdBytes
                            )
                        }
                    } else {
                        listOf(null to baseSlot)
                    }
                    if (durable) derivedSlots.addAll(targetEntries.map { it.second })

                    val plaintext = try {
                        BinaryFrameCodec.encodeVoiceNote(
                            seqNum = currentCounter and 0xFFFF,
                            ackNum = 0,
                            timestampUTC = System.currentTimeMillis(),
                            voiceClipId = voiceClipId,
                            segmentIndex = segIdx,
                            totalSegments = totalSegments,
                            durationMs = thisSegDuration,
                            codecMode = VoiceCodec.CODEC_MODE_LPC10_COMPACT,
                            ephemeralTtlSeconds = ephemeralTtlSeconds,
                            voiceBytes = segBytes,
                            obfuscateTimestamp = true,
                            replyToSeqEpoch = replyToSeqEpoch,
                            replyToSeqNum = replyToSeqNum
                        )
                    } finally {
                        segBytes.fill(0)
                    }

                    val frameCounter = currentCounter
                    currentCounter++
                    currentChainKey = baseSlot.nextChainKey

                    try {
                        for ((recipientMemberId, slot) in targetEntries) {
                            val frame = BinaryFrameCodec.packGroupAeadFrame(
                                key = slot.msgKey,
                                plaintext = plaintext,
                                target = slot.target,
                                groupId = groupIdBytes,
                                senderMemberId = myMemberIdBytes
                            )
                            cachedFrames.add(
                                ChatRepository.CachedGroupOutboundFrame(
                                    target = slot.target,
                                    frame = frame,
                                    signingKey = slot.edPrivateKeySeed.copyOf(),
                                    timestamp = System.currentTimeMillis(),
                                    recipientMemberId = recipientMemberId,
                                    coding = coding
                                )
                            )
                            if (!durable) pendingFrames.add(Triple(slot, frame, frameCounter))
                        }
                    } finally {
                        plaintext.fill(0)
                    }
                }
                reserveGroupMessage(currentGroup, message, currentCounter, currentChainKey, cachedFrames, outboxTag = "/voice", coding = coding)
            } finally {
                if (durable) {
                    cachedFrames.forEach { it.signingKey.fill(0) }
                    derivedSlots.forEach { it.clearGroupSlot() }
                }
            }
            if (durable) {
                return@withLock true
            }

            val cachedList = ctx.recentGroupOutboundFrames.getOrPut(groupId) { Collections.synchronizedList(mutableListOf()) }
            synchronized(cachedList) {
                cachedList.addAll(cachedFrames)
                while (cachedList.size > 30) {
                    cachedList.removeAt(0)
                }
            }

            if (ctx.isStrictPoissonShaping()) {
                val framesRemaining = AtomicInteger(pendingFrames.size)
                val succeededFrames = AtomicInteger(0)
                val outboundFrames = pendingFrames.map { (slot, frame, frameCounter) ->
                    OutboundPoissonFrame(
                        target = slot.target,
                        payload = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        sk = slot.edPrivateKeySeed.copyOf(),
                        skipLocalStore = true,
                        seqNum = frameCounter,
                        messageId = msgId,
                        contactId = groupId,
                        packetClass = PacketClass.GROUP_MESSAGE,
                        transportPacketType = TransportPacketType.VOICE_NOTE_LPC10,
                        onSent = { success ->
                            if (success) {
                                succeededFrames.incrementAndGet()
                                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            }
                            if (framesRemaining.decrementAndGet() == 0) {
                                val done = succeededFrames.get()
                                when {
                                    done == pendingFrames.size && done > 0 -> ctx.messageDao.updateStatus(msgId, "SENT_DHT")
                                    done in 1 until pendingFrames.size -> ctx.messageDao.updateStatus(msgId, "PARTIALLY_PUBLISHED")
                                }
                            }
                        }
                    )
                }
                ctx.outboundPoissonQueue.enqueueInterleaved(
                    ctx.expandCodedFramesForPoisson(outboundFrames, coding = coding),
                    dummyFactory = { OutboundPoissonQueue.createDummyFrame() }
                )
                return@withLock true
            }

            var succeededCount = 0
            for ((idx, entry) in pendingFrames.withIndex()) {
                val (slot, frame, _) = entry
                if (idx > 0 && !ctx.isFastTestMode) {
                    val jitterMs = 40L + (CryptoUtils.secureRandomBytes(1)[0].toInt() and 0x7F)
                    delay(jitterMs)
                }
                val success = ctx.putCodedRecord(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    coding = coding,
                    packetType = TransportPacketType.VOICE_NOTE_LPC10
                )
                if (success) {
                    ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    succeededCount++
                }
            }

            when {
                succeededCount == pendingFrames.size && succeededCount > 0 -> ctx.messageDao.updateStatus(msgId, "SENT_DHT")
                succeededCount in 1 until pendingFrames.size -> ctx.messageDao.updateStatus(msgId, "PARTIALLY_PUBLISHED")
            }
            succeededCount > 0
        }
        pendingRekey?.let { rekey ->
            withContext(NonCancellable) {
                broadcastGroupRekeyControls(rekey)
            }
        }
        if (durable && accepted) ctx.outboxPublisher.pushDue()
        accepted
    }

    /**
     * Creates a new poll in `groupId` with `question`, `options`, `isMultiChoice`, and
     * `durationHours` expiration, persists it locally, and broadcasts the Type `0x0A` create frame.
     */
    suspend fun createGroupPoll(
        groupId: String,
        question: String,
        options: List<String>,
        isMultiChoice: Boolean,
        durationHours: Int = 24
    ): String? = withContext(Dispatchers.IO) {
        val durable = ctx.database != null
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        var createdPollId: String? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val now = System.currentTimeMillis()
            val pollUuid = UUID.randomUUID()
            val pollIdBytes = ctx.uuidStringToBytes(pollUuid.toString())
            val pollIdStr = pollUuid.toString()
            createdPollId = pollIdStr
            val expirationTimestamp = now + durationHours * 3600_000L
            val flags = if (isMultiChoice) BinaryFrameCodec.POLL_FLAG_MULTI_CHOICE else 0.toByte()

            val plaintext = BinaryFrameCodec.encodeGroupPollCreate(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = now,
                pollId = pollIdBytes,
                expirationTimestamp = expirationTimestamp,
                flags = flags,
                question = question,
                options = options,
                obfuscateTimestamp = true
            )

            val optionsJson = JSONArray(options).toString()
            val pollEntity = PollEntity(
                pollId = pollIdStr,
                groupId = groupId,
                creatorMemberId = currentGroup.myMemberId,
                creatorName = "Me",
                question = question,
                optionsJson = optionsJson,
                isMultiChoice = isMultiChoice,
                expirationTimestamp = expirationTimestamp,
                createdAt = now
            )
            val message = MessageEntity(
                contactId = groupId,
                isOutgoing = true,
                seqEpoch = currentGroup.myCounterOut / 65536,
                seqNum = currentGroup.myCounterOut,
                ackNum = 0,
                timestamp = now,
                textContent = "[Poll] $question",
                status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                senderMemberId = currentGroup.myMemberId,
                senderName = "Me",
                pollId = pollIdStr
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = now,
                outboxTag = "/poll-create",
                shuffleRecipients = true,
                localWrite = {
                    ctx.pollDao?.insertOrUpdatePoll(pollEntity)
                    ctx.messageDao.insertMessage(message)
                }
            )
        } ?: return@withContext null

        completeGroupSingleCounterDispatch(pendingRekey, dispatch, updateMessageStatusOnSuccess = true)
        createdPollId
    }

    /**
     * Records a local vote with `selectedBitmask` on `pollId` in `groupId` and broadcasts the
     * Type `0x0A` poll-vote frame to active members.
     */
    suspend fun voteGroupPoll(
        groupId: String,
        pollId: String,
        selectedBitmask: Int
    ): Boolean = withContext(Dispatchers.IO) {
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            val poll = ctx.pollDao?.getPoll(pollId) ?: return@withLock null
            if (poll.isClosed || System.currentTimeMillis() > poll.expirationTimestamp) return@withLock null

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val pollIdBytes = ctx.uuidStringToBytes(pollId)
            val voteTs = System.currentTimeMillis()

            val plaintext = BinaryFrameCodec.encodeGroupPollVote(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = voteTs,
                pollId = pollIdBytes,
                selectedOptionsBitmask = selectedBitmask,
                voteTimestamp = voteTs,
                obfuscateTimestamp = true
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = voteTs,
                outboxTag = "/poll-vote",
                shuffleRecipients = true,
                localWrite = {
                    ctx.pollDao.insertOrUpdateVote(
                        PollVoteEntity(
                            pollId = pollId,
                            memberId = currentGroup.myMemberId,
                            memberName = "Me",
                            selectedBitmask = selectedBitmask,
                            voteTimestamp = voteTs
                        )
                    )
                    null
                }
            )
        } ?: return@withContext false

        completeGroupSingleCounterDispatch(pendingRekey, dispatch)
    }

    /**
     * Closes `pollId` locally in `groupId` and broadcasts the Type `0x0A` poll-close frame to
     * active members.
     */
    suspend fun closeGroupPoll(
        groupId: String,
        pollId: String
    ): Boolean = withContext(Dispatchers.IO) {
        var alreadyClosed = false
        var pendingRekey: PendingGroupRekeyBroadcast? = null
        val dispatch = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            if (!group.isActive) return@withLock null

            val poll = ctx.pollDao?.getPoll(pollId) ?: return@withLock null
            if (poll.isClosed) {
                alreadyClosed = true
                return@withLock null
            }

            if (group.myCounterOut > 0 && group.myCounterOut % BinaryFrameCodec.GROUP_REKEY_MESSAGE_INTERVAL == 0) {
                pendingRekey = rotateGroupSenderKeyStateLocked(group)
            }
            val currentGroup = ctx.groupDao.getGroupById(groupId) ?: group
            val pollIdBytes = ctx.uuidStringToBytes(pollId)
            val closeTs = System.currentTimeMillis()
            val plaintext = BinaryFrameCodec.encodeGroupPollClose(
                seqNum = currentGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = closeTs,
                pollId = pollIdBytes,
                closedTimestamp = closeTs,
                obfuscateTimestamp = true
            )

            prepareAndQueueGroupSingleCounterPayloadLocked(
                group = currentGroup,
                plaintext = plaintext,
                timestampMs = closeTs,
                outboxTag = "/poll-close",
                shuffleRecipients = true,
                localWrite = {
                    ctx.pollDao.closePoll(pollId)
                    null
                }
            )
        } ?: return@withContext alreadyClosed

        completeGroupSingleCounterDispatch(pendingRekey, dispatch)
    }

    /**
     * Rotates our sender key and epoch for `groupId` and broadcasts Type `0x06` rekey frames to
     * all active non-revoked direct-contact members.
     */
    suspend fun rotateGroupSenderKey(groupId: String): Boolean = withContext(Dispatchers.IO) {
        val pendingRekey = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            rotateGroupSenderKeyStateLocked(group)
        } ?: return@withContext false
        broadcastGroupRekeyControls(pendingRekey)
        true
    }

    /**
     * Rejects a compromised group member via a signed Type `0x0F` (`TYPE_KEY_REVOCATION`) frame,
     * blocks local communication with both [revokedMemberId] and [revokedContactId], rotates our
     * group sender key (excluding the compromised member), and broadcasts `0x0F` to remaining active peers.
     */
    suspend fun broadcastGroupKeyRevocation(
        groupId: String,
        revokedMemberId: String,
        revokedContactId: String? = null,
        reasonCode: Byte = BinaryFrameCodec.REVOCATION_REASON_GROUP_MEMBER_REJECTED,
        offlineMasterSeed: ByteArray,
        compromisedIdentityHash: ByteArray = CryptoUtils.sha256(revokedMemberId.toByteArray(Charsets.UTF_8)),
        note: String = ""
    ): Boolean = withContext(Dispatchers.IO) {
        require(offlineMasterSeed.size == org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE) {
            "offlineMasterSeed must be ${org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE} bytes"
        }

        val now = System.currentTimeMillis()
        val kp = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(offlineMasterSeed)
        val masterPk = kp.publicKey.copyOf()
        kp.seed.fill(0)

        var pendingRekey: PendingGroupRekeyBroadcast? = null
        var revocationFrames: List<Pair<RatchetChain.SlotParameters, ByteArray>> = emptyList()
        val groupIdBytes = ctx.uuidStringToBytes(groupId)

        val currentGroupAfterRotate = ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock null
            val alert = KeyRevocationManager.VerifiedRevocationAlert(
                revokedIdentifier = revokedMemberId,
                associatedContactId = revokedContactId,
                groupId = groupId,
                revokedEpoch = group.groupEpoch + 1L,
                reasonCode = reasonCode,
                revokedAtTimestampUtc = now,
                offlineMasterPublicKeyHex = CryptoUtils.toHex(masterPk),
                compromisedIdentityHashHex = CryptoUtils.toHex(compromisedIdentityHash),
                note = note,
                requiresQrRehandshake = true
            )
            ctx.recordVerifiedRevocation(alert)
            if (!revokedContactId.isNullOrBlank() && revokedContactId != revokedMemberId) {
                ctx.recordVerifiedRevocation(alert.copy(revokedIdentifier = revokedContactId))
            }
            ctx.groupMemberDao?.markMemberInactive(groupId, revokedMemberId)

            pendingRekey = rotateGroupSenderKeyStateLocked(group)
            val rotatedGroup = ctx.groupDao.getGroupById(groupId) ?: return@withLock null
            val myMemberIdBytes = ctx.uuidStringToBytes(rotatedGroup.myMemberId)

            val activeMembers = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter {
                it.memberId != rotatedGroup.myMemberId && it.isActive && !isGroupMemberRevoked(it)
            } ?: emptyList()

            val baseSlot = RatchetChain.deriveSlot(rotatedGroup.rawMyChainKeyOut, rotatedGroup.myCounterOut)
            val plaintext = BinaryFrameCodec.encodeKeyRevocation(
                seqNum = rotatedGroup.myCounterOut and 0xFFFF,
                ackNum = 0,
                timestampUTC = now,
                flags = (BinaryFrameCodec.KEY_REVOCATION_FLAG_GROUP_SCOPED.toInt() or BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE.toInt()).toByte(),
                reasonCode = reasonCode,
                revokedEpoch = rotatedGroup.groupEpoch,
                revokedAtTimestampUtc = now,
                groupId = groupIdBytes,
                compromisedIdentityHash = compromisedIdentityHash,
                offlineMasterPrivateSeed = offlineMasterSeed,
                revokedIdentifier = revokedMemberId,
                note = note,
                obfuscateTimestamp = true
            )

            revocationFrames = try {
                activeMembers.map { member ->
                    val slot = RatchetChain.deriveGroupRecipientSlot(
                        chainKey = rotatedGroup.rawMyChainKeyOut,
                        counter = rotatedGroup.myCounterOut,
                        groupId = groupIdBytes,
                        senderMemberId = myMemberIdBytes,
                        recipientMemberId = ctx.uuidStringToBytes(member.memberId)
                    )
                    val frame = BinaryFrameCodec.packGroupAeadFrame(
                        key = slot.msgKey,
                        plaintext = plaintext,
                        target = slot.target,
                        groupId = groupIdBytes,
                        senderMemberId = myMemberIdBytes
                    )
                    slot to frame
                }
            } finally {
                plaintext.fill(0)
            }

            ctx.groupDao.updateOutgoingState(
                groupId = groupId,
                counterOut = rotatedGroup.myCounterOut + 1,
                chainKeyOut = EncryptedBlob(baseSlot.nextChainKey, "groups", groupId, "myChainKeyOut"),
                lastActive = now
            )

            val alertText = buildString {
                append("[VERIFIED KEY REVOCATION] ")
                append("Group member '$revokedMemberId' rejected and revoked at epoch ${rotatedGroup.groupEpoch}. ")
                if (note.isNotBlank()) append("Note: $note. ")
                append("Sender keys rotated; new QR handshake required.")
            }
            ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = groupId,
                    isOutgoing = true,
                    seqEpoch = rotatedGroup.myCounterOut / 65536,
                    seqNum = rotatedGroup.myCounterOut,
                    ackNum = 0,
                    timestamp = now,
                    textContent = alertText,
                    status = "SENT_DHT",
                    senderMemberId = rotatedGroup.myMemberId,
                    senderName = "You"
                )
            )
            rotatedGroup
        } ?: return@withContext false

        pendingRekey?.let { rekey ->
            withContext(NonCancellable) {
                broadcastGroupRekeyControls(rekey)
            }
        }

        if (revocationFrames.isEmpty()) return@withContext true

        var anySent = false
        if (ctx.isStrictPoissonShaping()) {
            val outbound = revocationFrames.map { (slot, frame) ->
                OutboundPoissonFrame(
                    target = slot.target,
                    payload = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = slot.edPrivateKeySeed.copyOf(),
                    skipLocalStore = true,
                    seqNum = currentGroupAfterRotate.myCounterOut,
                    contactId = groupId,
                    packetClass = PacketClass.URGENT_CONTROL,
                    onSent = { ok ->
                        if (ok) ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    }
                )
            }
            ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(outbound))
            anySent = true
        } else {
            for ((slot, frame) in revocationFrames) {
                val ok = ctx.pollingCoordinator.putGroupFrameWithRetries(
                    target = slot.target,
                    frame = frame,
                    signingKey = slot.edPrivateKeySeed
                )
                if (ok) {
                    ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    anySent = true
                }
                slot.edPrivateKeySeed.fill(0)
            }
        }
        anySent
    }

    private suspend fun rotateGroupSenderKeyInternal(group: GroupEntity) {
        val pendingRekey = rotateGroupSenderKeyStateLocked(group)
        broadcastGroupRekeyControls(pendingRekey)
    }

    private suspend fun rotateGroupSenderKeyStateLocked(group: GroupEntity): PendingGroupRekeyBroadcast {
        val newChainKeyOut = CryptoUtils.secureRandomBytes(64)
        val newEpoch = group.groupEpoch + 1
        val newCounterOut = 0

        ctx.logI("GroupKeySync", "GroupKeySync: Rotated sender key for group=${group.groupId} to epoch=$newEpoch (prevCounter=${group.myCounterOut})")

        ctx.groupDao?.updateRekeyedState(
            groupId = group.groupId,
            epoch = newEpoch,
            counterOut = newCounterOut,
            chainKeyOut = EncryptedBlob(newChainKeyOut, "groups", group.groupId, "myChainKeyOut"),
            lastActive = System.currentTimeMillis()
        )
        ctx.groupMemberDao?.updateMemberIncomingStateWithBitmap(
            groupId = group.groupId,
            memberId = group.myMemberId,
            counterIn = 0,
            chainKeyIn = newChainKeyOut,
            bitmapBase = 0,
            bitmap = ByteArray(128)
        )

        val deferNow = System.currentTimeMillis()
        val oldEpochDeferMs = if (ctx.isFastTestMode) 60_000L else 120_000L
        ctx.database?.dhtOutboxDao()?.deferByIdPrefix(
            idPrefix = "group-data/${group.groupId}/${group.groupEpoch}/%",
            nextAttemptAt = deferNow + oldEpochDeferMs
        )

        return PendingGroupRekeyBroadcast(
            groupId = group.groupId,
            groupName = group.rawGroupName,
            myMemberId = group.myMemberId,
            newEpoch = newEpoch,
            newChainKeyOut = newChainKeyOut.copyOf()
        )
    }

    private suspend fun broadcastGroupRekeyControls(rekey: PendingGroupRekeyBroadcast) {
        try {
            val members = ctx.groupMemberDao?.getMembersForGroup(rekey.groupId) ?: emptyList()
            val groupIdBytes = ctx.uuidStringToBytes(rekey.groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(rekey.myMemberId)

            val eligibleMembers = members.filter {
                it.isActive && it.memberId != rekey.myMemberId && it.contactId != null && !isGroupMemberRevoked(it)
            }.let {
                if (it.size > 1) it.shuffled(CryptoUtils.secureRandom) else it
            }

            val rekeyFrames = Collections.synchronizedList(mutableListOf<OutboundPoissonFrame>())
            coroutineScope {
                eligibleMembers.mapIndexed { idx, member ->
                    async {
                        val contactId = member.contactId ?: return@async
                        val relayCacheKey = "${rekey.groupId}_${rekey.newEpoch}_${contactId}"
                        ctx.relayedGroupMemberKeys.compute(relayCacheKey) { _, existing ->
                            (existing ?: emptySet()) + rekey.myMemberId
                        }
                        try {
                            if (idx > 0 && ctx.isLiveMainlineDht) {
                                delay(idx * 250L)
                            }
                            sendGroupControlRekeyOrInvite(
                                contactId = contactId,
                                controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                                groupIdBytes = groupIdBytes,
                                groupEpoch = rekey.newEpoch,
                                myMemberIdBytes = myMemberIdBytes,
                                myChainKeyOut = rekey.newChainKeyOut,
                                currentCounter = 0L,
                                groupName = rekey.groupName,
                                outboundCollector = if (ctx.isStrictPoissonShaping()) rekeyFrames else null
                            )
                        } catch (_: Exception) {}
                    }
                }.awaitAll()
            }
            if (rekeyFrames.isNotEmpty()) {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(rekeyFrames))
            }
        } finally {
            rekey.newChainKeyOut.fill(0)
        }
    }

    /**
     * Deactivates local participation in `groupId` and broadcasts Type `0x06` leave notices to
     * remaining active members so they rotate their sender keys.
     */
    suspend fun leaveGroup(groupId: String): Boolean = withContext(Dispatchers.IO) {
        ctx.getGroupMutex(groupId).withLock {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withLock false
            ctx.groupDao.updateActiveStatus(groupId, false)

            val members = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: emptyList()
            val groupIdBytes = ctx.uuidStringToBytes(groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)

            val eligibleMembers = members.filter {
                it.isActive && it.memberId != group.myMemberId && it.contactId != null
            }.let {
                if (it.size > 1) it.shuffled(CryptoUtils.secureRandom) else it
            }

            val leaveFrames = Collections.synchronizedList(mutableListOf<OutboundPoissonFrame>())
            coroutineScope {
                eligibleMembers.map { member ->
                    async {
                        val contactId = member.contactId ?: return@async
                        try {
                            sendGroupControlRekeyOrInvite(
                                contactId = contactId,
                                controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_LEAVE,
                                groupIdBytes = groupIdBytes,
                                groupEpoch = group.groupEpoch,
                                myMemberIdBytes = myMemberIdBytes,
                                myChainKeyOut = group.rawMyChainKeyOut,
                                currentCounter = group.myCounterOut.toLong(),
                                groupName = group.rawGroupName,
                                outboundCollector = if (ctx.isStrictPoissonShaping()) leaveFrames else null
                            )
                        } catch (_: Exception) {}
                    }
                }.awaitAll()
            }
            if (leaveFrames.isNotEmpty()) {
                ctx.outboundPoissonQueue.enqueueInterleaved(ctx.expandCodedFramesForPoisson(leaveFrames))
            }
            true
        }
    }

    internal fun isGroupMemberSlotValidForState(
        groupId: String,
        capturedCounter: Int,
        expectedEpoch: Long,
        expectedChainKey: ByteArray,
        slotCounter: Int,
        freshMember: GroupMemberEntity?
    ): Boolean {
        if (freshMember == null || !freshMember.isActive) return false
        val currentEpoch = ctx.groupMemberLastRekeyEpoch["${groupId}_${freshMember.memberId}"] ?: 0L
        if (currentEpoch != expectedEpoch) return false
        if (slotCounter < freshMember.counterIn) return false
        if (freshMember.counterIn < capturedCounter) return false
        return if (freshMember.counterIn == capturedCounter) {
            freshMember.rawChainKeyIn.contentEquals(expectedChainKey)
        } else {
            val delta = freshMember.counterIn - capturedCounter
            delta <= 512 && stepChainForward(expectedChainKey, capturedCounter, freshMember.counterIn).contentEquals(freshMember.rawChainKeyIn)
        }
    }

    internal suspend fun advanceGroupMemberIncomingState(
        groupId: String,
        member: GroupMemberEntity,
        bitmap: SlidingWindowBitmap,
        receivedSlotCounter: Int? = null
    ): GroupMemberEntity {
        if (receivedSlotCounter != null) {
            bitmap.markReceived(receivedSlotCounter)
        }
        var nextCounterIn = member.counterIn
        var nextChainKeyIn = member.rawChainKeyIn
        var steps = 0
        val maxAdvanceSteps = bitmap.windowSizeBits
        while (steps < maxAdvanceSteps && (nextCounterIn == receivedSlotCounter || bitmap.isReceived(nextCounterIn))) {
            nextChainKeyIn = RatchetChain.deriveSlot(nextChainKeyIn, nextCounterIn).nextChainKey
            nextCounterIn++
            steps++
        }
        val bitmapBytes = bitmap.toByteArray()
        ctx.groupMemberDao?.updateMemberIncomingStateWithBitmap(
            groupId = groupId,
            memberId = member.memberId,
            counterIn = nextCounterIn,
            chainKeyIn = nextChainKeyIn,
            bitmapBase = bitmap.windowBase,
            bitmap = bitmapBytes
        )
        return member.copy(
            counterIn = nextCounterIn,
            chainKeyIn = EncryptedBlob(nextChainKeyIn, "group_members", "${groupId}_${member.memberId}", "chainKeyIn"),
            receivedBitmapBase = bitmap.windowBase,
            receivedBitmap = bitmapBytes
        )
    }

    internal suspend fun ingestGroupMemberFramePayload(
        groupId: String,
        senderMember: GroupMemberEntity,
        slot: RatchetChain.SlotParameters,
        frameMsg: BinaryFrameCodec.FrameMessage,
        deferredGroupRotations: MutableList<String>? = null
    ): Pair<String, Boolean>? {
        if (isGroupMemberRevoked(senderMember) && frameMsg.msgType != BinaryFrameCodec.TYPE_KEY_REVOCATION) {
            ctx.logW("KeyRevocation", "Dropped group frame msgType=${frameMsg.msgType} from revoked member=${senderMember.memberId}")
            return null
        }
        when (frameMsg.msgType) {
            BinaryFrameCodec.TYPE_TEXT_MESSAGE -> {
                val textPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.TextMessage
                val seqEpoch = slot.counter / 65536
                if (!ctx.messageDao.existsMessageWithSlotTarget(slot.target)) {
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = groupId,
                            isOutgoing = false,
                            seqEpoch = seqEpoch,
                            seqNum = slot.counter,
                            ackNum = frameMsg.ackNum,
                            timestamp = frameMsg.timestampUTC,
                            textContent = textPayload.text,
                            status = "DELIVERED",
                            slotTarget = slot.target,
                            slotEdSeed = slot.edPrivateKeySeed,
                            senderMemberId = senderMember.memberId,
                            senderName = senderMember.rawMemberName,
                            ephemeralTtlSeconds = textPayload.ephemeralTtlSeconds,
                            expiresAtTimestamp = null,
                            replyToSeqEpoch = textPayload.replyToSeqEpoch,
                            replyToSeqNum = textPayload.replyToSeqNum
                        )
                    )
                    return Pair(textPayload.text, false)
                }
            }

            BinaryFrameCodec.TYPE_REACTION -> {
                val reactionPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.Reaction
                ctx.messageDao.updateMessageReactionAnyDirection(
                    groupId,
                    reactionPayload.targetSeqEpoch,
                    reactionPayload.targetSeqNum,
                    reactionPayload.emoji
                )
            }

            BinaryFrameCodec.TYPE_LOCATION_PIN -> {
                val locPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.LocationPin
                val seqEpoch = slot.counter / 65536
                if (!ctx.messageDao.existsMessageWithSlotTarget(slot.target)) {
                    val locText = LocationPinData(
                        locPayload.latitude,
                        locPayload.longitude,
                        locPayload.altitude,
                        locPayload.accuracy,
                        locPayload.note
                    ).toPayloadText()
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = groupId,
                            isOutgoing = false,
                            seqEpoch = seqEpoch,
                            seqNum = slot.counter,
                            ackNum = frameMsg.ackNum,
                            timestamp = frameMsg.timestampUTC,
                            textContent = locText,
                            status = "DELIVERED",
                            slotTarget = slot.target,
                            slotEdSeed = slot.edPrivateKeySeed,
                            senderMemberId = senderMember.memberId,
                            senderName = senderMember.rawMemberName,
                            ephemeralTtlSeconds = locPayload.ephemeralTtlSeconds,
                            expiresAtTimestamp = null
                        )
                    )
                    return Pair(locText, false)
                }
            }

            BinaryFrameCodec.TYPE_VOICE_NOTE -> {
                val voicePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.VoiceNote
                val assembled = ctx.voiceSegmentAssembler.ingest(voicePayload)
                if (assembled != null) {
                    val seqEpoch = slot.counter / 65536
                    if (!ctx.messageDao.existsMessageWithSlotTarget(slot.target)) {
                        ctx.messageDao.insertMessage(
                            MessageEntity(
                                contactId = groupId,
                                isOutgoing = false,
                                seqEpoch = seqEpoch,
                                seqNum = slot.counter,
                                ackNum = frameMsg.ackNum,
                                timestamp = frameMsg.timestampUTC,
                                voiceBytes = assembled.voiceBytes,
                                voiceDurationMs = assembled.totalDurationMs,
                                status = "DELIVERED",
                                slotTarget = slot.target,
                                slotEdSeed = slot.edPrivateKeySeed,
                                senderMemberId = senderMember.memberId,
                                senderName = senderMember.rawMemberName,
                                ephemeralTtlSeconds = assembled.ephemeralTtlSeconds,
                                expiresAtTimestamp = null,
                                replyToSeqEpoch = assembled.replyToSeqEpoch,
                                replyToSeqNum = assembled.replyToSeqNum
                            )
                        )
                        return Pair("Voice Note (${assembled.totalDurationMs / 1000}s)", false)
                    }
                }
            }

            BinaryFrameCodec.TYPE_GROUP_POLL -> {
                when (val pollPayload = frameMsg.payload) {
                    is BinaryFrameCodec.DecodedPayload.GroupPollCreate -> {
                        val pollIdStr = ctx.bytesToUuidString(pollPayload.pollId)
                        val seqEpoch = slot.counter / 65536
                        val optionsJson = JSONArray(pollPayload.options).toString()
                        ctx.pollDao?.insertOrUpdatePoll(
                            PollEntity(
                                pollId = pollIdStr,
                                groupId = groupId,
                                creatorMemberId = senderMember.memberId,
                                creatorName = senderMember.rawMemberName,
                                question = pollPayload.question,
                                optionsJson = optionsJson,
                                isMultiChoice = pollPayload.isMultiChoice,
                                expirationTimestamp = pollPayload.expirationTimestamp,
                                createdAt = frameMsg.timestampUTC
                            )
                        )
                        if (!ctx.messageDao.existsMessageWithSlotTarget(slot.target)) {
                            ctx.messageDao.insertMessage(
                                MessageEntity(
                                    contactId = groupId,
                                    isOutgoing = false,
                                    seqEpoch = seqEpoch,
                                    seqNum = slot.counter,
                                    ackNum = frameMsg.ackNum,
                                    timestamp = frameMsg.timestampUTC,
                                    textContent = "[Poll] ${pollPayload.question}",
                                    status = "DELIVERED",
                                    slotTarget = slot.target,
                                    slotEdSeed = slot.edPrivateKeySeed,
                                    senderMemberId = senderMember.memberId,
                                    senderName = senderMember.rawMemberName,
                                    pollId = pollIdStr
                                )
                            )
                            return Pair("[Poll] ${pollPayload.question}", false)
                        }
                    }

                    is BinaryFrameCodec.DecodedPayload.GroupPollVote -> {
                        val pollIdStr = ctx.bytesToUuidString(pollPayload.pollId)
                        val existingPoll = ctx.pollDao?.getPoll(pollIdStr)
                        if (existingPoll != null && !existingPoll.isClosed && System.currentTimeMillis() <= existingPoll.expirationTimestamp) {
                            ctx.pollDao.insertOrUpdateVote(
                                PollVoteEntity(
                                    pollId = pollIdStr,
                                    memberId = senderMember.memberId,
                                    memberName = senderMember.rawMemberName,
                                    selectedBitmask = pollPayload.selectedOptionsBitmask,
                                    voteTimestamp = pollPayload.voteTimestamp
                                )
                            )
                        }
                    }

                    is BinaryFrameCodec.DecodedPayload.GroupPollClose -> {
                        val pollIdStr = ctx.bytesToUuidString(pollPayload.pollId)
                        val existingPoll = ctx.pollDao?.getPoll(pollIdStr)
                        if (existingPoll != null && (existingPoll.rawCreatorMemberId == senderMember.memberId || existingPoll.rawCreatorMemberId.isEmpty())) {
                            ctx.pollDao.closePoll(pollIdStr)
                        }
                    }

                    else -> {}
                }
            }

            BinaryFrameCodec.TYPE_COMPRESSED_MICRO_DOC -> {
                val payloadText = when (val docPayload = frameMsg.payload) {
                    is BinaryFrameCodec.DecodedPayload.CompressedMicroDoc ->
                        CompressedMicroDocData(docPayload.title, docPayload.markdownBody).toPayloadText()

                    is BinaryFrameCodec.DecodedPayload.ContactIntroducer ->
                        ContactIntroducerData(docPayload.introducedName, docPayload.qrPayload).toPayloadText()

                    else -> null
                }
                val ttl = (frameMsg.payload as? BinaryFrameCodec.DecodedPayload.CompressedMicroDoc)?.ephemeralTtlSeconds ?: 0L
                val preview = when (val docPayload = frameMsg.payload) {
                    is BinaryFrameCodec.DecodedPayload.CompressedMicroDoc -> "[Micro-Doc] ${docPayload.title}"
                    is BinaryFrameCodec.DecodedPayload.ContactIntroducer -> "[Contact Introducer] ${docPayload.introducedName}"
                    else -> "[Micro-Doc]"
                }
                val seqEpoch = slot.counter / 65536
                if (payloadText != null && !ctx.messageDao.existsMessageWithSlotTarget(slot.target)) {
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = groupId,
                            isOutgoing = false,
                            seqEpoch = seqEpoch,
                            seqNum = slot.counter,
                            ackNum = frameMsg.ackNum,
                            timestamp = frameMsg.timestampUTC,
                            textContent = payloadText,
                            status = "DELIVERED",
                            slotTarget = slot.target,
                            slotEdSeed = slot.edPrivateKeySeed,
                            senderMemberId = senderMember.memberId,
                            senderName = senderMember.rawMemberName,
                            ephemeralTtlSeconds = ttl,
                            expiresAtTimestamp = null
                        )
                    )
                    return Pair(preview, false)
                }
            }

            BinaryFrameCodec.TYPE_KEY_REVOCATION -> {
                val revPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
                val signerId = if (revPayload.reasonCode == BinaryFrameCodec.REVOCATION_REASON_GROUP_MEMBER_REJECTED) {
                    senderMember.contactId ?: senderMember.memberId
                } else {
                    null
                }
                val accepted = ctx.directMessageRepo.handleIncomingKeyRevocation(
                    contactId = senderMember.contactId ?: senderMember.memberId,
                    payload = revPayload,
                    groupId = groupId,
                    seqNum = slot.counter,
                    ackNum = frameMsg.ackNum,
                    timestampUtc = frameMsg.timestampUTC,
                    senderMemberId = senderMember.memberId,
                    senderName = senderMember.rawMemberName,
                    signerIdentifier = signerId,
                    deferredGroupRotations = deferredGroupRotations
                )
                if (accepted) {
                    return Pair("[VERIFIED KEY REVOCATION] ${revPayload.revokedIdentifier}", false)
                }
            }

            else -> {}
        }
        return null
    }

    /**
     * Republishes recently sent outbound group frames for `groupId` that are still within their
     * 3-minute freshness window and have not been tombstoned or sufficiently replicated.
     */
    suspend fun republishRecentGroupMessages(
        groupId: String,
        force: Boolean = false,
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = withContext(Dispatchers.IO) {
        val list = ctx.recentGroupOutboundFrames[groupId] ?: return@withContext 0
        val now = currentTimeMs
        val framesToRepublish = synchronized(list) {
            list.removeAll { item ->
                (now - item.timestamp) > 180_000L ||
                    (ctx.targetLastSeenSeq[CryptoUtils.toHex(item.target)] ?: 0L) > DhtClient.DEFAULT_MUTABLE_SEQ
            }
            val eligible = list.filter { item -> force || (now - item.lastRepublishAt) >= 10_000L }
            if (force) eligible else eligible.takeLast(12)
        }
        if (framesToRepublish.isEmpty()) return@withContext 0

        if (ctx.isStrictPoissonShaping()) {
            val shuffled = if (framesToRepublish.size > 1) {
                framesToRepublish.shuffled(CryptoUtils.secureRandom)
            } else {
                framesToRepublish
            }
            val framesByCoding = shuffled.mapNotNull { item ->
                val slotHex = CryptoUtils.toHex(item.target)
                if (!ctx.queuedGroupFrameRepublishes.add(slotHex)) return@mapNotNull null
                item.coding to OutboundPoissonFrame(
                    target = item.target,
                    payload = item.frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = item.signingKey.copyOf(),
                    skipLocalStore = true,
                    contactId = groupId,
                    packetClass = PacketClass.GROUP_MESSAGE,
                    beforeSend = { (ctx.targetLastSeenSeq[slotHex] ?: 0L) <= DhtClient.DEFAULT_MUTABLE_SEQ },
                    onSent = { ok ->
                        ctx.queuedGroupFrameRepublishes.remove(slotHex)
                        if (ok) {
                            item.lastRepublishAt = System.currentTimeMillis()
                            ctx.decoyTargetPool.registerPopulatedTarget(item.target)
                        }
                    }
                )
            }
            val expandedFrames = framesByCoding.groupBy({ it.first }, { it.second }).flatMap { (itemCoding, groupFrames) ->
                ctx.expandCodedFramesForPoisson(groupFrames, coding = itemCoding)
            }
            if (expandedFrames.isNotEmpty()) {
                ctx.outboundPoissonQueue.enqueueInterleaved(
                    expandedFrames,
                    dummyFactory = { OutboundPoissonQueue.createDummyFrame() }
                )
            }
            return@withContext framesByCoding.size
        }

        val republishCount = AtomicInteger(0)
        val concurrencyLimit = Semaphore(3)
        coroutineScope {
            framesToRepublish.map { item ->
                async {
                    concurrencyLimit.withPermit {
                        val slotHex = CryptoUtils.toHex(item.target)
                        val remoteExisting = try {
                            ctx.getCodedRecord(
                                item.target,
                                item.signingKey,
                                skipLocalStore = true,
                                minSeq = 0L,
                                discoveryEnabled = item.coding != AttachmentCoding.OFF,
                                maxMissingProbesBeforeHit = if (item.coding != AttachmentCoding.OFF) {
                                    maxOf(2, item.coding.totalShards - item.coding.dataShards)
                                } else {
                                    0
                                }
                            )
                        } catch (_: Exception) {
                            null
                        }
                        if (remoteExisting != null &&
                            remoteExisting.seq > DhtClient.DEFAULT_MUTABLE_SEQ &&
                            !remoteExisting.v.contentEquals(item.frame)
                        ) {
                            ctx.targetLastSeenSeq[slotHex] = maxOf(ctx.targetLastSeenSeq[slotHex] ?: 0L, remoteExisting.seq)
                            synchronized(list) {
                                list.remove(item)
                            }
                            return@withPermit
                        }
                        val hasSufficientReplicas = !ctx.isLiveMainlineDht || remoteExisting?.nodesResponded?.let { it >= 4 } == true
                        if (!force && remoteExisting != null && remoteExisting.v.contentEquals(item.frame) && hasSufficientReplicas) {
                            item.lastRepublishAt = now
                            return@withPermit
                        }
                        val ok = ctx.pollingCoordinator.putGroupFrameWithRetries(
                            target = item.target,
                            frame = item.frame,
                            signingKey = item.signingKey,
                            coding = item.coding
                        )
                        if (ok) {
                            item.lastRepublishAt = now
                            republishCount.incrementAndGet()
                        }
                    }
                }
            }.awaitAll()
        }
        republishCount.get()
    }

    private suspend fun pollGroupMembersSlotsInternal(
        groupId: String,
        myMemberId: String,
        myMemberIdBytes: ByteArray,
        groupIdBytes: ByteArray,
        members: List<GroupMemberEntity>
    ): Boolean {
        val eligibleMembers = members.filter {
            it.memberId != myMemberId && it.isActive && !isGroupMemberRevoked(it) && !it.rawChainKeyIn.all { b -> b == 0.toByte() }
        }
        if (eligibleMembers.isEmpty()) return false
        val results = coroutineScope {
            eligibleMembers.map { member ->
                async {
                    pollSingleGroupMemberSlotsInternal(
                        groupId = groupId,
                        myMemberIdBytes = myMemberIdBytes,
                        groupIdBytes = groupIdBytes,
                        member = member
                    )
                }
            }.awaitAll()
        }
        return results.any { it }
    }

    private suspend fun ingestGroupSlotItem(
        groupId: String,
        groupIdBytes: ByteArray,
        memberId: String,
        memberIdBytes: ByteArray,
        capturedCounter: Int,
        expectedEpoch: Long,
        expectedChainKey: ByteArray,
        slot: RatchetChain.SlotParameters,
        item: DhtLeafNode.MutableItem
    ): Pair<GroupSlotStepStatus, GroupMemberEntity?> {
        val slotHex = CryptoUtils.toHex(slot.target)
        var deliveryNotification: Pair<String, Boolean>? = null
        var updatedMemberAfterStep: GroupMemberEntity? = null
        val postUnlockRotations = mutableListOf<String>()
        val stepStatus = ctx.getGroupMutex(groupId).withLock {
            ctx.getGroupMemberStateLock(groupId).withLock {
                val freshMember = ctx.groupMemberDao?.getMember(groupId, memberId)
                if (!isGroupMemberSlotValidForState(
                        groupId = groupId,
                        capturedCounter = capturedCounter,
                        expectedEpoch = expectedEpoch,
                        expectedChainKey = expectedChainKey,
                        slotCounter = slot.counter,
                        freshMember = freshMember
                    )
                ) {
                    updatedMemberAfterStep = freshMember
                    return@withLock GroupSlotStepStatus.STALE_RETRY
                }
                try {
                    val frameMsg = BinaryFrameCodec.unpackGroupAeadFrame(
                        key = slot.msgKey,
                        frame = item.v,
                        target = slot.target,
                        groupId = groupIdBytes,
                        senderMemberId = memberIdBytes
                    )
                    MessageDebugLogger.logIncomingMessage(
                        contactId = groupId,
                        target = slot.target,
                        seq = item.seq,
                        senderEdPublicKey = item.k,
                        senderSignature = item.sig,
                        frame = item.v,
                        frameMsg = frameMsg
                    )

                    val bitmap = SlidingWindowBitmap(freshMember!!.receivedBitmapBase, 1024, freshMember.receivedBitmap)
                    if (!bitmap.isReceived(slot.counter)) {
                        deliveryNotification = ingestGroupMemberFramePayload(
                            groupId = groupId,
                            senderMember = freshMember,
                            slot = slot,
                            frameMsg = frameMsg,
                            deferredGroupRotations = postUnlockRotations
                        )
                    }

                    updatedMemberAfterStep = advanceGroupMemberIncomingState(
                        groupId = groupId,
                        member = freshMember,
                        bitmap = bitmap,
                        receivedSlotCounter = slot.counter
                    )
                    GroupSlotStepStatus.PROCESSED
                } catch (_: Exception) {
                    GroupSlotStepStatus.FAILED
                }
            }
        }

        if (stepStatus == GroupSlotStepStatus.FAILED) {
            ctx.pollingCoordinator.harvestUndecryptableItem(slot.target, item)
            return Pair(GroupSlotStepStatus.FAILED, updatedMemberAfterStep)
        }
        if (stepStatus == GroupSlotStepStatus.STALE_RETRY) {
            return Pair(GroupSlotStepStatus.STALE_RETRY, updatedMemberAfterStep)
        }

        for (rotateGroupId in postUnlockRotations.distinct()) {
            try {
                rotateGroupSenderKey(rotateGroupId)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {}
        }

        deliveryNotification?.let { (text, isImage) ->
            ctx.onIncomingMessageDelivered?.invoke(groupId, text, isImage)
        }
        val tombSeq = item.seq + 1
        ctx.targetLastSeenSeq[slotHex] = maxOf(ctx.targetLastSeenSeq[slotHex] ?: 0L, tombSeq)
        val targetCopy = slot.target.copyOf()
        val edSeedCopy = slot.edPrivateKeySeed.copyOf()
        if (ctx.isNetworkBackedDht && !ctx.isStrictPoissonShaping()) {
            ctx.repositoryScope.launch {
                try {
                    ctx.putCodedTombstones(
                        target = targetCopy,
                        seq = tombSeq,
                        seed = edSeedCopy,
                        skipLocalStore = true
                    )
                } catch (_: Exception) {
                } finally {
                    edSeedCopy.fill(0)
                }
            }
        } else {
            try {
                ctx.putCodedTombstones(
                    target = targetCopy,
                    seq = tombSeq,
                    seed = edSeedCopy,
                    skipLocalStore = true
                )
            } catch (_: Exception) {
            } finally {
                edSeedCopy.fill(0)
            }
        }
        return Pair(GroupSlotStepStatus.PROCESSED, updatedMemberAfterStep)
    }

    private suspend fun pollSingleGroupMemberSlotsInternal(
        groupId: String,
        myMemberIdBytes: ByteArray,
        groupIdBytes: ByteArray,
        member: GroupMemberEntity
    ): Boolean {
        var anyReceived = false
        var curMember = member
        var consecutive = 0
        var staleRetries = 0
        val receiverCodingEnabled = ctx.isRecordCodingEnabled()
        val liveProbeTimeoutMs = if (ctx.isLiveMainlineDht) 15_000L else 60_000L
        while (consecutive < 64) {
            val stateSnapshot = ctx.getGroupMemberStateLock(groupId).withLock {
                val refreshed = ctx.groupMemberDao?.getMember(groupId, curMember.memberId) ?: return@withLock null
                if (!refreshed.isActive || refreshed.rawChainKeyIn.all { b -> b == 0.toByte() }) {
                    return@withLock null
                }
                val curBitmap = SlidingWindowBitmap(refreshed.receivedBitmapBase, 1024, refreshed.receivedBitmap)
                val synced = if (curBitmap.isReceived(refreshed.counterIn)) {
                    advanceGroupMemberIncomingState(groupId, refreshed, curBitmap, receivedSlotCounter = null)
                } else {
                    refreshed
                }
                Pair(synced, ctx.groupMemberLastRekeyEpoch["${groupId}_${synced.memberId}"] ?: 0L)
            } ?: break

            curMember = stateSnapshot.first
            val expectedEpoch = stateSnapshot.second
            val capturedCounter = curMember.counterIn
            val expectedChainKey = curMember.rawChainKeyIn.copyOf()
            var individualSlot: RatchetChain.SlotParameters? = null
            try {
                val memberIdBytes = ctx.uuidStringToBytes(curMember.memberId)
                val slot = RatchetChain.deriveGroupRecipientSlot(
                    chainKey = expectedChainKey,
                    counter = capturedCounter,
                    groupId = groupIdBytes,
                    senderMemberId = memberIdBytes,
                    recipientMemberId = myMemberIdBytes
                ).also { individualSlot = it }

                val slotHex = CryptoUtils.toHex(slot.target)
                val minExpectedSeq = ctx.targetLastSeenSeq[slotHex] ?: -1L
                val item = ctx.getCodedRecord(
                    slot.target,
                    slot.edPrivateKeySeed,
                    skipLocalStore = false,
                    minSeq = minExpectedSeq,
                    discoveryEnabled = receiverCodingEnabled
                )
                if (item == null) {
                    val curBitmap = SlidingWindowBitmap(curMember.receivedBitmapBase, 1024, curMember.receivedBitmap)
                    val lookaheadSlots = RatchetChain.computeGroupLookaheadSlots(
                        startChainKey = expectedChainKey,
                        startCounter = capturedCounter,
                        groupId = groupIdBytes,
                        senderMemberId = memberIdBytes,
                        recipientMemberId = myMemberIdBytes,
                        windowSize = GROUP_POLL_LOOKAHEAD_WINDOW
                    ).drop(1)
                    val pendingLookahead = lookaheadSlots.filter { !curBitmap.isReceived(it.counter) }
                    try {
                        val (aliasItem, lookaheadHits) = coroutineScope {
                            val baseAliasDeferred = if (!receiverCodingEnabled) {
                                async {
                                    withTimeoutOrNull(liveProbeTimeoutMs) {
                                        ctx.getCodedRecord(
                                            slot.target,
                                            slot.edPrivateKeySeed,
                                            skipLocalStore = false,
                                            minSeq = minExpectedSeq,
                                            discoveryEnabled = true,
                                            skipBase = true
                                        )
                                    }
                                }
                            } else {
                                null
                            }
                            val lookaheadDeferreds = pendingLookahead.map { laSlot ->
                                async {
                                    val laItem = withTimeoutOrNull(liveProbeTimeoutMs) {
                                        val laHex = CryptoUtils.toHex(laSlot.target)
                                        val laMinSeq = ctx.targetLastSeenSeq[laHex] ?: -1L
                                        ctx.getCodedRecord(
                                            laSlot.target,
                                            laSlot.edPrivateKeySeed,
                                            skipLocalStore = false,
                                            minSeq = laMinSeq,
                                            discoveryEnabled = receiverCodingEnabled
                                        )
                                    }
                                    laSlot to laItem
                                }
                            }
                            baseAliasDeferred?.await() to lookaheadDeferreds.awaitAll()
                        }

                        var aliasStepStatus: GroupSlotStepStatus? = null
                        if (aliasItem != null) {
                            val (status, updatedMember) = ingestGroupSlotItem(
                                groupId = groupId,
                                groupIdBytes = groupIdBytes,
                                memberId = curMember.memberId,
                                memberIdBytes = memberIdBytes,
                                capturedCounter = capturedCounter,
                                expectedEpoch = expectedEpoch,
                                expectedChainKey = expectedChainKey,
                                slot = slot,
                                item = aliasItem
                            )
                            aliasStepStatus = status
                            if (status == GroupSlotStepStatus.STALE_RETRY) {
                                val nextMember = updatedMember ?: break
                                if (!nextMember.isActive || nextMember.rawChainKeyIn.all { b -> b == 0.toByte() }) {
                                    break
                                }
                                curMember = nextMember
                                if (++staleRetries > 5) break
                                continue
                            }
                            if (status == GroupSlotStepStatus.PROCESSED) {
                                curMember = updatedMember ?: curMember
                                anyReceived = true
                            }
                        }

                        for ((laSlot, laItem) in lookaheadHits.sortedBy { it.first.counter }) {
                            if (laItem == null || laSlot.counter < curMember.counterIn) continue
                            val laExpectedChainKey = curMember.rawChainKeyIn.copyOf()
                            val (status, updatedMember) = try {
                                ingestGroupSlotItem(
                                    groupId = groupId,
                                    groupIdBytes = groupIdBytes,
                                    memberId = curMember.memberId,
                                    memberIdBytes = memberIdBytes,
                                    capturedCounter = curMember.counterIn,
                                    expectedEpoch = expectedEpoch,
                                    expectedChainKey = laExpectedChainKey,
                                    slot = laSlot,
                                    item = laItem
                                )
                            } finally {
                                laExpectedChainKey.fill(0)
                            }
                            if (status == GroupSlotStepStatus.PROCESSED) {
                                anyReceived = true
                                if (updatedMember != null) {
                                    curMember = updatedMember
                                }
                            }
                        }

                        if (aliasStepStatus == GroupSlotStepStatus.PROCESSED) {
                            staleRetries = 0
                            consecutive++
                            continue
                        }
                        break
                    } finally {
                        lookaheadSlots.forEach { it.clearGroupSlot() }
                    }
                }

                val (stepStatus, updatedMemberAfterStep) = ingestGroupSlotItem(
                    groupId = groupId,
                    groupIdBytes = groupIdBytes,
                    memberId = curMember.memberId,
                    memberIdBytes = memberIdBytes,
                    capturedCounter = capturedCounter,
                    expectedEpoch = expectedEpoch,
                    expectedChainKey = expectedChainKey,
                    slot = slot,
                    item = item
                )

                if (stepStatus == GroupSlotStepStatus.STALE_RETRY) {
                    val nextMember = updatedMemberAfterStep ?: break
                    if (!nextMember.isActive || nextMember.rawChainKeyIn.all { b -> b == 0.toByte() }) {
                        break
                    }
                    curMember = nextMember
                    if (++staleRetries > 5) break
                    continue
                }
                if (stepStatus == GroupSlotStepStatus.FAILED) {
                    break
                }

                curMember = updatedMemberAfterStep ?: curMember
                anyReceived = true
                staleRetries = 0
                consecutive++
            } finally {
                individualSlot?.clearGroupSlot()
                expectedChainKey.fill(0)
            }
        }
        return anyReceived
    }

    private suspend fun pollGroupContactsConcurrently(members: List<GroupMemberEntity>) {
        val contactIds = members.mapNotNull { it.contactId }.distinct()
        if (contactIds.isEmpty()) return
        coroutineScope {
            contactIds.map { cId ->
                async {
                    try {
                        if (ctx.isLiveMainlineDht) {
                            withTimeoutOrNull(20_000L) {
                                ctx.directMessageRepo.pollContactIncoming(cId)
                            }
                        } else {
                            ctx.directMessageRepo.pollContactIncoming(cId)
                        }
                    } catch (_: Exception) {}
                }
            }.awaitAll()
        }
    }

    /**
     * Polls direct contacts of `groupId` for pending group controls, relays any missing member
     * keys, and polls each active member's incoming per-recipient group slots.
     */
    suspend fun pollGroupIncoming(groupId: String): Boolean = withContext(Dispatchers.IO) {
        withTimeoutOrNull(if (ctx.isFastLocalTestbedMode) 25_000L else 50_000L) {
            val group = ctx.groupDao?.getGroupById(groupId) ?: return@withTimeoutOrNull false
            val initialMembers = ctx.groupMemberDao?.getMembersForGroup(groupId) ?: return@withTimeoutOrNull false
            val groupIdBytes = ctx.uuidStringToBytes(groupId)
            val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)

            val initialMissingKeys = initialMembers.any {
                it.memberId != group.myMemberId && it.isActive && it.rawChainKeyIn.all { b -> b == 0.toByte() }
            }
            pollGroupContactsConcurrently(initialMembers)
            if (initialMissingKeys) {
                relayMissingGroupKeys(groupId, force = false)
            }

            val members = ctx.groupMemberDao.getMembersForGroup(groupId)
            val allActiveMembers = members.filter { it.isActive }
            val allKeysReady = allActiveMembers.isNotEmpty() && allActiveMembers.all { !it.rawChainKeyIn.all { b -> b == 0.toByte() } }
            if (allKeysReady) {
                ctx.logI("GroupKeySync", "GroupKeySync: All ${allActiveMembers.size} member keys synchronized for group=$groupId")
            }

            pollGroupMembersSlotsInternal(
                groupId = groupId,
                myMemberId = group.myMemberId,
                myMemberIdBytes = myMemberIdBytes,
                groupIdBytes = groupIdBytes,
                members = members
            )
        } ?: false
    }

    /** Concurrently polls incoming frames across all active groups. */
    suspend fun pollAllGroupsIncoming(): List<Boolean> = coroutineScope {
        val groups = ctx.groupDao?.getAllActiveGroups() ?: emptyList()
        groups.map { group ->
            async {
                pollGroupIncoming(group.groupId)
            }
        }.awaitAll()
    }

    /**
     * Broadcasts our current sender key and epoch for `groupId` to active members via Type `0x06`
     * rekey frames unless an invite is already pending or the epoch was already broadcast.
     */
    suspend fun broadcastMyGroupSenderKey(groupId: String) = withContext(Dispatchers.IO) {
        if (ctx.activeGroupCreations.contains(groupId)) return@withContext
        val group = ctx.groupDao?.getGroupById(groupId) ?: return@withContext
        if (!group.isActive) return@withContext
        val members = ctx.groupMemberDao?.getMembersForGroup(groupId)?.filter { it.isActive && it.contactId != null } ?: emptyList()
        val groupIdBytes = ctx.uuidStringToBytes(groupId)
        val myMemberIdBytes = ctx.uuidStringToBytes(group.myMemberId)
        for (member in members) {
            val contactId = member.contactId ?: continue
            val broadcastCacheKey = "${groupId}_${contactId}"
            if (ctx.broadcastedGroupSenderKeyEpochs[broadcastCacheKey] == group.groupEpoch && group.myCounterOut == 0) {
                continue
            }
            val hasPendingInvite = ctx.pendingGroupControls.values.any {
                it.groupId == groupId && it.contactId == contactId && it.controlSubType == BinaryFrameCodec.GROUP_SUBTYPE_INVITE
            } || ctx.deferredGroupControls[contactId]?.any {
                it is ChatRepositoryContext.DeferredGroupControlAction.Invite && it.groupId == groupId
            } == true
            if (hasPendingInvite) {
                ctx.logI("GroupKeySync", "Skipping broadcastMyGroupSenderKey to $contactId: invite still pending")
                continue
            }
            try {
                val sent = sendGroupControlRekeyOrInvite(
                    contactId = contactId,
                    controlSubType = BinaryFrameCodec.GROUP_SUBTYPE_REKEY,
                    groupIdBytes = groupIdBytes,
                    groupEpoch = group.groupEpoch,
                    myMemberIdBytes = myMemberIdBytes,
                    myChainKeyOut = group.rawMyChainKeyOut,
                    currentCounter = group.myCounterOut.toLong(),
                    groupName = group.rawGroupName
                )
                if (sent) {
                    ctx.broadcastedGroupSenderKeyEpochs[broadcastCacheKey] = group.groupEpoch
                }
            } catch (_: Exception) {}
        }
    }

    /** Returns per-recipient publication and delivery confirmation rows for outgoing group `messageId`. */
    suspend fun getGroupRecipientDeliveries(messageId: Long): List<GroupRecipientDeliveryEntity> = withContext(Dispatchers.IO) {
        ctx.database?.groupRecipientDeliveryDao()?.getForMessage(messageId) ?: emptyList()
    }

    /**
     * Marks `recipientMemberId` as confirmed `DELIVERED` for `messageId`, removes that recipient's
     * outbox records, and promotes the parent message to `DELIVERED` only when every recipient confirms.
     */
    suspend fun confirmGroupRecipientDelivery(
        messageId: Long,
        recipientMemberId: String,
        confirmedAtMs: Long = System.currentTimeMillis()
    ): Boolean = withContext(Dispatchers.IO) {
        val db = ctx.database ?: return@withContext false
        val deliveryDao = db.groupRecipientDeliveryDao()
        val outboxDao = db.dhtOutboxDao()
        var allDelivered = false
        db.withTransaction {
            deliveryDao.markRecipientDelivered(messageId, recipientMemberId, confirmedAtMs)
            outboxDao.deleteForMessageRecipient(messageId, recipientMemberId)
            val total = deliveryDao.countForMessage(messageId)
            val undelivered = deliveryDao.countUndeliveredForMessage(messageId)
            if (total > 0 && undelivered == 0) {
                outboxDao.markGroupDelivered(messageId)
                allDelivered = true
            }
        }
        allDelivered
    }

    /**
     * Checks unconfirmed published group recipients for Ed25519-signed post-receipt tombstones
     * (`seq > shardRow.seq` with modified payload) across all logical frames for each recipient.
     */
    suspend fun checkGroupRecipientDeliveries(groupId: String): Int = withContext(Dispatchers.IO) {
        val db = ctx.database ?: return@withContext 0
        val deliveryDao = db.groupRecipientDeliveryDao()
        val outboxDao = db.dhtOutboxDao()
        val unconfirmed = deliveryDao.getUnconfirmedPublishedForGroup(groupId)
        if (unconfirmed.isEmpty()) return@withContext 0
        var confirmedCount = 0
        val now = System.currentTimeMillis()
        for (row in unconfirmed) {
            val outboxRows = outboxDao.getOutboxRecordsForMessageRecipient(row.messageId, row.recipientMemberId)
            if (outboxRows.isEmpty()) continue
            val recipientConfirmed = try {
                val byLogicalFrame = outboxRows.groupBy { it.id.replace(SHARD_SUFFIX_REGEX, "") }
                byLogicalFrame.values.all { shardRows ->
                    var frameConfirmed = false
                    for (shardRow in shardRows) {
                        val item = try {
                            ctx.dhtLeafNode.getMutable(
                                target = shardRow.target,
                                skipLocalStore = true,
                                minSeq = shardRow.seq
                            )
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            null
                        } ?: continue
                        if (item.seq > shardRow.seq &&
                            !item.v.contentEquals(shardRow.value.raw) &&
                            item.k.contentEquals(shardRow.publicKey) &&
                            item.sig.size == 64 &&
                            Ed25519Engine.verify(
                                item.k,
                                Bencode.encodeBep44SignData(item.v, item.seq, item.salt),
                                item.sig
                            )
                        ) {
                            val slotHex = CryptoUtils.toHex(shardRow.target)
                            ctx.targetLastSeenSeq[slotHex] = maxOf(ctx.targetLastSeenSeq[slotHex] ?: 0L, item.seq)
                            frameConfirmed = true
                            break
                        }
                    }
                    frameConfirmed
                }
            } finally {
                outboxRows.forEach { it.value.zeroSensitiveMemory() }
            }
            if (recipientConfirmed) {
                confirmGroupRecipientDelivery(row.messageId, row.recipientMemberId, now)
                confirmedCount++
            }
        }
        confirmedCount
    }
}
