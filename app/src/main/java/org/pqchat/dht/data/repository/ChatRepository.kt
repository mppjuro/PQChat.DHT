package org.pqchat.dht.data.repository

import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ChunkDao
import org.pqchat.dht.data.db.ContactDao
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.GroupDao
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberDao
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.data.db.MessageDao
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.PendingRekeyOfferDao
import org.pqchat.dht.data.db.PollDao
import org.pqchat.dht.data.db.PollEntity
import org.pqchat.dht.data.db.PollVoteEntity
import org.pqchat.dht.data.db.RestoredPeer
import org.pqchat.dht.data.db.SkippedKeyDao
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.StegoIdentityBackup.ContactBackupRecord
import org.pqchat.dht.media.voice.VoiceSegmentAssembler
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.traffic.BlindRepublishPool
import org.pqchat.dht.traffic.DecoyTargetPool
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PendingAckQueue
import org.pqchat.dht.traffic.PollingWorker
import org.pqchat.dht.traffic.RepublishPolicy
import java.io.Closeable
import java.util.Random
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Coordinating facade over single-responsibility domain repositories ([HandshakeRepository],
 * [DirectMessageRepository], [GroupChatRepository], [MediaTransferRepository], and
 * [RepublishAndPollingCoordinator]). Preserves backwards-compatible public and internal APIs
 * while isolating protocol logic and concurrency state cleanly by domain.
 */
class ChatRepository(
    val contactDao: ContactDao,
    val messageDao: MessageDao,
    val chunkDao: ChunkDao,
    val pendingRekeyOfferDao: PendingRekeyOfferDao?,
    val skippedKeyDao: SkippedKeyDao? = null,
    val dhtLeafNode: DhtClient,
    val pendingAckQueue: PendingAckQueue = PendingAckQueue(),
    val decoyTargetPool: DecoyTargetPool = DecoyTargetPool.defaultInstance,
    val blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance,
    val outboundPoissonQueue: OutboundPoissonQueue = OutboundPoissonQueue(),
    isStrictPoissonShapingEnabled: Boolean = false,
    strictPoissonShapingEnabledProvider: (() -> Boolean)? = null,
    isReadReceiptsEnabled: Boolean = true,
    readReceiptsEnabledProvider: (() -> Boolean)? = null,
    researchTelemetryProvider: (() -> ResearchTelemetryManager?)? = {
        try {
            org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager
        } catch (_: Throwable) {
            null
        }
    },
    val groupDao: GroupDao? = null,
    val groupMemberDao: GroupMemberDao? = null,
    val pollDao: PollDao? = null,
    settingsManager: AppSettingsManager? = null,
    pollBatchRandom: Random = CryptoUtils.secureRandom,
    database: AppDatabase? = null
) : Closeable {

    private val restoredPeerDao = database?.restoredPeerDao()
    private val backupContactImporter = database?.let { BackupContactImporter(it, it.restoredPeerDao()) }

    private val ctx = ChatRepositoryContext(
        contactDao = contactDao,
        messageDao = messageDao,
        chunkDao = chunkDao,
        pendingRekeyOfferDao = pendingRekeyOfferDao,
        skippedKeyDao = skippedKeyDao,
        dhtLeafNode = dhtLeafNode,
        pendingAckQueue = pendingAckQueue,
        decoyTargetPool = decoyTargetPool,
        blindRepublishPool = blindRepublishPool,
        outboundPoissonQueue = outboundPoissonQueue,
        isStrictPoissonShapingEnabled = isStrictPoissonShapingEnabled,
        strictPoissonShapingEnabledProvider = strictPoissonShapingEnabledProvider,
        isReadReceiptsEnabled = isReadReceiptsEnabled,
        readReceiptsEnabledProvider = readReceiptsEnabledProvider,
        researchTelemetryProvider = researchTelemetryProvider,
        groupDao = groupDao,
        groupMemberDao = groupMemberDao,
        pollDao = pollDao,
        settingsManager = settingsManager,
        pollBatchRandom = pollBatchRandom,
        database = database
    )

    private val handshakeRepo = HandshakeRepository(ctx)
    private val mediaTransferRepo = MediaTransferRepository(ctx)
    private val directMessageRepo = DirectMessageRepository(ctx)
    private val groupChatRepo = GroupChatRepository(ctx)
    private val pollingCoordinator = RepublishAndPollingCoordinator(ctx)

    init {
        ctx.handshakeRepo = handshakeRepo
        ctx.mediaTransferRepo = mediaTransferRepo
        ctx.directMessageRepo = directMessageRepo
        ctx.groupChatRepo = groupChatRepo
        ctx.pollingCoordinator = pollingCoordinator

        ctx.repositoryScope.launch {
            loadPendingTransfersProgress()
            ctx.outboxPublisher.pushDue()
        }
    }

    constructor(
        contactDao: ContactDao,
        messageDao: MessageDao,
        chunkDao: ChunkDao,
        dhtLeafNode: DhtClient
    ) : this(contactDao, messageDao, chunkDao, null, null, dhtLeafNode, PendingAckQueue())

    constructor(
        contactDao: ContactDao,
        messageDao: MessageDao,
        chunkDao: ChunkDao,
        pendingRekeyOfferDao: PendingRekeyOfferDao?,
        dhtLeafNode: DhtClient
    ) : this(contactDao, messageDao, chunkDao, pendingRekeyOfferDao, null, dhtLeafNode, PendingAckQueue())

    constructor(
        contactDao: ContactDao,
        messageDao: MessageDao,
        chunkDao: ChunkDao,
        dhtLeafNode: DhtClient,
        pendingAckQueue: PendingAckQueue
    ) : this(contactDao, messageDao, chunkDao, null, null, dhtLeafNode, pendingAckQueue)

    constructor(
        database: AppDatabase,
        dhtLeafNode: DhtClient,
        pendingAckQueue: PendingAckQueue = PendingAckQueue(),
        decoyTargetPool: DecoyTargetPool = DecoyTargetPool.defaultInstance,
        blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance,
        outboundPoissonQueue: OutboundPoissonQueue = OutboundPoissonQueue(),
        isStrictPoissonShapingEnabled: Boolean = false,
        strictPoissonShapingEnabledProvider: (() -> Boolean)? = null,
        settingsManager: AppSettingsManager? = null
    ) : this(
        database.contactDao(),
        database.messageDao(),
        database.chunkDao(),
        database.pendingRekeyOfferDao(),
        database.skippedKeyDao(),
        dhtLeafNode,
        pendingAckQueue,
        decoyTargetPool,
        blindRepublishPool,
        outboundPoissonQueue,
        isStrictPoissonShapingEnabled,
        strictPoissonShapingEnabledProvider,
        groupDao = database.groupDao(),
        groupMemberDao = database.groupMemberDao(),
        pollDao = database.pollDao(),
        settingsManager = settingsManager,
        database = database
    )

    var isStrictPoissonShapingEnabled: Boolean
        get() = ctx.isStrictPoissonShapingEnabled
        set(value) { ctx.isStrictPoissonShapingEnabled = value }

    var strictPoissonShapingEnabledProvider: (() -> Boolean)?
        get() = ctx.strictPoissonShapingEnabledProvider
        set(value) { ctx.strictPoissonShapingEnabledProvider = value }

    var isReadReceiptsEnabled: Boolean
        get() = ctx.isReadReceiptsEnabled
        set(value) { ctx.isReadReceiptsEnabled = value }

    var readReceiptsEnabledProvider: (() -> Boolean)?
        get() = ctx.readReceiptsEnabledProvider
        set(value) { ctx.readReceiptsEnabledProvider = value }

    var researchTelemetryProvider: (() -> ResearchTelemetryManager?)?
        get() = ctx.researchTelemetryProvider
        set(value) { ctx.researchTelemetryProvider = value }

    var settingsManager: AppSettingsManager?
        get() = ctx.settingsManager
        set(value) {
            ctx.settingsManager = value
            ctx.loadPersistedRevocations()
        }

    var pollBatchRandom: Random
        get() = ctx.pollBatchRandom
        set(value) { ctx.pollBatchRandom = value }

    val researchTelemetry: ResearchTelemetryManager?
        get() = ctx.researchTelemetry

    var decoyGetRatio: Double
        get() = ctx.decoyGetRatio
        set(value) { ctx.decoyGetRatio = value }

    var enableDecoyGets: Boolean
        get() = ctx.enableDecoyGets
        set(value) { ctx.enableDecoyGets = value }

    var delayedPutMaxMs: Long
        get() = ctx.delayedPutMaxMs
        set(value) { ctx.delayedPutMaxMs = value }

    var decoyPutSlotsCount: Int
        get() = ctx.decoyPutSlotsCount
        set(value) { ctx.decoyPutSlotsCount = value }

    var pollBatchSize: Int
        get() = ctx.pollBatchSize
        set(value) { ctx.pollBatchSize = value }

    var pollLookaheadWindowSize: Int
        get() = ctx.pollLookaheadWindowSize
        set(value) { ctx.pollLookaheadWindowSize = value }

    var intraBatchJitterMinMs: Long
        get() = ctx.intraBatchJitterMinMs
        set(value) { ctx.intraBatchJitterMinMs = value }

    var intraBatchJitterMaxMs: Long
        get() = ctx.intraBatchJitterMaxMs
        set(value) { ctx.intraBatchJitterMaxMs = value }

    var onIncomingMessageDelivered: ((contactId: String, textContent: String, isImage: Boolean) -> Unit)?
        get() = ctx.onIncomingMessageDelivered
        set(value) { ctx.onIncomingMessageDelivered = value }

    var onRepublishTaskUpdated: (() -> Unit)?
        get() = ctx.onRepublishTaskUpdated
        set(value) { ctx.onRepublishTaskUpdated = value }

    var isFastTestMode: Boolean
        get() = ctx.isFastTestMode
        set(value) { ctx.isFastTestMode = value }

    val canaryQueue: ConcurrentLinkedQueue<OutboundPoissonFrame>
        get() = ctx.canaryQueue

    val targetLastSeenSeq: ConcurrentHashMap<String, Long>
        get() = ctx.targetLastSeenSeq

    val rekeyInProgressContacts: StateFlow<Set<String>>
        get() = ctx.rekeyInProgressContacts

    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>>
        get() = ctx.verifiedRevocationAlerts

    fun isIdentifierRevoked(identifier: String): Boolean = ctx.isIdentifierRevoked(identifier)

    fun getRevocationAlert(identifier: String): KeyRevocationManager.VerifiedRevocationAlert? =
        ctx.getRevocationAlert(identifier)

    fun registerContactOfflineMasterKey(identifier: String, publicKey: ByteArray) {
        ctx.keyRevocationManager.registerPinnedOfflineMasterKey(identifier, publicKey)
        ctx.settingsManager?.setPeerOfflineMasterKeyHex(identifier, CryptoUtils.toHex(publicKey))
    }

    suspend fun sendKeyRevocationFrame(
        contactId: String,
        revokedIdentifier: String = contactId,
        reasonCode: Byte = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
        offlineMasterSeed: ByteArray,
        compromisedIdentityHash: ByteArray = CryptoUtils.sha256(revokedIdentifier.toByteArray(Charsets.UTF_8)),
        groupId: String? = null,
        note: String = ""
    ): Boolean = directMessageRepo.sendKeyRevocationFrame(
        contactId = contactId,
        revokedIdentifier = revokedIdentifier,
        reasonCode = reasonCode,
        offlineMasterSeed = offlineMasterSeed,
        compromisedIdentityHash = compromisedIdentityHash,
        groupId = groupId,
        note = note
    )

    suspend fun broadcastGroupKeyRevocation(
        groupId: String,
        revokedMemberId: String,
        revokedContactId: String? = null,
        reasonCode: Byte = BinaryFrameCodec.REVOCATION_REASON_GROUP_MEMBER_REJECTED,
        offlineMasterSeed: ByteArray,
        compromisedIdentityHash: ByteArray = CryptoUtils.sha256(revokedMemberId.toByteArray(Charsets.UTF_8)),
        note: String = ""
    ): Boolean = groupChatRepo.broadcastGroupKeyRevocation(
        groupId = groupId,
        revokedMemberId = revokedMemberId,
        revokedContactId = revokedContactId,
        reasonCode = reasonCode,
        offlineMasterSeed = offlineMasterSeed,
        compromisedIdentityHash = compromisedIdentityHash,
        note = note
    )

    fun clearRevocationAfterQrRehandshake(contactId: String) {
        ctx.clearRevocationForContact(contactId)
        ctx.keyRevocationManager.clearVerifiedRevokedEpoch(contactId)
    }

    val voiceSegmentAssembler: VoiceSegmentAssembler
        get() = ctx.voiceSegmentAssembler

    val imageDownloadProgress: StateFlow<Map<String, ImageDownloadProgress>>
        get() = ctx.imageDownloadProgress

    val pendingPreWarmQueue: ConcurrentLinkedDeque<ByteArray>
        get() = ctx.pendingPreWarmQueue

    data class ImageDownloadProgress(
        val transferId: String,
        val contactId: String,
        val seqNum: Int,
        val receivedChunks: Int,
        val totalChunks: Int
    ) {
        val progressFraction: Float get() = if (totalChunks > 0) receivedChunks.toFloat() / totalChunks else 0f
        val progressPercent: Int get() = (progressFraction * 100).toInt()
    }

    data class PendingGroupControlRecord(
        val taskId: Long,
        val groupId: String,
        val contactId: String,
        val controlSubType: Byte,
        val groupEpoch: Long,
        val targetAck: ByteArray,
        val ackRatchetKey: ByteArray,
        val seqNum: Int,
        val slotTarget: ByteArray,
        val slotEdSeed: ByteArray,
        val payload: ByteArray,
        val timestamp: Long = System.currentTimeMillis(),
        var lastRepublishedTimestamp: Long = 0L,
        var currentAttempts: Int = 0
    )

    data class CachedGroupOutboundFrame(
        val target: ByteArray,
        val frame: ByteArray,
        val signingKey: ByteArray,
        val timestamp: Long,
        @Volatile var lastRepublishAt: Long = timestamp
    )

    fun isStrictPoissonShaping(): Boolean = ctx.isStrictPoissonShaping()
    fun areReadReceiptsEnabled(): Boolean = ctx.areReadReceiptsEnabled()
    fun pollPendingSafetyCanary(): OutboundPoissonFrame? = ctx.pollPendingSafetyCanary()
    fun getContactMutex(contactId: String): Mutex = ctx.getContactMutex(contactId)
    fun getGroupMutex(groupId: String): Mutex = ctx.getGroupMutex(groupId)

    // Handshake & contact delegates
    fun getAllContactsFlow(): Flow<List<ContactEntity>> = handshakeRepo.getAllContactsFlow()
    fun getRestoredPeersFlow(): Flow<List<RestoredPeer>> = restoredPeerDao?.observe() ?: flowOf(emptyList())
    suspend fun importBackupContacts(contacts: List<ContactBackupRecord>): Int =
        if (contacts.isEmpty()) 0 else checkNotNull(backupContactImporter).importContacts(contacts)
    suspend fun completeRestoredPeerPairing(contact: ContactEntity): Boolean =
        checkNotNull(backupContactImporter).completePairing(contact)
    suspend fun addContact(contact: ContactEntity) = handshakeRepo.addContact(contact)
    suspend fun ensureSelfNotesContactExists() = handshakeRepo.ensureSelfNotesContactExists()
    suspend fun getContact(contactId: String): ContactEntity? = handshakeRepo.getContact(contactId)
    suspend fun setContactVerified(contactId: String, isVerified: Boolean) = handshakeRepo.setContactVerified(contactId, isVerified)
    suspend fun updateContactName(contactId: String, newName: String) = handshakeRepo.updateContactName(contactId, newName)
    fun isRekeyPendingFlow(contactId: String): Flow<Boolean> = handshakeRepo.isRekeyPendingFlow(contactId)
    suspend fun initiateRekey(contactId: String): Boolean = handshakeRepo.initiateRekey(contactId)
    suspend fun publishRatchetResyncBeacon(contactId: String, includeRekeyOffer: Boolean = false): Boolean =
        handshakeRepo.publishRatchetResyncBeacon(contactId, includeRekeyOffer)
    suspend fun pollRatchetResyncFallback(contactId: String): Boolean =
        handshakeRepo.pollRatchetResyncFallback(contactId)

    // Media & chunk transfer delegates
    suspend fun loadPendingTransfersProgress() = mediaTransferRepo.loadPendingTransfersProgress()
    suspend fun sendVoiceNote(
        contactId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = mediaTransferRepo.sendVoiceNote(contactId, pcm16Samples, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendVoiceNote(
        contactId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = mediaTransferRepo.sendVoiceNote(contactId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendImagePayload(
        contactId: String,
        rawBytes: ByteArray,
        coding: org.pqchat.dht.data.settings.AttachmentCoding =
            ctx.settingsManager?.attachmentCoding?.value ?: org.pqchat.dht.data.settings.AttachmentCoding.OFF
    ): Boolean = mediaTransferRepo.sendImagePayload(contactId, rawBytes, coding)
    suspend fun resumePendingChunkTransfers(contactId: String): Boolean =
        mediaTransferRepo.resumePendingChunkTransfers(contactId)

    // Direct messaging delegates
    fun getMessagesFlow(contactId: String): Flow<List<MessageEntity>> = directMessageRepo.getMessagesFlow(contactId)
    suspend fun triggerSafetyCanary(triggerReason: Byte, latitude: Double = 0.0, longitude: Double = 0.0, customNote: String? = null): Int =
        directMessageRepo.triggerSafetyCanary(triggerReason, latitude, longitude, customNote)
    suspend fun checkAndTriggerDeadManSwitch(): Boolean = directMessageRepo.checkAndTriggerDeadManSwitch()
    suspend fun sendTextMessage(
        contactId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = directMessageRepo.sendTextMessage(contactId, text, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendReaction(contactId: String, targetMessage: MessageEntity, emoji: String): Boolean =
        directMessageRepo.sendReaction(contactId, targetMessage, emoji)
    suspend fun sendReaction(contactId: String, targetSeqEpoch: Int, targetSeqNum: Int, emoji: String): Boolean =
        directMessageRepo.sendReaction(contactId, targetSeqEpoch, targetSeqNum, emoji)
    suspend fun sendLocationPin(
        contactId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = directMessageRepo.sendLocationPin(contactId, latitude, longitude, altitude, accuracy, note, ephemeralTtlSeconds)
    suspend fun sendCompressedMicroDoc(contactId: String, title: String, markdownBody: String, ephemeralTtlSeconds: Long = 0L): Boolean =
        directMessageRepo.sendCompressedMicroDoc(contactId, title, markdownBody, ephemeralTtlSeconds)
    suspend fun sendVectorSketch(
        contactId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = directMessageRepo.sendVectorSketch(contactId, sketch, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendContactIntroducer(contactId: String, introducedName: String, qrPayload: ByteArray): Boolean =
        directMessageRepo.sendContactIntroducer(contactId, introducedName, qrPayload)
    suspend fun drainOutbox(contactId: String, force: Boolean = false): Int = directMessageRepo.drainOutbox(contactId, force)
    suspend fun drainAllOutboxes(force: Boolean = false): Int = directMessageRepo.drainAllOutboxes(force)
    suspend fun pollContactIncoming(contactId: String): Boolean = directMessageRepo.pollContactIncoming(contactId)
    internal suspend fun pollPendingSkippedKeys(contactId: String): Boolean = directMessageRepo.pollPendingSkippedKeys(contactId)
    fun triggerLookaheadWindowAsync(contactId: String): Job = directMessageRepo.triggerLookaheadWindowAsync(contactId)
    suspend fun checkLookaheadWindow(contactId: String) = directMessageRepo.checkLookaheadWindow(contactId)
    suspend fun processIncomingItem(contactId: String, slot: RatchetChain.SlotParameters, item: DhtLeafNode.MutableItem, isSelf: Boolean): Boolean =
        directMessageRepo.processIncomingItem(contactId, slot, item, isSelf)
    suspend fun resendMessage(messageId: Long): Boolean = directMessageRepo.resendMessage(messageId)
    suspend fun markIncomingMessagesAsRead(contactId: String) = directMessageRepo.markIncomingMessagesAsRead(contactId)
    suspend fun purgeExpiredMessages(now: Long = System.currentTimeMillis()): Int = directMessageRepo.purgeExpiredMessages(now)
    suspend fun purgeSingleExpiredMessage(msg: MessageEntity) = directMessageRepo.purgeSingleExpiredMessage(msg)

    // Group chat delegates
    fun getAllGroupsFlow(): Flow<List<GroupEntity>> = groupChatRepo.getAllGroupsFlow()
    fun getGroupMembersFlow(groupId: String): Flow<List<GroupMemberEntity>> = groupChatRepo.getGroupMembersFlow(groupId)
    suspend fun getGroup(groupId: String): GroupEntity? = groupChatRepo.getGroup(groupId)
    suspend fun getGroupMembers(groupId: String): List<GroupMemberEntity> = groupChatRepo.getGroupMembers(groupId)
    fun getPollFlow(pollId: String): Flow<PollEntity?> = groupChatRepo.getPollFlow(pollId)
    fun getPollVotesFlow(pollId: String): Flow<List<PollVoteEntity>> = groupChatRepo.getPollVotesFlow(pollId)
    fun getPollsForGroupFlow(groupId: String): Flow<List<PollEntity>> = groupChatRepo.getPollsForGroupFlow(groupId)
    suspend fun getPoll(pollId: String): PollEntity? = groupChatRepo.getPoll(pollId)
    suspend fun getVotesForPoll(pollId: String): List<PollVoteEntity> = groupChatRepo.getVotesForPoll(pollId)
    suspend fun createGroup(groupName: String, invitedContactIds: List<String>): GroupEntity =
        groupChatRepo.createGroup(groupName, invitedContactIds)
    internal fun deriveSealedInviteWrappingKey(ratchetMsgKey: ByteArray): ByteArray =
        groupChatRepo.deriveSealedInviteWrappingKey(ratchetMsgKey)
    suspend fun sendSealedGroupInvite(
        contactId: String,
        groupId: String,
        recipientMemberId: String = UUID.randomUUID().toString(),
        dhtChannelSalt: ByteArray = CryptoUtils.secureRandomBytes(BinaryFrameCodec.SEALED_INVITE_SALT_SIZE),
        dhtReplicationK: Int = dhtLeafNode.replicationK.coerceIn(1, 64),
        dhtTtlHours: Int = 48,
        dhtTransportFlags: Byte = BinaryFrameCodec.SEALED_INVITE_TRANSPORT_DUAL_STACK,
        dhtBootstrapHint: String = ""
    ): Boolean = groupChatRepo.sendSealedGroupInvite(
        contactId,
        groupId,
        recipientMemberId,
        dhtChannelSalt,
        dhtReplicationK,
        dhtTtlHours,
        dhtTransportFlags,
        dhtBootstrapHint
    )
    suspend fun processIncomingSealedGroupInvite(
        contactId: String,
        invite: BinaryFrameCodec.DecodedPayload.SealedGroupInvite,
        ratchetMsgKey: ByteArray
    ): Boolean = groupChatRepo.processIncomingSealedGroupInvite(contactId, invite, ratchetMsgKey)
    suspend fun retransmitGroupInviteToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupInviteToOfflineMember(groupId, memberContactId)
    suspend fun retransmitGroupRekeyToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupRekeyToOfflineMember(groupId, memberContactId)
    suspend fun retransmitGroupKeysBundleToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupKeysBundleToOfflineMember(groupId, memberContactId)
    suspend fun retransmitGroupControlToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupControlToOfflineMember(groupId, memberContactId)
    suspend fun retransmitUnconfirmedGroupControls(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = groupChatRepo.retransmitUnconfirmedGroupControls(policy, currentTimeMs)
    suspend fun relayMissingGroupKeys(groupId: String, force: Boolean = false, currentLockedContactId: String? = null) =
        groupChatRepo.relayMissingGroupKeys(groupId, force, currentLockedContactId)
    suspend fun processIncomingGroupControl(contactId: String, control: BinaryFrameCodec.DecodedPayload.GroupControl) =
        groupChatRepo.processIncomingGroupControl(contactId, control)
    suspend fun sendGroupMessage(
        groupId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupMessage(groupId, text, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendGroupReaction(groupId: String, targetMessage: MessageEntity, emoji: String): Boolean =
        groupChatRepo.sendGroupReaction(groupId, targetMessage, emoji)
    suspend fun sendGroupReaction(groupId: String, targetSeqEpoch: Int, targetSeqNum: Int, emoji: String): Boolean =
        groupChatRepo.sendGroupReaction(groupId, targetSeqEpoch, targetSeqNum, emoji)
    suspend fun sendGroupLocationPin(
        groupId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = groupChatRepo.sendGroupLocationPin(groupId, latitude, longitude, altitude, accuracy, note, ephemeralTtlSeconds)
    suspend fun sendGroupCompressedMicroDoc(groupId: String, title: String, markdownBody: String, ephemeralTtlSeconds: Long = 0L): Boolean =
        groupChatRepo.sendGroupCompressedMicroDoc(groupId, title, markdownBody, ephemeralTtlSeconds)
    suspend fun sendGroupVectorSketch(
        groupId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVectorSketch(groupId, sketch, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendGroupVoiceNote(
        groupId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVoiceNote(groupId, pcm16Samples, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun sendGroupVoiceNote(
        groupId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVoiceNote(groupId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    suspend fun createGroupPoll(groupId: String, question: String, options: List<String>, isMultiChoice: Boolean, durationHours: Int = 24): String? =
        groupChatRepo.createGroupPoll(groupId, question, options, isMultiChoice, durationHours)
    suspend fun voteGroupPoll(groupId: String, pollId: String, selectedBitmask: Int): Boolean =
        groupChatRepo.voteGroupPoll(groupId, pollId, selectedBitmask)
    suspend fun closeGroupPoll(groupId: String, pollId: String): Boolean =
        groupChatRepo.closeGroupPoll(groupId, pollId)
    suspend fun rotateGroupSenderKey(groupId: String): Boolean = groupChatRepo.rotateGroupSenderKey(groupId)
    suspend fun leaveGroup(groupId: String): Boolean = groupChatRepo.leaveGroup(groupId)
    suspend fun republishRecentGroupMessages(
        groupId: String,
        force: Boolean = false,
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int =
        groupChatRepo.republishRecentGroupMessages(groupId, force, currentTimeMs)
    suspend fun pollGroupIncoming(groupId: String): Boolean = groupChatRepo.pollGroupIncoming(groupId)
    suspend fun pollAllGroupsIncoming(): List<Boolean> = groupChatRepo.pollAllGroupsIncoming()
    suspend fun broadcastMyGroupSenderKey(groupId: String) = groupChatRepo.broadcastMyGroupSenderKey(groupId)

    // Republish, cover-traffic, & polling coordinator delegates
    suspend fun markMessageExpiredOffline(messageId: Long) = pollingCoordinator.markMessageExpiredOffline(messageId)
    suspend fun expireOutdatedPendingMessages(maxTtlMs: Long, currentTimeMs: Long = System.currentTimeMillis()): List<Long> =
        pollingCoordinator.expireOutdatedPendingMessages(maxTtlMs, currentTimeMs)
    internal suspend fun publishDecoyPutSlots(count: Int) = pollingCoordinator.publishDecoyPutSlots(count)
    internal fun computeDecoyGetCount(ratio: Double): Int = pollingCoordinator.computeDecoyGetCount(ratio)
    internal suspend fun collectExpiringAndPastTargets(contactId: String?): List<ByteArray> =
        pollingCoordinator.collectExpiringAndPastTargets(contactId)
    suspend fun executeDecoyGets(contactId: String? = null): Int = pollingCoordinator.executeDecoyGets(contactId)
    fun harvestUndecryptableItem(target: ByteArray, item: DhtLeafNode.MutableItem) =
        pollingCoordinator.harvestUndecryptableItem(target, item)
    fun getPendingGroupControls(): List<PendingGroupControlRecord> = pollingCoordinator.getPendingGroupControls()
    fun getPendingGroupControlCount(): Int = pollingCoordinator.getPendingGroupControlCount()
    fun clearPendingGroupControls() = pollingCoordinator.clearPendingGroupControls()
    suspend fun checkPendingGroupControlAcks(contactId: String? = null): Int =
        pollingCoordinator.checkPendingGroupControlAcks(contactId)
    suspend fun checkPendingAcks(contactId: String? = null): Int = pollingCoordinator.checkPendingAcks(contactId)
    suspend fun processPiggybackedAck(contactId: String, lastReceivedSeq: Int) =
        pollingCoordinator.processPiggybackedAck(contactId, lastReceivedSeq)
    fun startRepublishLoopForMessage(task: PollingWorker.RepublishTask, policy: RepublishPolicy? = null): Job =
        pollingCoordinator.startRepublishLoopForMessage(task, policy)
    suspend fun republishUnacknowledgedMessages(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = pollingCoordinator.republishUnacknowledgedMessages(policy, currentTimeMs)
    fun enqueuePreWarmTarget(target: ByteArray) = pollingCoordinator.enqueuePreWarmTarget(target)
    suspend fun executePreWarmBatch(focusContactId: String? = null, budget: Int = pollBatchSize): Int =
        pollingCoordinator.executePreWarmBatch(focusContactId, budget)
    suspend fun preWarmAllContactsNextTargets() = pollingCoordinator.preWarmAllContactsNextTargets()
    suspend fun preWarmContactNextTarget(contactId: String) = pollingCoordinator.preWarmContactNextTarget(contactId)
    suspend fun flushOutboundPoissonQueue(): Int = pollingCoordinator.flushOutboundPoissonQueue()
    internal suspend fun publishPendingDhtWrites() = ctx.outboxPublisher.pushDue()

    internal suspend fun flushOutboundPoissonQueueOnChanges(strictShapingEnabled: StateFlow<Boolean>) {
        combine(strictShapingEnabled, outboundPoissonQueue.enqueueCount) { enabled, _ -> enabled }
            .collect { enabled ->
                if (!enabled) flushOutboundPoissonQueue()
            }
    }
    suspend fun pollConstantBatch(
        focusContactId: String? = null,
        batchSize: Int = pollBatchSize,
        intraBatchJitterMinMs: Long = this.intraBatchJitterMinMs,
        intraBatchJitterMaxMs: Long = this.intraBatchJitterMaxMs
    ): Boolean = pollingCoordinator.pollConstantBatch(focusContactId, batchSize, intraBatchJitterMinMs, intraBatchJitterMaxMs)
    suspend fun pollAllContactsIncoming(): List<Boolean> = pollingCoordinator.pollAllContactsIncoming()
    suspend fun pollContactsIncoming(contactIds: List<String>): List<Boolean> = pollingCoordinator.pollContactsIncoming(contactIds)

    override fun close() {
        ctx.close()
    }

    internal suspend fun closeAndJoin() {
        close()
        ctx.repositoryScope.coroutineContext.job.join()
    }

    companion object {
        private const val TAG = "ChatRepository"
        const val N_POLL_TARGETS = 8
        const val DEFAULT_POLL_BATCH_SIZE = N_POLL_TARGETS
        const val SELF_CONTACT_ID = "self_notes_loopback"
        const val MAX_SKIPPED_KEYS_PER_CONTACT = 100
        internal const val GROUP_PUT_MAX_ATTEMPTS = 3
        internal const val GROUP_PUT_RETRY_DELAY_MS = 150L

        fun getBackoffDelayMs(retryCount: Int): Long {
            val baseDelay = 1000L
            val maxDelay = 60000L
            val exponential = baseDelay * (1L shl minOf(retryCount, 5))
            return minOf(exponential, maxDelay)
        }
    }
}
