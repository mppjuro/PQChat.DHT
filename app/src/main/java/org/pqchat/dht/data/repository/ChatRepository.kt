package org.pqchat.dht.data.repository

import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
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
    /** DAO for 1-on-1 contact ratchet state and metadata. */
    val contactDao: ContactDao,
    /** DAO for persisted direct and group messages. */
    val messageDao: MessageDao,
    /** DAO for multi-chunk attachment shards and pending transfers. */
    val chunkDao: ChunkDao,
    /** Optional DAO for pending post-quantum rekey offers. */
    val pendingRekeyOfferDao: PendingRekeyOfferDao?,
    /** Optional DAO for skipped-message ratchet keys. */
    val skippedKeyDao: SkippedKeyDao? = null,
    /** DHT leaf client used for mutable `get` and `put` operations. */
    val dhtLeafNode: DhtClient,
    /** Queue of pending cover-traffic acknowledgments awaiting dispatch. */
    val pendingAckQueue: PendingAckQueue = PendingAckQueue(),
    /** Pool of decoy DHT targets used to pad constant-size polling batches. */
    val decoyTargetPool: DecoyTargetPool = DecoyTargetPool.defaultInstance,
    /** Pool of harvested third-party mutable items eligible for blind republishing. */
    val blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance,
    /** Weighted fair queue shaping outbound frames as a memoryless Poisson process. */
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
    /** Optional DAO for group chat metadata and sender-key state. */
    val groupDao: GroupDao? = null,
    /** Optional DAO for group chat member state and incoming chain keys. */
    val groupMemberDao: GroupMemberDao? = null,
    /** Optional DAO for group polls and votes. */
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
            if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@launch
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

    /** Static fallback flag enabling strict Poisson outbound traffic shaping. */
    var isStrictPoissonShapingEnabled: Boolean
        get() = ctx.isStrictPoissonShapingEnabled
        set(value) { ctx.isStrictPoissonShapingEnabled = value }

    /** Optional dynamic provider overriding `isStrictPoissonShapingEnabled`. */
    var strictPoissonShapingEnabledProvider: (() -> Boolean)?
        get() = ctx.strictPoissonShapingEnabledProvider
        set(value) { ctx.strictPoissonShapingEnabledProvider = value }

    /** Static fallback flag enabling compressed read-receipt bitmaps in cover ACKs. */
    var isReadReceiptsEnabled: Boolean
        get() = ctx.isReadReceiptsEnabled
        set(value) { ctx.isReadReceiptsEnabled = value }

    /** Optional dynamic provider overriding `isReadReceiptsEnabled`. */
    var readReceiptsEnabledProvider: (() -> Boolean)?
        get() = ctx.readReceiptsEnabledProvider
        set(value) { ctx.readReceiptsEnabledProvider = value }

    /** Optional provider returning the active `ResearchTelemetryManager`. */
    var researchTelemetryProvider: (() -> ResearchTelemetryManager?)?
        get() = ctx.researchTelemetryProvider
        set(value) { ctx.researchTelemetryProvider = value }

    /** Optional application settings manager; setting it reloads persisted key revocations. */
    var settingsManager: AppSettingsManager?
        get() = ctx.settingsManager
        set(value) {
            ctx.settingsManager = value
            ctx.loadPersistedRevocations()
        }

    /** Random generator used to shuffle polling batches and compute intra-batch jitter. */
    var pollBatchRandom: Random
        get() = ctx.pollBatchRandom
        set(value) { ctx.pollBatchRandom = value }

    /** Current `ResearchTelemetryManager` returned by `researchTelemetryProvider`, or `null`. */
    val researchTelemetry: ResearchTelemetryManager?
        get() = ctx.researchTelemetry

    /** Target ratio of decoy DHT `get` calls per polling cycle when decoy traffic is enabled. */
    var decoyGetRatio: Double
        get() = ctx.decoyGetRatio
        set(value) { ctx.decoyGetRatio = value }

    /** Enables or disables decoy DHT `get` operations during polling. */
    var enableDecoyGets: Boolean
        get() = ctx.enableDecoyGets
        set(value) { ctx.enableDecoyGets = value }

    /** Maximum random pre-put delay in milliseconds when strict Poisson shaping is disabled. */
    var delayedPutMaxMs: Long
        get() = ctx.delayedPutMaxMs
        set(value) { ctx.delayedPutMaxMs = value }

    /** Number of decoy DHT slots published alongside direct sends in non-Poisson mode. */
    var decoyPutSlotsCount: Int
        get() = ctx.decoyPutSlotsCount
        set(value) { ctx.decoyPutSlotsCount = value }

    /** Constant number of targets queried per stratified polling batch. */
    var pollBatchSize: Int
        get() = ctx.pollBatchSize
        set(value) { ctx.pollBatchSize = value }

    /** Number of future incoming ratchet slots included in lookahead polling per contact. */
    var pollLookaheadWindowSize: Int
        get() = ctx.pollLookaheadWindowSize
        set(value) { ctx.pollLookaheadWindowSize = value }

    /** Minimum delay in milliseconds between consecutive queries within a polling batch. */
    var intraBatchJitterMinMs: Long
        get() = ctx.intraBatchJitterMinMs
        set(value) { ctx.intraBatchJitterMinMs = value }

    /** Maximum delay in milliseconds between consecutive queries within a polling batch. */
    var intraBatchJitterMaxMs: Long
        get() = ctx.intraBatchJitterMaxMs
        set(value) { ctx.intraBatchJitterMaxMs = value }

    /** Optional callback invoked when a new incoming direct or group message is persisted. */
    var onIncomingMessageDelivered: ((contactId: String, textContent: String, isImage: Boolean) -> Unit)?
        get() = ctx.onIncomingMessageDelivered
        set(value) { ctx.onIncomingMessageDelivered = value }

    /** Optional callback invoked whenever the set of active republish tasks changes. */
    var onRepublishTaskUpdated: (() -> Unit)?
        get() = ctx.onRepublishTaskUpdated
        set(value) { ctx.onRepublishTaskUpdated = value }

    /** Enables accelerated timeouts, retries, and testbed polling behavior when `true`. */
    var isFastTestMode: Boolean
        get() = ctx.isFastTestMode
        set(value) { ctx.isFastTestMode = value }

    /** Queue of urgent Type `0x0B` safety-canary frames injected into dummy cover slots. */
    val canaryQueue: ConcurrentLinkedQueue<OutboundPoissonFrame>
        get() = ctx.canaryQueue

    /** Highest observed BEP-44 mutable sequence number keyed by hex DHT target. */
    val targetLastSeenSeq: ConcurrentHashMap<String, Long>
        get() = ctx.targetLastSeenSeq

    /** State flow of contact IDs currently undergoing a post-quantum ratchet rekey. */
    val rekeyInProgressContacts: StateFlow<Set<String>>
        get() = ctx.rekeyInProgressContacts

    /** State flow of verified Type `0x0F` key revocation alerts keyed by revoked identifier. */
    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>>
        get() = ctx.verifiedRevocationAlerts

    /** Returns `true` if `identifier` currently has a verified key revocation alert. */
    fun isIdentifierRevoked(identifier: String): Boolean = ctx.isIdentifierRevoked(identifier)

    /** Returns the verified revocation alert for `identifier`, or `null` if not revoked. */
    fun getRevocationAlert(identifier: String): KeyRevocationManager.VerifiedRevocationAlert? =
        ctx.getRevocationAlert(identifier)

    /**
     * Pins an Ed25519 Offline Master public key `publicKey` for `identifier` in memory and
     * persisted settings so future Type `0x0F` revocation frames can be verified.
     */
    fun registerContactOfflineMasterKey(identifier: String, publicKey: ByteArray) {
        ctx.keyRevocationManager.registerPinnedOfflineMasterKey(identifier, publicKey)
        ctx.settingsManager?.setPeerOfflineMasterKeyHex(identifier, CryptoUtils.toHex(publicKey))
    }

    /**
     * Signs and transmits a Type `0x0F` key revocation frame to `contactId` using
     * `offlineMasterSeed`.
     */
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

    /**
     * Rejects and revokes `revokedMemberId` (and optionally `revokedContactId`) in `groupId`,
     * rotates the group sender key, and broadcasts a signed Type `0x0F` revocation frame.
     */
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

    /**
     * Clears any verified revocation state for `contactId` after completing a fresh QR handshake.
     */
    fun clearRevocationAfterQrRehandshake(contactId: String) {
        ctx.clearRevocationForContact(contactId)
        ctx.keyRevocationManager.clearVerifiedRevokedEpoch(contactId)
    }

    /**
     * Hydrates persisted Room revocation recovery bindings into memory after a process restart.
     */
    suspend fun hydrateRevocationBindingsFromDb() = ctx.hydrateRevocationBindingsFromDb()

    /**
     * Registers and persists an SAS-verified hybrid recovery binding (`Ed25519 + SQIsign Level III`)
     * for [contactId], enforcing strict separation from direct-text SQIsign keys.
     */
    suspend fun bindHybridRecoveryKeyForContact(
        contactId: String,
        initialHybridPublicKey: ByteArray,
        ed25519RecoveryPublicKey: ByteArray,
        sqiSignRecoveryPublicKey: ByteArray,
        paramSet: org.pqchat.dht.crypto.SqiSignParamSet,
        sasVerified: Boolean
    ): KeyRevocationManager.RecoveryKeyBinding = ctx.bindHybridRecoveryKeyForContact(
        contactId = contactId,
        initialHybridPublicKey = initialHybridPublicKey,
        ed25519RecoveryPublicKey = ed25519RecoveryPublicKey,
        sqiSignRecoveryPublicKey = sqiSignRecoveryPublicKey,
        paramSet = paramSet,
        sasVerified = sasVerified
    )

    /**
     * Completes a separated 832-byte replacement hybrid key transition committed by a verified
     * `0x0F v2` frame and persists the updated binding state to Room.
     */
    suspend fun completePendingEpochTransition(
        contactId: String,
        newHybridPublicKey: ByteArray,
        qrSasReverified: Boolean
    ): KeyRevocationManager.TransitionCompletionResult {
        val result = ctx.keyRevocationManager.completePendingEpochTransition(
            contactId = contactId,
            newHybridPublicKey = newHybridPublicKey,
            qrSasReverified = qrSasReverified
        )
        if (result is KeyRevocationManager.TransitionCompletionResult.Completed) {
            ctx.persistRevocationBinding(contactId)
        }
        return result
    }

    /**
     * Experimental, non-production sender for hybrid Type `0x0F` v2 (`Ed25519 + SQIsign Level III`)
     * revocation frames. Production callers remain on [sendKeyRevocationFrame] (`0x0F v1`) until
     * a stable Bouncy Castle release ships SQIsign 3.0 (`129/306/417`).
     */
    suspend fun sendHybridKeyRevocationFrameExperimental(
        contactId: String,
        revokedIdentifier: String = contactId,
        reasonCode: Byte = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
        offlineMasterSeed: ByteArray,
        sqiSignRecoveryKeyPair: ByteArray? = null,
        paramSet: org.pqchat.dht.crypto.SqiSignParamSet = org.pqchat.dht.crypto.SqiSignEngine.activeParamSet,
        revokedEpochOverride: Long? = null,
        newEpoch: Long = 0L,
        newHybridPkHash: ByteArray = ByteArray(32),
        compromisedIdentityHash: ByteArray = CryptoUtils.sha256(revokedIdentifier.toByteArray(Charsets.UTF_8)),
        groupId: String? = null,
        note: String = "",
        requireProductionReady: Boolean = false
    ): Boolean = directMessageRepo.sendHybridKeyRevocationFrameExperimental(
        contactId = contactId,
        revokedIdentifier = revokedIdentifier,
        reasonCode = reasonCode,
        offlineMasterSeed = offlineMasterSeed,
        sqiSignRecoveryKeyPair = sqiSignRecoveryKeyPair,
        paramSet = paramSet,
        revokedEpochOverride = revokedEpochOverride,
        newEpoch = newEpoch,
        newHybridPkHash = newHybridPkHash,
        compromisedIdentityHash = compromisedIdentityHash,
        groupId = groupId,
        note = note,
        requireProductionReady = requireProductionReady
    )

    /** Reassembles multi-segment Type `0x09` voice clips as segments arrive. */
    val voiceSegmentAssembler: VoiceSegmentAssembler
        get() = ctx.voiceSegmentAssembler

    /** State flow of in-progress attachment downloads keyed by transfer ID. */
    val imageDownloadProgress: StateFlow<Map<String, ImageDownloadProgress>>
        get() = ctx.imageDownloadProgress

    /** Bounded FIFO queue of 20-byte DHT targets scheduled for routing-table pre-warming. */
    val pendingPreWarmQueue: ConcurrentLinkedDeque<ByteArray>
        get() = ctx.pendingPreWarmQueue

    /**
     * Tracks chunked or erasure-coded attachment download progress for UI display.
     */
    data class ImageDownloadProgress(
        /** Unique identifier of the attachment transfer. */
        val transferId: String,
        /** Contact identifier associated with the incoming transfer. */
        val contactId: String,
        /** Ratchet sequence number of the attachment message. */
        val seqNum: Int,
        /** Number of chunks or shards received so far. */
        val receivedChunks: Int,
        /** Total number of chunks or data shards required for completion. */
        val totalChunks: Int
    ) {
        /** Completion ratio in the range `0.0` to `1.0`. */
        val progressFraction: Float get() = if (totalChunks > 0) receivedChunks.toFloat() / totalChunks else 0f
        /** Integer completion percentage in the range `0` to `100`. */
        val progressPercent: Int get() = (progressFraction * 100).toInt()
    }

    /**
     * Tracks an unacknowledged outbound Type `0x06` group control frame for ACK polling and
     * bounded retransmission.
     */
    data class PendingGroupControlRecord(
        /** Negative synthetic task identifier registered with `PollingWorker`. */
        val taskId: Long,
        /** UUID string of the target group chat. */
        val groupId: String,
        /** Direct contact identifier of the recipient member. */
        val contactId: String,
        /** Group control subtype byte (`GROUP_SUBTYPE_INVITE`, `GROUP_SUBTYPE_REKEY`, etc.). */
        val controlSubType: Byte,
        /** Group key epoch carried in the control frame. */
        val groupEpoch: Long,
        /** 20-byte DHT cover-ACK target derived for this control frame. */
        val targetAck: ByteArray,
        /** 32-byte ratchet message key used to verify the cover-ACK payload. */
        val ackRatchetKey: ByteArray,
        /** Outgoing 1-on-1 ratchet sequence number used to send this control frame. */
        val seqNum: Int,
        /** 20-byte DHT target where the control frame was published. */
        val slotTarget: ByteArray,
        /** 32-byte ephemeral Ed25519 signing seed for the control slot and its tombstone. */
        val slotEdSeed: ByteArray,
        /** 900-byte AEAD-encrypted control frame bytes. */
        val payload: ByteArray,
        /** Creation timestamp in epoch milliseconds. */
        val timestamp: Long = System.currentTimeMillis(),
        /** Timestamp in epoch milliseconds of the most recent retransmission attempt. */
        var lastRepublishedTimestamp: Long = 0L,
        /** Number of retransmission attempts performed so far. */
        var currentAttempts: Int = 0,
        /** Highest BEP-44 sequence number successfully published for this control slot. */
        @Volatile var maxPublishedSeq: Long = DhtClient.DEFAULT_MUTABLE_SEQ
    ) {
        /** Zeroes [ackRatchetKey], [slotEdSeed], and [payload] buffers in memory. */
        fun zeroSensitiveMemory() {
            ackRatchetKey.fill(0)
            slotEdSeed.fill(0)
            payload.fill(0)
        }
    }

    /**
     * In-memory record of a recently published group frame kept briefly for reliability republishing.
     */
    data class CachedGroupOutboundFrame(
        /** 20-byte per-recipient DHT target address. */
        val target: ByteArray,
        /** 900-byte AEAD-encrypted group frame payload. */
        val frame: ByteArray,
        /** 32-byte Ed25519 signing seed for `target`. */
        val signingKey: ByteArray,
        /** Initial publish timestamp in epoch milliseconds. */
        val timestamp: Long,
        /** Timestamp in epoch milliseconds of the most recent republish attempt. */
        @Volatile var lastRepublishAt: Long = timestamp,
        /** Optional target group recipient member UUID for publish/delivery tracking. */
        val recipientMemberId: String? = null,
        /** Whole-record Reed-Solomon profile captured when this frame was constructed. */
        val coding: org.pqchat.dht.data.settings.AttachmentCoding = org.pqchat.dht.data.settings.AttachmentCoding.OFF
    ) {
        /** Zeroes [signingKey] and [frame] buffers in memory. */
        fun zeroSensitiveMemory() {
            signingKey.fill(0)
            frame.fill(0)
        }
    }

    /** Returns `true` when strict Poisson outbound traffic shaping is currently active. */
    fun isStrictPoissonShaping(): Boolean = ctx.isStrictPoissonShaping()
    /** Returns `true` when compressed read-receipt bitmaps are enabled for cover ACKs. */
    fun areReadReceiptsEnabled(): Boolean = ctx.areReadReceiptsEnabled()
    /** Polls and removes the next urgent Type `0x0B` safety-canary frame, if any. */
    fun pollPendingSafetyCanary(): OutboundPoissonFrame? = ctx.pollPendingSafetyCanary()
    /** Returns the per-contact `Mutex` serializing ratchet state transitions for `contactId`. */
    fun getContactMutex(contactId: String): Mutex = ctx.getContactMutex(contactId)
    /** Returns the per-group `Mutex` serializing outbound group operations for `groupId`. */
    fun getGroupMutex(groupId: String): Mutex = ctx.getGroupMutex(groupId)

    // Handshake & contact delegates

    /** Returns a cold `Flow` emitting the list of all persisted contacts. */
    fun getAllContactsFlow(): Flow<List<ContactEntity>> = handshakeRepo.getAllContactsFlow()
    /** Returns a cold `Flow` of restored backup peers awaiting re-pairing. */
    fun getRestoredPeersFlow(): Flow<List<RestoredPeer>> =
        (restoredPeerDao?.observe() ?: flowOf(emptyList())).catch { emit(emptyList()) }
    /** Imports backed-up contact records into the restored-peers staging table. */
    suspend fun importBackupContacts(contacts: List<ContactBackupRecord>): Int =
        if (contacts.isEmpty()) 0 else checkNotNull(backupContactImporter).importContacts(contacts)
    /** Promotes a staged restored peer to an active `contact` after a fresh verified handshake. */
    suspend fun completeRestoredPeerPairing(contact: ContactEntity): Boolean =
        checkNotNull(backupContactImporter).completePairing(contact)
    /** Inserts or updates `contact` in the local contact database. */
    suspend fun addContact(contact: ContactEntity) = handshakeRepo.addContact(contact)
    /** Ensures the local loopback "My Notes" self-contact exists and is initialized. */
    suspend fun ensureSelfNotesContactExists() = handshakeRepo.ensureSelfNotesContactExists()
    /** Retrieves the contact entity for `contactId`, or `null` if not found. */
    suspend fun getContact(contactId: String): ContactEntity? = handshakeRepo.getContact(contactId)
    /** Updates the SAS verification status of `contactId` to `isVerified`. */
    suspend fun setContactVerified(contactId: String, isVerified: Boolean) = handshakeRepo.setContactVerified(contactId, isVerified)
    /** Updates the display name of `contactId` to `newName`. */
    suspend fun updateContactName(contactId: String, newName: String) = handshakeRepo.updateContactName(contactId, newName)

    /**
     * Securely deletes `contactId`, removing persisted messages, skipped keys, rekey offers,
     * outbox records, pending chunk transfers, revocation/signature bindings, and in-memory
     * queues/caches holding key material for that contact.
     */
    suspend fun deleteContact(contactId: String) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        ctx.getContactMutex(contactId).lock()
        try {
            val pendingTransfers = ctx.chunkDao.getPendingTransfersForContact(contactId)
            for (transfer in pendingTransfers) {
                try {
                    ctx.chunkDao.deleteChunks(transfer.transferId)
                    ctx.chunkDao.deletePendingTransfer(transfer.transferId)
                } finally {
                    transfer.zeroSensitiveMemory()
                }
            }
            ctx.messageDao.clearKeyMaterialForContact(contactId)
            ctx.messageDao.deleteMessagesForContact(contactId)
            ctx.skippedKeyDao?.deleteSkippedKeysForContact(contactId)
            ctx.pendingRekeyOfferDao?.deletePendingOffer(contactId)
            ctx.database?.let { db ->
                db.dhtOutboxDao().deleteByIdPrefix("direct-message/$contactId/%")
                db.dhtOutboxDao().deleteByIdPrefix("direct-ack/$contactId/%")
                db.dhtOutboxDao().deleteByIdPrefix("out/$contactId/%")
                db.revocationRecoveryBindingDao().deleteBinding(contactId)
                db.restoredPeerDao().delete(contactId)
            }
            ctx.contactDao.deleteContact(contactId)
            ctx.pendingAckQueue.removeForContact(contactId)
            ctx.outboundPoissonQueue.removeForContact(contactId)
            PollingWorker.unregisterRepublishTasksForContact(contactId)
            ctx.pendingRekeyOfferFrames.remove(contactId)?.zeroSensitiveMemory()
            ctx.deferredGroupControls.remove(contactId)?.forEach { it.zeroSensitiveMemory() }
            val controlIter = ctx.pendingGroupControls.entries.iterator()
            while (controlIter.hasNext()) {
                val entry = controlIter.next()
                if (entry.value.contactId == contactId) {
                    PollingWorker.unregisterRepublishTask(entry.key)?.zeroSensitiveMemory()
                    controlIter.remove()
                    entry.value.zeroSensitiveMemory()
                }
            }
            ctx.queuedRekeyOfferContacts.remove(contactId)
            ctx.pendingPostUnlockGroupKeyRelays.remove(contactId)
            ctx.pendingPostUnlockGroupLeaveRotations.remove(contactId)
            ctx.readIncomingSeqsByContact.remove(contactId)
            ctx.lastPublishedReadBitmapByContact.remove(contactId)
            ctx.lastResyncFallbackProbeMs.remove(contactId)
            ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contactId
            ctx.verifiedRevocationAlertsFlow.value = ctx.verifiedRevocationAlertsFlow.value - contactId
            pollingCoordinator.clearContactState(contactId)
            ctx.onRepublishTaskUpdated?.invoke()
        } finally {
            ctx.getContactMutex(contactId).unlock()
        }
    }
    /** Emits `true` while a post-quantum ratchet rekey offer is pending for `contactId`. */
    fun isRekeyPendingFlow(contactId: String): Flow<Boolean> = handshakeRepo.isRekeyPendingFlow(contactId)
    /** Initiates a Type `0x03` hybrid KEM rekey offer for `contactId` if none is pending. */
    suspend fun initiateRekey(contactId: String): Boolean = handshakeRepo.initiateRekey(contactId)
    /** Publishes a Type `0x0E` ratchet resync beacon for `contactId`, optionally embedding a rekey offer. */
    suspend fun publishRatchetResyncBeacon(contactId: String, includeRekeyOffer: Boolean = false): Boolean =
        handshakeRepo.publishRatchetResyncBeacon(contactId, includeRekeyOffer)
    /** Polls the deterministic Rendezvous Fallback Target for a Type `0x0E` resync beacon from `contactId`. */
    suspend fun pollRatchetResyncFallback(contactId: String): Boolean =
        handshakeRepo.pollRatchetResyncFallback(contactId)

    // Media & chunk transfer delegates

    /** Loads persisted pending chunk transfers and updates `imageDownloadProgress`. */
    suspend fun loadPendingTransfersProgress() = mediaTransferRepo.loadPendingTransfersProgress()
    /** Encodes `pcm16Samples` with LPC-10 and sends the resulting micro-voice note to `contactId`. */
    suspend fun sendVoiceNote(
        contactId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = mediaTransferRepo.sendVoiceNote(contactId, pcm16Samples, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Splits pre-encoded `voiceBytes` into Type `0x09` voice segments and sends them to `contactId`. */
    suspend fun sendVoiceNote(
        contactId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = mediaTransferRepo.sendVoiceNote(contactId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Transmits an image payload `rawBytes` to `contactId` using erasure `coding` or legacy chunking. */
    suspend fun sendImagePayload(
        contactId: String,
        rawBytes: ByteArray,
        coding: org.pqchat.dht.data.settings.AttachmentCoding =
            ctx.settingsManager?.attachmentCoding?.value ?: org.pqchat.dht.data.settings.AttachmentCoding.OFF,
        requirePoisson: Boolean = false
    ): Boolean = mediaTransferRepo.sendImagePayload(contactId, rawBytes, coding, requirePoisson)
    /** Fetches missing chunks for pending attachment transfers belonging to `contactId`. */
    suspend fun resumePendingChunkTransfers(contactId: String): Boolean =
        mediaTransferRepo.resumePendingChunkTransfers(contactId)

    // Direct messaging delegates

    /** Returns a cold `Flow` of all messages for `contactId`. */
    fun getMessagesFlow(contactId: String): Flow<List<MessageEntity>> = directMessageRepo.getMessagesFlow(contactId)
    /** Encrypts and queues Type `0x0B` safety-canary alerts for trusted emergency contacts. */
    suspend fun triggerSafetyCanary(triggerReason: Byte, latitude: Double = 0.0, longitude: Double = 0.0, customNote: String? = null): Int =
        directMessageRepo.triggerSafetyCanary(triggerReason, latitude, longitude, customNote)
    /** Checks whether the Dead Man's Switch has expired and triggers safety-canary alerts if so. */
    suspend fun checkAndTriggerDeadManSwitch(): Boolean = directMessageRepo.checkAndTriggerDeadManSwitch()
    /** Encrypts and sends a Type `0x02` text message (or stores a local self-note) to `contactId`. */
    suspend fun sendTextMessage(
        contactId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = directMessageRepo.sendTextMessage(contactId, text, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Updates the local reaction on `targetMessage` and sends a Type `0x07` reaction to `contactId`. */
    suspend fun sendReaction(contactId: String, targetMessage: MessageEntity, emoji: String): Boolean =
        directMessageRepo.sendReaction(contactId, targetMessage, emoji)
    /** Sends a Type `0x07` reaction for `targetSeqEpoch` and `targetSeqNum` in `contactId`. */
    suspend fun sendReaction(contactId: String, targetSeqEpoch: Int, targetSeqNum: Int, emoji: String): Boolean =
        directMessageRepo.sendReaction(contactId, targetSeqEpoch, targetSeqNum, emoji)
    /** Encrypts and sends a Type `0x08` location pin message to `contactId`. */
    suspend fun sendLocationPin(
        contactId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = directMessageRepo.sendLocationPin(contactId, latitude, longitude, altitude, accuracy, note, ephemeralTtlSeconds)
    /** Compresses and sends a Type `0x0C` Markdown micro-document to `contactId`. */
    suspend fun sendCompressedMicroDoc(contactId: String, title: String, markdownBody: String, ephemeralTtlSeconds: Long = 0L): Boolean =
        directMessageRepo.sendCompressedMicroDoc(contactId, title, markdownBody, ephemeralTtlSeconds)
    /** Simplifies and encodes `sketch` into the wire-text budget and sends it to `contactId`. */
    suspend fun sendVectorSketch(
        contactId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = directMessageRepo.sendVectorSketch(contactId, sketch, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Sends a Type `0x0C` contact introducer frame carrying `introducedName` and `qrPayload` to `contactId`. */
    suspend fun sendContactIntroducer(contactId: String, introducedName: String, qrPayload: ByteArray): Boolean =
        directMessageRepo.sendContactIntroducer(contactId, introducedName, qrPayload)
    /** Drains queued outgoing messages for `contactId` respecting backoff unless `force` is `true`. */
    suspend fun drainOutbox(contactId: String, force: Boolean = false): Int = directMessageRepo.drainOutbox(contactId, force)
    /** Drains queued outgoing messages across all contacts with pending items. */
    suspend fun drainAllOutboxes(force: Boolean = false): Int = directMessageRepo.drainAllOutboxes(force)
    /** Polls incoming DHT slots for `contactId` and drains post-unlock group actions. */
    suspend fun pollContactIncoming(contactId: String): Boolean = directMessageRepo.pollContactIncoming(contactId)
    internal suspend fun pollPendingSkippedKeys(contactId: String): Boolean = directMessageRepo.pollPendingSkippedKeys(contactId)
    /** Launches an asynchronous lookahead window scan for `contactId`. */
    fun triggerLookaheadWindowAsync(contactId: String): Job = directMessageRepo.triggerLookaheadWindowAsync(contactId)
    /** Probes ahead of `counterIn` for `contactId` to ingest out-of-order incoming frames. */
    suspend fun checkLookaheadWindow(contactId: String) = directMessageRepo.checkLookaheadWindow(contactId)
    /** Decrypts, validates, and dispatches an incoming DHT mutable `item` for `contactId` at `slot`. */
    suspend fun processIncomingItem(contactId: String, slot: RatchetChain.SlotParameters, item: DhtLeafNode.MutableItem, isSelf: Boolean): Boolean =
        directMessageRepo.processIncomingItem(contactId, slot, item, isSelf)
    /** Re-encrypts and retransmits an expired, failed, or queued outgoing message by `messageId`. */
    suspend fun resendMessage(messageId: Long): Boolean = directMessageRepo.resendMessage(messageId)
    /** Starts ephemeral TTL timers on unread incoming messages for `contactId` and updates read receipts. */
    suspend fun markIncomingMessagesAsRead(contactId: String) = directMessageRepo.markIncomingMessagesAsRead(contactId)
    /** Wipes local data and schedules DHT tombstones for all messages expired by `now`. */
    suspend fun purgeExpiredMessages(now: Long = System.currentTimeMillis()): Int = directMessageRepo.purgeExpiredMessages(now)
    /** Immediately wipes local data and schedules DHT tombstones for expired message `msg`. */
    suspend fun purgeSingleExpiredMessage(msg: MessageEntity) = directMessageRepo.purgeSingleExpiredMessage(msg)

    // Group chat delegates

    /** Returns a cold `Flow` of all persisted groups. */
    fun getAllGroupsFlow(): Flow<List<GroupEntity>> = groupChatRepo.getAllGroupsFlow()
    /** Returns a cold `Flow` of members belonging to `groupId`. */
    fun getGroupMembersFlow(groupId: String): Flow<List<GroupMemberEntity>> = groupChatRepo.getGroupMembersFlow(groupId)
    /** Retrieves the group entity for `groupId`, or `null` if not found. */
    suspend fun getGroup(groupId: String): GroupEntity? = groupChatRepo.getGroup(groupId)
    /** Retrieves all member entities currently stored for `groupId`. */
    suspend fun getGroupMembers(groupId: String): List<GroupMemberEntity> = groupChatRepo.getGroupMembers(groupId)
    /** Returns a cold `Flow` observing the poll identified by `pollId`. */
    fun getPollFlow(pollId: String): Flow<PollEntity?> = groupChatRepo.getPollFlow(pollId)
    /** Returns a cold `Flow` observing all recorded votes for `pollId`. */
    fun getPollVotesFlow(pollId: String): Flow<List<PollVoteEntity>> = groupChatRepo.getPollVotesFlow(pollId)
    /** Returns a cold `Flow` observing all polls belonging to `groupId`. */
    fun getPollsForGroupFlow(groupId: String): Flow<List<PollEntity>> = groupChatRepo.getPollsForGroupFlow(groupId)
    /** Retrieves the poll entity for `pollId`, or `null` if not found. */
    suspend fun getPoll(pollId: String): PollEntity? = groupChatRepo.getPoll(pollId)
    /** Retrieves all vote entities recorded for `pollId`. */
    suspend fun getVotesForPoll(pollId: String): List<PollVoteEntity> = groupChatRepo.getVotesForPoll(pollId)
    /** Creates a new group named `groupName` and dispatches invites to `invitedContactIds`. */
    suspend fun createGroup(groupName: String, invitedContactIds: List<String>): GroupEntity =
        groupChatRepo.createGroup(groupName, invitedContactIds)
    internal fun deriveSealedInviteWrappingKey(ratchetMsgKey: ByteArray): ByteArray =
        groupChatRepo.deriveSealedInviteWrappingKey(ratchetMsgKey)
    /** Sends a single-frame zero-metadata Type `0x0D` sealed group invite for `groupId` to `contactId`. */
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
    /** Unseals and persists an incoming Type `0x0D` `invite` received from `contactId`. */
    suspend fun processIncomingSealedGroupInvite(
        contactId: String,
        invite: BinaryFrameCodec.DecodedPayload.SealedGroupInvite,
        ratchetMsgKey: ByteArray
    ): Boolean = groupChatRepo.processIncomingSealedGroupInvite(contactId, invite, ratchetMsgKey)
    /** Retransmits a Type `0x06` group invite for `groupId` to `memberContactId`. */
    suspend fun retransmitGroupInviteToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupInviteToOfflineMember(groupId, memberContactId)
    /** Retransmits a Type `0x06` group rekey frame for `groupId` to `memberContactId`. */
    suspend fun retransmitGroupRekeyToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupRekeyToOfflineMember(groupId, memberContactId)
    /** Retransmits a pending Type `0x06` key-bundle control frame for `groupId` to `memberContactId`. */
    suspend fun retransmitGroupKeysBundleToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupKeysBundleToOfflineMember(groupId, memberContactId)
    /** Retransmits the first pending group control frame for `groupId` and `memberContactId`. */
    suspend fun retransmitGroupControlToOfflineMember(groupId: String, memberContactId: String): Boolean =
        groupChatRepo.retransmitGroupControlToOfflineMember(groupId, memberContactId)
    /** Drains deferred group controls and republishes unconfirmed pending control frames. */
    suspend fun retransmitUnconfirmedGroupControls(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = groupChatRepo.retransmitUnconfirmedGroupControls(policy, currentTimeMs)
    /** Relays known member sender keys for `groupId` to direct contacts missing them. */
    suspend fun relayMissingGroupKeys(groupId: String, force: Boolean = false, currentLockedContactId: String? = null) =
        groupChatRepo.relayMissingGroupKeys(groupId, force, currentLockedContactId)
    /** Processes an incoming Type `0x06` group `control` frame received from `contactId`. */
    suspend fun processIncomingGroupControl(contactId: String, control: BinaryFrameCodec.DecodedPayload.GroupControl) =
        groupChatRepo.processIncomingGroupControl(contactId, control)
    /** Encrypts and broadcasts a group text message to active non-revoked members of `groupId`. */
    suspend fun sendGroupMessage(
        groupId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupMessage(groupId, text, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Updates the local reaction on `targetMessage` and broadcasts a Type `0x07` reaction to `groupId`. */
    suspend fun sendGroupReaction(groupId: String, targetMessage: MessageEntity, emoji: String): Boolean =
        groupChatRepo.sendGroupReaction(groupId, targetMessage, emoji)
    /** Broadcasts a Type `0x07` reaction for `targetSeqEpoch` and `targetSeqNum` in `groupId`. */
    suspend fun sendGroupReaction(groupId: String, targetSeqEpoch: Int, targetSeqNum: Int, emoji: String): Boolean =
        groupChatRepo.sendGroupReaction(groupId, targetSeqEpoch, targetSeqNum, emoji)
    /** Encrypts and broadcasts a Type `0x08` location pin to active members of `groupId`. */
    suspend fun sendGroupLocationPin(
        groupId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = groupChatRepo.sendGroupLocationPin(groupId, latitude, longitude, altitude, accuracy, note, ephemeralTtlSeconds)
    /** Compresses and broadcasts a Type `0x0C` Markdown micro-document to `groupId`. */
    suspend fun sendGroupCompressedMicroDoc(groupId: String, title: String, markdownBody: String, ephemeralTtlSeconds: Long = 0L): Boolean =
        groupChatRepo.sendGroupCompressedMicroDoc(groupId, title, markdownBody, ephemeralTtlSeconds)
    /** Simplifies and encodes `sketch` into the wire-text budget and broadcasts it to `groupId`. */
    suspend fun sendGroupVectorSketch(
        groupId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVectorSketch(groupId, sketch, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Encodes `pcm16Samples` with LPC-10 and broadcasts the resulting voice note to `groupId`. */
    suspend fun sendGroupVoiceNote(
        groupId: String,
        pcm16Samples: ShortArray,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVoiceNote(groupId, pcm16Samples, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Splits pre-encoded `voiceBytes` into Type `0x09` voice segments and broadcasts them to `groupId`. */
    suspend fun sendGroupVoiceNote(
        groupId: String,
        voiceBytes: ByteArray,
        durationMs: Int,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean = groupChatRepo.sendGroupVoiceNote(groupId, voiceBytes, durationMs, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum)
    /** Creates a new poll in `groupId`, persists it locally, and broadcasts the Type `0x0A` create frame. */
    suspend fun createGroupPoll(groupId: String, question: String, options: List<String>, isMultiChoice: Boolean, durationHours: Int = 24): String? =
        groupChatRepo.createGroupPoll(groupId, question, options, isMultiChoice, durationHours)
    /** Records a local vote with `selectedBitmask` on `pollId` in `groupId` and broadcasts it. */
    suspend fun voteGroupPoll(groupId: String, pollId: String, selectedBitmask: Int): Boolean =
        groupChatRepo.voteGroupPoll(groupId, pollId, selectedBitmask)
    /** Closes `pollId` locally in `groupId` and broadcasts a Type `0x0A` poll-close frame. */
    suspend fun closeGroupPoll(groupId: String, pollId: String): Boolean =
        groupChatRepo.closeGroupPoll(groupId, pollId)
    /** Rotates our sender key and epoch for `groupId` and broadcasts Type `0x06` rekey controls. */
    suspend fun rotateGroupSenderKey(groupId: String): Boolean = groupChatRepo.rotateGroupSenderKey(groupId)
    /** Deactivates local participation in `groupId` and broadcasts leave notices to active members. */
    suspend fun leaveGroup(groupId: String): Boolean = groupChatRepo.leaveGroup(groupId)
    /** Republishes recent un-tombstoned outbound group frames for `groupId`. */
    suspend fun republishRecentGroupMessages(
        groupId: String,
        force: Boolean = false,
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int =
        groupChatRepo.republishRecentGroupMessages(groupId, force, currentTimeMs)
    /** Polls direct contacts and active member slots for incoming traffic in `groupId`. */
    suspend fun pollGroupIncoming(groupId: String): Boolean = groupChatRepo.pollGroupIncoming(groupId)
    /** Concurrently polls incoming frames across all active groups. */
    suspend fun pollAllGroupsIncoming(): List<Boolean> = groupChatRepo.pollAllGroupsIncoming()
    /** Broadcasts our current sender key and epoch for `groupId` to active members. */
    suspend fun broadcastMyGroupSenderKey(groupId: String) = groupChatRepo.broadcastMyGroupSenderKey(groupId)

    /** Returns per-recipient publication and delivery confirmation rows for group message `messageId`. */
    suspend fun getGroupRecipientDeliveries(messageId: Long): List<org.pqchat.dht.data.db.GroupRecipientDeliveryEntity> = groupChatRepo.getGroupRecipientDeliveries(messageId)

    /** Checks signed post-receipt tombstones to confirm per-recipient deliveries for `groupId`. */
    suspend fun checkGroupRecipientDeliveries(groupId: String): Int = groupChatRepo.checkGroupRecipientDeliveries(groupId)

    // Republish, cover-traffic, & polling coordinator delegates

    /** Marks `messageId` as `EXPIRED_OFFLINE` and unregisters any active republish task. */
    suspend fun markMessageExpiredOffline(messageId: Long) = pollingCoordinator.markMessageExpiredOffline(messageId)
    internal suspend fun purgeStaleKeyMaterial(
        now: Long = System.currentTimeMillis(),
        ackRetentionWindowMs: Long = RepublishAndPollingCoordinator.ACK_KEY_RETENTION_MS
    ): Int = pollingCoordinator.purgeStaleKeyMaterial(now, ackRetentionWindowMs)
    /** Marks pending-delivery messages older than `maxTtlMs` at `currentTimeMs` as `EXPIRED_OFFLINE`. */
    suspend fun expireOutdatedPendingMessages(maxTtlMs: Long, currentTimeMs: Long = System.currentTimeMillis()): List<Long> =
        pollingCoordinator.expireOutdatedPendingMessages(maxTtlMs, currentTimeMs)
    internal suspend fun publishDecoyPutSlots(count: Int) = pollingCoordinator.publishDecoyPutSlots(count)
    internal fun computeDecoyGetCount(ratio: Double): Int = pollingCoordinator.computeDecoyGetCount(ratio)
    internal suspend fun collectExpiringAndPastTargets(contactId: String?): List<ByteArray> =
        pollingCoordinator.collectExpiringAndPastTargets(contactId)
    /** Executes decoy DHT `get` calls (optionally scoped to `contactId`) to obscure polling patterns. */
    suspend fun executeDecoyGets(contactId: String? = null): Int = pollingCoordinator.executeDecoyGets(contactId)
    /** Verifies a signed undecryptable DHT mutable `item` at `target` and adds it to `blindRepublishPool`. */
    fun harvestUndecryptableItem(target: ByteArray, item: DhtLeafNode.MutableItem) =
        pollingCoordinator.harvestUndecryptableItem(target, item)
    /** Returns a snapshot of all unacknowledged pending group control records. */
    fun getPendingGroupControls(): List<PendingGroupControlRecord> = pollingCoordinator.getPendingGroupControls()
    /** Returns the number of unacknowledged pending group control records. */
    fun getPendingGroupControlCount(): Int = pollingCoordinator.getPendingGroupControlCount()
    /** Clears all tracked pending group control records from memory. */
    fun clearPendingGroupControls() = pollingCoordinator.clearPendingGroupControls()
    /** Polls cover-ACK targets for pending group controls (optionally filtered by `contactId`). */
    suspend fun checkPendingGroupControlAcks(contactId: String? = null): Int =
        pollingCoordinator.checkPendingGroupControlAcks(contactId)
    /** Polls cover-ACK targets for pending outgoing messages and read-receipt updates. */
    suspend fun checkPendingAcks(contactId: String? = null): Int = pollingCoordinator.checkPendingAcks(contactId)
    /** Marks pending outgoing messages for `contactId` below `lastReceivedSeq` as delivered. */
    suspend fun processPiggybackedAck(contactId: String, lastReceivedSeq: Int) =
        pollingCoordinator.processPiggybackedAck(contactId, lastReceivedSeq)
    /** Registers `task` and starts its periodic DHT republishing coroutine loop under `policy`. */
    fun startRepublishLoopForMessage(task: PollingWorker.RepublishTask, policy: RepublishPolicy? = null): Job =
        pollingCoordinator.startRepublishLoopForMessage(task, policy)
    /** Executes a republish pass across all registered unacknowledged messages using `policy`. */
    suspend fun republishUnacknowledgedMessages(
        policy: RepublishPolicy = RepublishPolicy(),
        currentTimeMs: Long = System.currentTimeMillis()
    ): Int = pollingCoordinator.republishUnacknowledgedMessages(policy, currentTimeMs)
    /** Enqueues a 20-byte DHT `target` into the bounded FIFO pre-warm queue. */
    fun enqueuePreWarmTarget(target: ByteArray) = pollingCoordinator.enqueuePreWarmTarget(target)
    /** Pre-warms up to `budget` DHT lookup paths, prioritizing `focusContactId` and queued targets. */
    suspend fun executePreWarmBatch(focusContactId: String? = null, budget: Int = pollBatchSize): Int =
        pollingCoordinator.executePreWarmBatch(focusContactId, budget)
    /** Pre-warms the next expected incoming targets across all contacts. */
    suspend fun preWarmAllContactsNextTargets() = pollingCoordinator.preWarmAllContactsNextTargets()
    /** Pre-warms the next expected incoming target prioritizing `contactId`. */
    suspend fun preWarmContactNextTarget(contactId: String) = pollingCoordinator.preWarmContactNextTarget(contactId)
    /** Drains real frames from `outboundPoissonQueue` directly to the DHT when strict shaping is off. */
    suspend fun flushOutboundPoissonQueue(): Int = pollingCoordinator.flushOutboundPoissonQueue()
    internal suspend fun publishPendingDhtWrites() = ctx.outboxPublisher.pushDue()

    internal suspend fun flushOutboundPoissonQueueOnChanges(strictShapingEnabled: StateFlow<Boolean>) {
        combine(strictShapingEnabled, outboundPoissonQueue.enqueueCount) { enabled, _ -> enabled }
            .collect { enabled ->
                if (!enabled) {
                    flushOutboundPoissonQueue()
                    publishPendingDhtWrites()
                }
            }
    }
    /** Executes a single constant-size stratified polling cycle across contacts, groups, ACKs, and decoys. */
    suspend fun pollConstantBatch(
        focusContactId: String? = null,
        batchSize: Int = pollBatchSize,
        intraBatchJitterMinMs: Long = this.intraBatchJitterMinMs,
        intraBatchJitterMaxMs: Long = this.intraBatchJitterMaxMs
    ): Boolean = pollingCoordinator.pollConstantBatch(focusContactId, batchSize, intraBatchJitterMinMs, intraBatchJitterMaxMs)
    /** Checks pending ACKs and polls incoming DHT slots concurrently for all persisted contacts. */
    suspend fun pollAllContactsIncoming(): List<Boolean> = pollingCoordinator.pollAllContactsIncoming()
    /** Checks pending ACKs and polls incoming DHT slots concurrently for `contactIds`. */
    suspend fun pollContactsIncoming(contactIds: List<String>): List<Boolean> = pollingCoordinator.pollContactsIncoming(contactIds)

    /**
     * Zeroes in-memory sensitive buffers/queues, clears traffic pools, and cancels background
     * repository coroutines during a Duress PIN wipe.
     */
    fun wipeForDuress() {
        ctx.wipeForDuress()
    }

    /** Releases in-memory sensitive buffers and cancels the repository coroutine scope. */
    override fun close() {
        ctx.close()
    }

    internal suspend fun closeAndJoin() {
        close()
        ctx.repositoryScope.coroutineContext.job.join()
    }

    /** Protocol constants and exponential backoff helpers for `ChatRepository`. */
    companion object {
        private const val TAG = "ChatRepository"
        /** Default constant number of DHT targets queried per stratified polling batch. */
        const val N_POLL_TARGETS = 8
        /** Default polling batch size, matching `N_POLL_TARGETS`. */
        const val DEFAULT_POLL_BATCH_SIZE = N_POLL_TARGETS
        /** Reserved contact identifier for the local loopback "My Notes" self-chat. */
        const val SELF_CONTACT_ID = "self_notes_loopback"
        /** Maximum number of skipped ratchet slot keys retained per contact. */
        const val MAX_SKIPPED_KEYS_PER_CONTACT = 100
        internal const val GROUP_PUT_MAX_ATTEMPTS = 3
        internal const val GROUP_PUT_RETRY_DELAY_MS = 150L

        /**
         * Computes the exponential retry backoff delay in milliseconds for `retryCount`,
         * starting at 1000 ms and capped at 60,000 ms.
         */
        fun getBackoffDelayMs(retryCount: Int): Long {
            val baseDelay = 1000L
            val maxDelay = 60000L
            val exponential = baseDelay * (1L shl minOf(retryCount, 5))
            return minOf(exponential, maxDelay)
        }
    }
}
