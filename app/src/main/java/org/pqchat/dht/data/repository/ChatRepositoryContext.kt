package org.pqchat.dht.data.repository

import java.nio.ByteBuffer
import java.util.Collections
import java.util.Random
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.db.ChunkDao
import org.pqchat.dht.data.db.ContactDao
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.GroupDao
import org.pqchat.dht.data.db.GroupMemberDao
import org.pqchat.dht.data.db.MessageDao
import org.pqchat.dht.data.db.PendingRekeyOfferDao
import org.pqchat.dht.data.db.PollDao
import org.pqchat.dht.data.db.SkippedKeyDao
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.data.settings.DefaultRepublishConfig
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.voice.VoiceSegmentAssembler
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.protocol.WholeRecordShardCache
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.traffic.BlindRepublishPool
import org.pqchat.dht.traffic.DecoyTargetPool
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PendingAck
import org.pqchat.dht.traffic.PendingAckQueue

/**
 * Shared state container and dependency context coordinated across single-responsibility
 * repository delegates behind [ChatRepository].
 */
internal class ChatRepositoryContext(
    /** DAO for 1-on-1 contact ratchet state and metadata. */
    val contactDao: ContactDao,
    /** DAO for persisted direct and group messages. */
    val messageDao: MessageDao,
    /** DAO for multi-chunk attachment shards and pending transfers. */
    val chunkDao: ChunkDao,
    /** Optional DAO for pending post-quantum rekey offers. */
    val pendingRekeyOfferDao: PendingRekeyOfferDao?,
    /** Optional DAO for skipped-message ratchet keys. */
    val skippedKeyDao: SkippedKeyDao?,
    /** DHT leaf client used for mutable `get` and `put` operations. */
    val dhtLeafNode: DhtClient,
    /** Queue of pending cover-traffic acknowledgments awaiting dispatch. */
    val pendingAckQueue: PendingAckQueue,
    /** Pool of decoy DHT targets used to pad constant-size polling batches. */
    val decoyTargetPool: DecoyTargetPool,
    /** Pool of harvested third-party mutable items eligible for blind republishing. */
    val blindRepublishPool: BlindRepublishPool,
    /** Weighted fair queue shaping outbound frames as a memoryless Poisson process. */
    val outboundPoissonQueue: OutboundPoissonQueue,
    /** Static fallback flag enabling strict Poisson outbound traffic shaping. */
    var isStrictPoissonShapingEnabled: Boolean,
    /** Optional dynamic provider overriding `isStrictPoissonShapingEnabled`. */
    var strictPoissonShapingEnabledProvider: (() -> Boolean)?,
    /** Static fallback flag enabling compressed read-receipt bitmaps in cover ACKs. */
    var isReadReceiptsEnabled: Boolean,
    /** Optional dynamic provider overriding `isReadReceiptsEnabled`. */
    var readReceiptsEnabledProvider: (() -> Boolean)?,
    /** Optional provider returning the active `ResearchTelemetryManager`. */
    var researchTelemetryProvider: (() -> ResearchTelemetryManager?)?,
    /** Optional DAO for group chat metadata and sender-key state. */
    val groupDao: GroupDao?,
    /** Optional DAO for group chat member state and incoming chain keys. */
    val groupMemberDao: GroupMemberDao?,
    /** Optional DAO for group polls and votes. */
    val pollDao: PollDao?,
    /** Optional application settings manager for runtime preferences and persisted alerts. */
    var settingsManager: AppSettingsManager?,
    /** Random generator used to shuffle polling batches and compute intra-batch jitter. */
    var pollBatchRandom: Random,
    /** Optional Room database instance enabling transactional outbox and budget persistence. */
    val database: org.pqchat.dht.data.db.AppDatabase?
) {
    /** Delegate handling contacts, self-notes, and 1-on-1 PQC ratchet rekeys. */
    lateinit var handshakeRepo: HandshakeRepository

    /** Delegate handling 1-on-1 message encryption, outbox draining, and polling. */
    lateinit var directMessageRepo: DirectMessageRepository

    /** Delegate handling decentralized sender-key group chats and polls. */
    lateinit var groupChatRepo: GroupChatRepository

    /** Delegate handling chunked image transfers and LPC-10 micro-voice notes. */
    lateinit var mediaTransferRepo: MediaTransferRepository

    /** Delegate coordinating cover ACKs, republishing, decoy traffic, and batch polling. */
    lateinit var pollingCoordinator: RepublishAndPollingCoordinator

    /** Publisher draining persisted DHT outbox records to the network or Poisson queue. */
    val outboxPublisher = DhtOutboxPublisher(this)

    /** Helper persisting outgoing direct texts and incoming text/ACK writes transactionally. */
    val durableDirectDelivery = DurableDirectDelivery(this)

    /** Incremental single-GET RS shard assembler preserving N_poll = 8 across poll cycles. */
    val wholeRecordShardCache = WholeRecordShardCache()

    /** Receiver probing and recovering erasure-coded attachment shards during polling. */
    val codedAttachmentReceiver = CodedAttachmentReceiver(this)

    /** Supervised I/O coroutine scope shared across repository background tasks. */
    val repositoryScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /** Highest observed BEP-44 mutable sequence number keyed by hex DHT target. */
    val targetLastSeenSeq = ConcurrentHashMap<String, Long>()
    private val contactMutexes = ConcurrentHashMap<String, Mutex>()
    private val groupMutexes = ConcurrentHashMap<String, Mutex>()
    private val groupMemberStateMutexes = ConcurrentHashMap<String, Mutex>()

    /** Mutable state flow tracking contact IDs with an active in-memory rekey operation. */
    val rekeyInProgressContactsFlow = MutableStateFlow<Set<String>>(emptySet())

    /** Read-only state flow of contact IDs currently undergoing a PQC ratchet rekey. */
    val rekeyInProgressContacts: StateFlow<Set<String>> = rekeyInProgressContactsFlow.asStateFlow()

    /** Verifier and registry for signed Type `0x0F` offline master key revocation frames. */
    val keyRevocationManager = KeyRevocationManager()

    /** Mutable state flow storing verified key revocation alerts keyed by identifier. */
    val verifiedRevocationAlertsFlow = MutableStateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>>(emptyMap())

    /** Read-only state flow of verified key revocation alerts keyed by revoked identifier. */
    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>> =
        verifiedRevocationAlertsFlow.asStateFlow()

    init {
        loadPersistedRevocations()
    }

    /** Returns `true` if `identifier` currently has a verified key revocation alert. */
    fun isIdentifierRevoked(identifier: String): Boolean = verifiedRevocationAlertsFlow.value.containsKey(identifier)

    /** Returns the verified revocation alert for `identifier`, or `null` if not revoked. */
    fun getRevocationAlert(identifier: String): KeyRevocationManager.VerifiedRevocationAlert? = verifiedRevocationAlertsFlow.value[identifier]

    /** Records and persists a verified key revocation `alert` in memory and settings storage. */
    fun recordVerifiedRevocation(alert: KeyRevocationManager.VerifiedRevocationAlert) {
        val updated = verifiedRevocationAlertsFlow.value.toMutableMap()
        updated[alert.revokedIdentifier] = alert
        verifiedRevocationAlertsFlow.value = updated
        persistRevocations(updated)
    }

    /** Clears any active revocation alert and cached epoch state for `contactId`. */
    fun clearRevocationForContact(contactId: String) {
        val current = verifiedRevocationAlertsFlow.value
        if (!current.containsKey(contactId)) return
        val updated = current.toMutableMap()
        updated.remove(contactId)
        verifiedRevocationAlertsFlow.value = updated
        keyRevocationManager.clearVerifiedRevokedEpoch(contactId)
        persistRevocations(updated)
    }

    /** Loads persisted verified revocation alerts from `settingsManager` into `verifiedRevocationAlertsFlow`. */
    fun loadPersistedRevocations() {
        val raw = settingsManager?.loadVerifiedRevocationAlertsJson() ?: return
        if (raw.isBlank()) return
        try {
            val arr = org.json.JSONArray(raw)
            val map = LinkedHashMap<String, KeyRevocationManager.VerifiedRevocationAlert>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val id = obj.getString("revokedIdentifier")
                map[id] = KeyRevocationManager.VerifiedRevocationAlert(
                    revokedIdentifier = id,
                    associatedContactId = obj.optString("associatedContactId").ifEmpty { null },
                    groupId = obj.optString("groupId").ifEmpty { null },
                    revokedEpoch = obj.getLong("revokedEpoch"),
                    reasonCode = obj.getInt("reasonCode").toByte(),
                    revokedAtTimestampUtc = obj.getLong("revokedAtTimestampUtc"),
                    offlineMasterPublicKeyHex = obj.getString("offlineMasterPublicKeyHex"),
                    compromisedIdentityHashHex = obj.getString("compromisedIdentityHashHex"),
                    note = obj.optString("note", ""),
                    requiresQrRehandshake = obj.optBoolean("requiresQrRehandshake", true),
                    cryptoParamVersion = obj.optInt(
                        "cryptoParamVersion",
                        org.pqchat.dht.crypto.BinaryFrameCodec.CRYPTO_PARAM_ED25519_ONLY_V1.toInt()
                    ).toByte(),
                    newEpoch = obj.optLong("newEpoch", 0L),
                    newHybridPkHashHex = obj.optString("newHybridPkHashHex", "")
                )
            }
            if (map.isNotEmpty()) {
                verifiedRevocationAlertsFlow.value = map
            }
        } catch (_: Throwable) {
        }
    }

    private fun persistRevocations(map: Map<String, KeyRevocationManager.VerifiedRevocationAlert>) {
        val sm = settingsManager ?: return
        try {
            val arr = org.json.JSONArray()
            for (alert in map.values) {
                val obj = org.json.JSONObject()
                obj.put("revokedIdentifier", alert.revokedIdentifier)
                obj.put("associatedContactId", alert.associatedContactId ?: "")
                obj.put("groupId", alert.groupId ?: "")
                obj.put("revokedEpoch", alert.revokedEpoch)
                obj.put("reasonCode", alert.reasonCode.toInt())
                obj.put("revokedAtTimestampUtc", alert.revokedAtTimestampUtc)
                obj.put("offlineMasterPublicKeyHex", alert.offlineMasterPublicKeyHex)
                obj.put("compromisedIdentityHashHex", alert.compromisedIdentityHashHex)
                obj.put("note", alert.note)
                obj.put("requiresQrRehandshake", alert.requiresQrRehandshake)
                obj.put("cryptoParamVersion", alert.cryptoParamVersion.toInt())
                obj.put("newEpoch", alert.newEpoch)
                obj.put("newHybridPkHashHex", alert.newHybridPkHashHex)
                arr.put(obj)
            }
            sm.saveVerifiedRevocationAlertsJson(arr.toString())
        } catch (_: Throwable) {
        }
    }

    /** Hydrates persisted contact revocation recovery bindings from Room into [keyRevocationManager]. */
    suspend fun hydrateRevocationBindingsFromDb() {
        val dao = database?.revocationRecoveryBindingDao() ?: return
        val entities = dao.getAllBindings()
        if (entities.isEmpty()) return
        val bindings = entities.map { entity ->
            val pendingHash = entity.pendingNewHybridPkHash?.raw
            val pendingEpoch = entity.pendingNewEpoch
            val pending = if (pendingHash != null && pendingEpoch != null) {
                KeyRevocationManager.PendingHybridKeyTransition(
                    contactId = entity.contactId,
                    revokedEpoch = entity.lastVerifiedRevokedEpoch,
                    newEpoch = pendingEpoch,
                    expectedNewHybridPkHash = pendingHash,
                    requiresQrRehandshake = entity.requiresQrRehandshake
                )
            } else {
                null
            }
            KeyRevocationManager.RecoveryKeyBinding(
                contactId = entity.contactId,
                cryptoParamVersion = entity.cryptoParamVersion.toByte(),
                minAcceptedRevocationVersion = entity.minAcceptedRevocationVersion,
                sasVerified = entity.sasVerified,
                initialHybridPkHash = entity.initialHybridPkHash.raw,
                ed25519RecoveryPublicKey = entity.ed25519RecoveryPublicKey.raw,
                sqiSignRecoveryPublicKey = entity.sqiSignRecoveryPublicKey?.raw,
                currentEpoch = entity.currentEpoch,
                lastVerifiedRevokedEpoch = entity.lastVerifiedRevokedEpoch,
                pendingTransition = pending,
                boundAtTimestampUtc = entity.boundAtTimestampUtc
            )
        }
        keyRevocationManager.restoreBindingsSnapshot(bindings)
    }

    /** Persists the current in-memory revocation recovery binding for [contactId] to Room. */
    suspend fun persistRevocationBinding(contactId: String) {
        val dao = database?.revocationRecoveryBindingDao() ?: return
        val binding = keyRevocationManager.getRecoveryBinding(contactId) ?: return
        dao.upsertBinding(
            org.pqchat.dht.data.db.RevocationRecoveryBindingEntity.create(
                contactId = binding.contactId,
                cryptoParamVersion = binding.cryptoParamVersion.toInt(),
                minAcceptedRevocationVersion = binding.minAcceptedRevocationVersion,
                sasVerified = binding.sasVerified,
                initialHybridPkHash = binding.initialHybridPkHash,
                ed25519RecoveryPublicKey = binding.ed25519RecoveryPublicKey,
                sqiSignRecoveryPublicKey = binding.sqiSignRecoveryPublicKey,
                currentEpoch = binding.currentEpoch,
                lastVerifiedRevokedEpoch = binding.lastVerifiedRevokedEpoch,
                pendingNewEpoch = binding.pendingTransition?.newEpoch,
                pendingNewHybridPkHash = binding.pendingTransition?.expectedNewHybridPkHash,
                requiresQrRehandshake = binding.pendingTransition?.requiresQrRehandshake ?: false,
                boundAtTimestampUtc = binding.boundAtTimestampUtc
            )
        )
    }

    /**
     * Registers and persists an SAS-verified hybrid recovery binding (`Ed25519 + SQIsign Level III`)
     * while enforcing strict separation from the contact's pinned direct-text SQIsign key.
     */
    suspend fun bindHybridRecoveryKeyForContact(
        contactId: String,
        initialHybridPublicKey: ByteArray,
        ed25519RecoveryPublicKey: ByteArray,
        sqiSignRecoveryPublicKey: ByteArray,
        paramSet: org.pqchat.dht.crypto.SqiSignParamSet,
        sasVerified: Boolean
    ): KeyRevocationManager.RecoveryKeyBinding {
        val directInboundKey = database?.directSignatureKeyDao()?.get(contactId, inbound = true)?.keyBytes?.raw
        val binding = keyRevocationManager.registerHybridRecoveryBinding(
            contactId = contactId,
            initialHybridPublicKey = initialHybridPublicKey,
            ed25519RecoveryPublicKey = ed25519RecoveryPublicKey,
            sqiSignRecoveryPublicKey = sqiSignRecoveryPublicKey,
            paramSet = paramSet,
            sasVerified = sasVerified,
            directTextSqiSignPublicKey = directInboundKey
        )
        persistRevocationBinding(contactId)
        return binding
    }

    /**
     * Loads or generates the local device's dedicated SQIsign revocation recovery keypair
     * stored in `local_revocation_keys`, ensuring it never collides with `direct_signature_keys`.
     * Caller must wipe the returned keypair buffer after use.
     */
    suspend fun getOrCreateLocalRevocationSqiSignKeyPair(
        paramSet: org.pqchat.dht.crypto.SqiSignParamSet = org.pqchat.dht.crypto.SqiSignEngine.activeParamSet
    ): ByteArray {
        val db = checkNotNull(database) { "Room database required for persistent local revocation keys" }
        val revDao = db.revocationRecoveryBindingDao()
        val purpose = org.pqchat.dht.data.db.LocalRevocationKeyEntity.PURPOSE_REVOCATION_RECOVERY
        val existing = revDao.getLocalRecoveryKey(purpose)
        if (existing != null && existing.cryptoParamVersion == paramSet.wireId.toInt()) {
            return existing.keyBytes.raw
        }
        val directTextRows = db.directSignatureKeyDao().getAllByDirection(inbound = false)
        val directTextPubKeys = directTextRows.mapNotNull { row ->
            val raw = row.keyBytes.raw
            try {
                if (raw.size == paramSet.keyPairSize) {
                    org.pqchat.dht.crypto.SqiSignEngine.publicKey(paramSet, raw)
                } else {
                    null
                }
            } finally {
                raw.fill(0)
            }
        }
        val fresh = org.pqchat.dht.crypto.SqiSignEngine.generateKeyPair(paramSet)
        return try {
            val freshPub = org.pqchat.dht.crypto.SqiSignEngine.publicKey(paramSet, fresh)
            check(directTextPubKeys.none { it.contentEquals(freshPub) }) {
                "SQISIGN_KEY_PURPOSE_COLLISION: generated revocation key matched a direct-text signing key"
            }
            revDao.upsertLocalRecoveryKey(
                org.pqchat.dht.data.db.LocalRevocationKeyEntity.bind(
                    purpose = purpose,
                    cryptoParamVersion = paramSet.wireId.toInt(),
                    bytes = fresh
                )
            )
            fresh.copyOf()
        } finally {
            fresh.fill(0)
        }
    }

    /** Mutable state flow holding in-progress attachment download states keyed by transfer ID. */
    val imageDownloadProgressFlow = MutableStateFlow<Map<String, ChatRepository.ImageDownloadProgress>>(emptyMap())

    /** Read-only state flow of in-progress attachment downloads keyed by transfer ID. */
    val imageDownloadProgress: StateFlow<Map<String, ChatRepository.ImageDownloadProgress>> =
        imageDownloadProgressFlow.asStateFlow()

    /** Reassembles multi-segment Type `0x09` voice clips as segments arrive. */
    val voiceSegmentAssembler = VoiceSegmentAssembler()

    /** Tracks incoming sequence numbers marked as read per contact for read-receipt bitmaps. */
    val readIncomingSeqsByContact = ConcurrentHashMap<String, MutableSet<Int>>()

    /** Last published read-receipt window `(baseSeq, bitmap)` keyed by contact ID. */
    val lastPublishedReadBitmapByContact = ConcurrentHashMap<String, Pair<Int, Long>>()

    /** Timestamp in milliseconds of the last Type `0x0E` resync fallback probe per contact. */
    val lastResyncFallbackProbeMs = ConcurrentHashMap<String, Long>()

    /** Queue of urgent Type `0x0B` safety-canary frames injected into dummy cover slots. */
    val canaryQueue = ConcurrentLinkedQueue<OutboundPoissonFrame>()

    /** Bounded FIFO queue of 20-byte DHT targets scheduled for routing-table pre-warming. */
    val pendingPreWarmQueue = ConcurrentLinkedDeque<ByteArray>()

    /** Unacknowledged group control records awaiting ACK confirmation or retransmission. */
    val pendingGroupControls = ConcurrentHashMap<Long, ChatRepository.PendingGroupControlRecord>()

    /** Cached outbound Type `0x03` rekey offer frames keyed by contact ID for retry while pending. */
    val pendingRekeyOfferFrames = ConcurrentHashMap<String, PendingRekeyOfferFrame>()

    /** Group control actions deferred per contact until an active PQC rekey completes. */
    val deferredGroupControls = ConcurrentHashMap<String, CopyOnWriteArrayList<DeferredGroupControlAction>>()

    /** Task IDs of pending group control frames currently queued for strict-Poisson retransmission. */
    val queuedGroupControlRetransmits: MutableSet<Long> = ConcurrentHashMap.newKeySet()

    /** Contact IDs whose pending rekey offer frame is currently queued for strict-Poisson retry. */
    val queuedRekeyOfferContacts: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Target hex keys of recent group outbound frames currently queued for strict-Poisson republish. */
    val queuedGroupFrameRepublishes: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Group IDs whose initial creation and invite fan-out are currently executing. */
    val activeGroupCreations: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Early group control frames buffered by group ID until the group invite is processed. */
    val pendingEarlyGroupControls = ConcurrentHashMap<String, CopyOnWriteArrayList<BinaryFrameCodec.DecodedPayload.GroupControl>>()

    /** Group IDs queued per contact for missing-key relay after releasing the contact lock. */
    val pendingPostUnlockGroupKeyRelays = ConcurrentHashMap<String, MutableSet<String>>()

    /** Group IDs queued per contact for sender-key rotation after releasing the contact lock. */
    val pendingPostUnlockGroupLeaveRotations = ConcurrentHashMap<String, MutableSet<String>>()

    /** Monotonically decreasing process-wide synthetic task ID generator for pending group control records. */
    val nextControlTaskId: AtomicLong = globalControlTaskId

    /** Guard preventing concurrent execution of `RepublishAndPollingCoordinator.pollConstantBatch`. */
    val isPollingBatch = AtomicBoolean(false)

    /** Timestamp of the most recent automatic missing-key relay pass per group ID. */
    val groupKeyRelayTimestamps = ConcurrentHashMap<String, Long>()

    /** Count of automatic missing-key relay passes executed per group ID. */
    val groupKeyRelayCounts = ConcurrentHashMap<String, Int>()

    /** Member IDs whose keys have already been relayed for a given group epoch and recipient. */
    val relayedGroupMemberKeys = ConcurrentHashMap<String, Set<String>>()

    /** Last group epoch for which our sender key was broadcast to a given group-contact pair. */
    val broadcastedGroupSenderKeyEpochs = ConcurrentHashMap<String, Long>()

    /** Highest group rekey epoch observed per `groupId_memberId` key. */
    val groupMemberLastRekeyEpoch = ConcurrentHashMap<String, Long>()

    /** Bounded ring of recently sent group frames retained per group ID for republishing. */
    val recentGroupOutboundFrames = ConcurrentHashMap<String, MutableList<ChatRepository.CachedGroupOutboundFrame>>()

    /** Target ratio of decoy DHT `get` calls per polling cycle when decoy traffic is enabled. */
    @Volatile
    var decoyGetRatio: Double = 1.5

    /** Enables or disables decoy DHT `get` operations during polling. */
    @Volatile
    var enableDecoyGets: Boolean = true

    /** Maximum random pre-put delay in milliseconds when strict Poisson shaping is disabled. */
    @Volatile
    var delayedPutMaxMs: Long = 2000L

    /** Number of decoy DHT slots published alongside direct sends in non-Poisson mode. */
    @Volatile
    var decoyPutSlotsCount: Int = 1

    /** Constant number of targets queried per stratified polling batch. */
    @Volatile
    var pollBatchSize: Int = ChatRepository.N_POLL_TARGETS

    /** Number of future incoming ratchet slots included in lookahead polling per contact. */
    @Volatile
    var pollLookaheadWindowSize: Int = 2

    /** Minimum delay in milliseconds between consecutive queries within a polling batch. */
    @Volatile
    var intraBatchJitterMinMs: Long = 20L

    /** Maximum delay in milliseconds between consecutive queries within a polling batch. */
    @Volatile
    var intraBatchJitterMaxMs: Long = 80L

    /** Optional callback invoked when a new incoming direct or group message is persisted. */
    var onIncomingMessageDelivered: ((contactId: String, textContent: String, isImage: Boolean) -> Unit)? = null

    /** Optional callback invoked whenever the set of active republish tasks changes. */
    var onRepublishTaskUpdated: (() -> Unit)? = null

    /** Enables accelerated timeouts, retries, and testbed polling behavior when `true`. */
    @Volatile
    var isFastTestMode: Boolean = false

    /** Returns `true` when fast test mode is active against the local DHT testbed. */
    val isFastLocalTestbedMode: Boolean
        get() = isFastTestMode && DhtLeafNode.isLocalTestbedActive()

    /** Returns `true` when traffic targets the live BitTorrent Mainline DHT rather than a testbed. */
    val isLiveMainlineDht: Boolean
        get() = !DhtLeafNode.isLocalTestbedActive() &&
            (
                dhtLeafNode is DhtLeafNode ||
                    (
                        dhtLeafNode is org.pqchat.dht.network.transport.DualStackDhtClient &&
                            dhtLeafNode.primaryDht is DhtLeafNode
                        )
                )

    /** Returns `true` when `dhtLeafNode` is backed by a real network transport rather than loopback. */
    val isNetworkBackedDht: Boolean
        get() = !DhtLeafNode.isTestLoopbackMode &&
            (
                dhtLeafNode is DhtLeafNode ||
                    (
                        dhtLeafNode is org.pqchat.dht.network.transport.DualStackDhtClient &&
                            dhtLeafNode.primaryDht is DhtLeafNode
                        )
                )

    /** Current `ResearchTelemetryManager` returned by `researchTelemetryProvider`, or `null`. */
    val researchTelemetry: ResearchTelemetryManager?
        get() = researchTelemetryProvider?.invoke()

    /**
     * Resolves whether strict Poisson outbound shaping is currently active, returning `false` in
     * fast test mode.
     */
    fun isStrictPoissonShaping(): Boolean = if (isFastTestMode || DhtLeafNode.isFastTestMode) {
        false
    } else {
        strictPoissonShapingEnabledProvider?.invoke()
            ?: settingsManager?.isStrictPoissonShapingEnabled?.value
            ?: isStrictPoissonShapingEnabled
    }

    /** Resolves whether read-receipt bitmaps should be attached to outgoing cover ACKs. */
    fun areReadReceiptsEnabled(): Boolean = readReceiptsEnabledProvider?.invoke()
        ?: settingsManager?.isReadReceiptsEnabled?.value
        ?: isReadReceiptsEnabled

    /** Returns the per-contact `Mutex` serializing ratchet state transitions for `contactId`. */
    fun getContactMutex(contactId: String): Mutex = contactMutexes.computeIfAbsent(contactId) { Mutex() }

    /** Returns the per-group `Mutex` serializing outbound group operations for `groupId`. */
    fun getGroupMutex(groupId: String): Mutex = groupMutexes.computeIfAbsent(groupId) { Mutex() }

    /** Returns the per-group `Mutex` protecting member incoming chain state updates for `groupId`. */
    fun getGroupMemberStateLock(groupId: String): Mutex = groupMemberStateMutexes.computeIfAbsent(groupId) { Mutex() }

    /** Records non-negative incoming sequence numbers `seqNums` as read for `contactId`. */
    fun recordReadSeqs(contactId: String, seqNums: Collection<Int>) {
        if (seqNums.isEmpty()) return
        val set = readIncomingSeqsByContact.computeIfAbsent(contactId) {
            Collections.synchronizedSet(HashSet())
        }
        synchronized(set) {
            set.addAll(seqNums.filter { it >= 0 })
        }
    }

    /**
     * Builds the compressed `(baseSeq, bitmap)` read-receipt window for `contactId`, or `null` if
     * read receipts are disabled, `contactId` is self-notes, or no read sequences exist.
     */
    fun currentReadReceiptWindow(contactId: String): Pair<Int, Long>? {
        if (!areReadReceiptsEnabled() || contactId == ChatRepository.SELF_CONTACT_ID) return null
        val set = readIncomingSeqsByContact[contactId] ?: return null
        val snapshot = synchronized(set) { set.toList() }
        return CoverAckProtocol.buildReadReceiptWindow(snapshot)
    }

    /**
     * Cancels queued cover-traffic ACKs strictly below [contiguousReceivedBase] because outgoing
     * frames only piggyback the contiguous received frontier (`receivedBitmapBase`).
     */
    fun clearPiggybackedAcks(contactId: String, contiguousReceivedBase: Int): Int = if (contiguousReceivedBase > 0) {
        pendingAckQueue.removeForContact(contactId, contiguousReceivedBase - 1)
    } else {
        0
    }

    /**
     * Enqueues a cover-traffic ACK for `contactId` and `messageId` into `pendingAckQueue`,
     * embedding the current read-receipt window when enabled and an optional selective delivery
     * ACK bitmap (`"PQSA"`).
     */
    fun enqueueCoverAck(
        contactId: String,
        messageId: String,
        ratchetKey: ByteArray,
        seqNum: Int,
        dhtSeq: Long = DhtClient.DEFAULT_MUTABLE_SEQ,
        selectiveAckBaseSeq: Int? = null,
        selectiveAckBitmap: Long = 0L
    ) {
        val window = currentReadReceiptWindow(contactId)
        pendingAckQueue.enqueue(
            PendingAck(
                contactId = contactId,
                messageId = messageId,
                ratchetKey = ratchetKey,
                seqNum = seqNum,
                readBaseSeq = window?.first,
                readSeqBitmap = window?.second ?: 0L,
                dhtSeq = dhtSeq,
                selectiveAckBaseSeq = selectiveAckBaseSeq,
                selectiveAckBitmap = selectiveAckBitmap
            )
        )
    }

    /** Polls and removes the next urgent Type `0x0B` safety-canary frame from `canaryQueue`, if any. */
    fun pollPendingSafetyCanary(): OutboundPoissonFrame? = canaryQueue.poll()

    /** Returns the active whole-record erasure coding mode from `settingsManager`. */
    fun currentRecordCoding(): AttachmentCoding = settingsManager?.attachmentCoding?.value ?: AttachmentCoding.DEFAULT

    /** Returns `true` when whole-record erasure coding is enabled for DHT writes and reads. */
    fun isRecordCodingEnabled(): Boolean = currentRecordCoding() != AttachmentCoding.OFF

    /** Publishes `frame` at `target` and `seq` using `WholeRecordCoding` under `coding`. */
    suspend fun putCodedRecord(
        target: ByteArray,
        frame: ByteArray,
        seq: Long,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        coding: AttachmentCoding = currentRecordCoding(),
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Boolean {
        if (coding.totalShards > 1) {
            wholeRecordShardCache.rememberTotalShards(target, coding.totalShards)
        }
        return WholeRecordCoding.put(
            dht = dhtLeafNode,
            frame = frame,
            baseTarget = target,
            baseSeed = seed,
            seq = seq,
            dataShards = coding.dataShards,
            totalShards = coding.totalShards,
            skipLocalStore = skipLocalStore,
            packetType = packetType
        )
    }

    /**
     * Overwrites `target` (and all derived shard targets when erasure coding is active) with
     * 900-byte CSPRNG tombstones at sequence `seq`.
     */
    suspend fun putCodedTombstones(
        target: ByteArray,
        seq: Long,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        coding: AttachmentCoding = currentRecordCoding(),
        recordTelemetry: Boolean = false,
        minTotalShards: Int = 1
    ): Boolean {
        val effectiveTotalShards = maxOf(
            coding.totalShards,
            minTotalShards,
            wholeRecordShardCache.knownTotalShards(target) ?: 1
        ).coerceAtMost(WholeRecordCoding.MAX_SHARDS)
        if (isStrictPoissonShaping()) {
            val now = System.currentTimeMillis()
            val shards = WholeRecordCoding.tombstones(target, seed, seq, effectiveTotalShards)
            return try {
                val db = database
                if (db != null) {
                    val records = shards.map { shard ->
                        DhtOutboxRecord.signed(
                            id = "tombstone/${CryptoUtils.toHex(shard.target)}/$seq/${shard.index}",
                            messageId = null,
                            target = shard.target,
                            value = shard.value,
                            seq = shard.seq,
                            seed = shard.signingSeed,
                            packetClass = PacketClass.BACKGROUND_COVER.name,
                            nextAttemptAt = now,
                            deadline = now + DefaultRepublishConfig.MAX_TTL,
                            remainingAttempts = 3
                        )
                    }
                    db.dhtOutboxDao().insertAllIgnoreConflicts(records)
                    outboxPublisher.pushDue()
                } else {
                    for (shard in shards) {
                        val pair = Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
                        val sig = try {
                            Ed25519Engine.sign(
                                shard.signingSeed,
                                Bencode.encodeBep44SignData(shard.value, shard.seq, null)
                            )
                        } finally {
                            pair.seed.fill(0)
                        }
                        val isPrimaryShard = shard.index == 0
                        outboundPoissonQueue.enqueue(
                            OutboundPoissonFrame(
                                target = shard.target.copyOf(),
                                payload = shard.value.copyOf(),
                                seq = shard.seq,
                                salt = null,
                                sk = ByteArray(0),
                                skipLocalStore = skipLocalStore,
                                packetClass = PacketClass.BACKGROUND_COVER,
                                preSignedPublicKey = pair.publicKey,
                                preSignedSig = sig,
                                transportPacketType = TransportPacketType.COVER_AND_BACKGROUND,
                                onSent = { ok ->
                                    if (recordTelemetry && isPrimaryShard) {
                                        researchTelemetry?.recordPacketEvent(
                                            role = PacketRole.TOMBSTONE_SENT,
                                            target = target,
                                            payloadBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                                            success = ok
                                        )
                                    }
                                }
                            )
                        )
                    }
                }
                true
            } finally {
                shards.forEach { it.close() }
            }
        }
        val ok = if (effectiveTotalShards == 1) {
            dhtLeafNode.putMutable(
                target = target,
                v = BinaryFrameCodec.createTombstonePayload(),
                seq = seq,
                salt = null,
                sk = seed,
                skipLocalStore = skipLocalStore
            )
        } else {
            val shards = WholeRecordCoding.tombstones(target, seed, seq, effectiveTotalShards)
            try {
                coroutineScope {
                    shards.map { shard ->
                        async {
                            try {
                                dhtLeafNode.putMutable(
                                    target = shard.target,
                                    v = shard.value,
                                    seq = shard.seq,
                                    salt = null,
                                    sk = shard.signingSeed,
                                    skipLocalStore = skipLocalStore
                                )
                            } catch (error: kotlinx.coroutines.CancellationException) {
                                throw error
                            } catch (_: Exception) {
                                false
                            }
                        }
                    }.awaitAll().any { it }
                }
            } finally {
                shards.forEach { it.close() }
            }
        }
        if (recordTelemetry) {
            researchTelemetry?.recordPacketEvent(
                role = PacketRole.TOMBSTONE_SENT,
                target = target,
                payloadBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES,
                success = ok
            )
        }
        return ok
    }

    /**
     * Retrieves and reconstructs a possibly erasure-coded DHT mutable record from `target` using
     * `seed` for shard derivation.
     */
    suspend fun getCodedRecord(
        target: ByteArray,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        timeoutMs: Long = DhtLeafNode.FAST_GET_TIMEOUT_MS,
        minSeq: Long = -1L,
        discoveryEnabled: Boolean = true,
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT,
        maxMissingProbesBeforeHit: Int = maxOf(2, currentRecordCoding().totalShards - currentRecordCoding().dataShards),
        skipBase: Boolean = false
    ): DhtLeafNode.MutableItem? {
        val record = WholeRecordCoding.get(
            dht = dhtLeafNode,
            baseTarget = target,
            baseSeed = seed,
            discoveryEnabled = discoveryEnabled,
            timeoutMs = timeoutMs,
            minSeq = minSeq,
            skipLocalStore = skipLocalStore,
            packetType = packetType,
            maxMissingProbesBeforeHit = maxMissingProbesBeforeHit,
            skipBase = skipBase
        ) ?: return null
        record.originalItem?.let {
            wholeRecordShardCache.clearTarget(target)
            return it
        }
        wholeRecordShardCache.markRecovered(target, record.seq, record.totalShards)
        researchTelemetry?.recordAttachmentRecovery(
            record.dataShards,
            record.totalShards,
            record.receivedShards,
            record.usedParity
        )
        return DhtLeafNode.MutableItem(
            v = record.v,
            seq = record.seq,
            k = ByteArray(0),
            sig = ByteArray(0),
            salt = null,
            token = null,
            nodesQueried = record.nodesQueried,
            nodesResponded = record.nodesResponded,
            lookupHops = record.lookupHops
        )
    }

    /**
     * Encodes `frame` into one or more signed `DhtOutboxRecord` shards under `coding` for durable
     * persistence and scheduled delivery.
     */
    fun buildCodedOutboxRecords(
        baseId: String,
        messageId: Long?,
        target: ByteArray,
        frame: ByteArray,
        seq: Long,
        seed: ByteArray,
        packetClass: String,
        nextAttemptAt: Long,
        deadline: Long,
        remainingAttempts: Int = 1,
        coding: AttachmentCoding = currentRecordCoding(),
        recipientId: String? = null
    ): List<DhtOutboxRecord> {
        if (coding.totalShards > 1) {
            wholeRecordShardCache.rememberTotalShards(target, coding.totalShards)
        }
        val shards = WholeRecordCoding.encode(
            frame = frame,
            baseTarget = target,
            baseSeed = seed,
            seq = seq,
            dataShards = coding.dataShards,
            totalShards = coding.totalShards
        )
        return try {
            shards.map { shard ->
                val recordId = if (coding.totalShards == 1) baseId else "$baseId/s${shard.index}"
                DhtOutboxRecord.signed(
                    id = recordId,
                    messageId = messageId,
                    target = shard.target,
                    value = shard.value,
                    seq = shard.seq,
                    seed = shard.signingSeed,
                    packetClass = packetClass,
                    nextAttemptAt = nextAttemptAt,
                    deadline = deadline,
                    remainingAttempts = remainingAttempts,
                    requiredShards = coding.dataShards,
                    totalShards = coding.totalShards,
                    recipientId = recipientId
                )
            }
        } finally {
            shards.forEach { it.close() }
        }
    }

    /**
     * Expands eligible single-record `frames` into erasure-coded and pre-signed shards for
     * interleaved insertion into `outboundPoissonQueue`.
     */
    fun expandCodedFramesForPoisson(
        frames: List<OutboundPoissonFrame>,
        coding: AttachmentCoding = currentRecordCoding()
    ): List<OutboundPoissonFrame> {
        if (coding.totalShards == 1 || frames.isEmpty()) return frames
        val expanded = ArrayList<OutboundPoissonFrame>(frames.size * coding.totalShards)
        for (frame in frames) {
            if (frame.sk.size != 32 || frame.salt != null || frame.isDummyCover || frame.isBlindRepublish || frame.preSignedPublicKey != null) {
                expanded.add(frame)
                continue
            }
            val shards = WholeRecordCoding.encode(
                frame = frame.payload,
                baseTarget = frame.target,
                baseSeed = frame.sk,
                seq = frame.seq,
                dataShards = coding.dataShards,
                totalShards = coding.totalShards
            )
            val succeededCount = AtomicInteger(0)
            val failedCount = AtomicInteger(0)
            val completed = AtomicBoolean(false)
            try {
                frame.sk.fill(0)
                for (shard in shards) {
                    val pair = Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
                    val sig = try {
                        Ed25519Engine.sign(shard.signingSeed, Bencode.encodeBep44SignData(shard.value, shard.seq, null))
                    } finally {
                        pair.seed.fill(0)
                    }
                    expanded.add(
                        frame.copy(
                            target = shard.target,
                            payload = shard.value,
                            sk = ByteArray(0),
                            preSignedPublicKey = pair.publicKey,
                            preSignedSig = sig,
                            onSent = { ok ->
                                if (ok) {
                                    decoyTargetPool.registerPopulatedTarget(shard.target)
                                    if (succeededCount.incrementAndGet() >= coding.dataShards &&
                                        completed.compareAndSet(false, true)
                                    ) {
                                        frame.onSent?.invoke(true)
                                    }
                                } else if (failedCount.incrementAndGet() > coding.totalShards - coding.dataShards &&
                                    completed.compareAndSet(false, true)
                                ) {
                                    frame.onSent?.invoke(false)
                                }
                            }
                        )
                    )
                }
            } finally {
                shards.forEach { it.close() }
            }
        }
        return expanded
    }

    /**
     * Encodes `frame` under `coding` (pre-signing shards when multi-shard coding is active) and
     * enqueues the resulting frames into `outboundPoissonQueue`.
     */
    fun enqueueCodedFrame(
        target: ByteArray,
        frame: ByteArray,
        seq: Long,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        seqNum: Int = 0,
        messageId: Long? = null,
        contactId: String? = null,
        packetClass: PacketClass = PacketClass.DIRECT_MESSAGE,
        isCoverAck: Boolean = false,
        coding: AttachmentCoding = currentRecordCoding(),
        transportPacketType: TransportPacketType = TransportPacketType.fromPacketClass(packetClass),
        beforeSend: (suspend () -> Boolean)? = null,
        onSent: (suspend (success: Boolean) -> Unit)? = null
    ) {
        if (coding.totalShards == 1) {
            outboundPoissonQueue.enqueue(
                OutboundPoissonFrame(
                    target = target,
                    payload = frame,
                    seq = seq,
                    salt = null,
                    sk = seed.copyOf(),
                    skipLocalStore = skipLocalStore,
                    seqNum = seqNum,
                    messageId = messageId,
                    contactId = contactId,
                    packetClass = packetClass,
                    isCoverAck = isCoverAck,
                    transportPacketType = transportPacketType,
                    beforeSend = beforeSend,
                    onSent = onSent
                )
            )
            return
        }
        val shards = WholeRecordCoding.encode(
            frame = frame,
            baseTarget = target,
            baseSeed = seed,
            seq = seq,
            dataShards = coding.dataShards,
            totalShards = coding.totalShards
        )
        val succeededCount = AtomicInteger(0)
        val failedCount = AtomicInteger(0)
        val completed = AtomicBoolean(false)
        try {
            for (shard in shards) {
                val pair = Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
                val sig = try {
                    Ed25519Engine.sign(shard.signingSeed, Bencode.encodeBep44SignData(shard.value, shard.seq, null))
                } finally {
                    pair.seed.fill(0)
                }
                outboundPoissonQueue.enqueue(
                    OutboundPoissonFrame(
                        target = shard.target,
                        payload = shard.value,
                        seq = shard.seq,
                        salt = null,
                        sk = ByteArray(0),
                        skipLocalStore = skipLocalStore,
                        seqNum = seqNum,
                        messageId = messageId,
                        contactId = contactId,
                        packetClass = packetClass,
                        isCoverAck = isCoverAck,
                        preSignedPublicKey = pair.publicKey,
                        preSignedSig = sig,
                        transportPacketType = transportPacketType,
                        beforeSend = beforeSend,
                        onSent = { ok ->
                            if (ok) {
                                decoyTargetPool.registerPopulatedTarget(shard.target)
                                if (succeededCount.incrementAndGet() >= coding.dataShards &&
                                    completed.compareAndSet(false, true)
                                ) {
                                    onSent?.invoke(true)
                                }
                            } else if (failedCount.incrementAndGet() > coding.totalShards - coding.dataShards &&
                                completed.compareAndSet(false, true)
                            ) {
                                onSent?.invoke(false)
                            }
                        }
                    )
                )
            }
        } finally {
            shards.forEach { it.close() }
        }
    }

    /**
     * Derives the next incoming slot and initial chunk target from `chainKeyIn` at `counterIn`
     * and queues them for DHT routing-table pre-warming outside fast test mode.
     */
    fun preWarmNextIncomingTarget(chainKeyIn: ByteArray, counterIn: Int) {
        if (isFastTestMode || DhtLeafNode.isFastTestMode) return
        val nextSlot = RatchetChain.deriveSlot(chainKeyIn, counterIn)
        try {
            pollingCoordinator.enqueuePreWarmTarget(nextSlot.target)
            val chunk0Target = ChunkingEngine.deriveChunkTarget(nextSlot.edPrivateKeySeed, 0)
            pollingCoordinator.enqueuePreWarmTarget(chunk0Target)
        } finally {
            nextSlot.msgKey.fill(0)
            nextSlot.edPrivateKeySeed.fill(0)
            nextSlot.nextChainKey.fill(0)
        }
    }

    /**
     * Converts a UUID string `uuidStr` into its 16-byte big-endian representation, falling back
     * to a truncated SHA-256 hash if `uuidStr` is not a valid UUID.
     */
    fun uuidStringToBytes(uuidStr: String): ByteArray = try {
        val u = UUID.fromString(uuidStr)
        val bb = ByteBuffer.allocate(16)
        bb.putLong(u.mostSignificantBits)
        bb.putLong(u.leastSignificantBits)
        bb.array()
    } catch (_: Exception) {
        val hash = CryptoUtils.sha256(uuidStr.toByteArray(Charsets.UTF_8))
        hash.copyOf(16)
    }

    /**
     * Formats a 16-byte big-endian UUID `bytes` array as a canonical UUID string, falling back to
     * lowercase hex on failure.
     */
    fun bytesToUuidString(bytes: ByteArray): String = try {
        val bb = ByteBuffer.wrap(bytes)
        UUID(bb.long, bb.long).toString()
    } catch (_: Exception) {
        CryptoUtils.toHex(bytes)
    }

    /** Emits an informational log entry `msg` under `tag` via `SecureLog`. */
    fun logI(tag: String, msg: String) {
        org.pqchat.dht.debug.SecureLog.i(tag, msg)
    }

    /** Emits a warning log entry `msg` under `tag` via `SecureLog`. */
    fun logW(tag: String, msg: String) {
        org.pqchat.dht.debug.SecureLog.w(tag, msg)
    }

    /**
     * Records synthetic first-send telemetry for self-notes at `seqNum` when research telemetry
     * is enabled.
     */
    fun recordSelfNoteTelemetryIfEnabled(seqNum: Int) {
        if (researchTelemetry?.isEnabled != true) return
        researchTelemetry?.recordPacketEvent(
            role = org.pqchat.dht.research.PacketRole.FIRST_SEND,
            target = CryptoUtils.sha1("self_note:$seqNum".toByteArray()),
            seqNum = seqNum.toLong(),
            payloadBytes = BinaryFrameCodec.TOTAL_FRAME_SIZE,
            rttMs = 1L,
            nodesQueried = dhtLeafNode.lastNodesQueried,
            nodesResponded = dhtLeafNode.lastNodesResponded,
            lookupHops = dhtLeafNode.lastLookupHops,
            success = true,
            republishAttempt = 0
        )
    }

    private fun clearSensitiveCaches() {
        pendingRekeyOfferFrames.values.forEach { it.zeroSensitiveMemory() }
        pendingRekeyOfferFrames.clear()
        deferredGroupControls.values.forEach { list ->
            list.forEach { it.zeroSensitiveMemory() }
        }
        deferredGroupControls.clear()
        recentGroupOutboundFrames.values.forEach { list ->
            synchronized(list) {
                list.forEach { it.zeroSensitiveMemory() }
                list.clear()
            }
        }
        recentGroupOutboundFrames.clear()
        queuedGroupControlRetransmits.clear()
        queuedRekeyOfferContacts.clear()
        queuedGroupFrameRepublishes.clear()
        pendingEarlyGroupControls.clear()
        pendingPostUnlockGroupKeyRelays.clear()
        pendingPostUnlockGroupLeaveRotations.clear()
        broadcastedGroupSenderKeyEpochs.clear()
        groupMemberLastRekeyEpoch.clear()
        wholeRecordShardCache.clearAll()
    }

    /** Zeroes sensitive in-memory key caches, clears deferred queues, and cancels `repositoryScope`. */
    fun close() {
        clearSensitiveCaches()
        repositoryScope.cancel()
    }

    /**
     * Zeroes in-memory cryptographic queues, traffic pools, caches, and cancels in-flight
     * background repository coroutines during a Duress PIN wipe without destroying the scope
     * itself (in production, `KeystoreCrypto.isMasterKeyWiped()` keeps all operations fail-closed).
     */
    fun wipeForDuress() {
        canaryQueue.forEach { it.zeroSensitiveMemory() }
        canaryQueue.clear()
        pendingPreWarmQueue.forEach { it.fill(0) }
        pendingPreWarmQueue.clear()
        pendingGroupControls.values.forEach { it.zeroSensitiveMemory() }
        pendingGroupControls.clear()
        org.pqchat.dht.traffic.PollingWorker.clearRepublishTasks()
        targetLastSeenSeq.clear()
        readIncomingSeqsByContact.clear()
        lastPublishedReadBitmapByContact.clear()
        lastResyncFallbackProbeMs.clear()
        imageDownloadProgressFlow.value = emptyMap()
        verifiedRevocationAlertsFlow.value = emptyMap()
        rekeyInProgressContactsFlow.value = emptySet()
        pendingAckQueue.clear()
        outboundPoissonQueue.clear()
        blindRepublishPool.clear()
        decoyTargetPool.clear()
        clearSensitiveCaches()
        repositoryScope.coroutineContext.cancelChildren()
    }

    /** Cached outbound Type `0x03` rekey offer frame retained for retransmission while awaiting a response. */
    internal data class PendingRekeyOfferFrame(
        /** 20-byte DHT target address where the rekey offer frame was published. */
        val target: ByteArray,
        /** 900-byte AEAD-encrypted Type `0x03` rekey offer frame. */
        val frame: ByteArray,
        /** 32-byte ephemeral Ed25519 signing seed for the rekey offer slot. */
        val edSeed: ByteArray,
        /** Whole-record Reed-Solomon profile captured when the rekey offer was encoded. */
        val coding: AttachmentCoding = AttachmentCoding.OFF
    ) {
        /** Zeroes [edSeed] and [frame] buffers in memory. */
        fun zeroSensitiveMemory() {
            edSeed.fill(0)
            frame.fill(0)
        }
    }

    /** Group control action deferred until an in-flight 1-on-1 PQC rekey completes for the recipient. */
    internal sealed class DeferredGroupControlAction {
        /** UUID string of the target group chat. */
        abstract val groupId: String

        /** Zeroes any embedded group sender chain keys in memory. */
        abstract fun zeroSensitiveMemory()

        /** Deferred Type `0x06` group invite action. */
        data class Invite(
            /** UUID string of the target group chat. */
            override val groupId: String,
            /** 16-byte encoded group identifier. */
            val groupIdBytes: ByteArray,
            /** Group key epoch associated with the invitation. */
            val groupEpoch: Long,
            /** 16-byte encoded sender member identifier. */
            val myMemberIdBytes: ByteArray,
            /** 64-byte sender group chain key shared in the invitation. */
            val myChainKeyOut: ByteArray,
            /** Sender's current group message counter at invitation time. */
            val currentCounter: Long,
            /** Human-readable group display name. */
            val groupName: String,
            /** Summary list of group members included in the invite payload. */
            val membersSummary: List<BinaryFrameCodec.DecodedPayload.GroupMemberSummary>
        ) : DeferredGroupControlAction() {
            override fun zeroSensitiveMemory() {
                myChainKeyOut.fill(0)
            }
        }

        /** Deferred Type `0x06` group rekey, leave, or generic control action. */
        data class RekeyOrControl(
            /** UUID string of the target group chat. */
            override val groupId: String,
            /** Group control subtype byte (`GROUP_SUBTYPE_REKEY`, `GROUP_SUBTYPE_LEAVE`, etc.). */
            val controlSubType: Byte,
            /** 16-byte encoded group identifier. */
            val groupIdBytes: ByteArray,
            /** Group key epoch carried in the control frame. */
            val groupEpoch: Long,
            /** 16-byte encoded sender member identifier. */
            val myMemberIdBytes: ByteArray,
            /** 64-byte sender group chain key carried in the control frame. */
            val myChainKeyOut: ByteArray,
            /** Sender's current group message counter. */
            val currentCounter: Long,
            /** Human-readable group display name. */
            val groupName: String
        ) : DeferredGroupControlAction() {
            override fun zeroSensitiveMemory() {
                myChainKeyOut.fill(0)
            }
        }

        /** Deferred Type `0x06` group member key-bundle relay action. */
        data class KeysBundle(
            /** UUID string of the target group chat. */
            override val groupId: String,
            /** 16-byte encoded group identifier. */
            val groupIdBytes: ByteArray,
            /** Group key epoch at which the key bundle was built. */
            val groupEpoch: Long,
            /** 16-byte encoded sender member identifier. */
            val myMemberIdBytes: ByteArray,
            /** List of active member sender keys and counters included in the bundle. */
            val memberKeys: List<BinaryFrameCodec.DecodedPayload.GroupMemberKey>,
            /** Human-readable group display name. */
            val groupName: String
        ) : DeferredGroupControlAction() {
            override fun zeroSensitiveMemory() {
                memberKeys.forEach { it.chainKey.fill(0) }
            }
        }
    }

    /** Shared process-wide identifiers for [ChatRepositoryContext]. */
    companion object {
        private val globalControlTaskId = AtomicLong(-1000L)
    }
}
