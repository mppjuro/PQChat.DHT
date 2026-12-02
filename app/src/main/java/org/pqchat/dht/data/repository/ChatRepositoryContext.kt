package org.pqchat.dht.data.repository

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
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
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.traffic.BlindRepublishPool
import org.pqchat.dht.traffic.DecoyTargetPool
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.OutboundPoissonQueue
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PendingAck
import org.pqchat.dht.traffic.PendingAckQueue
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

/**
 * Shared state container and dependency context coordinated across single-responsibility
 * repository delegates behind [ChatRepository].
 */
internal class ChatRepositoryContext(
    val contactDao: ContactDao,
    val messageDao: MessageDao,
    val chunkDao: ChunkDao,
    val pendingRekeyOfferDao: PendingRekeyOfferDao?,
    val skippedKeyDao: SkippedKeyDao?,
    val dhtLeafNode: DhtClient,
    val pendingAckQueue: PendingAckQueue,
    val decoyTargetPool: DecoyTargetPool,
    val blindRepublishPool: BlindRepublishPool,
    val outboundPoissonQueue: OutboundPoissonQueue,
    var isStrictPoissonShapingEnabled: Boolean,
    var strictPoissonShapingEnabledProvider: (() -> Boolean)?,
    var isReadReceiptsEnabled: Boolean,
    var readReceiptsEnabledProvider: (() -> Boolean)?,
    var researchTelemetryProvider: (() -> ResearchTelemetryManager?)?,
    val groupDao: GroupDao?,
    val groupMemberDao: GroupMemberDao?,
    val pollDao: PollDao?,
    var settingsManager: AppSettingsManager?,
    var pollBatchRandom: Random,
    val database: org.pqchat.dht.data.db.AppDatabase?
) {
    lateinit var handshakeRepo: HandshakeRepository
    lateinit var directMessageRepo: DirectMessageRepository
    lateinit var groupChatRepo: GroupChatRepository
    lateinit var mediaTransferRepo: MediaTransferRepository
    lateinit var pollingCoordinator: RepublishAndPollingCoordinator
    val outboxPublisher = DhtOutboxPublisher(this)
    val durableDirectDelivery = DurableDirectDelivery(this)
    val codedAttachmentReceiver = CodedAttachmentReceiver(this)

    val repositoryScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    val targetLastSeenSeq = ConcurrentHashMap<String, Long>()
    private val contactMutexes = ConcurrentHashMap<String, Mutex>()
    private val groupMutexes = ConcurrentHashMap<String, Mutex>()
    private val groupMemberStateMutexes = ConcurrentHashMap<String, Mutex>()

    val rekeyInProgressContactsFlow = MutableStateFlow<Set<String>>(emptySet())
    val rekeyInProgressContacts: StateFlow<Set<String>> = rekeyInProgressContactsFlow.asStateFlow()

    val keyRevocationManager = KeyRevocationManager()
    val verifiedRevocationAlertsFlow = MutableStateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>>(emptyMap())
    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>> =
        verifiedRevocationAlertsFlow.asStateFlow()

    init {
        loadPersistedRevocations()
    }

    fun isIdentifierRevoked(identifier: String): Boolean =
        verifiedRevocationAlertsFlow.value.containsKey(identifier)

    fun getRevocationAlert(identifier: String): KeyRevocationManager.VerifiedRevocationAlert? =
        verifiedRevocationAlertsFlow.value[identifier]

    fun recordVerifiedRevocation(alert: KeyRevocationManager.VerifiedRevocationAlert) {
        val updated = verifiedRevocationAlertsFlow.value.toMutableMap()
        updated[alert.revokedIdentifier] = alert
        verifiedRevocationAlertsFlow.value = updated
        persistRevocations(updated)
    }

    fun clearRevocationForContact(contactId: String) {
        val current = verifiedRevocationAlertsFlow.value
        if (!current.containsKey(contactId)) return
        val updated = current.toMutableMap()
        updated.remove(contactId)
        verifiedRevocationAlertsFlow.value = updated
        keyRevocationManager.clearVerifiedRevokedEpoch(contactId)
        persistRevocations(updated)
    }

    fun loadPersistedRevocations() {
        val raw = settingsManager?.loadVerifiedRevocationAlertsJson() ?: return
        if (raw.isBlank()) return
        runCatching {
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
                    requiresQrRehandshake = obj.optBoolean("requiresQrRehandshake", true)
                )
            }
            if (map.isNotEmpty()) {
                verifiedRevocationAlertsFlow.value = map
            }
        }
    }

    private fun persistRevocations(map: Map<String, KeyRevocationManager.VerifiedRevocationAlert>) {
        val sm = settingsManager ?: return
        runCatching {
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
                arr.put(obj)
            }
            sm.saveVerifiedRevocationAlertsJson(arr.toString())
        }
    }

    val imageDownloadProgressFlow = MutableStateFlow<Map<String, ChatRepository.ImageDownloadProgress>>(emptyMap())
    val imageDownloadProgress: StateFlow<Map<String, ChatRepository.ImageDownloadProgress>> =
        imageDownloadProgressFlow.asStateFlow()

    val voiceSegmentAssembler = VoiceSegmentAssembler()
    val readIncomingSeqsByContact = ConcurrentHashMap<String, MutableSet<Int>>()
    val lastPublishedReadBitmapByContact = ConcurrentHashMap<String, Pair<Int, Long>>()
    val lastResyncFallbackProbeMs = ConcurrentHashMap<String, Long>()
    val canaryQueue = ConcurrentLinkedQueue<OutboundPoissonFrame>()
    val pendingPreWarmQueue = ConcurrentLinkedDeque<ByteArray>()

    val pendingGroupControls = ConcurrentHashMap<Long, ChatRepository.PendingGroupControlRecord>()
    val pendingRekeyOfferFrames = ConcurrentHashMap<String, PendingRekeyOfferFrame>()
    val deferredGroupControls = ConcurrentHashMap<String, CopyOnWriteArrayList<DeferredGroupControlAction>>()
    val activeGroupCreations: MutableSet<String> = ConcurrentHashMap.newKeySet()
    val pendingEarlyGroupControls = ConcurrentHashMap<String, CopyOnWriteArrayList<BinaryFrameCodec.DecodedPayload.GroupControl>>()
    val pendingPostUnlockGroupKeyRelays = ConcurrentHashMap<String, MutableSet<String>>()
    val pendingPostUnlockGroupLeaveRotations = ConcurrentHashMap<String, MutableSet<String>>()
    val nextControlTaskId = AtomicLong(-1000L)

    val isPollingBatch = AtomicBoolean(false)
    val groupKeyRelayTimestamps = ConcurrentHashMap<String, Long>()
    val groupKeyRelayCounts = ConcurrentHashMap<String, Int>()
    val relayedGroupMemberKeys = ConcurrentHashMap<String, Set<String>>()
    val broadcastedGroupSenderKeyEpochs = ConcurrentHashMap<String, Long>()
    val groupMemberLastRekeyEpoch = ConcurrentHashMap<String, Long>()
    val recentGroupOutboundFrames = ConcurrentHashMap<String, MutableList<ChatRepository.CachedGroupOutboundFrame>>()

    @Volatile
    var decoyGetRatio: Double = 1.5

    @Volatile
    var enableDecoyGets: Boolean = true

    @Volatile
    var delayedPutMaxMs: Long = 2000L

    @Volatile
    var decoyPutSlotsCount: Int = 1

    @Volatile
    var pollBatchSize: Int = ChatRepository.N_POLL_TARGETS

    @Volatile
    var pollLookaheadWindowSize: Int = 2

    @Volatile
    var intraBatchJitterMinMs: Long = 20L

    @Volatile
    var intraBatchJitterMaxMs: Long = 80L

    var onIncomingMessageDelivered: ((contactId: String, textContent: String, isImage: Boolean) -> Unit)? = null
    var onRepublishTaskUpdated: (() -> Unit)? = null

    @Volatile
    var isFastTestMode: Boolean = false

    val isFastLocalTestbedMode: Boolean
        get() = isFastTestMode && DhtLeafNode.isLocalTestbedActive()

    val isLiveMainlineDht: Boolean
        get() = !DhtLeafNode.isLocalTestbedActive() &&
            (dhtLeafNode is DhtLeafNode ||
                (dhtLeafNode is org.pqchat.dht.network.transport.DualStackDhtClient &&
                    dhtLeafNode.primaryDht is DhtLeafNode))

    val isNetworkBackedDht: Boolean
        get() = !DhtLeafNode.isTestLoopbackMode &&
            (dhtLeafNode is DhtLeafNode ||
                (dhtLeafNode is org.pqchat.dht.network.transport.DualStackDhtClient &&
                    dhtLeafNode.primaryDht is DhtLeafNode))

    val researchTelemetry: ResearchTelemetryManager?
        get() = researchTelemetryProvider?.invoke()

    fun isStrictPoissonShaping(): Boolean =
        if (isFastTestMode || DhtLeafNode.isFastTestMode) false
        else strictPoissonShapingEnabledProvider?.invoke()
            ?: settingsManager?.isStrictPoissonShapingEnabled?.value
            ?: isStrictPoissonShapingEnabled

    fun areReadReceiptsEnabled(): Boolean =
        readReceiptsEnabledProvider?.invoke()
            ?: settingsManager?.isReadReceiptsEnabled?.value
            ?: isReadReceiptsEnabled

    fun getContactMutex(contactId: String): Mutex =
        contactMutexes.computeIfAbsent(contactId) { Mutex() }

    fun getGroupMutex(groupId: String): Mutex =
        groupMutexes.computeIfAbsent(groupId) { Mutex() }

    fun getGroupMemberStateLock(groupId: String): Mutex =
        groupMemberStateMutexes.computeIfAbsent(groupId) { Mutex() }

    fun recordReadSeqs(contactId: String, seqNums: Collection<Int>) {
        if (seqNums.isEmpty()) return
        val set = readIncomingSeqsByContact.computeIfAbsent(contactId) {
            Collections.synchronizedSet(HashSet())
        }
        synchronized(set) {
            set.addAll(seqNums.filter { it >= 0 })
        }
    }

    fun currentReadReceiptWindow(contactId: String): Pair<Int, Long>? {
        if (!areReadReceiptsEnabled() || contactId == ChatRepository.SELF_CONTACT_ID) return null
        val set = readIncomingSeqsByContact[contactId] ?: return null
        val snapshot = synchronized(set) { set.toList() }
        return CoverAckProtocol.buildReadReceiptWindow(snapshot)
    }

    fun enqueueCoverAck(
        contactId: String,
        messageId: String,
        ratchetKey: ByteArray,
        seqNum: Int,
        dhtSeq: Long = DhtClient.DEFAULT_MUTABLE_SEQ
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
                dhtSeq = dhtSeq
            )
        )
    }

    fun pollPendingSafetyCanary(): OutboundPoissonFrame? = canaryQueue.poll()

    fun currentRecordCoding(): AttachmentCoding =
        settingsManager?.attachmentCoding?.value ?: AttachmentCoding.OFF

    fun isRecordCodingEnabled(): Boolean = currentRecordCoding() != AttachmentCoding.OFF

    suspend fun putCodedRecord(
        target: ByteArray,
        frame: ByteArray,
        seq: Long,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        coding: AttachmentCoding = currentRecordCoding(),
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): Boolean = WholeRecordCoding.put(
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

    suspend fun putCodedTombstones(
        target: ByteArray,
        seq: Long,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        coding: AttachmentCoding = currentRecordCoding()
    ): Boolean {
        if (coding.totalShards == 1) {
            return dhtLeafNode.putMutable(
                target = target,
                v = BinaryFrameCodec.createTombstonePayload(),
                seq = seq,
                salt = null,
                sk = seed,
                skipLocalStore = skipLocalStore
            )
        }
        val shards = WholeRecordCoding.tombstones(target, seed, seq, coding.totalShards)
        return try {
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

    suspend fun getCodedRecord(
        target: ByteArray,
        seed: ByteArray,
        skipLocalStore: Boolean = true,
        timeoutMs: Long = DhtLeafNode.FAST_GET_TIMEOUT_MS,
        minSeq: Long = -1L,
        discoveryEnabled: Boolean = isRecordCodingEnabled(),
        packetType: TransportPacketType = TransportPacketType.SMALL_TEXT
    ): DhtLeafNode.MutableItem? {
        val record = WholeRecordCoding.get(
            dht = dhtLeafNode,
            baseTarget = target,
            baseSeed = seed,
            discoveryEnabled = discoveryEnabled,
            timeoutMs = timeoutMs,
            minSeq = minSeq,
            skipLocalStore = skipLocalStore,
            packetType = packetType
        ) ?: return null
        record.originalItem?.let { return it }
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
        coding: AttachmentCoding = currentRecordCoding()
    ): List<DhtOutboxRecord> {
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
                    remainingAttempts = remainingAttempts
                )
            }
        } finally {
            shards.forEach { it.close() }
        }
    }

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

    fun uuidStringToBytes(uuidStr: String): ByteArray {
        return try {
            val u = UUID.fromString(uuidStr)
            val bb = ByteBuffer.allocate(16)
            bb.putLong(u.mostSignificantBits)
            bb.putLong(u.leastSignificantBits)
            bb.array()
        } catch (_: Exception) {
            val hash = CryptoUtils.sha256(uuidStr.toByteArray(Charsets.UTF_8))
            hash.copyOf(16)
        }
    }

    fun bytesToUuidString(bytes: ByteArray): String {
        return try {
            val bb = ByteBuffer.wrap(bytes)
            UUID(bb.long, bb.long).toString()
        } catch (_: Exception) {
            CryptoUtils.toHex(bytes)
        }
    }

    fun logI(tag: String, msg: String) {
        org.pqchat.dht.debug.SecureLog.i(tag, msg)
    }

    fun logW(tag: String, msg: String) {
        org.pqchat.dht.debug.SecureLog.w(tag, msg)
    }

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

    fun close() {
        pendingRekeyOfferFrames.values.forEach { it.edSeed.fill(0) }
        pendingRekeyOfferFrames.clear()
        deferredGroupControls.clear()
        pendingEarlyGroupControls.clear()
        pendingPostUnlockGroupKeyRelays.clear()
        pendingPostUnlockGroupLeaveRotations.clear()
        broadcastedGroupSenderKeyEpochs.clear()
        groupMemberLastRekeyEpoch.clear()
        repositoryScope.cancel()
    }

    internal data class PendingRekeyOfferFrame(
        val target: ByteArray,
        val frame: ByteArray,
        val edSeed: ByteArray
    )

    internal sealed class DeferredGroupControlAction {
        abstract val groupId: String

        data class Invite(
            override val groupId: String,
            val groupIdBytes: ByteArray,
            val groupEpoch: Long,
            val myMemberIdBytes: ByteArray,
            val myChainKeyOut: ByteArray,
            val currentCounter: Long,
            val groupName: String,
            val membersSummary: List<BinaryFrameCodec.DecodedPayload.GroupMemberSummary>
        ) : DeferredGroupControlAction()

        data class RekeyOrControl(
            override val groupId: String,
            val controlSubType: Byte,
            val groupIdBytes: ByteArray,
            val groupEpoch: Long,
            val myMemberIdBytes: ByteArray,
            val myChainKeyOut: ByteArray,
            val currentCounter: Long,
            val groupName: String
        ) : DeferredGroupControlAction()

        data class KeysBundle(
            override val groupId: String,
            val groupIdBytes: ByteArray,
            val groupEpoch: Long,
            val myMemberIdBytes: ByteArray,
            val memberKeys: List<BinaryFrameCodec.DecodedPayload.GroupMemberKey>,
            val groupName: String
        ) : DeferredGroupControlAction()
    }
}
