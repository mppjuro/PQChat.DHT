package org.pqchat.dht.traffic

import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.Ed25519Engine
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.dht.bencode.Bencode
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.WholeRecordCoding
import kotlin.math.ln

/**
 * Poisson Process Cover Traffic Generator (Chaffing).
 *
 * Intervals delta_t follow an exponential distribution:
 * delta_t = - (1 / lambda) * ln(U), where U ~ Uniform(0, 1)
 *
 * Masks transmission patterns so external observers cannot distinguish
 * between real conversations and background noise.
 * @property lambda Poisson arrival rate in events per second (default: 1 event per 480s).
 * @property pendingAckQueue Queue of cover-traffic acknowledgments awaiting emission.
 * @property outboundPoissonQueue WFQ-scheduled queue of real outbound 900-byte frames.
 * @property decoyTargetPool Pool of populated DHT targets used for decoy GET padding.
 * @property blindRepublishPool Cache of third-party BEP 44 records eligible for blind republishing.
 * @property isCrowdsourcedRepublishEnabled Static fallback flag enabling blind crowdsourced republishing.
 * @property crowdsourcedRepublishEnabledProvider Optional dynamic provider overriding [isCrowdsourcedRepublishEnabled].
 * @property isReadReceiptsEnabled Static fallback flag enabling read-receipt bitmaps inside cover ACKs.
 * @property readReceiptsEnabledProvider Optional dynamic provider overriding [isReadReceiptsEnabled].
 * @property safetyCanaryProvider Optional suspending provider injecting covert `0x0B` Safety Canary frames into dummy slots.
 * @property researchTelemetryProvider Optional provider returning the active [org.pqchat.dht.research.ResearchTelemetryManager].
 * @property random Random source used for exponential inter-arrival sampling and decoy generation.
 * @property strictShapingEnabled Provider indicating whether outbound frames must wait for Poisson ticks.
 * @property recordCodingProvider Provider returning the active Reed-Solomon [AttachmentCoding] preset.
 * @property dispatcher Coroutine dispatcher driving the background Poisson loop.
 * @property clock Epoch millisecond clock provider used for timestamps and TTL evaluations.
 */
class PoissonTrafficGenerator(
    private val dhtLeafNode: DhtClient,
    @Volatile var lambda: Double = 1.0 / 480.0, // average once every 8 minutes (480s)
    val pendingAckQueue: PendingAckQueue = PendingAckQueue(),
    val outboundPoissonQueue: OutboundPoissonQueue = OutboundPoissonQueue(),
    val decoyTargetPool: DecoyTargetPool = DecoyTargetPool.defaultInstance,
    val blindRepublishPool: BlindRepublishPool = BlindRepublishPool.defaultInstance,
    var isCrowdsourcedRepublishEnabled: Boolean = true,
    var crowdsourcedRepublishEnabledProvider: (() -> Boolean)? = null,
    var isReadReceiptsEnabled: Boolean = true,
    var readReceiptsEnabledProvider: (() -> Boolean)? = null,
    var safetyCanaryProvider: (suspend () -> OutboundPoissonFrame?)? = null,
    var researchTelemetryProvider: (() -> org.pqchat.dht.research.ResearchTelemetryManager?)? = {
        try {
            org.pqchat.dht.PQChatApplication.instance.researchTelemetryManager
        } catch (_: Throwable) {
            null
        }
    },
    var random: java.util.Random = CryptoUtils.secureRandom,
    private val strictShapingEnabled: () -> Boolean = { true },
    private val recordCodingProvider: () -> AttachmentCoding = { AttachmentCoding.OFF },
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = { System.currentTimeMillis() },
    /** Optional suspending hook invoked right before polling queues on each tick to refill due outbox rows. */
    var onBeforeTickRefill: (suspend () -> Unit)? = null
) : java.io.Closeable {
    /**
     * Telemetry event emitted whenever a cover or real outbound packet tick completes.
     *
     * @property timestamp Epoch timestamp in milliseconds when the event was emitted.
     * @property targetHex Hex-encoded 20-byte DHT target address written.
     * @property intervalSeconds Exponential inter-arrival delay preceding this tick, in seconds.
     * @property isAck `true` if this tick emitted a cover-traffic ACK.
     * @property isBlindRepublish `true` if this tick republished a cached third-party BEP 44 entry.
     * @property isFirstSend `true` if this tick transmitted an actual queued user/control frame.
     * @property payloadSize Size in bytes of the emitted frame (900 bytes for standard frames, 0 if skipped).
     * @property success Whether the underlying DHT write succeeded.
     */
    data class CoverEvent(
        val timestamp: Long,
        val targetHex: String,
        val intervalSeconds: Double,
        val isAck: Boolean = false,
        val isBlindRepublish: Boolean = false,
        val isFirstSend: Boolean = false,
        val payloadSize: Int = 900,
        val success: Boolean = true
    )

    /** Returns whether blind crowdsourced republishing is currently enabled. */
    fun isCrowdsourcedEnabled(): Boolean =
        crowdsourcedRepublishEnabledProvider?.invoke() ?: isCrowdsourcedRepublishEnabled

    /** Returns whether read-receipt bitmaps are currently enabled for cover ACKs. */
    fun areReadReceiptsEnabled(): Boolean =
        readReceiptsEnabledProvider?.invoke() ?: isReadReceiptsEnabled

    /** Returns whether strict Poisson traffic shaping is currently enabled. */
    fun isStrictShapingActive(): Boolean = strictShapingEnabled()

    /**
     * Updates the active Poisson arrival rate [newLambda] (in events per second) if finite and positive.
     *
     * @param newLambda New arrival rate parameter lambda.
     */
    fun updateLambda(newLambda: Double) {
        require(newLambda.isFinite() && newLambda > 0.0) { "Poisson lambda must be finite and positive" }
        lambda = newLambda
    }

    private val scope = CoroutineScope(dispatcher + SupervisorJob())
    private val tickMutex = Mutex()
    private val _eventFlow = MutableSharedFlow<CoverEvent>(replay = 50)

    /** Shared flow emitting [CoverEvent] records for diagnostics and network visualization. */
    val eventFlow: SharedFlow<CoverEvent> = _eventFlow.asSharedFlow()

    /** Accelerates inter-arrival intervals and disables dummy noise when enabled for tests. */
    @Volatile
    var isFastMode: Boolean = false
        set(value) {
            if (field != value) {
                field = value
                nextScheduledTickAtMs = 0L
                rescheduleSignal.trySend(Unit)
            }
        }

    @Volatile
    private var isRunning = false
    private var loopJob: Job? = null

    /** Returns `true` while the background Poisson tick loop is active. */
    val isLoopRunning: Boolean get() = isRunning

    /** Epoch millisecond deadline for the next scheduled Poisson tick, or `0L` if unscheduled. */
    @Volatile
    var nextScheduledTickAtMs: Long = 0L
        private set

    /** Epoch millisecond timestamp when the most recent tick finished executing, or `0L` if none. */
    @Volatile
    var lastTickCompletedAtMs: Long = 0L
        private set

    private val rescheduleSignal = Channel<Unit>(Channel.CONFLATED)

    /**
     * Compute next Poisson interval delta_t in milliseconds.
     */
    fun computeNextIntervalMs(currentLambda: Double = lambda): Long {
        if (isFastMode) {
            return if (outboundPoissonQueue.peek() != null || pendingAckQueue.peek() != null) 50L else 1000L
        }
        val u = random.nextDouble().coerceIn(1e-10, 1.0 - 1e-10)
        val deltaSeconds = -(1.0 / currentLambda) * ln(u)
        return (deltaSeconds * 1000.0).toLong().coerceAtLeast(1000L)
    }

    /**
     * Emits a single cover traffic tick according to strict priority order:
     * 1. Priority 1: Pending user message from OutboundPoissonQueue (Strict Poisson Traffic Shaping, FIRST_SEND).
     * 2. Priority 2: Pending encrypted Cover-Traffic ACK token (COVER_ACK_SENT).
     * 3. Priority 3: Crowdsourced third-party BEP 44 republish from BlindRepublishPool (CROWD_REPUBLISH).
     * 4. Priority 4 (Fallback): Synthetic CSPRNG dummy decoy packet (COVER_DUMMY_SENT).
     */
    suspend fun processCoverTrafficTick(delayMs: Long = 0L): CoverEvent = tickMutex.withLock {
        val event = executeCoverTrafficTickLocked(delayMs)
        if (isRunning) {
            nextScheduledTickAtMs = clock() + computeNextIntervalMs()
            rescheduleSignal.trySend(Unit)
        }
        event
    }

    /**
     * Executes a single scheduled tick only when [nextScheduledTickAtMs] has elapsed (or is unset),
     * preventing background workers and Doze alarms from injecting extra writes between Poisson ticks.
     *
     * @param nowMs Current epoch timestamp in milliseconds used to check the scheduled deadline.
     * @return The emitted [CoverEvent], or `null` if the next tick is not yet due or emission is blocked.
     */
    suspend fun processScheduledTickIfDue(nowMs: Long = clock()): CoverEvent? = tickMutex.withLock {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() ||
            dhtLeafNode.torTransportMode == org.pqchat.dht.dht.leaf.TorTransportMode.BLOCKED_ERROR
        ) {
            return@withLock null
        }
        val deadline = nextScheduledTickAtMs
        if (deadline > 0L && nowMs < deadline) {
            return@withLock null
        }
        val elapsedDelayMs = if (lastTickCompletedAtMs > 0L) (nowMs - lastTickCompletedAtMs).coerceAtLeast(0L) else 0L
        val event = executeCoverTrafficTickLocked(elapsedDelayMs)
        if (isRunning || deadline > 0L) {
            nextScheduledTickAtMs = clock() + computeNextIntervalMs()
            rescheduleSignal.trySend(Unit)
        }
        event
    }

    private suspend fun executeCoverTrafficTickLocked(delayMs: Long): CoverEvent {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() ||
            dhtLeafNode.torTransportMode == org.pqchat.dht.dht.leaf.TorTransportMode.BLOCKED_ERROR
        ) {
            return CoverEvent(clock(), "", delayMs / 1000.0, payloadSize = 0, success = false)
        }

        try {
            onBeforeTickRefill?.invoke()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {}

        val strict = strictShapingEnabled()
        if (!strict) {
            val coding = recordCodingProvider()
            if (coding != AttachmentCoding.OFF) {
                val pendingAck = pendingAckQueue.poll()
                if (pendingAck != null) {
                    val ackSeed: ByteArray
                    val ackTarget: ByteArray
                    val ackPayload: ByteArray
                    try {
                        ackSeed = org.pqchat.dht.protocol.CoverAckProtocol.deriveAckSeed(pendingAck.ratchetKey, pendingAck.messageId)
                        ackTarget = org.pqchat.dht.protocol.CoverAckProtocol.computeAckTarget(pendingAck.ratchetKey, pendingAck.messageId)
                        val receiptsEnabled = areReadReceiptsEnabled()
                        ackPayload = org.pqchat.dht.protocol.CoverAckProtocol.createAckPayload(
                            ratchetKey = pendingAck.ratchetKey,
                            messageId = pendingAck.messageId,
                            seqNum = pendingAck.seqNum,
                            readBaseSeq = if (receiptsEnabled) pendingAck.readBaseSeq else null,
                            readSeqBitmap = if (receiptsEnabled) pendingAck.readSeqBitmap else 0L,
                            selectiveAckBaseSeq = pendingAck.selectiveAckBaseSeq,
                            selectiveAckBitmap = pendingAck.selectiveAckBitmap
                        )
                    } finally {
                        pendingAck.zeroSensitiveMemory()
                    }
                    val tStart = clock()
                    val ok = try {
                        WholeRecordCoding.put(
                            dht = dhtLeafNode,
                            frame = ackPayload,
                            baseTarget = ackTarget,
                            baseSeed = ackSeed,
                            seq = pendingAck.dhtSeq,
                            dataShards = coding.dataShards,
                            totalShards = coding.totalShards
                        )
                    } finally {
                        ackSeed.fill(0)
                        ackPayload.fill(0)
                    }
                    val rttMs = clock() - tStart
                    try {
                        researchTelemetryProvider?.invoke()?.recordPacketEvent(
                            role = org.pqchat.dht.research.PacketRole.COVER_ACK_SENT,
                            target = ackTarget,
                            seqNum = pendingAck.seqNum.toLong(),
                            payloadBytes = ackPayload.size,
                            rttMs = rttMs,
                            nodesQueried = dhtLeafNode.lastNodesQueried,
                            nodesResponded = dhtLeafNode.lastNodesResponded,
                            lookupHops = dhtLeafNode.lastLookupHops,
                            success = ok,
                            republishAttempt = 0,
                            poissonLambda = lambda
                        )
                    } catch (_: Throwable) {}
                    if (ok) decoyTargetPool.registerPopulatedTarget(ackTarget)
                    val event = CoverEvent(
                        timestamp = clock(),
                        targetHex = CryptoUtils.toHex(ackTarget),
                        intervalSeconds = delayMs / 1000.0,
                        isAck = true,
                        isBlindRepublish = false,
                        isFirstSend = false,
                        payloadSize = ackPayload.size,
                        success = ok
                    )
                    lastTickCompletedAtMs = event.timestamp
                    _eventFlow.emit(event)
                    return event
                }
            }
        }

        val coverProvider: () -> OutboundPoissonFrame? = cover@{
            val pendingAck = pendingAckQueue.poll()
            if (pendingAck != null) {
                val coding = recordCodingProvider()
                val ackSeed: ByteArray
                val ackTarget: ByteArray
                val ackPayload: ByteArray
                try {
                    ackSeed = org.pqchat.dht.protocol.CoverAckProtocol.deriveAckSeed(pendingAck.ratchetKey, pendingAck.messageId)
                    ackTarget = org.pqchat.dht.protocol.CoverAckProtocol.computeAckTarget(pendingAck.ratchetKey, pendingAck.messageId)
                    val receiptsEnabled = areReadReceiptsEnabled()
                    ackPayload = org.pqchat.dht.protocol.CoverAckProtocol.createAckPayload(
                        ratchetKey = pendingAck.ratchetKey,
                        messageId = pendingAck.messageId,
                        seqNum = pendingAck.seqNum,
                        readBaseSeq = if (receiptsEnabled) pendingAck.readBaseSeq else null,
                        readSeqBitmap = if (receiptsEnabled) pendingAck.readSeqBitmap else 0L,
                        selectiveAckBaseSeq = pendingAck.selectiveAckBaseSeq,
                        selectiveAckBitmap = pendingAck.selectiveAckBitmap
                    )
                } finally {
                    pendingAck.zeroSensitiveMemory()
                }
                if (coding == AttachmentCoding.OFF) {
                    return@cover OutboundPoissonFrame(
                        target = ackTarget,
                        payload = ackPayload,
                        seq = pendingAck.dhtSeq,
                        salt = null,
                        sk = ackSeed,
                        skipLocalStore = true,
                        seqNum = pendingAck.seqNum,
                        contactId = pendingAck.contactId,
                        isCoverAck = true,
                        packetClass = PacketClass.BACKGROUND_COVER
                    )
                }
                var shards: List<WholeRecordCoding.WriteShard>? = null
                return@cover try {
                    val encoded = WholeRecordCoding.encode(
                        frame = ackPayload,
                        baseTarget = ackTarget,
                        baseSeed = ackSeed,
                        seq = pendingAck.dhtSeq,
                        dataShards = coding.dataShards,
                        totalShards = coding.totalShards
                    ).also { shards = it }
                    for (shard in encoded.drop(1)) {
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
                                skipLocalStore = true,
                                seqNum = pendingAck.seqNum,
                                contactId = pendingAck.contactId,
                                isCoverAck = true,
                                preSignedPublicKey = pair.publicKey,
                                preSignedSig = sig,
                                packetClass = PacketClass.BACKGROUND_COVER
                            )
                        )
                    }
                    val first = encoded.first()
                    // Shard zero must use the same fixed-sequence signature path as all aliases.
                    val pair = Ed25519Engine.generateKeyPairFromSeed(first.signingSeed)
                    val sig = try {
                        Ed25519Engine.sign(first.signingSeed, Bencode.encodeBep44SignData(first.value, first.seq, null))
                    } finally {
                        pair.seed.fill(0)
                    }
                    OutboundPoissonFrame(
                        target = first.target,
                        payload = first.value,
                        seq = first.seq,
                        salt = null,
                        sk = ByteArray(0),
                        skipLocalStore = true,
                        seqNum = pendingAck.seqNum,
                        contactId = pendingAck.contactId,
                        isCoverAck = true,
                        preSignedPublicKey = pair.publicKey,
                        preSignedSig = sig,
                        packetClass = PacketClass.BACKGROUND_COVER
                    )
                } finally {
                    ackPayload.fill(0)
                    ackSeed.fill(0)
                    shards?.forEach { it.close() }
                }
            }
            val now = clock()
            if (!isFastMode && isCrowdsourcedEnabled() && blindRepublishPool.size(now) > 0) {
                val entry = blindRepublishPool.sampleRandomEntry(now)
                if (entry != null) {
                    return@cover OutboundPoissonFrame(
                        target = entry.target,
                        payload = entry.v,
                        seq = entry.seq,
                        salt = entry.salt,
                        sk = ByteArray(0),
                        skipLocalStore = true,
                        isBlindRepublish = true,
                        preSignedPublicKey = entry.publicKey,
                        preSignedSig = entry.sig,
                        packetClass = PacketClass.BACKGROUND_COVER
                    )
                }
            }
            null
        }

        var outboundFrame: OutboundPoissonFrame? = null
        var skips = 0
        while (outboundFrame == null && skips < MAX_CANCELED_SKIPS) {
            val candidate = if (strict) {
                outboundPoissonQueue.poll(coverProvider)
            } else {
                outboundPoissonQueue.pollTickOnly()
            }
            if (candidate == null) {
                break
            } else if (candidate.beforeSend?.invoke() == false) {
                try {
                    candidate.onSent?.invoke(false)
                } finally {
                    candidate.sk.fill(0)
                }
                skips++
            } else {
                outboundFrame = candidate
            }
        }
        if (outboundFrame == null) {
            outboundFrame = coverProvider()
        }
        val queueDelayNanos = outboundFrame?.enqueuedAtNanos?.let { System.nanoTime() - it }
        val event = if (outboundFrame != null) {
            val tStart = clock()
            var ok = false
            try {
                ok = dhtLeafNode.putScheduledFrame(
                    frame = outboundFrame.copy(beforeSend = null),
                    uniformCoverTransport = strict
                )
            } finally {
                outboundFrame.sk.fill(0)
                outboundFrame.onSent?.invoke(ok)
            }
            val isDummy = outboundFrame.isDummyCover
            val isAck = outboundFrame.isCoverAck
            val isRepublish = outboundFrame.isBlindRepublish
            val isFirstSend = !isDummy && !isAck && !isRepublish
            if (isFirstSend && queueDelayNanos != null) {
                researchTelemetryProvider?.invoke()?.recordCoverQueueDelay(outboundFrame.transportPacketType, queueDelayNanos)
            }
            val rttMs = clock() - tStart
            val telemetryRole = when {
                isAck -> org.pqchat.dht.research.PacketRole.COVER_ACK_SENT
                isRepublish -> org.pqchat.dht.research.PacketRole.CROWD_REPUBLISH
                isDummy -> org.pqchat.dht.research.PacketRole.COVER_DUMMY_SENT
                outboundFrame.packetClass == PacketClass.GROUP_MESSAGE -> org.pqchat.dht.research.PacketRole.GROUP_FAN_OUT
                else -> org.pqchat.dht.research.PacketRole.FIRST_SEND
            }
            try {
                researchTelemetryProvider?.invoke()?.recordPacketEvent(
                    role = telemetryRole,
                    target = outboundFrame.target,
                    seqNum = if (isRepublish) outboundFrame.seq else outboundFrame.seqNum.toLong(),
                    payloadBytes = outboundFrame.payload.size,
                    rttMs = rttMs,
                    nodesQueried = dhtLeafNode.lastNodesQueried,
                    nodesResponded = dhtLeafNode.lastNodesResponded,
                    lookupHops = dhtLeafNode.lastLookupHops,
                    success = ok,
                    republishAttempt = 0,
                    poissonLambda = lambda
                )
            } catch (_: Throwable) {}
            decoyTargetPool.registerPopulatedTarget(outboundFrame.target)
            CoverEvent(
                timestamp = clock(),
                targetHex = CryptoUtils.toHex(outboundFrame.target),
                intervalSeconds = delayMs / 1000.0,
                isAck = isAck,
                isBlindRepublish = isRepublish,
                isFirstSend = isFirstSend,
                payloadSize = outboundFrame.payload.size,
                success = ok
            )
        } else {
            emitDummyCover(delayMs)
        }
        if (event.payloadSize > 0) {
            lastTickCompletedAtMs = event.timestamp
            if (org.pqchat.dht.BuildConfig.DEBUG) {
                val category = when {
                    event.isAck -> org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.COVER_ACK
                    event.isBlindRepublish -> org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.BLIND_REPUBLISH
                    event.isFirstSend -> org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.REAL_MESSAGE
                    event.intervalSeconds > 0.0 -> org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.POISSON_NOISE
                    else -> org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.COVER_TRAFFIC
                }
                val label = when (category) {
                    org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.COVER_ACK -> "Cover ACK"
                    org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.BLIND_REPUBLISH -> "Blind Republish"
                    org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.REAL_MESSAGE -> "Real Message"
                    org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory.POISSON_NOISE -> "Poisson Dummy"
                    else -> "Empty Cover"
                }
                org.pqchat.dht.debug.MessageDebugLogger.logCoverTrafficEvent(
                    category = category,
                    targetHashHex = event.targetHex,
                    frameSizeBytes = event.payloadSize,
                    intervalSeconds = event.intervalSeconds,
                    label = label
                )
            }
            _eventFlow.emit(event)
        }
        return event
    }

    private suspend fun emitDummyCover(delayMs: Long): CoverEvent {
        val canaryFrame = safetyCanaryProvider?.invoke()
        if (canaryFrame != null) {
            val tStart = clock()
            val ok = try {
                dhtLeafNode.putScheduledFrame(
                    frame = canaryFrame,
                    uniformCoverTransport = strictShapingEnabled()
                )
            } finally {
                canaryFrame.sk.fill(0)
            }
            val rttMs = clock() - tStart
            try {
                researchTelemetryProvider?.invoke()?.recordPacketEvent(
                    role = org.pqchat.dht.research.PacketRole.FIRST_SEND,
                    target = canaryFrame.target,
                    seqNum = canaryFrame.seqNum.toLong(),
                    payloadBytes = canaryFrame.payload.size,
                    rttMs = rttMs,
                    nodesQueried = dhtLeafNode.lastNodesQueried,
                    nodesResponded = dhtLeafNode.lastNodesResponded,
                    lookupHops = dhtLeafNode.lastLookupHops,
                    success = ok,
                    republishAttempt = 0,
                    poissonLambda = lambda
                )
            } catch (_: Throwable) {}
            decoyTargetPool.registerPopulatedTarget(canaryFrame.target)
            try {
                canaryFrame.onSent?.invoke(ok)
            } catch (_: Throwable) {}
            return CoverEvent(
                timestamp = clock(),
                targetHex = CryptoUtils.toHex(canaryFrame.target),
                intervalSeconds = delayMs / 1000.0,
                isAck = false,
                isBlindRepublish = false,
                isFirstSend = true,
                payloadSize = canaryFrame.payload.size,
                success = ok
            )
        }

        if (isFastMode || !strictShapingEnabled()) {
            return CoverEvent(clock(), "", delayMs / 1000.0, payloadSize = 0, success = false)
        }

        val publishedTarget = dhtLeafNode.sendCoverTrafficDummy()
        val actualTarget = publishedTarget ?: CryptoUtils.secureRandomBytes(20)
        try {
            researchTelemetryProvider?.invoke()?.recordPacketEvent(
                role = org.pqchat.dht.research.PacketRole.COVER_DUMMY_SENT,
                target = actualTarget,
                payloadBytes = 900,
                nodesQueried = dhtLeafNode.lastNodesQueried,
                nodesResponded = dhtLeafNode.lastNodesResponded,
                lookupHops = dhtLeafNode.lastLookupHops,
                success = publishedTarget != null,
                poissonLambda = lambda
            )
        } catch (_: Throwable) {}
        decoyTargetPool.registerPopulatedTarget(actualTarget)
        return CoverEvent(
            timestamp = clock(),
            targetHex = CryptoUtils.toHex(actualTarget),
            intervalSeconds = delayMs / 1000.0,
            isAck = false,
            isBlindRepublish = false,
            isFirstSend = false,
            payloadSize = 900,
            success = publishedTarget != null
        )
    }

    /** Starts the background Poisson tick loop if not already running. */
    fun start() {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (isRunning) return
        isRunning = true

        loopJob = scope.launch {
            while (isRunning) {
                val delayMs = tickMutex.withLock {
                    val now = clock()
                    val existing = nextScheduledTickAtMs
                    if (existing > now) {
                        (existing - now).coerceAtLeast(1L)
                    } else {
                        computeNextIntervalMs().also { nextScheduledTickAtMs = now + it }
                    }
                }
                val sleepStartMs = clock()
                val rescheduled = withTimeoutOrNull(delayMs) {
                    rescheduleSignal.receive()
                    true
                } ?: false
                if (rescheduled) continue
                if (!isRunning) break
                val actualDelayMs = (clock() - sleepStartMs).coerceAtLeast(0L)
                val jitterMs = (actualDelayMs - delayMs).coerceAtLeast(0L)

                try {
                    val event = tickMutex.withLock {
                        if (!isRunning || clock() < nextScheduledTickAtMs) {
                            return@withLock null
                        }
                        executeCoverTrafficTickLocked(delayMs).also {
                            nextScheduledTickAtMs = clock() + computeNextIntervalMs()
                        }
                    } ?: continue
                    if (event.payloadSize == 0) continue
                    val telemetry = researchTelemetryProvider?.invoke()
                    if (telemetry?.isSamplingNetwork == true) {
                        val role = when {
                            event.isFirstSend -> org.pqchat.dht.research.PacketRole.FIRST_SEND
                            event.isAck -> org.pqchat.dht.research.PacketRole.COVER_ACK_SENT
                            event.isBlindRepublish -> org.pqchat.dht.research.PacketRole.CROWD_REPUBLISH
                            else -> org.pqchat.dht.research.PacketRole.COVER_DUMMY_SENT
                        }
                        telemetry.recordTrafficInterval(
                            role = role,
                            scheduledDelayMs = delayMs,
                            actualDelayMs = actualDelayMs,
                            wakeUpJitterMs = jitterMs,
                            poissonLambda = lambda
                        )
                    }
                } catch (_: Exception) {}
            }
        }
    }

    /** Pauses the Poisson tick loop and cancels in-flight ticks without destroying the internal coroutine scope. */
    fun pause() {
        isRunning = false
        loopJob?.cancel()
        loopJob = null
        scope.coroutineContext.cancelChildren()
        nextScheduledTickAtMs = 0L
        rescheduleSignal.tryReceive()
    }

    /** Stops the Poisson tick loop and cancels the internal coroutine scope. */
    fun stop() {
        pause()
        scope.cancel()
    }

    /** Closes this traffic generator by stopping its background loop. */
    override fun close() {
        stop()
    }

    /**
     * Immediately triggers processing of a pending cover traffic tick (e.g. when Tor connection is established).
     * Under Strict Poisson shaping this is a no-op unless [allowDuringStrictShaping] is explicitly `true`
     * (reserved for the one-shot emergency duress safety canary before permanent pause).
     */
    fun triggerImmediateTick(allowDuringStrictShaping: Boolean = false) {
        if (!isRunning || org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        if (!allowDuringStrictShaping && strictShapingEnabled()) return
        scope.launch {
            try {
                processCoverTrafficTick(0L)
            } catch (_: Exception) {}
        }
    }

    private companion object {
        const val MAX_CANCELED_SKIPS = 64
    }
}
