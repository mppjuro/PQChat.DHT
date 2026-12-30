package org.pqchat.dht.data.repository

import androidx.room.withTransaction
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.SqiSignEngine
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.DhtOutboxRecord
import org.pqchat.dht.data.db.DirectSignatureKey
import org.pqchat.dht.data.db.EncryptedBlob
import org.pqchat.dht.data.db.EncryptedLong
import org.pqchat.dht.data.db.EncryptedText
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.SkippedKeyEntity
import org.pqchat.dht.data.settings.DefaultRepublishConfig
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.network.transport.DualStackDhtClient
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.CompressedMicroDocData
import org.pqchat.dht.protocol.ContactIntroducerData
import org.pqchat.dht.protocol.CoverAckProtocol
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.protocol.LocationPinData
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.RekeyCoordinator
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.research.PacketRole
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass
import org.pqchat.dht.traffic.PendingAck
import org.pqchat.dht.traffic.PollingWorker
import org.pqchat.dht.traffic.putScheduledFrame

/**
 * Handles 1-on-1 message encryption, outbox queuing/draining, resends, read receipts,
 * ephemeral expiration/wiping, safety canaries, and single-slot/lookahead polling.
 */
internal class DirectMessageRepository(
    private val ctx: ChatRepositoryContext
) {
    /** Returns a cold `Flow` of all messages for `contactId`, emitting an empty list on error. */
    fun getMessagesFlow(contactId: String): Flow<List<MessageEntity>> = ctx.messageDao.getMessagesForContactFlow(contactId).catch { emit(emptyList()) }

    /**
     * Encrypts and queues Type `0x0B` safety-canary alert frames for all trusted emergency contacts
     * (or all contacts on duress/manual SOS if none are configured), returning the queued count.
     */
    suspend fun triggerSafetyCanary(
        triggerReason: Byte,
        latitude: Double = 0.0,
        longitude: Double = 0.0,
        customNote: String? = null
    ): Int = withContext(Dispatchers.IO) {
        val sm = ctx.settingsManager
        val configuredIds = sm?.deadManTrustedContactIds?.value ?: emptySet()
        val trustedIds = if (configuredIds.isNotEmpty()) {
            configuredIds
        } else if (triggerReason == BinaryFrameCodec.CANARY_REASON_DURESS_PIN || triggerReason == BinaryFrameCodec.CANARY_REASON_MANUAL_SOS) {
            ctx.contactDao.getAllContactsFlow().first().map { it.id }.toSet()
        } else {
            emptySet()
        }
        if (trustedIds.isEmpty()) return@withContext 0

        val note = customNote ?: sm?.deadManEmergencyNote?.value ?: "Safety canary emergency alarm"
        var queuedCount = 0

        for (contactId in trustedIds) {
            ctx.getContactMutex(contactId).withLock {
                val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock
                val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
                val canaryUuid = UUID.randomUUID()
                val canaryIdBytes = ctx.uuidStringToBytes(canaryUuid.toString())
                val now = System.currentTimeMillis()

                val plaintext = BinaryFrameCodec.encodeSafetyCanary(
                    seqNum = contact.counterOut and 0xFFFF,
                    ackNum = contact.receivedBitmapBase and 0xFFFF,
                    timestampUTC = now,
                    triggerReason = triggerReason,
                    canaryId = canaryIdBytes,
                    triggerTimestamp = now,
                    latitude = latitude,
                    longitude = longitude,
                    note = note,
                    obfuscateTimestamp = true
                )

                val ciphertext = BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = "A_TO_B"
                )

                val frame = OutboundPoissonFrame(
                    target = slot.target,
                    payload = ciphertext,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = slot.edPrivateKeySeed.copyOf(),
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    contactId = contactId,
                    timestamp = now,
                    packetClass = PacketClass.URGENT_CONTROL
                )

                ctx.contactDao.updateOutgoingState(
                    id = contact.id,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )

                ctx.canaryQueue.add(frame)
                queuedCount++
            }
        }
        queuedCount
    }

    /**
     * Checks whether the Dead Man's Switch timer has expired and, if so, marks the canary as
     * triggered and queues safety-canary frames for trusted contacts.
     */
    suspend fun checkAndTriggerDeadManSwitch(): Boolean = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext false
        val sm = ctx.settingsManager ?: return@withContext false
        if (sm.isDeadManSwitchExpired()) {
            sm.setCanaryTriggered(true)
            val queued = triggerSafetyCanary(BinaryFrameCodec.CANARY_REASON_DEAD_MAN_TIMEOUT)
            queued > 0
        } else {
            false
        }
    }

    /**
     * Signs and transmits a Type `0x0F` (`TYPE_KEY_REVOCATION`) certificate frame over the DHT
     * using [offlineMasterSeed] (32-byte Ed25519 Offline Master Key seed).
     */
    suspend fun sendKeyRevocationFrame(
        contactId: String,
        revokedIdentifier: String = contactId,
        reasonCode: Byte = BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED,
        offlineMasterSeed: ByteArray,
        compromisedIdentityHash: ByteArray = CryptoUtils.sha256(revokedIdentifier.toByteArray(Charsets.UTF_8)),
        groupId: String? = null,
        note: String = ""
    ): Boolean = withContext(Dispatchers.IO) {
        require(offlineMasterSeed.size == org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE) {
            "offlineMasterSeed must be ${org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE} bytes"
        }
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val now = System.currentTimeMillis()
            val groupBytes = groupId?.let { ctx.uuidStringToBytes(it) } ?: ByteArray(16)
            var flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE
            if (groupId != null) {
                flags = (flags.toInt() or BinaryFrameCodec.KEY_REVOCATION_FLAG_GROUP_SCOPED.toInt()).toByte()
            }
            val revokedEpoch = maxOf(1L, contact.rekeyEpoch + 1L)
            val plaintext = BinaryFrameCodec.encodeKeyRevocation(
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = now,
                flags = flags,
                reasonCode = reasonCode,
                revokedEpoch = revokedEpoch,
                revokedAtTimestampUtc = now,
                groupId = groupBytes,
                compromisedIdentityHash = compromisedIdentityHash,
                offlineMasterPrivateSeed = offlineMasterSeed,
                revokedIdentifier = revokedIdentifier,
                note = note,
                obfuscateTimestamp = true
            )
            val frame = try {
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } finally {
                plaintext.fill(0)
                slot.msgKey.fill(0)
            }

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            val sent = if (ctx.isStrictPoissonShaping()) {
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    contactId = contactId,
                    packetClass = PacketClass.URGENT_CONTROL,
                    onSent = { ok ->
                        if (ok) ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    }
                )
                true
            } else {
                val ok = ctx.putCodedRecord(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true
                )
                if (ok) ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                ok
            }
            slot.edPrivateKeySeed.fill(0)

            if (revokedIdentifier == contactId) {
                val kp = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(offlineMasterSeed)
                kp.seed.fill(0)
                ctx.recordVerifiedRevocation(
                    KeyRevocationManager.VerifiedRevocationAlert(
                        revokedIdentifier = contactId,
                        associatedContactId = contactId,
                        groupId = groupId,
                        revokedEpoch = revokedEpoch,
                        reasonCode = reasonCode,
                        revokedAtTimestampUtc = now,
                        offlineMasterPublicKeyHex = CryptoUtils.toHex(kp.publicKey),
                        compromisedIdentityHashHex = CryptoUtils.toHex(compromisedIdentityHash),
                        note = note,
                        requiresQrRehandshake = true
                    )
                )
            }
            sent
        }
    }

    /**
     * Experimental, non-production sender for hybrid Type `0x0F` v2 (`Ed25519 + SQIsign Level III`)
     * revocation frames. Production callers remain on [sendKeyRevocationFrame] (`0x0F v1`) until
     * a stable Bouncy Castle release ships SQIsign 3.0 (`129/306/417`).
     *
     * @throws IllegalStateException when [requireProductionReady] is `true` and
     *   [KeyRevocationManager.isHybridRevocationV2ProductionReady] is `false`.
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
    ): Boolean = withContext(Dispatchers.IO) {
        if (requireProductionReady && !KeyRevocationManager.isHybridRevocationV2ProductionReady()) {
            throw IllegalStateException(
                "Hybrid 0x0F v2 key revocation is not activated for production: " +
                    "runtime Bouncy Castle does not ship SQIsign 3.0 (active: ${org.pqchat.dht.crypto.SqiSignEngine.activeParamSet.specVersion})"
            )
        }
        require(offlineMasterSeed.size == org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE) {
            "offlineMasterSeed must be ${org.pqchat.dht.crypto.Ed25519Engine.SEED_SIZE} bytes"
        }
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val ownedKeyPair = if (sqiSignRecoveryKeyPair == null) {
                ctx.getOrCreateLocalRevocationSqiSignKeyPair(paramSet)
            } else {
                sqiSignRecoveryKeyPair.copyOf()
            }
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val now = System.currentTimeMillis()
            val groupBytes = groupId?.let { ctx.uuidStringToBytes(it) } ?: ByteArray(16)
            var flags = BinaryFrameCodec.KEY_REVOCATION_FLAG_REQUIRE_QR_REHANDSHAKE
            if (groupId != null) {
                flags = (flags.toInt() or BinaryFrameCodec.KEY_REVOCATION_FLAG_GROUP_SCOPED.toInt()).toByte()
            }
            val revokedEpoch = revokedEpochOverride ?: maxOf(1L, contact.rekeyEpoch + 1L)
            val resolvedNewEpoch = if (newEpoch > 0L) {
                newEpoch
            } else if (newHybridPkHash.any { it != 0.toByte() }) {
                revokedEpoch + 1L
            } else {
                0L
            }
            val plaintext = try {
                BinaryFrameCodec.encodeKeyRevocationV2(
                    seqNum = contact.counterOut and 0xFFFF,
                    ackNum = contact.receivedBitmapBase and 0xFFFF,
                    timestampUTC = now,
                    flags = flags,
                    reasonCode = reasonCode,
                    paramSet = paramSet,
                    revokedEpoch = revokedEpoch,
                    newEpoch = resolvedNewEpoch,
                    revokedAtTimestampUtc = now,
                    groupId = groupBytes,
                    compromisedIdentityHash = compromisedIdentityHash,
                    newHybridPkHash = newHybridPkHash,
                    offlineMasterPrivateSeed = offlineMasterSeed,
                    sqiSignRecoveryKeyPair = ownedKeyPair,
                    revokedIdentifier = revokedIdentifier,
                    note = note,
                    obfuscateTimestamp = true
                )
            } finally {
                ownedKeyPair.fill(0)
            }
            val frame = try {
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } finally {
                plaintext.fill(0)
                slot.msgKey.fill(0)
            }

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            val sent = try {
                if (ctx.isStrictPoissonShaping()) {
                    ctx.enqueueCodedFrame(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true,
                        seqNum = contact.counterOut,
                        contactId = contactId,
                        packetClass = PacketClass.URGENT_CONTROL,
                        onSent = { ok ->
                            if (ok) ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                        }
                    )
                    true
                } else {
                    val ok = ctx.putCodedRecord(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true
                    )
                    if (ok) ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    ok
                }
            } finally {
                slot.edPrivateKeySeed.fill(0)
            }
            sent
        }
    }

    internal suspend fun handleIncomingKeyRevocation(
        contactId: String,
        payload: BinaryFrameCodec.DecodedPayload.KeyRevocation,
        groupId: String? = null,
        seqNum: Int = 0,
        ackNum: Int = 0,
        timestampUtc: Long = System.currentTimeMillis(),
        senderMemberId: String? = null,
        senderName: String? = null,
        signerIdentifier: String? = null,
        deferredGroupRotations: MutableList<String>? = null
    ): Boolean {
        if (ctx.database != null && ctx.keyRevocationManager.getRecoveryBinding(contactId) == null) {
            ctx.hydrateRevocationBindingsFromDb()
        }
        return when (val verification = ctx.keyRevocationManager.verifyKeyRevocationFrame(payload, contactId, groupId, signerIdentifier)) {
            is KeyRevocationManager.FrameRevocationVerification.Rejected -> {
                ctx.researchTelemetry?.recordAdversarialEvent(
                    anomalyType = "FORGED_KEY_REVOCATION",
                    target = CryptoUtils.sha256(payload.revokedIdentifier.toByteArray(Charsets.UTF_8)).copyOf(20),
                    details = "Rejected 0x0F key revocation for ${payload.revokedIdentifier}: ${verification.reason}",
                    mitigated = true
                )
                false
            }

            is KeyRevocationManager.FrameRevocationVerification.Verified -> {
                val alert = verification.alert
                ctx.recordVerifiedRevocation(alert)
                ctx.persistRevocationBinding(alert.associatedContactId ?: contactId)
                if (payload.revokedIdentifier != contactId) {
                    ctx.persistRevocationBinding(payload.revokedIdentifier)
                }
                if (groupId == null && contactId != alert.revokedIdentifier) {
                    ctx.recordVerifiedRevocation(alert.copy(revokedIdentifier = contactId, associatedContactId = contactId))
                }

                val allGroups = ctx.groupDao?.getAllActiveGroups() ?: emptyList()
                for (g in allGroups) {
                    val members = ctx.groupMemberDao?.getMembersForGroup(g.groupId) ?: emptyList()
                    val matchingMembers = members.filter { m ->
                        m.memberId != g.myMemberId && (
                            m.memberId == alert.revokedIdentifier ||
                                m.contactId == alert.revokedIdentifier ||
                                (groupId == null && m.contactId == contactId)
                            )
                    }
                    if (matchingMembers.isNotEmpty()) {
                        for (m in matchingMembers) {
                            ctx.groupMemberDao?.markMemberInactive(g.groupId, m.memberId)
                            ctx.recordVerifiedRevocation(
                                alert.copy(
                                    revokedIdentifier = m.memberId,
                                    associatedContactId = m.contactId,
                                    groupId = g.groupId
                                )
                            )
                            m.contactId?.let { cId ->
                                ctx.recordVerifiedRevocation(
                                    alert.copy(
                                        revokedIdentifier = cId,
                                        associatedContactId = cId,
                                        groupId = g.groupId
                                    )
                                )
                            }
                        }
                        if (deferredGroupRotations != null) {
                            deferredGroupRotations.add(g.groupId)
                        } else {
                            try {
                                ctx.groupChatRepo.rotateGroupSenderKey(g.groupId)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {}
                        }
                    }
                }

                val targetChatId = groupId ?: contactId
                val reasonLabel = when (payload.reasonCode) {
                    BinaryFrameCodec.REVOCATION_REASON_DEVICE_COMPROMISED -> "Device Compromised"
                    BinaryFrameCodec.REVOCATION_REASON_KEY_LOST -> "Private Key Lost"
                    BinaryFrameCodec.REVOCATION_REASON_DURESS_COMPROMISE -> "Duress Compromise"
                    BinaryFrameCodec.REVOCATION_REASON_GROUP_MEMBER_REJECTED -> "Group Member Rejected"
                    else -> "Key Revoked"
                }
                val verifierLabel = if (payload.version == BinaryFrameCodec.KEY_REVOCATION_VERSION_V2) {
                    "Hybrid Ed25519 + SQIsign (param=0x%02X, experimental NIST Round 3)".format(payload.cryptoParamVersion)
                } else {
                    "Offline Master Key ${alert.offlineMasterPublicKeyHex.take(16)}..."
                }
                val alertText = buildString {
                    append("[VERIFIED KEY REVOCATION] ")
                    append("Identity '${alert.revokedIdentifier}' revoked at epoch ${alert.revokedEpoch} ($reasonLabel). ")
                    append("Verified by $verifierLabel. ")
                    if (alert.note.isNotBlank()) {
                        append("Note: ${alert.note}. ")
                    }
                    append("Communication blocked — new QR handshake (ML-KEM/Ed25519) required.")
                }

                val seqEpoch = seqNum / 65536
                if (!ctx.messageDao.existsMessageWithEpoch(targetChatId, seqEpoch, seqNum, false)) {
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = targetChatId,
                            isOutgoing = false,
                            seqEpoch = seqEpoch,
                            seqNum = seqNum,
                            ackNum = ackNum,
                            timestamp = timestampUtc,
                            textContent = alertText,
                            status = "DELIVERED",
                            senderMemberId = senderMemberId,
                            senderName = senderName
                        )
                    )
                }
                ctx.onIncomingMessageDelivered?.invoke(targetChatId, alertText, false)
                true
            }
        }
    }

    /**
     * Simplifies and encodes `sketch` into the wire-text budget and sends it to `contactId` via
     * `sendTextMessage`, returning `false` if `sketch` has no strokes.
     */
    suspend fun sendVectorSketch(
        contactId: String,
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null
    ): Boolean {
        if (sketch.strokes.isEmpty()) return false
        val signed = ctx.database != null && contactId != ChatRepository.SELF_CONTACT_ID &&
            ctx.settingsManager?.signDirectSketch?.value == true
        val budget = VectorSketchCodec.textFrameBinaryBudget(
            hasReply = replyToSeqNum != null,
            hasTtl = ephemeralTtlSeconds > 0,
            signed = signed
        )
        val encoded = VectorSketchCodec.simplifyAndEncodeToBudget(sketch, budget)
        return sendTextMessage(
            contactId = contactId,
            text = encoded.wireText,
            ephemeralTtlSeconds = ephemeralTtlSeconds,
            replyToSeqEpoch = replyToSeqEpoch,
            replyToSeqNum = replyToSeqNum,
            acceptDeferred = true,
            signatureRequested = signed
        )
    }

    /**
     * Encrypts and transmits a Type `0x02` text message (or records a local self-note) to
     * `contactId`, handling outbox draining, pending/periodic PQC rekeys, durable outbox writes,
     * and Poisson shaping.
     */
    suspend fun sendTextMessage(
        contactId: String,
        text: String,
        ephemeralTtlSeconds: Long = 0L,
        replyToSeqEpoch: Int? = null,
        replyToSeqNum: Int? = null,
        acceptDeferred: Boolean = false,
        signatureRequested: Boolean? = null
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) {
            ctx.logW("KeyRevocation", "Blocked outbound text message to revoked contactId=$contactId")
            return@withContext false
        }
        ctx.getContactMutex(contactId).withLock {
            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null

            if (isSelf) {
                val currentContact = ctx.contactDao.getContactById(contactId)
                val seqNum = currentContact?.counterOut ?: 0
                val seqEpoch = seqNum / 65536
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = seqEpoch,
                        seqNum = seqNum,
                        ackNum = 0,
                        timestamp = System.currentTimeMillis(),
                        textContent = text,
                        status = "SENT_DHT",
                        ackTarget = null,
                        ackRatchetKey = null,
                        slotTarget = null,
                        slotEdSeed = null,
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum
                    )
                )
                if (currentContact != null) {
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = seqNum + 1,
                        chainKeyOut = currentContact.chainKeyOut
                    )
                }
                ctx.recordSelfNoteTelemetryIfEnabled(seqNum)
                return@withLock true
            }

            val signed = ctx.database != null && (
                signatureRequested ?: (
                    ctx.settingsManager?.signDirectText?.value == true && !VectorSketchCodec.isVectorSketchWireText(text)
                    )
                )
            if (signed && text.toByteArray(Charsets.UTF_8).size > BinaryFrameCodec.maxTextBytes(
                    hasReply = replyToSeqNum != null,
                    hasTtl = ephemeralTtlSeconds > 0,
                    signed = true
                )
            ) {
                return@withLock false
            }

            var contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            // 1. Drain existing outbox if any messages are queued
            val queued = ctx.messageDao.getQueuedMessagesForContact(contactId)
            if (queued.isNotEmpty()) {
                drainOutboxInternal(contactId, force = false)
                contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
                val remaining = ctx.messageDao.getQueuedMessagesForContact(contactId)
                if (remaining.isNotEmpty()) {
                    val fullSeq = contact.counterOut + remaining.size
                    ctx.messageDao.insertMessage(
                        MessageEntity(
                            contactId = contactId,
                            isOutgoing = true,
                            seqEpoch = fullSeq / 65536,
                            seqNum = fullSeq,
                            ackNum = contact.receivedBitmapBase,
                            timestamp = System.currentTimeMillis(),
                            textContent = text,
                            status = "QUEUED",
                            ephemeralTtlSeconds = ephemeralTtlSeconds,
                            expiresAtTimestamp = expiresAt,
                            replyToSeqEpoch = replyToSeqEpoch,
                            replyToSeqNum = replyToSeqNum,
                            sqiSignRequested = signed
                        )
                    )
                    return@withLock acceptDeferred
                }
            }

            // 2. Check if a PQC rekey offer is currently pending awaiting response
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = contact.counterOut / 65536,
                        seqNum = contact.counterOut,
                        ackNum = contact.receivedBitmapBase,
                        timestamp = System.currentTimeMillis(),
                        textContent = text,
                        status = "QUEUED",
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum,
                        sqiSignRequested = signed
                    )
                )
                return@withLock acceptDeferred
            }

            // 3. Check if PQC rekey offer is due (every 50 messages)
            if (RekeyCoordinator.shouldOfferRekey(contact.counterOut)) {
                ctx.handshakeRepo.sendRekeyOfferInternal(contact)
                val updatedContact = ctx.contactDao.getContactById(contactId) ?: contact
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = updatedContact.counterOut / 65536,
                        seqNum = updatedContact.counterOut,
                        ackNum = updatedContact.receivedBitmapBase,
                        timestamp = System.currentTimeMillis(),
                        textContent = text,
                        status = "QUEUED",
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum,
                        sqiSignRequested = signed
                    )
                )
                return@withLock acceptDeferred
            }

            // 4. Derive slot parameters for current counter
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)

            if (ctx.database != null) {
                try {
                    val frame = encodeTextFrame(
                        contact,
                        slot,
                        text,
                        ephemeralTtlSeconds,
                        replyToSeqEpoch,
                        replyToSeqNum,
                        signed
                    )
                    ctx.durableDirectDelivery.reserveText(
                        contact, slot, frame, text, expiresAt, ephemeralTtlSeconds, replyToSeqEpoch, replyToSeqNum,
                        signed = signed
                    )
                } finally {
                    slot.msgKey.fill(0)
                    slot.edPrivateKeySeed.fill(0)
                    slot.nextChainKey.fill(0)
                }
                if (!ctx.isStrictPoissonShaping()) {
                    // Dispatch randomized decoy PUTs concurrently in the background so they do not
                    // serialize behind contactMutex or stall the real message's DHT PUT.
                    if (ctx.decoyPutSlotsCount > 0) {
                        val decoyCount = ctx.decoyPutSlotsCount
                        val maxDelay = ctx.delayedPutMaxMs
                        ctx.repositoryScope.launch {
                            if (maxDelay > 0) {
                                delay((CryptoUtils.secureRandom.nextDouble() * maxDelay).toLong())
                            }
                            ctx.pollingCoordinator.publishDecoyPutSlots(decoyCount)
                        }
                    }
                    if (ctx.delayedPutMaxMs > 0) {
                        delay((CryptoUtils.secureRandom.nextDouble() * ctx.delayedPutMaxMs).toLong())
                    }
                }
                ctx.outboxPublisher.pushDue()
                return@withLock true
            }

            val frame = encodeTextFrame(
                contact,
                slot,
                text,
                ephemeralTtlSeconds,
                replyToSeqEpoch,
                replyToSeqNum,
                signed = false
            )
            MessageDebugLogger.logOutgoingTextMessage(
                contactId = contactId,
                textLength = text.toByteArray(Charsets.UTF_8).size,
                slot = slot,
                seqNum = contact.counterOut,
                ackNum = contact.receivedBitmapBase,
                frame = frame
            )

            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")

            if (ctx.isStrictPoissonShaping()) {
                val msgId = ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = contact.counterOut / 65536,
                        seqNum = contact.counterOut,
                        ackNum = contact.receivedBitmapBase,
                        timestamp = System.currentTimeMillis(),
                        textContent = text,
                        status = "QUEUED_POISSON",
                        ackTarget = targetAck,
                        ackRatchetKey = slot.msgKey,
                        slotTarget = slot.target,
                        slotEdSeed = slot.edPrivateKeySeed,
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt,
                        replyToSeqEpoch = replyToSeqEpoch,
                        replyToSeqNum = replyToSeqNum
                    )
                )

                ctx.clearPiggybackedAcks(contactId, contact.receivedBitmapBase)

                ctx.contactDao.updateOutgoingState(
                    id = contactId,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )

                val packetType = if (VectorSketchCodec.isVectorSketchWireText(text)) {
                    TransportPacketType.VECTOR_GRAPHIC
                } else {
                    TransportPacketType.SMALL_TEXT
                }
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    messageId = msgId,
                    contactId = contactId,
                    transportPacketType = packetType,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                            ctx.messageDao.updateStatus(msgId, newStatus)
                            if (!isSelf) {
                                PollingWorker.registerRepublishTask(
                                    PollingWorker.RepublishTask(
                                        messageId = msgId,
                                        contactId = contactId,
                                        target = slot.target,
                                        payload = frame,
                                        edPrivateKeySeed = slot.edPrivateKeySeed,
                                        initialSentTimestamp = System.currentTimeMillis()
                                    )
                                )
                                ctx.onRepublishTaskUpdated?.invoke()
                            }
                        } else {
                            ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                        }
                    }
                )
                return@withLock true
            }

            // 6. Store message in database with seqEpoch and ACK metadata
            val msgId = ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = contact.counterOut / 65536,
                    seqNum = contact.counterOut,
                    ackNum = contact.receivedBitmapBase,
                    timestamp = System.currentTimeMillis(),
                    textContent = text,
                    status = "SENDING",
                    ackTarget = targetAck,
                    ackRatchetKey = slot.msgKey,
                    slotTarget = slot.target,
                    slotEdSeed = slot.edPrivateKeySeed,
                    ephemeralTtlSeconds = ephemeralTtlSeconds,
                    expiresAtTimestamp = expiresAt,
                    replyToSeqEpoch = replyToSeqEpoch,
                    replyToSeqNum = replyToSeqNum
                )
            )

            ctx.clearPiggybackedAcks(contactId, contact.receivedBitmapBase)

            if (ctx.delayedPutMaxMs > 0L && !isSelf) {
                val delayMs = (CryptoUtils.secureRandom.nextDouble() * ctx.delayedPutMaxMs).toLong().coerceAtLeast(0L)
                if (delayMs > 0L) {
                    delay(delayMs)
                }
            }

            if (ctx.decoyPutSlotsCount > 0 && !isSelf) {
                ctx.pollingCoordinator.publishDecoyPutSlots(ctx.decoyPutSlotsCount)
            }

            // 7. Put to DHT under Target_i
            val tStart = System.currentTimeMillis()
            var success = false
            val isLiveDht = ctx.isLiveMainlineDht
            val packetType = if (VectorSketchCodec.isVectorSketchWireText(text)) {
                TransportPacketType.VECTOR_GRAPHIC
            } else {
                TransportPacketType.SMALL_TEXT
            }
            val maxPutAttempts = if (ctx.isFastTestMode || isLiveDht) 3 else 1
            withContext(NonCancellable) {
                for (attempt in 1..maxPutAttempts) {
                    success = withTimeoutOrNull(
                        if (ctx.isFastTestMode && !DhtLeafNode.isLocalTestbedActive()) {
                            25_000L
                        } else if (ctx.isFastTestMode) {
                            20_000L
                        } else {
                            25_000L
                        }
                    ) {
                        ctx.putCodedRecord(
                            target = slot.target,
                            frame = frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            seed = slot.edPrivateKeySeed,
                            skipLocalStore = true,
                            packetType = packetType
                        )
                    } ?: false
                    if (success) break
                    if (attempt < maxPutAttempts) delay(if (isLiveDht) 1500L * attempt else 500L)
                }
                val rttMs = System.currentTimeMillis() - tStart
                ctx.researchTelemetry?.recordPacketEvent(
                    role = PacketRole.FIRST_SEND,
                    target = slot.target,
                    seqNum = contact.counterOut.toLong(),
                    payloadBytes = frame.size,
                    rttMs = rttMs,
                    nodesQueried = ctx.dhtLeafNode.lastNodesQueried,
                    nodesResponded = ctx.dhtLeafNode.lastNodesResponded,
                    lookupHops = ctx.dhtLeafNode.lastLookupHops,
                    success = success,
                    republishAttempt = 0
                )

                if (success) {
                    ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                    val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                    ctx.messageDao.updateStatus(msgId, newStatus)
                    if (!isSelf) {
                        PollingWorker.registerRepublishTask(
                            PollingWorker.RepublishTask(
                                messageId = msgId,
                                contactId = contactId,
                                target = slot.target,
                                payload = frame,
                                edPrivateKeySeed = slot.edPrivateKeySeed,
                                initialSentTimestamp = System.currentTimeMillis()
                            )
                        )
                        ctx.onRepublishTaskUpdated?.invoke()

                        if (ctx.isFastTestMode) {
                            ctx.repositoryScope.launch {
                                val republishDelays = if (isLiveDht) listOf(4000L, 10000L) else listOf(3000L, 3000L)
                                for (republishDelayMs in republishDelays) {
                                    delay(republishDelayMs)
                                    if (ctx.isStrictPoissonShaping()) break
                                    if (ctx.messageDao.getMessageById(msgId)?.status != "PENDING_DELIVERY") break
                                    ctx.putCodedRecord(
                                        target = slot.target,
                                        frame = frame,
                                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                        seed = slot.edPrivateKeySeed,
                                        skipLocalStore = true,
                                        packetType = packetType
                                    )
                                }
                            }
                        }
                    }
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = contact.counterOut + 1,
                        chainKeyOut = slot.nextChainKey
                    )
                } else {
                    ctx.messageDao.updateMessageRetry(msgId, "QUEUED", retryCount = 1, timestamp = System.currentTimeMillis())
                }
            }

            if (success) {
                if (isSelf) {
                    delay(2000L)
                    pollContactIncomingInternal(contactId)
                    val c = ctx.contactDao.getContactById(contactId)
                    if (c != null && c.counterIn <= contact.counterIn) {
                        delay(3000L)
                        pollContactIncomingInternal(contactId)
                    }
                }
                true
            } else {
                false
            }
        }
    }

    /**
     * Updates the local reaction on `targetMessage` and sends a Type `0x07` reaction frame to
     * `contactId` unless `contactId` is revoked or self-notes.
     */
    suspend fun sendReaction(
        contactId: String,
        targetMessage: MessageEntity,
        emoji: String
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            val currentTarget = ctx.messageDao.getMessageById(targetMessage.id) ?: return@withLock false
            if (currentTarget.contactId != contactId) return@withLock false
            sendReactionInternal(currentTarget, emoji)
        }
    }

    /**
     * Resolves the target message in `contactId` identified by `targetSeqEpoch` and `targetSeqNum`
     * and sends a Type `0x07` reaction frame with `emoji`.
     */
    suspend fun sendReaction(
        contactId: String,
        targetSeqEpoch: Int,
        targetSeqNum: Int,
        emoji: String
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            val target = ctx.messageDao.findReactionTargets(contactId, targetSeqNum, seqEpoch = targetSeqEpoch)
                .singleOrNull() ?: return@withLock false
            sendReactionInternal(target, emoji)
        }
    }

    private suspend fun sendReactionInternal(targetMessage: MessageEntity, emoji: String): Boolean {
        val contactId = targetMessage.contactId
        ctx.messageDao.updateMessageReactionById(targetMessage.id, emoji)
        if (contactId == ChatRepository.SELF_CONTACT_ID) return true

        val contact = ctx.contactDao.getContactById(contactId) ?: return false
        val plaintext = BinaryFrameCodec.encodeReaction(
            seqNum = contact.counterOut and 0xFFFF,
            ackNum = contact.receivedBitmapBase and 0xFFFF,
            timestampUTC = System.currentTimeMillis(),
            targetSeqEpoch = targetMessage.seqNum ushr 16,
            targetSeqNum = targetMessage.seqNum,
            emoji = emoji,
            obfuscateTimestamp = true,
            directTargetAuthoredBySender = targetMessage.isOutgoing
        )
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
        try {
            val frame = try {
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } finally {
                plaintext.fill(0)
                slot.msgKey.fill(0)
            }

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            if (ctx.isStrictPoissonShaping()) {
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    messageId = -1L,
                    contactId = contactId,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                        }
                    }
                )
                return true
            }

            val success = ctx.putCodedRecord(
                target = slot.target,
                frame = frame,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                seed = slot.edPrivateKeySeed,
                skipLocalStore = true
            )
            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
            }
            return success
        } finally {
            slot.edPrivateKeySeed.fill(0)
        }
    }

    internal suspend fun applyIncomingReaction(contactId: String, reaction: BinaryFrameCodec.DecodedPayload.Reaction) {
        val targetEpoch = reaction.directTargetSeqEpoch
        if (targetEpoch > (Int.MAX_VALUE ushr 16)) return

        val targetSeqNum = (targetEpoch shl 16) or reaction.targetSeqNum
        val target = ctx.messageDao.findReactionTargets(
            contactId,
            targetSeqNum,
            isOutgoing = !reaction.directTargetAuthoredBySender
        ).singleOrNull() ?: return
        ctx.messageDao.updateMessageReactionById(target.id, reaction.emoji)
    }

    /**
     * Encrypts and sends a Type `0x08` location pin message to `contactId` (or stores it locally
     * for self-notes) with optional coordinates metadata and `ephemeralTtlSeconds`.
     */
    suspend fun sendLocationPin(
        contactId: String,
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        ephemeralTtlSeconds: Long = 0L
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        val locText = LocationPinData(
            latitude = latitude,
            longitude = longitude,
            altitude = altitude,
            accuracy = accuracy,
            note = note
        ).toPayloadText()

        ctx.getContactMutex(contactId).withLock {
            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null

            if (isSelf) {
                val currentContact = ctx.contactDao.getContactById(contactId)
                val seqNum = currentContact?.counterOut ?: 0
                val seqEpoch = seqNum / 65536
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = seqEpoch,
                        seqNum = seqNum,
                        ackNum = 0,
                        timestamp = System.currentTimeMillis(),
                        textContent = locText,
                        status = "SENT_DHT",
                        ackTarget = null,
                        ackRatchetKey = null,
                        slotTarget = null,
                        slotEdSeed = null,
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt
                    )
                )
                if (currentContact != null) {
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = seqNum + 1,
                        chainKeyOut = currentContact.chainKeyOut
                    )
                }
                ctx.recordSelfNoteTelemetryIfEnabled(seqNum)
                return@withLock true
            }

            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)

            val plaintext = BinaryFrameCodec.encodeLocationPin(
                seqNum = contact.counterOut and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = System.currentTimeMillis(),
                latitude = latitude,
                longitude = longitude,
                altitude = altitude,
                accuracy = accuracy,
                note = note,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                obfuscateTimestamp = true
            )
            val frame = BinaryFrameCodec.packAeadFrame(
                key = slot.msgKey,
                plaintext = plaintext,
                target = slot.target,
                direction = contact.outboundDirection
            )

            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")

            val msgId = ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = contact.counterOut / 65536,
                    seqNum = contact.counterOut,
                    ackNum = contact.receivedBitmapBase,
                    timestamp = System.currentTimeMillis(),
                    textContent = locText,
                    status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                    ackTarget = targetAck,
                    ackRatchetKey = slot.msgKey,
                    slotTarget = slot.target,
                    slotEdSeed = slot.edPrivateKeySeed,
                    ephemeralTtlSeconds = ephemeralTtlSeconds,
                    expiresAtTimestamp = expiresAt
                )
            )

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            if (ctx.isStrictPoissonShaping() && !isSelf) {
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    messageId = msgId,
                    contactId = contactId,
                    transportPacketType = TransportPacketType.SMALL_TEXT,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                            ctx.messageDao.updateStatus(msgId, newStatus)
                        } else {
                            ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                        }
                    }
                )
                true
            } else {
                val success = ctx.putCodedRecord(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true
                )
                if (success) {
                    ctx.messageDao.updateStatus(msgId, if (isSelf) "SENT_DHT" else "PENDING_DELIVERY")
                } else {
                    ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                }
                success
            }
        }
    }

    /**
     * Compresses and sends a Type `0x0C` Markdown micro-document with `title` and `markdownBody`
     * to `contactId`.
     */
    suspend fun sendCompressedMicroDoc(
        contactId: String,
        title: String,
        markdownBody: String,
        ephemeralTtlSeconds: Long = 0L
    ): Boolean {
        val docText = CompressedMicroDocData(title, markdownBody).toPayloadText()
        return sendSingleFrameMicroDocPayload(contactId, docText, ephemeralTtlSeconds) { seq, ack ->
            BinaryFrameCodec.encodeCompressedMicroDoc(
                seqNum = seq,
                ackNum = ack,
                timestampUTC = System.currentTimeMillis(),
                title = title,
                markdownBody = markdownBody,
                ephemeralTtlSeconds = ephemeralTtlSeconds,
                obfuscateTimestamp = true
            )
        }
    }

    /**
     * Sends a Type `0x0C` contact introducer frame carrying `introducedName` and `qrPayload` to
     * `contactId`, returning `false` for self-notes.
     */
    suspend fun sendContactIntroducer(
        contactId: String,
        introducedName: String,
        qrPayload: ByteArray
    ): Boolean {
        if (contactId == ChatRepository.SELF_CONTACT_ID) return false
        val cleanName = introducedName.trim().ifEmpty { "Contact" }.take(32)
        val introText = ContactIntroducerData(cleanName, qrPayload).toPayloadText()
        return sendSingleFrameMicroDocPayload(contactId, introText, 0L) { seq, ack ->
            BinaryFrameCodec.encodeContactIntroducer(
                seqNum = seq,
                ackNum = ack,
                timestampUTC = System.currentTimeMillis(),
                introducedName = cleanName,
                qrPayload = qrPayload,
                obfuscateTimestamp = true
            )
        }
    }

    private suspend fun sendSingleFrameMicroDocPayload(
        contactId: String,
        storedPayloadText: String,
        ephemeralTtlSeconds: Long,
        encodePlaintext: (seq: Int, ack: Int) -> ByteArray
    ): Boolean = withContext(Dispatchers.IO) {
        if (ctx.isIdentifierRevoked(contactId)) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
            val expiresAt = if (ephemeralTtlSeconds > 0L) System.currentTimeMillis() + ephemeralTtlSeconds * 1000L else null

            if (isSelf) {
                val currentContact = ctx.contactDao.getContactById(contactId)
                val seqNum = currentContact?.counterOut ?: 0
                ctx.messageDao.insertMessage(
                    MessageEntity(
                        contactId = contactId,
                        isOutgoing = true,
                        seqEpoch = seqNum / 65536,
                        seqNum = seqNum,
                        ackNum = 0,
                        timestamp = System.currentTimeMillis(),
                        textContent = storedPayloadText,
                        status = "SENT_DHT",
                        ephemeralTtlSeconds = ephemeralTtlSeconds,
                        expiresAtTimestamp = expiresAt
                    )
                )
                if (currentContact != null) {
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = seqNum + 1,
                        chainKeyOut = currentContact.chainKeyOut
                    )
                }
                ctx.recordSelfNoteTelemetryIfEnabled(seqNum)
                return@withLock true
            }

            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val plaintext = encodePlaintext(contact.counterOut and 0xFFFF, contact.receivedBitmapBase and 0xFFFF)
            val frame = try {
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } finally {
                plaintext.fill(0)
            }
            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")

            val msgId = ctx.messageDao.insertMessage(
                MessageEntity(
                    contactId = contactId,
                    isOutgoing = true,
                    seqEpoch = contact.counterOut / 65536,
                    seqNum = contact.counterOut,
                    ackNum = contact.receivedBitmapBase,
                    timestamp = System.currentTimeMillis(),
                    textContent = storedPayloadText,
                    status = if (ctx.isStrictPoissonShaping()) "QUEUED_POISSON" else "SENDING",
                    ackTarget = targetAck,
                    ackRatchetKey = slot.msgKey,
                    slotTarget = slot.target,
                    slotEdSeed = slot.edPrivateKeySeed,
                    ephemeralTtlSeconds = ephemeralTtlSeconds,
                    expiresAtTimestamp = expiresAt
                )
            )

            ctx.contactDao.updateOutgoingState(
                id = contactId,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )

            if (ctx.isStrictPoissonShaping()) {
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    messageId = msgId,
                    contactId = contactId,
                    transportPacketType = TransportPacketType.SMALL_TEXT,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            ctx.messageDao.updateStatus(msgId, "PENDING_DELIVERY")
                        } else {
                            ctx.messageDao.updateStatus(msgId, "EXPIRED_DHT")
                        }
                    }
                )
                true
            } else {
                val success = ctx.putCodedRecord(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true
                )
                ctx.messageDao.updateStatus(msgId, if (success) "PENDING_DELIVERY" else "EXPIRED_DHT")
                success
            }
        }
    }

    /**
     * Acquires `contactId`'s mutex and dispatches queued outgoing messages subject to exponential
     * backoff unless `force` is `true`, returning the number of messages sent.
     */
    suspend fun drainOutbox(contactId: String, force: Boolean = false): Int = withContext(Dispatchers.IO) {
        ctx.getContactMutex(contactId).withLock {
            drainOutboxInternal(contactId, force)
        }
    }

    /**
     * Drains queued outgoing messages across all contacts that currently have queued records,
     * returning the total number of messages sent.
     */
    suspend fun drainAllOutboxes(force: Boolean = false): Int = withContext(Dispatchers.IO) {
        val contactIds = ctx.messageDao.getAllQueuedMessages().map { it.contactId }.distinct()
        var totalSent = 0
        for (contactId in contactIds) {
            totalSent += drainOutbox(contactId, force)
        }
        totalSent
    }

    internal suspend fun drainOutboxInternal(contactId: String, force: Boolean): Int {
        if (ctx.contactDao.getContactById(contactId) == null) return 0
        val queued = ctx.messageDao.getQueuedMessagesForContact(contactId)
        if (queued.isEmpty()) return 0

        var sentCount = 0
        val now = System.currentTimeMillis()

        for (msg in queued) {
            val backoff = ChatRepository.getBackoffDelayMs(msg.retryCount)
            if (!force && (now - msg.lastAttemptTimestamp) < backoff) {
                break
            }

            val currentContact = ctx.contactDao.getContactById(contactId) ?: break

            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                break
            }

            if (RekeyCoordinator.shouldOfferRekey(currentContact.counterOut)) {
                ctx.handshakeRepo.sendRekeyOfferInternal(currentContact)
                break
            }

            val isSelf = contactId == ChatRepository.SELF_CONTACT_ID

            if (msg.voiceBytes != null && ctx.database != null && !isSelf) {
                ctx.durableDirectDelivery.reserveVoice(currentContact, msg)
                ctx.repositoryScope.launch { ctx.outboxPublisher.pushDue() }
                sentCount++
            } else if (msg.imageBytes != null) {
                val ok = ctx.mediaTransferRepo.drainQueuedImageMessage(contactId, currentContact, msg, isSelf)
                if (ok) {
                    sentCount++
                } else {
                    break
                }
            } else if (msg.textContent != null) {
                val slot = RatchetChain.deriveSlot(currentContact.chainKeyOut, currentContact.counterOut)
                if (ctx.database != null && !isSelf) {
                    try {
                        val frame = encodeTextFrame(
                            currentContact,
                            slot,
                            msg.textContent.raw,
                            msg.rawEphemeralTtlSeconds,
                            msg.rawReplyToSeqEpoch,
                            msg.rawReplyToSeqNum,
                            msg.sqiSignRequested
                        )
                        ctx.durableDirectDelivery.reserveText(
                            currentContact, slot, frame, msg.textContent.raw, msg.rawExpiresAtTimestamp,
                            msg.rawEphemeralTtlSeconds, msg.rawReplyToSeqEpoch, msg.rawReplyToSeqNum,
                            signed = msg.sqiSignRequested, existing = msg
                        )
                    } finally {
                        slot.msgKey.fill(0)
                        slot.edPrivateKeySeed.fill(0)
                        slot.nextChainKey.fill(0)
                    }
                    ctx.outboxPublisher.pushDue()
                    sentCount++
                    continue
                }
                val frame = encodeTextFrame(
                    currentContact,
                    slot,
                    msg.textContent.raw,
                    msg.rawEphemeralTtlSeconds,
                    msg.rawReplyToSeqEpoch,
                    msg.rawReplyToSeqNum,
                    signed = false
                )
                if (ctx.isStrictPoissonShaping()) {
                    ctx.messageDao.updateMessageStatusAndSeq(msg.id, "QUEUED_POISSON", currentContact.counterOut)
                    ctx.clearPiggybackedAcks(contactId, currentContact.receivedBitmapBase)
                    ctx.contactDao.updateOutgoingState(
                        id = contactId,
                        counterOut = currentContact.counterOut + 1,
                        chainKeyOut = slot.nextChainKey
                    )
                    ctx.enqueueCodedFrame(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true,
                        seqNum = currentContact.counterOut,
                        messageId = msg.id,
                        contactId = contactId,
                        packetClass = PacketClass.DIRECT_MESSAGE,
                        onSent = { success ->
                            if (success) {
                                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                                val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                                ctx.messageDao.updateStatus(msg.id, newStatus)
                                if (!isSelf) {
                                    PollingWorker.registerRepublishTask(
                                        PollingWorker.RepublishTask(
                                            messageId = msg.id,
                                            contactId = contactId,
                                            target = slot.target,
                                            payload = frame,
                                            edPrivateKeySeed = slot.edPrivateKeySeed,
                                            initialSentTimestamp = msg.timestamp
                                        )
                                    )
                                    ctx.onRepublishTaskUpdated?.invoke()
                                }
                            } else {
                                ctx.messageDao.updateMessageRetry(msg.id, "QUEUED", msg.retryCount + 1, System.currentTimeMillis())
                            }
                        }
                    )
                    sentCount++
                } else {
                    val ok = ctx.putCodedRecord(
                        target = slot.target,
                        frame = frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true
                    )
                    if (ok) {
                        ctx.clearPiggybackedAcks(contactId, currentContact.receivedBitmapBase)
                        val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                        ctx.messageDao.updateMessageStatusAndSeq(msg.id, newStatus, currentContact.counterOut)
                        if (!isSelf) {
                            PollingWorker.registerRepublishTask(
                                PollingWorker.RepublishTask(
                                    messageId = msg.id,
                                    contactId = contactId,
                                    target = slot.target,
                                    payload = frame,
                                    edPrivateKeySeed = slot.edPrivateKeySeed,
                                    initialSentTimestamp = msg.timestamp
                                )
                            )
                            ctx.onRepublishTaskUpdated?.invoke()
                        }
                        ctx.contactDao.updateOutgoingState(
                            id = contactId,
                            counterOut = currentContact.counterOut + 1,
                            chainKeyOut = slot.nextChainKey
                        )
                        sentCount++
                    } else {
                        ctx.messageDao.updateMessageRetry(msg.id, "QUEUED", msg.retryCount + 1, System.currentTimeMillis())
                        break
                    }
                }
            }
        }
        return sentCount
    }

    /**
     * Polls incoming DHT slots for `contactId` under its per-contact mutex (optionally skipping
     * ACK checks when `skipAckCheck` is `true`), then drains deferred post-unlock group actions.
     */
    suspend fun pollContactIncoming(contactId: String, skipAckCheck: Boolean = false): Boolean = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext false
        withTimeoutOrNull(if (ctx.isFastLocalTestbedMode) 15_000L else 40_000L) {
            val result = ctx.getContactMutex(contactId).withLock {
                pollContactIncomingInternal(contactId, skipAckCheck = skipAckCheck)
            }
            if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withTimeoutOrNull false
            ctx.groupChatRepo.drainPostUnlockGroupActions(contactId)
            result
        } ?: false
    }

    internal suspend fun pollPendingSkippedKeys(contactId: String): Boolean {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped() || ctx.skippedKeyDao == null) return false
        ctx.skippedKeyDao.deleteExpiredKeys()
        val skipped = ctx.skippedKeyDao.getSkippedKeysForContact(contactId)
        if (skipped.isEmpty()) return false

        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        var anyProcessed = false

        try {
            for (sk in skipped) {
                if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return anyProcessed
                val item = ctx.getCodedRecord(sk.target, sk.rawEdPrivateKeySeed, skipLocalStore = isSelf) ?: continue
                if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return anyProcessed
                try {
                    val contact = ctx.contactDao.getContactById(contactId) ?: continue
                    val frameMsg = BinaryFrameCodec.unpackAeadFrame(
                        key = sk.rawMsgKey,
                        frame = item.v,
                        target = sk.target,
                        direction = contact.inboundDirection
                    )
                    if (frameMsg.seqNum != (sk.slotIndex and 0xFFFF)) {
                        continue
                    }
                    val signedText = (frameMsg.payload as? BinaryFrameCodec.DecodedPayload.TextMessage)?.sqiSignPublicKey != null
                    val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)

                    val accepted = when (frameMsg.msgType) {
                        BinaryFrameCodec.TYPE_TEXT_MESSAGE -> {
                            if (ctx.database != null && !isSelf) {
                                val processed = ctx.durableDirectDelivery.storeIncomingText(
                                    contact, sk.slotIndex, sk.target, sk.rawMsgKey, sk.rawEdPrivateKeySeed,
                                    frameMsg, bitmap, nextChainKey = null, skipped = true
                                )
                                if (processed) {
                                    ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
                                    sk.destroy()
                                    anyProcessed = true
                                }
                                continue
                            }
                            val textPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.TextMessage
                            val seqEpoch = sk.slotIndex / 65536
                            val wasNew = !ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, sk.slotIndex, false)
                            if (wasNew) {
                                val targetAck = CoverAckProtocol.computeAckTarget(sk.rawMsgKey, "${sk.slotIndex}")
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = sk.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = textPayload.text,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = sk.rawMsgKey,
                                        slotTarget = sk.target,
                                        slotEdSeed = sk.rawEdPrivateKeySeed,
                                        ephemeralTtlSeconds = textPayload.ephemeralTtlSeconds,
                                        expiresAtTimestamp = null,
                                        replyToSeqEpoch = textPayload.replyToSeqEpoch,
                                        replyToSeqNum = textPayload.replyToSeqNum
                                    )
                                )
                                val notifPreview = if (org.pqchat.dht.media.VectorSketchCodec.isVectorSketchWireText(textPayload.text)) {
                                    "Vector Sketch"
                                } else {
                                    textPayload.text
                                }
                                ctx.onIncomingMessageDelivered?.invoke(contactId, notifPreview, false)
                            }
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = sk.rawMsgKey.copyOf()
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            if (!isSelf) {
                                val sack = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                                try {
                                    ctx.enqueueCoverAck(
                                        contactId = contactId,
                                        messageId = "${sk.slotIndex}",
                                        ratchetKey = rawRatchetKey,
                                        seqNum = sk.slotIndex,
                                        selectiveAckBaseSeq = sack?.first,
                                        selectiveAckBitmap = sack?.second ?: 0L
                                    )
                                } finally {
                                    rawRatchetKey.fill(0)
                                }
                            } else {
                                rawRatchetKey.fill(0)
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_CHUNK_DATA -> {
                            val chunkPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.ChunkData
                            val transferIdHex = CryptoUtils.toHex(chunkPayload.transferId)
                            ctx.chunkDao.insertChunk(
                                org.pqchat.dht.data.db.ChunkEntity(
                                    transferId = transferIdHex,
                                    chunkIndex = chunkPayload.chunkIndex,
                                    totalChunks = chunkPayload.totalChunks,
                                    data = chunkPayload.data
                                )
                            )
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_REACTION -> {
                            val reactionPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.Reaction
                            applyIncomingReaction(contactId, reactionPayload)
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_LOCATION_PIN -> {
                            val locPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.LocationPin
                            val seqEpoch = sk.slotIndex / 65536
                            if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, sk.slotIndex, false)) {
                                val targetAck = CoverAckProtocol.computeAckTarget(sk.rawMsgKey, "${sk.slotIndex}")
                                val locText = LocationPinData(
                                    locPayload.latitude,
                                    locPayload.longitude,
                                    locPayload.altitude,
                                    locPayload.accuracy,
                                    locPayload.note
                                ).toPayloadText()
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = sk.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = locText,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = sk.rawMsgKey,
                                        slotTarget = sk.target,
                                        slotEdSeed = sk.rawEdPrivateKeySeed,
                                        ephemeralTtlSeconds = locPayload.ephemeralTtlSeconds,
                                        expiresAtTimestamp = null
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, locText, false)
                            }
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_VOICE_NOTE -> {
                            if (ctx.database != null && !isSelf) {
                                if (ctx.durableDirectDelivery.storeVoiceSegment(
                                        contact,
                                        sk.slotIndex,
                                        sk.target,
                                        sk.rawMsgKey,
                                        sk.rawEdPrivateKeySeed,
                                        frameMsg,
                                        bitmap,
                                        nextChainKey = null
                                    )
                                ) {
                                    ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
                                    sk.destroy()
                                    anyProcessed = true
                                }
                                continue
                            }
                            val voicePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.VoiceNote
                            val assembled = ctx.voiceSegmentAssembler.ingest(voicePayload)
                            if (assembled != null) {
                                val seqEpoch = sk.slotIndex / 65536
                                if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, sk.slotIndex, false)) {
                                    val targetAck = CoverAckProtocol.computeAckTarget(sk.rawMsgKey, "${sk.slotIndex}")
                                    ctx.messageDao.insertMessage(
                                        MessageEntity(
                                            contactId = contactId,
                                            isOutgoing = false,
                                            seqEpoch = seqEpoch,
                                            seqNum = sk.slotIndex,
                                            ackNum = frameMsg.ackNum,
                                            timestamp = frameMsg.timestampUTC,
                                            voiceBytes = assembled.voiceBytes,
                                            voiceDurationMs = assembled.totalDurationMs,
                                            status = "DELIVERED",
                                            ackTarget = targetAck,
                                            ackRatchetKey = sk.rawMsgKey,
                                            slotTarget = sk.target,
                                            slotEdSeed = sk.rawEdPrivateKeySeed,
                                            ephemeralTtlSeconds = assembled.ephemeralTtlSeconds,
                                            expiresAtTimestamp = null,
                                            replyToSeqEpoch = assembled.replyToSeqEpoch,
                                            replyToSeqNum = assembled.replyToSeqNum
                                        )
                                    )
                                    ctx.onIncomingMessageDelivered?.invoke(contactId, "Voice Note (${assembled.totalDurationMs / 1000}s)", false)
                                }
                            }
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            true
                        }

                        BinaryFrameCodec.TYPE_GROUP_CONTROL -> {
                            val controlPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.GroupControl
                            ctx.groupChatRepo.processIncomingGroupControl(
                                contactId = contactId,
                                control = controlPayload,
                                deferCrossContactActions = true
                            )
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = sk.rawMsgKey.copyOf()
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            try {
                                if (!isSelf) {
                                    ctx.pendingAckQueue.enqueue(
                                        PendingAck(
                                            contactId = contactId,
                                            messageId = "${sk.slotIndex}",
                                            ratchetKey = rawRatchetKey,
                                            seqNum = sk.slotIndex
                                        )
                                    )
                                }
                            } finally {
                                rawRatchetKey.fill(0)
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE -> {
                            val invitePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SealedGroupInvite
                            ctx.groupChatRepo.processIncomingSealedGroupInvite(contactId, invitePayload, sk.rawMsgKey)
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = sk.rawMsgKey.copyOf()
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            try {
                                if (!isSelf) {
                                    ctx.pendingAckQueue.enqueue(
                                        PendingAck(
                                            contactId = contactId,
                                            messageId = "${sk.slotIndex}",
                                            ratchetKey = rawRatchetKey,
                                            seqNum = sk.slotIndex
                                        )
                                    )
                                }
                            } finally {
                                rawRatchetKey.fill(0)
                            }
                            true
                        }

                        BinaryFrameCodec.TYPE_SAFETY_CANARY -> {
                            val canaryPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SafetyCanary
                            val seqEpoch = sk.slotIndex / 65536
                            if (!ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, sk.slotIndex, false)) {
                                val reasonStr = when (canaryPayload.triggerReason) {
                                    BinaryFrameCodec.CANARY_REASON_DEAD_MAN_TIMEOUT -> "Dead Man's Switch timeout"
                                    BinaryFrameCodec.CANARY_REASON_DURESS_PIN -> "Duress PIN emergency"
                                    BinaryFrameCodec.CANARY_REASON_MANUAL_SOS -> "Manual SOS trigger"
                                    else -> "Emergency trigger"
                                }
                                val locPart = if (canaryPayload.latitude != 0.0 || canaryPayload.longitude != 0.0) {
                                    " Location: %.5f, %.5f.".format(Locale.US, canaryPayload.latitude, canaryPayload.longitude)
                                } else {
                                    ""
                                }
                                val alertText = "[SAFETY CANARY ALERT] Reason: $reasonStr.$locPart Note: ${canaryPayload.note}"
                                val targetAck = CoverAckProtocol.computeAckTarget(sk.rawMsgKey, "${sk.slotIndex}")
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = sk.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = alertText,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = sk.rawMsgKey,
                                        slotTarget = sk.target,
                                        slotEdSeed = sk.rawEdPrivateKeySeed
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, alertText, true)
                            }
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = sk.rawMsgKey.copyOf()
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            try {
                                if (!isSelf) {
                                    ctx.pendingAckQueue.enqueue(
                                        PendingAck(
                                            contactId = contactId,
                                            messageId = "${sk.slotIndex}",
                                            ratchetKey = rawRatchetKey,
                                            seqNum = sk.slotIndex
                                        )
                                    )
                                }
                            } finally {
                                rawRatchetKey.fill(0)
                            }
                            true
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
                            val seqEpoch = sk.slotIndex / 65536
                            if (payloadText != null && !ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, sk.slotIndex, false)) {
                                val targetAck = CoverAckProtocol.computeAckTarget(sk.rawMsgKey, "${sk.slotIndex}")
                                ctx.messageDao.insertMessage(
                                    MessageEntity(
                                        contactId = contactId,
                                        isOutgoing = false,
                                        seqEpoch = seqEpoch,
                                        seqNum = sk.slotIndex,
                                        ackNum = frameMsg.ackNum,
                                        timestamp = frameMsg.timestampUTC,
                                        textContent = payloadText,
                                        status = "DELIVERED",
                                        ackTarget = targetAck,
                                        ackRatchetKey = sk.rawMsgKey,
                                        slotTarget = sk.target,
                                        slotEdSeed = sk.rawEdPrivateKeySeed,
                                        ephemeralTtlSeconds = ttl,
                                        expiresAtTimestamp = null
                                    )
                                )
                                ctx.onIncomingMessageDelivered?.invoke(contactId, preview, false)
                            }
                            bitmap.markReceived(sk.slotIndex)
                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = contact.counterIn,
                                chainKeyIn = contact.chainKeyIn,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            val rawRatchetKey = sk.rawMsgKey.copyOf()
                            sk.destroy()
                            ctx.skippedKeyDao.deleteSkippedKey(contactId, sk.slotIndex)
                            try {
                                if (!isSelf) {
                                    ctx.enqueueCoverAck(
                                        contactId = contactId,
                                        messageId = "${sk.slotIndex}",
                                        ratchetKey = rawRatchetKey,
                                        seqNum = sk.slotIndex
                                    )
                                }
                            } finally {
                                rawRatchetKey.fill(0)
                            }
                            true
                        }

                        else -> false
                    }
                    if (accepted) {
                        anyProcessed = true
                        if (!signedText && !isSelf) {
                            ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
                        }
                    }
                } catch (_: Exception) {
                    ctx.pollingCoordinator.harvestUndecryptableItem(sk.target, item)
                }
            }
        } finally {
            skipped.forEach { it.destroy() }
        }
        return anyProcessed
    }

    internal suspend fun pollContactIncomingInternal(contactId: String, skipAckCheck: Boolean = false): Boolean {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return false
        var contact = ctx.contactDao.getContactById(contactId) ?: return false
        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        var anyProcessed = false
        var codedProbed = false

        if (!skipAckCheck) {
            ctx.pollingCoordinator.checkPendingAcks(contactId)
        }
        ctx.pollingCoordinator.executeDecoyGets(contactId)

        if (pollPendingSkippedKeys(contactId)) {
            anyProcessed = true
            contact = ctx.contactDao.getContactById(contactId) ?: return true
        }

        if (ctx.mediaTransferRepo.resumePendingChunkTransfers(contactId)) {
            anyProcessed = true
            contact = ctx.contactDao.getContactById(contactId) ?: return true
        }

        val receiverCodingEnabled = ctx.isRecordCodingEnabled()
        while (true) {
            val currentSlot = RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
            val currentTargetHex = CryptoUtils.toHex(currentSlot.target)
            val minExpectedSeq = ctx.targetLastSeenSeq[currentTargetHex] ?: -1L
            val tStart = System.currentTimeMillis()
            var item = ctx.getCodedRecord(
                currentSlot.target,
                currentSlot.edPrivateKeySeed,
                skipLocalStore = isSelf,
                minSeq = minExpectedSeq,
                discoveryEnabled = receiverCodingEnabled
            )
            val rttMs = System.currentTimeMillis() - tStart
            if (item != null) {
                ctx.researchTelemetry?.recordPacketEvent(
                    role = PacketRole.PACKET_RECEIVED,
                    target = currentSlot.target,
                    seqNum = contact.counterIn.toLong(),
                    payloadBytes = item.v.size,
                    rttMs = rttMs,
                    nodesQueried = item.nodesQueried.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesQueried,
                    nodesResponded = item.nodesResponded.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesResponded,
                    lookupHops = item.lookupHops.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastLookupHops,
                    success = true
                )
            }
            var isChunkTransfer = false
            var initialChunkPayload: BinaryFrameCodec.DecodedPayload.ChunkData? = null
            var initialChunkIndex = -1
            var initialFrameMsg: BinaryFrameCodec.FrameMessage? = null

            if (item == null) {
                val (aliasItem, aliasRttMs, probeResults) = coroutineScope {
                    val codedAliasDeferred = if (!receiverCodingEnabled) {
                        async {
                            val tAliasStart = System.currentTimeMillis()
                            val found = ctx.getCodedRecord(
                                currentSlot.target,
                                currentSlot.edPrivateKeySeed,
                                skipLocalStore = isSelf,
                                minSeq = minExpectedSeq,
                                discoveryEnabled = true,
                                skipBase = true
                            )
                            found to (System.currentTimeMillis() - tAliasStart)
                        }
                    } else {
                        null
                    }
                    val chunkDeferreds = (0..1).map { probeIdx ->
                        async {
                            val chunkTarget = ChunkingEngine.deriveChunkTarget(currentSlot.edPrivateKeySeed, probeIdx)
                            val tChunkStart = System.currentTimeMillis()
                            val dhtClient = ctx.dhtLeafNode
                            val chunkItem = if (dhtClient is DualStackDhtClient) {
                                dhtClient.getMutableForPacketType(
                                    target = chunkTarget,
                                    skipLocalStore = isSelf,
                                    packetType = TransportPacketType.VECTOR_GRAPHIC
                                )
                            } else {
                                dhtClient.getMutable(chunkTarget, skipLocalStore = isSelf)
                            }
                            val chunkRttMs = System.currentTimeMillis() - tChunkStart
                            if (chunkItem != null) {
                                ctx.researchTelemetry?.recordPacketEvent(
                                    role = PacketRole.PACKET_RECEIVED,
                                    target = chunkTarget,
                                    seqNum = contact.counterIn.toLong(),
                                    payloadBytes = chunkItem.v.size,
                                    rttMs = chunkRttMs,
                                    nodesQueried = chunkItem.nodesQueried.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesQueried,
                                    nodesResponded = chunkItem.nodesResponded.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesResponded,
                                    lookupHops = chunkItem.lookupHops.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastLookupHops,
                                    success = true
                                )
                                val chunkKey = ChunkingEngine.deriveChunkMsgKey(currentSlot.msgKey, probeIdx)
                                try {
                                    val decoded = BinaryFrameCodec.unpackAeadFrame(
                                        key = chunkKey,
                                        frame = chunkItem.v,
                                        target = chunkTarget,
                                        direction = contact.inboundDirection
                                    )
                                    if (decoded.msgType == BinaryFrameCodec.TYPE_CHUNK_DATA) {
                                        return@async Triple(probeIdx, chunkItem, decoded)
                                    }
                                } catch (_: Exception) {
                                } finally {
                                    chunkKey.fill(0)
                                }
                            }
                            null
                        }
                    }
                    val aliasResult = codedAliasDeferred?.await()
                    Triple(aliasResult?.first, aliasResult?.second ?: 0L, chunkDeferreds.awaitAll())
                }
                if (aliasItem != null) {
                    item = aliasItem
                    ctx.researchTelemetry?.recordPacketEvent(
                        role = PacketRole.PACKET_RECEIVED,
                        target = currentSlot.target,
                        seqNum = contact.counterIn.toLong(),
                        payloadBytes = aliasItem.v.size,
                        rttMs = aliasRttMs,
                        nodesQueried = aliasItem.nodesQueried.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesQueried,
                        nodesResponded = aliasItem.nodesResponded.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastNodesResponded,
                        lookupHops = aliasItem.lookupHops.takeIf { it > 0 } ?: ctx.dhtLeafNode.lastLookupHops,
                        success = true
                    )
                } else {
                    val matchedProbe = probeResults.filterNotNull().minByOrNull { it.first }
                    if (matchedProbe != null) {
                        initialChunkIndex = matchedProbe.first
                        item = matchedProbe.second
                        initialFrameMsg = matchedProbe.third
                        initialChunkPayload = matchedProbe.third.payload as BinaryFrameCodec.DecodedPayload.ChunkData
                        isChunkTransfer = true
                    }
                }
            }

            if (item == null) {
                val coded = try {
                    if (codedProbed) {
                        CodedAttachmentReceiver.Result.NONE
                    } else {
                        codedProbed = true
                        ctx.codedAttachmentReceiver.probeCurrent(contact, currentSlot)
                    }
                } finally {
                    currentSlot.msgKey.fill(0)
                    currentSlot.edPrivateKeySeed.fill(0)
                    currentSlot.nextChainKey.fill(0)
                }
                if (coded != CodedAttachmentReceiver.Result.NONE) anyProcessed = true
                if (coded != CodedAttachmentReceiver.Result.COMPLETE) break
                contact = ctx.contactDao.getContactById(contactId) ?: break
                continue
            }

            if (isChunkTransfer && initialChunkPayload != null && initialFrameMsg != null) {
                val completed = ctx.mediaTransferRepo.processIncomingChunkTransfer(
                    contactId = contactId,
                    slot = currentSlot,
                    chunkPayload = initialChunkPayload,
                    initialChunkIndex = initialChunkIndex,
                    frameMsg = initialFrameMsg,
                    isSelf = isSelf,
                    contact = contact
                )
                ctx.targetLastSeenSeq[currentTargetHex] = maxOf(ctx.targetLastSeenSeq[currentTargetHex] ?: 0L, item.seq)
                anyProcessed = true
                if (!completed) {
                    break
                }
            } else {
                val processed = processIncomingItem(contactId, currentSlot, item, isSelf)
                if (!processed) {
                    ctx.pollingCoordinator.harvestUndecryptableItem(currentSlot.target, item)
                    break
                }
                ctx.targetLastSeenSeq[currentTargetHex] = maxOf(ctx.targetLastSeenSeq[currentTargetHex] ?: 0L, item.seq)
                anyProcessed = true
            }
            contact = ctx.contactDao.getContactById(contactId) ?: break
        }

        if (!anyProcessed && !isSelf) {
            val isLocalOrMock = DhtLeafNode.isLocalTestbedActive() || !ctx.isLiveMainlineDht
            val nowMs = System.currentTimeMillis()
            val lastProbeMs = ctx.lastResyncFallbackProbeMs[contactId] ?: 0L
            if (isLocalOrMock || (nowMs - lastProbeMs) >= 30_000L) {
                ctx.lastResyncFallbackProbeMs[contactId] = nowMs
                if (ctx.handshakeRepo.pollRatchetResyncFallbackInternal(contactId)) {
                    anyProcessed = true
                    contact = ctx.contactDao.getContactById(contactId) ?: return true
                    while (true) {
                        val alignedSlot = RatchetChain.deriveSlot(contact.chainKeyIn, contact.counterIn)
                        val alignedHex = CryptoUtils.toHex(alignedSlot.target)
                        val minSeq = ctx.targetLastSeenSeq[alignedHex] ?: -1L
                        val alignedItem = ctx.getCodedRecord(alignedSlot.target, alignedSlot.edPrivateKeySeed, skipLocalStore = isSelf, minSeq = minSeq) ?: break
                        val processed = processIncomingItem(contactId, alignedSlot, alignedItem, isSelf)
                        if (!processed) {
                            ctx.pollingCoordinator.harvestUndecryptableItem(alignedSlot.target, alignedItem)
                            break
                        }
                        ctx.targetLastSeenSeq[alignedHex] = maxOf(ctx.targetLastSeenSeq[alignedHex] ?: 0L, alignedItem.seq)
                        contact = ctx.contactDao.getContactById(contactId) ?: break
                    }
                }
            }
        }

        if (anyProcessed) {
            drainOutboxInternal(contactId, force = true)
            ctx.groupChatRepo.drainDeferredGroupControlsInternal(contactId)
            triggerLookaheadWindowAsync(contactId)
        } else if (ctx.deferredGroupControls[contactId]?.isNotEmpty() == true) {
            ctx.groupChatRepo.drainDeferredGroupControlsInternal(contactId)
        }

        return anyProcessed
    }

    /**
     * Launches an asynchronous lookahead window scan for `contactId` on `ctx.repositoryScope` to
     * recover out-of-order frames.
     */
    fun triggerLookaheadWindowAsync(contactId: String): Job = ctx.repositoryScope.launch {
        checkLookaheadWindow(contactId)
    }

    /**
     * Acquires `contactId`'s mutex, probes ahead of `counterIn` to ingest out-of-order frames and
     * record skipped keys, then drains deferred post-unlock group actions.
     */
    suspend fun checkLookaheadWindow(contactId: String) = withContext(Dispatchers.IO) {
        ctx.getContactMutex(contactId).withLock {
            checkLookaheadWindowInternal(contactId)
        }
        ctx.groupChatRepo.drainPostUnlockGroupActions(contactId)
    }

    internal suspend fun checkLookaheadWindowInternal(contactId: String) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
        val isSelf = contactId == ChatRepository.SELF_CONTACT_ID
        var currentContact = ctx.contactDao.getContactById(contactId) ?: return
        var hasMore = true

        while (hasMore) {
            if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return
            hasMore = false
            val lookaheadSlots = RatchetChain.computeLookaheadSlots(
                startChainKey = currentContact.chainKeyIn,
                startCounter = currentContact.counterIn,
                windowSize = 4
            )

            for (idx in lookaheadSlots.indices) {
                val slot = lookaheadSlots[idx]
                val slotHex = CryptoUtils.toHex(slot.target)
                val minExpectedSeq = ctx.targetLastSeenSeq[slotHex] ?: -1L
                val item = ctx.getCodedRecord(
                    slot.target,
                    slot.edPrivateKeySeed,
                    skipLocalStore = isSelf,
                    minSeq = minExpectedSeq,
                    discoveryEnabled = ctx.isRecordCodingEnabled()
                ) ?: continue
                if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return

                if (slot.counter > currentContact.counterIn) {
                    val bitmap = SlidingWindowBitmap(currentContact.receivedBitmapBase, 1024, currentContact.receivedBitmap)
                    val hasUnreceivedGap = (0 until idx).any { !bitmap.isReceived(lookaheadSlots[it].counter) }
                    if (hasUnreceivedGap && ctx.skippedKeyDao == null) {
                        // Never jump over unreceived slots when skipped keys cannot be persisted
                        break
                    }
                    val skippedDao = ctx.skippedKeyDao
                    for (skipIdx in 0 until idx) {
                        val skippedSlot = lookaheadSlots[skipIdx]
                        if (!bitmap.isReceived(skippedSlot.counter) && skippedDao != null) {
                            val count = skippedDao.countSkippedKeys(contactId)
                            if (count >= ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT) {
                                skippedDao.deleteOldestSkippedKeys(contactId, count - ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT + 1)
                            }
                            skippedDao.insertOrUpdate(
                                SkippedKeyEntity(
                                    contactId = contactId,
                                    slotIndex = skippedSlot.counter,
                                    msgKey = skippedSlot.msgKey,
                                    target = skippedSlot.target,
                                    edPrivateKeySeed = skippedSlot.edPrivateKeySeed
                                )
                            )
                        }
                    }
                }

                val success = processIncomingItem(contactId, slot, item, isSelf)
                if (success) {
                    ctx.targetLastSeenSeq[slotHex] = maxOf(ctx.targetLastSeenSeq[slotHex] ?: 0L, item.seq)
                    val updated = ctx.contactDao.getContactById(contactId)
                    if (updated != null && updated.counterIn > currentContact.counterIn) {
                        currentContact = updated
                        hasMore = true
                        break
                    }
                } else {
                    ctx.pollingCoordinator.harvestUndecryptableItem(slot.target, item)
                }
            }
        }

        drainOutboxInternal(contactId, force = true)
        ctx.groupChatRepo.drainDeferredGroupControlsInternal(contactId)
    }

    /**
     * Decrypts, authenticates, deduplicates via the sliding-window bitmap, and dispatches an
     * incoming DHT mutable `item` for `contactId` at ratchet `slot`.
     */
    suspend fun processIncomingItem(
        contactId: String,
        slot: RatchetChain.SlotParameters,
        item: DhtLeafNode.MutableItem,
        isSelf: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        val contact = ctx.contactDao.getContactById(contactId) ?: return@withContext false

        if (item.v.size != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
            return@withContext ctx.mediaTransferRepo.processIncomingDirectMediaItem(
                contactId = contactId,
                slot = slot,
                item = item,
                isSelf = isSelf,
                contact = contact
            )
        }

        try {
            val frameMsg = BinaryFrameCodec.unpackAeadFrame(
                key = slot.msgKey,
                frame = item.v,
                target = slot.target,
                direction = contact.inboundDirection
            )

            val signedText = (frameMsg.payload as? BinaryFrameCodec.DecodedPayload.TextMessage)?.sqiSignPublicKey != null

            MessageDebugLogger.logIncomingMessage(
                contactId = contactId,
                target = slot.target,
                seq = item.seq,
                senderEdPublicKey = item.k,
                senderSignature = item.sig,
                frame = item.v,
                frameMsg = frameMsg
            )

            val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)

            if (!isSelf && bitmap.isReceived(slot.counter)) {
                ctx.researchTelemetry?.recordAdversarialEvent(
                    anomalyType = "REPLAY_ATTACK_ATTEMPT",
                    target = slot.target,
                    details = "Blocked duplicate message slot counter=${slot.counter} via sliding window",
                    mitigated = true
                )
                return@withContext true
            }

            if (!isSelf && ctx.isIdentifierRevoked(contactId) && frameMsg.msgType != BinaryFrameCodec.TYPE_KEY_REVOCATION) {
                bitmap.markReceived(slot.counter)
                ctx.contactDao.updateIncomingStateWithBitmap(
                    id = contactId,
                    counterIn = slot.counter + 1,
                    chainKeyIn = slot.nextChainKey,
                    bitmapBase = bitmap.windowBase,
                    bitmap = bitmap.toByteArray()
                )
                ctx.logW("KeyRevocation", "Dropped incoming frame msgType=${frameMsg.msgType} from revoked contactId=$contactId")
                return@withContext true
            }

            if (frameMsg.seqNum != (slot.counter and 0xFFFF)) {
                ctx.logW("ChatRepository", "Rejected frame with mismatched seqNum=${frameMsg.seqNum} for slot counter=${slot.counter}")
                return@withContext false
            }

            if (frameMsg.msgType != BinaryFrameCodec.TYPE_TEXT_MESSAGE && !isSelf) {
                ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
            }

            when (frameMsg.msgType) {
                BinaryFrameCodec.TYPE_TEXT_MESSAGE -> {
                    if (ctx.database != null && !isSelf) {
                        val processed = withContext(NonCancellable) {
                            ctx.durableDirectDelivery.storeIncomingText(
                                contact, slot.counter, slot.target, slot.msgKey, slot.edPrivateKeySeed,
                                frameMsg, bitmap, nextChainKey = slot.nextChainKey, skipped = false
                            )
                        }
                        if (processed) {
                            ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
                            ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                        }
                        return@withContext processed
                    }
                    val textPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.TextMessage
                    bitmap.markReceived(slot.counter)

                    if (isSelf) {
                        ctx.messageDao.updateMessageStatusAndDirection(
                            contactId = contactId,
                            seqNum = slot.counter,
                            isOutgoing = false,
                            status = "CONFIRMED_DHT"
                        )
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            id = contactId,
                            counterIn = slot.counter + 1,
                            chainKeyIn = slot.nextChainKey,
                            bitmapBase = bitmap.windowBase,
                            bitmap = bitmap.toByteArray()
                        )
                        ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    } else {
                        val seqEpoch = slot.counter / 65536
                        val alreadyExists = ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, slot.counter, false)
                        if (!alreadyExists) {
                            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${slot.counter}")
                            ctx.messageDao.insertMessage(
                                MessageEntity(
                                    contactId = contactId,
                                    isOutgoing = false,
                                    seqEpoch = seqEpoch,
                                    seqNum = slot.counter,
                                    ackNum = frameMsg.ackNum,
                                    timestamp = frameMsg.timestampUTC,
                                    textContent = textPayload.text,
                                    status = "DELIVERED",
                                    ackTarget = targetAck,
                                    ackRatchetKey = slot.msgKey,
                                    slotTarget = slot.target,
                                    slotEdSeed = slot.edPrivateKeySeed,
                                    ephemeralTtlSeconds = textPayload.ephemeralTtlSeconds,
                                    expiresAtTimestamp = null,
                                    replyToSeqEpoch = textPayload.replyToSeqEpoch,
                                    replyToSeqNum = textPayload.replyToSeqNum
                                )
                            )

                            ctx.contactDao.updateIncomingStateWithBitmap(
                                id = contactId,
                                counterIn = slot.counter + 1,
                                chainKeyIn = slot.nextChainKey,
                                bitmapBase = bitmap.windowBase,
                                bitmap = bitmap.toByteArray()
                            )
                            ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                            val notifPreview = if (org.pqchat.dht.media.VectorSketchCodec.isVectorSketchWireText(textPayload.text)) {
                                "Vector Sketch"
                            } else {
                                textPayload.text
                            }
                            ctx.onIncomingMessageDelivered?.invoke(contactId, notifPreview, false)

                            if (!isSelf) {
                                val sack = CoverAckProtocol.buildSelectiveAckWindow(bitmap)
                                ctx.enqueueCoverAck(
                                    contactId = contactId,
                                    messageId = "${slot.counter}",
                                    ratchetKey = slot.msgKey,
                                    seqNum = slot.counter,
                                    selectiveAckBaseSeq = sack?.first,
                                    selectiveAckBitmap = sack?.second ?: 0L
                                )
                            }
                        }
                        ctx.pollingCoordinator.processPiggybackedAck(contactId, frameMsg.last_received_seq)
                    }
                    true
                }

                BinaryFrameCodec.TYPE_REKEY_OFFER -> {
                    ctx.handshakeRepo.handleIncomingRekeyOffer(contactId, contact, slot, frameMsg, bitmap, isSelf)
                }

                BinaryFrameCodec.TYPE_REKEY_RESPONSE -> {
                    ctx.handshakeRepo.handleIncomingRekeyResponse(contactId, contact, slot, frameMsg, bitmap)
                }

                BinaryFrameCodec.TYPE_CHUNK_DATA -> {
                    val chunkPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.ChunkData
                    ctx.mediaTransferRepo.processIncomingChunkTransfer(
                        contactId = contactId,
                        slot = slot,
                        chunkPayload = chunkPayload,
                        initialChunkIndex = chunkPayload.chunkIndex,
                        frameMsg = frameMsg,
                        isSelf = isSelf,
                        contact = contact
                    )
                }

                BinaryFrameCodec.TYPE_GROUP_CONTROL -> {
                    val controlPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.GroupControl
                    bitmap.markReceived(slot.counter)
                    ctx.groupChatRepo.processIncomingGroupControl(
                        contactId = contactId,
                        control = controlPayload,
                        deferCrossContactActions = true
                    )
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.pendingAckQueue.enqueue(
                            PendingAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        )
                    }
                    true
                }

                BinaryFrameCodec.TYPE_SEALED_GROUP_INVITE -> {
                    val invitePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SealedGroupInvite
                    bitmap.markReceived(slot.counter)
                    ctx.groupChatRepo.processIncomingSealedGroupInvite(contactId, invitePayload, slot.msgKey)
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.pendingAckQueue.enqueue(
                            PendingAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        )
                    }
                    true
                }

                BinaryFrameCodec.TYPE_REACTION -> {
                    val reactionPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.Reaction
                    bitmap.markReceived(slot.counter)
                    applyIncomingReaction(contactId, reactionPayload)
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.pendingAckQueue.enqueue(
                            PendingAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        )
                    }
                    true
                }

                BinaryFrameCodec.TYPE_LOCATION_PIN -> {
                    val locPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.LocationPin
                    bitmap.markReceived(slot.counter)
                    val seqEpoch = slot.counter / 65536
                    val alreadyExists = ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, slot.counter, false)
                    if (!alreadyExists) {
                        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${slot.counter}")
                        val locText = LocationPinData(
                            locPayload.latitude,
                            locPayload.longitude,
                            locPayload.altitude,
                            locPayload.accuracy,
                            locPayload.note
                        ).toPayloadText()
                        ctx.messageDao.insertMessage(
                            MessageEntity(
                                contactId = contactId,
                                isOutgoing = false,
                                seqEpoch = seqEpoch,
                                seqNum = slot.counter,
                                ackNum = frameMsg.ackNum,
                                timestamp = frameMsg.timestampUTC,
                                textContent = locText,
                                status = "DELIVERED",
                                ackTarget = targetAck,
                                ackRatchetKey = slot.msgKey,
                                slotTarget = slot.target,
                                slotEdSeed = slot.edPrivateKeySeed,
                                ephemeralTtlSeconds = locPayload.ephemeralTtlSeconds,
                                expiresAtTimestamp = null
                            )
                        )
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            id = contactId,
                            counterIn = slot.counter + 1,
                            chainKeyIn = slot.nextChainKey,
                            bitmapBase = bitmap.windowBase,
                            bitmap = bitmap.toByteArray()
                        )
                        ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                        ctx.onIncomingMessageDelivered?.invoke(contactId, locText, false)

                        if (!isSelf) {
                            ctx.pendingAckQueue.enqueue(
                                PendingAck(
                                    contactId = contactId,
                                    messageId = "${slot.counter}",
                                    ratchetKey = slot.msgKey,
                                    seqNum = slot.counter
                                )
                            )
                        }
                    }
                    true
                }

                BinaryFrameCodec.TYPE_VOICE_NOTE -> {
                    if (ctx.database != null && !isSelf) {
                        return@withContext ctx.durableDirectDelivery.storeVoiceSegment(
                            contact,
                            slot.counter,
                            slot.target,
                            slot.msgKey,
                            slot.edPrivateKeySeed,
                            frameMsg,
                            bitmap,
                            slot.nextChainKey
                        )
                    }
                    val voicePayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.VoiceNote
                    bitmap.markReceived(slot.counter)
                    val assembled = ctx.voiceSegmentAssembler.ingest(voicePayload)
                    if (assembled != null) {
                        val seqEpoch = slot.counter / 65536
                        val alreadyExists = ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, slot.counter, false)
                        if (!alreadyExists) {
                            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${slot.counter}")
                            ctx.messageDao.insertMessage(
                                MessageEntity(
                                    contactId = contactId,
                                    isOutgoing = false,
                                    seqEpoch = seqEpoch,
                                    seqNum = slot.counter,
                                    ackNum = frameMsg.ackNum,
                                    timestamp = frameMsg.timestampUTC,
                                    voiceBytes = assembled.voiceBytes,
                                    voiceDurationMs = assembled.totalDurationMs,
                                    status = "DELIVERED",
                                    ackTarget = targetAck,
                                    ackRatchetKey = slot.msgKey,
                                    slotTarget = slot.target,
                                    slotEdSeed = slot.edPrivateKeySeed,
                                    ephemeralTtlSeconds = assembled.ephemeralTtlSeconds,
                                    expiresAtTimestamp = null,
                                    replyToSeqEpoch = assembled.replyToSeqEpoch,
                                    replyToSeqNum = assembled.replyToSeqNum
                                )
                            )
                            ctx.onIncomingMessageDelivered?.invoke(contactId, "Voice Note (${assembled.totalDurationMs / 1000}s)", false)
                        }
                    }
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.pendingAckQueue.enqueue(
                            PendingAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        )
                    }
                    true
                }

                BinaryFrameCodec.TYPE_SAFETY_CANARY -> {
                    val canaryPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.SafetyCanary
                    bitmap.markReceived(slot.counter)
                    val seqEpoch = slot.counter / 65536
                    val alreadyExists = ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, slot.counter, false)
                    if (!alreadyExists) {
                        val reasonStr = when (canaryPayload.triggerReason) {
                            BinaryFrameCodec.CANARY_REASON_DEAD_MAN_TIMEOUT -> "Dead Man's Switch timeout"
                            BinaryFrameCodec.CANARY_REASON_DURESS_PIN -> "Duress PIN emergency"
                            BinaryFrameCodec.CANARY_REASON_MANUAL_SOS -> "Manual SOS trigger"
                            else -> "Emergency trigger"
                        }
                        val locPart = if (canaryPayload.latitude != 0.0 || canaryPayload.longitude != 0.0) {
                            " Location: %.5f, %.5f.".format(Locale.US, canaryPayload.latitude, canaryPayload.longitude)
                        } else {
                            ""
                        }
                        val alertText = "[SAFETY CANARY ALERT] Reason: $reasonStr.$locPart Note: ${canaryPayload.note}"
                        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${slot.counter}")
                        ctx.messageDao.insertMessage(
                            MessageEntity(
                                contactId = contactId,
                                isOutgoing = false,
                                seqEpoch = seqEpoch,
                                seqNum = slot.counter,
                                ackNum = frameMsg.ackNum,
                                timestamp = frameMsg.timestampUTC,
                                textContent = alertText,
                                status = "DELIVERED",
                                ackTarget = targetAck,
                                ackRatchetKey = slot.msgKey,
                                slotTarget = slot.target,
                                slotEdSeed = slot.edPrivateKeySeed
                            )
                        )
                        ctx.onIncomingMessageDelivered?.invoke(contactId, alertText, true)
                    }
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.pendingAckQueue.enqueue(
                            PendingAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        )
                    }
                    true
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
                    bitmap.markReceived(slot.counter)
                    val seqEpoch = slot.counter / 65536
                    if (payloadText != null && !ctx.messageDao.existsMessageWithEpoch(contactId, seqEpoch, slot.counter, false)) {
                        val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${slot.counter}")
                        ctx.messageDao.insertMessage(
                            MessageEntity(
                                contactId = contactId,
                                isOutgoing = false,
                                seqEpoch = seqEpoch,
                                seqNum = slot.counter,
                                ackNum = frameMsg.ackNum,
                                timestamp = frameMsg.timestampUTC,
                                textContent = payloadText,
                                status = "DELIVERED",
                                ackTarget = targetAck,
                                ackRatchetKey = slot.msgKey,
                                slotTarget = slot.target,
                                slotEdSeed = slot.edPrivateKeySeed,
                                ephemeralTtlSeconds = ttl,
                                expiresAtTimestamp = null
                            )
                        )
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            id = contactId,
                            counterIn = slot.counter + 1,
                            chainKeyIn = slot.nextChainKey,
                            bitmapBase = bitmap.windowBase,
                            bitmap = bitmap.toByteArray()
                        )
                        ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                        ctx.onIncomingMessageDelivered?.invoke(contactId, preview, false)
                        if (!isSelf) {
                            ctx.enqueueCoverAck(
                                contactId = contactId,
                                messageId = "${slot.counter}",
                                ratchetKey = slot.msgKey,
                                seqNum = slot.counter
                            )
                        }
                    }
                    true
                }

                BinaryFrameCodec.TYPE_KEY_REVOCATION -> {
                    val revPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.KeyRevocation
                    bitmap.markReceived(slot.counter)
                    val deferredRotations = mutableListOf<String>()
                    handleIncomingKeyRevocation(
                        contactId = contactId,
                        payload = revPayload,
                        groupId = null,
                        seqNum = slot.counter,
                        ackNum = frameMsg.ackNum,
                        timestampUtc = frameMsg.timestampUTC,
                        deferredGroupRotations = deferredRotations
                    )
                    if (deferredRotations.isNotEmpty()) {
                        ctx.pendingPostUnlockGroupLeaveRotations
                            .computeIfAbsent(contactId) { ConcurrentHashMap.newKeySet() }
                            .addAll(deferredRotations)
                    }
                    ctx.contactDao.updateIncomingStateWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = slot.nextChainKey,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
                    if (!isSelf) {
                        ctx.enqueueCoverAck(
                            contactId = contactId,
                            messageId = "${slot.counter}",
                            ratchetKey = slot.msgKey,
                            seqNum = slot.counter
                        )
                    }
                    true
                }

                else -> false
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (item.seq > DhtClient.DEFAULT_MUTABLE_SEQ) {
                val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
                bitmap.markReceived(slot.counter)
                ctx.contactDao.updateIncomingStateWithBitmap(
                    id = contactId,
                    counterIn = maxOf(contact.counterIn, slot.counter + 1),
                    chainKeyIn = slot.nextChainKey,
                    bitmapBase = bitmap.windowBase,
                    bitmap = bitmap.toByteArray()
                )
                ctx.researchTelemetry?.recordAdversarialEvent(
                    anomalyType = "TOMBSTONE_SLOT_DETECTED",
                    target = slot.target,
                    details = "Slot counter=${slot.counter} tombstoned with seq=${item.seq}",
                    mitigated = true
                )
                return@withContext true
            }

            ctx.logW("ChatRepository", "Failed to decrypt/process incoming frame at target=${CryptoUtils.toHex(slot.target)} counter=${slot.counter}: ${e.message}")
            ctx.researchTelemetry?.recordAdversarialEvent(
                anomalyType = "BAD_AEAD_TAG",
                target = slot.target,
                details = "Corrupted frame, IV, AEAD tag or structure: ${e.message}",
                mitigated = true
            )
            false
        }
    }

    /**
     * Re-encrypts and retransmits a failed, expired, or queued outgoing message identified by
     * `messageId` under a fresh ratchet slot.
     */
    suspend fun resendMessage(messageId: Long): Boolean = withContext(Dispatchers.IO) {
        val msg = ctx.messageDao.getMessageById(messageId) ?: return@withContext false
        if (!msg.isOutgoing) return@withContext false
        if (ctx.isIdentifierRevoked(msg.contactId)) return@withContext false
        if (msg.status != "EXPIRED_OFFLINE" && msg.status != "EXPIRED_DHT" && msg.status != "QUEUED" && msg.status != "QUEUED_POISSON" && msg.status != "FAILED") {
            return@withContext false
        }
        ctx.getContactMutex(msg.contactId).withLock {
            val contact = ctx.contactDao.getContactById(msg.contactId) ?: return@withLock false
            val isSelf = msg.contactId == ChatRepository.SELF_CONTACT_ID

            if (msg.imageBytes != null && ctx.database != null && !isSelf) {
                if (ctx.pendingRekeyOfferDao?.getPendingOffer(contact.id) != null ||
                    RekeyCoordinator.shouldOfferRekey(contact.counterOut)
                ) {
                    ctx.messageDao.updateStatus(messageId, "QUEUED")
                    drainOutboxInternal(contact.id, force = false)
                    return@withLock true
                }
                ctx.mediaTransferRepo.drainQueuedImageMessage(contact.id, contact, msg, isSelf = false)
                return@withLock ctx.messageDao.getMessageById(messageId)?.status == "PENDING_DELIVERY"
            }

            val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
            val text = msg.textContent?.raw
            val image = msg.imageBytes?.raw

            if (text != null && msg.sqiSignRequested && ctx.database != null) {
                try {
                    val frame = encodeTextFrame(
                        contact,
                        slot,
                        text,
                        msg.rawEphemeralTtlSeconds,
                        msg.rawReplyToSeqEpoch,
                        msg.rawReplyToSeqNum,
                        signed = true
                    )
                    ctx.durableDirectDelivery.reserveText(
                        contact, slot, frame, text, msg.rawExpiresAtTimestamp, msg.rawEphemeralTtlSeconds,
                        msg.rawReplyToSeqEpoch, msg.rawReplyToSeqNum, signed = true, existing = msg
                    )
                } finally {
                    slot.msgKey.fill(0)
                    slot.edPrivateKeySeed.fill(0)
                    slot.nextChainKey.fill(0)
                }
                ctx.outboxPublisher.pushDue()
                return@withLock true
            }

            val frame = if (text != null) {
                encodeTextFrame(
                    contact,
                    slot,
                    text,
                    0L,
                    msg.rawReplyToSeqEpoch,
                    msg.rawReplyToSeqNum,
                    signed = false
                )
            } else if (image != null) {
                val plaintext = BinaryFrameCodec.encodeChunkData(
                    seqNum = contact.counterOut and 0xFFFF,
                    ackNum = contact.receivedBitmapBase and 0xFFFF,
                    timestampUTC = System.currentTimeMillis(),
                    transferId = CryptoUtils.secureRandomBytes(16),
                    chunkIndex = 0,
                    totalChunks = 1,
                    chunkData = image,
                    obfuscateTimestamp = true
                )
                BinaryFrameCodec.packAeadFrame(
                    key = slot.msgKey,
                    plaintext = plaintext,
                    target = slot.target,
                    direction = contact.outboundDirection
                )
            } else {
                return@withLock false
            }

            val targetAck = CoverAckProtocol.computeAckTarget(slot.msgKey, "${contact.counterOut}")

            if (ctx.isStrictPoissonShaping()) {
                ctx.messageDao.updateMessageRetry(
                    id = msg.id,
                    status = "QUEUED_POISSON",
                    retryCount = msg.retryCount + 1,
                    timestamp = System.currentTimeMillis()
                )
                ctx.contactDao.updateOutgoingState(
                    id = contact.id,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
                ctx.enqueueCodedFrame(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    messageId = msg.id,
                    contactId = msg.contactId,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                            val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                            val newRowId = MessageEntity.computeMessageRowId(msg.contactId, msg.seqEpoch, contact.counterOut, msg.isOutgoing)
                            ctx.messageDao.updateMessageForResend(
                                id = msg.id,
                                status = newStatus,
                                seqNum = contact.counterOut,
                                ackNum = contact.receivedBitmapBase,
                                timestamp = System.currentTimeMillis(),
                                slotTarget = slot.target,
                                slotEdSeed = EncryptedBlob(slot.edPrivateKeySeed, "messages", newRowId, "slotEdSeed"),
                                ackTarget = targetAck,
                                ackRatchetKey = EncryptedBlob(slot.msgKey, "messages", newRowId, "ackRatchetKey"),
                                retryCount = msg.retryCount + 1,
                                textContent = text?.let { EncryptedText(it, "messages", newRowId, "textContent") },
                                imageBytes = image?.let { EncryptedBlob(it, "messages", newRowId, "imageBytes") },
                                replyToSeqEpoch = msg.rawReplyToSeqEpoch?.let { EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqEpoch") },
                                replyToSeqNum = msg.rawReplyToSeqNum?.let { EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqNum") }
                            )
                            if (!isSelf) {
                                PollingWorker.registerRepublishTask(
                                    PollingWorker.RepublishTask(
                                        messageId = msg.id,
                                        contactId = msg.contactId,
                                        target = slot.target,
                                        payload = frame,
                                        edPrivateKeySeed = slot.edPrivateKeySeed,
                                        initialSentTimestamp = System.currentTimeMillis()
                                    )
                                )
                                ctx.onRepublishTaskUpdated?.invoke()
                            }
                        } else {
                            ctx.messageDao.updateStatus(msg.id, "EXPIRED_DHT")
                        }
                    }
                )
                return@withLock true
            }

            ctx.messageDao.updateMessageRetry(
                id = msg.id,
                status = "SENDING",
                retryCount = msg.retryCount + 1,
                timestamp = System.currentTimeMillis()
            )

            val success = withTimeoutOrNull(if (ctx.isFastLocalTestbedMode) 8_000L else 20_000L) {
                ctx.putCodedRecord(
                    target = slot.target,
                    frame = frame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    seed = slot.edPrivateKeySeed,
                    skipLocalStore = true
                )
            } ?: false

            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(slot.target)
                val newStatus = if (isSelf) "SENT_DHT" else "PENDING_DELIVERY"
                val newRowId = MessageEntity.computeMessageRowId(msg.contactId, msg.seqEpoch, contact.counterOut, msg.isOutgoing)
                ctx.messageDao.updateMessageForResend(
                    id = msg.id,
                    status = newStatus,
                    seqNum = contact.counterOut,
                    ackNum = contact.receivedBitmapBase,
                    timestamp = System.currentTimeMillis(),
                    slotTarget = slot.target,
                    slotEdSeed = EncryptedBlob(slot.edPrivateKeySeed, "messages", newRowId, "slotEdSeed"),
                    ackTarget = targetAck,
                    ackRatchetKey = EncryptedBlob(slot.msgKey, "messages", newRowId, "ackRatchetKey"),
                    retryCount = msg.retryCount + 1,
                    textContent = text?.let { EncryptedText(it, "messages", newRowId, "textContent") },
                    imageBytes = image?.let { EncryptedBlob(it, "messages", newRowId, "imageBytes") },
                    replyToSeqEpoch = msg.rawReplyToSeqEpoch?.let { EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqEpoch") },
                    replyToSeqNum = msg.rawReplyToSeqNum?.let { EncryptedLong(it.toLong(), "messages", newRowId, "replyToSeqNum") }
                )

                if (!isSelf) {
                    PollingWorker.registerRepublishTask(
                        PollingWorker.RepublishTask(
                            messageId = msg.id,
                            contactId = msg.contactId,
                            target = slot.target,
                            payload = frame,
                            edPrivateKeySeed = slot.edPrivateKeySeed,
                            initialSentTimestamp = System.currentTimeMillis()
                        )
                    )
                    ctx.onRepublishTaskUpdated?.invoke()
                }

                ctx.contactDao.updateOutgoingState(
                    id = contact.id,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
                true
            } else {
                ctx.messageDao.updateStatus(msg.id, "EXPIRED_DHT")
                false
            }
        }
    }

    private suspend fun encodeTextFrame(
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        text: String,
        ttl: Long,
        replyEpoch: Int?,
        replySeq: Int?,
        signed: Boolean
    ): ByteArray {
        val aad = BinaryFrameCodec.buildAad(slot.target, contact.outboundDirection)
        val keyPair = if (signed) loadSigningKey(contact.id) else null
        val plaintext = try {
            BinaryFrameCodec.encodeTextMessage(
                seqNum = slot.counter and 0xFFFF,
                ackNum = contact.receivedBitmapBase and 0xFFFF,
                timestampUTC = System.currentTimeMillis(),
                text = text,
                ephemeralTtlSeconds = ttl,
                obfuscateTimestamp = true,
                replyToSeqEpoch = replyEpoch,
                replyToSeqNum = replySeq,
                signatureKeyPair = keyPair,
                signatureAad = aad.takeIf { signed }
            )
        } finally {
            keyPair?.fill(0)
        }
        return try {
            BinaryFrameCodec.packAeadFrame(slot.msgKey, plaintext, aad)
        } finally {
            plaintext.fill(0)
        }
    }

    private suspend fun loadSigningKey(contactId: String): ByteArray {
        val dao = checkNotNull(ctx.database).directSignatureKeyDao()
        val existing = dao.get(contactId, inbound = false)
        if (existing != null) return existing.keyBytes.raw
        val fresh = SqiSignEngine.generateKeyPair()
        try {
            if (dao.insert(DirectSignatureKey.bind(contactId, inbound = false, fresh)) != -1L) {
                return fresh.copyOf()
            }
        } finally {
            fresh.fill(0)
        }
        return checkNotNull(dao.get(contactId, inbound = false)).keyBytes.raw
    }

    /**
     * Starts ephemeral TTL countdowns on unread incoming messages for `contactId` and attaches
     * compressed read-receipt bitmaps to pending cover ACKs when enabled.
     */
    suspend fun markIncomingMessagesAsRead(contactId: String) = withContext(Dispatchers.IO) {
        val unread = ctx.messageDao.getUnreadEphemeralMessagesForContact(contactId)
        val now = System.currentTimeMillis()
        for (msg in unread) {
            val expiresAt = now + msg.ephemeralTtlSeconds * 1000L
            ctx.messageDao.markMessageReadAndStartTtl(msg.id, expiresAt)
        }

        val recentIncoming = ctx.messageDao.getRecentIncomingMessagesForContact(contactId)
        if (recentIncoming.isEmpty()) return@withContext
        ctx.recordReadSeqs(contactId, recentIncoming.map { it.seqNum })

        if (!ctx.areReadReceiptsEnabled() || contactId == ChatRepository.SELF_CONTACT_ID) return@withContext

        val window = ctx.currentReadReceiptWindow(contactId) ?: return@withContext
        val updatedInQueue = ctx.pendingAckQueue.attachReadReceiptForContact(contactId, window.first, window.second)
        if (updatedInQueue > 0) {
            ctx.lastPublishedReadBitmapByContact[contactId] = window
            return@withContext
        }
        if (ctx.lastPublishedReadBitmapByContact[contactId] == window) return@withContext

        val anchorMsg = recentIncoming.firstOrNull { it.ackRatchetKey != null } ?: return@withContext
        val ratchetKey = anchorMsg.ackRatchetKey?.raw ?: return@withContext
        ctx.pendingAckQueue.enqueue(
            PendingAck(
                contactId = contactId,
                messageId = "${anchorMsg.seqNum}",
                ratchetKey = ratchetKey,
                seqNum = anchorMsg.seqNum,
                readBaseSeq = window.first,
                readSeqBitmap = window.second,
                dhtSeq = DhtClient.DEFAULT_MUTABLE_SEQ + 1L
            )
        )
        ctx.lastPublishedReadBitmapByContact[contactId] = window
    }

    /**
     * Cryptographically overwrites, deletes, and schedules DHT tombstones for all messages whose
     * ephemeral TTL has expired by `now`, returning the number of purged messages.
     */
    suspend fun purgeExpiredMessages(now: Long = System.currentTimeMillis()): Int = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext 0
        val purgedCount = ctx.messageDao.getExpiredMessages(now).count { purgeStoredExpiredMessage(it) }
        ctx.pollingCoordinator.purgeStaleKeyMaterial(now)
        purgedCount
    }

    /**
     * Immediately wipes local storage and schedules DHT slot/ACK tombstones for a single expired
     * message `msg`.
     */
    suspend fun purgeSingleExpiredMessage(msg: MessageEntity) {
        withContext(Dispatchers.IO) { purgeStoredExpiredMessage(msg) }
    }

    private suspend fun purgeStoredExpiredMessage(msg: MessageEntity): Boolean {
        val database = ctx.database
        val records = ctx.getContactMutex(msg.contactId).withLock {
            val saved = if (database == null) {
                expireMessageAndSaveWrites(msg.id, null)
            } else {
                database.withTransaction { expireMessageAndSaveWrites(msg.id, database) }
            } ?: return@withLock null

            ctx.outboundPoissonQueue.removeForMessageId(msg.id)
            val removedTask = PollingWorker.unregisterRepublishTask(msg.id)
            if (removedTask != null) {
                removedTask.zeroSensitiveMemory()
                ctx.onRepublishTaskUpdated?.invoke()
            }
            saved
        } ?: return false

        msg.zeroSensitiveMemory()
        if (database != null) {
            if (records.isNotEmpty()) ctx.outboxPublisher.pushDue()
        } else {
            publishExpiryWritesWithoutDatabase(records)
        }
        return true
    }

    private suspend fun expireMessageAndSaveWrites(
        messageId: Long,
        database: AppDatabase?
    ): List<DhtOutboxRecord>? {
        val message = ctx.messageDao.getMessageById(messageId) ?: return null
        val dao = database?.dhtOutboxDao()
        val minTotalShards = dao?.getMaxTotalShardsForMessage(messageId) ?: 1
        val records = createExpiryWrites(message, minTotalShards)
        dao?.deleteForMessage(messageId)
        if (records.isNotEmpty()) dao?.insertAll(records)

        val rowId = message.messageRowId
        ctx.messageDao.wipeMessageContent(
            messageId,
            EncryptedText(CryptoUtils.toHex(CryptoUtils.secureRandomBytes(32)), "messages", rowId, "textContent"),
            EncryptedBlob(CryptoUtils.secureRandomBytes(64), "messages", rowId, "imageBytes"),
            EncryptedBlob(CryptoUtils.secureRandomBytes(64), "messages", rowId, "voiceBytes")
        )
        ctx.messageDao.deleteMessageById(messageId)
        message.zeroSensitiveMemory()
        return records
    }

    private fun createExpiryWrites(message: MessageEntity, minTotalShards: Int = 1): List<DhtOutboxRecord> = buildList {
        val now = System.currentTimeMillis()
        val slotTarget = message.slotTarget
        val slotSeed = message.rawSlotEdSeed
        if (slotTarget != null && slotSeed != null) {
            addExpiryWrite(slotTarget, slotSeed.copyOf(), DhtClient.DEFAULT_MUTABLE_SEQ + 1L, now, minTotalShards)
        }

        val ackKey = message.rawAckRatchetKey
        if (ackKey != null) {
            val ackId = message.seqNum.toString()
            val ackTarget = message.ackTarget ?: CoverAckProtocol.computeAckTarget(ackKey, ackId)
            val ackSeed = CoverAckProtocol.deriveAckSeed(ackKey, ackId)
            // Read receipts already use the first increment of the ACK slot sequence.
            addExpiryWrite(ackTarget, ackSeed, DhtClient.DEFAULT_MUTABLE_SEQ + 2L, now, minTotalShards)
        }
    }

    private fun MutableList<DhtOutboxRecord>.addExpiryWrite(
        target: ByteArray,
        seed: ByteArray,
        seq: Long,
        now: Long,
        minTotalShards: Int = 1
    ) {
        val totalShards = maxOf(
            ctx.currentRecordCoding().totalShards,
            minTotalShards,
            ctx.wholeRecordShardCache.knownTotalShards(target) ?: 1
        ).coerceAtMost(WholeRecordCoding.MAX_SHARDS)
        val shards = try {
            WholeRecordCoding.tombstones(target, seed, seq, totalShards)
        } catch (_: IllegalArgumentException) {
            // An invalid signing key or mismatched target cannot prevent local expiry.
            emptyList()
        } finally {
            seed.fill(0)
        }
        try {
            for (shard in shards) {
                add(
                    DhtOutboxRecord.signed(
                        id = UUID.randomUUID().toString(),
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
                )
            }
        } finally {
            shards.forEach { it.close() }
        }
    }

    private suspend fun publishExpiryWritesWithoutDatabase(records: List<DhtOutboxRecord>) {
        for (record in records) {
            val frame = OutboundPoissonFrame(
                target = record.target,
                payload = record.value.raw,
                seq = record.seq,
                sk = ByteArray(0),
                packetClass = PacketClass.BACKGROUND_COVER,
                preSignedPublicKey = record.publicKey,
                preSignedSig = record.signature
            )
            if (ctx.isStrictPoissonShaping()) {
                ctx.outboundPoissonQueue.enqueue(frame)
                continue
            }
            try {
                ctx.dhtLeafNode.putScheduledFrame(frame)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {}
        }
    }
}
