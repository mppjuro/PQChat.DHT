package org.pqchat.dht.data.repository

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.HybridKemEngine
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.PendingRekeyOfferEntity
import org.pqchat.dht.data.db.SkippedKeyEntity
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.protocol.RekeyCoordinator
import org.pqchat.dht.protocol.SlidingWindowBitmap
import org.pqchat.dht.traffic.OutboundPoissonFrame
import org.pqchat.dht.traffic.PacketClass

/**
 * Handles contact persistence, identity setup, and 1-on-1 post-quantum ratchet rekeying
 * (`0x03` Rekey Offer / `0x04` Rekey Response) over the Kademlia DHT.
 */
internal class HandshakeRepository(
    private val ctx: ChatRepositoryContext
) {
    fun getAllContactsFlow(): Flow<List<ContactEntity>> =
        ctx.contactDao.getAllContactsFlow().catch { emit(emptyList()) }

    suspend fun addContact(contact: ContactEntity) = withContext(Dispatchers.IO) {
        ctx.contactDao.insertOrUpdate(contact)
    }

    suspend fun ensureSelfNotesContactExists() = withContext(Dispatchers.IO) {
        val existing = try {
            ctx.contactDao.getContactById(ChatRepository.SELF_CONTACT_ID)
        } catch (_: Throwable) {
            null
        }
        if (existing == null || existing.chainKeyOut.size != 64) {
            val symmetricSeed = CryptoUtils.secureRandomBytes(64)
            try {
                ctx.messageDao.deleteMessagesForContact(ChatRepository.SELF_CONTACT_ID)
            } catch (_: Throwable) {}
            ctx.contactDao.insertOrUpdate(
                ContactEntity(
                    id = ChatRepository.SELF_CONTACT_ID,
                    name = "\uD83D\uDD12 My Notes (Test DHT)",
                    chainKeyOut = symmetricSeed,
                    counterOut = 0,
                    chainKeyIn = symmetricSeed,
                    counterIn = 0,
                    rekeyEpoch = 0
                )
            )
        } else {
            ctx.messageDao.normalizeConfirmedSelfNotes(ChatRepository.SELF_CONTACT_ID)
        }
    }

    suspend fun getContact(contactId: String): ContactEntity? = withContext(Dispatchers.IO) {
        ctx.contactDao.getContactById(contactId)
    }

    suspend fun setContactVerified(contactId: String, isVerified: Boolean) = withContext(Dispatchers.IO) {
        ctx.contactDao.updateVerifiedStatus(contactId, isVerified)
    }

    suspend fun updateContactName(contactId: String, newName: String) = withContext(Dispatchers.IO) {
        ctx.contactDao.updateContactName(contactId, newName)
    }

    fun isRekeyPendingFlow(contactId: String): Flow<Boolean> {
        val dbFlow = ctx.pendingRekeyOfferDao?.isRekeyPendingFlow(contactId) ?: flowOf(false)
        return combine(dbFlow, ctx.rekeyInProgressContacts) { inDb, inMem ->
            inDb || inMem.contains(contactId)
        }
    }

    suspend fun initiateRekey(contactId: String): Boolean = withContext(Dispatchers.IO) {
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                return@withLock false
            }
            sendRekeyOfferInternal(contact)
        }
    }

    suspend fun sendRekeyOfferInternal(contact: ContactEntity): Boolean {
        ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value + contact.id
        val nextTarget = RatchetChain.getNextExpectedTarget(contact.chainKeyOut, contact.counterOut)
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
        val newEpoch = contact.rekeyEpoch + 1
        val (pendingOffer, offerFrame) = RekeyCoordinator.createRekeyOffer(
            epoch = newEpoch,
            seqNum = contact.counterOut and 0xFFFF,
            ackNum = contact.counterIn and 0xFFFF,
            msgKey = slot.msgKey,
            target = nextTarget,
            direction = contact.outboundDirection
        )

        ctx.pendingRekeyOfferDao?.insertOrUpdate(
            PendingRekeyOfferEntity(
                contactId = contact.id,
                epoch = newEpoch,
                skNew = pendingOffer.skNew,
                pkNew = pendingOffer.pkNew,
                offerSeqNum = contact.counterOut
            )
        )

        MessageDebugLogger.logOutgoingRekeyOffer(
            contactId = contact.id,
            epoch = newEpoch,
            slot = slot,
            seqNum = contact.counterOut,
            ackNum = contact.counterIn,
            mlKemPublicKeySize = pendingOffer.pkNew.size,
            frame = offerFrame
        )

        val isSelf = contact.id == ChatRepository.SELF_CONTACT_ID
        if (ctx.isStrictPoissonShaping()) {
            val offerFrameRecord = ChatRepositoryContext.PendingRekeyOfferFrame(
                target = nextTarget,
                frame = offerFrame,
                edSeed = slot.edPrivateKeySeed.copyOf()
            )
            ctx.pendingRekeyOfferFrames.put(contact.id, offerFrameRecord)?.edSeed?.fill(0)
            ctx.contactDao.updateOutgoingState(
                id = contact.id,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )
            ctx.outboundPoissonQueue.enqueue(
                OutboundPoissonFrame(
                    target = nextTarget,
                    payload = offerFrame,
                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                    salt = null,
                    sk = slot.edPrivateKeySeed.copyOf(),
                    skipLocalStore = true,
                    seqNum = contact.counterOut,
                    contactId = contact.id,
                    packetClass = PacketClass.URGENT_CONTROL,
                    onSent = { success ->
                        if (success) {
                            ctx.decoyTargetPool.registerPopulatedTarget(nextTarget)
                        } else {
                            ctx.pendingRekeyOfferDao?.deletePendingOffer(contact.id)
                            ctx.pendingRekeyOfferFrames.remove(contact.id)?.edSeed?.fill(0)
                            ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contact.id
                        }
                    }
                )
            )
            return true
        }

        var success = false
        val maxAttempts = if (ctx.isFastTestMode) 3 else 1
        withContext(NonCancellable) {
            for (attempt in 1..maxAttempts) {
                success = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                    ctx.dhtLeafNode.putMutable(
                        target = nextTarget,
                        v = offerFrame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        salt = null,
                        sk = slot.edPrivateKeySeed,
                        skipLocalStore = true
                    )
                } ?: false
                if (success) break
                if (attempt < maxAttempts) delay(400L)
            }

            if (success) {
                ctx.decoyTargetPool.registerPopulatedTarget(nextTarget)
                val offerFrameRecord = ChatRepositoryContext.PendingRekeyOfferFrame(
                    target = nextTarget,
                    frame = offerFrame,
                    edSeed = slot.edPrivateKeySeed.copyOf()
                )
                ctx.pendingRekeyOfferFrames.put(contact.id, offerFrameRecord)?.edSeed?.fill(0)
                ctx.contactDao.updateOutgoingState(
                    id = contact.id,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
            } else {
                ctx.pendingRekeyOfferDao?.deletePendingOffer(contact.id)
                ctx.pendingRekeyOfferFrames.remove(contact.id)?.edSeed?.fill(0)
                ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contact.id
            }
        }
        if (success && ctx.isFastTestMode && !isSelf) {
            val contactId = contact.id
            val edSeedCopy = slot.edPrivateKeySeed.copyOf()
            ctx.repositoryScope.launch {
                try {
                    for (delayMs in listOf(1500L, 4000L)) {
                        delay(delayMs)
                        if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) == null) break
                        ctx.dhtLeafNode.putMutable(
                            target = nextTarget,
                            v = offerFrame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            sk = edSeedCopy,
                            skipLocalStore = true
                        )
                    }
                } catch (_: Exception) {
                } finally {
                    edSeedCopy.fill(0)
                }
            }
        }
        return success
    }

    suspend fun handleIncomingRekeyOffer(
        contactId: String,
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        frameMsg: BinaryFrameCodec.FrameMessage,
        bitmap: SlidingWindowBitmap,
        isSelf: Boolean
    ): Boolean {
        val offerPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.RekeyOffer
        bitmap.markReceived(slot.counter)

        val currentContact = ctx.contactDao.getContactById(contactId) ?: contact
        val outSlot = RatchetChain.deriveSlot(currentContact.chainKeyOut, currentContact.counterOut)

        val (ssRekey, respFrame) = RekeyCoordinator.processOfferAndCreateResponse(
            offer = offerPayload,
            reverseSeqNum = currentContact.counterOut and 0xFFFF,
            reverseAckNum = frameMsg.seqNum and 0xFFFF,
            reverseMsgKey = outSlot.msgKey,
            reverseTarget = outSlot.target,
            direction = currentContact.outboundDirection
        )

        val putOk = try {
            val rekeyedChainIn = RatchetChain.injectRekeySecret(slot.nextChainKey, ssRekey)
            if (ctx.isStrictPoissonShaping()) {
                withContext(NonCancellable) {
                    ctx.contactDao.updateIncomingStateAndEpochWithBitmap(
                        id = contactId,
                        counterIn = slot.counter + 1,
                        chainKeyIn = rekeyedChainIn,
                        rekeyEpoch = offerPayload.rekeyEpoch,
                        bitmapBase = bitmap.windowBase,
                        bitmap = bitmap.toByteArray()
                    )
                    ctx.contactDao.updateResyncRootKeyIn(contactId, rekeyedChainIn)
                    ctx.preWarmNextIncomingTarget(rekeyedChainIn, slot.counter + 1)

                    MessageDebugLogger.logOutgoingRekeyResponse(
                        contactId = contactId,
                        epoch = offerPayload.rekeyEpoch,
                        slot = outSlot,
                        seqNum = currentContact.counterOut,
                        ackNum = frameMsg.seqNum,
                        frame = respFrame
                    )

                    ctx.contactDao.updateOutgoingState(contactId, currentContact.counterOut + 1, outSlot.nextChainKey)
                    ctx.outboundPoissonQueue.enqueue(
                        OutboundPoissonFrame(
                            target = outSlot.target,
                            payload = respFrame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            sk = outSlot.edPrivateKeySeed.copyOf(),
                            skipLocalStore = true,
                            seqNum = currentContact.counterOut,
                            contactId = contactId,
                            packetClass = PacketClass.URGENT_CONTROL,
                            onSent = { success ->
                                if (success) {
                                    ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                                }
                            }
                        )
                    )
                }
                true
            } else {
                var sent = false
                val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                withContext(NonCancellable) {
                    for (attempt in 1..maxAttempts) {
                        sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                            ctx.dhtLeafNode.putMutable(
                                target = outSlot.target,
                                v = respFrame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                sk = outSlot.edPrivateKeySeed,
                                skipLocalStore = true
                            )
                        } ?: false
                        if (sent) break
                        if (attempt < maxAttempts) delay(400L)
                    }

                    if (sent) {
                        ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                        ctx.contactDao.updateIncomingStateAndEpochWithBitmap(
                            id = contactId,
                            counterIn = slot.counter + 1,
                            chainKeyIn = rekeyedChainIn,
                            rekeyEpoch = offerPayload.rekeyEpoch,
                            bitmapBase = bitmap.windowBase,
                            bitmap = bitmap.toByteArray()
                        )
                        ctx.contactDao.updateResyncRootKeyIn(contactId, rekeyedChainIn)
                        ctx.preWarmNextIncomingTarget(rekeyedChainIn, slot.counter + 1)

                        MessageDebugLogger.logOutgoingRekeyResponse(
                            contactId = contactId,
                            epoch = offerPayload.rekeyEpoch,
                            slot = outSlot,
                            seqNum = currentContact.counterOut,
                            ackNum = frameMsg.seqNum,
                            frame = respFrame
                        )

                        ctx.contactDao.updateOutgoingState(contactId, currentContact.counterOut + 1, outSlot.nextChainKey)
                    }
                }
                if (sent && ctx.isFastTestMode && !isSelf) {
                    val edSeedCopy = outSlot.edPrivateKeySeed.copyOf()
                    ctx.repositoryScope.launch {
                        try {
                            for (delayMs in listOf(1500L, 4000L)) {
                                delay(delayMs)
                                ctx.dhtLeafNode.putMutable(
                                    target = outSlot.target,
                                    v = respFrame,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    salt = null,
                                    sk = edSeedCopy,
                                    skipLocalStore = true
                                )
                            }
                        } catch (_: Exception) {
                        } finally {
                            edSeedCopy.fill(0)
                        }
                    }
                }
                sent
            }
        } finally {
            ssRekey.fill(0)
        }
        return putOk
    }

    suspend fun handleIncomingRekeyResponse(
        contactId: String,
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        frameMsg: BinaryFrameCodec.FrameMessage,
        bitmap: SlidingWindowBitmap
    ): Boolean {
        val respPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.RekeyResponse
        bitmap.markReceived(slot.counter)

        withContext(NonCancellable) {
            val pendingOfferEntity = ctx.pendingRekeyOfferDao?.getPendingOffer(contactId)
            if (pendingOfferEntity != null && pendingOfferEntity.epoch == respPayload.rekeyEpoch) {
                val pendingOffer = RekeyCoordinator.PendingRekeyOffer(
                    epoch = pendingOfferEntity.epoch,
                    skNew = pendingOfferEntity.rawSkNew,
                    pkNew = pendingOfferEntity.pkNew
                )
                val ssRekey = RekeyCoordinator.processResponse(respPayload, pendingOffer)
                try {
                    pendingOfferEntity.destroy()
                    ctx.pendingRekeyOfferDao.deletePendingOffer(contactId)
                    ctx.pendingRekeyOfferFrames.remove(contactId)?.edSeed?.fill(0)
                    ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contactId

                    val latestContact = ctx.contactDao.getContactById(contactId) ?: contact
                    val rekeyedChainOut = RatchetChain.injectRekeySecret(latestContact.chainKeyOut, ssRekey)
                    ctx.contactDao.updateOutgoingStateAndEpoch(
                        contactId,
                        latestContact.counterOut,
                        rekeyedChainOut,
                        respPayload.rekeyEpoch
                    )
                    ctx.contactDao.updateResyncRootKeyOut(contactId, rekeyedChainOut)
                } finally {
                    ssRekey.fill(0)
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
        }
        return true
    }

    suspend fun resolvePendingRekeyBeforeControlSendInternal(contactId: String): Boolean {
        if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) == null) return true
        val attempts = if (ctx.isFastTestMode) 4 else 1
        repeat(attempts) { attempt ->
            try {
                ctx.directMessageRepo.pollContactIncomingInternal(contactId)
            } catch (_: Exception) {}
            if (ctx.pendingRekeyOfferDao.getPendingOffer(contactId) == null) {
                return true
            }
            if (attempt < attempts - 1) {
                ctx.pendingRekeyOfferFrames[contactId]?.let { offer ->
                    try {
                        ctx.dhtLeafNode.putMutable(
                            target = offer.target,
                            v = offer.frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            salt = null,
                            sk = offer.edSeed,
                            skipLocalStore = contactId == ChatRepository.SELF_CONTACT_ID
                        )
                    } catch (_: Exception) {}
                }
                delay(400L)
            }
        }
        return ctx.pendingRekeyOfferDao.getPendingOffer(contactId) == null
    }

    /**
     * Publishes a Type `0x0E` (`TYPE_RATCHET_RESYNC`) beacon to the deterministic Rendezvous
     * Fallback Target `Target_resync(epoch)` without advancing `counterOut` or `chainKeyOut`.
     * Optionally embeds a fresh 832-byte Hybrid KEM public key when [includeRekeyOffer] is true.
     */
    suspend fun publishRatchetResyncBeacon(
        contactId: String,
        includeRekeyOffer: Boolean = false
    ): Boolean = withContext(Dispatchers.IO) {
        if (contactId == ChatRepository.SELF_CONTACT_ID) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            val resyncSlot = RatchetChain.deriveResyncSlot(contact.effectiveResyncRootKeyOut, contact.rekeyEpoch)
            var plaintext: ByteArray? = null
            try {
                var hybridPk: ByteArray? = null
                if (includeRekeyOffer) {
                    val newEpoch = contact.rekeyEpoch + 1L
                    val existingOffer = ctx.pendingRekeyOfferDao?.getPendingOffer(contactId)
                    if (existingOffer != null && existingOffer.epoch == newEpoch) {
                        hybridPk = existingOffer.pkNew.copyOf()
                    } else {
                        val hybridPair = HybridKemEngine.generateKeyPair()
                        val skNew = ByteArray(1632 + 32)
                        System.arraycopy(hybridPair.mlKemPrivateKey, 0, skNew, 0, 1632)
                        System.arraycopy(hybridPair.x25519PrivateKey, 0, skNew, 1632, 32)
                        val pkNew = hybridPair.combinedPublicKey.copyOf()
                        hybridPair.wipe()
                        try {
                            ctx.pendingRekeyOfferDao?.insertOrUpdate(
                                PendingRekeyOfferEntity(
                                    contactId = contactId,
                                    epoch = newEpoch,
                                    skNew = skNew,
                                    pkNew = pkNew,
                                    offerSeqNum = contact.counterOut
                                )
                            )
                        } finally {
                            skNew.fill(0)
                        }
                        ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value + contactId
                        hybridPk = pkNew
                    }
                }

                val now = System.currentTimeMillis()
                plaintext = BinaryFrameCodec.encodeRatchetResync(
                    seqNum = contact.counterOut and 0xFFFF,
                    ackNum = contact.counterIn and 0xFFFF,
                    timestampUTC = now,
                    resyncEpoch = contact.rekeyEpoch,
                    senderCounterOut = contact.counterOut,
                    resyncTimestampUtc = now,
                    hybridPublicKey = hybridPk,
                    obfuscateTimestamp = true
                )
                val frame = BinaryFrameCodec.packAeadFrame(
                    key = resyncSlot.msgKey,
                    plaintext = plaintext,
                    target = resyncSlot.target,
                    direction = contact.outboundDirection
                )
                val targetHex = CryptoUtils.toHex(resyncSlot.target)
                val baseSeq = DhtClient.DEFAULT_MUTABLE_SEQ + contact.counterOut.toLong()
                val dhtSeq = maxOf(baseSeq, (ctx.targetLastSeenSeq[targetHex] ?: 0L) + 1L)

                if (ctx.isStrictPoissonShaping()) {
                    ctx.outboundPoissonQueue.enqueue(
                        OutboundPoissonFrame(
                            target = resyncSlot.target,
                            payload = frame,
                            seq = dhtSeq,
                            salt = null,
                            sk = resyncSlot.edPrivateKeySeed.copyOf(),
                            skipLocalStore = true,
                            seqNum = contact.counterOut,
                            contactId = contactId,
                            packetClass = PacketClass.URGENT_CONTROL,
                            onSent = { ok ->
                                if (ok) {
                                    ctx.targetLastSeenSeq[targetHex] = dhtSeq
                                    ctx.decoyTargetPool.registerPopulatedTarget(resyncSlot.target)
                                }
                            }
                        )
                    )
                    return@withLock true
                }

                var sent = false
                val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                withContext(NonCancellable) {
                    for (attempt in 1..maxAttempts) {
                        sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                            ctx.dhtLeafNode.putMutable(
                                target = resyncSlot.target,
                                v = frame,
                                seq = dhtSeq,
                                salt = null,
                                sk = resyncSlot.edPrivateKeySeed,
                                skipLocalStore = true
                            )
                        } ?: false
                        if (sent) break
                        if (attempt < maxAttempts) delay(400L)
                    }
                    if (sent) {
                        ctx.targetLastSeenSeq[targetHex] = dhtSeq
                        ctx.decoyTargetPool.registerPopulatedTarget(resyncSlot.target)
                    }
                }
                sent
            } finally {
                plaintext?.fill(0)
                resyncSlot.msgKey.fill(0)
                resyncSlot.edPrivateKeySeed.fill(0)
            }
        }
    }

    /**
     * Explicitly polls the Rendezvous Fallback Target `Target_resync(epoch)` for [contactId] under
     * the per-contact mutex.
     */
    suspend fun pollRatchetResyncFallback(contactId: String): Boolean = withContext(Dispatchers.IO) {
        if (contactId == ChatRepository.SELF_CONTACT_ID) return@withContext false
        ctx.getContactMutex(contactId).withLock {
            pollRatchetResyncFallbackInternal(contactId)
        }
    }

    /**
     * Checks `Target_resync(epoch)` for an incoming `0x0E` beacon. Must be invoked while holding
     * `ctx.getContactMutex(contactId)`.
     */
    internal suspend fun pollRatchetResyncFallbackInternal(contactId: String): Boolean {
        if (contactId == ChatRepository.SELF_CONTACT_ID) return false
        val contact = ctx.contactDao.getContactById(contactId) ?: return false
        val resyncSlot = RatchetChain.deriveResyncSlot(contact.effectiveResyncRootKeyIn, contact.rekeyEpoch)
        try {
            val item = ctx.dhtLeafNode.getMutable(resyncSlot.target, skipLocalStore = false) ?: return false
            val frameMsg = try {
                BinaryFrameCodec.unpackAeadFrame(
                    key = resyncSlot.msgKey,
                    frame = item.v,
                    target = resyncSlot.target,
                    direction = contact.inboundDirection
                )
            } catch (_: Exception) {
                ctx.pollingCoordinator.harvestUndecryptableItem(resyncSlot.target, item)
                return false
            }

            if (frameMsg.msgType != BinaryFrameCodec.TYPE_RATCHET_RESYNC) {
                ctx.pollingCoordinator.harvestUndecryptableItem(resyncSlot.target, item)
                return false
            }

            val resyncPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.RatchetResync
            if (resyncPayload.resyncEpoch != contact.rekeyEpoch) {
                return false
            }

            val targetCounter = resyncPayload.senderCounterOut
            val delta = targetCounter - contact.counterIn
            if (delta < 0 || (delta == 0 && resyncPayload.hybridPublicKey == null)) {
                return false
            }

            if (delta > RatchetChain.MAX_RESYNC_FAST_FORWARD_STEPS) {
                ctx.logW(
                    "HandshakeRepository",
                    "Rejected Type 0x0E ratchet resync for $contactId: delta=$delta exceeds max ${RatchetChain.MAX_RESYNC_FAST_FORWARD_STEPS}"
                )
                ctx.researchTelemetry?.recordAdversarialEvent(
                    anomalyType = "RESYNC_FAST_FORWARD_EXCEEDED",
                    target = resyncSlot.target,
                    details = "Rejected resync delta=$delta exceeding ${RatchetChain.MAX_RESYNC_FAST_FORWARD_STEPS}",
                    mitigated = true
                )
                return false
            }

            val bitmap = SlidingWindowBitmap(contact.receivedBitmapBase, 1024, contact.receivedBitmap)
            val fastForwardedChainIn: ByteArray = if (delta > 0) {
                val skippedDao = ctx.skippedKeyDao
                if (skippedDao == null) {
                    RatchetChain.fastForwardChain(contact.rawChainKeyIn, contact.counterIn, targetCounter)
                } else {
                    val startSave = maxOf(
                        contact.counterIn,
                        targetCounter - ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT
                    )
                    var ck = if (startSave > contact.counterIn) {
                        RatchetChain.fastForwardChain(contact.rawChainKeyIn, contact.counterIn, startSave)
                    } else {
                        contact.rawChainKeyIn.copyOf()
                    }
                    for (c in startSave until targetCounter) {
                        val stepSlot = RatchetChain.deriveSlot(ck, c)
                        if (!bitmap.isReceived(c)) {
                            val existingCount = skippedDao.countSkippedKeys(contactId)
                            if (existingCount >= ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT) {
                                skippedDao.deleteOldestSkippedKeys(
                                    contactId,
                                    existingCount - ChatRepository.MAX_SKIPPED_KEYS_PER_CONTACT + 1
                                )
                            }
                            skippedDao.insertOrUpdate(
                                SkippedKeyEntity(
                                    contactId = contactId,
                                    slotIndex = c,
                                    msgKey = stepSlot.msgKey,
                                    target = stepSlot.target,
                                    edPrivateKeySeed = stepSlot.edPrivateKeySeed
                                )
                            )
                        }
                        ck.fill(0)
                        ck = stepSlot.nextChainKey
                        stepSlot.msgKey.fill(0)
                        stepSlot.edPrivateKeySeed.fill(0)
                    }
                    ck
                }
            } else {
                contact.rawChainKeyIn.copyOf()
            }

            return try {
                val hybridPk = resyncPayload.hybridPublicKey
                if (hybridPk == null) {
                    withContext(NonCancellable) {
                        ctx.contactDao.updateIncomingStateWithBitmap(
                            id = contactId,
                            counterIn = targetCounter,
                            chainKeyIn = fastForwardedChainIn,
                            bitmapBase = bitmap.windowBase,
                            bitmap = bitmap.toByteArray()
                        )
                        ctx.preWarmNextIncomingTarget(fastForwardedChainIn, targetCounter)
                    }
                    true
                } else {
                    val latestContact = ctx.contactDao.getContactById(contactId) ?: contact
                    val newEpoch = resyncPayload.resyncEpoch + 1L
                    val syntheticOffer = BinaryFrameCodec.DecodedPayload.RekeyOffer(
                        rekeyEpoch = newEpoch,
                        hybridPublicKey = hybridPk
                    )
                    val outSlot = RatchetChain.deriveSlot(latestContact.chainKeyOut, latestContact.counterOut)
                    val (ssRekey, respFrame) = RekeyCoordinator.processOfferAndCreateResponse(
                        offer = syntheticOffer,
                        reverseSeqNum = latestContact.counterOut and 0xFFFF,
                        reverseAckNum = targetCounter and 0xFFFF,
                        reverseMsgKey = outSlot.msgKey,
                        reverseTarget = outSlot.target,
                        direction = latestContact.outboundDirection
                    )
                    try {
                        val rekeyedChainIn = RatchetChain.injectRekeySecret(fastForwardedChainIn, ssRekey)
                        if (ctx.isStrictPoissonShaping()) {
                            withContext(NonCancellable) {
                                ctx.contactDao.updateIncomingStateAndEpochWithBitmap(
                                    id = contactId,
                                    counterIn = targetCounter,
                                    chainKeyIn = rekeyedChainIn,
                                    rekeyEpoch = newEpoch,
                                    bitmapBase = bitmap.windowBase,
                                    bitmap = bitmap.toByteArray()
                                )
                                ctx.contactDao.updateResyncRootKeyIn(contactId, rekeyedChainIn)
                                ctx.preWarmNextIncomingTarget(rekeyedChainIn, targetCounter)
                                ctx.contactDao.updateOutgoingState(
                                    id = contactId,
                                    counterOut = latestContact.counterOut + 1,
                                    chainKeyOut = outSlot.nextChainKey
                                )
                                ctx.outboundPoissonQueue.enqueue(
                                    OutboundPoissonFrame(
                                        target = outSlot.target,
                                        payload = respFrame,
                                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                        salt = null,
                                        sk = outSlot.edPrivateKeySeed.copyOf(),
                                        skipLocalStore = true,
                                        seqNum = latestContact.counterOut,
                                        contactId = contactId,
                                        packetClass = PacketClass.URGENT_CONTROL,
                                        onSent = { ok ->
                                            if (ok) {
                                                ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                                            }
                                        }
                                    )
                                )
                            }
                            rekeyedChainIn.fill(0)
                            true
                        } else {
                            var sent = false
                            val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                            withContext(NonCancellable) {
                                for (attempt in 1..maxAttempts) {
                                    sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                                        ctx.dhtLeafNode.putMutable(
                                            target = outSlot.target,
                                            v = respFrame,
                                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                            salt = null,
                                            sk = outSlot.edPrivateKeySeed,
                                            skipLocalStore = true
                                        )
                                    } ?: false
                                    if (sent) break
                                    if (attempt < maxAttempts) delay(400L)
                                }
                                if (sent) {
                                    ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                                    ctx.contactDao.updateIncomingStateAndEpochWithBitmap(
                                        id = contactId,
                                        counterIn = targetCounter,
                                        chainKeyIn = rekeyedChainIn,
                                        rekeyEpoch = newEpoch,
                                        bitmapBase = bitmap.windowBase,
                                        bitmap = bitmap.toByteArray()
                                    )
                                    ctx.contactDao.updateResyncRootKeyIn(contactId, rekeyedChainIn)
                                    ctx.preWarmNextIncomingTarget(rekeyedChainIn, targetCounter)
                                    ctx.contactDao.updateOutgoingState(
                                        id = contactId,
                                        counterOut = latestContact.counterOut + 1,
                                        chainKeyOut = outSlot.nextChainKey
                                    )
                                } else if (delta > 0) {
                                    ctx.contactDao.updateIncomingStateWithBitmap(
                                        id = contactId,
                                        counterIn = targetCounter,
                                        chainKeyIn = fastForwardedChainIn,
                                        bitmapBase = bitmap.windowBase,
                                        bitmap = bitmap.toByteArray()
                                    )
                                    ctx.preWarmNextIncomingTarget(fastForwardedChainIn, targetCounter)
                                }
                            }
                            rekeyedChainIn.fill(0)
                            sent || (delta > 0)
                        }
                    } finally {
                        ssRekey.fill(0)
                        outSlot.msgKey.fill(0)
                        outSlot.edPrivateKeySeed.fill(0)
                        outSlot.nextChainKey.fill(0)
                    }
                }
            } finally {
                fastForwardedChainIn.fill(0)
            }
        } finally {
            resyncSlot.msgKey.fill(0)
            resyncSlot.edPrivateKeySeed.fill(0)
        }
    }
}
