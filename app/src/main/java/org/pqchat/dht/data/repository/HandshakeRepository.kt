package org.pqchat.dht.data.repository

import androidx.room.withTransaction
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
import org.pqchat.dht.network.transport.TransportPacketType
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
    /** Returns a cold `Flow` emitting the list of all persisted contacts, falling back to an empty list on error. */
    fun getAllContactsFlow(): Flow<List<ContactEntity>> =
        ctx.contactDao.getAllContactsFlow().catch { emit(emptyList()) }

    /** Inserts or updates `contact` in the local contact database. */
    suspend fun addContact(contact: ContactEntity) = withContext(Dispatchers.IO) {
        ctx.contactDao.insertOrUpdate(contact)
    }

    /**
     * Ensures the local loopback "My Notes" self-contact exists with a valid 64-byte symmetric
     * ratchet seed, or normalizes existing self-note message statuses if already initialized.
     */
    suspend fun ensureSelfNotesContactExists() = withContext(Dispatchers.IO) {
        if (org.pqchat.dht.crypto.KeystoreCrypto.isMasterKeyWiped()) return@withContext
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

    /** Retrieves the contact entity for `contactId`, or `null` if not found. */
    suspend fun getContact(contactId: String): ContactEntity? = withContext(Dispatchers.IO) {
        ctx.contactDao.getContactById(contactId)
    }

    /** Updates the SAS verification status of `contactId` to `isVerified`. */
    suspend fun setContactVerified(contactId: String, isVerified: Boolean) = withContext(Dispatchers.IO) {
        ctx.contactDao.updateVerifiedStatus(contactId, isVerified)
    }

    /** Updates the display name of `contactId` to `newName`. */
    suspend fun updateContactName(contactId: String, newName: String) = withContext(Dispatchers.IO) {
        ctx.contactDao.updateContactName(contactId, newName)
    }

    /** Emits `true` while a post-quantum ratchet rekey offer is pending for `contactId`. */
    fun isRekeyPendingFlow(contactId: String): Flow<Boolean> {
        val dbFlow = ctx.pendingRekeyOfferDao?.isRekeyPendingFlow(contactId) ?: flowOf(false)
        return combine(dbFlow, ctx.rekeyInProgressContacts) { inDb, inMem ->
            inDb || inMem.contains(contactId)
        }
    }

    /**
     * Acquires the per-contact lock for `contactId` and initiates a Type `0x03` hybrid KEM rekey
     * offer if no offer is already pending.
     */
    suspend fun initiateRekey(contactId: String): Boolean = withContext(Dispatchers.IO) {
        ctx.getContactMutex(contactId).withLock {
            val contact = ctx.contactDao.getContactById(contactId) ?: return@withLock false
            if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) != null) {
                return@withLock false
            }
            sendRekeyOfferInternal(contact)
        }
    }

    /**
     * Generates and publishes a Type `0x03` (`TYPE_REKEY_OFFER`) frame for `contact`, persisting
     * the pending ML-KEM-512 + X25519 keypair and advancing the outgoing ratchet counter.
     * Caller must hold `ctx.getContactMutex(contact.id)`.
     */
    suspend fun sendRekeyOfferInternal(contact: ContactEntity): Boolean {
        ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value + contact.id
        val nextTarget = RatchetChain.getNextExpectedTarget(contact.chainKeyOut, contact.counterOut)
        val slot = RatchetChain.deriveSlot(contact.chainKeyOut, contact.counterOut)
        val newEpoch = contact.rekeyEpoch + 1
        val (pendingOffer, offerFrame) = RekeyCoordinator.createRekeyOffer(
            epoch = newEpoch,
            seqNum = contact.counterOut and 0xFFFF,
            ackNum = contact.receivedBitmapBase and 0xFFFF,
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
            ackNum = contact.receivedBitmapBase,
            mlKemPublicKeySize = pendingOffer.pkNew.size,
            frame = offerFrame
        )

        val initialCoding = ctx.currentRecordCoding()
        val isSelf = contact.id == ChatRepository.SELF_CONTACT_ID
        if (ctx.isStrictPoissonShaping()) {
            val offerFrameRecord = ChatRepositoryContext.PendingRekeyOfferFrame(
                target = nextTarget,
                frame = offerFrame,
                edSeed = slot.edPrivateKeySeed.copyOf(),
                coding = initialCoding
            )
            ctx.pendingRekeyOfferFrames.put(contact.id, offerFrameRecord)?.zeroSensitiveMemory()
            ctx.contactDao.updateOutgoingState(
                id = contact.id,
                counterOut = contact.counterOut + 1,
                chainKeyOut = slot.nextChainKey
            )
            ctx.enqueueCodedFrame(
                target = nextTarget,
                frame = offerFrame,
                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                seed = slot.edPrivateKeySeed,
                skipLocalStore = true,
                seqNum = contact.counterOut,
                contactId = contact.id,
                packetClass = PacketClass.URGENT_CONTROL,
                coding = initialCoding,
                transportPacketType = TransportPacketType.HANDSHAKE,
                onSent = { success ->
                    if (success) {
                        ctx.decoyTargetPool.registerPopulatedTarget(nextTarget)
                    } else {
                        ctx.pendingRekeyOfferDao?.deletePendingOffer(contact.id)
                        ctx.pendingRekeyOfferFrames.remove(contact.id)?.zeroSensitiveMemory()
                        ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contact.id
                    }
                }
            )
            return true
        }

        var success = false
        val maxAttempts = if (ctx.isFastTestMode) 3 else 1
        withContext(NonCancellable) {
            for (attempt in 1..maxAttempts) {
                success = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                    ctx.putCodedRecord(
                        target = nextTarget,
                        frame = offerFrame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = slot.edPrivateKeySeed,
                        skipLocalStore = true,
                        coding = initialCoding,
                        packetType = TransportPacketType.HANDSHAKE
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
                    edSeed = slot.edPrivateKeySeed.copyOf(),
                    coding = initialCoding
                )
                ctx.pendingRekeyOfferFrames.put(contact.id, offerFrameRecord)?.zeroSensitiveMemory()
                ctx.contactDao.updateOutgoingState(
                    id = contact.id,
                    counterOut = contact.counterOut + 1,
                    chainKeyOut = slot.nextChainKey
                )
            } else {
                ctx.pendingRekeyOfferDao?.deletePendingOffer(contact.id)
                ctx.pendingRekeyOfferFrames.remove(contact.id)?.zeroSensitiveMemory()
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
                        if (ctx.isStrictPoissonShaping()) break
                        if (ctx.pendingRekeyOfferDao?.getPendingOffer(contactId) == null) break
                        ctx.putCodedRecord(
                            target = nextTarget,
                            frame = offerFrame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            seed = edSeedCopy,
                            skipLocalStore = true,
                            coding = initialCoding,
                            packetType = TransportPacketType.HANDSHAKE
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

    /**
     * Processes an incoming Type `0x03` (`TYPE_REKEY_OFFER`) frame, encapsulates the hybrid shared
     * secret, transmits a Type `0x04` response, and updates the incoming ratchet chain and epoch.
     */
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
            reverseAckNum = bitmap.windowBase and 0xFFFF,
            reverseMsgKey = outSlot.msgKey,
            reverseTarget = outSlot.target,
            direction = currentContact.outboundDirection
        )

        val initialCoding = ctx.currentRecordCoding()
        var chainToWipe: ByteArray? = null
        val putOk = try {
            val rekeyedChainIn = RatchetChain.injectRekeySecret(slot.nextChainKey, ssRekey).also { chainToWipe = it }
            if (ctx.isStrictPoissonShaping()) {
                withContext(NonCancellable) {
                    persistIncomingRekey(currentContact, slot.counter + 1, rekeyedChainIn, offerPayload.rekeyEpoch, bitmap, outSlot, ssRekey)
                    ctx.preWarmNextIncomingTarget(rekeyedChainIn, slot.counter + 1)

                    MessageDebugLogger.logOutgoingRekeyResponse(
                        contactId = contactId,
                        epoch = offerPayload.rekeyEpoch,
                        slot = outSlot,
                        seqNum = currentContact.counterOut,
                        ackNum = bitmap.windowBase,
                        frame = respFrame
                    )

                    ctx.enqueueCodedFrame(
                        target = outSlot.target,
                        frame = respFrame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        seed = outSlot.edPrivateKeySeed,
                        skipLocalStore = true,
                        seqNum = currentContact.counterOut,
                        contactId = contactId,
                        packetClass = PacketClass.URGENT_CONTROL,
                        coding = initialCoding,
                        transportPacketType = TransportPacketType.HANDSHAKE,
                        onSent = { success ->
                            if (success) {
                                ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                            }
                        }
                    )
                }
                true
            } else {
                var sent = false
                val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                withContext(NonCancellable) {
                    for (attempt in 1..maxAttempts) {
                        sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                            ctx.putCodedRecord(
                                target = outSlot.target,
                                frame = respFrame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                seed = outSlot.edPrivateKeySeed,
                                skipLocalStore = true,
                                coding = initialCoding,
                                packetType = TransportPacketType.HANDSHAKE
                            )
                        } ?: false
                        if (sent) break
                        if (attempt < maxAttempts) delay(400L)
                    }

                    if (sent) {
                        ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                        persistIncomingRekey(currentContact, slot.counter + 1, rekeyedChainIn, offerPayload.rekeyEpoch, bitmap, outSlot, ssRekey)
                        ctx.preWarmNextIncomingTarget(rekeyedChainIn, slot.counter + 1)

                        MessageDebugLogger.logOutgoingRekeyResponse(
                            contactId = contactId,
                            epoch = offerPayload.rekeyEpoch,
                            slot = outSlot,
                            seqNum = currentContact.counterOut,
                            ackNum = bitmap.windowBase,
                            frame = respFrame
                        )

                    }
                }
                if (sent && ctx.isFastTestMode && !isSelf) {
                    val edSeedCopy = outSlot.edPrivateKeySeed.copyOf()
                    ctx.repositoryScope.launch {
                        try {
                            for (delayMs in listOf(1500L, 4000L)) {
                                delay(delayMs)
                                if (ctx.isStrictPoissonShaping()) break
                                ctx.putCodedRecord(
                                    target = outSlot.target,
                                    frame = respFrame,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = edSeedCopy,
                                    skipLocalStore = true,
                                    coding = initialCoding,
                                    packetType = TransportPacketType.HANDSHAKE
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
            chainToWipe?.fill(0)
            outSlot.msgKey.fill(0)
            outSlot.edPrivateKeySeed.fill(0)
            outSlot.nextChainKey.fill(0)
        }
        return putOk
    }

    /**
     * Processes an incoming Type `0x04` (`TYPE_REKEY_RESPONSE`) frame, decapsulates the hybrid
     * shared secret against the pending offer, and advances the outgoing ratchet epoch and resync root.
     */
    suspend fun handleIncomingRekeyResponse(
        contactId: String,
        contact: ContactEntity,
        slot: RatchetChain.SlotParameters,
        frameMsg: BinaryFrameCodec.FrameMessage,
        bitmap: SlidingWindowBitmap
    ): Boolean {
        val respPayload = frameMsg.payload as BinaryFrameCodec.DecodedPayload.RekeyResponse
        bitmap.markReceived(slot.counter)

        val confirmed = withContext(NonCancellable) {
            val pendingOfferEntity = ctx.pendingRekeyOfferDao?.getPendingOffer(contactId)
            if (pendingOfferEntity != null && pendingOfferEntity.epoch == respPayload.rekeyEpoch) {
                val pendingOffer = RekeyCoordinator.PendingRekeyOffer(
                    epoch = pendingOfferEntity.epoch,
                    skNew = pendingOfferEntity.rawSkNew,
                    pkNew = pendingOfferEntity.pkNew
                )
                val ssRekey = try {
                    RekeyCoordinator.processResponse(respPayload, pendingOffer)
                } catch (_: SecurityException) {
                    pendingOffer.destroy()
                    return@withContext false
                }
                try {
                    pendingOfferEntity.destroy()
                    val latestContact = ctx.contactDao.getContactById(contactId) ?: contact
                    val rekeyedChainOut = RatchetChain.injectRekeySecret(latestContact.chainKeyOut, ssRekey)
                    val root = RatchetChain.deriveRekeyResyncRoot(ssRekey, latestContact.outboundDirection, respPayload.rekeyEpoch)
                    try {
                        updateContactState {
                            ctx.contactDao.updateOutgoingStateAndEpoch(
                                contactId, latestContact.counterOut, persistedBytes(rekeyedChainOut), respPayload.rekeyEpoch
                            )
                            ctx.contactDao.updateResyncRootKeyOut(contactId, persistedBytes(root))
                            ctx.pendingRekeyOfferDao.deletePendingOffer(contactId)
                        }
                    } finally {
                        rekeyedChainOut.fill(0)
                        root.fill(0)
                    }
                    ctx.pendingRekeyOfferFrames.remove(contactId)?.zeroSensitiveMemory()
                    ctx.rekeyInProgressContactsFlow.value = ctx.rekeyInProgressContactsFlow.value - contactId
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
            true
        }
        if (!confirmed) return false
        ctx.preWarmNextIncomingTarget(slot.nextChainKey, slot.counter + 1)
        return true
    }

    /**
     * Polls `contactId` and retries any cached pending rekey offer so an in-flight rekey can
     * complete before sending a group control frame; returns `true` when no rekey offer remains.
     */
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
                        if (ctx.isStrictPoissonShaping()) {
                            if (ctx.queuedRekeyOfferContacts.add(contactId)) {
                                ctx.enqueueCodedFrame(
                                    target = offer.target,
                                    frame = offer.frame,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = offer.edSeed,
                                    skipLocalStore = contactId == ChatRepository.SELF_CONTACT_ID,
                                    contactId = contactId,
                                    packetClass = PacketClass.URGENT_CONTROL,
                                    coding = offer.coding,
                                    transportPacketType = TransportPacketType.HANDSHAKE,
                                    beforeSend = { ctx.pendingRekeyOfferDao.getPendingOffer(contactId) != null },
                                    onSent = { ctx.queuedRekeyOfferContacts.remove(contactId) }
                                )
                            }
                        } else {
                            ctx.putCodedRecord(
                                target = offer.target,
                                frame = offer.frame,
                                seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                seed = offer.edSeed,
                                skipLocalStore = contactId == ChatRepository.SELF_CONTACT_ID,
                                coding = offer.coding,
                                packetType = TransportPacketType.HANDSHAKE
                            )
                        }
                    } catch (_: Exception) {
                        ctx.queuedRekeyOfferContacts.remove(contactId)
                    }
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
            val root = contact.rawResyncRootKeyOut ?: return@withLock false
            val resyncSlot = try {
                RatchetChain.deriveResyncSlot(root, contact.outboundDirection, contact.rekeyEpoch)
            } finally {
                if (ctx.database != null) root.fill(0)
            }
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
                    ackNum = contact.receivedBitmapBase and 0xFFFF,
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
                    ctx.enqueueCodedFrame(
                        target = resyncSlot.target,
                        frame = frame,
                        seq = dhtSeq,
                        seed = resyncSlot.edPrivateKeySeed,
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
                    return@withLock true
                }

                var sent = false
                val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                withContext(NonCancellable) {
                    for (attempt in 1..maxAttempts) {
                        sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                            ctx.putCodedRecord(
                                target = resyncSlot.target,
                                frame = frame,
                                seq = dhtSeq,
                                seed = resyncSlot.edPrivateKeySeed,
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
        val root = contact.rawResyncRootKeyIn ?: return false
        val resyncSlot = try {
            RatchetChain.deriveResyncSlot(root, contact.inboundDirection, contact.rekeyEpoch)
        } finally {
            if (ctx.database != null) root.fill(0)
        }
        try {
            val item = ctx.getCodedRecord(
                resyncSlot.target,
                resyncSlot.edPrivateKeySeed,
                skipLocalStore = false,
                discoveryEnabled = ctx.isRecordCodingEnabled()
            ) ?: return false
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
                        reverseAckNum = bitmap.windowBase and 0xFFFF,
                        reverseMsgKey = outSlot.msgKey,
                        reverseTarget = outSlot.target,
                        direction = latestContact.outboundDirection
                    )
                    try {
                        val rekeyedChainIn = RatchetChain.injectRekeySecret(fastForwardedChainIn, ssRekey)
                        if (ctx.isStrictPoissonShaping()) {
                            withContext(NonCancellable) {
                                persistIncomingRekey(latestContact, targetCounter, rekeyedChainIn, newEpoch, bitmap, outSlot, ssRekey)
                                ctx.preWarmNextIncomingTarget(rekeyedChainIn, targetCounter)
                                ctx.enqueueCodedFrame(
                                    target = outSlot.target,
                                    frame = respFrame,
                                    seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                    seed = outSlot.edPrivateKeySeed,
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
                            }
                            rekeyedChainIn.fill(0)
                            true
                        } else {
                            var sent = false
                            val maxAttempts = if (ctx.isFastTestMode) 3 else 1
                            withContext(NonCancellable) {
                                for (attempt in 1..maxAttempts) {
                                    sent = withTimeoutOrNull(if (ctx.isFastTestMode) 15_000L else 25_000L) {
                                        ctx.putCodedRecord(
                                            target = outSlot.target,
                                            frame = respFrame,
                                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                                            seed = outSlot.edPrivateKeySeed,
                                            skipLocalStore = true
                                        )
                                    } ?: false
                                    if (sent) break
                                    if (attempt < maxAttempts) delay(400L)
                                }
                                if (sent) {
                                    ctx.decoyTargetPool.registerPopulatedTarget(outSlot.target)
                                    persistIncomingRekey(latestContact, targetCounter, rekeyedChainIn, newEpoch, bitmap, outSlot, ssRekey)
                                    ctx.preWarmNextIncomingTarget(rekeyedChainIn, targetCounter)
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

    private suspend fun persistIncomingRekey(
        contact: ContactEntity,
        counterIn: Int,
        chainKeyIn: ByteArray,
        epoch: Long,
        bitmap: SlidingWindowBitmap,
        responseSlot: RatchetChain.SlotParameters,
        sharedSecret: ByteArray
    ) {
        val root = RatchetChain.deriveRekeyResyncRoot(sharedSecret, contact.inboundDirection, epoch)
        try {
            updateContactState {
                ctx.contactDao.updateIncomingStateAndEpochWithBitmap(
                    contact.id, counterIn, persistedBytes(chainKeyIn), epoch, bitmap.windowBase, bitmap.toByteArray()
                )
                ctx.contactDao.updateResyncRootKeyIn(contact.id, persistedBytes(root))
                ctx.contactDao.updateOutgoingState(contact.id, contact.counterOut + 1, persistedBytes(responseSlot.nextChainKey))
            }
        } finally {
            root.fill(0)
        }
    }

    private suspend fun updateContactState(write: suspend () -> Unit) {
        val database = ctx.database
        if (database == null) write() else database.withTransaction(write)
    }

    // In-memory DAOs retain object references, unlike Room's serialized database rows.
    private fun persistedBytes(bytes: ByteArray): ByteArray = if (ctx.database == null) bytes.copyOf() else bytes
}
