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
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.PendingRekeyOfferEntity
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
}
