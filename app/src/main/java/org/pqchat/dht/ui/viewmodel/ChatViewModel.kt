package org.pqchat.dht.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.crypto.SqiSignBenchmarkResult
import org.pqchat.dht.crypto.SqiSignEngine
import org.pqchat.dht.protocol.KeyRevocationManager
import org.pqchat.dht.data.db.AppDatabase
import org.pqchat.dht.data.db.ContactEntity
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.RestoredPeer
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.dht.leaf.DhtClient
import org.pqchat.dht.dht.leaf.DhtLeafNode
import org.pqchat.dht.protocol.ChunkingEngine
import org.pqchat.dht.protocol.AttachmentCodingPlan
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.protocol.HandshakeManager
import org.pqchat.dht.protocol.WholeRecordCoding
import org.pqchat.dht.traffic.AdaptivePollingManager
import org.pqchat.dht.traffic.PoissonTrafficGenerator
import java.util.UUID

/**
 * Primary [AndroidViewModel] coordinating all UI state, DHT/Tor networking, cryptographic
 * handshakes, 1-on-1 and group messaging, media/voice pipelines, backups, duress wipe,
 * safety canary, and research telemetry across Jetpack Compose screens.
 */
class ChatViewModel @JvmOverloads constructor(
    application: Application,
    customDhtLeafNode: DhtLeafNode? = null,
    customRepository: ChatRepository? = null
) : AndroidViewModel(application) {

    private val app = application as? org.pqchat.dht.PQChatApplication
    private val database = app?.database ?: AppDatabase.getInstance(application)

    /** Mainline Kademlia DHT leaf node instance used for BEP 44 lookups and publishes. */
    val dhtLeafNode = customDhtLeafNode ?: app?.dhtLeafNode ?: DhtLeafNode(nodeCacheDao = database.dhtNodeCacheDao())

    /** Active DHT transport client (dual-stack Mainline/libp2p when enabled, or leaf node). */
    val transportClient: org.pqchat.dht.dht.leaf.DhtClient = customDhtLeafNode ?: app?.dualStackClient ?: dhtLeafNode

    /** Persistent application settings and preference flow manager. */
    val settingsManager = app?.settingsManager ?: org.pqchat.dht.data.settings.AppSettingsManager(application)

    /** Central repository managing Room persistence, ratchet state, and DHT messaging. */
    val repository = customRepository ?: app?.repository ?: ChatRepository(database, transportClient, settingsManager = settingsManager)

    /** Poisson cover-traffic and outbound WFQ frame emission engine. */
    val trafficGenerator = app?.trafficGenerator ?: PoissonTrafficGenerator(
        transportClient,
        pendingAckQueue = repository.pendingAckQueue,
        blindRepublishPool = repository.blindRepublishPool,
        outboundPoissonQueue = repository.outboundPoissonQueue,
        crowdsourcedRepublishEnabledProvider = { settingsManager.isCrowdsourcedRepublishEnabled.value },
        readReceiptsEnabledProvider = { settingsManager.isReadReceiptsEnabled.value },
        strictShapingEnabled = repository::isStrictPoissonShaping,
        recordCodingProvider = { settingsManager.attachmentCoding.value },
        onBeforeTickRefill = { repository.publishPendingDhtWrites() }
    )

    /** Background polling and WorkManager/AlarmManager coordinator. */
    val pollingScheduler = app?.pollingScheduler ?: org.pqchat.dht.service.PollingScheduler(
        application,
        repository,
        transportClient,
        settingsManager
    )

    /** Adaptive 4-state polling controller exposed by [pollingScheduler]. */
    val pollingManager = pollingScheduler.pollingManager

    /** Empirical Android battery, WakeLock, and network resource profiler. */
    val resourceProfiler: org.pqchat.dht.debug.AndroidResourceProfiler =
        app?.resourceProfiler ?: org.pqchat.dht.debug.AndroidResourceProfiler(
            context = application,
            dhtClient = transportClient,
            pollingManager = pollingManager,
            trafficGenerator = trafficGenerator
        )

    /** Observable flag indicating whether a resource profiling session is active. */
    val isProfiling: StateFlow<Boolean> = resourceProfiler.isProfiling

    /** Observable count of resource samples captured in the current profiling session. */
    val profileSampleCount: StateFlow<Int> = resourceProfiler.sampleCount

    /** Most recent [org.pqchat.dht.debug.AndroidResourceProfiler.ResourceSample] captured, or `null`. */
    val latestResourceSample: StateFlow<org.pqchat.dht.debug.AndroidResourceProfiler.ResourceSample?> = resourceProfiler.latestSample

    /**
     * Starts a new empirical resource profiling session under [label].
     *
     * @param label Human-readable experiment label written to the exported CSV metadata.
     */
    fun startProfilingSession(label: String) {
        resourceProfiler.startSession(label)
    }

    /** Stops the currently active resource profiling session. */
    fun stopProfilingSession() {
        resourceProfiler.stopSession()
    }

    /** Clears all recorded resource profiling samples from memory. */
    fun clearProfilingSamples() {
        resourceProfiler.clearSamples()
    }

    /**
     * Exports all captured resource profiling samples to a CSV file in app storage.
     *
     * @return The generated CSV [java.io.File].
     */
    fun exportProfilingCsvFile(): java.io.File {
        return resourceProfiler.exportToCsvFile()
    }

    private val _isSqiSignBenchmarkRunning = MutableStateFlow(false)

    /** Observable flag indicating whether a local SQIsign benchmark is running. */
    val isSqiSignBenchmarkRunning: StateFlow<Boolean> = _isSqiSignBenchmarkRunning.asStateFlow()

    private val _sqiSignBenchmarkResult = MutableStateFlow<SqiSignBenchmarkResult?>(null)

    /** Most recent [SqiSignBenchmarkResult] produced on this device, or `null`. */
    val sqiSignBenchmarkResult: StateFlow<SqiSignBenchmarkResult?> = _sqiSignBenchmarkResult.asStateFlow()

    private val _sqiSignBenchmarkError = MutableStateFlow<String?>(null)

    /** Error message from the most recent failed SQIsign benchmark run, or `null`. */
    val sqiSignBenchmarkError: StateFlow<String?> = _sqiSignBenchmarkError.asStateFlow()

    /** Runs [SqiSignEngine.runBenchmark] in the background and publishes progress and results. */
    fun runSqiSignBenchmark(iterations: Int = 5) {
        if (!_isSqiSignBenchmarkRunning.compareAndSet(expect = false, update = true)) return
        _sqiSignBenchmarkError.value = null
        viewModelScope.launch {
            try {
                _sqiSignBenchmarkResult.value = SqiSignEngine.runBenchmark(iterations)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _sqiSignBenchmarkError.value = e.message ?: "Benchmark failed"
            } finally {
                _isSqiSignBenchmarkRunning.value = false
            }
        }
    }

    /** Observable list of all paired contacts (including Self-Notes loopback). */
    val contacts: StateFlow<List<ContactEntity>> = repository.getAllContactsFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    /** Observable list of contacts imported from backup awaiting a fresh QR handshake. */
    val restoredPeers = repository.getRestoredPeersFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    /** Observable list of encrypted group chats the user belongs to. */
    val groups: StateFlow<List<GroupEntity>> = repository.getAllGroupsFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    /**
     * Returns a reactive flow of member records belonging to [groupId].
     *
     * @param groupId Group identifier to observe.
     * @return Flow emitting the current [GroupMemberEntity] list.
     */
    fun getGroupMembersFlow(groupId: String): Flow<List<GroupMemberEntity>> =
        repository.getGroupMembersFlow(groupId)

    private val _selectedContactId = MutableStateFlow<String?>(null)

    /** Currently open contact or group identifier, or `null` when on the contact list. */
    val selectedContactId: StateFlow<String?> = _selectedContactId.asStateFlow()

    private val _replyingToMessage = MutableStateFlow<MessageEntity?>(null)

    /** Message currently targeted for an inline reply in the composer, or `null`. */
    val replyingToMessage: StateFlow<MessageEntity?> = _replyingToMessage.asStateFlow()

    /**
     * Sets the active reply target message displayed above the chat composer.
     *
     * @param message Message to quote in the next outgoing message, or `null` to clear.
     */
    fun setReplyingToMessage(message: MessageEntity?) {
        _replyingToMessage.value = message
    }

    /** Clears the active reply target message in the composer. */
    fun clearReplyingToMessage() {
        _replyingToMessage.value = null
    }

    /** Observable list of decrypted messages for the currently selected contact or group. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val messages: StateFlow<List<MessageEntity>> = _selectedContactId
        .flatMapLatest { id ->
            if (id != null) repository.getMessagesFlow(id)
            else flowOf(emptyList())
        }
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    /** Indicates whether a periodic or manual PQC rekey is pending for the selected chat. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val isRekeyInProgress: StateFlow<Boolean> = _selectedContactId
        .flatMapLatest { id ->
            if (id != null) repository.isRekeyPendingFlow(id)
            else flowOf(false)
        }
        .stateIn(viewModelScope, SharingStarted.Lazily, false)

    /** Map of contact IDs to verified cryptographic key-revocation alerts received from peers. */
    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>> =
        repository.verifiedRevocationAlerts

    /**
     * Signs and transmits a key-revocation frame for a compromised 1-on-1 contact session
     * using the offline master identity key.
     *
     * @param contactId Identifier of the contact session to revoke.
     * @param note Human-readable revocation reason attached to the signed frame.
     */
    fun revokeCompromisedContact(
        contactId: String,
        note: String = "Compromised device revoked"
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            val masterSeed = settingsManager.getOrCreateMasterIdentitySeed()
            val offlineKp = KeyRevocationManager.deriveOfflineMasterKeyPair(masterSeed)
            try {
                repository.sendKeyRevocationFrame(
                    contactId = contactId,
                    revokedIdentifier = contactId,
                    offlineMasterSeed = offlineKp.seed,
                    note = note
                )
            } finally {
                offlineKp.seed.fill(0)
                masterSeed.fill(0)
            }
        }
    }

    /**
     * Broadcasts a signed key-revocation frame for a compromised group member and triggers
     * group epoch rekeying.
     *
     * @param groupId Target group identifier.
     * @param memberId Group member identifier being revoked.
     * @param associatedContactId Optional 1-on-1 contact ID linked to [memberId].
     * @param note Human-readable revocation reason attached to the frame.
     */
    fun revokeCompromisedGroupMember(
        groupId: String,
        memberId: String,
        associatedContactId: String?,
        note: String = "Group member compromised"
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            val masterSeed = settingsManager.getOrCreateMasterIdentitySeed()
            val offlineKp = KeyRevocationManager.deriveOfflineMasterKeyPair(masterSeed)
            try {
                repository.broadcastGroupKeyRevocation(
                    groupId = groupId,
                    revokedMemberId = memberId,
                    revokedContactId = associatedContactId,
                    offlineMasterSeed = offlineKp.seed,
                    note = note
                )
            } finally {
                offlineKp.seed.fill(0)
                masterSeed.fill(0)
            }
        }
    }

    /** Map of active multi-chunk image downloads keyed by transfer identifier. */
    val imageDownloadProgress: StateFlow<Map<String, ChatRepository.ImageDownloadProgress>> = repository.imageDownloadProgress

    /** Active chunked image downloads filtered to the currently selected conversation. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val currentContactDownloadProgress: StateFlow<List<ChatRepository.ImageDownloadProgress>> = _selectedContactId
        .flatMapLatest { contactId ->
            if (contactId == null) flowOf(emptyList())
            else repository.imageDownloadProgress.map { map ->
                map.values.filter { it.contactId == contactId }
            }
        }
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    private val _dhtPeerCount = MutableStateFlow(0)

    /** Observable count of active nodes in the local Kademlia DHT routing table. */
    val dhtPeerCount: StateFlow<Int> = _dhtPeerCount.asStateFlow()

    /** Current adaptive polling lifecycle state. */
    val pollingState = pollingManager.currentState

    /** Countdown in milliseconds until the next scheduled DHT poll, or `-1` in Doze sleep. */
    val nextPollInMs = pollingManager.nextPollInMs

    /** Observable flag indicating whether a DHT poll cycle is actively executing. */
    val isSyncing = pollingManager.isSyncing

    /** Whether the persistent low-latency foreground service (`ChatHeadService`) is enabled. */
    val isForegroundServiceEnabled = settingsManager.isForegroundServiceEnabled

    private val _aliceHandshakeState = MutableStateFlow<HandshakeManager.AliceInitResult?>(null)

    /** Active Alice handshake initialization state (`pk_A`, `Seed_init`, QR payload), or `null`. */
    val aliceHandshakeState: StateFlow<HandshakeManager.AliceInitResult?> = _aliceHandshakeState.asStateFlow()

    /**
     * Summary emitted once Alice or Bob completes a handshake and is ready for SAS verification.
     *
     * @property contactId Newly created or restored contact identifier.
     * @property contactName Display name assigned to the contact.
     * @property sas Short Authentication String derived from the handshake transcript.
     */
    data class HandshakeCompletedState(
        val contactId: String,
        val contactName: String,
        val sas: String
    )

    private val _handshakeCompleted = MutableStateFlow<HandshakeCompletedState?>(null)

    /** Observable handshake completion payload awaiting user SAS verification, or `null`. */
    val handshakeCompleted: StateFlow<HandshakeCompletedState?> = _handshakeCompleted.asStateFlow()

    private class RestoredPairingAttempt(val peer: RestoredPeer) {
        var contact: ContactEntity? = null
    }

    private val restoredPairingLock = Any()
    private var restoredPairingAttempt: RestoredPairingAttempt? = null
    private val _restoredPeerForPairing = MutableStateFlow<RestoredPeer?>(null)

    /** Restored backup peer currently queued for mandatory QR re-pairing, or `null`. */
    val restoredPeerForPairing = _restoredPeerForPairing.asStateFlow()

    private val bobHandshakeJob = java.util.concurrent.atomic.AtomicReference<Job?>(null)

    private val _bobHandshakeDetail = MutableStateFlow<String?>(null)

    /** Detailed diagnostic string for Bob's DHT put/retry progress during handshake. */
    val bobHandshakeDetail: StateFlow<String?> = _bobHandshakeDetail.asStateFlow()

    private val _bobHandshakeStatus = MutableStateFlow(BobHandshakeStatus.IDLE)

    /** Current state-machine status for Bob's side of the handshake flow. */
    val bobHandshakeStatus: StateFlow<BobHandshakeStatus> = _bobHandshakeStatus.asStateFlow()

    /** Optional test hook notified whenever [bobHandshakeStatus] transitions. */
    @androidx.annotation.VisibleForTesting
    var onBobStatusChangedForTesting: ((BobHandshakeStatus) -> Unit)? = null

    internal fun setBobHandshakeStatus(status: BobHandshakeStatus) {
        _bobHandshakeStatus.value = status
        if (status != BobHandshakeStatus.PUT_FAILED_RETRYING) {
            _bobHandshakeDetail.value = null
        }
        onBobStatusChangedForTesting?.invoke(status)
    }

    private val _isHandshaking = MutableStateFlow(false)

    /** `true` while an Alice or Bob QR/stego handshake flow is actively running. */
    val isHandshaking: StateFlow<Boolean> = _isHandshaking.asStateFlow()

    private val _statusNotification = MutableStateFlow<String?>(null)

    /** Transient status banner message displayed in the UI, or `null` when dismissed. */
    val statusNotification: StateFlow<String?> = _statusNotification.asStateFlow()

    /** Observable UI theme mode preference. */
    val themeMode: StateFlow<org.pqchat.dht.data.settings.ThemeMode> = settingsManager.themeMode

    /** Whether pressing the keyboard Enter key submits messages immediately. */
    val isSendOnEnterEnabled: StateFlow<Boolean> = settingsManager.isSendOnEnterEnabled

    /** Configured polling interval in milliseconds for `FOREGROUND_CHAT`. */
    val intervalForegroundChat: StateFlow<Long> = settingsManager.intervalForegroundChat

    /** Configured polling interval in milliseconds for `APP_ACTIVE_OTHER`. */
    val intervalAppActive: StateFlow<Long> = settingsManager.intervalAppActive

    /** Configured polling interval in milliseconds for `BACKGROUND_IDLE`. */
    val intervalBackgroundIdle: StateFlow<Long> = settingsManager.intervalBackgroundIdle

    /** Configured polling interval in milliseconds for `DOZE_SLEEP`. */
    val intervalDozeSleep: StateFlow<Long> = settingsManager.intervalDozeSleep

    /** Configured republish interval in milliseconds for Tier 1 (0–2h). */
    val intervalRepublishTier1: StateFlow<Long> = settingsManager.intervalRepublishTier1

    /** Configured republish interval in milliseconds for Tier 2 (2–12h). */
    val intervalRepublishTier2: StateFlow<Long> = settingsManager.intervalRepublishTier2

    /** Configured republish interval in milliseconds for Tier 3 (12–48h). */
    val intervalRepublishTier3: StateFlow<Long> = settingsManager.intervalRepublishTier3

    /** Maximum retention TTL in milliseconds before unacknowledged messages expire offline. */
    val republishMaxTtl: StateFlow<Long> = settingsManager.republishMaxTtl

    /** Maximum image pixel edge dimension used during PNG8 compression. */
    val imageMaxEdge: StateFlow<Int> = settingsManager.imageMaxEdge

    /** Palette color count used during PNG8 image quantization. */
    val imageColorCount: StateFlow<Int> = settingsManager.imageColorCount

    /** Whether blind crowdsourced third-party BEP 44 republishing is enabled. */
    val isCrowdsourcedRepublishEnabled: StateFlow<Boolean> = settingsManager.isCrowdsourcedRepublishEnabled

    /** Whether fail-closed embedded Tor SOCKS5/TCP routing is enabled. */
    val isTorEnabled: StateFlow<Boolean> = settingsManager.isTorEnabled
    /** Current Tor first-hop selection and locally configured obfs4 bridge. */
    val torBridgeSettings = settingsManager.torBridgeSettings

    /** Selects a standard Tor connection, obfs4, or Snowflake. */
    fun setTorBridgeMode(mode: org.pqchat.dht.network.tor.TorBridgeMode) = settingsManager.setTorBridgeMode(mode)

    /** Saves the pasted obfs4 line and reports whether validation succeeded. */
    fun setTorObfs4Bridge(bridge: String): Boolean = settingsManager.setTorObfs4Bridge(bridge)

    /** Whether Android BiometricPrompt lock is enabled on app launch. */
    val isBiometricLockEnabled: StateFlow<Boolean> = settingsManager.isBiometricLockEnabled

    /** Whether a normal application unlock PIN is configured. */
    val isAppLockPinSet: StateFlow<Boolean> = settingsManager.isAppLockPinSet

    /** Whether a Duress PIN for emergency key destruction is configured. */
    val isDuressPinSet: StateFlow<Boolean> = settingsManager.isDuressPinSet

    /** Whether the app is currently locked into the post-wipe Decoy Notes duress mode. */
    val isDuressActive: StateFlow<Boolean> = settingsManager.isDuressActive

    /** Whether strict Poisson traffic shaping and WFQ queuing are enabled. */
    val isStrictPoissonShapingEnabled: StateFlow<Boolean> = settingsManager.isStrictPoissonShapingEnabled

    /** Whether cover-traffic ACKs include zero-overhead read-receipt bitmaps. */
    val isReadReceiptsEnabled: StateFlow<Boolean> = settingsManager.isReadReceiptsEnabled

    /** Live bootstrap/circuit state of the embedded Tor manager. */
    val torState: StateFlow<org.pqchat.dht.network.tor.TorState> =
        app?.embeddedTorManager?.state ?: MutableStateFlow(org.pqchat.dht.network.tor.TorState.Disconnected)

    /** Live diagnostic snapshot separating SOCKS5 proxy readiness from compatible DHT peer reachability. */
    val torDiagnostics: StateFlow<org.pqchat.dht.dht.leaf.TorTransportDiagnostics> =
        (transportClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.torDiagnostics
            ?: MutableStateFlow(org.pqchat.dht.dht.leaf.TorTransportDiagnostics())

    /** Enables or disables fail-closed embedded Tor transport in settings. */
    fun setTorEnabled(enabled: Boolean) {
        settingsManager.setTorEnabled(enabled)
    }

    /** Enables or disables read-receipt bitmaps inside cover-traffic ACKs. */
    fun setReadReceiptsEnabled(enabled: Boolean) {
        settingsManager.setReadReceiptsEnabled(enabled)
    }

    /** Enables or disables biometric authentication on the lock screen. */
    fun setBiometricLockEnabled(enabled: Boolean) {
        settingsManager.setBiometricLockEnabled(enabled)
    }

    /** Configures or clears (`null`) the normal numeric app lock PIN. */
    fun setAppLockPin(pin: String?) {
        settingsManager.setAppLockPin(pin)
    }

    /** Configures or clears (`null`) the emergency Duress PIN. */
    fun setDuressPin(pin: String?) {
        settingsManager.setDuressPin(pin)
    }

    /**
     * Verifies a submitted lock-screen PIN against the stored app PIN and Duress PIN.
     *
     * @param pin Candidate PIN entered by the user.
     * @return [org.pqchat.dht.data.settings.PinAuthResult] indicating unlock, duress, or invalid PIN.
     */
    fun verifyPin(pin: String): org.pqchat.dht.data.settings.PinAuthResult {
        return settingsManager.verifyPin(pin)
    }

    /**
     * Executes immediate duress wipe: attempts to queue a `0x0B` Safety Canary frame,
     * deletes the Android Keystore master key, and switches the UI to decoy notes mode.
     */
    fun triggerDuressMode() {
        var queuedCanary = 0
        try {
            kotlinx.coroutines.runBlocking(Dispatchers.IO) {
                queuedCanary = kotlinx.coroutines.withTimeoutOrNull(2000L) {
                    repository.triggerSafetyCanary(org.pqchat.dht.crypto.BinaryFrameCodec.CANARY_REASON_DURESS_PIN)
                } ?: 0
            }
        } catch (_: Throwable) {
        }
        if (queuedCanary > 0) {
            try {
                trafficGenerator.triggerImmediateTick(allowDuringStrictShaping = true)
            } catch (_: Throwable) {
            }
        }
        aliceHandshakeJob?.cancel()
        aliceHandshakeJob = null
        bobHandshakeJob.getAndSet(null)?.cancel()
        bobPostSuccessRepublishJob?.cancel()
        bobPostSuccessRepublishJob = null
        handshakeRepublishScope.coroutineContext.cancelChildren()
        // Delete hardware master key first so any concurrent operation fails closed immediately.
        org.pqchat.dht.crypto.KeystoreCrypto.deleteMasterKey()
        try {
            app?.lifecycleCoordinator?.stop()
        } catch (_: Throwable) {
        }
        try {
            pollingScheduler.pause()
        } catch (_: Throwable) {
        }
        try {
            trafficGenerator.pause()
        } catch (_: Throwable) {
        }
        try {
            app?.let {
                org.pqchat.dht.traffic.PollingWorker.cancelPeriodicWork(it)
                org.pqchat.dht.traffic.PollingWorker.cancelRepublishWork(it)
            }
        } catch (_: Throwable) {
        }
        try {
            org.pqchat.dht.traffic.PollingWorker.clearRepublishTasks()
        } catch (_: Throwable) {
        }
        try {
            repository.wipeForDuress()
        } catch (_: Throwable) {
        }
        try {
            // Wipe encrypted Room rows on disk so a subsequent process launch never sees
            // stale ciphertext from the destroyed master key (while keeping no duress flag on disk).
            kotlinx.coroutines.runBlocking(Dispatchers.IO) {
                kotlinx.coroutines.withTimeoutOrNull(3000L) {
                    database.clearAllTables()
                }
            }
        } catch (_: Throwable) {
        }
        settingsManager.setDuressActive(true)
    }

    /** Clears the persisted duress-active state flag. */
    fun clearDuressActive() {
        settingsManager.clearDuressActive()
    }

    // Offline Shamir's Secret Sharing (k=2, n=3 over GF(256)) Identity Recovery

    /** Short hexadecimal fingerprint of the device's master identity seed. */
    val masterIdentityFingerprint: StateFlow<String> = settingsManager.masterIdentityFingerprint

    /**
     * Splits the master identity seed into 2-of-3 offline Shamir recovery shares.
     *
     * @return List of three [org.pqchat.dht.crypto.ShamirSecretSharing.Share] objects.
     */
    fun generateShamirRecoveryShares(): List<org.pqchat.dht.crypto.ShamirSecretSharing.Share> {
        val seed = settingsManager.getOrCreateMasterIdentitySeed()
        return try {
            org.pqchat.dht.crypto.ShamirSecretSharing.splitMasterIdentitySeed(seed)
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Reconstructs and restores the master identity seed from two scanned Shamir QR strings.
     *
     * @param share1Raw First `PQCHAT-SSS-V1:...` share string.
     * @param share2Raw Second `PQCHAT-SSS-V1:...` share string.
     * @return [Result] wrapping the restored identity fingerprint on success.
     */
    fun recoverIdentityFromShamirShares(share1Raw: String, share2Raw: String): Result<String> {
        return try {
            val s1 = org.pqchat.dht.crypto.ShamirSecretSharing.decodeQrString(share1Raw)
            val s2 = org.pqchat.dht.crypto.ShamirSecretSharing.decodeQrString(share2Raw)
            val reconstructed = try {
                org.pqchat.dht.crypto.ShamirSecretSharing.combineMasterIdentitySeed(listOf(s1, s2))
            } finally {
                s1.zero()
                s2.zero()
            }
            val fingerprint = try {
                settingsManager.restoreMasterIdentitySeed(reconstructed)
            } finally {
                reconstructed.fill(0)
            }
            _statusNotification.value = "Identity seed restored offline ($fingerprint)"
            Result.success(fingerprint)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    // Offline Steganographic PNG-8 Backup (Contacts, Master Identity Seed & Local Config)

    /**
     * Summary returned after successfully importing an encrypted PNG-8 steganographic backup.
     *
     * @property restoredIdentityFingerprint Fingerprint of the restored master identity, or `null` if omitted.
     * @property restoredContactsCount Number of contact entries imported as restored peers.
     * @property restoredConfig `true` if local application settings were also restored.
     */
    data class StegoBackupImportSummary(
        val restoredIdentityFingerprint: String?,
        val restoredContactsCount: Int,
        val restoredConfig: Boolean
    )

    /**
     * Encrypts and embeds selected contacts, optional master identity seed, and local config
     * into a steganographic PNG-8 cover image.
     *
     * @param passphrase Secret passphrase used to derive the backup encryption key.
     * @param selectedContactIds Set of contact IDs to include in the backup archive.
     * @param includeMasterIdentity Whether to include the 32-byte master identity seed.
     * @param includeLocalConfig Whether to include local settings snapshot.
     * @param coverStyle Cover artwork style used to generate the PNG-8 carrier image.
     * @return [Result] containing the encoded PNG-8 bytes on success.
     */
    suspend fun exportStegoBackupPng(
        passphrase: String,
        selectedContactIds: Set<String>,
        includeMasterIdentity: Boolean,
        includeLocalConfig: Boolean,
        coverStyle: org.pqchat.dht.media.StegoIdentityBackup.CoverArtStyle
    ): Result<ByteArray> = withContext(Dispatchers.IO) {
        var seed: ByteArray? = null
        val contactRecords = mutableListOf<org.pqchat.dht.media.StegoIdentityBackup.ContactBackupRecord>()
        try {
            if (includeMasterIdentity) {
                seed = settingsManager.getOrCreateMasterIdentitySeed()
            }
            if (selectedContactIds.isNotEmpty()) {
                val allContacts = repository.getAllContactsFlow().first()
                for (c in allContacts) {
                    if (selectedContactIds.contains(c.id)) {
                        contactRecords.add(
                            org.pqchat.dht.media.StegoIdentityBackup.ContactBackupRecord(
                                id = c.id,
                                name = c.rawName,
                                chainKeyOut = c.rawChainKeyOut.copyOf(),
                                chainKeyIn = c.rawChainKeyIn.copyOf(),
                                counterOut = c.counterOut,
                                counterIn = c.counterIn,
                                rekeyEpoch = c.rekeyEpoch,
                                receivedBitmapBase = c.receivedBitmapBase,
                                receivedBitmap = c.receivedBitmap.copyOf(),
                                lastActive = c.lastActive,
                                isInitiator = c.isInitiator,
                                sas = c.rawSas,
                                fingerprint = c.rawFingerprint,
                                isVerified = c.isVerified
                            )
                        )
                    }
                }
            }
            val configSnapshot = if (includeLocalConfig) {
                org.pqchat.dht.media.StegoIdentityBackup.LocalConfigSnapshot(
                    themeModeName = settingsManager.themeMode.value.name,
                    transportModeName = settingsManager.transportMode.value.name,
                    isTorEnabled = settingsManager.isTorEnabled.value,
                    isStrictPoissonShapingEnabled = settingsManager.isStrictPoissonShapingEnabled.value,
                    isReadReceiptsEnabled = settingsManager.isReadReceiptsEnabled.value,
                    intervalForegroundChatMs = settingsManager.intervalForegroundChat.value,
                    intervalAppActiveMs = settingsManager.intervalAppActive.value,
                    intervalBackgroundIdleMs = settingsManager.intervalBackgroundIdle.value,
                    intervalDozeSleepMs = settingsManager.intervalDozeSleep.value
                )
            } else {
                null
            }
            val payload = org.pqchat.dht.media.StegoIdentityBackup.BackupPayload(
                masterIdentitySeed = seed,
                contacts = contactRecords,
                localConfig = configSnapshot
            )
            val pngBytes = org.pqchat.dht.media.StegoIdentityBackup.exportBackupToPng8(
                payload = payload,
                passphrase = passphrase,
                coverStyle = coverStyle
            )
            _statusNotification.value = "Offline PNG-8 steganographic backup generated (${pngBytes.size / 1024} KB)"
            Result.success(pngBytes)
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            seed?.fill(0)
            contactRecords.forEach { it.zero() }
        }
    }

    /**
     * Validates whether [pngBytes] contain a well-formed encrypted PNG-8 backup header
     * without decrypting its payload.
     *
     * @param pngBytes Raw PNG image bytes to inspect.
     * @return [org.pqchat.dht.media.StegoIdentityBackup.BackupInspectionResult] describing validity and metadata.
     */
    fun inspectStegoBackupPng(pngBytes: ByteArray): org.pqchat.dht.media.StegoIdentityBackup.BackupInspectionResult {
        return org.pqchat.dht.media.StegoIdentityBackup.validateStegoBackupPng(pngBytes)
    }

    /**
     * Decrypts a PNG-8 steganographic backup using [passphrase] and restores contacts,
     * optional master identity seed, and local preferences.
     *
     * @param pngBytes Raw PNG-8 backup image bytes.
     * @param passphrase Secret passphrase protecting the backup payload.
     * @return [Result] containing a [StegoBackupImportSummary] on success.
     */
    suspend fun importStegoBackupPng(
        pngBytes: ByteArray,
        passphrase: String
    ): Result<StegoBackupImportSummary> = withContext(Dispatchers.IO) {
        var decoded: org.pqchat.dht.media.StegoIdentityBackup.BackupPayload? = null
        try {
            decoded = org.pqchat.dht.media.StegoIdentityBackup.importBackupFromPng8(pngBytes, passphrase)
            val importedContacts = repository.importBackupContacts(decoded.contacts)
            val restoredFp = decoded.masterIdentitySeed?.let { seedBytes ->
                settingsManager.restoreMasterIdentitySeed(seedBytes)
            }
            var restoredCfg = false
            decoded.localConfig?.let { cfg ->
                runCatching {
                    org.pqchat.dht.data.settings.ThemeMode.valueOf(cfg.themeModeName)
                }.getOrNull()?.let { settingsManager.setThemeMode(it) }
                runCatching {
                    org.pqchat.dht.network.transport.TransportMode.valueOf(cfg.transportModeName)
                }.getOrNull()?.let { settingsManager.setTransportMode(it) }
                settingsManager.setTorEnabled(cfg.isTorEnabled)
                settingsManager.setStrictPoissonShapingEnabled(cfg.isStrictPoissonShapingEnabled)
                settingsManager.setReadReceiptsEnabled(cfg.isReadReceiptsEnabled)
                settingsManager.setIntervalForegroundChat(cfg.intervalForegroundChatMs)
                settingsManager.setIntervalAppActive(cfg.intervalAppActiveMs)
                settingsManager.setIntervalBackgroundIdle(cfg.intervalBackgroundIdleMs)
                settingsManager.setIntervalDozeSleep(cfg.intervalDozeSleepMs)
                restoredCfg = true
            }
            _statusNotification.value = "Restored PNG-8 backup ($importedContacts contacts to pair again)"
            Result.success(
                StegoBackupImportSummary(
                    restoredIdentityFingerprint = restoredFp,
                    restoredContactsCount = importedContacts,
                    restoredConfig = restoredCfg
                )
            )
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            decoded?.zero()
        }
    }

    /**
     * Prepares the handshake flow to re-pair with a [RestoredPeer] imported from backup.
     *
     * @param peer Restored peer metadata awaiting fresh key exchange.
     */
    fun beginRestoredPeerPairing(peer: RestoredPeer) {
        resetHandshakeState()
        synchronized(restoredPairingLock) {
            restoredPairingAttempt = RestoredPairingAttempt(peer)
            _restoredPeerForPairing.value = peer
        }
    }

    /** Selected high-level communication privacy preset (`FAST`, `BALANCED`, or `HIGH_PRIVACY`). */
    val privacyProfile: StateFlow<org.pqchat.dht.data.settings.PrivacyProfile> = settingsManager.privacyProfile

    /** Whether inbound polling cadence stays constant regardless of open chat focus. */
    val isConstantRatePollingEnabled: StateFlow<Boolean> = settingsManager.isConstantRatePollingEnabled

    /** Configured Poisson arrival rate parameter lambda in events per second. */
    val poissonLambdaPerSec: StateFlow<Double> = settingsManager.poissonLambdaPerSec

    /** Whether `/pqchat/direct/1.0.0` peer streams are permitted (still Tor-gated by default). */
    val isDirectStreamEnabled: StateFlow<Boolean> = settingsManager.isDirectStreamEnabled

    /** Enables or disables strict Poisson traffic shaping and WFQ scheduling. */
    fun setStrictPoissonShapingEnabled(enabled: Boolean) {
        settingsManager.setStrictPoissonShapingEnabled(enabled)
    }

    /** Enables or disables constant-rate inbound polling decoupled from chat focus. */
    fun setConstantRatePollingEnabled(enabled: Boolean) {
        settingsManager.setConstantRatePollingEnabled(enabled)
        pollingManager.constantRatePollingEnabled = enabled
        pollingManager.constantRateIntervalMs =
            org.pqchat.dht.data.settings.PrivacyProfile.CONSTANT_RATE_POLLING_INTERVAL_MS
    }

    /** Enables or disables `/pqchat/direct/1.0.0` peer streams (still Tor-gated by default). */
    fun setDirectStreamEnabled(enabled: Boolean) {
        settingsManager.setDirectStreamEnabled(enabled)
        app?.libp2pTransport?.directStreamEnabled = enabled
    }

    /** Atomically applies [profile] to persisted settings and live polling/transport controllers. */
    fun applyPrivacyProfile(profile: org.pqchat.dht.data.settings.PrivacyProfile) {
        settingsManager.applyPrivacyProfile(profile)
        pollingManager.constantRatePollingEnabled = profile.constantRatePollingEnabled
        pollingManager.constantRateIntervalMs = profile.constantRateIntervalMs
        pollingManager.updateIntervals(
            foreground = profile.intervalForegroundMs,
            appActive = profile.intervalAppActiveMs,
            bgIdle = profile.intervalBackgroundIdleMs,
            doze = profile.intervalDozeSleepMs
        )
        app?.libp2pTransport?.directStreamEnabled = profile.directStreamAllowed
        trafficGenerator.updateLambda(profile.poissonLambdaPerSec)
    }

    /** Builds a live [org.pqchat.dht.data.settings.PrivacyPosture] snapshot for Settings and Diagnostics UI. */
    fun buildPrivacyPosture(
        nowMs: Long = System.currentTimeMillis()
    ): org.pqchat.dht.data.settings.PrivacyPosture {
        val libp2p = app?.libp2pTransport
        return org.pqchat.dht.data.settings.PrivacyPosture.evaluate(
            profile = settingsManager.privacyProfile.value,
            torEnabled = settingsManager.isTorEnabled.value,
            torState = torState.value,
            strictPoissonEnabled = settingsManager.isStrictPoissonShapingEnabled.value,
            poissonLambdaPerSec = trafficGenerator.lambda,
            nextScheduledTickAtMs = trafficGenerator.nextScheduledTickAtMs,
            nowMs = nowMs,
            outboundQueueDepth = repository.outboundPoissonQueue.size,
            constantRatePollingEnabled = settingsManager.isConstantRatePollingEnabled.value,
            activePollingIntervalMs = pollingManager.getCurrentIntervalMs(),
            attachmentCoding = settingsManager.attachmentCoding.value,
            directStreamEnabled = settingsManager.isDirectStreamEnabled.value,
            allowClearnetDirectStream = libp2p?.allowClearnetDirectStream ?: false,
            sqiSignDirectTextEnabled = settingsManager.signDirectText.value,
            foregroundIntervalMs = settingsManager.intervalForegroundChat.value
        )
    }

    // Safety Canary / Dead Man's Switch

    /** Whether the inactivity Dead Man's Switch safety canary is enabled. */
    val isDeadManSwitchEnabled: StateFlow<Boolean> = settingsManager.isDeadManSwitchEnabled

    /** Inactivity threshold in hours before the Dead Man's Switch triggers. */
    val deadManSwitchTimeoutHours: StateFlow<Int> = settingsManager.deadManSwitchTimeoutHours

    /** Set of trusted contact IDs notified when a Safety Canary or SOS fires. */
    val deadManTrustedContactIds: StateFlow<Set<String>> = settingsManager.deadManTrustedContactIds

    /** Optional user-configured emergency note embedded inside Safety Canary frames. */
    val deadManEmergencyNote: StateFlow<String> = settingsManager.deadManEmergencyNote

    /** Epoch timestamp in milliseconds of the last recorded user activity. */
    val lastUserActivityTimestamp: StateFlow<Long> = settingsManager.lastUserActivityTimestamp

    /** Whether a Safety Canary alert has been triggered in the current state. */
    val isCanaryTriggered: StateFlow<Boolean> = settingsManager.isCanaryTriggered

    /** Enables or disables the inactivity Dead Man's Switch. */
    fun setDeadManSwitchEnabled(enabled: Boolean) {
        settingsManager.setDeadManSwitchEnabled(enabled)
    }

    /** Updates the Dead Man's Switch inactivity timeout in hours. */
    fun setDeadManSwitchTimeoutHours(hours: Int) {
        settingsManager.setDeadManSwitchTimeoutHours(hours)
    }

    /**
     * Adds or removes [contactId] from the set of trusted Safety Canary recipients.
     *
     * @param contactId Contact identifier to toggle.
     */
    fun toggleDeadManTrustedContact(contactId: String) {
        val current = settingsManager.deadManTrustedContactIds.value
        if (current.contains(contactId)) {
            settingsManager.removeDeadManTrustedContactId(contactId)
        } else {
            settingsManager.addDeadManTrustedContactId(contactId)
        }
    }

    /** Sets the custom emergency note transmitted with Safety Canary alerts. */
    fun setDeadManEmergencyNote(note: String) {
        settingsManager.setDeadManEmergencyNote(note)
    }

    /** Updates the last-user-activity timestamp to reset the Dead Man's Switch timer. */
    fun recordUserActivity() {
        settingsManager.recordUserActivity()
    }

    /** Resets the [isCanaryTriggered] indicator flag back to `false`. */
    fun resetCanaryTriggered() {
        settingsManager.setCanaryTriggered(false)
    }

    /**
     * Immediately queues an encrypted manual SOS `0x0B` Safety Canary frame to all
     * trusted contacts (or all contacts if none are specifically selected).
     *
     * @param latitude Optional latitude coordinate included in the SOS payload.
     * @param longitude Optional longitude coordinate included in the SOS payload.
     * @param note Optional custom emergency message overriding the default note.
     */
    fun triggerManualSos(latitude: Double = 0.0, longitude: Double = 0.0, note: String? = null) {
        viewModelScope.launch(Dispatchers.IO) {
            val queued = repository.triggerSafetyCanary(
                triggerReason = org.pqchat.dht.crypto.BinaryFrameCodec.CANARY_REASON_MANUAL_SOS,
                latitude = latitude,
                longitude = longitude,
                customNote = note
            )
            settingsManager.setCanaryTriggered(true)
            if (queued > 0) {
                _statusNotification.value = "Emergency SOS canary queued ($queued contacts)"
            } else {
                _statusNotification.value = "No contacts available for SOS"
            }
        }
    }

    // Master's Thesis Research Telemetry & Offline Experiment Export

    /** Whether anonymous aggregated research telemetry upload is enabled. */
    val isAnonymousStatsEnabled: StateFlow<Boolean> = settingsManager.isAnonymousStatsEnabled

    /** Whether local passive device-only research measurement is enabled. */
    val isLocalResearchEnabled: StateFlow<Boolean> = settingsManager.localResearchEnabled

    /** Whether local offline closed-group experiment CSV/log collection is enabled. */
    val isOfflineExperimentEnabled: StateFlow<Boolean> = settingsManager.offlineExperimentEnabled

    /** Whether periodic 15-minute active DHT retention probes are enabled. */
    val isActiveProbesEnabled: StateFlow<Boolean> = settingsManager.activeProbesEnabled

    /** Configured interval in milliseconds between active research telemetry probes. */
    val statsProbeIntervalMs: StateFlow<Long> = settingsManager.statsProbeIntervalMs

    /** Active [org.pqchat.dht.research.ResearchTelemetryManager] instance, or `null` in standalone tests. */
    val researchTelemetry: org.pqchat.dht.research.ResearchTelemetryManager?
        get() = app?.researchTelemetryManager

    /** Total number of recorded research packet/interval events. */
    val researchEventsCount: StateFlow<Int> = researchTelemetry?.eventsCount ?: MutableStateFlow(0)

    /** Count of initial `FIRST_SEND` message transmissions recorded in telemetry. */
    val researchFirstSendCount: StateFlow<Int> = researchTelemetry?.firstSendCount ?: MutableStateFlow(0)

    /** Count of own unacknowledged message republish attempts recorded in telemetry. */
    val researchOwnRepublishCount: StateFlow<Int> = researchTelemetry?.ownRepublishCount ?: MutableStateFlow(0)

    /** Count of crowdsourced third-party republish events recorded in telemetry. */
    val researchCrowdRepublishCount: StateFlow<Int> = researchTelemetry?.crowdRepublishCount ?: MutableStateFlow(0)

    /** Count of incoming packets recorded in research telemetry. */
    val researchPacketsReceivedCount: StateFlow<Int> = researchTelemetry?.packetsReceivedCount ?: MutableStateFlow(0)

    /** Count of DHT TTL survival samples collected by active probes. */
    val researchTtlSamplesCount: StateFlow<Int> = researchTelemetry?.ttlSamplesCount ?: MutableStateFlow(0)

    /** Human-readable status of optional remote telemetry synchronization. */
    val researchSyncStatus: StateFlow<String> = researchTelemetry?.syncStatus ?: MutableStateFlow("Disabled")

    // Dual-Stack Mainline BEP-44 + libp2p Kademlia transport & telemetry state

    /** Configured dual-stack DHT transport mode (Mainline, libp2p, or Auto). */
    val transportMode: StateFlow<org.pqchat.dht.network.transport.TransportMode> = settingsManager.transportMode

    /** Per-packet-type routing policy across Mainline BEP 44 and libp2p Kademlia. */
    val transportPriorityPolicy: StateFlow<org.pqchat.dht.network.transport.TransportPriorityPolicy> =
        settingsManager.transportPriorityPolicy

    /** Currently active DHT transport backend used by [org.pqchat.dht.network.transport.DualStackDhtClient]. */
    val activeTransportBackend: StateFlow<org.pqchat.dht.network.transport.TransportBackend> =
        (transportClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.activeBackend
            ?: MutableStateFlow(org.pqchat.dht.network.transport.TransportBackend.MAINLINE_BEP44)

    /** Current AutoNAT reachability status reported by the secondary libp2p transport. */
    val autoNatStatus: StateFlow<org.pqchat.dht.network.transport.AutoNatStatus> =
        ((transportClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.secondaryLibp2p as? org.pqchat.dht.network.transport.Libp2pKademliaTransport)?.autoNatStatus
            ?: MutableStateFlow(org.pqchat.dht.network.transport.AutoNatStatus.UNKNOWN)

    /** Total Mainline BEP 44 DHT operations recorded in research telemetry. */
    val researchMainlineOpsCount: StateFlow<Int> = researchTelemetry?.mainlineOpsCount ?: MutableStateFlow(0)

    /** Total libp2p Kademlia DHT operations recorded in research telemetry. */
    val researchLibp2pOpsCount: StateFlow<Int> = researchTelemetry?.libp2pOpsCount ?: MutableStateFlow(0)

    /** Success rate percentage for Mainline BEP 44 operations. */
    val researchMainlineSuccessRatePct: StateFlow<Double> = researchTelemetry?.mainlineSuccessRatePct ?: MutableStateFlow(0.0)

    /** Success rate percentage for libp2p Kademlia operations. */
    val researchLibp2pSuccessRatePct: StateFlow<Double> = researchTelemetry?.libp2pSuccessRatePct ?: MutableStateFlow(0.0)

    /** Mean round-trip time in milliseconds for Mainline BEP 44 operations. */
    val researchMainlineAvgRttMs: StateFlow<Double> = researchTelemetry?.mainlineAvgRttMs ?: MutableStateFlow(0.0)

    /** Mean round-trip time in milliseconds for libp2p Kademlia operations. */
    val researchLibp2pAvgRttMs: StateFlow<Double> = researchTelemetry?.libp2pAvgRttMs ?: MutableStateFlow(0.0)

    /** Total number of dual-stack transport failover events recorded. */
    val researchTransportFailoverCount: StateFlow<Int> = researchTelemetry?.transportFailoverCount ?: MutableStateFlow(0)

    /** Sets the dual-stack DHT transport mode in settings. */
    fun setTransportMode(mode: org.pqchat.dht.network.transport.TransportMode) {
        settingsManager.setTransportMode(mode)
    }

    /**
     * Updates the preferred transport path for a specific [packetType].
     *
     * @param packetType Packet classification whose routing preference is changed.
     * @param preference Desired transport path preference.
     */
    fun setPacketTransportPreference(
        packetType: org.pqchat.dht.network.transport.TransportPacketType,
        preference: org.pqchat.dht.network.transport.TransportPathPreference
    ) {
        settingsManager.setPacketTransportPreference(packetType, preference)
    }

    /** Restores the dual-stack packet transport priority policy to its default values. */
    fun resetTransportPriorityPolicyToDefaults() {
        settingsManager.resetTransportPriorityPolicyToDefaults()
    }

    /**
     * Computes aggregated Mainline vs. libp2p transport comparison metrics, if telemetry is active.
     *
     * @return [org.pqchat.dht.research.DualStackComparisonSummary], or `null` if unavailable.
     */
    fun getTransportComparisonSummary(): org.pqchat.dht.research.DualStackComparisonSummary? {
        return researchTelemetry?.computeTransportComparisonStats()
    }

    /** Enables or disables anonymous aggregated telemetry upload. */
    fun setAnonymousStatsEnabled(enabled: Boolean) {
        settingsManager.setAnonymousStatsEnabled(enabled)
    }

    /** Enables or disables local passive device-only research measurement. */
    fun setLocalResearchEnabled(enabled: Boolean) {
        settingsManager.setLocalResearchEnabled(enabled)
    }

    /** Enables or disables local offline closed-group experiment collection. */
    fun setOfflineExperimentEnabled(enabled: Boolean) {
        settingsManager.setOfflineExperimentEnabled(enabled)
    }

    /** Enables or disables periodic active DHT retention probes. */
    fun setActiveProbesEnabled(enabled: Boolean) {
        settingsManager.setActiveProbesEnabled(enabled)
    }

    /** Revokes all 4 research consents immediately and deletes stored local research files. */
    fun revokeAllResearchConsentAndPurge(): Int {
        settingsManager.revokeAllResearchConsent()
        return researchTelemetry?.purgeAllResearchData() ?: 0
    }

    /** Sets the active telemetry probe interval in milliseconds. */
    fun setStatsProbeIntervalMs(millis: Long) {
        settingsManager.setStatsProbeIntervalMs(millis)
    }

    /**
     * Returns an inventory summary of currently recorded local research CSVs and retention logs.
     *
     * @return [org.pqchat.dht.research.ResearchExportSummary], or `null` if telemetry is unavailable.
     */
    fun getResearchExportSummary(): org.pqchat.dht.research.ResearchExportSummary? {
        return researchTelemetry?.getResearchExportSummary()
    }

    /**
     * Builds an AES-256 encrypted research experiment ZIP archive and returns a share [android.content.Intent].
     *
     * @param context Android context used to create the `FileProvider` share URI.
     * @param password Passphrase protecting the encrypted archive.
     * @param testerTag Optional non-PII cohort/tester tag embedded in the manifest.
     * @return Pair of share [android.content.Intent] and bundle metadata, or `null` if unavailable.
     */
    suspend fun createEncryptedExperimentShareIntent(
        context: android.content.Context,
        password: CharArray,
        testerTag: String? = null
    ): Pair<android.content.Intent, org.pqchat.dht.research.EncryptedExperimentBundleResult>? {
        return researchTelemetry?.createEncryptedExperimentShareIntent(context, password, testerTag)
    }

    /**
     * Builds an AES-256 encrypted research experiment ZIP archive inside [outputDir].
     *
     * @param outputDir Directory where the encrypted ZIP file will be written.
     * @param password Passphrase protecting the encrypted archive.
     * @param testerTag Optional non-PII cohort/tester tag embedded in the manifest.
     * @return [org.pqchat.dht.research.EncryptedExperimentBundleResult], or `null` if unavailable.
     */
    suspend fun buildEncryptedExperimentArchive(
        outputDir: java.io.File,
        password: CharArray,
        testerTag: String? = null
    ): org.pqchat.dht.research.EncryptedExperimentBundleResult? {
        return kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            researchTelemetry?.buildEncryptedBlindedExperimentBundle(password, outputDir, testerTag)
        }
    }

    /** Triggers an immediate aggregated research telemetry upload if enabled. */
    fun triggerFirebaseSyncNow() {
        viewModelScope.launch {
            researchTelemetry?.forceFirebaseSync()
        }
    }

    /**
     * Creates an Android share [android.content.Intent] for the unencrypted research CSV export.
     *
     * @param context Android context used for FileProvider URI resolution.
     * @return Share [android.content.Intent], or `null` if unavailable.
     */
    fun getShareCsvIntent(context: android.content.Context): android.content.Intent? {
        return researchTelemetry?.createShareCsvIntent(context)
    }

    /**
     * Creates an Android share [android.content.Intent] for the research ZIP bundle.
     *
     * @param context Android context used for FileProvider URI resolution.
     * @return Share [android.content.Intent], or `null` if unavailable.
     */
    fun getShareZipIntent(context: android.content.Context): android.content.Intent? {
        return researchTelemetry?.createShareZipIntent(context)
    }

    init {
        repository.settingsManager = settingsManager
        trafficGenerator.safetyCanaryProvider = { repository.pollPendingSafetyCanary() }
        if (app == null && customDhtLeafNode == null) {
            transportClient.start()
            trafficGenerator.start()
        }
        if (app == null) {
            viewModelScope.launch {
                repository.flushOutboundPoissonQueueOnChanges(settingsManager.isStrictPoissonShapingEnabled)
            }
        }
        pollingScheduler.start()
        pollingScheduler.onAppForegrounded()

        // Ensure Self-Notes / DHT Loopback contact exists and pre-warm targets
        viewModelScope.launch {
            repository.ensureSelfNotesContactExists()
            repository.preWarmAllContactsNextTargets()
        }

        // Monitor DHT peers count
        viewModelScope.launch {
            while (true) {
                _dhtPeerCount.value = transportClient.getActivePeerCount()
                delay(2000L)
            }
        }

        // Periodic purge of expired ephemeral messages
        viewModelScope.launch {
            while (isActive) {
                try {
                    repository.purgeExpiredMessages()
                } catch (_: Throwable) {}
                delay(1000L)
            }
        }
    }

    /** Updates the application UI [org.pqchat.dht.data.settings.ThemeMode]. */
    fun setThemeMode(mode: org.pqchat.dht.data.settings.ThemeMode) {
        settingsManager.setThemeMode(mode)
    }

    /** Enables or disables sending messages with the keyboard Enter key. */
    fun setSendOnEnterEnabled(enabled: Boolean) {
        settingsManager.setSendOnEnterEnabled(enabled)
    }

    /** Updates the `FOREGROUND_CHAT` polling interval in milliseconds and syncs [pollingManager]. */
    fun setIntervalForegroundChat(ms: Long) {
        settingsManager.setIntervalForegroundChat(ms)
        syncPollingIntervals()
    }

    /** Updates the `APP_ACTIVE_OTHER` polling interval in milliseconds and syncs [pollingManager]. */
    fun setIntervalAppActive(ms: Long) {
        settingsManager.setIntervalAppActive(ms)
        syncPollingIntervals()
    }

    /** Updates the `BACKGROUND_IDLE` polling interval in milliseconds and syncs [pollingManager]. */
    fun setIntervalBackgroundIdle(ms: Long) {
        settingsManager.setIntervalBackgroundIdle(ms)
        syncPollingIntervals()
    }

    /** Updates the `DOZE_SLEEP` polling interval in milliseconds and syncs [pollingManager]. */
    fun setIntervalDozeSleep(ms: Long) {
        settingsManager.setIntervalDozeSleep(ms)
        syncPollingIntervals()
    }

    /** Updates the Tier 1 (0–2h) republish interval in milliseconds. */
    fun setIntervalRepublishTier1(ms: Long) {
        settingsManager.setIntervalRepublishTier1(ms)
    }

    /** Updates the Tier 2 (2–12h) republish interval in milliseconds. */
    fun setIntervalRepublishTier2(ms: Long) {
        settingsManager.setIntervalRepublishTier2(ms)
    }

    /** Updates the Tier 3 (12–48h) republish interval in milliseconds. */
    fun setIntervalRepublishTier3(ms: Long) {
        settingsManager.setIntervalRepublishTier3(ms)
    }

    /** Updates the maximum offline message retention TTL in milliseconds. */
    fun setRepublishMaxTtl(ms: Long) {
        settingsManager.setRepublishMaxTtl(ms)
    }

    /** Updates the maximum image edge size in pixels for PNG8 compression. */
    fun setImageMaxEdge(maxEdge: Int) {
        settingsManager.setImageMaxEdge(maxEdge)
    }

    /** Updates the color palette size used when quantizing PNG8 image attachments. */
    fun setImageColorCount(colors: Int) {
        settingsManager.setImageColorCount(colors)
    }

    /** Enables or disables blind crowdsourced republishing of third-party BEP 44 packets. */
    fun setCrowdsourcedRepublishEnabled(enabled: Boolean) {
        settingsManager.setCrowdsourcedRepublishEnabled(enabled)
    }

    private fun syncPollingIntervals() {
        pollingManager.updateIntervals(
            foreground = settingsManager.intervalForegroundChat.value,
            appActive = settingsManager.intervalAppActive.value,
            bgIdle = settingsManager.intervalBackgroundIdle.value,
            doze = settingsManager.intervalDozeSleep.value
        )
    }

    /** Opens the encrypted Self-Notes loopback conversation and ensures its contact entry exists. */
    fun openSelfNotes() {
        _selectedContactId.value = ChatRepository.SELF_CONTACT_ID
        pollingManager.onChatOpened(ChatRepository.SELF_CONTACT_ID)
        viewModelScope.launch {
            repository.ensureSelfNotesContactExists()
        }
    }

    private val _ephemeralTtlSeconds = MutableStateFlow(0L)

    /** Ephemeral disappearing-message TTL in seconds applied to newly sent messages (`0` = disabled). */
    val ephemeralTtlSeconds: StateFlow<Long> = _ephemeralTtlSeconds.asStateFlow()

    /** Sets the ephemeral disappearing-message TTL in seconds for upcoming messages. */
    fun setEphemeralTtl(seconds: Long) {
        _ephemeralTtlSeconds.value = seconds
    }

    private val isSyncRunning = java.util.concurrent.atomic.AtomicBoolean(false)
    private val hasPendingSync = java.util.concurrent.atomic.AtomicBoolean(false)
    private var lastSelectedGroupBroadcastId: String? = null

    /**
     * Selects a contact or group conversation, activates foreground polling, relays any missing
     * group sender keys on first open, marks incoming messages as read, and polls immediately.
     *
     * @param contactId Contact or group identifier to open.
     */
    fun selectContact(contactId: String) {
        val isFirstSelection = (lastSelectedGroupBroadcastId != contactId)
        if (_selectedContactId.value != contactId) {
            _replyingToMessage.value = null
        }
        lastSelectedGroupBroadcastId = contactId
        _selectedContactId.value = contactId
        pollingManager.onChatOpened(contactId)
        viewModelScope.launch {
            val group = repository.getGroup(contactId)
            if (group != null && isFirstSelection) {
                repository.broadcastMyGroupSenderKey(group.groupId)
                repository.relayMissingGroupKeys(group.groupId, force = false)
            }
            repository.markIncomingMessagesAsRead(contactId)
            if (!settingsManager.isConstantRatePollingEnabled.value) {
                repository.pollConstantBatch(contactId)
            }
        }
    }

    /** Closes the active conversation selection and notifies [pollingManager]. */
    fun unselectContact() {
        _selectedContactId.value = null
        _replyingToMessage.value = null
        lastSelectedGroupBroadcastId = null
        pollingManager.onChatClosed()
    }

    /**
     * Creates a new Sender-Keys group chat with [groupName] and [contactIds], then opens it.
     *
     * @param groupName Display name for the new group.
     * @param contactIds Initial peer contact identifiers to invite.
     */
    fun createGroup(groupName: String, contactIds: List<String>) {
        if (groupName.isBlank()) return
        viewModelScope.launch {
            val group = withContext(NonCancellable) {
                repository.createGroup(groupName, contactIds)
            }
            selectContact(group.groupId)
        }
    }

    /**
     * Leaves [groupId], rotates away from the group session, and clears selection if open.
     *
     * @param groupId Group identifier to leave.
     */
    fun leaveGroup(groupId: String) {
        viewModelScope.launch {
            repository.leaveGroup(groupId)
            if (_selectedContactId.value == groupId) {
                unselectContact()
            }
        }
    }

    /** Trigger an immediate DHT poll (ignores current countdown). Coalesces concurrent calls to avoid socket flooding. */
    fun triggerImmediatePoll() {
        val selectedId = _selectedContactId.value
        if (selectedId != null && pollingManager.activeChatContactId != selectedId) {
            pollingManager.onChatOpened(selectedId)
        }
        pollingManager.triggerImmediatePoll()

        if (!isSyncRunning.compareAndSet(false, true)) {
            hasPendingSync.set(true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            withContext(NonCancellable) {
                try {
                    do {
                        hasPendingSync.set(false)
                        val currentSelectedId = _selectedContactId.value
                        var retransmitRanInGroup = false
                        if (currentSelectedId != null) {
                            val group = repository.getGroup(currentSelectedId)
                            if (group != null) {
                                retransmitRanInGroup = true
                                coroutineScope {
                                    // Republish recent unconsumed group slots and unconfirmed group controls
                                    // concurrently with inbound polling so recipients retrying via chat_sync_chip see fresh replicas promptly.
                                    val republishJob = async {
                                        try {
                                            repository.republishRecentGroupMessages(group.groupId)
                                        } catch (_: Exception) {
                                        }
                                    }
                                    val retransmitJob = async {
                                        try {
                                            repository.retransmitUnconfirmedGroupControls()
                                        } catch (_: Exception) {
                                        }
                                    }
                                    val publishOutboxJob = async {
                                        try {
                                            repository.publishPendingDhtWrites()
                                        } catch (_: Exception) {
                                        }
                                    }
                                    repository.pollGroupIncoming(group.groupId)
                                    val updatedMembers = repository.getGroupMembers(group.groupId)
                                    val hasMissingKeys = updatedMembers.any {
                                        it.memberId != group.myMemberId && it.rawChainKeyIn.all { b -> b == 0.toByte() }
                                    }
                                    repository.relayMissingGroupKeys(group.groupId, force = hasMissingKeys)
                                    republishJob.await()
                                    retransmitJob.await()
                                    publishOutboxJob.await()
                                }
                            } else {
                                repository.pollContactIncoming(currentSelectedId)
                            }
                        } else {
                            repository.pollAllContactsIncoming()
                        }
                        repository.flushOutboundPoissonQueue()
                        repository.publishPendingDhtWrites()
                        repository.drainAllOutboxes(force = true)
                        repository.republishUnacknowledgedMessages()
                        if (!retransmitRanInGroup) {
                            repository.retransmitUnconfirmedGroupControls()
                        }
                    } while (hasPendingSync.get())
                } catch (_: Exception) {
                } finally {
                    isSyncRunning.set(false)
                }
            }
        }
    }

    /**
     * Sends an encrypted text message to [targetContactId] (or the active chat), attaching
     * any pending reply reference and configured ephemeral TTL.
     *
     * @param text Plaintext message body to encrypt and transmit.
     * @param targetContactId Optional destination contact or group ID overriding [selectedContactId].
     */
    fun sendMessage(text: String, targetContactId: String? = null) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        if (_selectedContactId.value == null) {
            _selectedContactId.value = contactId
        }
        if (text.isBlank()) return

        val ttl = _ephemeralTtlSeconds.value
        val replyTarget = _replyingToMessage.value
        clearReplyingToMessage()
        val replyEpoch = replyTarget?.seqEpoch
        val replySeq = replyTarget?.seqNum
        viewModelScope.launch {
            withContext(NonCancellable) {
                val group = repository.getGroup(contactId)
                if (group != null) {
                    repository.sendGroupMessage(contactId, text, ttl, replyEpoch, replySeq)
                } else {
                    repository.sendTextMessage(contactId, text, ttl, replyEpoch, replySeq)
                }
            }
        }
    }

    /**
     * Sends an emoji reaction referencing [targetMessage] in a 1-on-1 or group chat.
     *
     * @param targetMessage Message entity being reacted to.
     * @param emoji Emoji reaction string.
     * @param targetContactId Optional destination contact or group ID overriding [selectedContactId].
     */
    fun sendReaction(targetMessage: MessageEntity, emoji: String, targetContactId: String? = null) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        if (_selectedContactId.value == null) {
            _selectedContactId.value = contactId
        }
        viewModelScope.launch(Dispatchers.IO) {
            val group = repository.getGroup(contactId)
            val success = if (group != null) {
                repository.sendGroupReaction(contactId, targetMessage, emoji)
            } else {
                repository.sendReaction(contactId, targetMessage, emoji)
            }
            if (!success) {
                _statusNotification.value = "Failed to send reaction to DHT"
            }
        }
    }

    /**
     * Sends an encrypted offline location pin frame (`0x07`) to a contact or group.
     *
     * @param latitude WGS84 latitude in degrees.
     * @param longitude WGS84 longitude in degrees.
     * @param altitude Altitude in meters.
     * @param accuracy Horizontal accuracy radius in meters.
     * @param note Optional descriptive note attached to the pin.
     * @param targetContactId Optional destination contact or group ID overriding [selectedContactId].
     */
    fun sendLocationPin(
        latitude: Double,
        longitude: Double,
        altitude: Double = 0.0,
        accuracy: Float = 0.0f,
        note: String = "",
        targetContactId: String? = null
    ) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        if (_selectedContactId.value == null) {
            _selectedContactId.value = contactId
        }
        val ttl = _ephemeralTtlSeconds.value
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Sending location pin via DHT..."
            val group = repository.getGroup(contactId)
            val success = if (group != null) {
                repository.sendGroupLocationPin(contactId, latitude, longitude, altitude, accuracy, note, ttl)
            } else {
                repository.sendLocationPin(contactId, latitude, longitude, altitude, accuracy, note, ttl)
            }
            if (success) {
                _statusNotification.value = "Location pin sent"
            } else {
                _statusNotification.value = "Error sending location pin"
            }
        }
    }

    /**
     * Marks all incoming messages for [contactId] as read and attaches a read-receipt bitmap.
     *
     * @param contactId Contact or group identifier whose messages are marked read.
     */
    fun markCurrentChatRead(contactId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.markIncomingMessagesAsRead(contactId)
        }
    }

    /**
     * Encodes and sends a single-frame vector sketch (`0x08`) to a contact or group.
     *
     * @param sketch Vector stroke payload to encode and transmit.
     * @param targetContactId Optional destination contact or group ID overriding [selectedContactId].
     */
    fun sendVectorSketch(
        sketch: org.pqchat.dht.media.VectorSketchCodec.VectorSketch,
        targetContactId: String? = null
    ) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        if (sketch.strokes.isEmpty()) return
        val ttl = _ephemeralTtlSeconds.value
        val replyTarget = _replyingToMessage.value
        clearReplyingToMessage()
        val replyEpoch = replyTarget?.seqEpoch
        val replySeqNum = replyTarget?.seqNum
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Encoding single-frame vector sketch..."
            val group = repository.getGroup(contactId)
            val success = runCatching {
                if (group != null) {
                    repository.sendGroupVectorSketch(contactId, sketch, ttl, replyEpoch, replySeqNum)
                } else {
                    repository.sendVectorSketch(contactId, sketch, ttl, replyEpoch, replySeqNum)
                }
            }.getOrDefault(false)
            _statusNotification.value = if (success) {
                "Vector sketch queued (1 DHT record per recipient)"
            } else {
                "Error: failed to send vector sketch"
            }
        }
    }

    /**
     * Compresses and sends a Markdown micro-document inside a single 900-byte `0x0C` frame.
     *
     * @param title Document title.
     * @param markdownBody Markdown text body to compress.
     * @param targetContactId Optional destination contact or group ID overriding [selectedContactId].
     */
    fun sendCompressedMicroDoc(
        title: String,
        markdownBody: String,
        targetContactId: String? = null
    ) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        if (markdownBody.isBlank()) return
        val ttl = _ephemeralTtlSeconds.value
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Compressing & sending Type 0x0C micro-doc..."
            val group = repository.getGroup(contactId)
            val success = runCatching {
                if (group != null) {
                    repository.sendGroupCompressedMicroDoc(contactId, title.trim(), markdownBody, ttl)
                } else {
                    repository.sendCompressedMicroDoc(contactId, title.trim(), markdownBody, ttl)
                }
            }.getOrDefault(false)
            _statusNotification.value = if (success) {
                "Compressed micro-doc sent in 1 DHT frame"
            } else {
                "Error: micro-doc exceeds single 900 B frame or send failed"
            }
        }
    }

    /**
     * Sends a trusted contact introducer card (`0x0C`) carrying an 864-byte QR handshake payload.
     *
     * @param introducedName Suggested display name for the introduced contact.
     * @param qrPayloadBase64 Base64-encoded 864-byte Alice handshake QR payload.
     * @param targetContactId Optional destination contact ID overriding [selectedContactId].
     */
    fun sendContactIntroducer(
        introducedName: String,
        qrPayloadBase64: String,
        targetContactId: String? = null
    ) {
        val contactId = targetContactId ?: _selectedContactId.value ?: return
        val qrBytes = runCatching {
            android.util.Base64.decode(qrPayloadBase64.trim(), android.util.Base64.DEFAULT)
        }.getOrNull()
        if (qrBytes == null || qrBytes.size != HandshakeManager.QR_DATA_SIZE) {
            _statusNotification.value = "Invalid contact QR payload (expected ${HandshakeManager.QR_DATA_SIZE} B)"
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Packing Trusted Introducer Card (0x0C)..."
            val success = runCatching {
                repository.sendContactIntroducer(contactId, introducedName.trim(), qrBytes)
            }.getOrDefault(false)
            _statusNotification.value = if (success) {
                "Trusted Contact Introducer sent in 1 DHT frame"
            } else {
                "Failed to send Contact Introducer"
            }
        }
    }

    /**
     * Accepts a received contact introducer card by initiating Bob's handshake with its payload.
     *
     * @param introducerData Parsed [org.pqchat.dht.protocol.ContactIntroducerData] payload.
     */
    fun acceptContactIntroducer(introducerData: org.pqchat.dht.protocol.ContactIntroducerData) {
        processBobHandshake(
            qrBytes = introducerData.qrPayload,
            contactName = introducerData.introducedName.ifBlank { "Introduced Contact" }
        )
    }

    /**
     * Retries transmission of an existing outgoing message identified by [messageId].
     *
     * @param messageId Room database message ID to resend.
     */
    fun resendMessage(messageId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Resending message..."
            val success = repository.resendMessage(messageId)
            if (success) {
                _statusNotification.value = "Message sent successfully"
            } else {
                _statusNotification.value = "Failed to send message to DHT"
            }
        }
    }

    /** Returns a reactive flow for a single group poll identified by [pollId]. */
    fun getPollFlow(pollId: String): Flow<org.pqchat.dht.data.db.PollEntity?> =
        repository.getPollFlow(pollId)

    /** Returns a reactive flow of votes recorded for the poll identified by [pollId]. */
    fun getPollVotesFlow(pollId: String): Flow<List<org.pqchat.dht.data.db.PollVoteEntity>> =
        repository.getPollVotesFlow(pollId)

    /** Returns a reactive flow of all polls created inside [groupId]. */
    fun getPollsForGroupFlow(groupId: String): Flow<List<org.pqchat.dht.data.db.PollEntity>> =
        repository.getPollsForGroupFlow(groupId)

    /**
     * Creates and broadcasts a cryptographic group poll (`0x0A`) within [groupId].
     *
     * @param groupId Target group identifier.
     * @param question Poll question text.
     * @param options List of at least two answer choice strings.
     * @param isMultiChoice `true` to allow selecting multiple options.
     * @param durationHours Poll expiration duration in hours.
     */
    fun createGroupPoll(
        groupId: String,
        question: String,
        options: List<String>,
        isMultiChoice: Boolean,
        durationHours: Int = 24
    ) {
        if (question.isBlank() || options.size < 2) return
        viewModelScope.launch(Dispatchers.IO) {
            val pollId = repository.createGroupPoll(
                groupId = groupId,
                question = question.trim(),
                options = options.map { it.trim() },
                isMultiChoice = isMultiChoice,
                durationHours = durationHours
            )
            if (pollId != null) {
                _statusNotification.value = "Group poll created"
            } else {
                _statusNotification.value = "Failed to create group poll"
            }
        }
    }

    /**
     * Casts a vote bitmask on [pollId] inside [groupId] and broadcasts it to the group.
     *
     * @param groupId Target group identifier.
     * @param pollId Poll identifier being voted on.
     * @param selectedBitmask Bitmask of chosen option indices.
     */
    fun voteGroupPoll(
        groupId: String,
        pollId: String,
        selectedBitmask: Int
    ) {
        if (selectedBitmask <= 0) return
        viewModelScope.launch(Dispatchers.IO) {
            val success = repository.voteGroupPoll(
                groupId = groupId,
                pollId = pollId,
                selectedBitmask = selectedBitmask
            )
            if (success) {
                _statusNotification.value = "Vote submitted"
            } else {
                _statusNotification.value = "Failed to submit vote"
            }
        }
    }

    /**
     * Closes a group poll and broadcasts the closure frame (`0x0A` subtype `0x03`) to the group.
     */
    fun closeGroupPoll(
        groupId: String,
        pollId: String
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            val success = repository.closeGroupPoll(groupId = groupId, pollId = pollId)
            if (success) {
                _statusNotification.value = "Group poll closed"
            } else {
                _statusNotification.value = "Failed to close group poll"
            }
        }
    }

    /** Initiates a manual hybrid `ML-KEM-512 + X25519` rekey offer (`0x03`) for the active chat. */
    fun initiateRekey() {
        val contactId = _selectedContactId.value ?: return
        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Initiating ML-KEM key exchange..."
            val success = repository.initiateRekey(contactId)
            if (success) {
                _statusNotification.value = "Sent ML-KEM key exchange offer (Type 0x03)"
            }
        }
    }

    /**
     * Pre-compressed PNG8 image attachment along with its FEC coding plan and budget check.
     *
     * @property bytes Compressed PNG8 image byte array.
     * @property coding Active [AttachmentCoding] redundancy level used for sizing.
     * @property firstWrites Number of initial DHT records required for transmission.
     * @property reservedWrites Total DHT write slots reserved including initial writes and a refresh.
     * @property withinLimit `true` if the attachment fits within chunk/budget constraints.
     */
    data class PreparedImage(
        val bytes: ByteArray,
        val coding: AttachmentCoding,
        val firstWrites: Int,
        val reservedWrites: Int,
        val withinLimit: Boolean
    )

    /**
     * Samples and compresses a gallery image into PNG8, then computes its attachment coding plan.
     *
     * @param openSource Reopens the selected image for bounds and pixel decoding.
     * @return [PreparedImage] ready for budget preview and transmission.
     */
    suspend fun prepareImage(openSource: () -> java.io.InputStream): PreparedImage = withContext(Dispatchers.IO) {
        val maxEdge = settingsManager.imageMaxEdge.value
        val colorCount = settingsManager.imageColorCount.value
        val coding = settingsManager.attachmentCoding.value
        val bytes = org.pqchat.dht.media.Png8Compressor.compressAttachment(
            openSource, maxEdge, colorCount, AttachmentCodingPlan.maxPayloadBytes(coding)
        )
        if (coding == AttachmentCoding.OFF) {
            val chunks = (bytes.size + ChunkingEngine.CHUNK_SIZE - 1) / ChunkingEngine.CHUNK_SIZE
            return@withContext PreparedImage(bytes, coding, chunks, chunks * AttachmentCodingPlan.PUBLISH_ROUNDS, true)
        }
        val plan = AttachmentCodingPlan.create(bytes.size, coding.dataShards, coding.totalShards)
        PreparedImage(bytes, coding, plan?.initialRecords ?: 0, plan?.budgetedRecords ?: 0, plan != null)
    }

    /**
     * Queues a [PreparedImage] for chunked DHT delivery to [contactId].
     *
     * @param contactId Destination contact or group identifier.
     * @param image Pre-compressed [PreparedImage] produced by [prepareImage].
     * @param requirePoisson Schedules this attachment on Poisson ticks independently of the global setting.
     */
    suspend fun sendPreparedImage(
        contactId: String,
        image: PreparedImage,
        requirePoisson: Boolean = false
    ): Boolean = withContext(Dispatchers.IO) {
        if (!image.withinLimit || _selectedContactId.value != contactId) return@withContext false
        val success = repository.sendImagePayload(contactId, image.bytes, image.coding, requirePoisson)
        _statusNotification.value = when {
            !success -> "Image could not be queued. Check the attachment budget and rekey status."
            requirePoisson -> "Image queued for Strict-Poisson delivery"
            else -> "Image queued for delivery"
        }
        success
    }

    /**
     * Alice initiates Handshake:
     * Generates QR code data, begins polling Target_0 on DHT.
     */
    private var aliceHandshakeJob: Job? = null
    private var bobPostSuccessRepublishJob: Job? = null
    private val handshakeRepublishScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Alice initiates Handshake:
     * Generates QR code data, begins polling Target_0 on DHT with an extended window (10 minutes).
     * Sensitive private key sk_A is preserved across corrupted/invalid frames and only wiped on verified key confirmation.
     */
    fun startAliceHandshake(contactName: String = "New Contact") {
        val restoredAttempt = synchronized(restoredPairingLock) { restoredPairingAttempt }
        val aliceInit = HandshakeManager.aliceCreateHandshake()
        _aliceHandshakeState.value = aliceInit
        _isHandshaking.value = true
        transportClient.preWarmTargetAsync(aliceInit.target0)
        val target0Seed = HandshakeManager.computeTarget0Seed(aliceInit.seedInit)
        val fallbackSlots = (1..org.pqchat.dht.protocol.FallbackSlotDerivation.MAX_FALLBACK_SLOTS).map { attempt ->
            HandshakeManager.computeFallbackSlot(aliceInit.seedInit, attempt)
        }
        val initialCoding = settingsManager.attachmentCoding.value
        if (initialCoding != AttachmentCoding.OFF) {
            for (index in 1 until initialCoding.totalShards) {
                transportClient.preWarmTargetAsync(WholeRecordCoding.target(aliceInit.target0, target0Seed, index))
            }
        }

        aliceHandshakeJob?.cancel()
        aliceHandshakeJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                _statusNotification.value = "Waiting for partner to scan QR and PUT to DHT..."
                var attempts = 0
                val maxAttempts = 300 // Extended handshake polling window
                while (_isHandshaking.value && attempts < maxAttempts) {
                    val isLive = !org.pqchat.dht.dht.leaf.DhtLeafNode.isLocalTestbedActive()
                    val delayMs = if (org.pqchat.dht.dht.leaf.DhtLeafNode.isFastTestMode) (if (isLive) 3000L else 1500L) else 2500L
                    delay(delayMs)
                    attempts++
                    if (attempts % 3 == 0) {
                        dhtLeafNode.targetRouteCache.remove(aliceInit.target0)
                    }
                    if (attempts % 4 == 0 && transportClient.getActivePeerCount() < org.pqchat.dht.dht.leaf.DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE) {
                        transportClient.rebootstrap(force = true)
                    }
                    val coding = settingsManager.attachmentCoding.value
                    val getTimeout = if (isLive) 3500L else 2500L
                    var matchedTarget = aliceInit.target0
                    var record = WholeRecordCoding.get(
                        dht = transportClient,
                        baseTarget = aliceInit.target0,
                        baseSeed = target0Seed,
                        discoveryEnabled = true,
                        timeoutMs = getTimeout,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
                        maxMissingProbesBeforeHit = maxOf(2, coding.totalShards - coding.dataShards)
                    )
                    if (record == null && attempts >= 2) {
                        val fb1 = fallbackSlots.getOrNull(0)
                        if (fb1 != null && attempts % 2 == 0) {
                            record = WholeRecordCoding.get(
                                dht = transportClient,
                                baseTarget = fb1.target,
                                baseSeed = fb1.edPrivateKeySeed,
                                discoveryEnabled = true,
                                timeoutMs = getTimeout,
                                packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
                                maxMissingProbesBeforeHit = maxOf(2, coding.totalShards - coding.dataShards)
                            )
                            if (record != null) matchedTarget = fb1.target
                        }
                    }
                    if (record == null && attempts >= 3) {
                        val fb2 = fallbackSlots.getOrNull(1)
                        if (fb2 != null && attempts % 3 == 0) {
                            record = WholeRecordCoding.get(
                                dht = transportClient,
                                baseTarget = fb2.target,
                                baseSeed = fb2.edPrivateKeySeed,
                                discoveryEnabled = true,
                                timeoutMs = getTimeout,
                                packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
                                maxMissingProbesBeforeHit = maxOf(2, coding.totalShards - coding.dataShards)
                            )
                            if (record != null) matchedTarget = fb2.target
                        }
                    }
                    if (record != null) {
                        try {
                            if (record.originalItem == null) {
                                researchTelemetry?.recordAttachmentRecovery(
                                    record.dataShards,
                                    record.totalShards,
                                    record.receivedShards,
                                    record.usedParity
                                )
                            }
                            val session = HandshakeManager.aliceFinalize(
                                skA = aliceInit.skA,
                                pkA = aliceInit.pkA,
                                seedInit = aliceInit.seedInit,
                                frame = record.v,
                                expectedTarget = matchedTarget
                            )

                            org.pqchat.dht.debug.MessageDebugLogger.logIncomingAliceHandshakeFinalize(
                                seq = record.seq,
                                frameSize = record.v.size,
                                decapsulationSuccess = true
                            )

                            val newContactId = restoredAttempt?.peer?.backupContactId ?: UUID.randomUUID().toString()
                            val newContact = ContactEntity(
                                id = newContactId,
                                name = contactName,
                                chainKeyOut = session.chainKeyOut,
                                chainKeyIn = session.chainKeyIn,
                                counterOut = session.counterOut,
                                counterIn = session.counterIn,
                                isInitiator = true,
                                sas = session.sas,
                                fingerprint = session.fingerprint,
                                resyncRootKeyOut = session.resyncRootKeyOut,
                                resyncRootKeyIn = session.resyncRootKeyIn
                            )

                            if (restoredAttempt == null) {
                                repository.addContact(newContact)
                                repository.clearRevocationAfterQrRehandshake(newContact.id)
                            } else {
                                val staged = synchronized(restoredPairingLock) {
                                    if (restoredPairingAttempt !== restoredAttempt || !isActive) {
                                        false
                                    } else {
                                        restoredAttempt.contact?.zeroSensitiveMemory()
                                        restoredAttempt.contact = newContact
                                        true
                                    }
                                }
                                if (!staged) {
                                    newContact.zeroSensitiveMemory()
                                    return@launch
                                }
                            }
                            _aliceHandshakeState.value = null
                            _isHandshaking.value = false
                            _handshakeCompleted.value = HandshakeCompletedState(
                                contactId = newContactId,
                                contactName = contactName,
                                sas = session.sas
                            )
                            _statusNotification.value = "Connected! SAS: ${session.sas}. Post-quantum ratcheting active."
                            break
                        } catch (_: Exception) {
                            // Key confirmation failed or frame corrupted: preserve skA and keep listening
                        }
                    }
                }
                if (_isHandshaking.value) {
                    _statusNotification.value = "Handshake timed out (10 min). Try again."
                    aliceInit.destroySensitiveKeys()
                    _aliceHandshakeState.value = null
                    _isHandshaking.value = false
                }
            } finally {
                target0Seed.fill(0)
                fallbackSlots.forEach { it.zeroSensitiveMemory() }
            }
        }
    }

    /**
     * Bob joins Handshake:
     * Scans QR bytes, encapsulates ML-KEM-512 secret, checks putMutable result,
     * verifies presence in DHT, and sets up periodic republish to DHT at Target_0.
     */
    fun processBobHandshake(
        qrBytes: ByteArray,
        contactName: String = "New Contact",
        intervalMs: Long = 15_000L
    ) {
        if (_restoredPeerForPairing.value != null) return
        val attempt = viewModelScope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
            val attemptScope = this
            _isHandshaking.value = true
            _statusNotification.value = "Encapsulating Post-Quantum secret and sending to DHT..."
            setBobHandshakeStatus(BobHandshakeStatus.SCANNING_QR)

            if (qrBytes.size != HandshakeManager.QR_DATA_SIZE) {
                setBobHandshakeStatus(BobHandshakeStatus.FAILED)
                _isHandshaking.value = false
                _statusNotification.value = "Invalid QR code data size: ${qrBytes.size}, expected ${HandshakeManager.QR_DATA_SIZE}"
                return@launch
            }

            val completed = kotlinx.coroutines.withTimeoutOrNull(10 * 60_000L) {
                var bobResult: HandshakeManager.BobHandshakeResult? = null
                var seedInitCopy: ByteArray? = null
                var transferSeedInitToRetry = false
                try {
                    seedInitCopy = qrBytes.copyOfRange(
                        org.pqchat.dht.crypto.HybridKemEngine.HYBRID_PUBLIC_KEY_SIZE,
                        HandshakeManager.QR_DATA_SIZE
                    )
                    setBobHandshakeStatus(BobHandshakeStatus.ENCAPSULATING)
                    bobResult = HandshakeManager.bobProcessQr(qrBytes)

                    try {
                        val cm = app?.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
                        val isMobile = cm?.getNetworkCapabilities(cm.activeNetwork)
                            ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true
                        transportClient.setAdaptiveK(isMobile)
                    } catch (_: Throwable) {}

                    transportClient.preWarmTarget(bobResult.target0)

                    org.pqchat.dht.debug.MessageDebugLogger.logOutgoingBobHandshake(
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        frameSize = bobResult.frame.size
                    )

                    setBobHandshakeStatus(BobHandshakeStatus.SENDING_DHT)
                    val coding = settingsManager.attachmentCoding.value
                    val primaryOutcome = publishAndVerifyHandshakeSlot(
                        target = bobResult.target0,
                        seed = bobResult.edPrivateKeySeed,
                        frame = bobResult.frame,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        coding = coding,
                        verifyTimeoutMs = 8_000L,
                        retryDelayMs = minOf(1000L, intervalMs),
                        recordTelemetry = true
                    )
                    if (primaryOutcome.isWeakOrShallow) {
                        org.pqchat.dht.debug.SecureLog.w(
                            "BobHandshake",
                            "Primary slot weak/shallow (putAck=${primaryOutcome.putAck}, responded=${primaryOutcome.nodesResponded}, hops=${primaryOutcome.lookupHops}). Refreshing routing table..."
                        )
                        transportClient.rebootstrap(force = true)
                    }

                    var verifiedSlotTarget = if (primaryOutcome.verifiedOk) bobResult.target0 else null
                    var verifiedSlotSeed: ByteArray? = null
                    var verifiedSlotFrame: ByteArray? = null

                    if (verifiedSlotTarget == null) {
                        setBobHandshakeStatus(BobHandshakeStatus.DHT_SENT_UNVERIFIED)
                        val (fb1Slot, fb1Frame) = HandshakeManager.bobBuildFallbackFrame(seedInitCopy, bobResult, 1)
                        val fb1Outcome = publishAndVerifyHandshakeSlot(
                            target = fb1Slot.target,
                            seed = fb1Slot.edPrivateKeySeed,
                            frame = fb1Frame,
                            seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                            coding = coding,
                            verifyTimeoutMs = 6_000L,
                            retryDelayMs = 0L,
                            recordTelemetry = false
                        )
                        if (fb1Outcome.verifiedOk) {
                            verifiedSlotTarget = fb1Slot.target
                            verifiedSlotSeed = fb1Slot.edPrivateKeySeed
                            verifiedSlotFrame = fb1Frame
                            org.pqchat.dht.debug.SecureLog.i("BobHandshake", "Fallback slot #1 verified independently in DHT")
                        } else {
                            fb1Slot.zeroSensitiveMemory()
                        }
                    }

                    if (verifiedSlotTarget == null) {
                        val q = transportClient.lastNodesQueried
                        val r = transportClient.lastNodesResponded
                        val h = transportClient.lastLookupHops
                        val tokens = transportClient.lastTokensReceived
                        val putSent = transportClient.lastPutNodesAttempted
                        val putAck = transportClient.lastPutNodesSucceeded
                        val lastErr = transportClient.lastDhtError
                        val tor = settingsManager.isTorEnabled.value
                        _bobHandshakeDetail.value = if (!primaryOutcome.putSuccess) {
                            "Put failed - retrying (attempt 1) [Q:$q R:$r H:$h T:$tokens P:$putSent A:$putAck Err:${lastErr ?: "none"} Tor:$tor]"
                        } else {
                            "Put weakly replicated - retrying (attempt 1) [Q:$q R:$r H:$h T:$tokens P:$putSent A:$putAck Err:${lastErr ?: "none"} Tor:$tor]"
                        }
                        _statusNotification.value = "Record not yet well-replicated in DHT, retrying in background..."
                        _isHandshaking.value = false
                        setBobHandshakeStatus(BobHandshakeStatus.PUT_FAILED_RETRYING)
                        // The retry belongs to this attempt, outside the initial publication timeout.
                        attemptScope.startBobRepublishLoop(bobResult, seedInitCopy, contactName, intervalMs, coding)
                        transferSeedInitToRetry = true
                        return@withTimeoutOrNull true
                    }

                    _bobHandshakeDetail.value = null
                    setBobHandshakeStatus(BobHandshakeStatus.PLACED_IN_DHT)
                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "GET verified independently in DHT")

                    val newContactId = UUID.randomUUID().toString()
                    val newContact = ContactEntity(
                        id = newContactId,
                        name = contactName,
                        chainKeyOut = bobResult.chainKeyBtoA,
                        chainKeyIn = bobResult.chainKeyAtoB,
                        counterOut = 0,
                        counterIn = 0,
                        isInitiator = false,
                        sas = bobResult.sas,
                        fingerprint = bobResult.fingerprint,
                        resyncRootKeyOut = bobResult.resyncRootBtoA,
                        resyncRootKeyIn = bobResult.resyncRootAtoB
                    )

                    repository.addContact(newContact)
                    repository.clearRevocationAfterQrRehandshake(newContact.id)
                    _isHandshaking.value = false
                    _handshakeCompleted.value = HandshakeCompletedState(
                        contactId = newContactId,
                        contactName = contactName,
                        sas = bobResult.sas
                    )
                    setBobHandshakeStatus(BobHandshakeStatus.AWAITING_ALICE)
                    _statusNotification.value = "Connected! SAS: ${bobResult.sas}. Post-quantum ratcheting active."

                    launchBobPostSuccessRepublish(
                        bobResult = bobResult,
                        coding = coding,
                        extraTarget = verifiedSlotTarget.takeIf { !it.contentEquals(bobResult.target0) },
                        extraSeed = verifiedSlotSeed,
                        extraFrame = verifiedSlotFrame
                    )
                    verifiedSlotSeed?.fill(0)

                    true
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    org.pqchat.dht.debug.SecureLog.e("BobHandshake", "Bob handshake failed (${e.javaClass.simpleName})")
                    _statusNotification.value = "Failed to process QR: ${e.message}"
                    setBobHandshakeStatus(BobHandshakeStatus.FAILED)
                    _isHandshaking.value = false
                    true
                } finally {
                    if (!transferSeedInitToRetry) {
                        bobResult?.destroySensitiveKeys()
                        seedInitCopy?.fill(0)
                    }
                }
            }

            if (completed == null) {
                setBobHandshakeStatus(BobHandshakeStatus.TIMEOUT)
                _isHandshaking.value = false
            }
        }
        // Register before publishing any status, so even an immediate reset cancels the right attempt.
        if (!bobHandshakeJob.compareAndSet(null, attempt)) {
            attempt.cancel()
            org.pqchat.dht.debug.SecureLog.w("BobHandshake", "Bob handshake is already running, ignoring duplicate invocation")
            return
        }
        attempt.invokeOnCompletion { bobHandshakeJob.compareAndSet(attempt, null) }
        attempt.start()
    }

    private data class HandshakeSlotVerifyOutcome(
        val putSuccess: Boolean,
        val verifiedOk: Boolean,
        val isWeakOrShallow: Boolean,
        val putAck: Int,
        val nodesResponded: Int,
        val lookupHops: Int
    )

    private suspend fun enqueueHandshakeShardsAndAwait(
        target: ByteArray,
        seed: ByteArray,
        frame: ByteArray,
        seq: Long,
        coding: AttachmentCoding
    ): Boolean {
        val shards = WholeRecordCoding.encode(
            frame = frame,
            baseTarget = target,
            baseSeed = seed,
            seq = seq,
            dataShards = coding.dataShards,
            totalShards = coding.totalShards
        )
        val canceled = java.util.concurrent.atomic.AtomicBoolean(false)
        val succeeded = java.util.concurrent.atomic.AtomicInteger(0)
        val failed = java.util.concurrent.atomic.AtomicInteger(0)
        val outcome = kotlinx.coroutines.CompletableDeferred<Boolean>()
        return try {
            for (shard in shards) {
                val pair = org.pqchat.dht.crypto.Ed25519Engine.generateKeyPairFromSeed(shard.signingSeed)
                val sig = try {
                    org.pqchat.dht.crypto.Ed25519Engine.sign(
                        shard.signingSeed,
                        org.pqchat.dht.dht.bencode.Bencode.encodeBep44SignData(shard.value, shard.seq, null)
                    )
                } finally {
                    pair.seed.fill(0)
                }
                repository.outboundPoissonQueue.enqueue(
                    org.pqchat.dht.traffic.OutboundPoissonFrame(
                        target = shard.target.copyOf(),
                        payload = shard.value.copyOf(),
                        seq = shard.seq,
                        salt = null,
                        sk = ByteArray(0),
                        skipLocalStore = true,
                        packetClass = org.pqchat.dht.traffic.PacketClass.URGENT_CONTROL,
                        preSignedPublicKey = pair.publicKey,
                        preSignedSig = sig,
                        transportPacketType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
                        beforeSend = { !canceled.get() },
                        onSent = { ok ->
                            if (ok) {
                                if (succeeded.incrementAndGet() >= coding.dataShards) {
                                    outcome.complete(true)
                                }
                            } else if (failed.incrementAndGet() > coding.totalShards - coding.dataShards) {
                                outcome.complete(false)
                            }
                        }
                    )
                )
            }
            outcome.await()
        } catch (ce: CancellationException) {
            canceled.set(true)
            throw ce
        } finally {
            shards.forEach { it.close() }
        }
    }

    private suspend fun publishAndVerifyHandshakeSlot(
        target: ByteArray,
        seed: ByteArray,
        frame: ByteArray,
        seq: Long,
        coding: AttachmentCoding,
        verifyTimeoutMs: Long,
        retryDelayMs: Long,
        recordTelemetry: Boolean,
        republishAttempt: Int = 0
    ): HandshakeSlotVerifyOutcome {
        val tStart = System.currentTimeMillis()
        val publication = if (repository.isStrictPoissonShaping()) {
            WholeRecordCoding.Publication(
                success = enqueueHandshakeShardsAndAwait(target, seed, frame, seq, coding)
            )
        } else {
            WholeRecordCoding.publish(
                dht = transportClient,
                frame = frame,
                baseTarget = target,
                baseSeed = seed,
                seq = seq,
                dataShards = coding.dataShards,
                totalShards = coding.totalShards,
                packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
            )
        }
        val success = publication.success
        val rttMs = System.currentTimeMillis() - tStart
        val putAck = transportClient.lastPutNodesSucceeded
        val putResponded = transportClient.lastNodesResponded
        val putHops = transportClient.lastLookupHops
        val isLive = transportClient.isLastOperationOnLiveNetwork
        org.pqchat.dht.debug.SecureLog.i("BobHandshake", "PUT attempt=$republishAttempt success=$success putAck=$putAck rtt=${rttMs}ms")
        if (recordTelemetry) {
            researchTelemetry?.recordPacketEvent(
                role = if (republishAttempt == 0) org.pqchat.dht.research.PacketRole.FIRST_SEND else org.pqchat.dht.research.PacketRole.OWN_REPUBLISH,
                target = target,
                seqNum = 0L,
                payloadBytes = frame.size,
                rttMs = rttMs,
                nodesQueried = transportClient.lastNodesQueried,
                nodesResponded = putResponded,
                lookupHops = putHops,
                success = success,
                republishAttempt = republishAttempt
            )
        }
        if (!success) {
            return HandshakeSlotVerifyOutcome(
                putSuccess = false,
                verifiedOk = false,
                isWeakOrShallow = true,
                putAck = putAck,
                nodesResponded = putResponded,
                lookupHops = putHops
            )
        }

        if (republishAttempt == 0 && recordTelemetry) {
            setBobHandshakeStatus(BobHandshakeStatus.DHT_SENT_UNVERIFIED)
            setBobHandshakeStatus(BobHandshakeStatus.VERIFYING_DHT)
        }

        // Bypass locally cached PUT-ACK peer shortcuts so verification reflects public DHT reachability.
        if (!DhtLeafNode.isTestLoopbackMode) {
            transportClient.clearTargetShortcuts(target)
        }
        var verified = WholeRecordCoding.get(
            dht = transportClient,
            baseTarget = target,
            baseSeed = seed,
            discoveryEnabled = true,
            timeoutMs = verifyTimeoutMs,
            packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
            maxMissingProbesBeforeHit = maxOf(2, coding.totalShards - coding.dataShards)
        )
        if (verified == null && retryDelayMs > 0L) {
            delay(retryDelayMs)
            if (!DhtLeafNode.isTestLoopbackMode) {
                transportClient.clearTargetShortcuts(target)
            }
            verified = WholeRecordCoding.get(
                dht = transportClient,
                baseTarget = target,
                baseSeed = seed,
                discoveryEnabled = true,
                timeoutMs = verifyTimeoutMs,
                packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE,
                maxMissingProbesBeforeHit = maxOf(2, coding.totalShards - coding.dataShards)
            )
        }

        val isGetLive = transportClient.isLastOperationOnLiveNetwork
        val verifiedResponded = verified?.nodesResponded ?: transportClient.lastNodesResponded
        val verifiedHops = verified?.lookupHops ?: transportClient.lastLookupHops
        val isShallowFalsePositive = !publication.directDeliveryConfirmed && isGetLive &&
            verified != null &&
            verifiedResponded <= 1 &&
            putAck <= 1
        val isWeakPut = !publication.directDeliveryConfirmed && isLive &&
            (putAck <= 1 || putResponded <= 2 || putHops <= 1)

        return HandshakeSlotVerifyOutcome(
            putSuccess = true,
            verifiedOk = verified != null && !isShallowFalsePositive,
            isWeakOrShallow = isShallowFalsePositive || isWeakPut,
            putAck = putAck,
            nodesResponded = verifiedResponded,
            lookupHops = verifiedHops
        )
    }

    private fun launchBobPostSuccessRepublish(
        bobResult: HandshakeManager.BobHandshakeResult,
        coding: AttachmentCoding,
        extraTarget: ByteArray? = null,
        extraSeed: ByteArray? = null,
        extraFrame: ByteArray? = null
    ) {
        if (DhtLeafNode.isTestLoopbackMode) return
        val target0Copy = bobResult.target0.copyOf()
        val frameCopy = bobResult.frame.copyOf()
        val edPrivateKeySeedCopy = bobResult.edPrivateKeySeed.copyOf()
        val extraTargetCopy = extraTarget?.copyOf()
        val extraSeedCopy = extraSeed?.copyOf()
        val extraFrameCopy = extraFrame?.copyOf()
        bobPostSuccessRepublishJob?.cancel()
        bobPostSuccessRepublishJob = handshakeRepublishScope.launch {
            try {
                val delays = if (DhtLeafNode.isFastTestMode) {
                    listOf(2000L, 5000L, 9000L, 14000L, 20000L, 30000L)
                } else {
                    listOf(3000L, 8000L, 15000L, 25000L, 40000L, 60000L)
                }
                for ((idx, delayMs) in delays.withIndex()) {
                    delay(delayMs)
                    val extraSeq = DhtClient.DEFAULT_MUTABLE_SEQ + (idx + 1).toLong()
                    if (repository.isStrictPoissonShaping()) {
                        enqueueHandshakeShardsAndAwait(target0Copy, edPrivateKeySeedCopy, frameCopy, extraSeq, coding)
                        if (extraTargetCopy != null && extraSeedCopy != null && extraFrameCopy != null) {
                            enqueueHandshakeShardsAndAwait(extraTargetCopy, extraSeedCopy, extraFrameCopy, extraSeq, coding)
                        }
                    } else {
                        WholeRecordCoding.put(
                            dht = transportClient,
                            frame = frameCopy,
                            baseTarget = target0Copy,
                            baseSeed = edPrivateKeySeedCopy,
                            seq = extraSeq,
                            dataShards = coding.dataShards,
                            totalShards = coding.totalShards,
                            packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                        )
                        if (extraTargetCopy != null && extraSeedCopy != null && extraFrameCopy != null) {
                            WholeRecordCoding.put(
                                dht = transportClient,
                                frame = extraFrameCopy,
                                baseTarget = extraTargetCopy,
                                baseSeed = extraSeedCopy,
                                seq = extraSeq,
                                dataShards = coding.dataShards,
                                totalShards = coding.totalShards,
                                packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                            )
                        }
                    }
                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "Background extra republish #${idx + 1} sent")
                }
            } catch (_: Exception) {
            } finally {
                java.util.Arrays.fill(edPrivateKeySeedCopy, 0.toByte())
                extraSeedCopy?.fill(0)
            }
        }
    }

    private fun CoroutineScope.startBobRepublishLoop(
        bobResult: HandshakeManager.BobHandshakeResult,
        seedInitCopy: ByteArray,
        contactName: String = "New Contact",
        intervalMs: Long = 15_000L,
        coding: AttachmentCoding = settingsManager.attachmentCoding.value
    ) {
        val effectiveIntervalMs = if (DhtLeafNode.isFastTestMode) minOf(intervalMs, 3_000L) else intervalMs
        val initialBackoffs = listOf(
            minOf(effectiveIntervalMs, 3_000L),
            minOf(effectiveIntervalMs, 5_000L),
            minOf(effectiveIntervalMs, 8_000L)
        )
        // Enter the cleanup block even if reset cancelled the parent at the retry transition.
        launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                var republishCount = 0
                while (isActive && republishCount < 40) {
                    val waitMs = initialBackoffs.getOrElse(republishCount) { effectiveIntervalMs }
                    delay(waitMs)
                    if (!isActive) break
                    republishCount++
                    if (transportClient.getActivePeerCount() < 16) {
                        transportClient.rebootstrap(force = true)
                    }
                    val repSeq = DhtClient.DEFAULT_MUTABLE_SEQ + republishCount.toLong()
                    val primaryOutcome = publishAndVerifyHandshakeSlot(
                        target = bobResult.target0,
                        seed = bobResult.edPrivateKeySeed,
                        frame = bobResult.frame,
                        seq = repSeq,
                        coding = coding,
                        verifyTimeoutMs = 5_000L,
                        retryDelayMs = 0L,
                        recordTelemetry = true,
                        republishAttempt = republishCount
                    )
                    var verifiedTarget = if (primaryOutcome.verifiedOk) bobResult.target0 else null
                    var verifiedSeed: ByteArray? = null
                    var verifiedFrame: ByteArray? = null

                    if (verifiedTarget == null) {
                        val maxFbAttempt = if (republishCount >= 2) {
                            org.pqchat.dht.protocol.FallbackSlotDerivation.MAX_FALLBACK_SLOTS
                        } else {
                            1
                        }
                        for (fbAttempt in 1..maxFbAttempt) {
                            val (fbSlot, fbFrame) = HandshakeManager.bobBuildFallbackFrame(seedInitCopy, bobResult, fbAttempt)
                            val fbOutcome = publishAndVerifyHandshakeSlot(
                                target = fbSlot.target,
                                seed = fbSlot.edPrivateKeySeed,
                                frame = fbFrame,
                                seq = repSeq,
                                coding = coding,
                                verifyTimeoutMs = 5_000L,
                                retryDelayMs = 0L,
                                recordTelemetry = false,
                                republishAttempt = republishCount
                            )
                            if (fbOutcome.verifiedOk) {
                                verifiedTarget = fbSlot.target
                                verifiedSeed = fbSlot.edPrivateKeySeed
                                verifiedFrame = fbFrame
                                org.pqchat.dht.debug.SecureLog.i("BobHandshake", "Fallback slot #$fbAttempt verified on republish attempt=$republishCount")
                                break
                            } else {
                                fbSlot.zeroSensitiveMemory()
                            }
                        }
                    } else if (primaryOutcome.isWeakOrShallow) {
                        transportClient.rebootstrap(force = true)
                    }

                    if (verifiedTarget != null) {
                        _bobHandshakeDetail.value = null
                        setBobHandshakeStatus(BobHandshakeStatus.PLACED_IN_DHT)
                        val newContactId = UUID.randomUUID().toString()
                        val newContact = ContactEntity(
                            id = newContactId,
                            name = contactName,
                            chainKeyOut = bobResult.chainKeyBtoA,
                            chainKeyIn = bobResult.chainKeyAtoB,
                            counterOut = 0,
                            counterIn = 0,
                            isInitiator = false,
                            sas = bobResult.sas,
                            fingerprint = bobResult.fingerprint,
                            resyncRootKeyOut = bobResult.resyncRootBtoA,
                            resyncRootKeyIn = bobResult.resyncRootAtoB
                        )
                        repository.addContact(newContact)
                        repository.clearRevocationAfterQrRehandshake(newContact.id)
                        _isHandshaking.value = false
                        _handshakeCompleted.value = HandshakeCompletedState(
                            contactId = newContactId,
                            contactName = contactName,
                            sas = bobResult.sas
                        )
                        setBobHandshakeStatus(BobHandshakeStatus.AWAITING_ALICE)
                        _statusNotification.value = "Connected! SAS: ${bobResult.sas}. Post-quantum ratcheting active."
                        launchBobPostSuccessRepublish(
                            bobResult = bobResult,
                            coding = coding,
                            extraTarget = verifiedTarget.takeIf { !it.contentEquals(bobResult.target0) },
                            extraSeed = verifiedSeed,
                            extraFrame = verifiedFrame
                        )
                        verifiedSeed?.fill(0)
                        break
                    } else {
                        val q = transportClient.lastNodesQueried
                        val r = transportClient.lastNodesResponded
                        val h = transportClient.lastLookupHops
                        val tokens = transportClient.lastTokensReceived
                        val putSent = transportClient.lastPutNodesAttempted
                        val putAck = transportClient.lastPutNodesSucceeded
                        val lastErr = transportClient.lastDhtError
                        val tor = settingsManager.isTorEnabled.value
                        val attempt = republishCount + 1
                        _bobHandshakeDetail.value = "Put failed - retrying (attempt $attempt) [Q:$q R:$r H:$h T:$tokens P:$putSent A:$putAck Err:${lastErr ?: "none"} Tor:$tor]"
                        setBobHandshakeStatus(BobHandshakeStatus.PUT_FAILED_RETRYING)
                    }
                }
                if (isActive && _bobHandshakeStatus.value != BobHandshakeStatus.AWAITING_ALICE && _bobHandshakeStatus.value != BobHandshakeStatus.PLACED_IN_DHT) {
                    setBobHandshakeStatus(BobHandshakeStatus.TIMEOUT)
                    _statusNotification.value = "Handshake timed out (republish limit reached). Try again."
                }
            } finally {
                seedInitCopy.fill(0)
                bobResult.destroySensitiveKeys()
            }
        }
    }

    /** Enables or disables the persistent foreground polling service via [pollingScheduler]. */
    fun setForegroundServiceEnabled(enabled: Boolean) {
        pollingScheduler.setForegroundServiceEnabled(enabled)
    }

    /**
     * Persists the SAS verification status for [contactId].
     *
     * @param contactId Contact identifier to update.
     * @param isVerified `true` to mark the contact's SAS fingerprint as verified.
     */
    fun setContactVerified(contactId: String, isVerified: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.setContactVerified(contactId, isVerified)
        }
    }

    /**
     * Toggles the SAS verification status of [contactId] based on [currentVerified].
     *
     * @param contactId Contact identifier to update.
     * @param currentVerified Current verification flag before toggling.
     */
    fun toggleContactVerified(contactId: String, currentVerified: Boolean) {
        setContactVerified(contactId, !currentVerified)
    }

    /**
     * Updates the display alias of [contactId] in Room storage if [newName] is non-blank.
     *
     * @param contactId Contact identifier to rename.
     * @param newName New display name.
     */
    fun updateContactName(contactId: String, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            repository.updateContactName(contactId, trimmed)
        }
    }

    /**
     * Finalizes a completed handshake as verified (committing a staged restored-peer pairing
     * if applicable), selects the conversation, and resets handshake state.
     *
     * @param contactId Newly paired or restored contact identifier.
     * @return `true` if verification and persistence succeeded.
     */
    suspend fun confirmHandshakeAndVerify(contactId: String): Boolean {
        val restored = synchronized(restoredPairingLock) { restoredPairingAttempt }
        if (restored != null) {
            val contact = synchronized(restoredPairingLock) {
                if (restoredPairingAttempt !== restored) return@synchronized null
                restored.contact?.takeIf { it.id == contactId }?.also { restored.contact = null }
            } ?: return false
            val completed = try {
                withContext(Dispatchers.IO) {
                    repository.completeRestoredPeerPairing(contact.copy(isVerified = true))
                }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                false
            } finally {
                contact.zeroSensitiveMemory()
            }
            if (!completed) {
                resetHandshakeState(keepRestoredPeer = true)
                _statusNotification.value = "Could not save this verified pairing. Return to your contacts and try again."
                return false
            }
            repository.clearRevocationAfterQrRehandshake(contactId)
        } else {
            withContext(Dispatchers.IO) { repository.setContactVerified(contactId, true) }
        }
        _selectedContactId.value = contactId
        resetHandshakeState()
        return true
    }

    /**
     * Opens a newly completed contact session without marking its SAS fingerprint as verified.
     *
     * @param contactId Contact identifier to open.
     */
    fun confirmHandshakeWithoutVerification(contactId: String) {
        if (_restoredPeerForPairing.value != null) return
        _selectedContactId.value = contactId
        resetHandshakeState()
    }

    /**
     * Cancels active foreground handshake coroutines, zeroes ephemeral Alice handshake keys,
     * and clears UI handshake state while preserving any background Bob republish job.
     *
     * @param keepRestoredPeer `true` to retain a pending restored-peer pairing target on retry.
     */
    fun resetHandshakeState(keepRestoredPeer: Boolean = false) {
        aliceHandshakeJob?.cancel()
        aliceHandshakeJob = null
        bobHandshakeJob.getAndSet(null)?.cancel()
        // bobPostSuccessRepublishJob is preserved across resetHandshakeState to complete background replica refreshes for Alice
        _bobHandshakeDetail.value = null
        setBobHandshakeStatus(BobHandshakeStatus.IDLE)
        _aliceHandshakeState.value?.destroySensitiveKeys()
        _aliceHandshakeState.value = null
        _isHandshaking.value = false
        _handshakeCompleted.value = null
        _statusNotification.value = null
        synchronized(restoredPairingLock) {
            restoredPairingAttempt?.contact?.zeroSensitiveMemory()
            val peer = _restoredPeerForPairing.value.takeIf { keepRestoredPeer }
            restoredPairingAttempt = peer?.let(::RestoredPairingAttempt)
            _restoredPeerForPairing.value = peer
        }
    }

    /** Dismisses the currently displayed transient status notification banner. */
    fun dismissNotification() {
        _statusNotification.value = null
    }

    /** Push-to-talk audio recorder capturing PCM16 frames for LPC-10 voice notes. */
    val voiceRecorder = org.pqchat.dht.media.voice.VoiceRecorder(viewModelScope)

    /** Audio player decoding and playing received LPC-10 micro-voice notes. */
    val voicePlayer = org.pqchat.dht.media.voice.VoicePlayer(viewModelScope)

    private val _isRecordingVoice = MutableStateFlow(false)

    /** `true` while push-to-talk voice recording is actively capturing audio. */
    val isRecordingVoice: StateFlow<Boolean> = _isRecordingVoice.asStateFlow()

    private val _recordingAmplitude = MutableStateFlow(0f)

    /** Live normalized microphone amplitude emitted during voice recording. */
    val recordingAmplitude: StateFlow<Float> = _recordingAmplitude.asStateFlow()

    private val _recordingDurationMs = MutableStateFlow(0)

    /** Elapsed recording duration in milliseconds for the current voice note. */
    val recordingDurationMs: StateFlow<Int> = _recordingDurationMs.asStateFlow()

    private val _recordingBytesCount = MutableStateFlow(0)

    /** Estimated encoded LPC-10 payload byte size for the current recording. */
    val recordingBytesCount: StateFlow<Int> = _recordingBytesCount.asStateFlow()

    private val _recordingFramesCount = MutableStateFlow(1)

    /** Estimated number of `0x09` DHT frames (`1..3`) required for the current recording. */
    val recordingFramesCount: StateFlow<Int> = _recordingFramesCount.asStateFlow()

    private val _voiceMaxFrames = MutableStateFlow(3)

    /** User-configured maximum frame budget (`1..3`) for push-to-talk voice recordings. */
    val voiceMaxFrames: StateFlow<Int> = _voiceMaxFrames.asStateFlow()

    private val _playingMessageId = MutableStateFlow<Long?>(null)

    /** Room ID of the voice note message currently playing, or `null` when idle. */
    val playingMessageId: StateFlow<Long?> = _playingMessageId.asStateFlow()

    private val _playbackProgress = MutableStateFlow(0f)

    /** Normalized playback progress in `[0f, 1f]` for the currently playing voice note. */
    val playbackProgress: StateFlow<Float> = _playbackProgress.asStateFlow()

    /**
     * Sets the maximum DHT frame count (`1..3`) permitted for push-to-talk voice notes.
     *
     * @param maxFrames Desired maximum frame budget, clamped to `1..3`.
     */
    fun setVoiceMaxFrames(maxFrames: Int) {
        _voiceMaxFrames.value = maxFrames.coerceIn(1, 3)
    }

    /**
     * Begins push-to-talk microphone capture up to [maxFrames] LPC-10 segments.
     *
     * @param maxFrames Maximum number of `0x09` DHT frames allowed for this recording.
     * @return `true` if audio recording started successfully.
     */
    fun startVoiceRecording(maxFrames: Int = _voiceMaxFrames.value): Boolean {
        if (_isRecordingVoice.value) return false
        _recordingDurationMs.value = 0
        _recordingBytesCount.value = 0
        _recordingFramesCount.value = 1
        _recordingAmplitude.value = 0f

        val started = voiceRecorder.startRecording(
            maxFrames = maxFrames,
            hasReply = _replyingToMessage.value != null,
            onAmplitude = { amp ->
                _recordingAmplitude.value = amp
            },
            onProgress = { dur, bytes, frames ->
                _recordingDurationMs.value = dur
                _recordingBytesCount.value = bytes
                _recordingFramesCount.value = frames
            },
            onAutoStop = { autoResult ->
                stopAndSendVoiceRecording(cancel = false, preStoppedResult = autoResult)
            }
        )

        if (started) {
            _isRecordingVoice.value = true
        }
        return started
    }

    /**
     * Stops active voice recording and either discards it or encodes it via LPC-10 and sends
     * the resulting `0x09` voice note frames to the selected chat.
     *
     * @param cancel `true` to discard the recording without sending.
     * @param preStoppedResult Optional recording result provided when auto-stopped at frame limit.
     */
    fun stopAndSendVoiceRecording(
        cancel: Boolean = false,
        preStoppedResult: org.pqchat.dht.media.voice.VoiceRecorder.RecordingResult? = null
    ) {
        if (!_isRecordingVoice.compareAndSet(true, false)) return
        _recordingAmplitude.value = 0f

        if (cancel) {
            voiceRecorder.cancel()
            _statusNotification.value = "Voice note discarded"
            return
        }

        val result = if (preStoppedResult != null) {
            voiceRecorder.consumePendingAutoStopResult()
            preStoppedResult
        } else {
            voiceRecorder.stop()
        }
        if (result == null || result.pcm16Samples.isEmpty()) {
            _statusNotification.value = "No audio recorded"
            return
        }

        val contactId = _selectedContactId.value ?: return
        val ttl = _ephemeralTtlSeconds.value
        val replyTarget = _replyingToMessage.value
        clearReplyingToMessage()
        val replyEpoch = replyTarget?.seqEpoch
        val replySeq = replyTarget?.seqNum
        val maxSeg = if (replyEpoch != null && replySeq != null) {
            org.pqchat.dht.crypto.BinaryFrameCodec.T9_MAX_VOICE_SIZE_WITH_REPLY
        } else {
            org.pqchat.dht.crypto.BinaryFrameCodec.T9_MAX_VOICE_SIZE
        }

        viewModelScope.launch(Dispatchers.IO) {
            _statusNotification.value = "Compressing voice note (LPC-10 / 1280 bps)..."
            val voiceBytes = org.pqchat.dht.media.voice.VoiceCodec.encode(result.pcm16Samples)
            val frames = ((voiceBytes.size + maxSeg - 1) / maxSeg).coerceIn(1, 3)
            _statusNotification.value = "Sending PTT voice note (${voiceBytes.size} B • $frames frame${if (frames > 1) "s" else ""}) to DHT..."

            val group = repository.getGroup(contactId)
            val success = if (group != null) {
                repository.sendGroupVoiceNote(contactId, voiceBytes, result.durationMs, ttl, replyEpoch, replySeq)
            } else {
                repository.sendVoiceNote(contactId, voiceBytes, result.durationMs, ttl, replyEpoch, replySeq)
            }

            if (success) {
                _statusNotification.value = "PTT voice note sent ($frames DHT frame${if (frames > 1) "s" else ""})"
            } else {
                _statusNotification.value = "Failed to send voice note to DHT"
            }
        }
    }

    /**
     * Starts or toggles playback of a received or sent LPC-10 voice note.
     *
     * @param messageId Room message ID of the voice note being played.
     * @param voiceBytes Encoded LPC-10 voice payload bytes.
     */
    fun playVoiceNote(messageId: Long, voiceBytes: ByteArray) {
        if (_playingMessageId.value == messageId) {
            stopVoiceNote()
            return
        }
        _playingMessageId.value = messageId
        _playbackProgress.value = 0f
        voicePlayer.play(
            voiceBytes = voiceBytes,
            onProgress = { prog ->
                _playbackProgress.value = prog
            },
            onCompletion = {
                _playingMessageId.value = null
                _playbackProgress.value = 0f
            }
        )
    }

    /** Stops active voice note playback and resets playback progress state. */
    fun stopVoiceNote() {
        voicePlayer.stop()
        _playingMessageId.value = null
        _playbackProgress.value = 0f
    }

    override fun onCleared() {
        super.onCleared()
        voiceRecorder.cancel()
        voicePlayer.stop()
        bobPostSuccessRepublishJob?.cancel()
        bobPostSuccessRepublishJob = null
        handshakeRepublishScope.cancel()
        resetHandshakeState()
        if (app == null) {
            transportClient.stop()
            trafficGenerator.stop()
            pollingScheduler.stop()
        }
    }
}
