package org.pqchat.dht.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.pqchat.dht.crypto.CryptoUtils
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

class ChatViewModel @JvmOverloads constructor(
    application: Application,
    customDhtLeafNode: DhtLeafNode? = null,
    customRepository: ChatRepository? = null
) : AndroidViewModel(application) {

    private val app = application as? org.pqchat.dht.PQChatApplication
    private val database = app?.database ?: AppDatabase.getInstance(application)
    val dhtLeafNode = customDhtLeafNode ?: app?.dhtLeafNode ?: DhtLeafNode(nodeCacheDao = database.dhtNodeCacheDao())
    val transportClient: org.pqchat.dht.dht.leaf.DhtClient = customDhtLeafNode ?: app?.dualStackClient ?: dhtLeafNode
    val settingsManager = app?.settingsManager ?: org.pqchat.dht.data.settings.AppSettingsManager(application)
    val repository = customRepository ?: app?.repository ?: ChatRepository(database, transportClient, settingsManager = settingsManager)
    val trafficGenerator = app?.trafficGenerator ?: PoissonTrafficGenerator(
        transportClient,
        pendingAckQueue = repository.pendingAckQueue,
        blindRepublishPool = repository.blindRepublishPool,
        outboundPoissonQueue = repository.outboundPoissonQueue,
        crowdsourcedRepublishEnabledProvider = { settingsManager.isCrowdsourcedRepublishEnabled.value },
        readReceiptsEnabledProvider = { settingsManager.isReadReceiptsEnabled.value },
        strictShapingEnabled = repository::isStrictPoissonShaping,
        recordCodingProvider = { settingsManager.attachmentCoding.value }
    )
    val pollingScheduler = app?.pollingScheduler ?: org.pqchat.dht.service.PollingScheduler(
        application,
        repository,
        transportClient,
        settingsManager
    )
    val pollingManager = pollingScheduler.pollingManager

    val resourceProfiler: org.pqchat.dht.debug.AndroidResourceProfiler =
        app?.resourceProfiler ?: org.pqchat.dht.debug.AndroidResourceProfiler(
            context = application,
            dhtClient = transportClient,
            pollingManager = pollingManager,
            trafficGenerator = trafficGenerator
        )

    val isProfiling: StateFlow<Boolean> = resourceProfiler.isProfiling
    val profileSampleCount: StateFlow<Int> = resourceProfiler.sampleCount
    val latestResourceSample: StateFlow<org.pqchat.dht.debug.AndroidResourceProfiler.ResourceSample?> = resourceProfiler.latestSample

    fun startProfilingSession(label: String) {
        resourceProfiler.startSession(label)
    }

    fun stopProfilingSession() {
        resourceProfiler.stopSession()
    }

    fun clearProfilingSamples() {
        resourceProfiler.clearSamples()
    }

    fun exportProfilingCsvFile(): java.io.File {
        return resourceProfiler.exportToCsvFile()
    }

    val contacts: StateFlow<List<ContactEntity>> = repository.getAllContactsFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    val restoredPeers = repository.getRestoredPeersFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    val groups: StateFlow<List<GroupEntity>> = repository.getAllGroupsFlow()
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    fun getGroupMembersFlow(groupId: String): Flow<List<GroupMemberEntity>> =
        repository.getGroupMembersFlow(groupId)

    private val _selectedContactId = MutableStateFlow<String?>(null)
    val selectedContactId: StateFlow<String?> = _selectedContactId.asStateFlow()

    private val _replyingToMessage = MutableStateFlow<MessageEntity?>(null)
    val replyingToMessage: StateFlow<MessageEntity?> = _replyingToMessage.asStateFlow()

    fun setReplyingToMessage(message: MessageEntity?) {
        _replyingToMessage.value = message
    }

    fun clearReplyingToMessage() {
        _replyingToMessage.value = null
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val messages: StateFlow<List<MessageEntity>> = _selectedContactId
        .flatMapLatest { id ->
            if (id != null) repository.getMessagesFlow(id)
            else flowOf(emptyList())
        }
        .stateIn(viewModelScope, SharingStarted.Lazily, emptyList())

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val isRekeyInProgress: StateFlow<Boolean> = _selectedContactId
        .flatMapLatest { id ->
            if (id != null) repository.isRekeyPendingFlow(id)
            else flowOf(false)
        }
        .stateIn(viewModelScope, SharingStarted.Lazily, false)

    val verifiedRevocationAlerts: StateFlow<Map<String, KeyRevocationManager.VerifiedRevocationAlert>> =
        repository.verifiedRevocationAlerts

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

    val imageDownloadProgress: StateFlow<Map<String, ChatRepository.ImageDownloadProgress>> = repository.imageDownloadProgress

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
    val dhtPeerCount: StateFlow<Int> = _dhtPeerCount.asStateFlow()

    val pollingState = pollingManager.currentState
    val nextPollInMs = pollingManager.nextPollInMs
    val isSyncing = pollingManager.isSyncing

    val isForegroundServiceEnabled = settingsManager.isForegroundServiceEnabled

    private val _aliceHandshakeState = MutableStateFlow<HandshakeManager.AliceInitResult?>(null)
    val aliceHandshakeState: StateFlow<HandshakeManager.AliceInitResult?> = _aliceHandshakeState.asStateFlow()

    data class HandshakeCompletedState(
        val contactId: String,
        val contactName: String,
        val sas: String
    )

    private val _handshakeCompleted = MutableStateFlow<HandshakeCompletedState?>(null)
    val handshakeCompleted: StateFlow<HandshakeCompletedState?> = _handshakeCompleted.asStateFlow()

    private class RestoredPairingAttempt(val peer: RestoredPeer) {
        var contact: ContactEntity? = null
    }

    private val restoredPairingLock = Any()
    private var restoredPairingAttempt: RestoredPairingAttempt? = null
    private val _restoredPeerForPairing = MutableStateFlow<RestoredPeer?>(null)
    val restoredPeerForPairing = _restoredPeerForPairing.asStateFlow()

    private val isBobHandshakeProcessing = java.util.concurrent.atomic.AtomicBoolean(false)

    private val _bobHandshakeDetail = MutableStateFlow<String?>(null)
    val bobHandshakeDetail: StateFlow<String?> = _bobHandshakeDetail.asStateFlow()

    private val _bobHandshakeStatus = MutableStateFlow(BobHandshakeStatus.IDLE)
    val bobHandshakeStatus: StateFlow<BobHandshakeStatus> = _bobHandshakeStatus.asStateFlow()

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
    val isHandshaking: StateFlow<Boolean> = _isHandshaking.asStateFlow()

    private val _statusNotification = MutableStateFlow<String?>(null)
    val statusNotification: StateFlow<String?> = _statusNotification.asStateFlow()

    val themeMode: StateFlow<org.pqchat.dht.data.settings.ThemeMode> = settingsManager.themeMode
    val isSendOnEnterEnabled: StateFlow<Boolean> = settingsManager.isSendOnEnterEnabled
    val intervalForegroundChat: StateFlow<Long> = settingsManager.intervalForegroundChat
    val intervalAppActive: StateFlow<Long> = settingsManager.intervalAppActive
    val intervalBackgroundIdle: StateFlow<Long> = settingsManager.intervalBackgroundIdle
    val intervalDozeSleep: StateFlow<Long> = settingsManager.intervalDozeSleep

    val intervalRepublishTier1: StateFlow<Long> = settingsManager.intervalRepublishTier1
    val intervalRepublishTier2: StateFlow<Long> = settingsManager.intervalRepublishTier2
    val intervalRepublishTier3: StateFlow<Long> = settingsManager.intervalRepublishTier3
    val republishMaxTtl: StateFlow<Long> = settingsManager.republishMaxTtl

    val imageMaxEdge: StateFlow<Int> = settingsManager.imageMaxEdge
    val imageColorCount: StateFlow<Int> = settingsManager.imageColorCount

    val isCrowdsourcedRepublishEnabled: StateFlow<Boolean> = settingsManager.isCrowdsourcedRepublishEnabled
    val isTorEnabled: StateFlow<Boolean> = settingsManager.isTorEnabled
    val isBiometricLockEnabled: StateFlow<Boolean> = settingsManager.isBiometricLockEnabled
    val isAppLockPinSet: StateFlow<Boolean> = settingsManager.isAppLockPinSet
    val isDuressPinSet: StateFlow<Boolean> = settingsManager.isDuressPinSet
    val isDuressActive: StateFlow<Boolean> = settingsManager.isDuressActive
    val isStrictPoissonShapingEnabled: StateFlow<Boolean> = settingsManager.isStrictPoissonShapingEnabled
    val isReadReceiptsEnabled: StateFlow<Boolean> = settingsManager.isReadReceiptsEnabled
    val torState: StateFlow<org.pqchat.dht.network.tor.TorState> =
        app?.embeddedTorManager?.state ?: MutableStateFlow(org.pqchat.dht.network.tor.TorState.Disconnected)

    fun setTorEnabled(enabled: Boolean) {
        settingsManager.setTorEnabled(enabled)
    }

    fun setReadReceiptsEnabled(enabled: Boolean) {
        settingsManager.setReadReceiptsEnabled(enabled)
    }

    fun setBiometricLockEnabled(enabled: Boolean) {
        settingsManager.setBiometricLockEnabled(enabled)
    }

    fun setAppLockPin(pin: String?) {
        settingsManager.setAppLockPin(pin)
    }

    fun setDuressPin(pin: String?) {
        settingsManager.setDuressPin(pin)
    }

    fun verifyPin(pin: String): org.pqchat.dht.data.settings.PinAuthResult {
        return settingsManager.verifyPin(pin)
    }

    fun triggerDuressMode() {
        runCatching {
            kotlinx.coroutines.runBlocking(Dispatchers.IO) {
                kotlinx.coroutines.withTimeoutOrNull(2000L) {
                    repository.triggerSafetyCanary(org.pqchat.dht.crypto.BinaryFrameCodec.CANARY_REASON_DURESS_PIN)
                }
            }
        }
        org.pqchat.dht.crypto.KeystoreCrypto.deleteMasterKey()
        settingsManager.setDuressActive(true)
    }

    fun clearDuressActive() {
        settingsManager.clearDuressActive()
    }

    // Offline Shamir's Secret Sharing (k=2, n=3 over GF(256)) Identity Recovery
    val masterIdentityFingerprint: StateFlow<String> = settingsManager.masterIdentityFingerprint

    fun generateShamirRecoveryShares(): List<org.pqchat.dht.crypto.ShamirSecretSharing.Share> {
        val seed = settingsManager.getOrCreateMasterIdentitySeed()
        return try {
            org.pqchat.dht.crypto.ShamirSecretSharing.splitMasterIdentitySeed(seed)
        } finally {
            seed.fill(0)
        }
    }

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
    data class StegoBackupImportSummary(
        val restoredIdentityFingerprint: String?,
        val restoredContactsCount: Int,
        val restoredConfig: Boolean
    )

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

    fun inspectStegoBackupPng(pngBytes: ByteArray): org.pqchat.dht.media.StegoIdentityBackup.BackupInspectionResult {
        return org.pqchat.dht.media.StegoIdentityBackup.validateStegoBackupPng(pngBytes)
    }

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

    fun beginRestoredPeerPairing(peer: RestoredPeer) {
        resetHandshakeState()
        synchronized(restoredPairingLock) {
            restoredPairingAttempt = RestoredPairingAttempt(peer)
            _restoredPeerForPairing.value = peer
        }
    }

    fun setStrictPoissonShapingEnabled(enabled: Boolean) {
        settingsManager.setStrictPoissonShapingEnabled(enabled)
    }

    // Safety Canary / Dead Man's Switch
    val isDeadManSwitchEnabled: StateFlow<Boolean> = settingsManager.isDeadManSwitchEnabled
    val deadManSwitchTimeoutHours: StateFlow<Int> = settingsManager.deadManSwitchTimeoutHours
    val deadManTrustedContactIds: StateFlow<Set<String>> = settingsManager.deadManTrustedContactIds
    val deadManEmergencyNote: StateFlow<String> = settingsManager.deadManEmergencyNote
    val lastUserActivityTimestamp: StateFlow<Long> = settingsManager.lastUserActivityTimestamp
    val isCanaryTriggered: StateFlow<Boolean> = settingsManager.isCanaryTriggered

    fun setDeadManSwitchEnabled(enabled: Boolean) {
        settingsManager.setDeadManSwitchEnabled(enabled)
    }

    fun setDeadManSwitchTimeoutHours(hours: Int) {
        settingsManager.setDeadManSwitchTimeoutHours(hours)
    }

    fun toggleDeadManTrustedContact(contactId: String) {
        val current = settingsManager.deadManTrustedContactIds.value
        if (current.contains(contactId)) {
            settingsManager.removeDeadManTrustedContactId(contactId)
        } else {
            settingsManager.addDeadManTrustedContactId(contactId)
        }
    }

    fun setDeadManEmergencyNote(note: String) {
        settingsManager.setDeadManEmergencyNote(note)
    }

    fun recordUserActivity() {
        settingsManager.recordUserActivity()
    }

    fun resetCanaryTriggered() {
        settingsManager.setCanaryTriggered(false)
    }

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
    val isAnonymousStatsEnabled: StateFlow<Boolean> = settingsManager.isAnonymousStatsEnabled
    val isOfflineExperimentEnabled: StateFlow<Boolean> = settingsManager.offlineExperimentEnabled
    val isActiveProbesEnabled: StateFlow<Boolean> = settingsManager.activeProbesEnabled
    val statsProbeIntervalMs: StateFlow<Long> = settingsManager.statsProbeIntervalMs

    val researchTelemetry: org.pqchat.dht.research.ResearchTelemetryManager?
        get() = app?.researchTelemetryManager

    val researchEventsCount: StateFlow<Int> = researchTelemetry?.eventsCount ?: MutableStateFlow(0)
    val researchFirstSendCount: StateFlow<Int> = researchTelemetry?.firstSendCount ?: MutableStateFlow(0)
    val researchOwnRepublishCount: StateFlow<Int> = researchTelemetry?.ownRepublishCount ?: MutableStateFlow(0)
    val researchCrowdRepublishCount: StateFlow<Int> = researchTelemetry?.crowdRepublishCount ?: MutableStateFlow(0)
    val researchPacketsReceivedCount: StateFlow<Int> = researchTelemetry?.packetsReceivedCount ?: MutableStateFlow(0)
    val researchTtlSamplesCount: StateFlow<Int> = researchTelemetry?.ttlSamplesCount ?: MutableStateFlow(0)
    val researchSyncStatus: StateFlow<String> = researchTelemetry?.syncStatus ?: MutableStateFlow("Disabled")

    // Dual-Stack Mainline BEP-44 + libp2p Kademlia transport & telemetry state
    val transportMode: StateFlow<org.pqchat.dht.network.transport.TransportMode> = settingsManager.transportMode
    val transportPriorityPolicy: StateFlow<org.pqchat.dht.network.transport.TransportPriorityPolicy> =
        settingsManager.transportPriorityPolicy
    val activeTransportBackend: StateFlow<org.pqchat.dht.network.transport.TransportBackend> =
        (transportClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.activeBackend
            ?: MutableStateFlow(org.pqchat.dht.network.transport.TransportBackend.MAINLINE_BEP44)
    val autoNatStatus: StateFlow<org.pqchat.dht.network.transport.AutoNatStatus> =
        ((transportClient as? org.pqchat.dht.network.transport.DualStackDhtClient)?.secondaryLibp2p as? org.pqchat.dht.network.transport.Libp2pKademliaTransport)?.autoNatStatus
            ?: MutableStateFlow(org.pqchat.dht.network.transport.AutoNatStatus.UNKNOWN)
    val researchMainlineOpsCount: StateFlow<Int> = researchTelemetry?.mainlineOpsCount ?: MutableStateFlow(0)
    val researchLibp2pOpsCount: StateFlow<Int> = researchTelemetry?.libp2pOpsCount ?: MutableStateFlow(0)
    val researchMainlineSuccessRatePct: StateFlow<Double> = researchTelemetry?.mainlineSuccessRatePct ?: MutableStateFlow(0.0)
    val researchLibp2pSuccessRatePct: StateFlow<Double> = researchTelemetry?.libp2pSuccessRatePct ?: MutableStateFlow(0.0)
    val researchMainlineAvgRttMs: StateFlow<Double> = researchTelemetry?.mainlineAvgRttMs ?: MutableStateFlow(0.0)
    val researchLibp2pAvgRttMs: StateFlow<Double> = researchTelemetry?.libp2pAvgRttMs ?: MutableStateFlow(0.0)
    val researchTransportFailoverCount: StateFlow<Int> = researchTelemetry?.transportFailoverCount ?: MutableStateFlow(0)

    fun setTransportMode(mode: org.pqchat.dht.network.transport.TransportMode) {
        settingsManager.setTransportMode(mode)
    }

    fun setPacketTransportPreference(
        packetType: org.pqchat.dht.network.transport.TransportPacketType,
        preference: org.pqchat.dht.network.transport.TransportPathPreference
    ) {
        settingsManager.setPacketTransportPreference(packetType, preference)
    }

    fun resetTransportPriorityPolicyToDefaults() {
        settingsManager.resetTransportPriorityPolicyToDefaults()
    }

    fun getTransportComparisonSummary(): org.pqchat.dht.research.DualStackComparisonSummary? {
        return researchTelemetry?.computeTransportComparisonStats()
    }

    fun setAnonymousStatsEnabled(enabled: Boolean) {
        settingsManager.setAnonymousStatsEnabled(enabled)
    }

    fun setOfflineExperimentEnabled(enabled: Boolean) {
        settingsManager.setOfflineExperimentEnabled(enabled)
    }

    fun setActiveProbesEnabled(enabled: Boolean) {
        settingsManager.setActiveProbesEnabled(enabled)
    }

    fun setStatsProbeIntervalMs(millis: Long) {
        settingsManager.setStatsProbeIntervalMs(millis)
    }

    fun getResearchExportSummary(): org.pqchat.dht.research.ResearchExportSummary? {
        return researchTelemetry?.getResearchExportSummary()
    }

    suspend fun createEncryptedExperimentShareIntent(
        context: android.content.Context,
        password: CharArray,
        testerTag: String? = null
    ): Pair<android.content.Intent, org.pqchat.dht.research.EncryptedExperimentBundleResult>? {
        return researchTelemetry?.createEncryptedExperimentShareIntent(context, password, testerTag)
    }

    suspend fun buildEncryptedExperimentArchive(
        outputDir: java.io.File,
        password: CharArray,
        testerTag: String? = null
    ): org.pqchat.dht.research.EncryptedExperimentBundleResult? {
        return kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            researchTelemetry?.buildEncryptedBlindedExperimentBundle(password, outputDir, testerTag)
        }
    }

    fun triggerFirebaseSyncNow() {
        viewModelScope.launch {
            researchTelemetry?.forceFirebaseSync()
        }
    }

    fun getShareCsvIntent(context: android.content.Context): android.content.Intent? {
        return researchTelemetry?.createShareCsvIntent(context)
    }

    fun getShareZipIntent(context: android.content.Context): android.content.Intent? {
        return researchTelemetry?.createShareZipIntent(context)
    }

    init {
        repository.settingsManager = settingsManager
        trafficGenerator.safetyCanaryProvider = { repository.pollPendingSafetyCanary() }
        if (app == null && customDhtLeafNode == null) {
            dhtLeafNode.start()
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
                _dhtPeerCount.value = dhtLeafNode.getActivePeerCount()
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

    fun setThemeMode(mode: org.pqchat.dht.data.settings.ThemeMode) {
        settingsManager.setThemeMode(mode)
    }

    fun setSendOnEnterEnabled(enabled: Boolean) {
        settingsManager.setSendOnEnterEnabled(enabled)
    }

    fun setIntervalForegroundChat(ms: Long) {
        settingsManager.setIntervalForegroundChat(ms)
        syncPollingIntervals()
    }

    fun setIntervalAppActive(ms: Long) {
        settingsManager.setIntervalAppActive(ms)
        syncPollingIntervals()
    }

    fun setIntervalBackgroundIdle(ms: Long) {
        settingsManager.setIntervalBackgroundIdle(ms)
        syncPollingIntervals()
    }

    fun setIntervalDozeSleep(ms: Long) {
        settingsManager.setIntervalDozeSleep(ms)
        syncPollingIntervals()
    }

    fun setIntervalRepublishTier1(ms: Long) {
        settingsManager.setIntervalRepublishTier1(ms)
    }

    fun setIntervalRepublishTier2(ms: Long) {
        settingsManager.setIntervalRepublishTier2(ms)
    }

    fun setIntervalRepublishTier3(ms: Long) {
        settingsManager.setIntervalRepublishTier3(ms)
    }

    fun setRepublishMaxTtl(ms: Long) {
        settingsManager.setRepublishMaxTtl(ms)
    }

    fun setImageMaxEdge(maxEdge: Int) {
        settingsManager.setImageMaxEdge(maxEdge)
    }

    fun setImageColorCount(colors: Int) {
        settingsManager.setImageColorCount(colors)
    }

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

    fun openSelfNotes() {
        _selectedContactId.value = ChatRepository.SELF_CONTACT_ID
        pollingManager.onChatOpened(ChatRepository.SELF_CONTACT_ID)
        viewModelScope.launch {
            repository.ensureSelfNotesContactExists()
        }
    }

    private val _ephemeralTtlSeconds = MutableStateFlow(0L)
    val ephemeralTtlSeconds: StateFlow<Long> = _ephemeralTtlSeconds.asStateFlow()

    fun setEphemeralTtl(seconds: Long) {
        _ephemeralTtlSeconds.value = seconds
    }

    private val isSyncRunning = java.util.concurrent.atomic.AtomicBoolean(false)
    private val hasPendingSync = java.util.concurrent.atomic.AtomicBoolean(false)
    private var lastSelectedGroupBroadcastId: String? = null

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
            repository.pollConstantBatch(contactId)
        }
    }

    fun unselectContact() {
        _selectedContactId.value = null
        _replyingToMessage.value = null
        lastSelectedGroupBroadcastId = null
        pollingManager.onChatClosed()
    }

    fun createGroup(groupName: String, contactIds: List<String>) {
        if (groupName.isBlank()) return
        viewModelScope.launch {
            val group = withContext(NonCancellable) {
                repository.createGroup(groupName, contactIds)
            }
            selectContact(group.groupId)
        }
    }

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
                                    repository.pollGroupIncoming(group.groupId)
                                    val updatedMembers = repository.getGroupMembers(group.groupId)
                                    val hasMissingKeys = updatedMembers.any {
                                        it.memberId != group.myMemberId && it.rawChainKeyIn.all { b -> b == 0.toByte() }
                                    }
                                    repository.relayMissingGroupKeys(group.groupId, force = hasMissingKeys)
                                    republishJob.await()
                                    retransmitJob.await()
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

    fun markCurrentChatRead(contactId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.markIncomingMessagesAsRead(contactId)
        }
    }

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

    fun acceptContactIntroducer(introducerData: org.pqchat.dht.protocol.ContactIntroducerData) {
        processBobHandshake(
            qrBytes = introducerData.qrPayload,
            contactName = introducerData.introducedName.ifBlank { "Introduced Contact" }
        )
    }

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

    fun getPollFlow(pollId: String): Flow<org.pqchat.dht.data.db.PollEntity?> =
        repository.getPollFlow(pollId)

    fun getPollVotesFlow(pollId: String): Flow<List<org.pqchat.dht.data.db.PollVoteEntity>> =
        repository.getPollVotesFlow(pollId)

    fun getPollsForGroupFlow(groupId: String): Flow<List<org.pqchat.dht.data.db.PollEntity>> =
        repository.getPollsForGroupFlow(groupId)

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

    data class PreparedImage(
        val bytes: ByteArray,
        val coding: AttachmentCoding,
        val firstWrites: Int,
        val reservedWrites: Int,
        val withinLimit: Boolean
    )

    suspend fun prepareImage(rawBytes: ByteArray): PreparedImage = withContext(Dispatchers.IO) {
        val maxEdge = settingsManager.imageMaxEdge.value
        val colorCount = settingsManager.imageColorCount.value
        val coding = settingsManager.attachmentCoding.value
        val bytes = org.pqchat.dht.media.Png8Compressor.compressToPng8(rawBytes, maxEdge, colorCount)
        if (coding == AttachmentCoding.OFF) {
            val chunks = (bytes.size + ChunkingEngine.CHUNK_SIZE - 1) / ChunkingEngine.CHUNK_SIZE
            return@withContext PreparedImage(bytes, coding, chunks, chunks, chunks in 1..ChunkingEngine.MAX_LEGACY_CHUNKS)
        }
        val plan = AttachmentCodingPlan.create(bytes.size, coding.dataShards, coding.totalShards)
        PreparedImage(bytes, coding, plan?.initialRecords ?: 0, plan?.budgetedRecords ?: 0, plan != null)
    }

    fun sendPreparedImage(contactId: String, image: PreparedImage) {
        if (!image.withinLimit || _selectedContactId.value != contactId) return
        viewModelScope.launch(Dispatchers.IO) {
            val success = repository.sendImagePayload(contactId, image.bytes, image.coding)
            _statusNotification.value = when {
                !success && image.coding != AttachmentCoding.OFF ->
                    "Image could not be queued. Check the attachment budget and rekey status."
                !success -> "Error sending image"
                image.coding != AttachmentCoding.OFF -> "Image queued for DHT delivery"
                else -> "Image (${image.bytes.size} B) sent via DHT"
            }
        }
    }

    /**
     * Alice initiates Handshake:
     * Generates QR code data, begins polling Target_0 on DHT.
     */
    private var aliceHandshakeJob: Job? = null
    private var bobHandshakeJob: Job? = null
    private var bobRepublishJob: Job? = null
    private val handshakeRepublishScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Alice initiates Handshake:
     * Generates QR code data, begins polling Target_0 on DHT with an extended window (10 minutes).
     * Sensitive private key sk_A is preserved across corrupted/invalid frames and only wiped on verified key confirmation.
     */
    fun startAliceHandshake(contactName: String = "Bob") {
        val restoredAttempt = synchronized(restoredPairingLock) { restoredPairingAttempt }
        val aliceInit = HandshakeManager.aliceCreateHandshake()
        _aliceHandshakeState.value = aliceInit
        _isHandshaking.value = true
        dhtLeafNode.preWarmTargetAsync(aliceInit.target0)
        val target0Seed = HandshakeManager.computeTarget0Seed(aliceInit.seedInit)
        val initialCoding = settingsManager.attachmentCoding.value
        if (initialCoding != AttachmentCoding.OFF) {
            for (index in 1 until initialCoding.totalShards) {
                dhtLeafNode.preWarmTargetAsync(WholeRecordCoding.target(aliceInit.target0, target0Seed, index))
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
                    if (attempts % 2 == 0) {
                        dhtLeafNode.targetRouteCache.remove(aliceInit.target0)
                    }
                    if (isLive && attempts % 4 == 0 && dhtLeafNode.getActivePeerCount() < org.pqchat.dht.dht.leaf.DhtLeafNode.MIN_HEALTHY_ROUTING_TABLE_SIZE) {
                        dhtLeafNode.rebootstrap(force = true)
                    }
                    val coding = settingsManager.attachmentCoding.value
                    val record = WholeRecordCoding.get(
                        dht = dhtLeafNode,
                        baseTarget = aliceInit.target0,
                        baseSeed = target0Seed,
                        discoveryEnabled = coding != AttachmentCoding.OFF,
                        timeoutMs = if (isLive) 3000L else org.pqchat.dht.dht.leaf.DhtLeafNode.FAST_GET_TIMEOUT_MS,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                    )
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
                                frame = record.v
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
            }
        }
    }

    /**
     * Bob joins Handshake:
     * Scans QR bytes, encapsulates ML-KEM-512 secret, checks putMutable result,
     * and sets up periodic republish to DHT at Target_0.
     */
    /**
     * Bob joins Handshake:
     * Scans QR bytes, encapsulates ML-KEM-512 secret, checks putMutable result,
     * verifies presence in DHT, and sets up periodic republish to DHT at Target_0.
     */
    fun processBobHandshake(
        qrBytes: ByteArray,
        contactName: String = "Alice",
        intervalMs: Long = 15_000L
    ) {
        if (_restoredPeerForPairing.value != null) return
        if (!isBobHandshakeProcessing.compareAndSet(false, true)) {
            org.pqchat.dht.debug.SecureLog.w("BobHandshake", "Bob handshake is already running, ignoring duplicate invocation")
            return
        }
        bobHandshakeJob?.cancel()
        bobHandshakeJob = viewModelScope.launch(Dispatchers.IO) {
            _isHandshaking.value = true
            _statusNotification.value = "Encapsulating Post-Quantum secret and sending to DHT..."
            setBobHandshakeStatus(BobHandshakeStatus.SCANNING_QR)

            if (qrBytes.size != HandshakeManager.QR_DATA_SIZE) {
                setBobHandshakeStatus(BobHandshakeStatus.FAILED)
                _isHandshaking.value = false
                isBobHandshakeProcessing.set(false)
                _statusNotification.value = "Invalid QR code data size: ${qrBytes.size}, expected ${HandshakeManager.QR_DATA_SIZE}"
                return@launch
            }

            val completed = kotlinx.coroutines.withTimeoutOrNull(10 * 60_000L) {
                var bobResult: HandshakeManager.BobHandshakeResult? = null
                try {
                    setBobHandshakeStatus(BobHandshakeStatus.ENCAPSULATING)
                    bobResult = HandshakeManager.bobProcessQr(qrBytes)

                    try {
                        val cm = app?.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
                        val isMobile = cm?.getNetworkCapabilities(cm.activeNetwork)
                            ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true
                        dhtLeafNode.setAdaptiveK(isMobile)
                    } catch (_: Throwable) {}

                    dhtLeafNode.preWarmTarget(bobResult.target0)

                    org.pqchat.dht.debug.MessageDebugLogger.logOutgoingBobHandshake(
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        frameSize = bobResult.frame.size
                    )

                    setBobHandshakeStatus(BobHandshakeStatus.SENDING_DHT)
                    val coding = settingsManager.attachmentCoding.value
                    val tStart = System.currentTimeMillis()
                    val success = WholeRecordCoding.put(
                        dht = dhtLeafNode,
                        frame = bobResult.frame,
                        baseTarget = bobResult.target0,
                        baseSeed = bobResult.edPrivateKeySeed,
                        seq = DhtClient.DEFAULT_MUTABLE_SEQ,
                        dataShards = coding.dataShards,
                        totalShards = coding.totalShards,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                    )
                    val rttMs = System.currentTimeMillis() - tStart
                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "PUT success=$success rtt=${rttMs}ms")
                    researchTelemetry?.recordPacketEvent(
                        role = org.pqchat.dht.research.PacketRole.FIRST_SEND,
                        target = bobResult.target0,
                        seqNum = 0L,
                        payloadBytes = bobResult.frame.size,
                        rttMs = rttMs,
                        nodesQueried = dhtLeafNode.lastNodesQueried,
                        nodesResponded = dhtLeafNode.lastNodesResponded,
                        lookupHops = dhtLeafNode.lastLookupHops,
                        success = success,
                        republishAttempt = 0
                    )

                    val isLive = dhtLeafNode.isLastOperationOnLiveNetwork
                    val putAck = dhtLeafNode.lastPutNodesSucceeded
                    val nodesResponded = dhtLeafNode.lastNodesResponded
                    val lookupHops = dhtLeafNode.lastLookupHops
                    val isWeakPut = isLive && (putAck <= 1 || nodesResponded <= 2 || lookupHops <= 1)
                    if (isWeakPut) {
                        org.pqchat.dht.debug.SecureLog.w("BobHandshake", "Initial PUT weakly replicated: putAck=$putAck, responded=$nodesResponded, hops=$lookupHops. Refreshing routing table...")
                        dhtLeafNode.rebootstrap(force = true)
                    }

                    if (!success) {
                        val q = dhtLeafNode.lastNodesQueried
                        val r = dhtLeafNode.lastNodesResponded
                        val h = dhtLeafNode.lastLookupHops
                        val tokens = dhtLeafNode.lastTokensReceived
                        val putSent = dhtLeafNode.lastPutNodesAttempted
                        val lastErr = dhtLeafNode.lastDhtError
                        val tor = settingsManager.isTorEnabled.value
                        _bobHandshakeDetail.value = "Put failed - retrying (attempt 1) [Q:$q R:$r H:$h T:$tokens P:$putSent A:$putAck Err:${lastErr ?: "none"} Tor:$tor]"
                        setBobHandshakeStatus(BobHandshakeStatus.PUT_FAILED_RETRYING)
                        _statusNotification.value = "Initial DHT publish failed, retrying in background..."
                        _isHandshaking.value = false
                        startBobRepublishLoop(bobResult, contactName, intervalMs, coding)
                        return@withTimeoutOrNull true
                    }

                    setBobHandshakeStatus(BobHandshakeStatus.DHT_SENT_UNVERIFIED)
                    setBobHandshakeStatus(BobHandshakeStatus.VERIFYING_DHT)

                    val verified = WholeRecordCoding.get(
                        dht = dhtLeafNode,
                        baseTarget = bobResult.target0,
                        baseSeed = bobResult.edPrivateKeySeed,
                        discoveryEnabled = coding != AttachmentCoding.OFF,
                        timeoutMs = 8_000L,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                    )

                    val isGetLive = dhtLeafNode.isLastOperationOnLiveNetwork
                    val isShallowFalsePositive = isGetLive &&
                        verified != null &&
                        (verified.lookupHops <= 1 || dhtLeafNode.lastLookupHops <= 1) &&
                        (verified.nodesResponded <= 1 || dhtLeafNode.lastNodesResponded <= 1) &&
                        putAck <= 1

                    if (verified == null || isShallowFalsePositive) {
                        if (isShallowFalsePositive) {
                            org.pqchat.dht.debug.SecureLog.w("BobHandshake", "GET verified only on 1 shallow hop (hops=${dhtLeafNode.lastLookupHops}, responded=${dhtLeafNode.lastNodesResponded}, putAck=$putAck) - treating as unpropagated and continuing republish loop")
                            dhtLeafNode.rebootstrap(force = true)
                        }
                        val q = dhtLeafNode.lastNodesQueried
                        val r = dhtLeafNode.lastNodesResponded
                        val h = dhtLeafNode.lastLookupHops
                        val tokens = dhtLeafNode.lastTokensReceived
                        val putSent = dhtLeafNode.lastPutNodesAttempted
                        val lastErr = dhtLeafNode.lastDhtError
                        val tor = settingsManager.isTorEnabled.value
                        _bobHandshakeDetail.value = "Put weakly replicated - retrying (attempt 1) [Q:$q R:$r H:$h T:$tokens P:$putSent A:$putAck Err:${lastErr ?: "none"} Tor:$tor]"
                        setBobHandshakeStatus(BobHandshakeStatus.PUT_FAILED_RETRYING)
                        _statusNotification.value = "Record not yet well-replicated in DHT, retrying in background..."
                        _isHandshaking.value = false
                        startBobRepublishLoop(bobResult, contactName, intervalMs, coding)
                        return@withTimeoutOrNull true
                    }

                    _bobHandshakeDetail.value = null
                    setBobHandshakeStatus(BobHandshakeStatus.PLACED_IN_DHT)
                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "GET verified in DHT size=${verified.v.size}")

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

                    // Copy sensitive material for 3x 10s background republishes before wiping bobResult
                    if (!org.pqchat.dht.dht.leaf.DhtLeafNode.isTestLoopbackMode) {
                        val target0Copy = bobResult.target0.copyOf()
                        val frameCopy = bobResult.frame.copyOf()
                        val edPrivateKeySeedCopy = bobResult.edPrivateKeySeed.copyOf()
                        bobRepublishJob?.cancel()
                        bobRepublishJob = handshakeRepublishScope.launch {
                            try {
                                val delays = if (org.pqchat.dht.dht.leaf.DhtLeafNode.isFastTestMode) {
                                    listOf(2000L, 5000L, 9000L, 14000L, 20000L, 30000L)
                                } else {
                                    listOf(3000L, 8000L, 15000L, 25000L, 40000L, 60000L)
                                }
                                for ((idx, delayMs) in delays.withIndex()) {
                                    delay(delayMs)
                                    val extraSeq = DhtClient.DEFAULT_MUTABLE_SEQ + (idx + 1).toLong()
                                    WholeRecordCoding.put(
                                        dht = dhtLeafNode,
                                        frame = frameCopy,
                                        baseTarget = target0Copy,
                                        baseSeed = edPrivateKeySeedCopy,
                                        seq = extraSeq,
                                        dataShards = coding.dataShards,
                                        totalShards = coding.totalShards,
                                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                                    )
                                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "Background extra republish #${idx + 1} sent")
                                }
                            } catch (_: Exception) {
                            } finally {
                                java.util.Arrays.fill(edPrivateKeySeedCopy, 0.toByte())
                            }
                        }
                    }

                    bobResult.destroySensitiveKeys()
                    isBobHandshakeProcessing.set(false)
                    true
                } catch (e: kotlin.coroutines.cancellation.CancellationException) {
                    isBobHandshakeProcessing.set(false)
                    throw e
                } catch (e: Exception) {
                    org.pqchat.dht.debug.SecureLog.e("BobHandshake", "Bob handshake failed (${e.javaClass.simpleName})")
                    _statusNotification.value = "Failed to process QR: ${e.message}"
                    setBobHandshakeStatus(BobHandshakeStatus.FAILED)
                    _isHandshaking.value = false
                    isBobHandshakeProcessing.set(false)
                    bobResult?.destroySensitiveKeys()
                    true
                }
            }

            if (completed == null) {
                setBobHandshakeStatus(BobHandshakeStatus.TIMEOUT)
                _isHandshaking.value = false
                isBobHandshakeProcessing.set(false)
            }
        }
    }

    private fun startBobRepublishLoop(
        bobResult: HandshakeManager.BobHandshakeResult,
        contactName: String = "Alice",
        intervalMs: Long = 15_000L,
        coding: AttachmentCoding = settingsManager.attachmentCoding.value
    ) {
        bobRepublishJob?.cancel()
        bobRepublishJob = handshakeRepublishScope.launch {
            try {
                var republishCount = 0
                while (isActive && republishCount < 40) {
                    delay(intervalMs)
                    if (!isActive) break
                    republishCount++
                    if (dhtLeafNode.getActivePeerCount() < 16) {
                        dhtLeafNode.rebootstrap(force = true)
                    }
                    val tRepubStart = System.currentTimeMillis()
                    val repSeq = DhtClient.DEFAULT_MUTABLE_SEQ + republishCount.toLong()
                    val repOk = WholeRecordCoding.put(
                        dht = dhtLeafNode,
                        frame = bobResult.frame,
                        baseTarget = bobResult.target0,
                        baseSeed = bobResult.edPrivateKeySeed,
                        seq = repSeq,
                        dataShards = coding.dataShards,
                        totalShards = coding.totalShards,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                    )
                    val repRtt = System.currentTimeMillis() - tRepubStart
                    researchTelemetry?.recordPacketEvent(
                        role = org.pqchat.dht.research.PacketRole.OWN_REPUBLISH,
                        target = bobResult.target0,
                        seqNum = 0L,
                        payloadBytes = bobResult.frame.size,
                        rttMs = repRtt,
                        nodesQueried = dhtLeafNode.lastNodesQueried,
                        nodesResponded = dhtLeafNode.lastNodesResponded,
                        lookupHops = dhtLeafNode.lastLookupHops,
                        success = repOk,
                        republishAttempt = republishCount
                    )

                    val visible = WholeRecordCoding.get(
                        dht = dhtLeafNode,
                        baseTarget = bobResult.target0,
                        baseSeed = bobResult.edPrivateKeySeed,
                        discoveryEnabled = coding != AttachmentCoding.OFF,
                        timeoutMs = 5_000L,
                        packetType = org.pqchat.dht.network.transport.TransportPacketType.HANDSHAKE
                    )
                    org.pqchat.dht.debug.SecureLog.i("BobHandshake", "attempt=$republishCount put=$repOk visibleInNetwork=${visible != null}")

                    val isRepubGetLive = dhtLeafNode.isLastOperationOnLiveNetwork
                    val isRepubShallow = isRepubGetLive &&
                        visible != null &&
                        (visible.lookupHops <= 1 || dhtLeafNode.lastLookupHops <= 1) &&
                        (visible.nodesResponded <= 1 || dhtLeafNode.lastNodesResponded <= 1) &&
                        dhtLeafNode.lastPutNodesSucceeded <= 1

                    if (isRepubShallow) {
                        org.pqchat.dht.debug.SecureLog.w("BobHandshake", "Republish attempt=$republishCount visible only on 1 shallow hop, continuing republish")
                        dhtLeafNode.rebootstrap(force = true)
                    }

                    if (visible != null && !isRepubShallow) {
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
                        break
                    } else {
                        val q = dhtLeafNode.lastNodesQueried
                        val r = dhtLeafNode.lastNodesResponded
                        val h = dhtLeafNode.lastLookupHops
                        val tokens = dhtLeafNode.lastTokensReceived
                        val putSent = dhtLeafNode.lastPutNodesAttempted
                        val putAck = dhtLeafNode.lastPutNodesSucceeded
                        val lastErr = dhtLeafNode.lastDhtError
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
                bobResult.destroySensitiveKeys()
                bobRepublishJob = null
                isBobHandshakeProcessing.set(false)
            }
        }
    }

    fun setForegroundServiceEnabled(enabled: Boolean) {
        pollingScheduler.setForegroundServiceEnabled(enabled)
    }

    fun setContactVerified(contactId: String, isVerified: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.setContactVerified(contactId, isVerified)
        }
    }

    fun toggleContactVerified(contactId: String, currentVerified: Boolean) {
        setContactVerified(contactId, !currentVerified)
    }

    fun updateContactName(contactId: String, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            repository.updateContactName(contactId, trimmed)
        }
    }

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

    fun confirmHandshakeWithoutVerification(contactId: String) {
        if (_restoredPeerForPairing.value != null) return
        _selectedContactId.value = contactId
        resetHandshakeState()
    }

    fun resetHandshakeState(keepRestoredPeer: Boolean = false) {
        aliceHandshakeJob?.cancel()
        aliceHandshakeJob = null
        bobHandshakeJob?.cancel()
        bobHandshakeJob = null
        // bobRepublishJob is preserved across resetHandshakeState to complete background republishes to DHT
        isBobHandshakeProcessing.set(false)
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

    fun dismissNotification() {
        _statusNotification.value = null
    }

    val voiceRecorder = org.pqchat.dht.media.voice.VoiceRecorder(viewModelScope)
    val voicePlayer = org.pqchat.dht.media.voice.VoicePlayer(viewModelScope)

    private val _isRecordingVoice = MutableStateFlow(false)
    val isRecordingVoice: StateFlow<Boolean> = _isRecordingVoice.asStateFlow()

    private val _recordingAmplitude = MutableStateFlow(0f)
    val recordingAmplitude: StateFlow<Float> = _recordingAmplitude.asStateFlow()

    private val _recordingDurationMs = MutableStateFlow(0)
    val recordingDurationMs: StateFlow<Int> = _recordingDurationMs.asStateFlow()

    private val _recordingBytesCount = MutableStateFlow(0)
    val recordingBytesCount: StateFlow<Int> = _recordingBytesCount.asStateFlow()

    private val _recordingFramesCount = MutableStateFlow(1)
    val recordingFramesCount: StateFlow<Int> = _recordingFramesCount.asStateFlow()

    private val _voiceMaxFrames = MutableStateFlow(3)
    val voiceMaxFrames: StateFlow<Int> = _voiceMaxFrames.asStateFlow()

    private val _playingMessageId = MutableStateFlow<Long?>(null)
    val playingMessageId: StateFlow<Long?> = _playingMessageId.asStateFlow()

    private val _playbackProgress = MutableStateFlow(0f)
    val playbackProgress: StateFlow<Float> = _playbackProgress.asStateFlow()

    fun setVoiceMaxFrames(maxFrames: Int) {
        _voiceMaxFrames.value = maxFrames.coerceIn(1, 3)
    }

    fun startVoiceRecording(maxFrames: Int = _voiceMaxFrames.value): Boolean {
        if (_isRecordingVoice.value) return false
        _recordingDurationMs.value = 0
        _recordingBytesCount.value = 0
        _recordingFramesCount.value = 1
        _recordingAmplitude.value = 0f

        val started = voiceRecorder.startRecording(
            maxFrames = maxFrames,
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

        val result = preStoppedResult ?: voiceRecorder.stop()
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

    fun stopVoiceNote() {
        voicePlayer.stop()
        _playingMessageId.value = null
        _playbackProgress.value = 0f
    }

    override fun onCleared() {
        super.onCleared()
        voiceRecorder.cancel()
        voicePlayer.stop()
        bobRepublishJob?.cancel()
        handshakeRepublishScope.cancel()
        resetHandshakeState()
        if (app == null) {
            dhtLeafNode.stop()
            trafficGenerator.stop()
            pollingScheduler.stop()
        }
    }
}
