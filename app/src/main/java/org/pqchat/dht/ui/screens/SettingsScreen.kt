package org.pqchat.dht.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.pqchat.dht.data.settings.*
import org.pqchat.dht.network.tor.TorBridgeMode
import org.pqchat.dht.network.tor.TorBridgeSettings
import org.pqchat.dht.network.tor.TorState
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportPacketType
import org.pqchat.dht.network.transport.TransportPathPreference
import org.pqchat.dht.ui.theme.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.ui.text.font.FontFamily
import java.text.SimpleDateFormat
import java.util.*
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.ui.util.BatteryOptimizationHelper
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import org.pqchat.dht.ui.util.QrCodeUtil
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.core.content.FileProvider
import kotlin.math.roundToInt
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.SqiSignBenchmarkResult
import org.pqchat.dht.media.StegoIdentityBackup
import org.pqchat.dht.ui.components.PrivacyPostureCard
import org.pqchat.dht.ui.components.PrivacyProfileSelectorRow
import org.pqchat.dht.ui.viewmodel.ChatViewModel

/**
 * Comprehensive settings screen covering theme selection, adaptive polling and republish
 * intervals, PNG8/FEC attachment coding, embedded Tor routing, dual-stack transport mode,
 * biometric/PIN/Duress lock configuration, Dead Man's Switch safety canary, Shamir &
 * steganographic backups, battery optimization, and research telemetry controls.
 *
 * @param viewModel Shared [ChatViewModel] backing all preference flows and actions.
 * @param onBack Callback invoked when navigating back to the contact list.
 * @param onOpenSelfNotes Callback invoked to open the encrypted Self-Notes loopback chat.
 * @param onOpenExportResearchData Callback invoked to open [ExportResearchDataScreen].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    viewModel: ChatViewModel,
    onBack: () -> Unit,
    onOpenSelfNotes: () -> Unit,
    onOpenExportResearchData: () -> Unit = {}
) {
    val context = LocalContext.current
    val appColors = LocalAppColors.current

    val themeMode by viewModel.themeMode.collectAsState()
    val isSendOnEnterEnabled by viewModel.isSendOnEnterEnabled.collectAsState()
    val intervalForeground by viewModel.intervalForegroundChat.collectAsState()
    val intervalAppActive by viewModel.intervalAppActive.collectAsState()
    val intervalBgIdle by viewModel.intervalBackgroundIdle.collectAsState()
    val intervalDoze by viewModel.intervalDozeSleep.collectAsState()
    val intervalRepublishTier1 by viewModel.intervalRepublishTier1.collectAsState()
    val intervalRepublishTier2 by viewModel.intervalRepublishTier2.collectAsState()
    val intervalRepublishTier3 by viewModel.intervalRepublishTier3.collectAsState()
    val republishMaxTtl by viewModel.republishMaxTtl.collectAsState()
    val imageMaxEdge by viewModel.imageMaxEdge.collectAsState()
    val imageColorCount by viewModel.imageColorCount.collectAsState()
    val attachmentCoding by viewModel.settingsManager.attachmentCoding.collectAsState()
    val isCrowdsourcedRepublishEnabled by viewModel.isCrowdsourcedRepublishEnabled.collectAsState()
    val isTorEnabled by viewModel.isTorEnabled.collectAsState()
    val torBridgeSettings by viewModel.torBridgeSettings.collectAsState()
    val isBiometricLockEnabled by viewModel.isBiometricLockEnabled.collectAsState()
    val isAppLockPinSet by viewModel.isAppLockPinSet.collectAsState()
    val isDuressPinSet by viewModel.isDuressPinSet.collectAsState()
    val isDeadManSwitchEnabled by viewModel.isDeadManSwitchEnabled.collectAsState()
    val deadManSwitchTimeoutHours by viewModel.deadManSwitchTimeoutHours.collectAsState()
    val deadManTrustedContactIds by viewModel.deadManTrustedContactIds.collectAsState()
    val deadManEmergencyNote by viewModel.deadManEmergencyNote.collectAsState()
    val lastUserActivityTimestamp by viewModel.lastUserActivityTimestamp.collectAsState()
    val isCanaryTriggered by viewModel.isCanaryTriggered.collectAsState()
    val contacts by viewModel.contacts.collectAsState()

    var showPinDialog by remember { mutableStateOf(false) }
    var showDuressPinDialog by remember { mutableStateOf(false) }
    var pinDialogInput by remember { mutableStateOf("") }
    var duressPinDialogInput by remember { mutableStateOf("") }
    var showResearchConsentDialog by remember { mutableStateOf(false) }

    val masterIdentityFingerprint by viewModel.masterIdentityFingerprint.collectAsState()
    var showShamirGenerateDialog by remember { mutableStateOf(false) }
    var showShamirRecoverDialog by remember { mutableStateOf(false) }
    var shamirGeneratedShares by remember { mutableStateOf<List<Pair<org.pqchat.dht.crypto.ShamirSecretSharing.Share, android.graphics.Bitmap>>>(emptyList()) }
    var shamirShare1Input by remember { mutableStateOf("") }
    var shamirShare2Input by remember { mutableStateOf("") }
    var shamirRecoverStatus by remember { mutableStateOf<String?>(null) }

    val coroutineScope = rememberCoroutineScope()
    var showStegoBackupExportDialog by remember { mutableStateOf(false) }
    var showStegoBackupImportDialog by remember { mutableStateOf(false) }

    val privacyProfile by viewModel.privacyProfile.collectAsState()
    val isStrictPoissonShapingEnabled by viewModel.isStrictPoissonShapingEnabled.collectAsState()
    val isConstantRatePollingEnabled by viewModel.isConstantRatePollingEnabled.collectAsState()
    val poissonLambdaPerSec by viewModel.poissonLambdaPerSec.collectAsState()
    val isDirectStreamEnabled by viewModel.isDirectStreamEnabled.collectAsState()
    val isReadReceiptsEnabled by viewModel.isReadReceiptsEnabled.collectAsState()
    val signDirectText by viewModel.settingsManager.signDirectText.collectAsState()
    val signDirectSketch by viewModel.settingsManager.signDirectSketch.collectAsState()
    val isSqiSignBenchmarkRunning by viewModel.isSqiSignBenchmarkRunning.collectAsState()
    val sqiSignBenchmarkResult by viewModel.sqiSignBenchmarkResult.collectAsState()
    val sqiSignBenchmarkError by viewModel.sqiSignBenchmarkError.collectAsState()
    val torState by viewModel.torState.collectAsState()
    val torDiagnostics by viewModel.torDiagnostics.collectAsState()
    val transportMode by viewModel.transportMode.collectAsState()
    val transportPriorityPolicy by viewModel.transportPriorityPolicy.collectAsState()
    val activeTransportBackend by viewModel.activeTransportBackend.collectAsState()
    val autoNatStatus by viewModel.autoNatStatus.collectAsState()
    val privacyPosture = remember(
        privacyProfile,
        isTorEnabled,
        torState,
        isStrictPoissonShapingEnabled,
        poissonLambdaPerSec,
        isConstantRatePollingEnabled,
        intervalForeground,
        intervalAppActive,
        intervalBgIdle,
        intervalDoze,
        attachmentCoding,
        isDirectStreamEnabled,
        signDirectText
    ) {
        viewModel.buildPrivacyPosture()
    }

    val isAnonymousStatsEnabled by viewModel.isAnonymousStatsEnabled.collectAsState()
    val isOfflineExperimentEnabled by viewModel.isOfflineExperimentEnabled.collectAsState()
    val statsProbeIntervalMs by viewModel.statsProbeIntervalMs.collectAsState()
    val researchEventsCount by viewModel.researchEventsCount.collectAsState()
    val researchFirstSendCount by viewModel.researchFirstSendCount.collectAsState()
    val researchOwnRepublishCount by viewModel.researchOwnRepublishCount.collectAsState()
    val researchCrowdRepublishCount by viewModel.researchCrowdRepublishCount.collectAsState()
    val researchPacketsReceivedCount by viewModel.researchPacketsReceivedCount.collectAsState()
    val researchTtlSamplesCount by viewModel.researchTtlSamplesCount.collectAsState()
    val researchSyncStatus by viewModel.researchSyncStatus.collectAsState()
    val researchMainlineOpsCount by viewModel.researchMainlineOpsCount.collectAsState()
    val researchLibp2pOpsCount by viewModel.researchLibp2pOpsCount.collectAsState()
    val researchMainlineSuccessRatePct by viewModel.researchMainlineSuccessRatePct.collectAsState()
    val researchLibp2pSuccessRatePct by viewModel.researchLibp2pSuccessRatePct.collectAsState()
    val researchMainlineAvgRttMs by viewModel.researchMainlineAvgRttMs.collectAsState()
    val researchLibp2pAvgRttMs by viewModel.researchLibp2pAvgRttMs.collectAsState()
    val researchTransportFailoverCount by viewModel.researchTransportFailoverCount.collectAsState()

    @OptIn(ExperimentalComposeUiApi::class)
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text("Settings", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("settings_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = appColors.textPrimary
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = appColors.surface,
                    titleContentColor = appColors.textPrimary
                )
            )
        },
        containerColor = appColors.background
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp)
        ) {
            // ==================== SECTION 1: THEME ====================
            SettingsSectionHeader(
                title = "Appearance & App Theme",
                icon = Icons.Default.Palette
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Theme Selection",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "By default, the app automatically matches your phone system theme.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 12.dp)
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ThemeOptionCard(
                            label = "System",
                            subtitle = "Default",
                            icon = Icons.Default.BrightnessAuto,
                            isSelected = themeMode == ThemeMode.SYSTEM,
                            onClick = { viewModel.setThemeMode(ThemeMode.SYSTEM) },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("theme_system_card")
                        )

                        ThemeOptionCard(
                            label = "Dark",
                            subtitle = "Dark Mode",
                            icon = Icons.Default.DarkMode,
                            isSelected = themeMode == ThemeMode.DARK,
                            onClick = { viewModel.setThemeMode(ThemeMode.DARK) },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("theme_dark_card")
                        )

                        ThemeOptionCard(
                            label = "Light",
                            subtitle = "Light Mode",
                            icon = Icons.Default.LightMode,
                            isSelected = themeMode == ThemeMode.LIGHT,
                            onClick = { viewModel.setThemeMode(ThemeMode.LIGHT) },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("theme_light_card")
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            SettingsSectionHeader(title = "Chat", icon = Icons.AutoMirrored.Filled.Chat)
            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Send with Enter",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    Switch(
                        checked = isSendOnEnterEnabled,
                        onCheckedChange = viewModel::setSendOnEnterEnabled,
                        modifier = Modifier.testTag("settings_send_on_enter_switch")
                    )
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            SectionCard(title = "Reed–Solomon delivery") {
                val dataShards = attachmentCoding.dataShards
                val totalShards = attachmentCoding.totalShards
                val maxData = AttachmentCoding.MAX_DATA_SHARDS
                val maxTotal = AttachmentCoding.MAX_TOTAL_SHARDS
                val canChangeTotal = dataShards in 2 until maxData
                val minTotal = if (canChangeTotal) dataShards + 1 else 1
                val setCoding = viewModel.settingsManager::setAttachmentCoding

                Text("Data shards (K)  $dataShards", style = MaterialTheme.typography.bodyMedium)
                val rsKSliderState = rememberSliderState(
                    value = dataShards.toFloat(),
                    steps = maxData - 2,
                    trackRange = 1f..maxData.toFloat()
                )
                LaunchedEffect(dataShards) {
                    val target = dataShards.toFloat()
                    if (rsKSliderState.value != target) {
                        rsKSliderState.value = target
                    }
                }
                Slider(
                    state = rsKSliderState,
                    onValueChange = { value ->
                        rsKSliderState.value = value
                        val k = value.roundToInt()
                        val n = if (k == 1) 1 else totalShards.coerceIn(k + 1, maxTotal)
                        setCoding(AttachmentCoding(k, n))
                    },
                    modifier = Modifier.testTag("settings_rs_k_slider")
                )
                Text("Total shards (N)  $totalShards", style = MaterialTheme.typography.bodyMedium)
                val rsNSliderState = key(minTotal) {
                    rememberSliderState(
                        value = totalShards.toFloat().coerceIn(minTotal.toFloat(), maxTotal.toFloat()),
                        steps = (maxTotal - minTotal - 1).coerceAtLeast(0),
                        trackRange = minTotal.toFloat()..maxTotal.toFloat()
                    )
                }
                LaunchedEffect(totalShards, minTotal) {
                    val target = totalShards.toFloat().coerceIn(minTotal.toFloat(), maxTotal.toFloat())
                    if (rsNSliderState.value != target) {
                        rsNSliderState.value = target
                    }
                }
                Slider(
                    state = rsNSliderState,
                    onValueChange = { value ->
                        if (canChangeTotal) {
                            val clamped = value.roundToInt().coerceIn(dataShards + 1, maxTotal)
                            rsNSliderState.value = clamped.toFloat()
                            setCoding(AttachmentCoding(dataShards, clamped))
                        }
                    },
                    enabled = canChangeTotal,
                    modifier = Modifier.testTag("settings_rs_n_slider")
                )
                Text(
                    text = if (attachmentCoding == AttachmentCoding.OFF) {
                        "1:1 uses ordinary fast DHT delivery (default)."
                    } else {
                        "Any $dataShards of $totalShards shards can recover a message, handshake, or attachment across distinct XOR neighborhoods. Both devices need an app version that supports coded delivery."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = appColors.textSecondary
                )
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 2: IMAGE COMPRESSION (PNG8) ====================
            SettingsSectionHeader(
                title = "Image Compression (DHT Transfer / PNG8)",
                icon = Icons.Default.Image
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "PNG8 Format with Palette Quantization",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Transferring files over the BitTorrent DHT splits data into 800-byte chunks. PNG8 compression allows sending images in just a few dozen UDP packets.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // 1. Resolution (longest edge)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = "Resolution (longest edge)",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = "Longer edge of the image is scaled to the selected value",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                        Surface(
                            color = appColors.primary.copy(alpha = 0.15f),
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(1.dp, appColors.primary.copy(alpha = 0.5f))
                        ) {
                            Text(
                                text = "${imageMaxEdge} px",
                                color = appColors.primary,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Resolution quick presets
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        DefaultImageCompression.EDGE_OPTIONS.forEach { px ->
                            val isSelected = imageMaxEdge == px
                            Surface(
                                color = if (isSelected) appColors.primary.copy(alpha = 0.2f) else appColors.surfaceVariant.copy(alpha = 0.5f),
                                border = androidx.compose.foundation.BorderStroke(
                                    if (isSelected) 1.5.dp else 1.dp,
                                    if (isSelected) appColors.primary else appColors.border
                                ),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { viewModel.setImageMaxEdge(px) }
                            ) {
                                Box(
                                    modifier = Modifier.padding(vertical = 6.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = "${px}p",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                        color = if (isSelected) appColors.primary else appColors.textPrimary
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    val imageMaxEdgeSliderState = rememberSliderState(
                        value = imageMaxEdge.toFloat(),
                        steps = DefaultImageCompression.EDGE_OPTIONS.size - 2,
                        trackRange = DefaultImageCompression.MIN_MAX_EDGE.toFloat()..DefaultImageCompression.MAX_MAX_EDGE.toFloat()
                    )
                    LaunchedEffect(imageMaxEdge) {
                        val target = imageMaxEdge.toFloat()
                        if (imageMaxEdgeSliderState.value != target) {
                            imageMaxEdgeSliderState.value = target
                        }
                    }
                    Slider(
                        state = imageMaxEdgeSliderState,
                        onValueChange = {
                            imageMaxEdgeSliderState.value = it
                            viewModel.setImageMaxEdge(it.toInt())
                        },
                        colors = SliderDefaults.colors(
                            thumbColor = appColors.primary,
                            activeTrackColor = appColors.primary,
                            inactiveTrackColor = appColors.border
                        )
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // 2. Palette Color Count (PNG8)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = "Palette Color Count (PNG8)",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = "Fewer colors = higher compression and faster DHT transfer",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                        Surface(
                            color = appColors.primary.copy(alpha = 0.15f),
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(1.dp, appColors.primary.copy(alpha = 0.5f))
                        ) {
                            Text(
                                text = "$imageColorCount colors",
                                color = appColors.primary,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Color palette quick presets
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        DefaultImageCompression.PALETTE_PRESETS.forEach { colors ->
                            val isSelected = imageColorCount == colors
                            Surface(
                                color = if (isSelected) appColors.primary.copy(alpha = 0.2f) else appColors.surfaceVariant.copy(alpha = 0.5f),
                                border = androidx.compose.foundation.BorderStroke(
                                    if (isSelected) 1.5.dp else 1.dp,
                                    if (isSelected) appColors.primary else appColors.border
                                ),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { viewModel.setImageColorCount(colors) }
                            ) {
                                Box(
                                    modifier = Modifier.padding(vertical = 6.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = "$colors",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                        color = if (isSelected) appColors.primary else appColors.textPrimary
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    val imageColorCountSliderState = rememberSliderState(
                        value = imageColorCount.toFloat(),
                        trackRange = DefaultImageCompression.MIN_COLORS.toFloat()..DefaultImageCompression.MAX_COLORS.toFloat()
                    )
                    LaunchedEffect(imageColorCount) {
                        val target = imageColorCount.toFloat()
                        if (imageColorCountSliderState.value != target) {
                            imageColorCountSliderState.value = target
                        }
                    }
                    Slider(
                        state = imageColorCountSliderState,
                        onValueChange = {
                            imageColorCountSliderState.value = it
                            viewModel.setImageColorCount(it.toInt())
                        },
                        colors = SliderDefaults.colors(
                            thumbColor = appColors.primary,
                            activeTrackColor = appColors.primary,
                            inactiveTrackColor = appColors.border
                        )
                    )
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 3: DHT INTERVALS ====================
            SettingsSectionHeader(
                title = "DHT Sync Intervals (4 Modes)",
                icon = Icons.Default.Sync
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "BEP 44 Slot Polling Frequency",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Customize message check frequencies in the BitTorrent DHT for each of the 4 application states. Default values are shown in bold.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // Mode 1: Foreground Active Chat (Default: 10 seconds)
                    IntervalDropdownRow(
                        title = "1. Active Foreground Chat",
                        subtitle = "When chatting in an open conversation",
                        currentMillis = intervalForeground,
                        defaultMillis = DefaultIntervals.FOREGROUND_CHAT,
                        onSelect = { viewModel.setIntervalForegroundChat(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Mode 2: App Active / Other Screen (Default: 1 minute)
                    IntervalDropdownRow(
                        title = "2. App Active (Contact List)",
                        subtitle = "When the app is open, but no chat is selected",
                        currentMillis = intervalAppActive,
                        defaultMillis = DefaultIntervals.APP_ACTIVE,
                        onSelect = { viewModel.setIntervalAppActive(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Mode 3: Background Idle (Default: 5 minutes)
                    IntervalDropdownRow(
                        title = "3. Background Idle (Screen On)",
                        subtitle = "When the app is minimized while screen is active",
                        currentMillis = intervalBgIdle,
                        defaultMillis = DefaultIntervals.BACKGROUND_IDLE,
                        onSelect = { viewModel.setIntervalBackgroundIdle(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Mode 4: Deep Sleep / Doze (Default: 15 minutes)
                    IntervalDropdownRow(
                        title = "4. Deep Sleep / Doze (Screen Off)",
                        subtitle = "Doze battery optimization while phone is locked",
                        currentMillis = intervalDoze,
                        defaultMillis = DefaultIntervals.DOZE_SLEEP,
                        onSelect = { viewModel.setIntervalDozeSleep(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Optional Foreground Service (Continuous Low-Latency Listening)
                    val isFgServiceEnabled by viewModel.isForegroundServiceEnabled.collectAsState()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Continuous Listening Mode (Foreground Service)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Maintains a persistent foreground service with a low-latency notification (~10s) at the expense of higher battery usage.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isFgServiceEnabled,
                            onCheckedChange = { viewModel.setForegroundServiceEnabled(it) }
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Battery Optimization Whitelist Request
                    val context = LocalContext.current
                    var isBatteryIgnored by remember {
                        mutableStateOf(BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context))
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Battery Optimization Whitelist (Doze)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = if (isBatteryIgnored) {
                                    "Optimizations disabled — Doze alarms and radio wake up without restrictions."
                                } else {
                                    "Required so Android does not throttle radio wakeups during Doze sleep."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isBatteryIgnored) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        if (!isBatteryIgnored) {
                            Button(
                                onClick = {
                                    BatteryOptimizationHelper.requestIgnoreBatteryOptimizations(context)
                                    isBatteryIgnored = BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context)
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = appColors.primary),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text("Disable", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = Color.Black)
                            }
                        } else {
                            Text(
                                text = "Active ✓",
                                style = MaterialTheme.typography.labelMedium,
                                color = appColors.primary,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 3: DHT REPUBLISHING & TTL ====================
            SettingsSectionHeader(
                title = "DHT Republishing & TTL (Exponential Backoff)",
                icon = Icons.Default.Autorenew
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "DHT Record Refresh & TTL Limit",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "For unacknowledged messages, the node republishes DHT entries with exponentially increasing delays to conserve battery and radio resources. When TTL is exceeded, the message is marked EXPIRED_OFFLINE and radio wakeups are halted.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // Tier 1: 0 - 2h (Default: 15 minutes)
                    IntervalDropdownRow(
                        title = "1. First 2 Hours (Tier 1)",
                        subtitle = "Frequent republishing after sending (default 15 minutes)",
                        currentMillis = intervalRepublishTier1,
                        defaultMillis = DefaultRepublishConfig.TIER1_INTERVAL,
                        options = REPUBLISH_TIER1_OPTIONS,
                        onSelect = { viewModel.setIntervalRepublishTier1(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Tier 2: 2h - 12h (Default: 1 hour)
                    IntervalDropdownRow(
                        title = "2. 2 to 12 Hours (Tier 2)",
                        subtitle = "Intermediate retry interval (default 1 hour)",
                        currentMillis = intervalRepublishTier2,
                        defaultMillis = DefaultRepublishConfig.TIER2_INTERVAL,
                        options = REPUBLISH_TIER2_OPTIONS,
                        onSelect = { viewModel.setIntervalRepublishTier2(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Tier 3: Beyond 12h to TTL (Default: 1.5 hours / 90 minutes)
                    IntervalDropdownRow(
                        title = "3. Beyond 12 Hours (Tier 3)",
                        subtitle = "Long-term republishing (default 1.5 hours / 90 min, prevents BEP 44 expiration ~2h)",
                        currentMillis = intervalRepublishTier3,
                        defaultMillis = DefaultRepublishConfig.TIER3_INTERVAL,
                        options = REPUBLISH_TIER3_OPTIONS,
                        onSelect = { viewModel.setIntervalRepublishTier3(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Max TTL: (Default: 48 hours)
                    IntervalDropdownRow(
                        title = "4. Maximum Record Lifetime (TTL)",
                        subtitle = "After this time, message becomes EXPIRED_OFFLINE and radio ceases wakeups (default 48 hours)",
                        currentMillis = republishMaxTtl,
                        defaultMillis = DefaultRepublishConfig.MAX_TTL,
                        options = REPUBLISH_TTL_OPTIONS,
                        onSelect = { viewModel.setRepublishMaxTtl(it) }
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Crowdsourced DHT Republishing (P2P Relay)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Crowdsourced DHT Republishing (P2P Relay)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Helps deliver messages to offline users and enhances anonymity at minimal bandwidth cost.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isCrowdsourcedRepublishEnabled,
                            onCheckedChange = { viewModel.setCrowdsourcedRepublishEnabled(it) }
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 4: PRIVACY & TOR NETWORK ====================
            SettingsSectionHeader(
                title = "Privacy & TOR Network",
                icon = Icons.Default.Security
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Embedded TOR Routing",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Hides your IP address from public BitTorrent DHT (BEP 44) nodes. KRPC packets are routed through the TOR onion network without external apps (e.g. Orbot).",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // Switch: TOR connection
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "TOR Network Connection",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isTorEnabled) "Enabled (active SOCKS5 routing)" else "Disabled (direct UDP socket)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isTorEnabled) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isTorEnabled,
                            onCheckedChange = { viewModel.setTorEnabled(it) }
                        )
                    }

                    TorBridgeOptions(
                        settings = torBridgeSettings,
                        onModeSelected = viewModel::setTorBridgeMode,
                        onBridgeSaved = viewModel::setTorObfs4Bridge
                    )

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Dual-Stack Transport Selector (Mainline BEP-44 vs libp2p Kademlia)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_transport_mode_section")
                    ) {
                        Text(
                            text = "DHT Transport Layer (Dual-Stack)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Active: ${activeTransportBackend.name} | AutoNAT: ${autoNatStatus.name}",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.primary,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .padding(top = 2.dp, bottom = 8.dp)
                                .testTag("settings_transport_active_status")
                        )

                        TransportMode.entries.forEach { mode ->
                            val isSelected = transportMode == mode
                            val (label, subtitle) = when (mode) {
                                TransportMode.AUTO_FALLBACK ->
                                    "Auto Failover" to "Mainline BEP-44 primary with automatic libp2p Kademlia failover"

                                TransportMode.PRIORITY_ROUTED ->
                                    "Configurable Packet Priorities" to "Per-packet-type preferred path with automatic fallback (DHT for handshakes/text, direct libp2p for graphics & LPC-10 voice)"

                                TransportMode.DUAL_STACK_RACE ->
                                    "Dual-Stack Race (Default)" to "Parallel writes and first-hit race reads across Mainline BEP-44 & libp2p"

                                TransportMode.MAINLINE_BEP44_ONLY ->
                                    "Mainline BEP-44 Only" to "BitTorrent Mainline Kademlia DHT (UDP / Tor TCP relay)"

                                TransportMode.LIBP2P_ONLY ->
                                    "libp2p Kademlia Only" to "Streamed /ipfs/kad/1.0.0 with Circuit Relay v2 & AutoNAT"
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(
                                        if (isSelected) appColors.primary.copy(alpha = 0.12f)
                                        else Color.Transparent
                                    )
                                    .clickable { viewModel.setTransportMode(mode) }
                                    .padding(horizontal = 8.dp, vertical = 6.dp)
                                    .testTag("settings_transport_mode_${mode.name}"),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                RadioButton(
                                    selected = isSelected,
                                    onClick = { viewModel.setTransportMode(mode) }
                                )
                                Column(modifier = Modifier.weight(1f).padding(start = 6.dp)) {
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = appColors.textPrimary,
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                                    )
                                    Text(
                                        text = subtitle,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = appColors.textSecondary
                                    )
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_transport_priorities_section"),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Per-Packet Transport Priorities (Auto-Fallback)",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = { viewModel.resetTransportPriorityPolicyToDefaults() },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                modifier = Modifier.testTag("settings_transport_priorities_reset")
                            ) {
                                Text(
                                    text = "Reset Defaults",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                        val configurableTypes = listOf(
                            TransportPacketType.HANDSHAKE,
                            TransportPacketType.SMALL_TEXT,
                            TransportPacketType.VECTOR_GRAPHIC,
                            TransportPacketType.VOICE_NOTE_LPC10
                        )
                        val selectablePreferences = listOf(
                            TransportPathPreference.DHT_PRIMARY_LIBP2P_FALLBACK to "DHT -> libp2p",
                            TransportPathPreference.LIBP2P_DIRECT_PRIMARY_DHT_FALLBACK to "libp2p Direct -> DHT",
                            TransportPathPreference.DUAL_STACK_RACE to "Race Both"
                        )
                        configurableTypes.forEach { pktType ->
                            val selectedPref = transportPriorityPolicy.preferenceFor(pktType)
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(appColors.border.copy(alpha = 0.25f))
                                    .padding(horizontal = 8.dp, vertical = 6.dp)
                                    .testTag("settings_priority_${pktType.name}")
                            ) {
                                Text(
                                    text = pktType.displayName,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = appColors.textPrimary,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    text = "Active policy: ${selectedPref.displayName}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.textSecondary,
                                    modifier = Modifier.padding(bottom = 4.dp)
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    selectablePreferences.forEach { (pref, shortLabel) ->
                                        val isPrefSelected = selectedPref == pref
                                        FilterChip(
                                            selected = isPrefSelected,
                                            onClick = {
                                                viewModel.setPacketTransportPreference(pktType, pref)
                                            },
                                            label = {
                                                Text(
                                                    text = shortLabel,
                                                    style = MaterialTheme.typography.labelSmall
                                                )
                                            },
                                            modifier = Modifier.testTag("settings_priority_${pktType.name}_${pref.name}")
                                        )
                                    }
                                }
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Switch: Biometric lock
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Biometric App Lock",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isBiometricLockEnabled) "Enabled (requires biometric/PIN)" else "Disabled (direct access)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isBiometricLockEnabled) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isBiometricLockEnabled,
                            onCheckedChange = { viewModel.setBiometricLockEnabled(it) }
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // App PIN
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "App Lock PIN",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isAppLockPinSet) "Set (required to unlock)" else "Not set (direct access or biometric)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isAppLockPinSet) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (isAppLockPinSet) {
                                OutlinedButton(
                                    onClick = { viewModel.setAppLockPin(null) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) {
                                    Text("Remove", fontSize = 12.sp)
                                }
                            }
                            Button(
                                onClick = {
                                    pinDialogInput = ""
                                    showPinDialog = true
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = appColors.primary),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                                modifier = Modifier.testTag("settings_pin_setup_button")
                            ) {
                                Text(
                                    if (isAppLockPinSet) "Change" else "Set",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color.Black
                                )
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Duress PIN
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = "Duress PIN",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = appColors.textPrimary,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "🛡️ Panic Wipe",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFFE53935),
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = "Entering this PIN on the lock screen immediately wipes the database master key in AndroidKeyStore and opens an innocent empty personal notes screen (Decoy).",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                            if (isDuressPinSet) {
                                Text(
                                    text = "Configured and active ✓",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (isDuressPinSet) {
                                OutlinedButton(
                                    onClick = { viewModel.setDuressPin(null) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) {
                                    Text("Remove", fontSize = 12.sp)
                                }
                            }
                            Button(
                                onClick = {
                                    duressPinDialogInput = ""
                                    showDuressPinDialog = true
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFE53935)),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                                modifier = Modifier.testTag("settings_duress_pin_setup_button")
                            ) {
                                Text(
                                    if (isDuressPinSet) "Change" else "Set",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color.White
                                )
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Offline Shamir's Secret Sharing (k=2, n=3 over GF(256)) Identity Recovery QR
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_shamir_recovery_section")
                    ) {
                        Text(
                            text = "Offline Identity Recovery (Shamir 2-of-3 QR)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Split your 32-byte Master Identity Seed into 3 QR shares over GF(256). Any 2 shares recover your identity 100% offline.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(top = 2.dp)
                        )
                        Text(
                            text = "Identity ID: $masterIdentityFingerprint",
                            style = MaterialTheme.typography.labelSmall,
                            color = appColors.primary,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .padding(top = 4.dp, bottom = 8.dp)
                                .testTag("settings_shamir_fingerprint")
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val shares = viewModel.generateShamirRecoveryShares()
                                    shamirGeneratedShares = shares.map { s ->
                                        s to QrCodeUtil.generateShamirShareQrBitmap(s, size = 380)
                                    }
                                    showShamirGenerateDialog = true
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_shamir_generate_button")
                            ) {
                                Text("Generate 3 QR", fontSize = 12.sp)
                            }
                            Button(
                                onClick = {
                                    shamirRecoverStatus = null
                                    showShamirRecoverDialog = true
                                },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = appColors.primary,
                                    contentColor = Color.Black
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_shamir_recover_button")
                            ) {
                                Text("Recover (2 Shares)", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Export / Import Steganographic Backup (PNG-8)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_stego_backup_section")
                    ) {
                        Text(
                            text = "Export / Import Steganographic Backup (PNG)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Offline post-quantum encrypted PNG-8 image backup (Deflate + PBKDF2-HMAC-SHA512 + AES-256-GCM) embedded inside procedural artwork without any network or DHT traffic.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { showStegoBackupExportDialog = true },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_stego_backup_export_button")
                            ) {
                                Text("Export PNG", fontSize = 12.sp)
                            }
                            Button(
                                onClick = { showStegoBackupImportDialog = true },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = appColors.primary,
                                    contentColor = Color.Black
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_stego_backup_import_button")
                            ) {
                                Text("Import PNG", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Switch: Strict Poisson Traffic Shaping
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Strict Poisson Traffic Shaping",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isStrictPoissonShapingEnabled) {
                                    "Messages, rekeying, and image chunks wait for scheduled Poisson sends to obscure their timing."
                                } else {
                                    "Messages and image chunks can send without waiting for a Poisson interval."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isStrictPoissonShapingEnabled) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isStrictPoissonShapingEnabled,
                            onCheckedChange = viewModel::setStrictPoissonShapingEnabled,
                            modifier = Modifier.testTag("settings_strict_poisson_switch")
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    Text(
                        text = "Privacy Profile",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(bottom = 6.dp)
                    )
                    PrivacyProfileSelectorRow(
                        selectedProfile = privacyProfile,
                        isCustomOverride = privacyPosture.isCustomOverride,
                        onSelectProfile = viewModel::applyPrivacyProfile
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    PrivacyPostureCard(posture = privacyPosture)

                    Spacer(modifier = Modifier.height(8.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Constant-Rate Polling",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Keeps poll cadence decoupled from opening a chat (60s while awake).",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isConstantRatePollingEnabled) appColors.primary else appColors.textSecondary
                            )
                        }
                        Switch(
                            checked = isConstantRatePollingEnabled,
                            onCheckedChange = viewModel::setConstantRatePollingEnabled,
                            modifier = Modifier.testTag("settings_constant_rate_polling_switch")
                        )
                    }

                    Spacer(modifier = Modifier.height(6.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Direct Peer Stream (libp2p)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isDirectStreamEnabled) {
                                    "Permitted over Tor only; clearnet direct IP pairing remains blocked."
                                } else {
                                    "Blocked completely — traffic uses store-and-forward DHT slots only."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (!isDirectStreamEnabled) appColors.primary else appColors.textSecondary
                            )
                        }
                        Switch(
                            checked = isDirectStreamEnabled,
                            onCheckedChange = viewModel::setDirectStreamEnabled,
                            modifier = Modifier.testTag("settings_direct_stream_switch")
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Switch: Zero-Overhead Cover-ACK Read Receipts (default enabled)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Send Read Receipts (Zero-Overhead)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isReadReceiptsEnabled) {
                                    "Enabled — embeds an encrypted read-status bitmap inside unused CSPRNG bytes of Cover-ACK frames with zero extra DHT packets."
                                } else {
                                    "Disabled — delivery confirmations still work normally, but contacts are never informed when you read their messages."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isReadReceiptsEnabled) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isReadReceiptsEnabled,
                            onCheckedChange = { viewModel.setReadReceiptsEnabled(it) },
                            modifier = Modifier.testTag("settings_read_receipts_switch")
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "SQIsign authentication",
                            style = MaterialTheme.typography.bodyMedium,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Sign selected outgoing direct messages. Signature badges require SAS verification.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                        val options = listOf(
                            Triple("Text messages", signDirectText, viewModel.settingsManager::setSignDirectText),
                            Triple("Vector sketches", signDirectSketch, viewModel.settingsManager::setSignDirectSketch)
                        )
                        for ((label, checked, onCheckedChange) in options) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .toggleable(value = checked, role = Role.Checkbox, onValueChange = onCheckedChange),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(checked = checked, onCheckedChange = null)
                                Spacer(Modifier.width(10.dp))
                                Text(label, color = appColors.textPrimary)
                            }
                        }
                        SqiSignBenchmarkControl(
                            isRunning = isSqiSignBenchmarkRunning,
                            result = sqiSignBenchmarkResult,
                            error = sqiSignBenchmarkError,
                            onRunClick = { viewModel.runSqiSignBenchmark() }
                        )
                    }

                    // DHT latency tradeoff info
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.6f),
                        shape = RoundedCornerShape(12.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, appColors.border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 12.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Text(
                                text = "⚠️",
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.padding(end = 10.dp)
                            )
                            Column {
                                Text(
                                    text = "Increased Latency (DHT Tradeoff)",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = appColors.textPrimary
                                )
                                Text(
                                    text = "Routing through 3 Tor relays increases DHT response times (RTT) from tens of milliseconds to 1–3 seconds. Sending and receiving messages may take longer.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = appColors.textSecondary,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                        }
                    }

                    // Real-time Tor status
                    TorStatusCard(
                        isTorEnabled = isTorEnabled,
                        torState = torState,
                        torDiagnostics = torDiagnostics
                    )
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION: SAFETY CANARY & DEAD MAN'S SWITCH ====================
            SettingsSectionHeader(
                title = "Dead Man's Switch & Safety Canary",
                icon = Icons.Default.Shield
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Automated Dead Man's Switch",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "If no user activity or check-in is detected within the configured timeout period, the app automatically dispatches an encrypted 900 B emergency canary alarm frame to your designated trusted contacts within normal background Poisson cover traffic (zero traffic analysis signature).",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // Master Toggle
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Dead Man's Switch",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isDeadManSwitchEnabled) "Active • Monitoring check-in timer" else "Disabled",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isDeadManSwitchEnabled) ElectricGreen else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isDeadManSwitchEnabled,
                            onCheckedChange = { viewModel.setDeadManSwitchEnabled(it) },
                            modifier = Modifier.testTag("settings_dead_man_switch_toggle")
                        )
                    }

                    if (isDeadManSwitchEnabled) {
                        HorizontalDivider(
                            color = appColors.border,
                            modifier = Modifier.padding(vertical = 12.dp)
                        )

                        // Inactivity Timeout Selector
                        Text(
                            text = "Inactivity Timeout",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = appColors.textPrimary
                        )
                        Text(
                            text = "Time without check-in before canary alarm triggers:",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(12, 24, 48, 72, 168).forEach { hours ->
                                val label = if (hours == 168) "7d" else "${hours}h"
                                val isSelected = deadManSwitchTimeoutHours == hours
                                FilterChip(
                                    selected = isSelected,
                                    onClick = { viewModel.setDeadManSwitchTimeoutHours(hours) },
                                    label = { Text(label, fontSize = 12.sp) },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = CryptoPurple,
                                        selectedLabelColor = Color.White
                                    ),
                                    modifier = Modifier.testTag("settings_dead_man_timeout_$hours")
                                )
                            }
                        }

                        HorizontalDivider(
                            color = appColors.border,
                            modifier = Modifier.padding(vertical = 12.dp)
                        )

                        // Emergency Note
                        Text(
                            text = "Emergency Custom Note",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = appColors.textPrimary
                        )
                        Text(
                            text = "Embedded into the encrypted 900 B canary frame upon dispatch:",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                        )
                        OutlinedTextField(
                            value = deadManEmergencyNote,
                            onValueChange = { if (it.length <= 150) viewModel.setDeadManEmergencyNote(it) },
                            placeholder = { Text("Emergency SOS note...") },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_dead_man_note_input"),
                            singleLine = false,
                            maxLines = 3
                        )

                        HorizontalDivider(
                            color = appColors.border,
                            modifier = Modifier.padding(vertical = 12.dp)
                        )

                        // Designated Trusted Contacts
                        Text(
                            text = "Designated Trusted Contacts",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = appColors.textPrimary
                        )
                        Text(
                            text = "Select who receives the canary alarm (if none selected, all contacts are alerted on duress):",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(top = 2.dp, bottom = 8.dp)
                        )

                        if (contacts.isEmpty()) {
                            Text(
                                text = "No contacts added yet.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        } else {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                contacts.filter { it.id != ChatRepository.SELF_CONTACT_ID }.forEach { contact ->
                                    val isTrusted = deadManTrustedContactIds.contains(contact.id)
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(8.dp))
                                            .clickable { viewModel.toggleDeadManTrustedContact(contact.id) }
                                            .padding(vertical = 4.dp, horizontal = 4.dp)
                                            .testTag("settings_dead_man_contact_${contact.id}")
                                    ) {
                                        Checkbox(
                                            checked = isTrusted,
                                            onCheckedChange = { viewModel.toggleDeadManTrustedContact(contact.id) },
                                            colors = CheckboxDefaults.colors(checkedColor = CryptoPurple)
                                        )
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text(
                                            text = contact.rawName,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = appColors.textPrimary,
                                            fontWeight = if (isTrusted) FontWeight.Bold else FontWeight.Normal
                                        )
                                    }
                                }
                            }
                        }

                        HorizontalDivider(
                            color = appColors.border,
                            modifier = Modifier.padding(vertical = 12.dp)
                        )

                        // Check-in status & "I'm OK" button
                        val lastCheckInStr = remember(lastUserActivityTimestamp) {
                            if (lastUserActivityTimestamp > 0L) {
                                SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(lastUserActivityTimestamp))
                            } else {
                                "Never"
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = "Last Check-in",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = appColors.textPrimary
                                )
                                Text(
                                    text = lastCheckInStr,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = appColors.textSecondary
                                )
                            }
                            Button(
                                onClick = { viewModel.recordUserActivity() },
                                colors = ButtonDefaults.buttonColors(containerColor = ElectricGreen),
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.testTag("settings_dead_man_checkin_button")
                            ) {
                                Text("I'm OK / Check-In", color = Color.Black, fontWeight = FontWeight.Bold)
                            }
                        }

                        if (isCanaryTriggered) {
                            Spacer(modifier = Modifier.height(10.dp))
                            Surface(
                                color = CrimsonDanger.copy(alpha = 0.15f),
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.dp, CrimsonDanger),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "⚠️ Canary frame was triggered and queued!",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CrimsonDanger,
                                        fontWeight = FontWeight.Bold
                                    )
                                    TextButton(
                                        onClick = { viewModel.resetCanaryTriggered() }
                                    ) {
                                        Text("Reset", color = CrimsonDanger, fontWeight = FontWeight.Bold)
                                    }
                                }
                            }
                        }
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    // Manual Emergency SOS Trigger
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text(
                                text = "Manual Emergency SOS",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold,
                                color = CrimsonDanger
                            )
                            Text(
                                text = "Immediately queues a Safety Canary alarm frame into background cover traffic for all contacts.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        }
                        Button(
                            onClick = { viewModel.triggerManualSos() },
                            colors = ButtonDefaults.buttonColors(containerColor = CrimsonDanger),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.testTag("settings_emergency_sos_button")
                        ) {
                            Text("SOS", color = Color.White, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 5: SELF-CONVERSATION / DHT TEST ====================
            SettingsSectionHeader(
                title = "Self-Conversation (DHT Test & Notes)",
                icon = Icons.Default.Bookmark
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "🔒 Encrypted Notes & DHT Loopback Test",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "You can send messages to yourself. Messages are post-quantum encrypted (ML-KEM/AES-256-GCM), published to the BitTorrent DHT and read back, verifying P2P leaf node operation.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    Button(
                        onClick = onOpenSelfNotes,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = appColors.primary,
                            contentColor = Color.Black
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_self_notes_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.Chat,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Open Self-Conversation / Notes",
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))

            // ==================== SECTION 6: MASTER'S THESIS RESEARCH & FIREBASE ====================
            SettingsSectionHeader(
                title = "Academic Research (Master's Thesis)",
                icon = Icons.Default.Analytics
            )

            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Closed-Group Offline Experiment Export",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = if (isOfflineExperimentEnabled) {
                            "Offline experiment recording: Active • Exports AES-256 blinded_private_dht_experiment.zip without Google or Firebase."
                        } else {
                            "Offline experiment recording: Inactive • Package 9 CSVs, DHT retention stats, and libp2p logs into an AES-256 ZIP without Google or Firebase."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isOfflineExperimentEnabled) appColors.primary else appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 12.dp)
                    )
                    Button(
                        onClick = onOpenExportResearchData,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = appColors.primary,
                            contentColor = Color.Black
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("settings_open_export_research_data_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Export Research Data",
                            fontWeight = FontWeight.Bold
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 16.dp)
                    )

                    Text(
                        text = "🔬 Anonymous Telemetry & Retention Analysis",
                        style = MaterialTheme.typography.titleSmall,
                        color = appColors.textPrimary,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Consent to collect and upload coarse statistical aggregates only (latency histograms, percentiles, delivery/republish counts, and resource summaries) to an optional Firebase receiver. No raw CSVs, no DHT/group target prefixes, and no exact event timestamps are uploaded. Local passive traces, active 15-min DHT retention probes, and closed-group offline CSV experiments are separate opt-in consents (all default OFF) and are never mixed into Firebase uploads.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 16.dp)
                    )

                    // Switch: Send anonymous stats (default off)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 16.dp)) {
                            Text(
                                text = "Send Anonymous Telemetry",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (isAnonymousStatsEnabled) "Enabled (aggregate-only Firebase sync; isolated from offline experiments)" else "Disabled (default, Firebase SDK stays uninitialized)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isAnonymousStatsEnabled) appColors.primary else appColors.textSecondary,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                        Switch(
                            checked = isAnonymousStatsEnabled,
                            onCheckedChange = { enabled ->
                                if (enabled) {
                                    showResearchConsentDialog = true
                                } else {
                                    viewModel.setAnonymousStatsEnabled(false)
                                }
                            },
                            modifier = Modifier.testTag("settings_research_telemetry_switch")
                        )
                    }

                    if (isAnonymousStatsEnabled) {
                        HorizontalDivider(
                            color = appColors.border,
                            modifier = Modifier.padding(vertical = 14.dp)
                        )

                        // Firebase sync status
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(bottom = 12.dp)
                        ) {
                            Text(
                                text = "Firebase Status: ",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = researchSyncStatus,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (researchSyncStatus.contains("Synced") || researchSyncStatus.contains("Authenticated") || researchSyncStatus.contains("synchronized")) ElectricGreen else appColors.primary,
                                modifier = Modifier.testTag("settings_research_status_text")
                            )
                        }

                        // Telemetry metric cards
                        Text(
                            text = "Recorded research metrics:",
                            style = MaterialTheme.typography.labelMedium,
                            color = appColors.textSecondary,
                            modifier = Modifier.padding(bottom = 8.dp)
                        )

                        Column(
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                ResearchMetricCard(
                                    title = "Sent (initial)",
                                    count = researchFirstSendCount,
                                    modifier = Modifier.weight(1f)
                                )
                                ResearchMetricCard(
                                    title = "Own republishes",
                                    count = researchOwnRepublishCount,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                ResearchMetricCard(
                                    title = "P2P relay (others)",
                                    count = researchCrowdRepublishCount,
                                    modifier = Modifier.weight(1f)
                                )
                                ResearchMetricCard(
                                    title = "Received from DHT",
                                    count = researchPacketsReceivedCount,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                ResearchMetricCard(
                                    title = "Retention samples (TTL)",
                                    count = researchTtlSamplesCount,
                                    modifier = Modifier.weight(1f)
                                )
                                ResearchMetricCard(
                                    title = "Total events",
                                    count = researchEventsCount,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(12.dp))

                        // Comparative Mainline BEP-44 vs libp2p Kademlia Thesis Telemetry Card
                        val comparisonSummary = remember(
                            researchMainlineOpsCount,
                            researchLibp2pOpsCount,
                            researchTransportFailoverCount,
                            researchTtlSamplesCount,
                            transportMode
                        ) {
                            viewModel.getTransportComparisonSummary()
                        }
                        val mainlineRecMin = comparisonSummary?.mainlineBep44?.recommendedOptimalRepublishIntervalMinutes
                            ?: 0.0
                        val libp2pRecMin = comparisonSummary?.libp2pKademlia?.recommendedOptimalRepublishIntervalMinutes
                            ?: 0.0

                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = appColors.background,
                            border = BorderStroke(1.dp, appColors.border),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_research_transport_comparison")
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = "Mainline BEP-44 vs libp2p Kademlia",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = formatTransportComparisonLine(
                                        label = "Mainline BEP-44",
                                        ops = researchMainlineOpsCount,
                                        successRatePct = researchMainlineSuccessRatePct,
                                        avgRttMs = researchMainlineAvgRttMs,
                                        optimalRepublishMin = mainlineRecMin
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = appColors.textPrimary,
                                    fontFamily = FontFamily.Monospace
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = formatTransportComparisonLine(
                                        label = "libp2p Kademlia",
                                        ops = researchLibp2pOpsCount,
                                        successRatePct = researchLibp2pSuccessRatePct,
                                        avgRttMs = researchLibp2pAvgRttMs,
                                        optimalRepublishMin = libp2pRecMin
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = appColors.textPrimary,
                                    fontFamily = FontFamily.Monospace
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = "Auto-failovers triggered: $researchTransportFailoverCount",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.textSecondary
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(14.dp))

                        // Retention sampling interval (TTL)
                        IntervalDropdownRow(
                            title = "Retention Sampling Interval (TTL)",
                            subtitle = "How often to probe the DHT for packet survival (default every 15 minutes)",
                            currentMillis = statsProbeIntervalMs,
                            defaultMillis = 15 * 60 * 1000L,
                            options = RESEARCH_PROBE_INTERVAL_OPTIONS,
                            onSelect = { viewModel.setStatsProbeIntervalMs(it) }
                        )

                        Spacer(modifier = Modifier.height(14.dp))

                        // Main button: Export complete research package (.ZIP)
                        Button(
                            onClick = {
                                val intent = viewModel.getShareZipIntent(context)
                                if (intent != null) {
                                    context.startActivity(Intent.createChooser(intent, "Share research ZIP bundle"))
                                } else {
                                    android.widget.Toast.makeText(context, "No research data to export", android.widget.Toast.LENGTH_SHORT).show()
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = appColors.primary,
                                contentColor = Color.Black
                            ),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_research_export_zip_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Share,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Export research package (.ZIP)",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp
                            )
                        }

                        Spacer(modifier = Modifier.height(8.dp))

                        // Action buttons: Export CSV and Force Firebase Sync
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val intent = viewModel.getShareCsvIntent(context)
                                    if (intent != null) {
                                        context.startActivity(Intent.createChooser(intent, "Share / Download .CSV file"))
                                    }
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_research_export_csv_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Download,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "Export CSV",
                                    fontSize = 11.sp
                                )
                            }

                            OutlinedButton(
                                onClick = { viewModel.triggerFirebaseSyncNow() },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("settings_research_sync_firebase_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Default.CloudUpload,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "Sync to Firebase",
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showPinDialog) {
        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = { showPinDialog = false },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Set App Lock PIN") },
            text = {
                Column {
                    Text(
                        "Enter a PIN (4-16 digits) required to unlock the app.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = pinDialogInput,
                        onValueChange = { pinDialogInput = it },
                        label = { Text("New PIN") },
                        singleLine = true,
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                            keyboardType = androidx.compose.ui.text.input.KeyboardType.NumberPassword
                        ),
                        modifier = Modifier.testTag("pin_dialog_input")
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val trimmed = pinDialogInput.trim()
                        if (trimmed.length >= 4) {
                            viewModel.setAppLockPin(trimmed)
                            showPinDialog = false
                        }
                    },
                    modifier = Modifier.testTag("pin_dialog_confirm_button")
                ) {
                    Text("Save")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showPinDialog = false },
                    modifier = Modifier.testTag("pin_dialog_dismiss_button")
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showDuressPinDialog) {
        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = { showDuressPinDialog = false },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Set Duress PIN") },
            text = {
                Column {
                    Text(
                        "⚠️ WARNING: Entering this PIN on the lock screen permanently wipes the master encryption key from hardware security (AndroidKeyStore) and opens an empty decoy notes screen.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFE53935)
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = duressPinDialogInput,
                        onValueChange = { duressPinDialogInput = it },
                        label = { Text("Duress PIN (different from normal PIN)") },
                        singleLine = true,
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                            keyboardType = androidx.compose.ui.text.input.KeyboardType.NumberPassword
                        ),
                        modifier = Modifier.testTag("duress_pin_dialog_input")
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val trimmed = duressPinDialogInput.trim()
                        if (trimmed.length >= 4) {
                            viewModel.setDuressPin(trimmed)
                            showDuressPinDialog = false
                        }
                    },
                    modifier = Modifier.testTag("duress_pin_dialog_confirm_button")
                ) {
                    Text("Save Duress PIN")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showDuressPinDialog = false },
                    modifier = Modifier.testTag("duress_pin_dialog_dismiss_button")
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showResearchConsentDialog) {
        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = { showResearchConsentDialog = false },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("🔬 ", fontSize = 20.sp)
                    Text("Informed Research Consent", fontWeight = FontWeight.Bold)
                }
            },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "Research project conducted as part of a Master's Thesis in Computer Science.\nThe study evaluates censorship resistance, Poisson traffic masking properties, and empirical DHT record retention in BitTorrent Mainline DHT (BEP 44) with post-quantum cryptography.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textPrimary
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        "🛡️ ZERO LEAK GUARANTEE (Zero-Leakage):",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF00E676)
                    )
                    Text(
                        "• NO private keys (ML-KEM-512, X25519, Ed25519) or KDF seeds ever leave the device.\n" +
                            "• NO message contents, contact names, or user identities are ever recorded.\n" +
                            "• NO raw CSV files, DHT/group/message target prefixes, or exact event timestamps are included in standard remote uploads (only coarse hour-bucketed aggregates).\n" +
                            "• Earlier offline-experiment and local passive sessions are strictly isolated and never uploaded when Firebase sync is enabled.\n" +
                            "• The optional Firebase SDK stays uninitialized until this consent is enabled; device model, Android version, app version, and session aggregates are sent only while enabled.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        fontSize = 11.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        "📊 METRICS COLLECTED:",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = appColors.primary
                    )
                    Text(
                        "1. Poisson Traffic Shaping: aggregate interval summaries, Kolmogorov-Smirnov test statistics, wakeup jitter averages, packet role distributions.\n" +
                            "2. DHT Convergence: put/get latency histograms and percentiles, KRPC timeout rates, replica survival curves, /24 subnet entropy.\n" +
                            "3. Delivery & Rekeying: aggregate delivery and Cover ACK latencies by lifecycle state and transport (Wi-Fi, Cellular, Tor), KEM rekeying averages.\n" +
                            "4. Anomaly Counts: aggregate counts of rejected Ed25519 signatures, invalid AEAD tags, rollback attempts, and blocked clearnet leaks.\n" +
                            "5. Energy & Resource Costs: coarse battery current (μAh/h), RAM/PSS overhead, and total DHT byte rates.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        fontSize = 11.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        "Participation is completely voluntary. You can disable telemetry at any time with a single click, immediately cancelling pending/active uploads and clearing remote aggregate state.",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = appColors.textPrimary,
                        fontSize = 11.sp
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        viewModel.setAnonymousStatsEnabled(true)
                        showResearchConsentDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = appColors.primary),
                    modifier = Modifier.testTag("research_consent_confirm_button")
                ) {
                    Text("I Agree and Enable", color = Color.Black, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showResearchConsentDialog = false
                    },
                    modifier = Modifier.testTag("research_consent_dismiss_button")
                ) {
                    Text("Cancel", color = appColors.textSecondary)
                }
            }
        )
    }

    if (showShamirGenerateDialog) {
        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = {
                shamirGeneratedShares.forEach { it.first.zero() }
                shamirGeneratedShares = emptyList()
                showShamirGenerateDialog = false
            },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Shamir 2-of-3 Recovery Shares", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 440.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Store each QR code in a separate physical location. Any 2 of 3 shares reconstruct your 32-byte Master Identity Seed offline.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    shamirGeneratedShares.forEach { (share, bitmap) ->
                        val qrStr = remember(share) { share.encodeQrString() }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = appColors.surfaceVariant.copy(alpha = 0.5f),
                            border = BorderStroke(1.dp, appColors.border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(
                                    text = "Share ${share.index} / ${share.totalShares} (k=${share.threshold})",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = appColors.primary
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Image(
                                    bitmap = bitmap.asImageBitmap(),
                                    contentDescription = "Shamir Share ${share.index} QR Code",
                                    modifier = Modifier.size(160.dp)
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = qrStr,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = appColors.textSecondary,
                                    maxLines = 2
                                )
                                TextButton(
                                    onClick = {
                                        val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                                        cm?.setPrimaryClip(
                                            android.content.ClipData.newPlainText("Shamir Share ${share.index}", qrStr)
                                        )
                                        android.widget.Toast.makeText(
                                            context,
                                            "Copied Share ${share.index}",
                                            android.widget.Toast.LENGTH_SHORT
                                        ).show()
                                    }
                                ) {
                                    Text("Copy Share ${share.index}", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        shamirGeneratedShares.forEach { it.first.zero() }
                        shamirGeneratedShares = emptyList()
                        showShamirGenerateDialog = false
                    },
                    modifier = Modifier.testTag("shamir_generate_close_button")
                ) {
                    Text("Close")
                }
            }
        )
    }

    if (showShamirRecoverDialog) {
        var activeShareSlot by remember { mutableIntStateOf(1) }
        val qrImagePicker = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.GetContent()
        ) { uri ->
            if (uri != null) {
                val decoded = QrCodeUtil.decodeShamirShareFromUri(context, uri)
                if (decoded != null) {
                    val str = decoded.encodeQrString()
                    decoded.zero()
                    if (activeShareSlot == 1) shamirShare1Input = str else shamirShare2Input = str
                    shamirRecoverStatus = "Loaded QR share into Slot $activeShareSlot"
                } else {
                    shamirRecoverStatus = "Could not decode a valid PQCHAT-SSS-V1 QR share from selected image"
                }
            }
        }

        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = { showShamirRecoverDialog = false },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Recover Offline Identity (2-of-3)", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Scan or paste any 2 recovery QR shares to reconstruct your Master Identity Seed locally.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    OutlinedTextField(
                        value = shamirShare1Input,
                        onValueChange = { shamirShare1Input = it },
                        label = { Text("Share #1 (PQCHAT-SSS-V1:...)") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("shamir_recover_share1_input")
                    )
                    OutlinedButton(
                        onClick = {
                            activeShareSlot = 1
                            qrImagePicker.launch("image/*")
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Load Share #1 QR Image", fontSize = 12.sp)
                    }
                    OutlinedTextField(
                        value = shamirShare2Input,
                        onValueChange = { shamirShare2Input = it },
                        label = { Text("Share #2 (PQCHAT-SSS-V1:...)") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("shamir_recover_share2_input")
                    )
                    OutlinedButton(
                        onClick = {
                            activeShareSlot = 2
                            qrImagePicker.launch("image/*")
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Load Share #2 QR Image", fontSize = 12.sp)
                    }
                    shamirRecoverStatus?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (msg.startsWith("Restored") || msg.startsWith("Loaded")) ElectricGreen else Color(0xFFE53935),
                            modifier = Modifier.testTag("shamir_recover_status")
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val res = viewModel.recoverIdentityFromShamirShares(shamirShare1Input, shamirShare2Input)
                        res.onSuccess { fp ->
                            shamirRecoverStatus = "Restored offline identity: $fp"
                        }.onFailure { err ->
                            shamirRecoverStatus = "Recovery failed: ${err.message}"
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = appColors.primary, contentColor = Color.Black),
                    modifier = Modifier.testTag("shamir_recover_confirm_button")
                ) {
                    Text("Recover", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showShamirRecoverDialog = false }) {
                    Text("Close")
                }
            }
        )
    }

    if (showStegoBackupExportDialog) {
        val backupPassphrase = remember { TextFieldState() }
        val backupPassphraseConfirm = remember { TextFieldState() }
        var includeMasterSeed by remember { mutableStateOf(true) }
        var includeLocalCfg by remember { mutableStateOf(true) }
        val nonSelfContacts = remember(contacts) {
            contacts.filter { it.id != ChatRepository.SELF_CONTACT_ID }
        }
        var selectedContactIds by remember(nonSelfContacts) {
            mutableStateOf(nonSelfContacts.map { it.id }.toSet())
        }
        var selectedStyle by remember { mutableStateOf(StegoIdentityBackup.CoverArtStyle.FRACTAL_LANDSCAPE) }
        var isExporting by remember { mutableStateOf(false) }
        var exportStatus by remember { mutableStateOf<String?>(null) }
        var generatedPngBytes by remember { mutableStateOf<ByteArray?>(null) }

        val saveBackupLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.CreateDocument("image/png")
        ) { uri ->
            val bytes = generatedPngBytes
            if (uri != null && bytes != null) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    }
                }.onSuccess {
                    exportStatus = "Saved offline steganographic backup (${bytes.size / 1024} KB)"
                }.onFailure { err ->
                    exportStatus = "Failed to save file: ${err.message}"
                }
            }
        }

        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = {
                backupPassphrase.clearText()
                backupPassphraseConfirm.clearText()
                generatedPngBytes = null
                showStegoBackupExportDialog = false
            },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Export Steganographic Backup (PNG-8)", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 440.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Generates innocent-looking procedural PNG-8 artwork with an authenticated Deflate + PBKDF2-HMAC-SHA512 + AES-256-GCM container.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { includeMasterSeed = !includeMasterSeed }
                    ) {
                        Checkbox(checked = includeMasterSeed, onCheckedChange = { includeMasterSeed = it })
                        Text("Master Identity Seed (32 B)", style = MaterialTheme.typography.bodySmall)
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { includeLocalCfg = !includeLocalCfg }
                    ) {
                        Checkbox(checked = includeLocalCfg, onCheckedChange = { includeLocalCfg = it })
                        Text("Local App Configuration", style = MaterialTheme.typography.bodySmall)
                    }
                    if (nonSelfContacts.isNotEmpty()) {
                        Text(
                            text = "Contacts to include (${selectedContactIds.size}/${nonSelfContacts.size}):",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = appColors.textPrimary
                        )
                        nonSelfContacts.forEach { contact ->
                            val isChecked = selectedContactIds.contains(contact.id)
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selectedContactIds = if (isChecked) {
                                            selectedContactIds - contact.id
                                        } else {
                                            selectedContactIds + contact.id
                                        }
                                    }
                            ) {
                                Checkbox(
                                    checked = isChecked,
                                    onCheckedChange = { checked ->
                                        selectedContactIds = if (checked) {
                                            selectedContactIds + contact.id
                                        } else {
                                            selectedContactIds - contact.id
                                        }
                                    }
                                )
                                Text(contact.rawName, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    Text(
                        text = "Cover Art Style:",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = appColors.textPrimary
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StegoIdentityBackup.CoverArtStyle.entries.forEach { style ->
                            val isSelected = selectedStyle == style
                            OutlinedButton(
                                onClick = { selectedStyle = style },
                                colors = if (isSelected) {
                                    ButtonDefaults.outlinedButtonColors(
                                        containerColor = appColors.primary.copy(alpha = 0.16f)
                                    )
                                } else {
                                    ButtonDefaults.outlinedButtonColors()
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(style.displayName, fontSize = 11.sp)
                            }
                        }
                    }
                    OutlinedSecureTextField(
                        state = backupPassphrase,
                        label = { Text("Backup Passphrase (min ${StegoIdentityBackup.MIN_PASSPHRASE_LENGTH} chars)") },
                        textObfuscationMode = TextObfuscationMode.Hidden,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("stego_backup_export_passphrase_input")
                    )
                    OutlinedSecureTextField(
                        state = backupPassphraseConfirm,
                        label = { Text("Confirm Passphrase") },
                        textObfuscationMode = TextObfuscationMode.Hidden,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("stego_backup_export_confirm_passphrase_input")
                    )
                    exportStatus?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (msg.startsWith("Generated") || msg.startsWith("Saved")) ElectricGreen else Color(0xFFE53935),
                            modifier = Modifier.testTag("stego_backup_export_status")
                        )
                    }
                    if (generatedPngBytes != null) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { saveBackupLauncher.launch("pqchat_backup.png") },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Save PNG", fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = {
                                    val bytes = generatedPngBytes ?: return@OutlinedButton
                                    runCatching {
                                        val dir = java.io.File(context.cacheDir, "backups").apply { mkdirs() }
                                        val file = java.io.File(dir, "pqchat_backup.png")
                                        file.writeBytes(bytes)
                                        val uri = FileProvider.getUriForFile(
                                            context,
                                            "${context.packageName}.fileprovider",
                                            file
                                        )
                                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = "image/png"
                                            putExtra(Intent.EXTRA_STREAM, uri)
                                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                        }
                                        context.startActivity(Intent.createChooser(shareIntent, "Export PNG-8 Backup"))
                                    }.onFailure { err ->
                                        exportStatus = "Share failed: ${err.message}"
                                    }
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Share PNG", fontSize = 12.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !isExporting,
                    onClick = {
                        val passphrase = backupPassphrase.text
                        if (passphrase.length < StegoIdentityBackup.MIN_PASSPHRASE_LENGTH) {
                            exportStatus = "Passphrase must be at least ${StegoIdentityBackup.MIN_PASSPHRASE_LENGTH} characters"
                            return@Button
                        }
                        if (!passphrase.contentEquals(backupPassphraseConfirm.text)) {
                            exportStatus = "Passphrases do not match"
                            return@Button
                        }
                        isExporting = true
                        exportStatus = null
                        val passCopy = passphrase.toString()
                        coroutineScope.launch {
                            val res = viewModel.exportStegoBackupPng(
                                passphrase = passCopy,
                                selectedContactIds = selectedContactIds,
                                includeMasterIdentity = includeMasterSeed,
                                includeLocalConfig = includeLocalCfg,
                                coverStyle = selectedStyle
                            )
                            isExporting = false
                            res.onSuccess { png ->
                                generatedPngBytes = png
                                val inspection = viewModel.inspectStegoBackupPng(png)
                                exportStatus = "Generated PNG-8 (${png.size / 1024} KB, ${inspection.kdfIterations} PBKDF2 iterations)"
                            }.onFailure { err ->
                                exportStatus = "Export failed: ${err.message}"
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = appColors.primary, contentColor = Color.Black),
                    modifier = Modifier.testTag("stego_backup_export_generate_button")
                ) {
                    Text(if (isExporting) "Encrypting..." else "Generate PNG", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        backupPassphrase.clearText()
                        backupPassphraseConfirm.clearText()
                        generatedPngBytes = null
                        showStegoBackupExportDialog = false
                    }
                ) {
                    Text("Close")
                }
            }
        )
    }

    if (showStegoBackupImportDialog) {
        var selectedPngBytes by remember { mutableStateOf<ByteArray?>(null) }
        var inspectionResult by remember { mutableStateOf<StegoIdentityBackup.BackupInspectionResult?>(null) }
        val importPassphrase = remember { TextFieldState() }
        var isImporting by remember { mutableStateOf(false) }
        var importStatus by remember { mutableStateOf<String?>(null) }

        val pickBackupPngLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.GetContent()
        ) { uri ->
            if (uri != null) {
                runCatching {
                    val maxBytes = 16 * 1024 * 1024
                    val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                        val buffer = ByteArray(16384)
                        val out = java.io.ByteArrayOutputStream()
                        var total = 0
                        while (true) {
                            val read = stream.read(buffer)
                            if (read <= 0) break
                            total += read
                            require(total <= maxBytes) { "Selected PNG exceeds 16 MB limit" }
                            out.write(buffer, 0, read)
                        }
                        out.toByteArray()
                    } ?: throw IllegalArgumentException("Could not open selected file")
                    selectedPngBytes = bytes
                    val insp = viewModel.inspectStegoBackupPng(bytes)
                    inspectionResult = insp
                    importStatus = if (insp.isValidContainer) {
                        "Integrity check OK (v${insp.formatVersion}, ${insp.kdfIterations} KDF iterations, ${insp.encryptedPayloadBytes} B encrypted)"
                    } else {
                        insp.errorMessage ?: "Invalid PQBK backup PNG-8"
                    }
                }.onFailure { err ->
                    selectedPngBytes = null
                    inspectionResult = null
                    importStatus = "Read failed: ${err.message}"
                }
            }
        }

        @OptIn(ExperimentalComposeUiApi::class)
        AlertDialog(
            onDismissRequest = {
                importPassphrase.clearText()
                selectedPngBytes = null
                showStegoBackupImportDialog = false
            },
            modifier = Modifier.semantics { testTagsAsResourceId = true },
            title = { Text("Import Steganographic Backup (PNG-8)", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Select a PQChat PNG-8 backup image and enter the passphrase used during export to verify integrity and restore locally.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    OutlinedButton(
                        onClick = { pickBackupPngLauncher.launch("image/png") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("stego_backup_import_pick_button")
                    ) {
                        Text(
                            if (selectedPngBytes == null) "Select PNG Backup Image" else "Change PNG Image (${selectedPngBytes!!.size / 1024} KB)",
                            fontSize = 12.sp
                        )
                    }
                    OutlinedSecureTextField(
                        state = importPassphrase,
                        label = { Text("Backup Passphrase") },
                        textObfuscationMode = TextObfuscationMode.Hidden,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("stego_backup_import_passphrase_input")
                    )
                    importStatus?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (msg.startsWith("Restored") || msg.startsWith("Integrity check OK")) ElectricGreen else Color(0xFFE53935),
                            modifier = Modifier.testTag("stego_backup_import_status")
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !isImporting && selectedPngBytes != null && inspectionResult?.isValidContainer == true,
                    onClick = {
                        val bytes = selectedPngBytes ?: return@Button
                        val passphrase = importPassphrase.text
                        if (passphrase.length < StegoIdentityBackup.MIN_PASSPHRASE_LENGTH) {
                            importStatus = "Passphrase must be at least ${StegoIdentityBackup.MIN_PASSPHRASE_LENGTH} characters"
                            return@Button
                        }
                        isImporting = true
                        val passCopy = passphrase.toString()
                        coroutineScope.launch {
                            val res = viewModel.importStegoBackupPng(bytes, passCopy)
                            isImporting = false
                            res.onSuccess { summary ->
                                importStatus = "Restored offline (${summary.restoredContactsCount} contacts to pair again" +
                                    (if (summary.restoredIdentityFingerprint != null) ", identity ${summary.restoredIdentityFingerprint}" else "") +
                                    (if (summary.restoredConfig) ", local config" else "") + ")"
                            }.onFailure { err ->
                                importStatus = "Import failed: ${err.message}"
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = appColors.primary, contentColor = Color.Black),
                    modifier = Modifier.testTag("stego_backup_import_confirm_button")
                ) {
                    Text(if (isImporting) "Decrypting..." else "Restore", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        importPassphrase.clearText()
                        selectedPngBytes = null
                        showStegoBackupImportDialog = false
                    }
                ) {
                    Text("Close")
                }
            }
        )
    }
}

/**
 * Compact metric summary card displaying a numeric research telemetry counter and label.
 *
 * @param title Descriptive metric label.
 * @param count Integer counter value displayed prominently.
 * @param modifier Layout modifier applied to the card surface.
 */
@Composable
fun ResearchMetricCard(
    title: String,
    count: Int,
    modifier: Modifier = Modifier
) {
    val appColors = LocalAppColors.current
    Surface(
        color = appColors.surfaceVariant.copy(alpha = 0.5f),
        shape = RoundedCornerShape(10.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, appColors.border),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(
                text = "$count",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = appColors.primary
            )
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                color = appColors.textSecondary,
                fontSize = 11.sp
            )
        }
    }
}

/**
 * Section title row with a leading icon used to separate groups on [SettingsScreen].
 *
 * @param title Section heading text.
 * @param icon Vector icon displayed alongside [title].
 */
@Composable
fun SettingsSectionHeader(title: String, icon: ImageVector) {
    val appColors = LocalAppColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.padding(start = 4.dp, bottom = 8.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = appColors.primary,
            modifier = Modifier.size(18.dp)
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = appColors.textPrimary
        )
    }
}

/**
 * Selectable option card for choosing between System, Dark, and Light UI themes.
 *
 * @param label Primary theme option title.
 * @param subtitle Short secondary description beneath [label].
 * @param icon Vector icon representing the theme mode.
 * @param isSelected `true` if this theme option is currently active.
 * @param onClick Callback invoked when the card is tapped.
 * @param modifier Layout modifier applied to the card surface.
 */
@Composable
fun ThemeOptionCard(
    label: String,
    subtitle: String,
    icon: ImageVector,
    isSelected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val appColors = LocalAppColors.current
    val borderColor = if (isSelected) appColors.primary else appColors.border
    val bgColor = if (isSelected) appColors.primary.copy(alpha = 0.15f) else appColors.surfaceVariant.copy(alpha = 0.5f)

    Surface(
        color = bgColor,
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
            .border(if (isSelected) 2.dp else 1.dp, borderColor, RoundedCornerShape(12.dp))
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Column(
            modifier = Modifier.padding(vertical = 12.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (isSelected) appColors.primary else appColors.textSecondary,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                color = if (isSelected) appColors.primary else appColors.textPrimary,
                fontSize = 13.sp
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = if (isSelected) appColors.primary.copy(alpha = 0.8f) else appColors.textSecondary,
                fontSize = 10.sp
            )
        }
    }
}

/**
 * Settings row presenting an exposed dropdown menu to select a polling or republish interval.
 *
 * @param title Primary setting title.
 * @param subtitle Explanatory description shown below [title].
 * @param currentMillis Currently selected interval in milliseconds.
 * @param defaultMillis Default interval in milliseconds highlighted in the menu.
 * @param options Available interval options displayed in the dropdown.
 * @param onSelect Callback invoked with the chosen interval in milliseconds.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IntervalDropdownRow(
    title: String,
    subtitle: String,
    currentMillis: Long,
    defaultMillis: Long,
    options: List<SyncIntervalOption> = SYNC_INTERVAL_OPTIONS,
    onSelect: (Long) -> Unit
) {
    val appColors = LocalAppColors.current
    var expanded by remember { mutableStateOf(false) }

    val currentOption = remember(currentMillis, options) {
        options.find { it.millis == currentMillis }
            ?: SyncIntervalOption("${currentMillis / 1000}s", currentMillis)
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = appColors.textPrimary
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = appColors.textSecondary,
            fontSize = 12.sp,
            modifier = Modifier.padding(bottom = 8.dp)
        )

        ExposedDropdownMenuBox(
            expanded = expanded,
            onExpandedChange = { expanded = !expanded },
            modifier = Modifier.fillMaxWidth()
        ) {
            OutlinedTextField(
                value = currentOption.label + if (currentOption.millis == defaultMillis) " (Default)" else "",
                onValueChange = {},
                readOnly = true,
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = appColors.primary,
                    unfocusedBorderColor = appColors.border,
                    focusedTextColor = appColors.textPrimary,
                    unfocusedTextColor = appColors.textPrimary,
                    focusedContainerColor = appColors.surfaceVariant.copy(alpha = 0.5f),
                    unfocusedContainerColor = appColors.surfaceVariant.copy(alpha = 0.5f)
                ),
                shape = RoundedCornerShape(12.dp),
                textStyle = MaterialTheme.typography.bodyMedium.copy(
                    fontWeight = if (currentOption.millis == defaultMillis) FontWeight.Bold else FontWeight.Normal
                ),
                modifier = Modifier
                    .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable, enabled = true)
                    .fillMaxWidth()
            )

            ExposedDropdownMenu(
                expanded = expanded,
                onDismissRequest = { expanded = false },
                modifier = Modifier.background(appColors.surface)
            ) {
                options.forEach { option ->
                    val isDefault = option.millis == defaultMillis
                    val isSelected = option.millis == currentMillis

                    DropdownMenuItem(
                        text = {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = option.label + if (isDefault) " (Default)" else "",
                                    fontWeight = if (isDefault) FontWeight.Bold else FontWeight.Normal,
                                    color = if (isSelected) appColors.primary else appColors.textPrimary,
                                    fontSize = 14.sp
                                )
                                if (isSelected) {
                                    Icon(
                                        imageVector = Icons.Default.Check,
                                        contentDescription = null,
                                        tint = appColors.primary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        },
                        onClick = {
                            onSelect(option.millis)
                            expanded = false
                        },
                        contentPadding = ExposedDropdownMenuDefaults.ItemContentPadding
                    )
                }
            }
        }
    }
}

@Composable
private fun TorBridgeOptions(
    settings: TorBridgeSettings,
    onModeSelected: (TorBridgeMode) -> Unit,
    onBridgeSaved: (String) -> Boolean
) {
    Column(modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) {
        Text("Tor connection method", style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TorBridgeMode.entries.forEach { mode ->
                FilterChip(
                    selected = settings.mode == mode,
                    onClick = { onModeSelected(mode) },
                    label = { Text(mode.label) }
                )
            }
        }
        when (settings.mode) {
            TorBridgeMode.DIRECT -> Unit

            TorBridgeMode.OBFS4 -> {
                var bridge by remember(settings.obfs4Bridge) { mutableStateOf(settings.obfs4Bridge) }
                val validBridge = TorBridgeSettings.normalizeObfs4(bridge)
                OutlinedTextField(
                    value = bridge,
                    onValueChange = { bridge = it.take(256) },
                    label = { Text("obfs4 bridge line") },
                    supportingText = { Text("Paste a complete bridge line from Tor BridgeDB.") },
                    isError = bridge.isNotEmpty() && validBridge == null,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                TextButton(
                    enabled = validBridge != null && validBridge != settings.obfs4Bridge,
                    onClick = { onBridgeSaved(bridge).let {} }
                ) { Text("Save bridge") }
            }

            TorBridgeMode.SNOWFLAKE -> Text(
                "Uses the built-in Tor Project Snowflake bridge.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

/**
 * Status card displaying whether embedded Tor routing is enabled and its live bootstrap/circuit state.
 *
 * @param isTorEnabled `true` if Tor tunneling is enabled in settings.
 * @param torState Current [TorState] reported by the embedded Tor manager.
 * @param torDiagnostics Optional [org.pqchat.dht.dht.leaf.TorTransportDiagnostics] separating SOCKS5 readiness from compatible DHT peers.
 */
@Composable
fun TorStatusCard(
    isTorEnabled: Boolean,
    torState: TorState,
    torDiagnostics: org.pqchat.dht.dht.leaf.TorTransportDiagnostics? = null
) {
    val appColors = LocalAppColors.current

    Surface(
        color = appColors.surfaceVariant.copy(alpha = 0.4f),
        shape = RoundedCornerShape(12.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, appColors.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "TOR Node Status",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = appColors.textPrimary
                )

                // State badge
                val badgeText: String
                val badgeColor: Color
                val badgeBorder: Color

                if (!isTorEnabled) {
                    badgeText = "Disabled"
                    badgeColor = appColors.textSecondary.copy(alpha = 0.2f)
                    badgeBorder = appColors.border
                } else {
                    when (torState) {
                        is TorState.Disconnected -> {
                            badgeText = "Disconnected"
                            badgeColor = appColors.textSecondary.copy(alpha = 0.2f)
                            badgeBorder = appColors.border
                        }

                        is TorState.Starting -> {
                            badgeText = "Starting"
                            badgeColor = Color(0xFFFF9800).copy(alpha = 0.2f)
                            badgeBorder = Color(0xFFFF9800)
                        }

                        is TorState.Bootstrapping -> {
                            badgeText = "Bootstrap: ${torState.progress}%"
                            badgeColor = NeonCyan.copy(alpha = 0.2f)
                            badgeBorder = NeonCyan
                        }

                        is TorState.Connected -> {
                            if (torDiagnostics != null && torDiagnostics.socksProxyReady && !torDiagnostics.hasCompatiblePeers) {
                                badgeText = "SOCKS5 Ready — No Peers"
                                badgeColor = Color(0xFFFF9800).copy(alpha = 0.2f)
                                badgeBorder = Color(0xFFFF9800)
                            } else {
                                badgeText = if (torDiagnostics != null) "Connected (Tor + DHT)" else "Connected"
                                badgeColor = ElectricGreen.copy(alpha = 0.2f)
                                badgeBorder = ElectricGreen
                            }
                        }

                        is TorState.Error -> {
                            badgeText = "Error"
                            badgeColor = Color(0xFFE53935).copy(alpha = 0.2f)
                            badgeBorder = Color(0xFFE53935)
                        }
                    }
                }

                Surface(
                    color = badgeColor,
                    shape = RoundedCornerShape(8.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, badgeBorder)
                ) {
                    Text(
                        text = badgeText,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = appColors.textPrimary,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (!isTorEnabled) {
                Text(
                    text = "TOR mode is currently disabled. DHT packets are sent via direct UDP transport socket.",
                    style = MaterialTheme.typography.bodySmall,
                    color = appColors.textSecondary
                )
            } else {
                when (torState) {
                    is TorState.Disconnected -> {
                        Text(
                            text = "Waiting for TOR client to start...",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                    }

                    is TorState.Starting -> {
                        Text(
                            text = "Starting embedded Tor engine and generating torrc...",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)),
                            color = appColors.primary,
                            trackColor = appColors.border
                        )
                    }

                    is TorState.Bootstrapping -> {
                        Text(
                            text = "Connecting to Tor relays: ${torState.progress}% ${if (torState.summary.isNotBlank()) "— ${torState.summary}" else ""}",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { torState.progress / 100f },
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)),
                            color = NeonCyan,
                            trackColor = appColors.border
                        )
                    }

                    is TorState.Connected -> {
                        val noPeers = torDiagnostics != null && torDiagnostics.socksProxyReady && !torDiagnostics.hasCompatiblePeers
                        val statusColor = if (noPeers) Color(0xFFFF9800) else ElectricGreen
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Lock,
                                contentDescription = null,
                                tint = statusColor,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (noPeers) {
                                    "SOCKS5 ready on port ${torDiagnostics.socksPort} — 0 compatible DHT peers reachable"
                                } else {
                                    "Connected to TOR network (SOCKS5 Port: ${torState.socksPort})"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Bold,
                                color = statusColor
                            )
                        }
                        Text(
                            text = if (noPeers) {
                                "The local Tor SOCKS5 proxy is bootstrapped and fail-closed, but no compatible encrypted libp2p (/ipfs/kad/1.0.0) or TCP-KRPC Mainline peers are currently reachable."
                            } else {
                                "DHT traffic is encapsulated through SOCKS5 TCP (encrypted libp2p Noise_XX + Yamux preferred, with TCP-KRPC Mainline fallback). Domain resolution stays inside Tor."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }

                    is TorState.Error -> {
                        Text(
                            text = "Tor client error: ${torState.message}",
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFE53935),
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Fail-Closed security active: direct UDP transmission over cellular/Wi-Fi is halted to prevent clearnet IP leaks.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                }
            }

            if (torDiagnostics != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "SOCKS5: ${if (torDiagnostics.socksProxyReady) "Ready (:${torDiagnostics.socksPort})" else "Offline"} • Encrypted libp2p peers: ${torDiagnostics.libp2pEncryptedPeerCount} • Mainline TCP-KRPC peers: ${torDiagnostics.mainlineCompatiblePeerCount}",
                    style = MaterialTheme.typography.labelSmall,
                    color = appColors.textSecondary,
                    fontSize = 10.sp
                )
                Text(
                    text = "Clearnet /pqchat/direct/1.0.0 (anti-IP-pairing): ${if (torDiagnostics.clearnetDirectStreamBlocked) "Blocked" else "Allowed"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = appColors.textSecondary,
                    fontSize = 10.sp
                )
            }
        }
    }
}

internal fun formatTransportComparisonLine(
    label: String,
    ops: Int,
    successRatePct: Double,
    avgRttMs: Double,
    optimalRepublishMin: Double
): String = String.format(
    Locale.US,
    "%s: %d ops | %.1f%% ok | avg %.0f ms | opt republish %.0f min",
    label,
    ops,
    successRatePct,
    avgRttMs,
    optimalRepublishMin
)

/** Button and status readout for running the on-device SQIsign Level 3 benchmark. */
@Composable
internal fun SqiSignBenchmarkControl(
    isRunning: Boolean,
    result: SqiSignBenchmarkResult?,
    error: String?,
    onRunClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val appColors = LocalAppColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        OutlinedButton(
            onClick = onRunClick,
            enabled = !isRunning,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 8.dp)
                .testTag("sqisign_benchmark_button")
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = appColors.primary
                )
                Spacer(Modifier.width(8.dp))
                Text("Running SQIsign Benchmark...", color = appColors.primary)
            } else {
                Text("Run SQIsign Benchmark", color = appColors.primary)
            }
        }
        result?.let {
            Text(
                text = it.formatSummary(),
                style = MaterialTheme.typography.bodySmall,
                color = appColors.primary,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .padding(top = 6.dp)
                    .testTag("sqisign_benchmark_result")
            )
        }
        error?.let {
            Text(
                text = "Benchmark error: $it",
                style = MaterialTheme.typography.bodySmall,
                color = CrimsonDanger,
                modifier = Modifier.padding(top = 6.dp)
            )
        }
    }
}
