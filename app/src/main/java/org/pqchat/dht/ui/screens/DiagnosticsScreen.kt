package org.pqchat.dht.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.ExperimentalComposeUiApi
import android.widget.Toast
import android.content.Intent
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.clearText
import androidx.compose.ui.res.stringResource
import org.pqchat.dht.BuildConfig
import org.pqchat.dht.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.ui.components.NetworkTopologyVisualizer
import org.pqchat.dht.ui.components.PrivacyPostureCard
import org.pqchat.dht.ui.theme.*
import org.pqchat.dht.ui.viewmodel.ChatViewModel
import java.text.SimpleDateFormat
import java.util.*

/**
 * Cryptographic and network diagnostics screen displaying local DHT leaf-node identity,
 * BEP 44 operation telemetry, adaptive polling profile, ratchet epochs, debug cover-traffic
 * topology visualization, and empirical Android resource profiling controls.
 *
 * @param viewModel Shared [ChatViewModel] supplying live telemetry and profiler actions.
 * @param onBack Callback invoked when navigating back to the previous screen.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    viewModel: ChatViewModel,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val appColors = LocalAppColors.current

    val dhtPeers by viewModel.dhtPeerCount.collectAsState()
    val pollingState by viewModel.pollingState.collectAsState()
    val contacts by viewModel.contacts.collectAsState()
    val privacyProfile by viewModel.privacyProfile.collectAsState()
    val isStrictPoissonShapingEnabled by viewModel.isStrictPoissonShapingEnabled.collectAsState()
    val isConstantRatePollingEnabled by viewModel.isConstantRatePollingEnabled.collectAsState()
    val isDirectStreamEnabled by viewModel.isDirectStreamEnabled.collectAsState()
    val isTorEnabled by viewModel.isTorEnabled.collectAsState()
    val torState by viewModel.torState.collectAsState()
    val attachmentCoding by viewModel.settingsManager.attachmentCoding.collectAsState()
    val signDirectText by viewModel.settingsManager.signDirectText.collectAsState()

    val isProfiling by viewModel.isProfiling.collectAsState()
    val sampleCount by viewModel.profileSampleCount.collectAsState()
    val latestSample by viewModel.latestResourceSample.collectAsState()
    val isSqiSignBenchmarkRunning by viewModel.isSqiSignBenchmarkRunning.collectAsState()
    val sqiSignBenchmarkResult by viewModel.sqiSignBenchmarkResult.collectAsState()
    val sqiSignBenchmarkError by viewModel.sqiSignBenchmarkError.collectAsState()
    var sessionLabelInput by remember { mutableStateOf("thesis_run_1") }
    var lastExportStatus by remember { mutableStateOf<String?>(null) }

    var coverEvents by remember { mutableStateOf<List<String>>(emptyList()) }
    var postureRefreshTick by remember { mutableLongStateOf(0L) }

    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000L)
            postureRefreshTick += 1L
        }
    }

    val privacyPosture = remember(
        postureRefreshTick,
        privacyProfile,
        isStrictPoissonShapingEnabled,
        isConstantRatePollingEnabled,
        isDirectStreamEnabled,
        isTorEnabled,
        torState,
        attachmentCoding,
        signDirectText,
        pollingState
    ) {
        viewModel.buildPrivacyPosture()
    }

    LaunchedEffect(Unit) {
        viewModel.trafficGenerator.eventFlow.collect { event ->
            if (event.payloadSize == 0) return@collect
            val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
            val time = sdf.format(Date(event.timestamp))
            val entry = "[$time] Target: ${event.targetHex.take(12)}... Δt=${String.format(Locale.US, "%.1f", event.intervalSeconds)}s (${event.payloadSize}B)"
            coverEvents = (listOf(entry) + coverEvents).take(20)
        }
    }

    @OptIn(ExperimentalComposeUiApi::class)
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text("Cryptographic Diagnostics", color = appColors.textPrimary) },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("diagnostics_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = appColors.textPrimary
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = appColors.surface)
            )
        },
        containerColor = appColors.background
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
        ) {
            item {
                OpenScienceExport(viewModel)
                Spacer(modifier = Modifier.height(14.dp))
            }
            item {
                SectionCard(title = "Local Leaf Node Identity (BEP 43 / BEP 44)") {
                    Text(
                        text = "Node ID: ${CryptoUtils.toHex(viewModel.dhtLeafNode.myNodeId)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = appColors.primary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Mode: Read-Only Client (No routing, 0 bytes foreign data)",
                        style = MaterialTheme.typography.bodyMedium,
                        color = ElectricGreen
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Routing Table: $dhtPeers Active DHT Peers",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.textPrimary
                    )
                }
                Spacer(modifier = Modifier.height(14.dp))
            }
            item {
                PrivacyPostureCard(posture = privacyPosture)
                Spacer(modifier = Modifier.height(14.dp))
            }

            item {
                SectionCard(title = "BEP 44 Operation Telemetry (Most Recent Put/Get)") {
                    val m = viewModel.dhtLeafNode.lastOperationMetrics
                    val tor = viewModel.settingsManager.isTorEnabled.collectAsState().value
                    Text(
                        text = "[Q:${m.nodesQueried} R:${m.nodesResponded} H:${m.lookupHops} T:${m.tokensReceived} P:${m.putNodesAttempted} A:${m.putNodesSucceeded} Err:${m.dhtError ?: "none"} Tor:$tor]",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.primary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Tokens: ${m.tokensReceived} | Put Sent: ${m.putNodesAttempted} | Put ACK: ${m.putNodesSucceeded}",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (m.putNodesSucceeded > 0) ElectricGreen else AmberWarning,
                        fontFamily = FontFamily.Monospace
                    )
                    if (m.dhtError != null) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Last KRPC Error: ${m.dhtError}",
                            style = MaterialTheme.typography.labelSmall,
                            color = CrimsonDanger,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
                Spacer(modifier = Modifier.height(14.dp))
            }

            item {
                SectionCard(title = "Adaptive Polling Profile (Android Lifecycle)") {
                    Text(
                        text = "Current State: ${pollingState.label}",
                        style = MaterialTheme.typography.bodyLarge,
                        color = appColors.primary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Interval: ${viewModel.pollingManager.getCurrentIntervalMs() / 1000}s between GET queries on incoming slots.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.textSecondary
                    )
                }
                Spacer(modifier = Modifier.height(14.dp))
            }

            item {
                SectionCard(title = "Active Symmetric Ratchet Chains (Dual KDF)") {
                    if (contacts.isEmpty()) {
                        Text("No active sessions.", style = MaterialTheme.typography.bodyMedium, color = appColors.textSecondary)
                    } else {
                        for (c in contacts) {
                            Column(modifier = Modifier.padding(vertical = 4.dp)) {
                                Text(
                                    text = "Contact: ${c.name} (${c.id.take(8)}...)",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = appColors.textPrimary
                                )
                                Text(
                                    text = "Outgoing Chain: active (Counter: ${c.counterOut})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.primary
                                )
                                Text(
                                    text = "Incoming Chain: active (Counter: ${c.counterIn})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = ElectricGreen
                                )
                                val msgsToRekey = 50 - (c.counterOut % 50)
                                Text(
                                    text = "Next PQC Rekey (ML-KEM-512): in $msgsToRekey messages (Epoch ${c.rekeyEpoch})",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = AmberWarning
                                )
                                HorizontalDivider(color = appColors.border, modifier = Modifier.padding(vertical = 8.dp))
                            }
                        }
                    }
                }
                Spacer(modifier = Modifier.height(14.dp))
            }

            if (BuildConfig.DEBUG) {
                item {
                    NetworkTopologyVisualizer()
                    Spacer(modifier = Modifier.height(16.dp))
                }
            }

            item {
                SectionCard(title = "Poisson Traffic") {
                    Text(
                        text = if (isStrictPoissonShapingEnabled) {
                            "λ = 1/480 s⁻¹ (Exponential Distribution, Constant ${BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES}B)"
                        } else {
                            "Strict Poisson shaping is off"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isStrictPoissonShapingEnabled) CryptoPurple else appColors.textSecondary
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    if (coverEvents.isEmpty()) {
                        Text("No recent transmissions", style = MaterialTheme.typography.bodyMedium, color = appColors.textSecondary)
                    } else {
                        for (ev in coverEvents) {
                            Text(
                                text = ev,
                                style = MaterialTheme.typography.labelSmall,
                                color = appColors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(14.dp))
            }

            item {
                SectionCard(title = "Empirical Resource Telemetry (Android Profiler)") {
                    Text(
                        text = "Master's Thesis Empirical Measurement Module (data_source = MEASURED_ANDROID_DEVICE)",
                        style = MaterialTheme.typography.labelSmall,
                        color = appColors.primary
                    )
                    Spacer(modifier = Modifier.height(6.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = if (isProfiling) "● ACTIVE SESSION" else "○ IDLE",
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (isProfiling) ElectricGreen else appColors.textSecondary,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(
                            text = "Samples: $sampleCount",
                            style = MaterialTheme.typography.bodyMedium,
                            color = appColors.textPrimary,
                            fontFamily = FontFamily.Monospace
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    if (latestSample != null) {
                        val sample = latestSample!!
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = "Battery: ${sample.batteryCurrentNowUa} µA | ${sample.batteryChargeCounterUah} µAh | ${sample.batteryLevelPercent}%",
                                style = MaterialTheme.typography.labelSmall,
                                color = appColors.textPrimary,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "WakeLock: ${sample.wakeLockDurationMs} ms (Active: ${sample.activeWakeLocks})",
                                style = MaterialTheme.typography.labelSmall,
                                color = AmberWarning,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "KRPC Cycles: GET=${sample.dhtGetCalls}, PUT=${sample.dhtPutCalls}",
                                style = MaterialTheme.typography.labelSmall,
                                color = ElectricGreen,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "UDP Traffic: TX=${sample.dhtBytesSent} B, RX=${sample.dhtBytesReceived} B",
                                style = MaterialTheme.typography.labelSmall,
                                color = appColors.textSecondary,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "State: ${sample.pollingState} | λ=${String.format(Locale.US, "%.5f", sample.poissonLambda)} s⁻¹",
                                style = MaterialTheme.typography.labelSmall,
                                color = CryptoPurple,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    } else {
                        Text(
                            text = "No active samples recorded yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    if (!isProfiling) {
                        OutlinedTextField(
                            value = sessionLabelInput,
                            onValueChange = { sessionLabelInput = it },
                            label = { Text("Session Label") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = appColors.primary,
                                unfocusedBorderColor = appColors.border,
                                focusedTextColor = appColors.textPrimary,
                                unfocusedTextColor = appColors.textPrimary,
                                focusedLabelColor = appColors.primary,
                                unfocusedLabelColor = appColors.textSecondary
                            )
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (!isProfiling) {
                            Button(
                                onClick = {
                                    lastExportStatus = null
                                    viewModel.startProfilingSession(sessionLabelInput.ifBlank { "thesis_eval" })
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = appColors.primary),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Start Session", color = appColors.surface)
                            }
                        } else {
                            Button(
                                onClick = {
                                    viewModel.stopProfilingSession()
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = AmberWarning),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Stop Session", color = appColors.surface)
                            }
                        }

                        if (sampleCount > 0 && !isProfiling) {
                            OutlinedButton(
                                onClick = {
                                    try {
                                        val file = viewModel.exportProfilingCsvFile()
                                        lastExportStatus = "Exported: ${file.name} (${file.length()} B)"
                                        Toast.makeText(context, "Saved to: ${file.absolutePath}", Toast.LENGTH_LONG).show()
                                    } catch (e: Exception) {
                                        lastExportStatus = "Export error: ${e.message}"
                                    }
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Export CSV", color = appColors.primary)
                            }

                            OutlinedButton(
                                onClick = {
                                    viewModel.clearProfilingSamples()
                                    lastExportStatus = null
                                }
                            ) {
                                Text("Clear", color = appColors.textSecondary)
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            val intent = viewModel.getShareZipIntent(context)
                            if (intent != null) {
                                context.startActivity(android.content.Intent.createChooser(intent, "Share research ZIP bundle"))
                            } else {
                                Toast.makeText(context, "No research data to export", Toast.LENGTH_SHORT).show()
                            }
                        },
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                    ) {
                        Text("Export research package (.ZIP)", fontSize = 12.sp)
                    }

                    if (lastExportStatus != null) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = lastExportStatus!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = ElectricGreen,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }

            item {
                Spacer(modifier = Modifier.height(14.dp))
                SectionCard(title = "SQIsign Level 3 Benchmark") {
                    SqiSignBenchmarkControl(
                        isRunning = isSqiSignBenchmarkRunning,
                        result = sqiSignBenchmarkResult,
                        error = sqiSignBenchmarkError,
                        onRunClick = { viewModel.runSqiSignBenchmark() }
                    )
                }
            }
        }
    }
}

@Composable
private fun OpenScienceExport(viewModel: ChatViewModel) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val localEnabled by viewModel.settingsManager.localResearchEnabled.collectAsState()
    val activeProbesEnabled by viewModel.settingsManager.activeProbesEnabled.collectAsState()
    val remoteUploadEnabled by viewModel.settingsManager.isAnonymousStatsEnabled.collectAsState()
    val offlineExperimentEnabled by viewModel.settingsManager.offlineExperimentEnabled.collectAsState()
    val writeFailed = viewModel.researchTelemetry?.localWriteFailed?.collectAsState()?.value == true
    var purgeStatus by remember { mutableStateOf<String?>(null) }
    var showConsent by remember { mutableStateOf(false) }
    var showPreview by remember { mutableStateOf(false) }
    var previewJson by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    SectionCard(stringResource(R.string.open_science_title)) {
        Text("All 4 research consents are disabled by default and strictly isolated. Full chat and local export work without Google services.")
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("1. Local passive measurement (device-only)", modifier = Modifier.weight(1f))
            Switch(checked = localEnabled, onCheckedChange = viewModel.settingsManager::setLocalResearchEnabled)
        }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("2. Active DHT retention probes", modifier = Modifier.weight(1f))
            Switch(checked = activeProbesEnabled, onCheckedChange = viewModel.settingsManager::setActiveProbesEnabled)
        }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("3. Upload coarse aggregates (optional Firebase; no raw CSVs)", modifier = Modifier.weight(1f))
            Switch(
                checked = remoteUploadEnabled,
                onCheckedChange = { enabled ->
                    viewModel.settingsManager.setAnonymousStatsEnabled(enabled)
                    if (!enabled) viewModel.researchTelemetry?.cancelActiveUpload("Consent revoked in UI")
                }
            )
        }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text("4. Offline closed-group experiment (local CSVs & encrypted ZIP only)", modifier = Modifier.weight(1f))
            Switch(checked = offlineExperimentEnabled, onCheckedChange = viewModel.settingsManager::setOfflineExperimentEnabled)
        }
        Text(
            "Offline experiment CSVs and earlier local sessions are never included in later Firebase aggregate uploads.",
            style = MaterialTheme.typography.bodySmall
        )
        OutlinedButton(
            onClick = {
                val removed = viewModel.revokeAllResearchConsentAndPurge()
                purgeStatus = "All consents revoked; cleared $removed local research file(s)."
            },
            enabled = !busy
        ) {
            Text("Revoke all & clear data")
        }
        purgeStatus?.let { msg ->
            Text(msg, style = MaterialTheme.typography.bodySmall)
        }
        if (writeFailed) {
            Text("Some samples could not be saved. Check available device storage.")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = {
                    val preview = viewModel.researchTelemetry?.previewPrivacyPreservingExport()
                    previewJson = preview?.jsonPreview ?: "No research telemetry available."
                    showPreview = true
                },
                enabled = !busy
            ) {
                Text("Preview export")
            }
            OutlinedButton(onClick = { showConsent = true }, enabled = !busy) {
                Text(if (busy) "Preparing archive…" else "Share encrypted samples")
            }
        }
    }
    if (showPreview) {
        AlertDialog(
            onDismissRequest = { showPreview = false },
            title = { Text("Privacy-Preserving Export Preview") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        text = previewJson,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showPreview = false }) { Text("Close") }
            }
        )
    }
    if (showConsent) {
        val password = remember { TextFieldState() }
        AlertDialog(
            onDismissRequest = { showConsent = false },
            title = { Text("Share local research samples?") },
            text = {
                Column {
                    Text("The ZIP contains network types, packet counts, delays and retention measurements. Choose a recipient in Android and give them the password separately.")
                    OutlinedSecureTextField(
                        state = password,
                        label = { Text("Archive password (12+ characters)") },
                        textObfuscationMode = TextObfuscationMode.Hidden
                    )
                }
            },
            dismissButton = { TextButton(onClick = { showConsent = false }) { Text("Cancel") } },
            confirmButton = {
                TextButton(enabled = password.text.length >= 12, onClick = {
                    val passwordText = password.text
                    val secret = CharArray(passwordText.length) { passwordText[it] }
                    password.clearText()
                    showConsent = false
                    busy = true
                    scope.launch {
                        try {
                            val telemetry = requireNotNull(viewModel.researchTelemetry)
                            val intent = telemetry.encryptedShareIntent(context, secret)
                            context.startActivity(Intent.createChooser(intent, "Share encrypted samples"))
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            Toast.makeText(context, "Could not share. Check that local samples have been recorded and storage is available.", Toast.LENGTH_LONG).show()
                        } finally {
                            secret.fill('\u0000')
                            busy = false
                        }
                    }
                }) { Text("Encrypt and choose recipient") }
            }
        )
    }
}

/**
 * Reusable bordered card container with a titled header used on [DiagnosticsScreen].
 *
 * @param title Section heading displayed at the top of the card.
 * @param content Column-scoped composable body rendered inside the card.
 */
@Composable
fun SectionCard(
    title: String,
    content: @Composable ColumnScope.() -> Unit
) {
    val appColors = LocalAppColors.current

    Surface(
        color = appColors.surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, appColors.border, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = appColors.primary
            )
            Spacer(modifier = Modifier.height(8.dp))
            content()
        }
    }
}
