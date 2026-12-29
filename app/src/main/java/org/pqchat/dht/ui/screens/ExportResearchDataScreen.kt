package org.pqchat.dht.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.pqchat.dht.research.ResearchTelemetryManager
import org.pqchat.dht.ui.theme.CrimsonDanger
import org.pqchat.dht.ui.theme.ElectricGreen
import org.pqchat.dht.ui.theme.LocalAppColors
import org.pqchat.dht.ui.viewmodel.ChatViewModel
import java.io.File
import java.util.Locale

/**
 * Offline research telemetry export screen enabling closed-group experiment collection,
 * active DHT retention probes, archive inventory preview, and AES-256 encrypted ZIP export
 * via Android Sharesheet or Storage Access Framework.
 *
 * @param viewModel Shared [ChatViewModel] exposing research flags and encrypted export builders.
 * @param onBack Callback invoked when returning to [SettingsScreen].
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
fun ExportResearchDataScreen(
    viewModel: ChatViewModel,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val appColors = LocalAppColors.current
    val coroutineScope = rememberCoroutineScope()

    val isOfflineExperimentEnabled by viewModel.isOfflineExperimentEnabled.collectAsState()
    val isActiveProbesEnabled by viewModel.isActiveProbesEnabled.collectAsState()
    val researchEventsCount by viewModel.researchEventsCount.collectAsState()
    val researchTtlSamplesCount by viewModel.researchTtlSamplesCount.collectAsState()
    val researchMainlineOpsCount by viewModel.researchMainlineOpsCount.collectAsState()
    val researchLibp2pOpsCount by viewModel.researchLibp2pOpsCount.collectAsState()
    val researchTransportFailoverCount by viewModel.researchTransportFailoverCount.collectAsState()

    var summaryRefreshTick by remember { mutableIntStateOf(0) }
    val exportSummary = remember(
        researchEventsCount,
        researchTtlSamplesCount,
        researchMainlineOpsCount,
        researchLibp2pOpsCount,
        researchTransportFailoverCount,
        isOfflineExperimentEnabled,
        isActiveProbesEnabled,
        summaryRefreshTick
    ) {
        viewModel.getResearchExportSummary()
    }

    var cohortTag by remember { mutableStateOf("") }
    val passphraseState = remember { TextFieldState() }
    val confirmPassphraseState = remember { TextFieldState() }
    var isExporting by remember { mutableStateOf(false) }
    var exportStatusMessage by remember { mutableStateOf<String?>(null) }
    var isExportError by remember { mutableStateOf(false) }
    var pendingSaveFile by remember { mutableStateOf<File?>(null) }

    val saveDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        val sourceFile = pendingSaveFile
        pendingSaveFile = null
        if (uri == null || sourceFile == null || !sourceFile.exists()) {
            sourceFile?.delete()
            return@rememberLauncherForActivityResult
        }
        coroutineScope.launch {
            isExporting = true
            try {
                val copiedBytes = withContext(Dispatchers.IO) {
                    val outStream = context.contentResolver.openOutputStream(uri)
                        ?: throw IllegalStateException("Unable to open destination file")
                    outStream.use { out ->
                        sourceFile.inputStream().buffered().use { input ->
                            input.copyTo(out)
                        }
                        out.flush()
                    }
                    sourceFile.length()
                }
                isExportError = false
                exportStatusMessage = "Saved ${ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME} (${copiedBytes / 1024} KB, AES-256) to device storage."
            } catch (e: CancellationException) {
                throw e
            } catch (err: Exception) {
                isExportError = true
                exportStatusMessage = "Failed to save archive: ${err.message}"
            } finally {
                sourceFile.delete()
                isExporting = false
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            passphraseState.clearText()
            confirmPassphraseState.clearText()
            pendingSaveFile?.delete()
            pendingSaveFile = null
        }
    }

    fun validatePassphraseOrReport(): CharArray? {
        val passSeq = passphraseState.text
        val confirmSeq = confirmPassphraseState.text
        if (passSeq.length < ResearchTelemetryManager.MIN_EXPORT_PASSPHRASE_LENGTH) {
            isExportError = true
            exportStatusMessage = "Passphrase must be at least ${ResearchTelemetryManager.MIN_EXPORT_PASSPHRASE_LENGTH} characters."
            return null
        }
        var hasNonWhitespace = false
        for (i in 0 until passSeq.length) {
            if (!passSeq[i].isWhitespace()) {
                hasNonWhitespace = true
                break
            }
        }
        if (!hasNonWhitespace) {
            isExportError = true
            exportStatusMessage = "Passphrase cannot consist solely of whitespace."
            return null
        }
        if (!passSeq.contentEquals(confirmSeq)) {
            isExportError = true
            exportStatusMessage = "Passphrases do not match."
            return null
        }
        return CharArray(passSeq.length) { passSeq[it] }
    }

    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text("Export Research Data", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("export_research_back_button")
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
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Card 1: Closed-Group Offline Experiment Mode
            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Surface(
                        color = ElectricGreen.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, ElectricGreen.copy(alpha = 0.5f))
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Security,
                                contentDescription = null,
                                tint = ElectricGreen,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "100% Offline • Zero Google / Firebase Services",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = ElectricGreen
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    Text(
                        text = "Closed-Group Experiment Collector",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = appColors.textPrimary
                    )
                    Text(
                        text = "Session: ${exportSummary?.sessionId ?: "unavailable"} — Records detailed local CSVs (including truncated 8-char DHT prefixes, device model, and event timestamps), DHT retention curves, and libp2p correlation logs strictly on-device for manual AES-256 encrypted handoff. Strictly isolated from optional Firebase aggregate uploads.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        modifier = Modifier.padding(top = 4.dp, bottom = 12.dp)
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text(
                                text = "Offline Experiment Collection",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = if (isOfflineExperimentEnabled) {
                                    "Active — capturing all 9 CSVs, DHT retention, and libp2p correlation locally"
                                } else {
                                    "Disabled — toggle on to record closed-group trial metrics offline"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isOfflineExperimentEnabled) appColors.primary else appColors.textSecondary
                            )
                        }
                        Switch(
                            checked = isOfflineExperimentEnabled,
                            onCheckedChange = { enabled ->
                                viewModel.setOfflineExperimentEnabled(enabled)
                                summaryRefreshTick++
                            },
                            modifier = Modifier.testTag("export_research_offline_collection_switch")
                        )
                    }

                    HorizontalDivider(
                        color = appColors.border,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text(
                                text = "Active DHT Retention Probes (15-min TTL)",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = "Periodically checks BEP-44 and libp2p record survival to measure empirical TTL decay curves.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        }
                        Switch(
                            checked = isActiveProbesEnabled,
                            onCheckedChange = { enabled ->
                                viewModel.setActiveProbesEnabled(enabled)
                                summaryRefreshTick++
                            },
                            modifier = Modifier.testTag("export_research_active_probes_switch")
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    OutlinedTextField(
                        value = cohortTag,
                        onValueChange = { raw ->
                            cohortTag = raw.replace(Regex("[^A-Za-z0-9_-]"), "").take(32)
                        },
                        label = { Text("Optional Cohort / Tester Tag (non-PII)") },
                        placeholder = { Text("e.g. group_a_node01") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_cohort_tag_input")
                    )
                }
            }

            // Card 2: Archive Contents Inventory
            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Archive Payload Preview",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = appColors.textPrimary
                        )
                        TextButton(
                            onClick = { summaryRefreshTick++ },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Refresh", fontSize = 12.sp)
                        }
                    }

                    Text(
                        text = ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME,
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = appColors.primary
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    val coreCount = exportSummary?.coreCsvFiles?.count { it.exists } ?: 0
                    val totalCsvKb = ((exportSummary?.totalCsvBytes ?: 0L) / 1024.0)
                    val ttlCount = exportSummary?.ttlSamplesCount ?: researchTtlSamplesCount
                    val ttlPct = exportSummary?.ttlSurvivalRatePercent ?: 0.0
                    val corrCount = exportSummary?.libp2pCorrelationEntriesCount ?: 0
                    val rotatedCount = exportSummary?.rotatedCsvCount ?: 0

                    InventoryBulletRow(
                        title = "9 Core Telemetry CSV Files ($coreCount/9 ready, ${String.format(Locale.US, "%.1f", totalCsvKb)} KB" +
                            (if (rotatedCount > 0) " + $rotatedCount rotated" else "") + ")"
                    )
                    InventoryBulletRow(
                        title = "DHT Retention Statistics (${ResearchTelemetryManager.DHT_RETENTION_STATS_FILENAME} • $ttlCount TTL samples, ${String.format(Locale.US, "%.1f", ttlPct)}% alive)"
                    )
                    InventoryBulletRow(
                        title = "libp2p Correlation Logs (${ResearchTelemetryManager.LIBP2P_CORRELATION_LOGS_FILENAME} + transport CSVs • Mainline=${exportSummary?.mainlineOpsCount ?: 0}, libp2p=${exportSummary?.libp2pOpsCount ?: 0}, entries=$corrCount)"
                    )
                    InventoryBulletRow(
                        title = "SHA-256 Integrity Manifest (${ResearchTelemetryManager.SESSION_MANIFEST_FILENAME})"
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    exportSummary?.coreCsvFiles?.forEach { csv ->
                        Text(
                            text = "• ${csv.fileName} (${csv.dataRowCount} rows, ${csv.sizeBytes} B)",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = appColors.textSecondary
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Zero-Leak Guarantee: Contains zero message plaintext, zero private keys/seeds, zero contact names, and zero full IP addresses (8-char hex target prefixes only).",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary,
                        fontSize = 11.sp
                    )
                }
            }

            // Card 3: AES-256 Encryption & Offline Export Actions
            Surface(
                color = appColors.surface,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, appColors.border, RoundedCornerShape(16.dp))
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = null,
                            tint = appColors.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "ZIP AES-256 Encryption & Offline Export",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = appColors.textPrimary
                        )
                    }

                    Text(
                        text = "Set an archive passphrase (minimum ${ResearchTelemetryManager.MIN_EXPORT_PASSPHRASE_LENGTH} characters). Share the passphrase with the research coordinator through a separate secure channel.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )

                    OutlinedSecureTextField(
                        state = passphraseState,
                        label = { Text("Archive Passphrase (min ${ResearchTelemetryManager.MIN_EXPORT_PASSPHRASE_LENGTH} chars)") },
                        textObfuscationMode = TextObfuscationMode.Hidden,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_passphrase_input")
                    )

                    OutlinedSecureTextField(
                        state = confirmPassphraseState,
                        label = { Text("Confirm Passphrase") },
                        textObfuscationMode = TextObfuscationMode.Hidden,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_confirm_passphrase_input")
                    )

                    OutlinedButton(
                        enabled = !isExporting,
                        onClick = {
                            val generated = ResearchTelemetryManager.generateStrongExportPassphrase()
                            try {
                                val generatedStr = String(generated)
                                passphraseState.edit { replace(0, length, generatedStr) }
                                confirmPassphraseState.edit { replace(0, length, generatedStr) }
                                val cm = context.getSystemService(ClipboardManager::class.java)
                                cm?.setPrimaryClip(ClipData.newPlainText("Research Export Passphrase", generatedStr))
                                isExportError = false
                                exportStatusMessage = "Generated 23-character passphrase and copied it to the clipboard."
                                Toast.makeText(
                                    context,
                                    "Passphrase generated & copied to clipboard",
                                    Toast.LENGTH_SHORT
                                ).show()
                            } finally {
                                generated.fill('\u0000')
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_generate_passphrase_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Key,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Generate Strong Passphrase", fontSize = 13.sp)
                    }

                    Button(
                        enabled = !isExporting,
                        onClick = {
                            val secret = validatePassphraseOrReport() ?: return@Button
                            isExporting = true
                            exportStatusMessage = null
                            val tagSnapshot = cohortTag.ifBlank { null }
                            coroutineScope.launch {
                                try {
                                    val pair = viewModel.createEncryptedExperimentShareIntent(
                                        context = context,
                                        password = secret,
                                        testerTag = tagSnapshot
                                    )
                                    if (pair == null) {
                                        isExportError = true
                                        exportStatusMessage = "Research telemetry manager is unavailable."
                                    } else {
                                        val (intent, bundle) = pair
                                        isExportError = false
                                        exportStatusMessage = "Encrypted ${bundle.archiveFile.name} (${bundle.sizeBytes / 1024} KB, ${bundle.entryCount} files, ${bundle.encryptionSpec})."
                                        context.startActivity(Intent.createChooser(intent, "Export Research Data"))
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (err: Exception) {
                                    isExportError = true
                                    exportStatusMessage = "Export failed: ${err.message}"
                                } finally {
                                    secret.fill('\u0000')
                                    isExporting = false
                                }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = appColors.primary,
                            contentColor = Color.Black
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_share_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Share,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (isExporting) "Encrypting Archive..." else "Share via Android Sharesheet",
                            fontWeight = FontWeight.Bold
                        )
                    }

                    OutlinedButton(
                        enabled = !isExporting,
                        onClick = {
                            val secret = validatePassphraseOrReport() ?: return@OutlinedButton
                            isExporting = true
                            exportStatusMessage = null
                            val tagSnapshot = cohortTag.ifBlank { null }
                            coroutineScope.launch {
                                try {
                                    val exportsDir = File(context.cacheDir, "research_exports")
                                    val bundle = viewModel.buildEncryptedExperimentArchive(
                                        outputDir = exportsDir,
                                        password = secret,
                                        testerTag = tagSnapshot
                                    )
                                    if (bundle == null) {
                                        isExportError = true
                                        exportStatusMessage = "Research telemetry manager is unavailable."
                                        isExporting = false
                                    } else {
                                        pendingSaveFile = bundle.archiveFile
                                        isExporting = false
                                        saveDocumentLauncher.launch(ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME)
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (err: Exception) {
                                    isExportError = true
                                    exportStatusMessage = "Export failed: ${err.message}"
                                    isExporting = false
                                } finally {
                                    secret.fill('\u0000')
                                }
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("export_research_save_device_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Download,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Save to Device Storage", fontWeight = FontWeight.SemiBold)
                    }

                    exportStatusMessage?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (isExportError) CrimsonDanger else ElectricGreen,
                            modifier = Modifier.testTag("export_research_status_text")
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun InventoryBulletRow(title: String) {
    val appColors = LocalAppColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.padding(vertical = 3.dp)
    ) {
        Icon(
            imageVector = Icons.Default.CheckCircle,
            contentDescription = null,
            tint = ElectricGreen,
            modifier = Modifier.size(15.dp)
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.bodySmall,
            color = appColors.textPrimary,
            fontWeight = FontWeight.Medium
        )
    }
}
