package org.pqchat.dht.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ExitToApp
import androidx.compose.material.icons.automirrored.filled.Reply
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isAltPressed
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.isMetaPressed
import androidx.compose.ui.input.key.isShiftPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.pqchat.dht.data.db.MessageEntity
import org.pqchat.dht.data.db.GroupEntity
import org.pqchat.dht.data.db.GroupMemberEntity
import org.pqchat.dht.media.VectorSketchCodec
import org.pqchat.dht.ui.components.VectorSketchCanvasView
import org.pqchat.dht.ui.components.VectorSketchComposerDialog
import org.pqchat.dht.ui.components.VectorSketchFullScreenDialog
import org.pqchat.dht.ui.theme.*
import org.pqchat.dht.ui.util.ImageGallerySaver
import org.pqchat.dht.ui.viewmodel.ChatViewModel
import java.text.SimpleDateFormat
import java.util.*
import androidx.compose.animation.core.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.data.settings.AttachmentCoding
import org.pqchat.dht.protocol.CompressedMicroDocData
import org.pqchat.dht.protocol.ContactIntroducerData
import org.pqchat.dht.protocol.LocationPinData
import org.pqchat.dht.ui.util.SecureScreenEffect

/**
 * Active 1-on-1 or group conversation screen protected by [SecureScreenEffect], supporting
 * text, PNG8 images, LPC-10 voice notes, vector sketches, location pins, group polls,
 * micro-documents, contact introducers, replies, reactions, and manual PQC rekeying.
 *
 * @param viewModel Shared [ChatViewModel] managing conversation state and message actions.
 * @param contactId Contact or group identifier whose conversation is displayed.
 * @param onBack Callback invoked when navigating back to the contact list.
 * @param onForceQrRehandshake Callback invoked when a revoked contact requires a fresh QR handshake.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    viewModel: ChatViewModel,
    contactId: String,
    onBack: () -> Unit,
    onForceQrRehandshake: () -> Unit = {}
) {
    SecureScreenEffect()

    val context = LocalContext.current
    val focusManager = LocalFocusManager.current
    val appColors = LocalAppColors.current

    val contacts by viewModel.contacts.collectAsState()
    val contact = contacts.firstOrNull { it.id == contactId }
    val groups by viewModel.groups.collectAsState()
    val group = groups.firstOrNull { it.groupId == contactId }
    val isGroup = group != null
    val groupMembers by remember(contactId, isGroup) {
        if (isGroup) viewModel.getGroupMembersFlow(contactId) else kotlinx.coroutines.flow.flowOf(emptyList())
    }.collectAsState(initial = emptyList())

    val messages by viewModel.messages.collectAsState()
    val nextPollInMs by viewModel.nextPollInMs.collectAsState()
    val isRekeyInProgress by viewModel.isRekeyInProgress.collectAsState()
    val downloadingTransfers by viewModel.currentContactDownloadProgress.collectAsState()
    val isSendOnEnterEnabled by viewModel.isSendOnEnterEnabled.collectAsState()
    val verifiedRevocationAlerts by viewModel.verifiedRevocationAlerts.collectAsState()
    val revocationAlert = verifiedRevocationAlerts[contactId]
    val groupRevocationAlerts = remember(verifiedRevocationAlerts, contactId, isGroup, groupMembers) {
        if (!isGroup) emptyList()
        else {
            val ids = buildSet {
                groupMembers.forEach { m ->
                    add(m.memberId)
                    m.contactId?.let { add(it) }
                }
            }
            verifiedRevocationAlerts.values.filter { alert ->
                alert.groupId == contactId ||
                    alert.revokedIdentifier in ids ||
                    (alert.associatedContactId != null && alert.associatedContactId in ids)
            }.distinctBy { it.revokedIdentifier }
        }
    }
    var showRevokeContactDialog by remember { mutableStateOf(false) }
    var revokeTargetMember by remember { mutableStateOf<GroupMemberEntity?>(null) }
    var revokeNoteInput by remember { mutableStateOf("") }
    var showVectorSketchDialog by remember { mutableStateOf(false) }
    var zoomVectorSketch by remember { mutableStateOf<VectorSketchCodec.VectorSketch?>(null) }

    val ephemeralTtlSeconds by viewModel.ephemeralTtlSeconds.collectAsState()
    val replyingToMessage by viewModel.replyingToMessage.collectAsState()
    val signDirectText by viewModel.settingsManager.signDirectText.collectAsState()
    val signDirectSketch by viewModel.settingsManager.signDirectSketch.collectAsState()
    var textInput by remember { mutableStateOf("") }
    fun submitMessage() {
        if (textInput.isBlank()) return
        if (signDirectText && !isGroup && contactId != ChatRepository.SELF_CONTACT_ID) {
            val limit = BinaryFrameCodec.maxTextBytes(
                hasReply = replyingToMessage != null,
                hasTtl = ephemeralTtlSeconds > 0,
                signed = true
            )
            if (textInput.toByteArray(Charsets.UTF_8).size > limit) {
                Toast.makeText(context, "Signed messages can contain up to $limit UTF-8 bytes", Toast.LENGTH_SHORT).show()
                return
            }
        }
        viewModel.sendMessage(textInput, targetContactId = contactId)
        textInput = ""
        focusManager.clearFocus()
    }

    var showSasDialog by remember { mutableStateOf(false) }
    var showEditContactNameDialog by remember { mutableStateOf(false) }
    var showGroupMembersDialog by remember { mutableStateOf(false) }
    var editedContactName by remember { mutableStateOf("") }
    var fullscreenImageBytes by remember { mutableStateOf<ByteArray?>(null) }
    val attachmentScope = rememberCoroutineScope()
    var pendingImage by remember(contactId) { mutableStateOf<ChatViewModel.PreparedImage?>(null) }
    var sendingImage by remember(contactId) { mutableStateOf(false) }
    var showEphemeralMenu by remember { mutableStateOf(false) }
    var showLocationPinDialog by remember { mutableStateOf(false) }
    var showMicroDocDialog by remember { mutableStateOf(false) }
    var showCreatePollDialog by remember { mutableStateOf(false) }

    val isRecordingVoice by viewModel.isRecordingVoice.collectAsState()
    val recordingAmplitude by viewModel.recordingAmplitude.collectAsState()
    val recordingDurationMs by viewModel.recordingDurationMs.collectAsState()
    val recordingBytesCount by viewModel.recordingBytesCount.collectAsState()
    val recordingFramesCount by viewModel.recordingFramesCount.collectAsState()
    val voiceMaxFrames by viewModel.voiceMaxFrames.collectAsState()
    val playingMessageId by viewModel.playingMessageId.collectAsState()
    val playbackProgress by viewModel.playbackProgress.collectAsState()

    val audioPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { isGranted ->
        if (isGranted) {
            viewModel.startVoiceRecording()
        } else {
            Toast.makeText(context, "Microphone permission required for PTT voice notes", Toast.LENGTH_SHORT).show()
        }
    }

    val isSyncing by viewModel.isSyncing.collectAsState()

    val timerLabel = remember(nextPollInMs) {
        when {
            nextPollInMs < 0L -> "Doze"

            nextPollInMs == 0L -> "…"

            nextPollInMs < 60_000L -> "${nextPollInMs / 1000}s"

            else -> {
                val m = nextPollInMs / 60_000
                val s = (nextPollInMs % 60_000) / 1000
                "$m:${s.toString().padStart(2, '0')}"
            }
        }
    }

    val imagePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri != null) {
            attachmentScope.launch {
                try {
                    pendingImage = viewModel.prepareImage {
                        context.contentResolver.openInputStream(uri)
                            ?: throw java.io.IOException("Could not open the selected image")
                    }
                } catch (error: kotlinx.coroutines.CancellationException) {
                    throw error
                } catch (_: Exception) {
                    Toast.makeText(context, "Could not open the attachment", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    LaunchedEffect(contactId) {
        viewModel.selectContact(contactId)
    }

    LaunchedEffect(contactId, messages.size) {
        if (messages.any { !it.isOutgoing }) {
            viewModel.markCurrentChatRead(contactId)
        }
    }

    val hostActivity = LocalContext.current.let { initialContext ->
        var current: android.content.Context? = initialContext
        while (current is android.content.ContextWrapper && current !is android.app.Activity) {
            current = current.baseContext
        }
        current as? android.app.Activity
    }
    DisposableEffect(Unit) {
        onDispose {
            if (hostActivity?.isChangingConfigurations != true) {
                viewModel.unselectContact()
            }
        }
    }

    @OptIn(ExperimentalComposeUiApi::class)
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        if (group != null) {
                            Text(
                                text = group.rawGroupName,
                                style = MaterialTheme.typography.titleMedium,
                                color = appColors.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "PQ Sender Keys • Epoch ${group.groupEpoch} • TX: ${group.myCounterOut}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CryptoPurple,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        } else {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .clickable(enabled = contact != null) {
                                        if (contact != null) {
                                            editedContactName = contact.rawName
                                            showEditContactNameDialog = true
                                        }
                                    }
                            ) {
                                Text(
                                    text = contact?.rawName ?: "Chat",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = appColors.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (contact != null) {
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Icon(
                                        imageVector = Icons.Default.Edit,
                                        contentDescription = "Rename contact",
                                        tint = appColors.textSecondary.copy(alpha = 0.6f),
                                        modifier = Modifier.size(14.dp)
                                    )
                                }
                                if (contact != null && contact.id != ChatRepository.SELF_CONTACT_ID) {
                                    Spacer(modifier = Modifier.width(6.dp))
                                    IconButton(
                                        onClick = { showSasDialog = true },
                                        modifier = Modifier
                                            .size(24.dp)
                                            .testTag("chat_sas_button")
                                    ) {
                                        Icon(
                                            imageVector = if (contact.isVerified) Icons.Default.VerifiedUser else Icons.Default.GppMaybe,
                                            contentDescription = if (contact.isVerified) "Verified SAS" else "Unverified SAS",
                                            tint = if (contact.isVerified) ElectricGreen else AmberWarning,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }
                            }
                            contact?.let {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    if (it.sas.isNotEmpty()) {
                                        Text(
                                            text = "SAS: ${it.sas}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (it.isVerified) ElectricGreen else AmberWarning,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                        Spacer(modifier = Modifier.width(10.dp))
                                    }
                                    Text(
                                        text = "TX: ${it.counterOut}  RX: ${it.counterIn}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = appColors.primary,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            }
                        }
                    }
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("chat_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = appColors.textPrimary
                        )
                    }
                },
                actions = {
                    if (isGroup) {
                        IconButton(
                            onClick = { showCreatePollDialog = true },
                            modifier = Modifier.testTag("chat_create_poll_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Poll,
                                contentDescription = "Create Group Poll",
                                tint = CryptoPurple
                            )
                        }
                        IconButton(
                            onClick = { showGroupMembersDialog = true },
                            modifier = Modifier.testTag("chat_group_members_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Groups,
                                contentDescription = "Group members",
                                tint = CryptoPurple
                            )
                        }
                        IconButton(
                            onClick = {
                                viewModel.leaveGroup(contactId)
                                onBack()
                            },
                            modifier = Modifier.testTag("chat_leave_group_icon_button")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ExitToApp,
                                contentDescription = "Leave group",
                                tint = Color(0xFFFF5252)
                            )
                        }
                    } else if (contactId != ChatRepository.SELF_CONTACT_ID) {
                        IconButton(
                            onClick = { viewModel.initiateRekey() },
                            modifier = Modifier.testTag("chat_rekey_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Security,
                                contentDescription = "Initiate ML-KEM-512 Rekey",
                                tint = CryptoPurple
                            )
                        }
                    }
                    // ── DHT Sync Timer Chip ────────────────────────────────────────
                    Surface(
                        onClick = {
                            viewModel.triggerImmediatePoll()
                        },
                        shape = RoundedCornerShape(8.dp),
                        color = appColors.surfaceVariant,
                        border = BorderStroke(1.dp, appColors.primary.copy(alpha = 0.35f)),
                        modifier = Modifier
                            .padding(end = 4.dp)
                            .height(32.dp)
                            .testTag("chat_sync_chip")
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            if (isSyncing) {
                                val infiniteTransition = rememberInfiniteTransition(label = "syncSpin")
                                val syncRotation by infiniteTransition.animateFloat(
                                    initialValue = 0f,
                                    targetValue = 360f,
                                    animationSpec = infiniteRepeatable(
                                        animation = tween(800, easing = LinearEasing),
                                        repeatMode = RepeatMode.Restart
                                    ),
                                    label = "syncRotation"
                                )
                                Icon(
                                    imageVector = Icons.Default.Sync,
                                    contentDescription = "Syncing…",
                                    tint = appColors.primary,
                                    modifier = Modifier
                                        .size(16.dp)
                                        .rotate(syncRotation)
                                )
                                Spacer(modifier = Modifier.width(5.dp))
                                Text(
                                    text = "Sync",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Default.Timer,
                                    contentDescription = "Next DHT poll",
                                    tint = appColors.primary,
                                    modifier = Modifier.size(15.dp)
                                )
                                Spacer(modifier = Modifier.width(5.dp))
                                Text(
                                    text = timerLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = appColors.surface
                )
            )
        },
        containerColor = appColors.background,
        bottomBar = {
            if (!isGroup && revocationAlert != null) {
                Surface(
                    color = CrimsonDanger.copy(alpha = 0.14f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Communication Blocked (Verified Key Revocation 0x0F)",
                                style = MaterialTheme.typography.labelLarge,
                                color = CrimsonDanger,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Complete a new QR Handshake with fresh ML-KEM / Ed25519 keys.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Button(
                            onClick = onForceQrRehandshake,
                            colors = ButtonDefaults.buttonColors(containerColor = CrimsonDanger)
                        ) {
                            Text("New QR Handshake", color = Color.White)
                        }
                    }
                }
            } else {
                Surface(
                    color = appColors.surface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column {
                    if (ephemeralTtlSeconds > 0L) {
                        val ttlLabel = when (ephemeralTtlSeconds) {
                            60L -> "1 min"
                            900L -> "15 min"
                            3600L -> "1 hour"
                            86400L -> "24 hours"
                            else -> "${ephemeralTtlSeconds}s"
                        }
                        Surface(
                            color = AmberWarning.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Default.HourglassTop,
                                        contentDescription = null,
                                        tint = AmberWarning,
                                        modifier = Modifier.size(13.dp)
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = "Disappearing messages: disappear after $ttlLabel once read",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = AmberWarning,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                                Text(
                                    text = "Turn off",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(4.dp))
                                        .clickable { viewModel.setEphemeralTtl(0L) }
                                        .padding(horizontal = 4.dp, vertical = 2.dp)
                                 )
                            }
                        }
                    }
                    replyingToMessage?.let { replyTarget ->
                        val replyAuthor = when {
                            replyTarget.isOutgoing -> "You"
                            !replyTarget.rawSenderName.isNullOrBlank() -> replyTarget.rawSenderName!!
                            else -> contact?.rawName ?: "Contact"
                        }
                        val replyPreviewText = when {
                            replyTarget.rawVoiceBytes != null -> "Voice Note (${replyTarget.voiceDurationMs / 1000}s)"
                            replyTarget.rawImageBytes != null -> "Image"
                            VectorSketchCodec.isVectorSketchWireText(replyTarget.rawTextContent) -> "Vector Sketch"
                            !replyTarget.rawTextContent.isNullOrBlank() -> replyTarget.rawTextContent!!
                            else -> "Message #${replyTarget.seqNum}"
                        }
                        Surface(
                            color = appColors.surfaceVariant.copy(alpha = 0.9f),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("reply_composer_banner")
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .width(3.dp)
                                        .height(30.dp)
                                        .background(appColors.primary, RoundedCornerShape(2.dp))
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.Reply,
                                    contentDescription = "Replying",
                                    tint = appColors.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Replying to $replyAuthor",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = appColors.primary,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = replyPreviewText,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = appColors.textSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(
                                    onClick = { viewModel.clearReplyingToMessage() },
                                    modifier = Modifier
                                        .size(28.dp)
                                        .testTag("reply_composer_cancel_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Close,
                                        contentDescription = "Cancel reply",
                                        tint = appColors.textSecondary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 8.dp, vertical = 8.dp)
                            .then(if (isRecordingVoice) Modifier else Modifier.height(IntrinsicSize.Min)),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        if (isRecordingVoice) {
                            // Push-To-Talk Voice Recording HUD
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 4.dp, vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                // Cancel / Trash button
                                IconButton(
                                    onClick = { viewModel.stopAndSendVoiceRecording(cancel = true) },
                                    modifier = Modifier
                                        .size(40.dp)
                                        .testTag("chat_voice_cancel_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Delete,
                                        contentDescription = "Cancel voice note",
                                        tint = CrimsonDanger
                                    )
                                }

                                // Pulsing red recording dot
                                Box(
                                    modifier = Modifier
                                        .size(12.dp)
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(CrimsonDanger)
                                )

                                Spacer(modifier = Modifier.width(8.dp))

                                // Dynamic Waveform Audio Visualization & Byte/Frame Counter
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(horizontal = 6.dp)
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(20.dp),
                                        horizontalArrangement = Arrangement.spacedBy(2.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        val barCount = 18
                                        for (i in 0 until barCount) {
                                            val phase = kotlin.math.sin((i * 0.4) + (recordingDurationMs / 100.0)).toFloat()
                                            val rawH = 4f + (recordingAmplitude * 16f) * (0.6f + 0.4f * phase.coerceAtLeast(0f))
                                            val clampedH = rawH.coerceIn(3f, 20f).dp

                                            Box(
                                                modifier = Modifier
                                                    .weight(1f)
                                                    .height(clampedH)
                                                    .clip(RoundedCornerShape(1.dp))
                                                    .background(if (recordingAmplitude > 0.05f) ElectricGreen else appColors.primary)
                                            )
                                        }
                                    }

                                    Spacer(modifier = Modifier.height(2.dp))

                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        val durSec = recordingDurationMs / 1000
                                        val durSub = (recordingDurationMs % 1000) / 100
                                        Text(
                                            text = "${durSec}.${durSub}s",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = CrimsonDanger,
                                            fontWeight = FontWeight.Bold
                                        )

                                        val maxAllowedBytes = voiceMaxFrames * 840
                                        Text(
                                            text = "${recordingBytesCount} B / ${maxAllowedBytes} B • Frame ${recordingFramesCount}/${voiceMaxFrames}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
                                            color = appColors.textPrimary
                                        )
                                    }
                                }

                                // Frame budget toggle (1 frame = 5s, 3 frames = 15s)
                                TextButton(
                                    onClick = {
                                        val nextBudget = if (voiceMaxFrames == 1) 3 else 1
                                        viewModel.setVoiceMaxFrames(nextBudget)
                                    },
                                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp),
                                    modifier = Modifier.testTag("chat_voice_budget_toggle")
                                ) {
                                    Text(
                                        text = "${voiceMaxFrames}F",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold,
                                        color = if (voiceMaxFrames == 1) ElectricGreen else AmberWarning
                                    )
                                }

                                // Send Voice Note button
                                IconButton(
                                    onClick = { viewModel.stopAndSendVoiceRecording(cancel = false) },
                                    modifier = Modifier
                                        .size(46.dp)
                                        .testTag("chat_voice_send_button"),
                                    colors = IconButtonDefaults.iconButtonColors(
                                        containerColor = ElectricGreen,
                                        contentColor = Color.Black
                                    )
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Check,
                                        contentDescription = "Send voice note",
                                        tint = Color.Black
                                    )
                                }
                            }
                        } else {
                            Column {
                                Row {
                                    // Push-To-Talk Microphone button
                                    IconButton(
                                        onClick = {
                                            val hasPermission = ContextCompat.checkSelfPermission(
                                                context,
                                                Manifest.permission.RECORD_AUDIO
                                            ) == PackageManager.PERMISSION_GRANTED

                                            if (hasPermission || org.pqchat.dht.media.voice.VoiceRecorder.isSyntheticAudioTestMode) {
                                                viewModel.startVoiceRecording()
                                            } else {
                                                audioPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                            }
                                        },
                                        modifier = Modifier
                                            .size(40.dp)
                                            .testTag("chat_voice_record_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Mic,
                                            contentDescription = "Push-To-Talk Voice Note",
                                            tint = ElectricGreen
                                        )
                                    }

                                    // Attachment button for sending real pictures/files over 900B DHT chunks
                                    IconButton(
                                        onClick = { imagePickerLauncher.launch("image/*") },
                                        modifier = Modifier.size(40.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.AddPhotoAlternate,
                                            contentDescription = "Attach Image",
                                            tint = appColors.primary
                                        )
                                    }

                                    // Ephemeral Messages TTL Switcher
                                    Box {
                                        IconButton(
                                            onClick = { showEphemeralMenu = true },
                                            modifier = Modifier
                                                .size(40.dp)
                                                .testTag("chat_ephemeral_ttl_button")
                                        ) {
                                            Icon(
                                                imageVector = if (ephemeralTtlSeconds > 0) Icons.Default.HourglassTop else Icons.Default.HourglassEmpty,
                                                contentDescription = "Message expiration timer",
                                                tint = if (ephemeralTtlSeconds > 0) AmberWarning else appColors.textSecondary
                                            )
                                        }

                                        DropdownMenu(
                                            expanded = showEphemeralMenu,
                                            onDismissRequest = { showEphemeralMenu = false },
                                            modifier = Modifier.semantics { testTagsAsResourceId = true }
                                        ) {
                                            DropdownMenuItem(
                                                text = { Text("Disappearing messages: Off") },
                                                onClick = {
                                                    viewModel.setEphemeralTtl(0L)
                                                    showEphemeralMenu = false
                                                },
                                                leadingIcon = {
                                                    if (ephemeralTtlSeconds == 0L) {
                                                        Icon(Icons.Default.Check, contentDescription = null, tint = ElectricGreen)
                                                    }
                                                },
                                                modifier = Modifier.testTag("chat_ephemeral_ttl_item_0")
                                            )
                                            DropdownMenuItem(
                                                text = { Text("1 minute") },
                                                onClick = {
                                                    viewModel.setEphemeralTtl(60L)
                                                    showEphemeralMenu = false
                                                },
                                                leadingIcon = {
                                                    if (ephemeralTtlSeconds == 60L) {
                                                        Icon(Icons.Default.Check, contentDescription = null, tint = ElectricGreen)
                                                    }
                                                },
                                                modifier = Modifier.testTag("chat_ephemeral_ttl_item_60")
                                            )
                                            DropdownMenuItem(
                                                text = { Text("15 minutes") },
                                                onClick = {
                                                    viewModel.setEphemeralTtl(900L)
                                                    showEphemeralMenu = false
                                                },
                                                leadingIcon = {
                                                    if (ephemeralTtlSeconds == 900L) {
                                                        Icon(Icons.Default.Check, contentDescription = null, tint = ElectricGreen)
                                                    }
                                                },
                                                modifier = Modifier.testTag("chat_ephemeral_ttl_item_900")
                                            )
                                            DropdownMenuItem(
                                                text = { Text("1 hour") },
                                                onClick = {
                                                    viewModel.setEphemeralTtl(3600L)
                                                    showEphemeralMenu = false
                                                },
                                                leadingIcon = {
                                                    if (ephemeralTtlSeconds == 3600L) {
                                                        Icon(Icons.Default.Check, contentDescription = null, tint = ElectricGreen)
                                                    }
                                                },
                                                modifier = Modifier.testTag("chat_ephemeral_ttl_item_3600")
                                            )
                                            DropdownMenuItem(
                                                text = { Text("24 hours") },
                                                onClick = {
                                                    viewModel.setEphemeralTtl(86400L)
                                                    showEphemeralMenu = false
                                                },
                                                leadingIcon = {
                                                    if (ephemeralTtlSeconds == 86400L) {
                                                        Icon(Icons.Default.Check, contentDescription = null, tint = ElectricGreen)
                                                    }
                                                },
                                                modifier = Modifier.testTag("chat_ephemeral_ttl_item_86400")
                                            )
                                        }
                                    }
                                }
                                Row {
                                    // Location pin / offline safety status button (single-frame 900B BEP 44 micro-payload)
                                    IconButton(
                                        onClick = { showLocationPinDialog = true },
                                        modifier = Modifier
                                            .size(40.dp)
                                            .testTag("chat_location_pin_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Place,
                                            contentDescription = "Location Pin",
                                            tint = ElectricGreen
                                        )
                                    }

                                    // Type 0x0C Compressed Micro-Doc / Trusted Contact Introducer button
                                    IconButton(
                                        onClick = { showMicroDocDialog = true },
                                        modifier = Modifier
                                            .size(40.dp)
                                            .testTag("chat_micro_doc_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Description,
                                            contentDescription = "Micro-Doc or Trusted Introducer",
                                            tint = CryptoPurple
                                        )
                                    }

                                    // Single-frame Vector Sketch composer button (fits in 1 BEP-44 DHT record)
                                    IconButton(
                                        onClick = { showVectorSketchDialog = true },
                                        modifier = Modifier
                                            .size(40.dp)
                                            .testTag("chat_vector_sketch_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Brush,
                                            contentDescription = "Hand-Drawn Vector Sketch",
                                            tint = NeonCyan
                                        )
                                    }
                                }
                            }

                            OutlinedTextField(
                                value = textInput,
                                onValueChange = { textInput = it },
                                placeholder = { Text("Message", color = appColors.textSecondary) },
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(horizontal = 4.dp)
                                    .onPreviewKeyEvent { event ->
                                        val isEnter = event.key == Key.Enter || event.key == Key.NumPadEnter
                                        val hasModifier = event.isAltPressed || event.isCtrlPressed ||
                                            event.isMetaPressed || event.isShiftPressed
                                        if (isSendOnEnterEnabled && isEnter && !hasModifier) {
                                            if (event.type == KeyEventType.KeyUp) submitMessage()
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    .testTag("chat_message_input"),
                                keyboardOptions = KeyboardOptions(
                                    imeAction = if (isSendOnEnterEnabled) ImeAction.Send else ImeAction.Default
                                ),
                                keyboardActions = KeyboardActions(onSend = {
                                    if (isSendOnEnterEnabled) submitMessage()
                                }),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = appColors.primary,
                                    unfocusedBorderColor = appColors.border,
                                    focusedTextColor = appColors.textPrimary,
                                    unfocusedTextColor = appColors.textPrimary,
                                    focusedContainerColor = appColors.surfaceVariant.copy(alpha = 0.5f),
                                    unfocusedContainerColor = appColors.surfaceVariant.copy(alpha = 0.5f)
                                ),
                                shape = RoundedCornerShape(24.dp),
                                maxLines = 4
                            )

                            if (textInput.isNotBlank()) {
                                FilledIconButton(
                                    onClick = ::submitMessage,
                                    modifier = Modifier
                                        .width(40.dp)
                                        .fillMaxHeight()
                                        .testTag("chat_send_button"),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = IconButtonDefaults.filledIconButtonColors(
                                        containerColor = appColors.primary,
                                        contentColor = Color.Black
                                    )
                                ) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Filled.Send,
                                        contentDescription = "Send",
                                        tint = Color.Black
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (revocationAlert != null || groupRevocationAlerts.isNotEmpty()) {
                val activeAlert = revocationAlert ?: groupRevocationAlerts.first()
                Surface(
                    color = CrimsonDanger.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, CrimsonDanger),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Warning,
                                contentDescription = "Verified Compromise Warning",
                                tint = CrimsonDanger
                            )
                            Text(
                                text = "VERIFIED COMPROMISE WARNING",
                                style = MaterialTheme.typography.labelLarge,
                                color = CrimsonDanger,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = if (isGroup) {
                                "Revoked member (${activeAlert.revokedIdentifier}) excluded from group sender keys at epoch ${activeAlert.revokedEpoch}. Establish fresh QR handshakes out-of-band before re-inviting."
                            } else {
                                "Peer Offline Master Key signed Type 0x0F revocation (epoch ${activeAlert.revokedEpoch}). Communication is blocked until a new QR handshake is completed."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textPrimary
                        )
                        if (activeAlert.note.isNotBlank()) {
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Reason: ${activeAlert.note}",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = onForceQrRehandshake,
                            border = BorderStroke(1.dp, CrimsonDanger)
                        ) {
                            Text("Re-Handshake via QR", color = CrimsonDanger)
                        }
                    }
                }
            }
            if (isRekeyInProgress) {
                Surface(
                    color = AmberWarning.copy(alpha = 0.15f),
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, AmberWarning.copy(alpha = 0.6f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                    ) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            color = AmberWarning,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = "ML-KEM key exchange in progress...",
                            style = MaterialTheme.typography.labelMedium,
                            color = AmberWarning,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            if (downloadingTransfers.isNotEmpty()) {
                for (progress in downloadingTransfers) {
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.7f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, appColors.primary.copy(alpha = 0.5f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 4.dp)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(
                                    imageVector = Icons.Default.CloudDownload,
                                    contentDescription = "Downloading image",
                                    tint = appColors.primary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "Downloading image: ${progress.receivedChunks}/${progress.totalChunks} chunks (${progress.progressPercent}%)",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = appColors.textPrimary
                                )
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            LinearProgressIndicator(
                                progress = { progress.progressFraction },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(3.dp)),
                                color = appColors.primary,
                                trackColor = appColors.surface
                            )
                        }
                    }
                }
            }

            val listState = rememberLazyListState()
            LaunchedEffect(messages.size, messages.lastOrNull()?.id) {
                if (messages.isNotEmpty()) {
                    listState.scrollToItem(messages.size - 1)
                }
            }

            val messagesByEpochSeq = remember(messages) {
                messages.associateBy { it.seqEpoch to it.seqNum }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 12.dp, vertical = 4.dp),
                reverseLayout = false
            ) {
                items(messages, key = { it.id }) { msg ->
                    val replyEpoch = msg.rawReplyToSeqEpoch
                    val replySeq = msg.rawReplyToSeqNum
                    val repliedToMsg = if (replyEpoch != null && replySeq != null) {
                        messagesByEpochSeq[replyEpoch to replySeq]
                    } else {
                        null
                    }
                    MessageBubble(
                        message = msg,
                        viewModel = viewModel,
                        isGroup = isGroup,
                        onImageClick = { bytes -> fullscreenImageBytes = bytes },
                        onResend = { viewModel.resendMessage(msg.id) },
                        onReactionClick = { emoji -> viewModel.sendReaction(msg, emoji, targetContactId = contactId) },
                        onPlayVoice = { vmsg -> vmsg.rawVoiceBytes?.let { viewModel.playVoiceNote(vmsg.id, it) } },
                        isPlayingVoice = (playingMessageId == msg.id),
                        voiceProgress = if (playingMessageId == msg.id) playbackProgress else 0f,
                        repliedToMessage = repliedToMsg,
                        onReply = { target -> viewModel.setReplyingToMessage(target) },
                        onVectorSketchClick = { sketch -> zoomVectorSketch = sketch }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                }
            }
        }

        if (showEditContactNameDialog && contact != null) {
            @OptIn(ExperimentalComposeUiApi::class)
            AlertDialog(
                onDismissRequest = { showEditContactNameDialog = false },
                modifier = Modifier.semantics { testTagsAsResourceId = true },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Edit,
                            contentDescription = null,
                            tint = appColors.primary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Rename contact",
                            style = MaterialTheme.typography.titleMedium,
                            color = appColors.textPrimary
                        )
                    }
                },
                text = {
                    Column {
                        Text(
                            text = "Enter new name for contact in PQChat:",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedTextField(
                            value = editedContactName,
                            onValueChange = { editedContactName = it },
                            placeholder = { Text("Contact name", color = appColors.textSecondary) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = appColors.primary,
                                unfocusedBorderColor = appColors.border,
                                focusedTextColor = appColors.textPrimary,
                                unfocusedTextColor = appColors.textPrimary
                            )
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            val trimmed = editedContactName.trim()
                            if (trimmed.isNotEmpty()) {
                                viewModel.updateContactName(contact.id, trimmed)
                            }
                            showEditContactNameDialog = false
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = appColors.primary,
                            contentColor = Color.Black
                        )
                    ) {
                        Text("Save", fontWeight = FontWeight.Bold)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showEditContactNameDialog = false }) {
                        Text("Cancel", color = appColors.textSecondary)
                    }
                },
                containerColor = appColors.surface
            )
        }

        if (showSasDialog && contact != null) {
            @OptIn(ExperimentalComposeUiApi::class)
            AlertDialog(
                onDismissRequest = { showSasDialog = false },
                modifier = Modifier.semantics { testTagsAsResourceId = true },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (contact.isVerified) Icons.Default.VerifiedUser else Icons.Default.GppMaybe,
                            contentDescription = null,
                            tint = if (contact.isVerified) ElectricGreen else AmberWarning
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (contact.isVerified) "Contact verified" else "Identity verification (SAS)",
                            style = MaterialTheme.typography.titleMedium,
                            color = appColors.textPrimary
                        )
                    }
                },
                text = {
                    Column {
                        Text(
                            text = "SAS Code (Short Authentication String):",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Surface(
                            color = appColors.surfaceVariant,
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Box(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = contact.sas.ifEmpty { "No SAS" },
                                    style = MaterialTheme.typography.headlineMedium,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                    color = if (contact.isVerified) ElectricGreen else appColors.primary
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(
                            text = "Compare the 8-digit code above with your contact over a trusted channel (e.g. in person or by phone). The code was derived from an anti-grinding commitment bound to the ML-KEM-512 transcript.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = {
                                showSasDialog = false
                                revokeNoteInput = ""
                                showRevokeContactDialog = true
                            },
                            border = BorderStroke(1.dp, CrimsonDanger),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Revoke Compromised Key (0x0F)",
                                color = CrimsonDanger
                            )
                        }
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            viewModel.toggleContactVerified(contact.id, contact.isVerified)
                            showSasDialog = false
                        },
                        modifier = Modifier.testTag("sas_verify_toggle_button"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (contact.isVerified) AmberWarning else ElectricGreen,
                            contentColor = Color.Black
                        )
                    ) {
                        Text(
                            text = if (contact.isVerified) "Revoke verification" else "Confirm identity (SAS match)",
                            fontWeight = FontWeight.Bold
                        )
                    }
                },
                dismissButton = {
                    TextButton(
                        onClick = { showSasDialog = false },
                        modifier = Modifier.testTag("sas_dialog_close_button")
                    ) {
                        Text("Close", color = appColors.textSecondary)
                    }
                },
                containerColor = appColors.surface
            )
        }

        if (showGroupMembersDialog && group != null) {
            @OptIn(ExperimentalComposeUiApi::class)
            AlertDialog(
                onDismissRequest = { showGroupMembersDialog = false },
                modifier = Modifier.semantics { testTagsAsResourceId = true },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Groups,
                            contentDescription = null,
                            tint = CryptoPurple
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = group.rawGroupName,
                            style = MaterialTheme.typography.titleMedium,
                            color = appColors.textPrimary
                        )
                    }
                },
                text = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "Identyfikator: ${group.groupId}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = appColors.textSecondary
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "KEM Epoch: ${group.groupEpoch} • My TX Counter: ${group.myCounterOut}",
                            style = MaterialTheme.typography.bodySmall,
                            color = CryptoPurple,
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(
                            text = "Group members (${groupMembers.size}):",
                            style = MaterialTheme.typography.labelMedium,
                            color = appColors.textPrimary,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        if (groupMembers.isEmpty()) {
                            Text(
                                text = "No registered members.",
                                style = MaterialTheme.typography.bodySmall,
                                color = appColors.textSecondary
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 240.dp)
                            ) {
                                items(groupMembers, key = { it.memberId }) { member ->
                                    Surface(
                                        color = appColors.surfaceVariant.copy(alpha = 0.5f),
                                        shape = RoundedCornerShape(8.dp),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 4.dp)
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(10.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = member.rawMemberName,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    color = appColors.textPrimary,
                                                    fontWeight = FontWeight.SemiBold
                                                )
                                                Text(
                                                    text = "ID: ${member.memberId.take(8)}...",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = appColors.textSecondary
                                                )
                                            }
                                            Surface(
                                                color = CryptoPurple.copy(alpha = 0.15f),
                                                shape = RoundedCornerShape(6.dp)
                                            ) {
                                                Text(
                                                    text = "RX: ${member.counterIn}",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = CryptoPurple,
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                )
                                            }
                                            val isRevoked = verifiedRevocationAlerts.containsKey(member.memberId) ||
                                                (member.contactId != null && verifiedRevocationAlerts.containsKey(member.contactId))
                                            if (isRevoked) {
                                                Spacer(modifier = Modifier.width(6.dp))
                                                Surface(
                                                    color = CrimsonDanger.copy(alpha = 0.2f),
                                                    shape = RoundedCornerShape(6.dp)
                                                ) {
                                                    Text(
                                                        text = "REVOKED",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = CrimsonDanger,
                                                        fontWeight = FontWeight.Bold,
                                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                    )
                                                }
                                            } else if (member.memberId != group.myMemberId) {
                                                Spacer(modifier = Modifier.width(6.dp))
                                                TextButton(
                                                    onClick = {
                                                        showGroupMembersDialog = false
                                                        revokeNoteInput = ""
                                                        revokeTargetMember = member
                                                    },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                                                ) {
                                                    Text(
                                                        text = "Revoke",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = CrimsonDanger
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            onClick = {
                                viewModel.leaveGroup(group.groupId)
                                showGroupMembersDialog = false
                                onBack()
                            },
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFFF5252)),
                            border = BorderStroke(1.dp, Color(0xFFFF5252)),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.testTag("leave_group_button")
                        ) {
                            Icon(Icons.AutoMirrored.Filled.ExitToApp, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Leave group", color = Color(0xFFFF5252))
                        }

                        TextButton(
                            onClick = { showGroupMembersDialog = false },
                            modifier = Modifier.testTag("close_group_dialog_button")
                        ) {
                            Text("Close", color = appColors.primary)
                        }
                    }
                },
                containerColor = appColors.surface
            )
        }

        fullscreenImageBytes?.let { bytes ->
            FullscreenImageViewer(
                imageBytes = bytes,
                onDismiss = { fullscreenImageBytes = null },
                onSave = {
                    val saved = ImageGallerySaver.saveImageToGallery(context, bytes)
                    if (saved) {
                        Toast.makeText(context, "Image saved to gallery", Toast.LENGTH_SHORT).show()
                    } else {
                        Toast.makeText(context, "Error saving image", Toast.LENGTH_SHORT).show()
                    }
                }
            )
        }

        pendingImage?.let { image ->
            val manyChunks = image.firstWrites > 4
            fun sendImage(requirePoisson: Boolean) {
                sendingImage = true
                attachmentScope.launch {
                    try {
                        if (viewModel.sendPreparedImage(contactId, image, requirePoisson)) {
                            pendingImage = null
                        } else {
                            Toast.makeText(context, "Image could not be queued. Try again after syncing.", Toast.LENGTH_SHORT).show()
                        }
                    } catch (error: kotlinx.coroutines.CancellationException) {
                        throw error
                    } catch (_: Exception) {
                        Toast.makeText(context, "Could not queue the image", Toast.LENGTH_SHORT).show()
                    } finally {
                        sendingImage = false
                    }
                }
            }
            AlertDialog(
                onDismissRequest = { if (!sendingImage) pendingImage = null },
                title = { Text(if (manyChunks) "Large image transfer" else "Send image?") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (image.withinLimit) {
                            val coding = if (image.coding == AttachmentCoding.OFF) "" else " · Reed–Solomon ${image.coding.label}"
                            Text("${image.bytes.size} bytes · ${image.firstWrites} DHT chunks$coding")
                        } else {
                            Text("This image exceeds the attachment record limit.")
                        }
                        if (manyChunks) {
                            Text("DHT peers may limit bursts of writes. Strict-Poisson spaces the chunks over time.")
                            Text("Up to ${image.reservedWrites} writes including one refresh.")
                        }
                    }
                },
                confirmButton = {
                    Column(horizontalAlignment = Alignment.End) {
                        TextButton(enabled = image.withinLimit && !sendingImage, onClick = { sendImage(false) }) {
                            Text("Send")
                        }
                        if (manyChunks) {
                            TextButton(enabled = image.withinLimit && !sendingImage, onClick = { sendImage(true) }) {
                                Text("Send in Strict-Poisson mode")
                            }
                        }
                    }
                },
                dismissButton = {
                    TextButton(enabled = !sendingImage, onClick = { pendingImage = null }) { Text("Cancel") }
                }
            )
        }
        if (showLocationPinDialog) {
            LocationPinDialog(
                onDismiss = { showLocationPinDialog = false },
                onSend = { lat, lon, alt, acc, note ->
                    viewModel.sendLocationPin(lat, lon, alt, acc, note, targetContactId = contactId)
                    showLocationPinDialog = false
                }
            )
        }

        if (showMicroDocDialog) {
            MicroDocAndIntroducerDialog(
                allowIntroducer = !isGroup && contactId != ChatRepository.SELF_CONTACT_ID,
                onDismiss = { showMicroDocDialog = false },
                onSendMicroDoc = { title, body ->
                    viewModel.sendCompressedMicroDoc(title, body, targetContactId = contactId)
                    showMicroDocDialog = false
                },
                onSendIntroducer = { alias, qrBase64 ->
                    viewModel.sendContactIntroducer(alias, qrBase64, targetContactId = contactId)
                    showMicroDocDialog = false
                }
            )
        }

        if (showCreatePollDialog) {
            CreatePollDialog(
                groupId = contactId,
                onDismiss = { showCreatePollDialog = false },
                onCreate = { question, options, isMultiChoice, durationHours ->
                    viewModel.createGroupPoll(contactId, question, options, isMultiChoice, durationHours)
                    showCreatePollDialog = false
                }
            )
        }

        if (showRevokeContactDialog) {
            AlertDialog(
                onDismissRequest = { showRevokeContactDialog = false },
                title = { Text("Send Type 0x0F Key Revocation") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "This signs a Type 0x0F certificate with your Offline Master Key, blocks communication with this identifier fail-closed, and requires a fresh QR handshake.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        OutlinedTextField(
                            value = revokeNoteInput,
                            onValueChange = { revokeNoteInput = it },
                            label = { Text("Revocation reason (optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            viewModel.revokeCompromisedContact(
                                contactId = contactId,
                                note = revokeNoteInput.ifBlank { "Device compromised — QR re-handshake required" }
                            )
                            showRevokeContactDialog = false
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = CrimsonDanger)
                    ) {
                        Text("Broadcast Revocation", color = Color.White)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showRevokeContactDialog = false }) {
                        Text("Cancel")
                    }
                }
            )
        }

        val targetMember = revokeTargetMember
        if (targetMember != null) {
            AlertDialog(
                onDismissRequest = { revokeTargetMember = null },
                title = { Text("Reject Compromised Group Device") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "Broadcasting a signed Type 0x0F revocation removes member ${targetMember.memberId}, rotates group sender keys immediately, and blocks all future communication until a fresh QR handshake.",
                            style = MaterialTheme.typography.bodySmall,
                            color = appColors.textSecondary
                        )
                        OutlinedTextField(
                            value = revokeNoteInput,
                            onValueChange = { revokeNoteInput = it },
                            label = { Text("Revocation reason (optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            viewModel.revokeCompromisedGroupMember(
                                groupId = contactId,
                                memberId = targetMember.memberId,
                                associatedContactId = targetMember.contactId,
                                note = revokeNoteInput.ifBlank { "Group member device compromised" }
                            )
                            revokeTargetMember = null
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = CrimsonDanger)
                    ) {
                        Text("Revoke & Rotate Keys", color = Color.White)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { revokeTargetMember = null }) {
                        Text("Cancel")
                    }
                }
            )
        }

        if (showVectorSketchDialog) {
            VectorSketchComposerDialog(
                maxBinaryBytes = VectorSketchCodec.textFrameBinaryBudget(
                    hasReply = replyingToMessage != null,
                    hasTtl = ephemeralTtlSeconds > 0,
                    signed = signDirectSketch && !isGroup && contactId != ChatRepository.SELF_CONTACT_ID
                ),
                onDismiss = { showVectorSketchDialog = false },
                onSend = { sketch ->
                    viewModel.sendVectorSketch(sketch = sketch, targetContactId = contactId)
                    showVectorSketchDialog = false
                }
            )
        }

        val zoomedSketch = zoomVectorSketch
        if (zoomedSketch != null) {
            VectorSketchFullScreenDialog(
                sketch = zoomedSketch,
                onDismiss = { zoomVectorSketch = null }
            )
        }
    }
}

/**
 * Renders a single incoming or outgoing chat message bubble across all supported payload
 * formats (text, PNG8 image, voice note, vector sketch, location pin, micro-doc,
 * contact introducer, group poll, and reaction chips).
 *
 * @param message Message entity to display.
 * @param viewModel Optional [ChatViewModel] used for interactive poll cards and member lookups.
 * @param isGroup `true` when rendered inside a group chat conversation.
 * @param onImageClick Callback invoked with decoded PNG bytes when an image thumbnail is tapped.
 * @param onResend Callback invoked to retry sending a failed or pending outgoing message.
 * @param onReactionClick Callback invoked with the selected emoji string when reacting.
 * @param onPlayVoice Callback invoked to toggle playback of a voice note message.
 * @param isPlayingVoice `true` when this message's voice note is actively playing.
 * @param voiceProgress Normalized playback progress in `[0f, 1f]`.
 * @param repliedToMessage Optional quoted parent message referenced by this message.
 * @param onReply Callback invoked to start replying to [message].
 * @param onVectorSketchClick Callback invoked with decoded vector sketch data when tapped.
 */
@Composable
fun MessageBubble(
    message: MessageEntity,
    viewModel: ChatViewModel? = null,
    isGroup: Boolean = false,
    onImageClick: ((ByteArray) -> Unit)? = null,
    onResend: (() -> Unit)? = null,
    onReactionClick: ((String) -> Unit)? = null,
    onPlayVoice: ((MessageEntity) -> Unit)? = null,
    isPlayingVoice: Boolean = false,
    voiceProgress: Float = 0f,
    repliedToMessage: MessageEntity? = null,
    onReply: ((MessageEntity) -> Unit)? = null,
    onVectorSketchClick: ((VectorSketchCodec.VectorSketch) -> Unit)? = null
) {
    val context = LocalContext.current
    val appColors = LocalAppColors.current

    val isOut = message.isOutgoing
    val alignment = if (isOut) Alignment.End else Alignment.Start
    val bgColor = if (isOut) appColors.surfaceVariant else appColors.surface
    val borderColor = if (isOut) appColors.primary.copy(alpha = 0.4f) else appColors.secondary.copy(alpha = 0.4f)

    val timeStr = remember(message.timestamp) {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        sdf.format(Date(message.timestamp))
    }

    var showReactionPicker by remember { mutableStateOf(false) }
    val microDocData: CompressedMicroDocData? = remember(message.rawTextContent) {
        CompressedMicroDocData.parse(message.rawTextContent)
    }
    val introducerData: ContactIntroducerData? = remember(message.rawTextContent) {
        ContactIntroducerData.parse(message.rawTextContent)
    }
    val locationPin: LocationPinData? = remember(message.rawTextContent) {
        LocationPinData.parse(message.rawTextContent)
    }
    var swipeOffsetX by remember(message.id) { mutableFloatStateOf(0f) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onReply != null) {
                    Modifier
                        .pointerInput(message.id) {
                            detectHorizontalDragGestures(
                                onDragEnd = {
                                    if (kotlin.math.abs(swipeOffsetX) >= 60f) {
                                        onReply(message)
                                    }
                                    swipeOffsetX = 0f
                                },
                                onDragCancel = { swipeOffsetX = 0f },
                                onHorizontalDrag = { _, dragAmount ->
                                    swipeOffsetX = (swipeOffsetX + dragAmount).coerceIn(-100f, 100f)
                                }
                            )
                        }
                        .graphicsLayer { translationX = swipeOffsetX }
                } else {
                    Modifier
                }
            ),
        horizontalAlignment = alignment
    ) {
        Surface(
            color = bgColor,
            shape = RoundedCornerShape(
                topStart = 16.dp,
                topEnd = 16.dp,
                bottomStart = if (isOut) 16.dp else 4.dp,
                bottomEnd = if (isOut) 4.dp else 16.dp
            ),
            modifier = Modifier
                .widthIn(max = 320.dp)
                .border(1.dp, borderColor, RoundedCornerShape(16.dp))
                .clip(RoundedCornerShape(16.dp))
                .clickable { showReactionPicker = !showReactionPicker }
                .testTag("message_bubble_${message.id}")
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                // Sender name for group messages
                if (!isOut && !message.rawSenderName.isNullOrBlank()) {
                    Text(
                        text = message.rawSenderName ?: "",
                        style = MaterialTheme.typography.labelSmall,
                        color = CryptoPurple,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                }

                // Inline quoted reply preview (8-byte MAGIC_REPLY micro-reply header)
                val replySeq = message.rawReplyToSeqNum
                val replyEpoch = message.rawReplyToSeqEpoch
                if (replyEpoch != null && replySeq != null) {
                    val quotedTitle = when {
                        repliedToMessage == null -> "Message #$replySeq"
                        repliedToMessage.isOutgoing -> "You"
                        !repliedToMessage.rawSenderName.isNullOrBlank() -> repliedToMessage.rawSenderName!!
                        else -> "Message #$replySeq"
                    }
                    val quotedBody = when {
                        repliedToMessage == null -> "Original message unavailable"
                        repliedToMessage.rawVoiceBytes != null -> "Voice Note (${repliedToMessage.voiceDurationMs / 1000}s)"
                        repliedToMessage.rawImageBytes != null -> "Image"
                        VectorSketchCodec.isVectorSketchWireText(repliedToMessage.rawTextContent) -> "Vector Sketch"
                        !repliedToMessage.rawTextContent.isNullOrBlank() -> repliedToMessage.rawTextContent!!
                        else -> "Message #$replySeq"
                    }
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.55f),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 6.dp)
                            .testTag("reply_quote_${message.id}")
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .width(3.dp)
                                    .height(26.dp)
                                    .background(appColors.primary, RoundedCornerShape(2.dp))
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Column {
                                Text(
                                    text = quotedTitle,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.primary,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = quotedBody,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = appColors.textSecondary,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }

                // Ultra-Low-Bitrate Micro-Voice Note (TYPE_VOICE_NOTE = 0x09)
                message.rawVoiceBytes?.let { voiceBytes ->
                    Surface(
                        color = if (isOut) appColors.primary.copy(alpha = 0.12f) else appColors.secondary.copy(alpha = 0.12f),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, if (isOut) appColors.primary.copy(alpha = 0.35f) else appColors.secondary.copy(alpha = 0.35f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                            .testTag("voice_note_bubble_${message.id}")
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                FilledIconButton(
                                    onClick = { onPlayVoice?.invoke(message) },
                                    modifier = Modifier
                                        .size(40.dp)
                                        .testTag("voice_note_play_button_${message.id}"),
                                    colors = IconButtonDefaults.filledIconButtonColors(
                                        containerColor = if (isPlayingVoice) CrimsonDanger else if (isOut) appColors.primary else appColors.secondary,
                                        contentColor = Color.Black
                                    )
                                ) {
                                    Icon(
                                        imageVector = if (isPlayingVoice) Icons.Default.Pause else Icons.Default.PlayArrow,
                                        contentDescription = if (isPlayingVoice) "Pause" else "Play Voice Note",
                                        tint = if (isPlayingVoice) Color.White else Color.Black,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }

                                Spacer(modifier = Modifier.width(10.dp))

                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(24.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        val barCount = 20
                                        for (i in 0 until barCount) {
                                            val barFraction = i.toFloat() / barCount.toFloat()
                                            val isPast = isPlayingVoice && barFraction <= voiceProgress
                                            val seed = if (voiceBytes.isNotEmpty()) (voiceBytes[i % voiceBytes.size].toInt() and 0xFF) else 128
                                            val barHeight = (6 + (seed % 18)).dp

                                            Box(
                                                modifier = Modifier
                                                    .width(3.dp)
                                                    .height(barHeight)
                                                    .clip(RoundedCornerShape(1.5.dp))
                                                    .background(
                                                        if (isPast) CrimsonDanger
                                                        else if (isOut) appColors.primary.copy(alpha = 0.7f)
                                                        else appColors.secondary.copy(alpha = 0.7f)
                                                    )
                                            )
                                        }
                                    }

                                    Spacer(modifier = Modifier.height(4.dp))

                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        val durSec = (message.voiceDurationMs / 1000).coerceAtLeast(1)
                                        val timeDisplay = if (isPlayingVoice) {
                                            val currentSec = (durSec * voiceProgress).toInt()
                                            String.format(Locale.US, "%d:%02d / %d:%02d", currentSec / 60, currentSec % 60, durSec / 60, durSec % 60)
                                        } else {
                                            String.format(Locale.US, "%d:%02d", durSec / 60, durSec % 60)
                                        }

                                        Text(
                                            text = timeDisplay,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = appColors.textPrimary,
                                            fontWeight = FontWeight.Bold
                                        )

                                        val dhtFrames = ((voiceBytes.size + 839) / 840).coerceIn(1, 3)
                                        Text(
                                            text = "PTT • ${voiceBytes.size} B (${dhtFrames} Frame${if (dhtFrames > 1) "s" else ""})",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontSize = 9.sp,
                                            color = appColors.textSecondary
                                        )
                                    }
                                }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                }

                // Image payload if present
                message.rawImageBytes?.let { bytes ->
                    val bitmap = remember(bytes) {
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                    }
                    if (bitmap != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(180.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onImageClick?.invoke(bytes) }
                        ) {
                            Image(
                                bitmap = bitmap.asImageBitmap(),
                                contentDescription = "PNG Attachment",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier.fillMaxSize()
                            )
                            Surface(
                                shape = RoundedCornerShape(topStart = 8.dp),
                                color = Color.Black.copy(alpha = 0.65f),
                                modifier = Modifier.align(Alignment.BottomEnd)
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Fullscreen,
                                        contentDescription = "Enlarge image",
                                        tint = Color.White,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(3.dp))
                                    Text(
                                        text = "Preview",
                                        color = Color.White,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                    }
                }

                // Verified Key Revocation Banner, Safety Canary Alarm, Group Poll Card, Location Pin or Standard Text Content
                if (message.rawTextContent?.startsWith("[VERIFIED KEY REVOCATION]") == true) {
                    Surface(
                        color = CrimsonDanger.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, CrimsonDanger),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Warning,
                                    contentDescription = "Verified Key Revocation",
                                    tint = CrimsonDanger,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(
                                    text = "VERIFIED COMPROMISE WARNING",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = CrimsonDanger,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = message.rawTextContent ?: "",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary
                            )
                        }
                    }
                } else if (message.rawTextContent?.startsWith("[SAFETY CANARY ALERT]") == true) {
                    Surface(
                        color = CrimsonDanger.copy(alpha = 0.15f),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.5.dp, CrimsonDanger),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                            .testTag("safety_canary_alert_card_${message.id}")
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.Warning,
                                    contentDescription = "Safety Alert",
                                    tint = CrimsonDanger,
                                    modifier = Modifier.size(24.dp)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "EMERGENCY SAFETY CANARY",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = CrimsonDanger
                                )
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = message.rawTextContent ?: "",
                                style = MaterialTheme.typography.bodyMedium,
                                color = appColors.textPrimary,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                } else if (!message.pollId.isNullOrBlank() && viewModel != null) {
                    GroupPollCard(
                        pollId = message.pollId,
                        viewModel = viewModel,
                        isGroup = isGroup
                    )
                } else if (microDocData != null) {
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.7f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, CryptoPurple.copy(alpha = 0.55f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                            .testTag("micro_doc_card_${message.id}")
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.Description,
                                    contentDescription = null,
                                    tint = CryptoPurple,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = microDocData.title.ifBlank { "Compressed Micro-Doc (0x0C)" },
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = CryptoPurple
                                )
                            }
                            Spacer(modifier = Modifier.height(6.dp))
                            Surface(
                                color = appColors.surface,
                                shape = RoundedCornerShape(6.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = microDocData.markdownBody,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = appColors.textPrimary,
                                    modifier = Modifier.padding(8.dp)
                                )
                            }
                        }
                    }
                } else if (introducerData != null) {
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.7f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, ElectricGreen.copy(alpha = 0.6f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                            .testTag("contact_introducer_card_${message.id}")
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.PersonAdd,
                                    contentDescription = null,
                                    tint = ElectricGreen,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "Trusted Contact Introducer",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = ElectricGreen
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Contact: ${introducerData.introducedName}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = appColors.textPrimary
                            )
                            Text(
                                text = "PK Hash: ${introducerData.fingerprintPreview}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = appColors.textSecondary
                            )
                            if (!isOut && viewModel != null) {
                                Spacer(modifier = Modifier.height(8.dp))
                                Button(
                                    onClick = { viewModel.acceptContactIntroducer(introducerData) },
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = ElectricGreen,
                                        contentColor = Color.Black
                                    ),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("accept_introducer_button_${message.id}")
                                ) {
                                    Text("Establish PQ Session", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                } else if (locationPin != null) {
                    Surface(
                        color = appColors.surfaceVariant.copy(alpha = 0.6f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, ElectricGreen.copy(alpha = 0.5f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Default.Place,
                                    contentDescription = null,
                                    tint = ElectricGreen,
                                    modifier = Modifier.size(20.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "Location Pin / Status",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = ElectricGreen
                                )
                            }

                            if (locationPin.note.isNotBlank()) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = locationPin.note,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = appColors.textPrimary
                                )
                            }

                            Spacer(modifier = Modifier.height(4.dp))
                            val latFormatted = String.format(Locale.US, "%.5f°", locationPin.latitude)
                            val lonFormatted = String.format(Locale.US, "%.5f°", locationPin.longitude)
                            Text(
                                text = "Coordinates: $latFormatted, $lonFormatted",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = appColors.textSecondary
                            )

                            if (locationPin.altitude != 0.0 || locationPin.accuracy > 0f) {
                                val altStr = if (locationPin.altitude != 0.0) "${locationPin.altitude.toInt()} m" else "-"
                                val accStr = if (locationPin.accuracy > 0f) "±${locationPin.accuracy.toInt()} m" else "-"
                                Text(
                                    text = "Altitude: $altStr • Accuracy: $accStr",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = appColors.textSecondary,
                                    fontSize = 10.sp
                                )
                            }

                            Spacer(modifier = Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = {
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(locationPin.geoUri)).apply {
                                        flags = Intent.FLAG_ACTIVITY_NEW_TASK
                                    }
                                    try {
                                        context.startActivity(intent)
                                    } catch (e: Exception) {
                                        Toast.makeText(context, "No map application found (e.g. OsmAnd, Organic Maps)", Toast.LENGTH_SHORT).show()
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("open_map_button_${message.id}"),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = ElectricGreen),
                                border = BorderStroke(1.dp, ElectricGreen.copy(alpha = 0.6f)),
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Icon(Icons.Default.Map, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Open in offline map", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                } else {
                    val rawText = message.rawTextContent
                    val parsedSketch = remember(rawText) {
                        if (VectorSketchCodec.isVectorSketchWireText(rawText)) {
                            VectorSketchCodec.parseWireText(rawText)
                        } else null
                    }
                    if (parsedSketch != null) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onVectorSketchClick?.invoke(parsedSketch) }
                                .testTag("vector_sketch_card_${message.id}")
                        ) {
                            VectorSketchCanvasView(
                                sketch = parsedSketch,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Vector Sketch • ${parsedSketch.strokes.size} strokes • 1 DHT Record",
                                style = MaterialTheme.typography.labelSmall,
                                color = NeonCyan
                            )
                        }
                    } else {
                        rawText?.let { text ->
                            Text(
                                text = text,
                                style = MaterialTheme.typography.bodyLarge,
                                color = appColors.textPrimary
                            )
                        }
                    }
                }

                // Display Reaction if present
                if (!message.reaction.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = appColors.surface.copy(alpha = 0.9f),
                        border = BorderStroke(1.dp, appColors.primary.copy(alpha = 0.5f)),
                        modifier = Modifier.testTag("reaction_badge_${message.id}")
                    ) {
                        Text(
                            text = message.rawReaction ?: "",
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            fontSize = 15.sp
                        )
                    }
                }

                if (showReactionPicker) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = appColors.surface,
                        border = BorderStroke(1.dp, appColors.primary.copy(alpha = 0.6f)),
                        shadowElevation = 4.dp
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val emojis = listOf("❤️", "👍", "🔥", "😂", "😮", "📍")
                            for (emoji in emojis) {
                                Text(
                                    text = emoji,
                                    fontSize = 18.sp,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable {
                                            onReactionClick?.invoke(emoji)
                                            showReactionPicker = false
                                        }
                                        .padding(4.dp)
                                        .testTag("reaction_emoji_${message.id}_$emoji")
                                )
                            }
                            if (onReply != null) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.Reply,
                                    contentDescription = "Reply",
                                    tint = appColors.primary,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable {
                                            onReply(message)
                                            showReactionPicker = false
                                        }
                                        .padding(4.dp)
                                        .size(20.dp)
                                        .testTag("reply_action_${message.id}")
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(4.dp))

                // Footer with metadata
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "#${message.seqNum} • $timeStr",
                        style = MaterialTheme.typography.labelSmall,
                        color = appColors.textSecondary,
                        fontSize = 10.sp
                    )

                    val isExpired = message.status == "EXPIRED_OFFLINE" || message.status == "EXPIRED_DHT"
                    val isQueuedPoisson = message.status == "QUEUED_POISSON"
                    val isPartiallyPublished = message.status == "PARTIALLY_PUBLISHED"
                    val isSentDht = message.status == "SENT_DHT"
                    val isRead = message.status == "READ"
                    val statusText = when {
                        isExpired -> "Expired in DHT"
                        isQueuedPoisson -> "Queued in Poisson shaper"
                        isPartiallyPublished -> "Partially published"
                        isSentDht -> "Published to DHT"
                        isRead -> "Read"
                        else -> message.status
                    }
                    val statusColor = when {
                        isRead || message.status == "CONFIRMED_DHT" -> ElectricGreen
                        message.status in listOf("DELIVERED", "SENT_DHT", "PENDING_DELIVERY") -> appColors.primary
                        isQueuedPoisson -> NeonCyan
                        isPartiallyPublished -> AmberWarning
                        isExpired -> Color(0xFFFF5252)
                        else -> AmberWarning
                    }

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (!message.isOutgoing && message.sqiSignVerified) {
                            Icon(
                                imageVector = Icons.Default.VerifiedUser,
                                contentDescription = "Verified signature",
                                tint = appColors.primary,
                                modifier = Modifier.padding(end = 4.dp).size(16.dp)
                            )
                        }
                        val rawTtl = message.rawEphemeralTtlSeconds
                        if (rawTtl > 0L) {
                            val ttlLabel = when (rawTtl) {
                                60L -> "1m"
                                900L -> "15m"
                                3600L -> "1h"
                                86400L -> "24h"
                                else -> "${rawTtl}s"
                            }
                            Icon(
                                imageVector = Icons.Default.HourglassBottom,
                                contentDescription = "Disappearing message ($ttlLabel)",
                                tint = AmberWarning,
                                modifier = Modifier.size(11.dp)
                            )
                            Spacer(modifier = Modifier.width(2.dp))
                            Text(
                                text = ttlLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = AmberWarning,
                                fontSize = 9.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                        }
                        if (isRead) {
                            Icon(
                                imageVector = Icons.Default.DoneAll,
                                contentDescription = "Read",
                                tint = ElectricGreen,
                                modifier = Modifier
                                    .size(13.dp)
                                    .testTag("message_status_read_${message.id}")
                            )
                            Spacer(modifier = Modifier.width(3.dp))
                        }
                        Text(
                            text = statusText,
                            style = MaterialTheme.typography.labelSmall,
                            color = statusColor,
                            fontSize = 10.sp
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        IconButton(
                            onClick = { showReactionPicker = !showReactionPicker },
                            modifier = Modifier
                                .size(20.dp)
                                .testTag("react_button_${message.id}")
                        ) {
                            Icon(
                                imageVector = Icons.Default.AddReaction,
                                contentDescription = "Add reaction",
                                tint = appColors.textSecondary,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                        if (isExpired && message.isOutgoing) {
                            Spacer(modifier = Modifier.width(6.dp))
                            Surface(
                                shape = RoundedCornerShape(4.dp),
                                color = ElectricGreen.copy(alpha = 0.15f),
                                modifier = Modifier.clickable { onResend?.invoke() }
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Refresh,
                                        contentDescription = "Resend",
                                        tint = ElectricGreen,
                                        modifier = Modifier.size(10.dp)
                                    )
                                    Spacer(modifier = Modifier.width(2.dp))
                                    Text(
                                        text = "Resend",
                                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                        color = ElectricGreen,
                                        fontSize = 10.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Full-screen pinch-to-zoom and pan modal image viewer with a save-to-gallery action.
 *
 * @param imageBytes Decoded image bytes rendered in the viewer.
 * @param onDismiss Callback invoked when the viewer is closed.
 * @param onSave Callback invoked when the user taps the save-to-gallery button.
 */
@Composable
fun FullscreenImageViewer(
    imageBytes: ByteArray,
    onDismiss: () -> Unit,
    onSave: () -> Unit
) {
    val bitmap = remember(imageBytes) {
        BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size)
    }

    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        @OptIn(ExperimentalComposeUiApi::class)
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
                .semantics { testTagsAsResourceId = true }
        ) {
            if (bitmap != null) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .pointerInput(Unit) {
                            detectTransformGestures { _, pan, zoom, _ ->
                                scale = (scale * zoom).coerceIn(1f, 5f)
                                if (scale > 1f) {
                                    val maxOffsetX = (size.width * (scale - 1f)) / 2f
                                    val maxOffsetY = (size.height * (scale - 1f)) / 2f
                                    offset = Offset(
                                        x = (offset.x + pan.x).coerceIn(-maxOffsetX, maxOffsetX),
                                        y = (offset.y + pan.y).coerceIn(-maxOffsetY, maxOffsetY)
                                    )
                                } else {
                                    offset = Offset.Zero
                                }
                            }
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = "Full screen image",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .graphicsLayer {
                                scaleX = scale
                                scaleY = scale
                                translationX = offset.x
                                translationY = offset.y
                            }
                    )
                }
            } else {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Unable to load image",
                        color = Color.White,
                        style = MaterialTheme.typography.bodyLarge
                    )
                }
            }

            // Top control bar with Close (X) and Save button
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 12.dp)
                    .align(Alignment.TopCenter),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier
                        .size(44.dp)
                        .background(Color.Black.copy(alpha = 0.6f), RoundedCornerShape(22.dp))
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Close",
                        tint = Color.White
                    )
                }

                Button(
                    onClick = onSave,
                    shape = RoundedCornerShape(24.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = ElectricGreen,
                        contentColor = Color.Black
                    ),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.SaveAlt,
                        contentDescription = "Save to gallery",
                        tint = Color.Black,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Save to gallery",
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                }
            }
        }
    }
}

/**
 * Modal dialog for composing and sending an encrypted offline coordinate pin message.
 *
 * @param onDismiss Callback invoked when the dialog is cancelled.
 * @param onSend Callback invoked with `(latitude, longitude, altitude, accuracy, note)`.
 */
@Composable
fun LocationPinDialog(
    onDismiss: () -> Unit,
    onSend: (latitude: Double, longitude: Double, altitude: Double, accuracy: Float, note: String) -> Unit
) {
    val appColors = LocalAppColors.current
    var latText by remember { mutableStateOf("52.2297") }
    var lonText by remember { mutableStateOf("21.0122") }
    var altText by remember { mutableStateOf("110.0") }
    var accText by remember { mutableStateOf("5.0") }
    var noteText by remember { mutableStateOf("Status: Safe (Offline)") }

    @OptIn(ExperimentalComposeUiApi::class)
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.Place,
                    contentDescription = null,
                    tint = ElectricGreen
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Location Pin (900 B BEP 44)",
                    style = MaterialTheme.typography.titleMedium,
                    color = appColors.textPrimary
                )
            }
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Transmits geographic coordinates and security status in a single 900 B frame record without chunking.",
                    style = MaterialTheme.typography.bodySmall,
                    color = appColors.textSecondary
                )
                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = "Quick statuses:",
                    style = MaterialTheme.typography.labelSmall,
                    color = appColors.textSecondary,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    SuggestionChip(
                        onClick = { noteText = "Status: Safe (Offline)" },
                        label = { Text("🟢 Safe", fontSize = 11.sp) }
                    )
                    SuggestionChip(
                        onClick = { noteText = "Rendezvous Point Alpha" },
                        label = { Text("🚩 Assembly", fontSize = 11.sp) }
                    )
                    SuggestionChip(
                        onClick = { noteText = "Status: En route to destination" },
                        label = { Text("🚶 En route", fontSize = 11.sp) }
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                OutlinedTextField(
                    value = noteText,
                    onValueChange = { noteText = it },
                    label = { Text("Note / Status") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("location_pin_note_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = appColors.primary,
                        unfocusedBorderColor = appColors.border,
                        focusedTextColor = appColors.textPrimary,
                        unfocusedTextColor = appColors.textPrimary
                    )
                )

                Spacer(modifier = Modifier.height(8.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = latText,
                        onValueChange = { latText = it },
                        label = { Text("Latitude (Lat)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = appColors.primary,
                            unfocusedBorderColor = appColors.border,
                            focusedTextColor = appColors.textPrimary,
                            unfocusedTextColor = appColors.textPrimary
                        )
                    )
                    OutlinedTextField(
                        value = lonText,
                        onValueChange = { lonText = it },
                        label = { Text("Longitude (Lon)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = appColors.primary,
                            unfocusedBorderColor = appColors.border,
                            focusedTextColor = appColors.textPrimary,
                            unfocusedTextColor = appColors.textPrimary
                        )
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = altText,
                        onValueChange = { altText = it },
                        label = { Text("Altitude (m)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = appColors.primary,
                            unfocusedBorderColor = appColors.border,
                            focusedTextColor = appColors.textPrimary,
                            unfocusedTextColor = appColors.textPrimary
                        )
                    )
                    OutlinedTextField(
                        value = accText,
                        onValueChange = { accText = it },
                        label = { Text("Accuracy (m)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = appColors.primary,
                            unfocusedBorderColor = appColors.border,
                            focusedTextColor = appColors.textPrimary,
                            unfocusedTextColor = appColors.textPrimary
                        )
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val lat = latText.toDoubleOrNull() ?: 0.0
                    val lon = lonText.toDoubleOrNull() ?: 0.0
                    val alt = altText.toDoubleOrNull() ?: 0.0
                    val acc = accText.toFloatOrNull() ?: 0.0f
                    onSend(lat, lon, alt, acc, noteText.trim())
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = appColors.primary,
                    contentColor = Color.Black
                ),
                modifier = Modifier.testTag("send_location_pin_confirm_button")
            ) {
                Text("Send Location Pin", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = appColors.textSecondary)
            }
        },
        containerColor = appColors.surface
    )
}

/**
 * Interactive card displaying a cryptographic group poll, live vote tallies, and voting buttons.
 *
 * @param pollId Unique poll identifier tracked in Room.
 * @param viewModel [ChatViewModel] supplying poll flows and vote submission.
 * @param isGroup `true` when voting is permitted inside the group conversation.
 * @param modifier Layout modifier applied to the card container.
 */
@Composable
fun GroupPollCard(
    pollId: String,
    viewModel: ChatViewModel,
    isGroup: Boolean,
    modifier: Modifier = Modifier
) {
    val poll by viewModel.getPollFlow(pollId).collectAsState(initial = null)
    val votes by viewModel.getPollVotesFlow(pollId).collectAsState(initial = emptyList())
    val appColors = LocalAppColors.current

    if (poll == null) {
        Surface(
            color = appColors.surfaceVariant.copy(alpha = 0.5f),
            shape = RoundedCornerShape(12.dp),
            modifier = modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp)
        ) {
            Text(
                text = "Loading cryptographic poll...",
                style = MaterialTheme.typography.bodySmall,
                color = appColors.textSecondary,
                modifier = Modifier.padding(12.dp)
            )
        }
        return
    }

    val currentPoll = poll!!
    val groups by viewModel.groups.collectAsState()
    val isCreator = currentPoll.rawCreatorName == "Me" ||
        groups.firstOrNull { it.groupId == currentPoll.groupId }?.myMemberId == currentPoll.rawCreatorMemberId
    val options = currentPoll.optionsList
    val now = System.currentTimeMillis()
    val isExpired = currentPoll.isClosed || now > currentPoll.expirationTimestamp
    val totalVoters = votes.size

    var selectedBitmask by remember { mutableIntStateOf(0) }
    var hasVotedLocally by remember { mutableStateOf(false) }

    Surface(
        color = appColors.surfaceVariant,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, CryptoPurple.copy(alpha = 0.5f)),
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
            .testTag("group_poll_card_${pollId}")
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            // Header: Poll badge + expiration
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = CryptoPurple.copy(alpha = 0.2f),
                    border = BorderStroke(1.dp, CryptoPurple.copy(alpha = 0.5f))
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Poll,
                            contentDescription = null,
                            tint = CryptoPurple,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (currentPoll.isMultiChoice) "Multiple Choice" else "Single Choice",
                            style = MaterialTheme.typography.labelSmall,
                            color = CryptoPurple,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = if (isExpired) CrimsonDanger.copy(alpha = 0.2f) else ElectricGreen.copy(alpha = 0.2f)
                ) {
                    Text(
                        text = if (isExpired) "Closed" else "Active",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isExpired) CrimsonDanger else ElectricGreen,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            // Question
            Text(
                text = currentPoll.rawQuestion,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = appColors.textPrimary
            )

            Spacer(modifier = Modifier.height(12.dp))

            // Options with votes and progress bar
            options.forEachIndexed { index, optionText ->
                val mask = 1 shl index
                val optionVotes = votes.count { (it.rawSelectedBitmask and mask) != 0 }
                val percentage = if (totalVoters > 0) (optionVotes * 100) / totalVoters else 0
                val isSelected = (selectedBitmask and mask) != 0

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .testTag("poll_option_${pollId}_${index}")
                        .clickable(enabled = !isExpired) {
                            if (currentPoll.isMultiChoice) {
                                selectedBitmask = selectedBitmask xor mask
                            } else {
                                selectedBitmask = mask
                            }
                        }
                        .background(
                            if (isSelected) CryptoPurple.copy(alpha = 0.12f)
                            else appColors.surface.copy(alpha = 0.5f)
                        )
                        .border(
                            1.dp,
                            if (isSelected) CryptoPurple else appColors.primary.copy(alpha = 0.15f),
                            RoundedCornerShape(8.dp)
                        )
                        .padding(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        if (currentPoll.isMultiChoice) {
                            Checkbox(
                                checked = isSelected,
                                onCheckedChange = { checked ->
                                    if (!isExpired) {
                                        selectedBitmask = if (checked) {
                                            selectedBitmask or mask
                                        } else {
                                            selectedBitmask and mask.inv()
                                        }
                                    }
                                },
                                enabled = !isExpired,
                                colors = CheckboxDefaults.colors(checkedColor = CryptoPurple),
                                modifier = Modifier.size(24.dp)
                            )
                        } else {
                            RadioButton(
                                selected = isSelected,
                                onClick = {
                                    if (!isExpired) {
                                        selectedBitmask = mask
                                    }
                                },
                                enabled = !isExpired,
                                colors = RadioButtonDefaults.colors(selectedColor = CryptoPurple),
                                modifier = Modifier.size(24.dp)
                            )
                        }

                        Spacer(modifier = Modifier.width(8.dp))

                        Text(
                            text = optionText,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                            color = appColors.textPrimary,
                            modifier = Modifier.weight(1f)
                        )

                        Text(
                            text = "$optionVotes ($percentage%)",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = appColors.textSecondary
                        )
                    }

                    Spacer(modifier = Modifier.height(4.dp))

                    LinearProgressIndicator(
                        progress = { if (totalVoters > 0) optionVotes.toFloat() / totalVoters.toFloat() else 0f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = CryptoPurple,
                        trackColor = appColors.surfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Footer row: Vote button and total voters count
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Total votes: $totalVoters",
                    style = MaterialTheme.typography.labelSmall,
                    color = appColors.textSecondary
                )

                if (!isExpired) {
                    Button(
                        onClick = {
                            if (selectedBitmask > 0) {
                                viewModel.voteGroupPoll(currentPoll.groupId, currentPoll.pollId, selectedBitmask)
                                hasVotedLocally = true
                            }
                        },
                        enabled = selectedBitmask > 0,
                        colors = ButtonDefaults.buttonColors(containerColor = CryptoPurple),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.testTag("submit_vote_button_${pollId}")
                    ) {
                        Text(
                            text = if (hasVotedLocally) "Vote again" else "Submit Vote",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            if (!isExpired && isCreator) {
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedButton(
                    onClick = { viewModel.closeGroupPoll(currentPoll.groupId, currentPoll.pollId) },
                    border = BorderStroke(1.dp, CrimsonDanger.copy(alpha = 0.65f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = CrimsonDanger),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("close_poll_button_${pollId}")
                ) {
                    Text(
                        text = "Close Poll",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }
}

/**
 * Modal dialog for authoring and publishing a new cryptographic group poll.
 *
 * @param groupId Target group identifier for the new poll.
 * @param onDismiss Callback invoked when the dialog is cancelled.
 * @param onCreate Callback invoked with `(question, options, isMultiChoice, durationHours)`.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun CreatePollDialog(
    groupId: String,
    onDismiss: () -> Unit,
    onCreate: (question: String, options: List<String>, isMultiChoice: Boolean, durationHours: Int) -> Unit
) {
    val appColors = LocalAppColors.current
    var question by remember { mutableStateOf("") }
    var options by remember { mutableStateOf(listOf("", "")) }
    var isMultiChoice by remember { mutableStateOf(false) }
    var durationHours by remember { mutableIntStateOf(24) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.Poll,
                    contentDescription = null,
                    tint = CryptoPurple
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Create Group Poll",
                    style = MaterialTheme.typography.titleMedium,
                    color = appColors.textPrimary
                )
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
            ) {
                OutlinedTextField(
                    value = question,
                    onValueChange = { if (it.length <= 200) question = it },
                    label = { Text("Poll Question") },
                    placeholder = { Text("Ask something...") },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("poll_question_input"),
                    singleLine = false,
                    maxLines = 3
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = "Options (2 to 8):",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = appColors.textPrimary
                )

                Spacer(modifier = Modifier.height(4.dp))

                options.forEachIndexed { index, option ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 2.dp)
                    ) {
                        OutlinedTextField(
                            value = option,
                            onValueChange = { newText ->
                                if (newText.length <= 64) {
                                    val updated = options.toMutableList()
                                    updated[index] = newText
                                    options = updated
                                }
                            },
                            label = { Text("Option ${index + 1}") },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("poll_option_input_${index}"),
                            singleLine = true
                        )

                        if (options.size > 2) {
                            IconButton(
                                onClick = {
                                    val updated = options.toMutableList()
                                    updated.removeAt(index)
                                    options = updated
                                }
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Close,
                                    contentDescription = "Remove option",
                                    tint = CrimsonDanger
                                )
                            }
                        }
                    }
                }

                if (options.size < 8) {
                    TextButton(
                        onClick = { options = options + "" },
                        modifier = Modifier
                            .padding(top = 4.dp)
                            .testTag("poll_add_option_button")
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Add Option", color = CryptoPurple)
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Switch(
                        checked = isMultiChoice,
                        onCheckedChange = { isMultiChoice = it },
                        modifier = Modifier.testTag("poll_multichoice_switch")
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Allow Multiple Choices",
                        style = MaterialTheme.typography.bodyMedium,
                        color = appColors.textPrimary
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "Duration: $durationHours hours",
                    style = MaterialTheme.typography.labelSmall,
                    color = appColors.textSecondary
                )
            }
        },
        confirmButton = {
            val valid = question.isNotBlank() && options.count { it.isNotBlank() } >= 2
            Button(
                onClick = {
                    val cleanOptions = options.map { it.trim() }.filter { it.isNotBlank() }
                    onCreate(question.trim(), cleanOptions, isMultiChoice, durationHours)
                },
                enabled = valid,
                colors = ButtonDefaults.buttonColors(containerColor = CryptoPurple),
                modifier = Modifier.testTag("poll_create_confirm_button")
            ) {
                Text("Create Poll")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("poll_create_dismiss_button")
            ) {
                Text("Cancel")
            }
        }
    )
}

/**
 * Modal dialog for composing compressed Markdown micro-documents or introducing another
 * contact out-of-band via their Base64 QR payload.
 *
 * @param allowIntroducer Whether the contact introducer tab is enabled.
 * @param onDismiss Callback invoked when the dialog is cancelled.
 * @param onSendMicroDoc Callback invoked with `(title, markdownBody)`.
 * @param onSendIntroducer Callback invoked with `(introducedName, qrBase64)`.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun MicroDocAndIntroducerDialog(
    allowIntroducer: Boolean,
    onDismiss: () -> Unit,
    onSendMicroDoc: (title: String, markdownBody: String) -> Unit,
    onSendIntroducer: (introducedName: String, qrBase64: String) -> Unit
) {
    val appColors = LocalAppColors.current
    var selectedTab by remember { mutableIntStateOf(0) }
    var docTitle by remember { mutableStateOf("") }
    var docBody by remember { mutableStateOf("") }
    var introAlias by remember { mutableStateOf("") }
    var introQrBase64 by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.Description,
                    contentDescription = null,
                    tint = CryptoPurple
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Type 0x0C Single-Frame Payload",
                    style = MaterialTheme.typography.titleMedium,
                    color = appColors.textPrimary
                )
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
            ) {
                if (allowIntroducer) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = selectedTab == 0,
                            onClick = { selectedTab = 0 },
                            label = { Text("Markdown Note", fontSize = 12.sp) },
                            modifier = Modifier.weight(1f)
                        )
                        FilterChip(
                            selected = selectedTab == 1,
                            onClick = { selectedTab = 1 },
                            label = { Text("Introducer Card", fontSize = 12.sp) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (selectedTab == 0) {
                    Text(
                        text = "Deflate-compressed note/code snippet (max 8 KB raw) packed into one 900 B DHT record.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = docTitle,
                        onValueChange = { if (it.length <= 64) docTitle = it },
                        label = { Text("Title / Filename") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("micro_doc_title_input")
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = docBody,
                        onValueChange = { docBody = it },
                        label = { Text("Markdown / Code") },
                        minLines = 4,
                        maxLines = 8,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("micro_doc_body_input")
                    )
                } else {
                    Text(
                        text = "Packs a contact's 864 B Hybrid ML-KEM QR payload losslessly into a single 900 B frame for QR-less mutual introduction.",
                        style = MaterialTheme.typography.bodySmall,
                        color = appColors.textSecondary
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = introAlias,
                        onValueChange = { if (it.length <= 24) introAlias = it },
                        label = { Text("Friend Alias") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("introducer_alias_input")
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = introQrBase64,
                        onValueChange = { introQrBase64 = it },
                        label = { Text("Contact QR Payload (Base64, 864 B)") },
                        minLines = 3,
                        maxLines = 5,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("introducer_qr_input")
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (selectedTab == 0) {
                        onSendMicroDoc(docTitle.trim(), docBody)
                    } else {
                        onSendIntroducer(introAlias.trim(), introQrBase64.trim())
                    }
                },
                enabled = if (selectedTab == 0) docBody.isNotBlank() else introQrBase64.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = CryptoPurple),
                modifier = Modifier.testTag("micro_doc_send_confirm_button")
            ) {
                Text(if (selectedTab == 0) "Send Micro-Doc" else "Send Introducer")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = appColors.textSecondary)
            }
        },
        containerColor = appColors.surface
    )
}


