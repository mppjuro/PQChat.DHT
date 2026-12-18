package org.pqchat.dht.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Surface
import androidx.core.content.ContextCompat
import org.pqchat.dht.data.repository.ChatRepository
import org.pqchat.dht.ui.screens.*
import org.pqchat.dht.ui.theme.PQChatTheme
import androidx.fragment.app.FragmentActivity
import org.pqchat.dht.TestRuntimeHooks
import org.pqchat.dht.ui.util.BiometricAuthHelper
import org.pqchat.dht.ui.util.NotificationHelper
import org.pqchat.dht.ui.viewmodel.ChatViewModel

/**
 * Primary [FragmentActivity] hosting the Jetpack Compose UI, lock screen gate,
 * biometric prompt integration, and top-level screen navigation.
 */
class MainActivity : FragmentActivity() {

    /** Shared [ChatViewModel] scoped to this activity lifecycle. */
    val viewModel: ChatViewModel by viewModels()
    private var lockAppCallback: (() -> Unit)? = null

    /** Locks the active UI session immediately if lock protection is currently configured. */
    fun lockApp() {
        lockAppCallback?.invoke()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (TestRuntimeHooks.applyLaunchOptions(this, intent)) {
            setIntent(intent)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // Initialize Notification Channels
        NotificationHelper.createNotificationChannel(this)

        TestRuntimeHooks.applyLaunchOptions(this, intent)

        setContent {
            val themeMode by viewModel.themeMode.collectAsState()
            val isBiometricEnabled by viewModel.isBiometricLockEnabled.collectAsState()
            val isPinConfigured by viewModel.isAppLockPinSet.collectAsState()
            val isDuressConfigured by viewModel.isDuressPinSet.collectAsState()
            val isDuressActive by viewModel.isDuressActive.collectAsState()

            val requiresLock = (isBiometricEnabled || isPinConfigured || isDuressConfigured) && !isDuressActive
            var isUnlocked by rememberSaveable { mutableStateOf(!requiresLock) }

            LaunchedEffect(requiresLock) {
                if (!requiresLock) {
                    isUnlocked = true
                }
            }

            lockAppCallback = {
                if (requiresLock) {
                    isUnlocked = false
                }
            }

            PQChatTheme(themeMode = themeMode) {
                @OptIn(ExperimentalComposeUiApi::class)
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        .semantics {
                            testTagsAsResourceId = true
                        }
                ) {
                    Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                        if (isDuressActive) {
                            DecoyNotesScreen()
                        } else if (!isUnlocked && requiresLock) {
                            BiometricLockScreen(
                                onUnlockRequested = {
                                    BiometricAuthHelper.authenticate(
                                        activity = this@MainActivity,
                                        onSuccess = { isUnlocked = true }
                                    )
                                },
                                onPinSubmitted = { pin ->
                                    viewModel.verifyPin(pin)
                                },
                                onUnlockSuccess = {
                                    isUnlocked = true
                                },
                                onDuressTriggered = {
                                    viewModel.triggerDuressMode()
                                },
                                isPinConfigured = isPinConfigured || isDuressConfigured,
                                isBiometricAvailable = isBiometricEnabled
                            )
                        } else {
                            MainAppNavigation(
                                viewModel = viewModel,
                                requiresLock = requiresLock,
                                onLockRequested = { isUnlocked = false }
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * Top-level Compose navigation router managing runtime permissions, back-stack
 * handling, and transitions between contact list, chat, handshake, diagnostics,
 * settings, and research export screens.
 *
 * @param viewModel Shared [ChatViewModel] backing all screens.
 * @param requiresLock Whether returning from sensitive settings re-locks the app.
 * @param onLockRequested Callback invoked to lock the current unlocked session.
 */
@Composable
fun MainAppNavigation(
    viewModel: ChatViewModel,
    requiresLock: Boolean = false,
    onLockRequested: () -> Unit = {}
) {
    val context = LocalContext.current
    var currentScreen by rememberSaveable(stateSaver = Screen.StateSaver) {
        mutableStateOf<Screen>(Screen.ContactList)
    }

    val selectedContactId by viewModel.selectedContactId.collectAsState()

    // Automatic permission request on app startup for Camera & Post-Notifications
    val permissionsToRequest = remember {
        val list = mutableListOf(Manifest.permission.CAMERA)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            list.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        list.toTypedArray()
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        // Permissions handled
    }

    LaunchedEffect(Unit) {
        val missingPermissions = permissionsToRequest.filter { perm ->
            ContextCompat.checkSelfPermission(context, perm) != PackageManager.PERMISSION_GRANTED
        }
        if (missingPermissions.isNotEmpty()) {
            permissionLauncher.launch(missingPermissions.toTypedArray())
        }
    }

    // Auto-navigate to chat screen when a session is selected outside HandshakeScreen
    LaunchedEffect(selectedContactId) {
        val id = selectedContactId
        if (id != null && currentScreen !is Screen.Chat && currentScreen !is Screen.Handshake) {
            currentScreen = Screen.Chat(id)
        }
    }

    androidx.activity.compose.BackHandler(enabled = currentScreen !is Screen.ContactList) {
        when (currentScreen) {
            is Screen.Chat -> {
                viewModel.unselectContact()
                currentScreen = Screen.ContactList
            }

            is Screen.Settings -> {
                if (requiresLock) {
                    onLockRequested()
                }
                currentScreen = Screen.ContactList
            }

            is Screen.ExportResearchData -> {
                currentScreen = Screen.Settings
            }

            is Screen.Handshake -> {
                viewModel.resetHandshakeState()
                currentScreen = Screen.ContactList
            }

            is Screen.Diagnostics -> {
                currentScreen = Screen.ContactList
            }

            Screen.ContactList -> {}
        }
    }

    when (val screen = currentScreen) {
        is Screen.ContactList -> {
            ContactListScreen(
                viewModel = viewModel,
                onContactClick = { contactId ->
                    viewModel.selectContact(contactId)
                    currentScreen = Screen.Chat(contactId)
                },
                onNewChatClick = {
                    currentScreen = Screen.Handshake(isBob = false)
                },
                onJoinChatClick = {
                    currentScreen = Screen.Handshake(isBob = true)
                },
                onDiagnosticsClick = {
                    currentScreen = Screen.Diagnostics
                },
                onSettingsClick = {
                    currentScreen = Screen.Settings
                }
            )
        }

        is Screen.Settings -> {
            SettingsScreen(
                viewModel = viewModel,
                onBack = {
                    if (requiresLock) {
                        onLockRequested()
                    }
                    currentScreen = Screen.ContactList
                },
                onOpenSelfNotes = {
                    viewModel.openSelfNotes()
                    currentScreen = Screen.Chat(ChatRepository.SELF_CONTACT_ID)
                },
                onOpenExportResearchData = {
                    currentScreen = Screen.ExportResearchData
                }
            )
        }

        is Screen.ExportResearchData -> {
            ExportResearchDataScreen(
                viewModel = viewModel,
                onBack = { currentScreen = Screen.Settings }
            )
        }

        is Screen.Handshake -> {
            HandshakeScreen(
                viewModel = viewModel,
                initialTabIsBob = screen.isBob,
                onBack = {
                    viewModel.resetHandshakeState()
                    currentScreen = Screen.ContactList
                },
                onSuccess = { contactId ->
                    viewModel.selectContact(contactId)
                    currentScreen = Screen.Chat(contactId)
                }
            )
        }

        is Screen.Chat -> {
            ChatScreen(
                viewModel = viewModel,
                contactId = screen.contactId,
                onBack = {
                    viewModel.unselectContact()
                    currentScreen = Screen.ContactList
                },
                onForceQrRehandshake = {
                    viewModel.unselectContact()
                    currentScreen = Screen.Handshake(isBob = false)
                }
            )
        }

        is Screen.Diagnostics -> {
            DiagnosticsScreen(
                viewModel = viewModel,
                onBack = { currentScreen = Screen.ContactList }
            )
        }
    }
}

/**
 * Sealed navigation destination hierarchy persisted across configuration changes.
 */
sealed class Screen {
    /** Main conversation list showing active contacts and groups. */
    object ContactList : Screen()

    /** Application security, network, polling, and backup settings screen. */
    object Settings : Screen()

    /** Research telemetry and encrypted experiment archive export screen. */
    object ExportResearchData : Screen()

    /**
     * Out-of-band ML-KEM-512 + X25519 QR/steganographic handshake screen.
     *
     * @property isBob `true` to open directly on the responder/scanner tab.
     */
    data class Handshake(val isBob: Boolean) : Screen()

    /**
     * Active 1-on-1 or group conversation screen.
     *
     * @property contactId Contact or group identifier to display.
     */
    data class Chat(val contactId: String) : Screen()

    /** Live DHT, Tor, polling, and traffic diagnostics screen. */
    object Diagnostics : Screen()

    /** State-saving companion for [Screen]. */
    companion object {
        /** Compose [Saver] serializing [Screen] instances across process recreation. */
        val StateSaver: Saver<Screen, List<String>> = Saver(
            save = { screen ->
                when (screen) {
                    is ContactList -> listOf("ContactList")
                    is Settings -> listOf("Settings")
                    is ExportResearchData -> listOf("ExportResearchData")
                    is Handshake -> listOf("Handshake", screen.isBob.toString())
                    is Chat -> listOf("Chat", screen.contactId)
                    is Diagnostics -> listOf("Diagnostics")
                }
            },
            restore = { saved ->
                when (saved.firstOrNull()) {
                    "Settings" -> Settings
                    "ExportResearchData" -> ExportResearchData
                    "Handshake" -> Handshake(isBob = saved.getOrNull(1)?.toBooleanStrictOrNull() ?: false)
                    "Chat" -> saved.getOrNull(1)?.let { Chat(it) } ?: ContactList
                    "Diagnostics" -> Diagnostics
                    else -> ContactList
                }
            }
        )
    }
}
