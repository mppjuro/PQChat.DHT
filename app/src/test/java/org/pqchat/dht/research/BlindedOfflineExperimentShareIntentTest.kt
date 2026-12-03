package org.pqchat.dht.research

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.content.pm.PackageManager
import androidx.core.content.FileProvider
import kotlinx.coroutines.runBlocking
import net.lingala.zip4j.ZipFile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.settings.AppSettingsManager
import org.pqchat.dht.network.transport.AutoNatStatus
import org.pqchat.dht.network.transport.TransportBackend
import org.pqchat.dht.network.transport.TransportMode
import org.pqchat.dht.network.transport.TransportOperationSample
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class BlindedOfflineExperimentShareIntentTest {

    private lateinit var context: Context
    private lateinit var tempDir: File

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        tempDir = File(context.filesDir, "robolectric_research_${System.nanoTime()}").apply { mkdirs() }
    }

    @Test
    fun `createEncryptedExperimentShareIntent builds FileProvider ACTION_SEND intent completely offline`(): Unit = runBlocking {
        val settingsManager = AppSettingsManager()
        settingsManager.setOfflineExperimentEnabled(true)

        val noGoogleSync = OptionalResearchSyncFactory.create(context = null, enableFirebaseReceiver = false)
        assertFalse(noGoogleSync.isConfigured())

        val manager = ResearchTelemetryManager(
            context = context,
            settingsManager = settingsManager,
            firebaseSync = noGoogleSync,
            baseDir = tempDir
        )
        val password = "RobolectricSharesheetPass#1".toCharArray()
        try {
            val target = CryptoUtils.secureRandomBytes(20)
            manager.recordPacketEvent(PacketRole.FIRST_SEND, target, rttMs = 51L)
            manager.recordTransportOperation(
                TransportOperationSample(
                    operation = "GET",
                    configuredMode = TransportMode.AUTO_FALLBACK,
                    backend = TransportBackend.LIBP2P_KADEMLIA,
                    targetPrefix = CryptoUtils.toHex(target).take(8),
                    rttMs = 88L,
                    success = true,
                    autoNatStatus = AutoNatStatus.PUBLIC
                )
            )

            val authority = "${context.packageName}.fileprovider"
            @Suppress("DEPRECATION")
            val providerInfo = context.packageManager.resolveContentProvider(authority, PackageManager.GET_META_DATA)
            assertNotNull("FileProvider must be registered in AndroidManifest", providerInfo)
            assertTrue("FileProvider must grant URI permissions", providerInfo!!.grantUriPermissions)

            val (intent, bundle) = if (File.separatorChar == '/') {
                manager.createEncryptedExperimentShareIntent(
                    context = context,
                    password = password,
                    testerTag = "robo_tester_1"
                )
            } else {
                // androidx.core.content.FileProvider$SimplePathStrategy appends '/' to canonical paths,
                // which cannot prefix-match Windows backslash paths during Robolectric host tests.
                manager.createEncryptedExperimentShareIntent(
                    context = context,
                    password = password,
                    testerTag = "robo_tester_1",
                    fileUriProvider = { ctx, file ->
                        Uri.parse("content://${ctx.packageName}.fileprovider/cache/research_exports/${file.name}")
                    }
                )
            }

            assertEquals(Intent.ACTION_SEND, intent.action)
            assertEquals("application/zip", intent.type)
            assertTrue((intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0)
            assertEquals(ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME, bundle.archiveFile.name)
            assertTrue(bundle.archiveFile.exists())

            @Suppress("DEPRECATION")
            val streamUri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            assertNotNull("Intent must carry EXTRA_STREAM URI", streamUri)
            assertEquals("content", streamUri!!.scheme)
            assertEquals("${context.packageName}.fileprovider", streamUri.authority)
            assertTrue(streamUri.toString().contains(ResearchTelemetryManager.BLINDED_EXPERIMENT_ZIP_FILENAME))
            assertNotNull("Intent clipData must be attached for Sharesheet URI grant", intent.clipData)

            ZipFile(bundle.archiveFile, password).use { zip ->
                val names = zip.fileHeaders.map { it.fileName }.toSet()
                for (csv in ResearchTelemetryManager.CORE_RESEARCH_CSV_FILENAMES) {
                    assertTrue("Missing $csv in Sharesheet ZIP", names.contains(csv))
                }
                assertTrue(names.contains(ResearchTelemetryManager.DHT_RETENTION_STATS_FILENAME))
                assertTrue(names.contains(ResearchTelemetryManager.LIBP2P_CORRELATION_LOGS_FILENAME))
                assertTrue(names.contains(ResearchTelemetryManager.SESSION_MANIFEST_FILENAME))
            }
        } finally {
            password.fill('\u0000')
            manager.stop()
        }
    }
}
