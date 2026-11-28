package org.pqchat.dht.media

import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.ui.util.QrCodeUtil
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import javax.crypto.AEADBadTagException

class PngSteganographyTest {

    @Test
    fun testPackAndUnpackStegoEnvelopeValid() {
        val payload = CryptoUtils.secureRandomBytes(864) // Handshake size
        val envelope = Png8Compressor.packStegoEnvelope(payload)

        // Envelope must have 4B magic + 2B length + 864B payload + 4B CRC32 = 874 bytes
        assertEquals(864 + Png8Compressor.STEG_HEADER_OVERHEAD, envelope.size)

        val unpacked = Png8Compressor.unpackStegoEnvelope(envelope)
        assertNotNull("Unpacked payload must not be null", unpacked)
        assertArrayEquals("Unpacked payload must match original", payload, unpacked)
    }

    @Test
    fun testUnpackStegoEnvelopeCorruptedCrcRejected() {
        val payload = CryptoUtils.secureRandomBytes(864)
        val envelope = Png8Compressor.packStegoEnvelope(payload)

        // Corrupt the CRC32 at the end
        envelope[envelope.size - 1] = (envelope[envelope.size - 1].toInt() xor 0xFF).toByte()

        val unpacked = Png8Compressor.unpackStegoEnvelope(envelope)
        assertNull("Corrupted CRC32 must cause unpack to return null", unpacked)
    }

    @Test
    fun testUnpackStegoEnvelopeBadMagicRejected() {
        val payload = CryptoUtils.secureRandomBytes(100)
        val envelope = Png8Compressor.packStegoEnvelope(payload)

        // Corrupt magic header
        envelope[0] = 'X'.code.toByte()

        val unpacked = Png8Compressor.unpackStegoEnvelope(envelope)
        assertNull("Invalid magic header must cause unpack to return null", unpacked)
    }

    @Test
    fun testUnpackStegoEnvelopeTruncatedRejected() {
        val payload = CryptoUtils.secureRandomBytes(100)
        val envelope = Png8Compressor.packStegoEnvelope(payload)

        val truncated = envelope.copyOf(envelope.size - 5)
        val unpacked = Png8Compressor.unpackStegoEnvelope(truncated)
        assertNull("Truncated envelope must return null", unpacked)
    }

    @Test
    fun testStegoCapacityValidation() {
        val payload = CryptoUtils.secureRandomBytes(864) // 864 bytes = 874 enveloped = 6,992 bits
        // A 20x20 image only has 400 pixels < 6,992 bits
        val smallPixels = IntArray(20 * 20) { 0xFF00FF00.toInt() }

        val ex = assertThrows(IllegalArgumentException::class.java) {
            Png8Compressor.encodePng8(20, 20, smallPixels, maxColors = 16, stegoPayload = payload)
        }
        assertTrue("Exception must mention insufficient capacity", ex.message!!.contains("capacity"))
    }

    @Test
    fun testPng8StegoEmbeddingAndExtractionRoundtrip() {
        val width = 200
        val height = 200 // 40,000 pixels > 6,992 bits
        val totalPixels = width * height
        val pixels = IntArray(totalPixels)

        // Create a realistic image pattern with varying color gradients
        for (y in 0 until height) {
            for (x in 0 until width) {
                val r = (x * 7 + y * 3) and 0xFF
                val g = (y * 5 + 40) and 0xFF
                val b = ((x + y) * 2 + 80) and 0xFF
                pixels[y * width + x] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
            }
        }

        val handshakePayload = CryptoUtils.secureRandomBytes(864)

        // Encode into PNG8 with stego payload
        val pngBytes = Png8Compressor.encodePng8(
            width = width,
            height = height,
            argbPixels = pixels,
            maxColors = 128,
            stegoPayload = handshakePayload
        )

        assertNotNull(pngBytes)
        assertTrue("PNG must start with standard PNG magic", pngBytes.size > 8)
        assertEquals(0x89.toByte(), pngBytes[0])
        assertEquals('P'.code.toByte(), pngBytes[1])
        assertEquals('N'.code.toByte(), pngBytes[2])
        assertEquals('G'.code.toByte(), pngBytes[3])

        // Extract stego payload directly from PNG8 bytes
        val extracted = Png8Compressor.extractStegoFromPng8(pngBytes)
        assertNotNull("Extracted payload must not be null", extracted)
        assertEquals(864, extracted!!.size)
        assertArrayEquals("Extracted handshake payload must exactly match original", handshakePayload, extracted)
    }

    @Test
    fun testNormalPngDoesNotReturnFalsePositiveStego() {
        val width = 100
        val height = 100
        val pixels = IntArray(width * height) { 0xFF336699.toInt() }

        // Encode normal PNG8 without stego payload
        val normalPng = Png8Compressor.encodePng8(width, height, pixels, maxColors = 32, stegoPayload = null)
        val extracted = Png8Compressor.extractStegoFromPng8(normalPng)

        assertNull("Normal non-steganographic image must return null", extracted)
    }

    @Test
    fun testArgbPixelLsbStegoEmbeddingAndExtraction() {
        val width = 150
        val height = 150
        val pixels = IntArray(width * height) { (0xFF shl 24) or (it and 0x00FFFFFF) }
        val secret = CryptoUtils.secureRandomBytes(864)

        val stegoPixels = Png8Compressor.embedInArgbPixels(width, height, pixels, secret)
        assertNotNull(stegoPixels)

        val recovered = Png8Compressor.extractFromArgbPixels(width, height, stegoPixels)
        assertNotNull(recovered)
        assertArrayEquals("Recovered payload from ARGB pixels must match original", secret, recovered)
    }

    @Test
    fun testHarmlessCarrierStegoRoundtripViaQrCodeUtil() {
        val handshakeBytes = CryptoUtils.secureRandomBytes(QrCodeUtil.STEG_HANDSHAKE_PAYLOAD_SIZE)

        // Generate harmless steganographic PNG
        val stegoPng = QrCodeUtil.generateHarmlessStegoPng(handshakeBytes, width = 300, height = 300)
        assertNotNull(stegoPng)

        // Extract using QrCodeUtil.extractHandshakeStego
        val extracted = QrCodeUtil.extractHandshakeStego(stegoPng)
        assertNotNull("Extracted handshake from harmless stego PNG must not be null", extracted)
        assertEquals(864, extracted!!.size)
        assertArrayEquals(handshakeBytes, extracted)
    }

    private fun sampleBackupContact(index: Int): StegoIdentityBackup.ContactBackupRecord {
        return StegoIdentityBackup.ContactBackupRecord(
            id = "peer_$index",
            name = "Contact #$index",
            chainKeyOut = ByteArray(32) { ((it + index * 7) and 0xFF).toByte() },
            chainKeyIn = ByteArray(32) { ((it * 3 + index * 11) and 0xFF).toByte() },
            counterOut = 10 + index,
            counterIn = 20 + index,
            rekeyEpoch = (index % 4).toLong(),
            receivedBitmapBase = 100 + index,
            receivedBitmap = ByteArray(128) { b -> ((b + index) and 0xFF).toByte() },
            lastActive = 1_700_000_000_000L + index,
            isInitiator = (index % 2) == 0,
            sas = "SAS-$index-OK",
            fingerprint = "fp-$index-abcd",
            isVerified = (index % 3) == 0
        )
    }

    private fun sampleLocalConfig(): StegoIdentityBackup.LocalConfigSnapshot {
        return StegoIdentityBackup.LocalConfigSnapshot(
            themeModeName = "DARK",
            transportModeName = "AUTO_FALLBACK",
            isTorEnabled = true,
            isStrictPoissonShapingEnabled = true,
            isReadReceiptsEnabled = false,
            intervalForegroundChatMs = 10_000L,
            intervalAppActiveMs = 60_000L,
            intervalBackgroundIdleMs = 300_000L,
            intervalDozeSleepMs = 900_000L
        )
    }

    @Test
    fun testStegoBackupRoundTripFractalLandscapeWithContactsSeedAndConfig() {
        val masterSeed = CryptoUtils.secureRandomBytes(32)
        val contacts = listOf(sampleBackupContact(1), sampleBackupContact(2))
        val config = sampleLocalConfig()
        val payload = StegoIdentityBackup.BackupPayload(
            exportedAtEpochMs = 1_750_000_123_456L,
            masterIdentitySeed = masterSeed,
            contacts = contacts,
            localConfig = config
        )

        val passphrase = "correct-horse-battery-staple"
        val png = StegoIdentityBackup.exportBackupToPng8(
            payload = payload,
            passphrase = passphrase,
            coverStyle = StegoIdentityBackup.CoverArtStyle.FRACTAL_LANDSCAPE,
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )

        // Verify valid PNG-8 header (signature + IHDR bit depth=8, color type=3 indexed)
        assertTrue(png.size > 64)
        for (i in 0 until 8) {
            assertEquals(Png8Compressor.PNG_MAGIC[i], png[i])
        }
        assertEquals(8.toByte(), png[24])
        assertEquals(3.toByte(), png[25])

        // Handshake extractor ("PQST") must ignore backup PNG ("PQBK") cleanly
        assertNull("Handshake stego extractor must not accept PQBK backup container", Png8Compressor.extractStegoFromPng8(png))

        val inspection = StegoIdentityBackup.validateStegoBackupPng(png)
        assertTrue("Valid PQBK backup PNG must pass structural inspection", inspection.isValidContainer)
        assertEquals(StegoIdentityBackup.FORMAT_VERSION.toInt(), inspection.formatVersion)
        assertEquals(StegoIdentityBackup.MIN_KDF_ITERATIONS, inspection.kdfIterations)

        val restored = StegoIdentityBackup.importBackupFromPng8(png, passphrase)
        try {
            assertEquals(payload, restored)
        } finally {
            restored.zero()
            payload.zero()
        }
    }

    @Test
    fun testStegoBackupRoundTripGeometricMosaicConfigOnly() {
        val payload = StegoIdentityBackup.BackupPayload(
            exportedAtEpochMs = 1_750_000_999_000L,
            masterIdentitySeed = null,
            contacts = emptyList(),
            localConfig = sampleLocalConfig()
        )
        val passphrase = "geometric-mosaic-passphrase"
        val png = StegoIdentityBackup.exportBackupToPng8(
            payload = payload,
            passphrase = passphrase,
            coverStyle = StegoIdentityBackup.CoverArtStyle.GEOMETRIC_MOSAIC,
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )

        val inspection = StegoIdentityBackup.validateStegoBackupPng(png)
        assertTrue(inspection.isValidContainer)

        val restored = StegoIdentityBackup.importBackupFromPng8(png, passphrase)
        assertEquals(payload, restored)
    }

    @Test(expected = AEADBadTagException::class)
    fun testStegoBackupWrongPassphraseRejected() {
        val payload = StegoIdentityBackup.BackupPayload(
            masterIdentitySeed = CryptoUtils.secureRandomBytes(32),
            contacts = listOf(sampleBackupContact(1))
        )
        val png = StegoIdentityBackup.exportBackupToPng8(
            payload = payload,
            passphrase = "original-passphrase",
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )
        try {
            StegoIdentityBackup.importBackupFromPng8(png, "wrong-passphrase")
        } finally {
            payload.zero()
        }
    }

    @Test
    fun testStegoBackupTamperedPngAndAadHeaderRejected() {
        val payload = StegoIdentityBackup.BackupPayload(
            masterIdentitySeed = CryptoUtils.secureRandomBytes(32),
            contacts = listOf(sampleBackupContact(1))
        )
        val passphrase = "aad-tamper-check-passphrase"
        val png = StegoIdentityBackup.exportBackupToPng8(
            payload = payload,
            passphrase = passphrase,
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )
        payload.zero()

        // 1. Corrupt compressed IDAT scanlines near the start of the image payload
        val tamperedPng = png.copyOf()
        val corruptIdx = minOf(480, tamperedPng.size - 20)
        tamperedPng[corruptIdx] = (tamperedPng[corruptIdx].toInt() xor 0x3C).toByte()
        assertFalse(StegoIdentityBackup.validateStegoBackupPng(tamperedPng).isValidContainer)
        var corruptFailed = false
        try {
            StegoIdentityBackup.importBackupFromPng8(tamperedPng, passphrase)
        } catch (_: IllegalArgumentException) {
            corruptFailed = true
        }
        assertTrue("Tampered PNG-8 must fail extraction", corruptFailed)

        // 2. Re-pack a valid stego container with altered KDF iteration count in header (AAD mismatch)
        val extractedContainer = Png8Compressor.extractStegoFromPng8(png, StegoIdentityBackup.BACKUP_STEGO_MAGIC)
        assertNotNull(extractedContainer)
        val tamperedContainer = extractedContainer!!.copyOf()
        // Flip a bit in the stored KDF iteration header field (bytes 6..9) while re-encoding valid PNG-8 CRC
        tamperedContainer[9] = (tamperedContainer[9].toInt() xor 0x01).toByte()
        val width = 256
        val height = 256
        val pixels = StegoIdentityBackup.generateCoverArtPixels(
            width,
            height,
            StegoIdentityBackup.CoverArtStyle.FRACTAL_LANDSCAPE,
            42L
        )
        val reWrappedPng = Png8Compressor.encodePng8(
            width = width,
            height = height,
            argbPixels = pixels,
            maxColors = 128,
            stegoPayload = tamperedContainer,
            stegoMagic = StegoIdentityBackup.BACKUP_STEGO_MAGIC
        )

        var aadRejected = false
        try {
            StegoIdentityBackup.importBackupFromPng8(reWrappedPng, passphrase)
        } catch (_: AEADBadTagException) {
            aadRejected = true
        }
        assertTrue("Altered AAD header field must trigger AEADBadTagException", aadRejected)
    }

    @Test
    fun testStegoBackupZipBombRejected() {
        // 1. Direct bounded Deflate protection against > 64 KB decompression bomb
        val hugeZeros = ByteArray(StegoIdentityBackup.MAX_DECOMPRESSED_BYTES + 4096)
        val zipBombDeflated = StegoIdentityBackup.compressDeflate(hugeZeros)
        assertTrue("Compressed 68 KB of zeros should be tiny (< 1 KB)", zipBombDeflated.size < 1024)

        var directRejected = false
        try {
            StegoIdentityBackup.decompressDeflateBounded(zipBombDeflated)
        } catch (_: IllegalArgumentException) {
            directRejected = true
        }
        assertTrue("Direct Zip-Bomb Deflate stream must be rejected", directRejected)

        // 2. Authentic encrypted Zip-Bomb embedded inside a valid PQBK PNG-8 image
        val passphrase = "zip-bomb-integration-passphrase"
        val encryptedBomb = StegoIdentityBackup.encryptContainer(
            compressedPlaintext = zipBombDeflated,
            passphrase = passphrase,
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )
        val pixels = StegoIdentityBackup.generateCoverArtPixels(
            256,
            256,
            StegoIdentityBackup.CoverArtStyle.GEOMETRIC_MOSAIC,
            99L
        )
        val bombPng = Png8Compressor.encodePng8(
            width = 256,
            height = 256,
            argbPixels = pixels,
            maxColors = 128,
            stegoPayload = encryptedBomb,
            stegoMagic = StegoIdentityBackup.BACKUP_STEGO_MAGIC
        )

        var pngBombRejected = false
        try {
            StegoIdentityBackup.importBackupFromPng8(bombPng, passphrase)
        } catch (_: IllegalArgumentException) {
            pngBombRejected = true
        }
        assertTrue("Encrypted Zip-Bomb inside valid PQBK PNG-8 must be rejected", pngBombRejected)
    }

    @Test
    fun testStegoBackupScalesToTwentyFiveContactsAndDefaultKdfIterations() {
        assertEquals(210_000, StegoIdentityBackup.DEFAULT_KDF_ITERATIONS)

        val contacts = (1..25).map { sampleBackupContact(it) }
        val payload = StegoIdentityBackup.BackupPayload(
            exportedAtEpochMs = 1_750_000_555_000L,
            masterIdentitySeed = CryptoUtils.secureRandomBytes(32),
            contacts = contacts,
            localConfig = sampleLocalConfig()
        )

        // Short passphrase (< 6 chars) must be rejected
        var shortRejected = false
        try {
            StegoIdentityBackup.exportBackupToPng8(payload, "12345")
        } catch (_: IllegalArgumentException) {
            shortRejected = true
        }
        assertTrue(shortRejected)

        val passphrase = "twenty-five-contacts-backup"
        val png = StegoIdentityBackup.exportBackupToPng8(
            payload = payload,
            passphrase = passphrase,
            coverStyle = StegoIdentityBackup.CoverArtStyle.FRACTAL_LANDSCAPE,
            kdfIterations = StegoIdentityBackup.MIN_KDF_ITERATIONS
        )
        val buf = ByteBuffer.wrap(png, 16, 8)
        val width = buf.int
        val height = buf.int
        assertTrue("Scaled cover image must be at least 256x256", width >= 256 && height >= 256)

        val restored = StegoIdentityBackup.importBackupFromPng8(png, passphrase)
        try {
            assertEquals(25, restored.contacts.size)
            assertEquals(payload, restored)
        } finally {
            restored.zero()
            payload.zero()
        }
    }
}
