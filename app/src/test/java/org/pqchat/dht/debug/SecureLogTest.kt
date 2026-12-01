package org.pqchat.dht.debug

import android.util.Log
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.crypto.CryptoUtils
import org.pqchat.dht.data.db.EncryptedBlob
import org.pqchat.dht.protocol.RatchetChain
import org.pqchat.dht.ui.util.NotificationHelper
import java.io.ByteArrayOutputStream
import java.io.PrintStream

class SecureLogTest {

    @After
    fun tearDown() {
        SecureLog.resetToDefaultTree()
    }

    @Test
    fun testOpsecTreeRedactsAndSha256HashesPlaintextKeysAndBuffers() {
        val captured = mutableListOf<Triple<Int, String, String>>()
        SecureLog.uprootAll()
        SecureLog.plant(
            SecureLog.OpsecSha256RedactingTree { priority, tag, msg, _ ->
                captured.add(Triple(priority, tag, msg))
            }
        )

        val secretBuffer = ByteArray(32) { (it + 1).toByte() }
        val secretHex = CryptoUtils.toHex(secretBuffer)
        val secretText = "Hello_Bob_PQ_Direct_Message"
        val base64Blob = "A".repeat(1152)

        SecureLog.i(
            "OpsecTest",
            "plaintext=\"$secretText\" privateKey=$secretHex buffer=${secretBuffer.contentToString()} qr=$base64Blob"
        )
        SecureLog.logBuffer("OpsecTest", "chainKey", secretBuffer, priority = Log.INFO)
        SecureLog.logRedacted("OpsecTest", "note", "Physical Canary SOS Note", priority = Log.WARN)

        assertEquals(3, captured.size)
        val firstLine = captured[0].third
        assertFalse("Plaintext must never appear in log output", firstLine.contains(secretText))
        assertFalse("Raw hex key must never appear in log output", firstLine.contains(secretHex))
        assertFalse("Raw Base64 pairing payload must never appear in log output", firstLine.contains(base64Blob))
        assertTrue("Redacted output must contain sha256 digest tokens", firstLine.contains("sha256:"))

        val bufferLine = captured[1].third
        assertTrue(bufferLine.startsWith("chainKey=sha256:"))
        assertEquals("chainKey=${secretBuffer.toOpsecSha256()}", bufferLine)

        val noteLine = captured[2].third
        assertFalse(noteLine.contains("Physical Canary SOS Note"))
        assertEquals("note=${"Physical Canary SOS Note".toOpsecSha256()}", noteLine)
    }

    @Test
    fun testMessageDebugLoggerRedactsMicroPayloadsAndSafetyCanaryNotes() {
        val originalEnabled = MessageDebugLogger.isEnabled
        val originalOut = System.out
        try {
            MessageDebugLogger.isEnabled = true
            MessageDebugLogger.emitCount.set(0)

            val interceptStream = ByteArrayOutputStream()
            System.setOut(PrintStream(interceptStream))

            val fakeChainKey = ByteArray(64) { 0x42 }
            val slot = RatchetChain.deriveSlot(fakeChainKey, 0)

            val canaryNote = "Physical Canary SOS Note"
            val canaryBytes = BinaryFrameCodec.encodeSafetyCanary(
                seqNum = 1,
                ackNum = 0,
                timestampUTC = System.currentTimeMillis(),
                triggerReason = BinaryFrameCodec.CANARY_REASON_DEAD_MAN_TIMEOUT,
                canaryId = ByteArray(16) { 0x07 },
                triggerTimestamp = System.currentTimeMillis(),
                latitude = 53.0138,
                longitude = 18.5984,
                note = canaryNote
            )
            val canaryFrame = BinaryFrameCodec.packAeadFrame(slot.msgKey, canaryBytes, slot.target, "AliceToBob")
            val decodedCanary = BinaryFrameCodec.unpackAeadFrame(slot.msgKey, canaryFrame, slot.target, "AliceToBob")

            MessageDebugLogger.logIncomingMessage(
                contactId = "alice_secret_id",
                target = slot.target,
                seq = 1L,
                senderEdPublicKey = slot.edPublicKey,
                senderSignature = ByteArray(64),
                frame = canaryFrame,
                frameMsg = decodedCanary
            )

            val locNote = "NetLoss_Recovery_Msg_PQC"
            val locBytes = BinaryFrameCodec.encodeLocationPin(
                seqNum = 2,
                ackNum = 0,
                timestampUTC = System.currentTimeMillis(),
                latitude = 53.0,
                longitude = 18.6,
                altitude = 120.0,
                accuracy = 5.0f,
                note = locNote
            )
            val locFrame = BinaryFrameCodec.packAeadFrame(slot.msgKey, locBytes, slot.target, "AliceToBob")
            val decodedLoc = BinaryFrameCodec.unpackAeadFrame(slot.msgKey, locFrame, slot.target, "AliceToBob")
            MessageDebugLogger.logIncomingMessage(
                contactId = "bob_secret_id",
                target = slot.target,
                seq = 2L,
                senderEdPublicKey = slot.edPublicKey,
                senderSignature = ByteArray(64),
                frame = locFrame,
                frameMsg = decodedLoc
            )

            System.out.flush()
            val out = interceptStream.toString(Charsets.UTF_8.name())
            assertFalse("SafetyCanary note must never appear in debug output", out.contains(canaryNote))
            assertFalse("LocationPin note must never appear in debug output", out.contains(locNote))
            assertFalse("Raw contactId must never appear in debug output", out.contains("alice_secret_id"))
            assertFalse("Raw target hex must never appear in debug output", out.contains(CryptoUtils.toHex(slot.target)))
            assertTrue("Expected hashed fields in debug output", out.contains("noteSha256"))
            assertTrue("Expected hashed contactId in debug output", out.contains("contactIdHash"))
        } finally {
            MessageDebugLogger.isEnabled = originalEnabled
            System.setOut(originalOut)
        }
    }

    @Test
    fun testNotificationPreviewAndEncryptedBlobToStringDoNotLeakPlaintext() {
        val leakedPreview = "Hello_Bob_PQ_Direct_Message"
        val sanitized = NotificationHelper.sanitizeNotificationPreview(leakedPreview)
        assertFalse(sanitized.contains(leakedPreview))
        assertEquals(NotificationHelper.DEFAULT_ENCRYPTED_PREVIEW, sanitized)

        val imgSanitized = NotificationHelper.sanitizeNotificationPreview("📷 Encrypted image received")
        assertEquals(NotificationHelper.ENCRYPTED_IMAGE_PREVIEW, imgSanitized)

        val keyBytes = ByteArray(32) { 0x7A }
        val blobStr = EncryptedBlob(keyBytes, "contacts", "c1", "chainKeyOut").toString()
        assertFalse(blobStr.contains(CryptoUtils.toHex(keyBytes)))
        assertTrue(blobStr.contains("sha256:"))
    }
}
