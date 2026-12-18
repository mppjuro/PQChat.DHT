package org.pqchat.dht.media

import org.pqchat.dht.crypto.AesGcmEngine
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Offline post-quantum steganographic PNG-8 backup for identity seeds, selected contacts,
 * and local application configuration.
 *
 * Security & Architecture:
 * - Zero network or DHT operations: produces and consumes self-contained PNG-8 image files.
 * - Lossless Deflate compression bounded against Zip-Bomb decompression amplification.
 * - Key derivation uses PBKDF2WithHmacSHA512 (default 210,000 iterations, 32-byte CSPRNG salt),
 *   offering >128-bit post-quantum symmetric key derivation resistance when paired with AES-256-GCM.
 * - Container header (magic, version, KDF parameters, 32B salt, 12B IV) is bound verbatim as
 *   AES-256-GCM Associated Authenticated Data (AAD), preventing parameter downgrade or tampering.
 * - Encrypted payload is embedded in palette-index LSBs of a procedurally generated cover PNG-8
 *   using dedicated steganographic magic (`"PQBK"`), isolated from handshake stego (`"PQST"`).
 */
object StegoIdentityBackup {

    /** 4-byte ASCII magic (`"PQBK"`) used for PNG-8 steganography framing of offline backups. */
    val BACKUP_STEGO_MAGIC: ByteArray = Png8Compressor.STEG_BACKUP_MAGIC

    /** 32-bit big-endian magic (`"PQBK"`) at the start of the encrypted backup container header. */
    const val BACKUP_FORMAT_MAGIC: Int = 0x5051424B // "PQBK"

    /** 32-bit big-endian magic (`"PQBD"`) at the start of the decrypted inner backup payload. */
    const val INNER_PAYLOAD_MAGIC: Int = 0x50514244 // "PQBD"

    /** Current binary container format version (`0x01`). */
    const val FORMAT_VERSION: Byte = 0x01

    /** KDF algorithm identifier for PBKDF2 with HMAC-SHA512 (`0x01`). */
    const val KDF_ID_PBKDF2_HMAC_SHA512: Byte = 0x01

    /** Default PBKDF2-HMAC-SHA512 iteration count (`210,000`). */
    const val DEFAULT_KDF_ITERATIONS: Int = 210_000

    /** Minimum accepted PBKDF2 iteration count (`10,000`). */
    const val MIN_KDF_ITERATIONS: Int = 10_000

    /** Maximum accepted PBKDF2 iteration count (`2,000,000`). */
    const val MAX_KDF_ITERATIONS: Int = 2_000_000

    /** Length in bytes of the CSPRNG PBKDF2 salt (`32` bytes). */
    const val SALT_SIZE: Int = 32

    /** Length in bytes of the AES-256-GCM initialization vector (`12` bytes). */
    const val NONCE_SIZE: Int = 12

    /** Length in bytes of the AES-256-GCM authentication tag (`16` bytes). */
    const val GCM_TAG_SIZE: Int = 16

    /** Fixed byte length of the authenticated container header (`54` bytes). */
    const val CONTAINER_HEADER_SIZE: Int = 54 // 4 magic + 1 ver + 1 kdfId + 4 iter + 32 salt + 12 iv

    /** Maximum allowed decompressed inner payload size in bytes (`64 KiB`, Zip-Bomb defense). */
    const val MAX_DECOMPRESSED_BYTES: Int = 65_536

    /** Maximum allowed encrypted container size in bytes (`60,000` bytes). */
    const val MAX_ENCRYPTED_PAYLOAD_BYTES: Int = 60_000

    /** Minimum required backup passphrase length in characters (`6`). */
    const val MIN_PASSPHRASE_LENGTH: Int = 6

    private const val MAX_CONTACT_FIELD_BYTES = 1024
    private const val MAX_CONTACTS_COUNT = 512

    private val secureRandom = SecureRandom()

    /**
     * Procedural PNG-8 cover artwork styles generated to carry steganographic backups.
     */
    enum class CoverArtStyle(
        /** Human-readable artwork style name shown in the backup export UI. */
        val displayName: String
    ) {
        /** Dusk sky, mountain ridge, and lake reflection gradient art. */
        FRACTAL_LANDSCAPE("Fractal Landscape"),
        /** Beveled triangular mosaic pattern with randomized per-tile shading. */
        GEOMETRIC_MOSAIC("Geometric Mosaic")
    }

    /**
     * Serializable snapshot of a verified contact's double-ratchet state and metadata for offline backup.
     *
     * @property id Unique contact identifier string.
     * @property name Display nickname for the contact.
     * @property chainKeyOut Current outbound symmetric ratchet chain key bytes.
     * @property chainKeyIn Current inbound symmetric ratchet chain key bytes.
     * @property counterOut Next outbound message sequence counter.
     * @property counterIn Highest processed inbound message sequence counter.
     * @property rekeyEpoch Active post-quantum rekey epoch number.
     * @property receivedBitmapBase Base sequence index of [receivedBitmap].
     * @property receivedBitmap Sliding-window deduplication bitmap bytes.
     * @property lastActive UTC epoch timestamp in milliseconds of the last interaction.
     * @property isInitiator Whether the local user initiated the initial handshake.
     * @property sas Short Authentication String shown during contact verification.
     * @property fingerprint Cryptographic identity fingerprint string.
     * @property isVerified Whether the user explicitly verified the contact's SAS.
     */
    data class ContactBackupRecord(
        /** Unique contact identifier string. */
        val id: String,
        /** Display nickname for the contact. */
        val name: String,
        /** Current outbound symmetric ratchet chain key bytes. */
        val chainKeyOut: ByteArray,
        /** Current inbound symmetric ratchet chain key bytes. */
        val chainKeyIn: ByteArray,
        /** Next outbound message sequence counter. */
        val counterOut: Int,
        /** Highest processed inbound message sequence counter. */
        val counterIn: Int,
        /** Active post-quantum rekey epoch number. */
        val rekeyEpoch: Long,
        /** Base sequence index of [receivedBitmap]. */
        val receivedBitmapBase: Int,
        /** Sliding-window deduplication bitmap bytes. */
        val receivedBitmap: ByteArray,
        /** UTC epoch timestamp in milliseconds of the last interaction. */
        val lastActive: Long,
        /** Whether the local user initiated the initial handshake. */
        val isInitiator: Boolean,
        /** Short Authentication String shown during contact verification. */
        val sas: String,
        /** Cryptographic identity fingerprint string. */
        val fingerprint: String,
        /** Whether the user explicitly verified the contact's SAS. */
        val isVerified: Boolean
    ) {
        /**
         * Securely zeroes outbound and inbound ratchet chain key buffers in memory.
         */
        fun zero() {
            chainKeyOut.fill(0)
            chainKeyIn.fill(0)
        }

        /**
         * Returns an independent copy of this record with cloned key and bitmap byte arrays.
         */
        fun deepCopy(): ContactBackupRecord = copy(
            chainKeyOut = chainKeyOut.copyOf(),
            chainKeyIn = chainKeyIn.copyOf(),
            receivedBitmap = receivedBitmap.copyOf()
        )

        /** Compares all scalar fields and byte-array contents for structural equality. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ContactBackupRecord) return false
            return id == other.id &&
                name == other.name &&
                chainKeyOut.contentEquals(other.chainKeyOut) &&
                chainKeyIn.contentEquals(other.chainKeyIn) &&
                counterOut == other.counterOut &&
                counterIn == other.counterIn &&
                rekeyEpoch == other.rekeyEpoch &&
                receivedBitmapBase == other.receivedBitmapBase &&
                receivedBitmap.contentEquals(other.receivedBitmap) &&
                lastActive == other.lastActive &&
                isInitiator == other.isInitiator &&
                sas == other.sas &&
                fingerprint == other.fingerprint &&
                isVerified == other.isVerified
        }

        /** Computes hash code using content hashes for byte-array fields. */
        override fun hashCode(): Int {
            var result = id.hashCode()
            result = 31 * result + name.hashCode()
            result = 31 * result + chainKeyOut.contentHashCode()
            result = 31 * result + chainKeyIn.contentHashCode()
            result = 31 * result + counterOut
            result = 31 * result + counterIn
            result = 31 * result + rekeyEpoch.hashCode()
            result = 31 * result + receivedBitmapBase
            result = 31 * result + receivedBitmap.contentHashCode()
            result = 31 * result + lastActive.hashCode()
            result = 31 * result + isInitiator.hashCode()
            result = 31 * result + sas.hashCode()
            result = 31 * result + fingerprint.hashCode()
            result = 31 * result + isVerified.hashCode()
            return result
        }
    }

    /**
     * Snapshot of user preferences and adaptive polling intervals included in an identity backup.
     *
     * @property themeModeName Selected UI theme mode enum name.
     * @property transportModeName Selected network transport mode enum name.
     * @property isTorEnabled Whether fail-closed Tor routing is enabled.
     * @property isStrictPoissonShapingEnabled Whether strict memoryless Poisson cover traffic shaping is active.
     * @property isReadReceiptsEnabled Whether read receipts are transmitted to peers.
     * @property intervalForegroundChatMs Polling interval in milliseconds for `FOREGROUND_CHAT` state.
     * @property intervalAppActiveMs Polling interval in milliseconds for `APP_ACTIVE_OTHER` state.
     * @property intervalBackgroundIdleMs Polling interval in milliseconds for `BACKGROUND_IDLE` state.
     * @property intervalDozeSleepMs Polling interval in milliseconds for `DOZE_SLEEP` state.
     */
    data class LocalConfigSnapshot(
        /** Selected UI theme mode enum name. */
        val themeModeName: String,
        /** Selected network transport mode enum name. */
        val transportModeName: String,
        /** Whether fail-closed Tor routing is enabled. */
        val isTorEnabled: Boolean,
        /** Whether strict memoryless Poisson cover traffic shaping is active. */
        val isStrictPoissonShapingEnabled: Boolean,
        /** Whether read receipts are transmitted to peers. */
        val isReadReceiptsEnabled: Boolean,
        /** Polling interval in milliseconds for `FOREGROUND_CHAT` state. */
        val intervalForegroundChatMs: Long,
        /** Polling interval in milliseconds for `APP_ACTIVE_OTHER` state. */
        val intervalAppActiveMs: Long,
        /** Polling interval in milliseconds for `BACKGROUND_IDLE` state. */
        val intervalBackgroundIdleMs: Long,
        /** Polling interval in milliseconds for `DOZE_SLEEP` state. */
        val intervalDozeSleepMs: Long
    )

    /**
     * Top-level decrypted backup bundle containing master identity material, contacts, and settings.
     *
     * @property exportedAtEpochMs UTC epoch timestamp in milliseconds when the backup was created.
     * @property masterIdentitySeed Optional 32-byte offline master identity seed.
     * @property contacts List of backed-up [ContactBackupRecord] entries.
     * @property localConfig Optional [LocalConfigSnapshot] of user preferences.
     */
    data class BackupPayload(
        /** UTC epoch timestamp in milliseconds when the backup was created. */
        val exportedAtEpochMs: Long = System.currentTimeMillis(),
        /** Optional 32-byte offline master identity seed. */
        val masterIdentitySeed: ByteArray? = null,
        /** List of backed-up [ContactBackupRecord] entries. */
        val contacts: List<ContactBackupRecord> = emptyList(),
        /** Optional [LocalConfigSnapshot] of user preferences. */
        val localConfig: LocalConfigSnapshot? = null
    ) {
        /**
         * Securely zeroes [masterIdentitySeed] and all contact ratchet keys in memory.
         */
        fun zero() {
            masterIdentitySeed?.fill(0)
            contacts.forEach { it.zero() }
        }

        /** Compares timestamp, seed bytes, contact records, and configuration snapshot. */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is BackupPayload) return false
            val seedEq = when {
                masterIdentitySeed == null && other.masterIdentitySeed == null -> true

                masterIdentitySeed != null && other.masterIdentitySeed != null ->
                    masterIdentitySeed.contentEquals(other.masterIdentitySeed)

                else -> false
            }
            return exportedAtEpochMs == other.exportedAtEpochMs &&
                seedEq &&
                contacts == other.contacts &&
                localConfig == other.localConfig
        }

        /** Computes hash code using content hashing for [masterIdentitySeed]. */
        override fun hashCode(): Int {
            var result = exportedAtEpochMs.hashCode()
            result = 31 * result + (masterIdentitySeed?.contentHashCode() ?: 0)
            result = 31 * result + contacts.hashCode()
            result = 31 * result + (localConfig?.hashCode() ?: 0)
            return result
        }
    }

    /**
     * Unauthenticated header inspection outcome returned by [validateStegoBackupPng].
     *
     * @property isValidContainer Whether the PNG-8 contains a well-formed `"PQBK"` backup container header.
     * @property formatVersion Parsed container format version byte, or `0` if invalid.
     * @property kdfIterations Parsed PBKDF2-HMAC-SHA512 iteration count, or `0` if invalid.
     * @property encryptedPayloadBytes Size in bytes of the encrypted ciphertext excluding header and GCM tag.
     * @property errorMessage Diagnostic error description when [isValidContainer] is `false`.
     */
    data class BackupInspectionResult(
        /** Whether the PNG-8 contains a well-formed `"PQBK"` backup container header. */
        val isValidContainer: Boolean,
        /** Parsed container format version byte, or `0` if invalid. */
        val formatVersion: Int = 0,
        /** Parsed PBKDF2-HMAC-SHA512 iteration count, or `0` if invalid. */
        val kdfIterations: Int = 0,
        /** Size in bytes of the encrypted ciphertext excluding header and GCM tag. */
        val encryptedPayloadBytes: Int = 0,
        /** Diagnostic error description when [isValidContainer] is `false`. */
        val errorMessage: String? = null
    )

    /**
     * Derives a 256-bit symmetric key using PBKDF2WithHmacSHA512.
     */
    fun deriveBackupKey(
        passphrase: String,
        salt: ByteArray,
        iterations: Int = DEFAULT_KDF_ITERATIONS
    ): ByteArray {
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters"
        }
        require(salt.size == SALT_SIZE) { "Salt must be $SALT_SIZE bytes" }
        require(iterations in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
            "KDF iterations must be within [$MIN_KDF_ITERATIONS, $MAX_KDF_ITERATIONS]"
        }
        val chars = passphrase.toCharArray()
        val spec = PBEKeySpec(chars, salt, iterations, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).encoded
        } finally {
            chars.fill('\u0000')
            spec.clearPassword()
        }
    }

    internal fun compressDeflate(raw: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        val baos = ByteArrayOutputStream(minOf(raw.size, 4096).coerceAtLeast(64))
        val buffer = ByteArray(4096)
        try {
            deflater.setInput(raw)
            deflater.finish()
            while (!deflater.finished()) {
                val count = deflater.deflate(buffer)
                if (count > 0) {
                    baos.write(buffer, 0, count)
                }
            }
            return baos.toByteArray()
        } finally {
            deflater.end()
            buffer.fill(0)
        }
    }

    internal fun decompressDeflateBounded(
        compressed: ByteArray,
        maxDecompressedBytes: Int = MAX_DECOMPRESSED_BYTES
    ): ByteArray {
        require(compressed.isNotEmpty()) { "Compressed backup payload cannot be empty" }
        val inflater = Inflater()
        val baos = ByteArrayOutputStream(minOf(maxDecompressedBytes, 4096))
        val buffer = ByteArray(4096)
        var totalOut = 0L
        try {
            inflater.setInput(compressed)
            while (!inflater.finished()) {
                val count = inflater.inflate(buffer)
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw IllegalArgumentException("Truncated or incomplete Deflate stream")
                    }
                    continue
                }
                totalOut += count.toLong()
                if (totalOut > maxDecompressedBytes.toLong()) {
                    throw IllegalArgumentException(
                        "Decompressed backup payload exceeds security limit ($maxDecompressedBytes bytes)"
                    )
                }
                baos.write(buffer, 0, count)
            }
            val result = baos.toByteArray()
            if (result.isEmpty()) {
                throw IllegalArgumentException("Decompressed backup payload is empty")
            }
            return result
        } catch (e: DataFormatException) {
            throw IllegalArgumentException("Corrupt Deflate stream in backup payload", e)
        } finally {
            inflater.end()
            buffer.fill(0)
        }
    }

    internal fun encryptContainer(
        compressedPlaintext: ByteArray,
        passphrase: String,
        kdfIterations: Int = DEFAULT_KDF_ITERATIONS
    ): ByteArray {
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters"
        }
        require(kdfIterations in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
            "KDF iterations must be within [$MIN_KDF_ITERATIONS, $MAX_KDF_ITERATIONS]"
        }
        require(compressedPlaintext.isNotEmpty()) { "Backup plaintext cannot be empty" }

        val salt = ByteArray(SALT_SIZE)
        val iv = ByteArray(NONCE_SIZE)
        secureRandom.nextBytes(salt)
        secureRandom.nextBytes(iv)

        val header = ByteBuffer.allocate(CONTAINER_HEADER_SIZE).apply {
            putInt(BACKUP_FORMAT_MAGIC)
            put(FORMAT_VERSION)
            put(KDF_ID_PBKDF2_HMAC_SHA512)
            putInt(kdfIterations)
            put(salt)
            put(iv)
        }.array()

        var key: ByteArray? = null
        return try {
            key = deriveBackupKey(passphrase, salt, kdfIterations)
            val (tag, ciphertext) = AesGcmEngine.encrypt(
                key = key,
                iv = iv,
                plaintext = compressedPlaintext,
                associatedData = header
            )
            val container = ByteArray(CONTAINER_HEADER_SIZE + GCM_TAG_SIZE + ciphertext.size)
            require(container.size <= MAX_ENCRYPTED_PAYLOAD_BYTES) {
                "Encrypted backup exceeds maximum PNG-8 steganography container size ($MAX_ENCRYPTED_PAYLOAD_BYTES bytes)"
            }
            System.arraycopy(header, 0, container, 0, CONTAINER_HEADER_SIZE)
            System.arraycopy(tag, 0, container, CONTAINER_HEADER_SIZE, GCM_TAG_SIZE)
            System.arraycopy(ciphertext, 0, container, CONTAINER_HEADER_SIZE + GCM_TAG_SIZE, ciphertext.size)
            container
        } finally {
            key?.fill(0)
            salt.fill(0)
            iv.fill(0)
        }
    }

    internal fun decryptContainer(container: ByteArray, passphrase: String): ByteArray {
        val inspection = inspectContainer(container)
        require(inspection.isValidContainer) {
            inspection.errorMessage ?: "Invalid backup container header"
        }
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters"
        }

        val header = container.copyOfRange(0, CONTAINER_HEADER_SIZE)
        val buf = ByteBuffer.wrap(header)
        buf.int // magic
        buf.get() // version
        buf.get() // kdfId
        val iterations = buf.int
        val salt = ByteArray(SALT_SIZE)
        buf.get(salt)
        val iv = ByteArray(NONCE_SIZE)
        buf.get(iv)

        val tag = container.copyOfRange(CONTAINER_HEADER_SIZE, CONTAINER_HEADER_SIZE + GCM_TAG_SIZE)
        val ciphertext = container.copyOfRange(CONTAINER_HEADER_SIZE + GCM_TAG_SIZE, container.size)

        var key: ByteArray? = null
        return try {
            key = deriveBackupKey(passphrase, salt, iterations)
            AesGcmEngine.decrypt(
                key = key,
                iv = iv,
                tag = tag,
                ciphertext = ciphertext,
                associatedData = header
            )
        } finally {
            key?.fill(0)
            salt.fill(0)
            iv.fill(0)
        }
    }

    private fun inspectContainer(container: ByteArray): BackupInspectionResult {
        if (container.size < CONTAINER_HEADER_SIZE + GCM_TAG_SIZE + 1) {
            return BackupInspectionResult(
                isValidContainer = false,
                errorMessage = "Backup container truncated (${container.size} bytes)"
            )
        }
        if (container.size > MAX_ENCRYPTED_PAYLOAD_BYTES) {
            return BackupInspectionResult(
                isValidContainer = false,
                errorMessage = "Backup container exceeds maximum allowed size"
            )
        }
        val buf = ByteBuffer.wrap(container, 0, CONTAINER_HEADER_SIZE)
        val magic = buf.int
        if (magic != BACKUP_FORMAT_MAGIC) {
            return BackupInspectionResult(
                isValidContainer = false,
                errorMessage = "Unexpected container magic"
            )
        }
        val version = buf.get().toInt() and 0xFF
        if (version != FORMAT_VERSION.toInt()) {
            return BackupInspectionResult(
                isValidContainer = false,
                formatVersion = version,
                errorMessage = "Unsupported backup format version $version"
            )
        }
        val kdfId = buf.get()
        if (kdfId != KDF_ID_PBKDF2_HMAC_SHA512) {
            return BackupInspectionResult(
                isValidContainer = false,
                formatVersion = version,
                errorMessage = "Unsupported KDF identifier"
            )
        }
        val iterations = buf.int
        if (iterations !in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
            return BackupInspectionResult(
                isValidContainer = false,
                formatVersion = version,
                kdfIterations = iterations,
                errorMessage = "Out-of-range KDF iteration count ($iterations)"
            )
        }
        return BackupInspectionResult(
            isValidContainer = true,
            formatVersion = version,
            kdfIterations = iterations,
            encryptedPayloadBytes = container.size - CONTAINER_HEADER_SIZE - GCM_TAG_SIZE
        )
    }

    /**
     * Serializes a [BackupPayload], compresses it with Deflate, encrypts via PBKDF2-HMAC-SHA512 +
     * AES-256-GCM (binding container metadata in AAD), and embeds it inside an innocent-looking
     * procedurally generated PNG-8 cover image.
     */
    fun exportBackupToPng8(
        payload: BackupPayload,
        passphrase: String,
        coverStyle: CoverArtStyle = CoverArtStyle.FRACTAL_LANDSCAPE,
        kdfIterations: Int = DEFAULT_KDF_ITERATIONS,
        minEdge: Int = 256
    ): ByteArray {
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters"
        }
        require(kdfIterations in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
            "KDF iterations must be within [$MIN_KDF_ITERATIONS, $MAX_KDF_ITERATIONS]"
        }
        require(
            payload.masterIdentitySeed != null ||
                payload.contacts.isNotEmpty() ||
                payload.localConfig != null
        ) {
            "Backup payload must include at least an identity seed, one contact, or local configuration"
        }

        val serialized = serializePayload(payload)
        var compressed: ByteArray? = null
        var container: ByteArray? = null
        return try {
            require(serialized.size <= MAX_DECOMPRESSED_BYTES) {
                "Serialized backup size (${serialized.size} B) exceeds maximum limit ($MAX_DECOMPRESSED_BYTES B)"
            }
            compressed = compressDeflate(serialized)
            container = encryptContainer(compressed, passphrase, kdfIterations)

            val totalStegoBits = (container.size + Png8Compressor.STEG_HEADER_OVERHEAD).toLong() * 8L
            val requiredPixels = totalStegoBits + 4096L
            var edge = ceil(sqrt(requiredPixels.toDouble())).toInt().coerceAtLeast(minEdge)
            edge = ((edge + 15) / 16) * 16
            require(edge <= Png8Compressor.MAX_STEGO_PNG_DIMENSION) {
                "Backup requires dimensions exceeding max PNG-8 bound ($edge px)"
            }

            val visualSeed = secureRandom.nextLong()
            val coverPixels = generateCoverArtPixels(edge, edge, coverStyle, visualSeed)
            Png8Compressor.encodePng8(
                width = edge,
                height = edge,
                argbPixels = coverPixels,
                maxColors = 128,
                stegoPayload = container,
                stegoMagic = BACKUP_STEGO_MAGIC
            )
        } finally {
            serialized.fill(0)
            compressed?.fill(0)
            container?.fill(0)
        }
    }

    /**
     * Inspects a PNG-8 byte buffer for a valid `"PQBK"` steganographic backup container
     * without requiring the passphrase.
     */
    fun validateStegoBackupPng(pngBytes: ByteArray): BackupInspectionResult {
        val container = Png8Compressor.extractStegoFromPng8(pngBytes, BACKUP_STEGO_MAGIC)
            ?: return BackupInspectionResult(
                isValidContainer = false,
                errorMessage = "No valid PQBK steganographic backup container found in PNG-8 image"
            )
        return inspectContainer(container)
    }

    /**
     * Extracts, authenticates, decrypts, and bounded-decompresses a PNG-8 steganographic backup.
     * Throws `AEADBadTagException` on wrong passphrase or AAD/ciphertext tampering, or
     * `IllegalArgumentException` on corrupt image / Zip-Bomb decompression limit violation.
     */
    fun importBackupFromPng8(pngBytes: ByteArray, passphrase: String): BackupPayload {
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters"
        }
        val container = Png8Compressor.extractStegoFromPng8(pngBytes, BACKUP_STEGO_MAGIC)
            ?: throw IllegalArgumentException("No valid PQBK steganographic backup found in PNG-8 image")

        var compressed: ByteArray? = null
        var rawPlaintext: ByteArray? = null
        return try {
            compressed = decryptContainer(container, passphrase)
            rawPlaintext = decompressDeflateBounded(compressed, MAX_DECOMPRESSED_BYTES)
            deserializePayload(rawPlaintext)
        } finally {
            compressed?.fill(0)
            rawPlaintext?.fill(0)
        }
    }

    private fun writeUtf8String(dos: DataOutputStream, value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_CONTACT_FIELD_BYTES) {
            "String field exceeds maximum allowed length ($MAX_CONTACT_FIELD_BYTES bytes)"
        }
        dos.writeShort(bytes.size)
        dos.write(bytes)
    }

    private fun readUtf8String(dis: DataInputStream): String {
        val len = dis.readUnsignedShort()
        require(len <= MAX_CONTACT_FIELD_BYTES) {
            "Backup string field exceeds maximum allowed length ($len)"
        }
        val bytes = ByteArray(len)
        dis.readFully(bytes)
        return String(bytes, Charsets.UTF_8)
    }

    private fun writeByteArray(dos: DataOutputStream, data: ByteArray) {
        require(data.size <= MAX_CONTACT_FIELD_BYTES) {
            "Binary field exceeds maximum allowed length ($MAX_CONTACT_FIELD_BYTES bytes)"
        }
        dos.writeShort(data.size)
        dos.write(data)
    }

    private fun readByteArray(dis: DataInputStream): ByteArray {
        val len = dis.readUnsignedShort()
        require(len <= MAX_CONTACT_FIELD_BYTES) {
            "Backup binary field exceeds maximum allowed length ($len)"
        }
        val bytes = ByteArray(len)
        dis.readFully(bytes)
        return bytes
    }

    private fun serializePayload(payload: BackupPayload): ByteArray {
        val baos = ByteArrayOutputStream(1024)
        val dos = DataOutputStream(baos)
        dos.writeInt(INNER_PAYLOAD_MAGIC)
        dos.writeLong(payload.exportedAtEpochMs)

        var flags = 0
        if (payload.masterIdentitySeed != null) flags = flags or 0x01
        if (payload.localConfig != null) flags = flags or 0x02
        dos.writeByte(flags)

        payload.masterIdentitySeed?.let { writeByteArray(dos, it) }

        payload.localConfig?.let { cfg ->
            writeUtf8String(dos, cfg.themeModeName)
            writeUtf8String(dos, cfg.transportModeName)
            dos.writeBoolean(cfg.isTorEnabled)
            dos.writeBoolean(cfg.isStrictPoissonShapingEnabled)
            dos.writeBoolean(cfg.isReadReceiptsEnabled)
            dos.writeLong(cfg.intervalForegroundChatMs)
            dos.writeLong(cfg.intervalAppActiveMs)
            dos.writeLong(cfg.intervalBackgroundIdleMs)
            dos.writeLong(cfg.intervalDozeSleepMs)
        }

        require(payload.contacts.size <= MAX_CONTACTS_COUNT) {
            "Backup exceeds maximum supported contact count ($MAX_CONTACTS_COUNT)"
        }
        dos.writeShort(payload.contacts.size)
        for (c in payload.contacts) {
            writeUtf8String(dos, c.id)
            writeUtf8String(dos, c.name)
            writeByteArray(dos, c.chainKeyOut)
            writeByteArray(dos, c.chainKeyIn)
            dos.writeInt(c.counterOut)
            dos.writeInt(c.counterIn)
            dos.writeLong(c.rekeyEpoch)
            dos.writeInt(c.receivedBitmapBase)
            writeByteArray(dos, c.receivedBitmap)
            dos.writeLong(c.lastActive)
            dos.writeBoolean(c.isInitiator)
            writeUtf8String(dos, c.sas)
            writeUtf8String(dos, c.fingerprint)
            dos.writeBoolean(c.isVerified)
        }

        dos.flush()
        return baos.toByteArray()
    }

    private fun deserializePayload(raw: ByteArray): BackupPayload {
        val dis = DataInputStream(ByteArrayInputStream(raw))
        val magic = dis.readInt()
        require(magic == INNER_PAYLOAD_MAGIC) { "Invalid inner backup payload magic" }
        val exportedAt = dis.readLong()
        val flags = dis.readUnsignedByte()

        val masterSeed = if ((flags and 0x01) != 0) readByteArray(dis) else null
        val localConfig = if ((flags and 0x02) != 0) {
            LocalConfigSnapshot(
                themeModeName = readUtf8String(dis),
                transportModeName = readUtf8String(dis),
                isTorEnabled = dis.readBoolean(),
                isStrictPoissonShapingEnabled = dis.readBoolean(),
                isReadReceiptsEnabled = dis.readBoolean(),
                intervalForegroundChatMs = dis.readLong(),
                intervalAppActiveMs = dis.readLong(),
                intervalBackgroundIdleMs = dis.readLong(),
                intervalDozeSleepMs = dis.readLong()
            )
        } else {
            null
        }

        val contactCount = dis.readUnsignedShort()
        require(contactCount <= MAX_CONTACTS_COUNT) { "Backup contact count exceeds limit" }
        val contacts = ArrayList<ContactBackupRecord>(contactCount)
        for (i in 0 until contactCount) {
            contacts.add(
                ContactBackupRecord(
                    id = readUtf8String(dis),
                    name = readUtf8String(dis),
                    chainKeyOut = readByteArray(dis),
                    chainKeyIn = readByteArray(dis),
                    counterOut = dis.readInt(),
                    counterIn = dis.readInt(),
                    rekeyEpoch = dis.readLong(),
                    receivedBitmapBase = dis.readInt(),
                    receivedBitmap = readByteArray(dis),
                    lastActive = dis.readLong(),
                    isInitiator = dis.readBoolean(),
                    sas = readUtf8String(dis),
                    fingerprint = readUtf8String(dis),
                    isVerified = dis.readBoolean()
                )
            )
        }

        return BackupPayload(
            exportedAtEpochMs = exportedAt,
            masterIdentitySeed = masterSeed,
            contacts = contacts,
            localConfig = localConfig
        )
    }

    /**
     * Generates a 100% opaque procedural PNG-8 carrier image with smooth color gradients so
     * Median-Cut quantization yields dense even/odd palette coverage for LSB steganography.
     */
    internal fun generateCoverArtPixels(
        width: Int,
        height: Int,
        style: CoverArtStyle,
        visualSeed: Long
    ): IntArray {
        val pixels = IntArray(width * height)
        val phaseA = ((visualSeed and 0xFFFFL) / 65535.0) * 2.0 * PI
        val phaseB = (((visualSeed ushr 16) and 0xFFFFL) / 65535.0) * 2.0 * PI
        val hueShift = (((visualSeed ushr 32) and 0xFFL) / 255.0)

        when (style) {
            CoverArtStyle.FRACTAL_LANDSCAPE -> {
                for (y in 0 until height) {
                    val ny = y.toDouble() / height.toDouble()
                    for (x in 0 until width) {
                        val nx = x.toDouble() / width.toDouble()
                        val ridge1 = 0.42 + 0.11 * sin(nx * 5.0 + phaseA) + 0.04 * cos(nx * 14.0 + phaseB)
                        val ridge2 = 0.58 + 0.09 * cos(nx * 7.0 + phaseB) + 0.03 * sin(nx * 21.0 + phaseA)
                        val sunDist = hypotSq(nx - 0.72, ny - 0.24)
                        val sunGlow = (0.04 / (sunDist + 0.035)).coerceIn(0.0, 1.0)

                        val r: Int
                        val g: Int
                        val b: Int
                        when {
                            ny < ridge1 -> {
                                // Dusk sky gradient with subtle fractal clouds
                                val cloud = 0.5 + 0.5 * sin(nx * 9.0 + ny * 6.0 + phaseA) * cos(nx * 15.0 - phaseB)
                                r = (35 + 150 * ny + 65 * sunGlow + 22 * cloud + 20 * hueShift).toInt().coerceIn(0, 255)
                                g = (55 + 95 * ny + 45 * sunGlow + 18 * cloud).toInt().coerceIn(0, 255)
                                b = (115 + 75 * (1.0 - ny) + 20 * cloud).toInt().coerceIn(0, 255)
                            }

                            ny < ridge2 -> {
                                // Mid-ground misty mountain ridge
                                val tex = 0.5 + 0.5 * sin(nx * 28.0 + ny * 34.0 + phaseB)
                                r = (42 + 28 * (ny - ridge1) * 5.0 + 18 * tex).toInt().coerceIn(0, 255)
                                g = (62 + 34 * (ny - ridge1) * 5.0 + 22 * tex).toInt().coerceIn(0, 255)
                                b = (88 + 42 * (ny - ridge1) * 5.0 + 18 * tex).toInt().coerceIn(0, 255)
                            }

                            else -> {
                                // Alpine lake reflection + foreground shore ripples
                                val ripple = 0.5 + 0.5 * sin(ny * 75.0 + 4.0 * sin(nx * 16.0 + phaseA))
                                r = (24 + 55 * (1.0 - ny) + 38 * sunGlow * ripple + 14 * ripple).toInt().coerceIn(0, 255)
                                g = (48 + 75 * (1.0 - ny) + 28 * sunGlow * ripple + 18 * ripple).toInt().coerceIn(0, 255)
                                b = (78 + 90 * (1.0 - ny) + 24 * ripple).toInt().coerceIn(0, 255)
                            }
                        }
                        pixels[y * width + x] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                }
            }

            CoverArtStyle.GEOMETRIC_MOSAIC -> {
                val tileSize = (width / 12).coerceAtLeast(12)
                for (y in 0 until height) {
                    val ty = y / tileSize
                    val ly = (y % tileSize).toDouble() / tileSize.toDouble()
                    for (x in 0 until width) {
                        val tx = x / tileSize
                        val lx = (x % tileSize).toDouble() / tileSize.toDouble()
                        val upperTri = lx + ly < 1.0
                        val cellHash = ((tx * 73856093L) xor (ty * 19349663L) xor (if (upperTri) 83492791L else 0L) xor visualSeed)
                        val normHash = (abs(cellHash % 1000L)).toDouble() / 1000.0
                        val bevel = 0.85 + 0.15 * sin((lx - ly) * PI)
                        val wave = 0.5 + 0.5 * cos(x.toDouble() / width * PI * 2.0 + phaseA)

                        val r = ((40.0 + 145.0 * normHash + 45.0 * wave + 25.0 * hueShift) * bevel).toInt().coerceIn(0, 255)
                        val g = ((65.0 + 125.0 * ((normHash * 1.7) % 1.0) + 35.0 * (1.0 - wave)) * bevel).toInt().coerceIn(0, 255)
                        val b = ((95.0 + 130.0 * ((normHash * 2.3) % 1.0) + 20.0 * sin(phaseB + ty)) * bevel).toInt().coerceIn(0, 255)
                        pixels[y * width + x] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                }
            }
        }
        return pixels
    }

    private fun hypotSq(dx: Double, dy: Double): Double = dx * dx + dy * dy
}
