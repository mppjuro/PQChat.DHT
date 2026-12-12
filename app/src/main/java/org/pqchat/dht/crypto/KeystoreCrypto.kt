package org.pqchat.dht.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.concurrent.locks.ReentrantReadWriteLock
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Android Keystore AES-256-GCM encryption provider for Room database sensitive fields
 * (chainKeyIn, chainKeyOut, textContent, imageBytes, skippedKeys, rekeyOffers, chunks) per AGENTS.md §2.
 *
 * Security properties:
 * - Fail-closed on Android: requires hardware-backed AndroidKeyStore master key.
 * - In JVM unit tests: only allows fallback via an explicitly injected test key provider (no hardcoded keys).
 * - Row binding: ciphertexts are cryptographically bound to their enclosing table and primary key (AAD: table+id).
 * - Integrity: on decryption failure, throws an exception and NEVER returns raw/unauthenticated data.
 */
object KeystoreCrypto {

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "pqchat_db_master_key"
    private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_LENGTH_BITS = 128
    /**
     * AES-GCM initialization vector (nonce) length in bytes (`12` bytes).
     */
    const val GCM_IV_LENGTH_BYTES = 12

    /**
     * Legacy row-bound envelope magic byte (`0x51` / ASCII `'Q'`), binding AAD to `table+id`.
     */
    const val MAGIC_ROW_BOUND: Byte = 0x51 // ASCII 'Q' - v1 (table+id)
    /**
     * Current row-and-column-bound envelope magic byte (`0x52` / ASCII `'R'`), binding AAD to `table+id+column`.
     */
    const val MAGIC_ROW_BOUND_V2: Byte = 0x52 // ASCII 'R' - v2 (table+id+column)

    // Injected key provider used strictly in JVM unit test environments
    @Volatile
    private var testKeyProvider: (() -> SecretKey)? = null

    @Volatile
    private var isKeyWiped: Boolean = false

    private val keyLock = ReentrantReadWriteLock()
    private val keyCreationLock = Any()

    /**
     * Test-only deterministic AES-256 SecretKey for Android instrumentation tests.
     * Throws [SecurityException] outside verified JUnit / Android Instrumentation test environments.
     */
    val INSTRUMENTED_TEST_MASTER_KEY: SecretKey
        get() {
            enforceTestHookAllowed("INSTRUMENTED_TEST_MASTER_KEY")
            return javax.crypto.spec.SecretKeySpec(
                ByteArray(32) { (it * 31 + 17).toByte() },
                "AES"
            )
        }

    private fun isAndroidRuntime(): Boolean {
        val vmName = System.getProperty("java.vm.name") ?: ""
        if (vmName.contains("Dalvik", ignoreCase = true)) return true
        val vendor = System.getProperty("java.vendor") ?: ""
        if (vendor.contains("Android", ignoreCase = true)) return true
        return false
    }

    private fun isJUnitPresent(): Boolean {
        val loader = KeystoreCrypto::class.java.classLoader
        val classFound = try {
            Class.forName("org.junit.Test", false, loader)
            true
        } catch (_: Throwable) {
            try {
                Class.forName("org.junit.jupiter.api.Test", false, loader)
                true
            } catch (_: Throwable) {
                false
            }
        }
        if (classFound) return true

        // Fallback to resource lookup so bytecode instrumentation (e.g. Jazzer ReflectiveCall hooks)
        // on Class.forName inside isolated classloaders cannot falsely mask active JUnit test runners.
        return try {
            val resourceLoader = loader ?: ClassLoader.getSystemClassLoader() ?: return false
            resourceLoader.getResource("org/junit/Test.class") != null ||
                resourceLoader.getResource("org/junit/jupiter/api/Test.class") != null
        } catch (_: Throwable) {
            false
        }
    }

    private fun isActiveAndroidInstrumentation(): Boolean {
        return try {
            val registryClass = Class.forName(
                "androidx.test.platform.app.InstrumentationRegistry",
                false,
                KeystoreCrypto::class.java.classLoader
            )
            val getInst = registryClass.getMethod("getInstrumentation")
            getInst.invoke(null) != null
        } catch (_: Throwable) {
            false
        }
    }

    private fun isDebuggableBuild(): Boolean {
        return try {
            val buildConfigClass = Class.forName(
                "org.pqchat.dht.BuildConfig",
                false,
                KeystoreCrypto::class.java.classLoader
            )
            buildConfigClass.getField("DEBUG").getBoolean(null)
        } catch (_: Throwable) {
            false
        }
    }

    private fun isTestEnvironmentAllowed(): Boolean {
        if (isAndroidRuntime()) {
            return isDebuggableBuild() && isJUnitPresent() && isActiveAndroidInstrumentation()
        }
        return isJUnitPresent()
    }

    private fun enforceTestHookAllowed(apiName: String) {
        if (!isTestEnvironmentAllowed()) {
            throw SecurityException(
                "$apiName is forbidden in production Android runtime (requires active JUnit / Instrumentation test environment)"
            )
        }
    }

    /**
     * Injects a SecretKey provider for JVM / Instrumentation unit tests where AndroidKeyStore is unavailable.
     * Strictly throws [SecurityException] in production Android environments.
     */
    fun setTestKeyProvider(provider: (() -> SecretKey)?) {
        enforceTestHookAllowed("setTestKeyProvider")
        keyLock.write {
            isKeyWiped = false
            testKeyProvider = provider
        }
    }

    /**
     * Injects a static SecretKey for JVM / Instrumentation unit tests.
     * Strictly throws [SecurityException] in production Android environments.
     */
    fun setTestSecretKey(key: SecretKey?) {
        enforceTestHookAllowed("setTestSecretKey")
        keyLock.write {
            isKeyWiped = false
            testKeyProvider = if (key != null) { { key } } else null
        }
    }

    /**
     * Resets the test provider to simulate production fail-closed state.
     * Strictly throws [SecurityException] in production Android environments.
     */
    fun resetForTesting() {
        enforceTestHookAllowed("resetForTesting")
        keyLock.write {
            testKeyProvider = null
            isKeyWiped = false
        }
    }

    /**
     * Checks if the master key has been permanently wiped via Duress PIN.
     */
    fun isMasterKeyWiped(): Boolean = isKeyWiped

    /**
     * Checks if the master key currently exists in AndroidKeyStore (or test provider).
     */
    fun hasMasterKey(): Boolean {
        if (isKeyWiped) return false
        if (testKeyProvider != null) return true
        return try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
            keyStore.load(null)
            keyStore.containsAlias(KEY_ALIAS)
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Permanently deletes the AES-256 master key from hardware AndroidKeyStore (Duress wipe).
     * Once destroyed, all past encrypted data in the Room database is irreversibly unrecoverable.
     * Subsequent encryption/decryption calls will immediately fail closed.
     */
    fun deleteMasterKey(): Boolean {
        isKeyWiped = true
        return keyLock.write {
            var deleted = false
            try {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
                keyStore.load(null)
                if (keyStore.containsAlias(KEY_ALIAS)) {
                    keyStore.deleteEntry(KEY_ALIAS)
                    deleted = true
                }
            } catch (_: Throwable) {
                // AndroidKeyStore unavailable
            }
            if (testKeyProvider != null) {
                testKeyProvider = null
                deleted = true
            }
            deleted
        }
    }

    private fun getOrCreateSecretKey(): SecretKey {
        if (isKeyWiped) {
            throw IllegalStateException(
                "AndroidKeyStore master key was permanently destroyed by Duress wipe. Fail-closed."
            )
        }
        val provider = testKeyProvider
        if (provider != null) {
            enforceTestHookAllowed("testKeyProvider")
            return provider.invoke()
        }
        return try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
            keyStore.load(null)
            if (keyStore.containsAlias(KEY_ALIAS)) {
                (keyStore.getEntry(KEY_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey
            } else {
                synchronized(keyCreationLock) {
                    if (isKeyWiped) {
                        throw IllegalStateException(
                            "AndroidKeyStore master key was permanently destroyed by Duress wipe. Fail-closed."
                        )
                    }
                    keyStore.load(null)
                    if (keyStore.containsAlias(KEY_ALIAS)) {
                        (keyStore.getEntry(KEY_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey
                    } else {
                        generateMasterKey()
                    }
                }
            }
        } catch (_: Throwable) {
            // AndroidKeyStore unavailable — check injected test provider (JVM / Instrumentation tests only)
            val fallbackProvider = testKeyProvider
            if (fallbackProvider != null) {
                enforceTestHookAllowed("testKeyProvider")
                fallbackProvider.invoke()
            } else if (isKeyWiped) {
                throw IllegalStateException(
                    "AndroidKeyStore master key was permanently destroyed by Duress wipe. Fail-closed."
                )
            } else {
                throw IllegalStateException(
                    "AndroidKeyStore is unavailable and no test key provider was registered. Fail-closed."
                )
            }
        }
    }

    /**
     * Configuration parameters describing how the AndroidKeyStore AES-256-GCM master key is provisioned.
     */
    data class MasterKeyConfig(
        /**
         * KeyStore entry alias under which the master key is stored.
         */
        val alias: String,
        /**
         * Symmetric key length in bits (`256`).
         */
        val keySize: Int,
        /**
         * Allowed cipher block modes (typically `GCM`).
         */
        val blockModes: List<String>,
        /**
         * Allowed cipher padding schemes (typically `NoPadding`).
         */
        val encryptionPaddings: List<String>,
        /**
         * Whether StrongBox hardware security module backing is requested.
         */
        val useStrongBox: Boolean,
        /**
         * Whether key usage requires the device to be currently unlocked.
         */
        val unlockedDeviceRequired: Boolean
    )

    /**
     * Builds a [MasterKeyConfig] describing the AES-256-GCM master key specification for the given hardware flags.
     */
    fun getMasterKeyConfig(useStrongBox: Boolean, unlockedDeviceRequired: Boolean): MasterKeyConfig {
        return MasterKeyConfig(
            alias = KEY_ALIAS,
            keySize = 256,
            blockModes = listOf(KeyProperties.BLOCK_MODE_GCM),
            encryptionPaddings = listOf(KeyProperties.ENCRYPTION_PADDING_NONE),
            useStrongBox = useStrongBox,
            unlockedDeviceRequired = unlockedDeviceRequired
        )
    }

    /**
     * Generates AES-256 master key in hardware AndroidKeyStore:
     * 1. Attempts StrongBox HSM with setUnlockedDeviceRequired(true) on API 28+
     * 2. Falls back to standard TEE with setUnlockedDeviceRequired(true) if StrongBox is unavailable
     * 3. Falls back to standard TEE without unlocked requirement for legacy / unsupported devices
     */
    fun generateMasterKey(
        sdkInt: Int = android.os.Build.VERSION.SDK_INT,
        generator: (useStrongBox: Boolean, unlockedDeviceRequired: Boolean) -> SecretKey = { sb, udr ->
            generateKeyWithSpec(sb, udr)
        }
    ): SecretKey {
        if (sdkInt >= android.os.Build.VERSION_CODES.P) {
            // 1. Try hardware StrongBox HSM (Dedicated Security Chip / Titan M)
            try {
                return generator(true, true)
            } catch (_: Throwable) {
                // StrongBox not available on device hardware: proceed to standard TEE fallback
            }

            // 2. Try standard hardware TEE Keymaster with Unlocked Device requirement
            try {
                return generator(false, true)
            } catch (_: Throwable) {
                // If unlocked device required is not supported by OEM TEE implementation
            }
        }

        // 3. Fallback to standard hardware key without API 28+ constraints
        return generator(false, false)
    }

    private fun generateKeyWithSpec(useStrongBox: Boolean, unlockedDeviceRequired: Boolean): SecretKey {
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = buildKeyGenParameterSpec(useStrongBox, unlockedDeviceRequired)
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    /**
     * Builds KeyGenParameterSpec with StrongBox and UnlockedDevice options.
     */
    fun buildKeyGenParameterSpec(useStrongBox: Boolean, unlockedDeviceRequired: Boolean): KeyGenParameterSpec {
        val config = getMasterKeyConfig(useStrongBox, unlockedDeviceRequired)
        val builder = KeyGenParameterSpec.Builder(
            config.alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(config.keySize)

        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            if (config.useStrongBox) {
                builder.setIsStrongBoxBacked(true)
            }
            if (config.unlockedDeviceRequired) {
                builder.setUnlockedDeviceRequired(true)
            }
        }

        return builder.build()
    }

    /**
     * Computes the Additional Authenticated Data (AAD) for row-level and column-level binding:
     * table + "+" + id + "+" + column (if column is present), or table + "+" + id.
     */
    fun buildRowAad(table: String, id: String, column: String? = null): ByteArray {
        return if (column != null && column.isNotEmpty()) {
            "$table+$id+$column".toByteArray(Charsets.UTF_8)
        } else {
            "$table+$id".toByteArray(Charsets.UTF_8)
        }
    }

    /**
     * Decrypted database payload alongside the authenticated row/column metadata extracted from its envelope header.
     */
    data class DecryptedRow(
        /**
         * Decrypted plaintext bytes, or `null` if the input ciphertext was `null`.
         */
        val plaintext: ByteArray?,
        /**
         * Authenticated SQLite table name from the row-bound header, or `null` for unheaded payloads.
         */
        val table: String?,
        /**
         * Authenticated row primary key identifier from the header, or `null` for unheaded payloads.
         */
        val id: String?,
        /**
         * Authenticated column name from a v2 (`0x52`) header, or `null` for v1/unheaded payloads.
         */
        val column: String? = null
    )

    /**
     * Encrypts plaintext bytes with row-bound (and optionally column-bound) AAD:
     * If column is provided, uses v2 header:
     * `[MAGIC_ROW_BOUND_V2 1B (0x52)] + [tableLen 1B] + [table] + [idLen 2B] + [id] + [colLen 1B] + [column] + [IV 12B] + [Ciphertext + Tag 16B]`.
     * AAD = `table + "+" + id + "+" + column`.
     * Otherwise uses legacy v1 header:
     * `[MAGIC_ROW_BOUND 1B (0x51)] + [tableLen 1B] + [table] + [idLen 2B] + [id] + [IV 12B] + [Ciphertext + Tag 16B]`.
     * AAD = `table + "+" + id`.
     */
    fun encrypt(plaintext: ByteArray?, table: String, id: String, column: String? = null): ByteArray? {
        if (plaintext == null) return null
        val (ciphertext, iv) = keyLock.read {
            val secretKey = getOrCreateSecretKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val aad = buildRowAad(table, id, column)
            cipher.updateAAD(aad)
            cipher.doFinal(plaintext) to cipher.iv
        }

        val tableBytes = table.toByteArray(Charsets.UTF_8)
        val idBytes = id.toByteArray(Charsets.UTF_8)
        require(tableBytes.size <= 255) { "Table name too long (${tableBytes.size} bytes > 255)" }
        require(idBytes.size <= 65535) { "Row ID too long (${idBytes.size} bytes > 65535)" }

        if (column != null && column.isNotEmpty()) {
            val colBytes = column.toByteArray(Charsets.UTF_8)
            require(colBytes.size <= 255) { "Column name too long (${colBytes.size} bytes > 255)" }
            val totalSize = 1 + 1 + tableBytes.size + 2 + idBytes.size + 1 + colBytes.size + iv.size + ciphertext.size
            val out = ByteArray(totalSize)
            var idx = 0
            out[idx++] = MAGIC_ROW_BOUND_V2
            out[idx++] = tableBytes.size.toByte()
            System.arraycopy(tableBytes, 0, out, idx, tableBytes.size)
            idx += tableBytes.size
            out[idx++] = ((idBytes.size ushr 8) and 0xFF).toByte()
            out[idx++] = (idBytes.size and 0xFF).toByte()
            System.arraycopy(idBytes, 0, out, idx, idBytes.size)
            idx += idBytes.size
            out[idx++] = colBytes.size.toByte()
            System.arraycopy(colBytes, 0, out, idx, colBytes.size)
            idx += colBytes.size
            System.arraycopy(iv, 0, out, idx, iv.size)
            idx += iv.size
            System.arraycopy(ciphertext, 0, out, idx, ciphertext.size)
            return out
        } else {
            val totalSize = 1 + 1 + tableBytes.size + 2 + idBytes.size + iv.size + ciphertext.size
            val out = ByteArray(totalSize)
            var idx = 0
            out[idx++] = MAGIC_ROW_BOUND
            out[idx++] = tableBytes.size.toByte()
            System.arraycopy(tableBytes, 0, out, idx, tableBytes.size)
            idx += tableBytes.size
            out[idx++] = ((idBytes.size ushr 8) and 0xFF).toByte()
            out[idx++] = (idBytes.size and 0xFF).toByte()
            System.arraycopy(idBytes, 0, out, idx, idBytes.size)
            idx += idBytes.size
            System.arraycopy(iv, 0, out, idx, iv.size)
            idx += iv.size
            System.arraycopy(ciphertext, 0, out, idx, ciphertext.size)
            return out
        }
    }

    /**
     * Encrypts plaintext bytes with optional AAD.
     * If aad contains "table+id+column" or "table+id", row/column-bound format is used.
     * Otherwise standard `[IV 12B] + [Ciphertext + Tag 16B]` is produced.
     */
    fun encrypt(plaintext: ByteArray?, aad: ByteArray? = null): ByteArray? {
        if (plaintext == null) return null
        if (aad != null && aad.isNotEmpty()) {
            val aadStr = String(aad, Charsets.UTF_8)
            val parts = aadStr.split('+', limit = 3)
            if (parts.size == 3) {
                return encrypt(plaintext, parts[0], parts[1], parts[2])
            } else if (parts.size == 2) {
                return encrypt(plaintext, parts[0], parts[1])
            }
        }
        return keyLock.read {
            val secretKey = getOrCreateSecretKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            var iv: ByteArray
            do {
                iv = CryptoUtils.secureRandomBytes(GCM_IV_LENGTH_BYTES)
            } while (iv[0] == MAGIC_ROW_BOUND || iv[0] == MAGIC_ROW_BOUND_V2)
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec)
            if (aad != null && aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            val ciphertext = cipher.doFinal(plaintext)
            val result = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, result, 0, iv.size)
            System.arraycopy(ciphertext, 0, result, iv.size, ciphertext.size)
            result
        }
    }

    /**
     * Decrypts ciphertext and validates strict MAGIC_ROW_BOUND_V2 (0x52) row+column AAD binding.
     * Blocks any downgrade to legacy v1 (0x51) or unheaded raw ciphertext.
     * Enforces fail-closed behavior: never returns raw input on authentication failure.
     */
    fun decryptRowBoundV2(
        encrypted: ByteArray?,
        expectedTable: String? = null,
        expectedId: String? = null,
        expectedColumn: String? = null
    ): DecryptedRow = decryptWithRowMetadata(
        encrypted = encrypted,
        expectedTable = expectedTable,
        expectedId = expectedId,
        expectedColumn = expectedColumn,
        requireV2 = true
    )

    /**
     * Decrypts ciphertext and extracts row and column metadata (table, id, column) from header if present.
     * When [requireV2] is true (or [expectedColumn] is non-null), enforces MAGIC_ROW_BOUND_V2 (0x52)
     * strictly and blocks downgrade to legacy v1 (0x51) or raw unheaded ciphertext.
     * Enforces fail-closed behavior: never returns raw input on authentication failure.
     */
    fun decryptWithRowMetadata(
        encrypted: ByteArray?,
        expectedTable: String? = null,
        expectedId: String? = null,
        expectedColumn: String? = null,
        requireV2: Boolean = false
    ): DecryptedRow {
        if (encrypted == null) return DecryptedRow(null, null, null, null)
        if (encrypted.isEmpty()) {
            throw IllegalArgumentException("Ciphertext is empty")
        }

        val strictV2 = requireV2 || (expectedColumn != null)

        return keyLock.read {
            decryptWithRowMetadataLocked(encrypted, expectedTable, expectedId, expectedColumn, strictV2)
        }
    }

    private fun decryptWithRowMetadataLocked(
        encrypted: ByteArray,
        expectedTable: String?,
        expectedId: String?,
        expectedColumn: String?,
        strictV2: Boolean
    ): DecryptedRow {

        if (encrypted[0] == MAGIC_ROW_BOUND_V2 && encrypted.size >= 1 + 1 + 2 + 1 + GCM_IV_LENGTH_BYTES + 16) {
            try {
                var offset = 1
                val tableLen = encrypted[offset++].toInt() and 0xFF
                if (offset + tableLen > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound v2 header: table length exceeds payload")
                }
                val table = String(encrypted, offset, tableLen, Charsets.UTF_8)
                offset += tableLen

                if (offset + 2 > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound v2 header: id length truncated")
                }
                val idLen = ((encrypted[offset++].toInt() and 0xFF) shl 8) or (encrypted[offset++].toInt() and 0xFF)
                if (offset + idLen > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound v2 header: id exceeds payload")
                }
                val id = String(encrypted, offset, idLen, Charsets.UTF_8)
                offset += idLen

                if (offset + 1 > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound v2 header: column length truncated")
                }
                val colLen = encrypted[offset++].toInt() and 0xFF
                if (colLen <= 0) {
                    throw AEADBadTagException("Malformed row-bound v2 header: column must be non-empty")
                }
                if (offset + colLen + GCM_IV_LENGTH_BYTES + 16 > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound v2 header: ciphertext payload truncated")
                }
                val column = String(encrypted, offset, colLen, Charsets.UTF_8)
                offset += colLen

                if (expectedTable != null && table != expectedTable) {
                    throw AEADBadTagException("Table mismatch: expected $expectedTable but found $table")
                }
                if (expectedId != null && id != expectedId) {
                    throw AEADBadTagException("Row ID mismatch: expected $expectedId but found $id")
                }
                if (expectedColumn != null && column != expectedColumn) {
                    throw AEADBadTagException("Column mismatch: expected $expectedColumn but found $column")
                }

                val aad = buildRowAad(table, id, column)
                val secretKey = getOrCreateSecretKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted, offset, GCM_IV_LENGTH_BYTES)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
                cipher.updateAAD(aad)
                val cipherOffset = offset + GCM_IV_LENGTH_BYTES
                val plain = cipher.doFinal(encrypted, cipherOffset, encrypted.size - cipherOffset)
                return DecryptedRow(plain, table, id, column)
            } catch (e: Exception) {
                if (!strictV2 && expectedTable == null && expectedId == null) {
                    val fallback = tryDecryptRaw(encrypted, expectedTable, expectedId, expectedColumn)
                    if (fallback != null) return fallback
                }
                throw e
            }
        } else if (encrypted[0] == MAGIC_ROW_BOUND && encrypted.size >= 1 + 1 + 2 + GCM_IV_LENGTH_BYTES + 16) {
            if (strictV2) {
                throw AEADBadTagException(
                    "Downgrade blocked: ciphertext uses legacy MAGIC_ROW_BOUND v1 (0x51), " +
                    "but strict MAGIC_ROW_BOUND_V2 (0x52) with table+id+column AAD is required"
                )
            }
            try {
                var offset = 1
                val tableLen = encrypted[offset++].toInt() and 0xFF
                if (offset + tableLen > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound header: table length exceeds payload")
                }
                val table = String(encrypted, offset, tableLen, Charsets.UTF_8)
                offset += tableLen

                if (offset + 2 > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound header: id length truncated")
                }
                val idLen = ((encrypted[offset++].toInt() and 0xFF) shl 8) or (encrypted[offset++].toInt() and 0xFF)
                if (offset + idLen + GCM_IV_LENGTH_BYTES + 16 > encrypted.size) {
                    throw IllegalArgumentException("Malformed row-bound header: ciphertext payload truncated")
                }
                val id = String(encrypted, offset, idLen, Charsets.UTF_8)
                offset += idLen

                if (expectedTable != null && table != expectedTable) {
                    throw AEADBadTagException("Table mismatch: expected $expectedTable but found $table")
                }
                if (expectedId != null && id != expectedId) {
                    throw AEADBadTagException("Row ID mismatch: expected $expectedId but found $id")
                }

                val aad = buildRowAad(table, id)
                val secretKey = getOrCreateSecretKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted, offset, GCM_IV_LENGTH_BYTES)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
                cipher.updateAAD(aad)
                val cipherOffset = offset + GCM_IV_LENGTH_BYTES
                val plain = cipher.doFinal(encrypted, cipherOffset, encrypted.size - cipherOffset)
                return DecryptedRow(plain, table, id, null)
            } catch (e: Exception) {
                if (expectedTable == null && expectedId == null) {
                    val fallback = tryDecryptRaw(encrypted, expectedTable, expectedId, expectedColumn)
                    if (fallback != null) return fallback
                }
                throw e
            }
        } else {
            if (strictV2 || expectedTable != null || expectedId != null) {
                throw AEADBadTagException(
                    "Downgrade blocked: ciphertext lacks required MAGIC_ROW_BOUND_V2 (0x52) header " +
                    "for table=$expectedTable, id=$expectedId, column=$expectedColumn"
                )
            }
            if (encrypted.size < GCM_IV_LENGTH_BYTES + 16) {
                throw IllegalArgumentException("Ciphertext too short (${encrypted.size} bytes) for IV and GCM tag")
            }
            val secretKey = getOrCreateSecretKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted, 0, GCM_IV_LENGTH_BYTES)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
            val plain = cipher.doFinal(encrypted, GCM_IV_LENGTH_BYTES, encrypted.size - GCM_IV_LENGTH_BYTES)
            return DecryptedRow(plain, null, null, null)
        }
    }

private fun tryDecryptRaw(
    encrypted: ByteArray,
    expectedTable: String?,
    expectedId: String?,
    expectedColumn: String?
): DecryptedRow? {
    if (expectedTable != null || expectedId != null || expectedColumn != null) return null
    if (encrypted.size < GCM_IV_LENGTH_BYTES + 16) return null
    return try {
        keyLock.read {
            val secretKey = getOrCreateSecretKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted, 0, GCM_IV_LENGTH_BYTES)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
            val plain = cipher.doFinal(encrypted, GCM_IV_LENGTH_BYTES, encrypted.size - GCM_IV_LENGTH_BYTES)
            DecryptedRow(plain, null, null, null)
        }
    } catch (_: Throwable) {
        null
    }
}

    /**
     * Decrypts row-bound ciphertext and validates expected table, row ID, and column.
     */
    fun decrypt(encrypted: ByteArray?, table: String, id: String, column: String? = null): ByteArray? {
        if (encrypted == null) return null
        return decryptWithRowMetadata(
            encrypted = encrypted,
            expectedTable = table,
            expectedId = id,
            expectedColumn = column,
            requireV2 = (column != null)
        ).plaintext
    }

    /**
     * Decrypts ciphertext with optional AAD.
     */
    fun decrypt(encrypted: ByteArray?, aad: ByteArray? = null): ByteArray? {
        if (encrypted == null) return null
        if (aad != null && aad.isNotEmpty()) {
            val aadStr = String(aad, Charsets.UTF_8)
            val parts = aadStr.split('+', limit = 3)
            if (parts.size == 3) {
                return decrypt(encrypted, parts[0], parts[1], parts[2])
            } else if (parts.size == 2) {
                return decrypt(encrypted, parts[0], parts[1])
            }
            if (encrypted.size < GCM_IV_LENGTH_BYTES + 16) {
                throw IllegalArgumentException("Ciphertext too short for IV and GCM tag")
            }
            return keyLock.read {
                val secretKey = getOrCreateSecretKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted, 0, GCM_IV_LENGTH_BYTES)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
                cipher.updateAAD(aad)
                cipher.doFinal(encrypted, GCM_IV_LENGTH_BYTES, encrypted.size - GCM_IV_LENGTH_BYTES)
            }
        }
        return decryptWithRowMetadata(encrypted).plaintext
    }

    /**
     * Encrypts a UTF-8 String with row-bound (and optionally column-bound) AAD.
     */
    fun encryptString(plaintext: String?, table: String, id: String, column: String? = null): String? {
        if (plaintext == null) return null
        val enc = encrypt(plaintext.toByteArray(Charsets.UTF_8), table, id, column) ?: return null
        return CryptoUtils.toHex(enc)
    }

    /**
     * Decrypts a hex-encoded row-bound (and optionally column-bound) string.
     */
    fun decryptString(ciphertextHex: String?, table: String, id: String, column: String? = null): String? {
        if (ciphertextHex == null) return null
        val bytes = CryptoUtils.fromHex(ciphertextHex)
        val dec = decrypt(bytes, table, id, column) ?: return null
        return String(dec, Charsets.UTF_8)
    }

    /**
     * Encrypts a UTF-8 String into a hex-encoded string of the encrypted bytes.
     */
    fun encryptString(plaintext: String?, aad: ByteArray? = null): String? {
        if (plaintext == null) return null
        val encrypted = encrypt(plaintext.toByteArray(Charsets.UTF_8), aad) ?: return null
        return CryptoUtils.toHex(encrypted)
    }

    /**
     * Decrypts a hex-encoded ciphertext string into the original UTF-8 String.
     */
    fun decryptString(ciphertextHex: String?, aad: ByteArray? = null): String? {
        if (ciphertextHex == null) return null
        val bytes = CryptoUtils.fromHex(ciphertextHex)
        val decrypted = decrypt(bytes, aad) ?: return null
        return String(decrypted, Charsets.UTF_8)
    }

    /**
     * Encrypts a 64-bit Long into a hex-encoded string of the encrypted bytes with row/column binding.
     */
    fun encryptLong(value: Long, table: String, id: String, column: String): String {
        val buf = java.nio.ByteBuffer.allocate(8).putLong(value).array()
        val enc = encrypt(buf, table, id, column) ?: throw IllegalStateException("Encryption failed")
        return CryptoUtils.toHex(enc)
    }

    /**
     * Decrypts a hex-encoded ciphertext string into the original 64-bit Long with row/column binding.
     */
    fun decryptLong(ciphertextHex: String?, table: String, id: String, column: String): Long? {
        if (ciphertextHex == null) return null
        val bytes = CryptoUtils.fromHex(ciphertextHex)
        val dec = decrypt(bytes, table, id, column) ?: return null
        return java.nio.ByteBuffer.wrap(dec).long
    }
}
