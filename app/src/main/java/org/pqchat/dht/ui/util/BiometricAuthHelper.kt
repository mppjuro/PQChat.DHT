package org.pqchat.dht.ui.util

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Helper for biometric and device-credential authentication in PQChat.
 *
 * The unlock gate is bound to a hardware-backed Android Keystore key that requires user
 * authentication for every use. The prompt is shown with a [BiometricPrompt.CryptoObject] and a
 * successful callback only unlocks the application after the authenticated cipher has completed a
 * real AES-256-GCM operation, so the gate cannot be bypassed by hooking the callback alone.
 */
object BiometricAuthHelper {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val GATE_KEY_ALIAS = "pqchat_biometric_gate_v1"
    private const val GATE_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GATE_KEY_BITS = 256
    private val GATE_CHALLENGE = "PQChat_Biometric_Gate_V1".toByteArray(Charsets.UTF_8)

    /** Authenticators usable with a [BiometricPrompt.CryptoObject] on the running API level. */
    private val authenticators: Int
        get() = allowedAuthenticatorsForSdk(Build.VERSION.SDK_INT)

    internal fun allowedAuthenticatorsForSdk(sdkInt: Int): Int = if (sdkInt >= Build.VERSION_CODES.R) {
        BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
    } else {
        BiometricManager.Authenticators.BIOMETRIC_STRONG
    }

    /**
     * Checks if biometric or device credential (PIN/pattern) authentication is configured and available.
     */
    fun canAuthenticate(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Prompts the user with biometric authentication (or device credential fallback on API 30+).
     *
     * [onSuccess] is invoked only after the Keystore-backed cipher released by the prompt has
     * successfully encrypted a fixed challenge, proving that user authentication occurred.
     */
    fun authenticate(
        activity: FragmentActivity,
        title: String = "PQChat DHT",
        subtitle: String = "Confirm your identity to unlock application",
        onSuccess: () -> Unit,
        onError: (errorCode: Int, errString: CharSequence) -> Unit = { _, _ -> }
    ) {
        val cipher = try {
            initGateCipher()
        } catch (_: java.security.GeneralSecurityException) {
            onError(BiometricPrompt.ERROR_HW_UNAVAILABLE, "Secure authentication key is unavailable")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    val authenticatedCipher = result.cryptoObject?.cipher
                    val proven = try {
                        if (authenticatedCipher != null) {
                            val proof = authenticatedCipher.doFinal(GATE_CHALLENGE)
                            try {
                                proof.isNotEmpty()
                            } finally {
                                proof.fill(0)
                            }
                        } else {
                            false
                        }
                    } catch (_: java.security.GeneralSecurityException) {
                        false
                    }
                    if (proven) {
                        onSuccess()
                    } else {
                        onError(BiometricPrompt.ERROR_VENDOR, "Authentication could not be verified")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    onError(errorCode, errString)
                }
            }
        )

        val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(authenticators)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            promptInfoBuilder.setNegativeButtonText("Cancel")
        }

        prompt.authenticate(promptInfoBuilder.build(), BiometricPrompt.CryptoObject(cipher))
    }

    /**
     * Deletes the biometric gate key from Android Keystore if present.
     */
    fun deleteGateKey() {
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(GATE_KEY_ALIAS)) {
            keyStore.deleteEntry(GATE_KEY_ALIAS)
        }
    }

    private fun initGateCipher(): Cipher = try {
        newEncryptCipher(getOrCreateGateKey())
    } catch (_: KeyPermanentlyInvalidatedException) {
        recreateGateCipher()
    } catch (_: UnrecoverableKeyException) {
        recreateGateCipher()
    } catch (_: InvalidKeyException) {
        recreateGateCipher()
    }

    private fun recreateGateCipher(): Cipher {
        deleteGateKey()
        return newEncryptCipher(getOrCreateGateKey())
    }

    private fun newEncryptCipher(key: SecretKey): Cipher {
        val cipher = Cipher.getInstance(GATE_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher
    }

    private fun loadKeyStore(): KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    private fun getOrCreateGateKey(): SecretKey {
        val keyStore = loadKeyStore()
        (keyStore.getKey(GATE_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val builder = KeyGenParameterSpec.Builder(
            GATE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(GATE_KEY_BITS)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        generator.init(builder.build())
        return generator.generateKey()
    }
}
