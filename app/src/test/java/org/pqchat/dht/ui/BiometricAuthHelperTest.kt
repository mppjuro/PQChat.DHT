package org.pqchat.dht.ui

import android.os.Build
import androidx.biometric.BiometricManager
import org.junit.Assert.assertEquals
import org.junit.Test
import org.pqchat.dht.ui.util.BiometricAuthHelper

class BiometricAuthHelperTest {

    @Test
    fun allowedAuthenticatorsForSdkUsesStrongBiometricBelowApi30() {
        val expected = BiometricManager.Authenticators.BIOMETRIC_STRONG
        assertEquals(expected, BiometricAuthHelper.allowedAuthenticatorsForSdk(Build.VERSION_CODES.O))
        assertEquals(expected, BiometricAuthHelper.allowedAuthenticatorsForSdk(Build.VERSION_CODES.Q))
    }

    @Test
    fun allowedAuthenticatorsForSdkIncludesDeviceCredentialOnApi30Plus() {
        val expected = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        assertEquals(expected, BiometricAuthHelper.allowedAuthenticatorsForSdk(Build.VERSION_CODES.R))
        assertEquals(expected, BiometricAuthHelper.allowedAuthenticatorsForSdk(Build.VERSION_CODES.UPSIDE_DOWN_CAKE))
    }
}
