package org.pqchat.dht.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import org.pqchat.dht.data.settings.ThemeMode

// Dark Cyber Palette
/** Primary dark-theme canvas background color. */
val DarkBackground = Color(0xFF090D16)
/** Primary dark-theme elevated surface color. */
val DarkSurface = Color(0xFF111726)
/** Secondary dark-theme card and container surface color. */
val DarkSurfaceVariant = Color(0xFF192338)
/** High-contrast cyan accent color used in dark mode. */
val NeonCyan = Color(0xFF00E5FF)
/** High-contrast green accent indicating verified or healthy states. */
val ElectricGreen = Color(0xFF00E676)
/** Violet accent color associated with cryptographic and Poisson noise UI elements. */
val CryptoPurple = Color(0xFF7C4DFF)
/** Amber warning accent color for degraded or unverified states. */
val AmberWarning = Color(0xFFFFB300)
/** Crimson danger accent color for destructive actions, duress, or errors. */
val CrimsonDanger = Color(0xFFFF1744)
/** Primary high-contrast foreground text color in dark mode. */
val TextPrimary = Color(0xFFECEFF4)
/** Muted secondary text color in dark mode. */
val TextSecondary = Color(0xFF8F9BB3)
/** Translucent cyan border tint used for dark-mode glassmorphic cards. */
val BorderGlass = Color(0x3300E5FF)

// Light Cyber-Clean Palette

/** Primary light-theme canvas background color. */
val LightBackground = Color(0xFFF3F6FA)
/** Primary light-theme elevated surface color. */
val LightSurface = Color(0xFFFFFFFF)
/** Secondary light-theme card and container surface color. */
val LightSurfaceVariant = Color(0xFFE5ECF6)
/** Primary teal accent color used in light mode. */
val LightPrimary = Color(0xFF00838F)
/** Secondary green-teal accent color used in light mode. */
val LightSecondary = Color(0xFF00897B)
/** Primary high-contrast foreground text color in light mode. */
val LightTextPrimary = Color(0xFF101726)
/** Muted secondary text color in light mode. */
val LightTextSecondary = Color(0xFF55657E)
/** Translucent teal border tint used for light-mode glassmorphic cards. */
val LightBorderGlass = Color(0x2200838F)

/**
 * Semantic color palette provided via [LocalAppColors] for custom theme-aware Compose components.
 *
 * @property background Root screen background color.
 * @property surface Elevated container surface color.
 * @property surfaceVariant Subtle nested container background color.
 * @property primary Primary interactive accent color.
 * @property secondary Secondary accent color for status highlights.
 * @property textPrimary High-emphasis text color.
 * @property textSecondary Low-emphasis or caption text color.
 * @property border Translucent border color for outlined cards.
 * @property isDark `true` when the active palette is dark mode.
 */
data class AppColors(
    val background: Color,
    val surface: Color,
    val surfaceVariant: Color,
    val primary: Color,
    val secondary: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val border: Color,
    val isDark: Boolean
)

/** CompositionLocal providing the active [AppColors] palette throughout the Compose tree. */
val LocalAppColors = staticCompositionLocalOf {
    AppColors(
        background = DarkBackground,
        surface = DarkSurface,
        surfaceVariant = DarkSurfaceVariant,
        primary = NeonCyan,
        secondary = ElectricGreen,
        textPrimary = TextPrimary,
        textSecondary = TextSecondary,
        border = BorderGlass,
        isDark = true
    )
}

/** Material 3 typography scale configured for PQChat screens and monospace labels. */
val CyberTypography = Typography(
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 22.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp
    )
)

private val DarkColorScheme = darkColorScheme(
    primary = NeonCyan,
    onPrimary = Color.Black,
    primaryContainer = DarkSurfaceVariant,
    onPrimaryContainer = NeonCyan,
    secondary = ElectricGreen,
    onSecondary = Color.Black,
    tertiary = CryptoPurple,
    background = DarkBackground,
    surface = DarkSurface,
    surfaceVariant = DarkSurfaceVariant,
    onBackground = TextPrimary,
    onSurface = TextPrimary,
    onSurfaceVariant = TextSecondary,
    outline = BorderGlass
)

private val LightColorScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = Color.White,
    primaryContainer = LightSurfaceVariant,
    onPrimaryContainer = LightPrimary,
    secondary = LightSecondary,
    onSecondary = Color.White,
    tertiary = CryptoPurple,
    background = LightBackground,
    surface = LightSurface,
    surfaceVariant = LightSurfaceVariant,
    onBackground = LightTextPrimary,
    onSurface = LightTextPrimary,
    onSurfaceVariant = LightTextSecondary,
    outline = LightBorderGlass
)

/**
 * Root Material 3 theme wrapper providing [LocalAppColors], [MaterialTheme] color scheme,
 * and [CyberTypography] according to the selected [themeMode].
 *
 * @param themeMode User-selected theme preference (`SYSTEM`, `DARK`, or `LIGHT`).
 * @param content Composable hierarchy rendered within the theme.
 */
@Composable
fun PQChatTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit
) {
    val systemInDark = isSystemInDarkTheme()
    val isDark = when (themeMode) {
        ThemeMode.SYSTEM -> systemInDark
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
    }

    val appColors = if (isDark) {
        AppColors(
            background = DarkBackground,
            surface = DarkSurface,
            surfaceVariant = DarkSurfaceVariant,
            primary = NeonCyan,
            secondary = ElectricGreen,
            textPrimary = TextPrimary,
            textSecondary = TextSecondary,
            border = BorderGlass,
            isDark = true
        )
    } else {
        AppColors(
            background = LightBackground,
            surface = LightSurface,
            surfaceVariant = LightSurfaceVariant,
            primary = LightPrimary,
            secondary = LightSecondary,
            textPrimary = LightTextPrimary,
            textSecondary = LightTextSecondary,
            border = LightBorderGlass,
            isDark = false
        )
    }

    CompositionLocalProvider(LocalAppColors provides appColors) {
        MaterialTheme(
            colorScheme = if (isDark) DarkColorScheme else LightColorScheme,
            typography = CyberTypography,
            content = content
        )
    }
}
