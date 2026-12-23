package dz.mobileshield.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import dz.mobileshield.core.model.RiskSeverity

// Shield Emerald Protection Palette
val EmeraldPrimaryLight = Color(0xFF0B6E4F)
val EmeraldOnPrimaryLight = Color(0xFFFFFFFF)
val EmeraldContainerLight = Color(0xFFC8F7E2)
val EmeraldOnContainerLight = Color(0xFF002114)

val EmeraldPrimaryDark = Color(0xFF53DBA6)
val EmeraldOnPrimaryDark = Color(0xFF003825)
val EmeraldContainerDark = Color(0xFF005138)
val EmeraldOnContainerDark = Color(0xFF74F8C1)

val RiskCriticalColor = Color(0xFFD32F2F)
val RiskHighColor = Color(0xFFE65100)
val RiskMediumColor = Color(0xFFF9A825)
val RiskLowColor = Color(0xFF1976D2)
val RiskCleanColor = Color(0xFF0B6E4F)

private val DarkColors = darkColorScheme(
    primary = EmeraldPrimaryDark,
    onPrimary = EmeraldOnPrimaryDark,
    primaryContainer = EmeraldContainerDark,
    onPrimaryContainer = EmeraldOnContainerDark,
    secondary = Color(0xFF8CD5B8),
    onSecondary = Color(0xFF003827),
    background = Color(0xFF0D1412),
    onBackground = Color(0xFFE0E4E1),
    surface = Color(0xFF121B18),
    onSurface = Color(0xFFE0E4E1),
    surfaceVariant = Color(0xFF1D2A25),
    onSurfaceVariant = Color(0xFFBFC9C3)
)

private val LightColors = lightColorScheme(
    primary = EmeraldPrimaryLight,
    onPrimary = EmeraldOnPrimaryLight,
    primaryContainer = EmeraldContainerLight,
    onPrimaryContainer = EmeraldOnContainerLight,
    secondary = Color(0xFF3E6857),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF5F9F7),
    onBackground = Color(0xFF161D1A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF161D1A),
    surfaceVariant = Color(0xFFE1ECE7),
    onSurfaceVariant = Color(0xFF3F4944)
)

val ShieldTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 24.sp,
        lineHeight = 32.sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 19.sp,
        lineHeight = 26.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 19.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
)

fun severityColor(severity: RiskSeverity): Color = when (severity) {
    RiskSeverity.CRITICAL -> RiskCriticalColor
    RiskSeverity.HIGH -> RiskHighColor
    RiskSeverity.MEDIUM -> RiskMediumColor
    RiskSeverity.LOW -> RiskLowColor
    RiskSeverity.CLEAN -> RiskCleanColor
}

@Composable
fun DzMobileShieldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colors = if (darkTheme) DarkColors else LightColors
    MaterialTheme(
        colorScheme = colors,
        typography = ShieldTypography,
        content = content
    )
}
