package com.emicolabs.vault.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.emicolabs.vault.state.ThemeMode

// Exact Truster / Vault Palette Tokens
object VaultColors {
    // Light Mode (Slate + Indigo)
    val Slate50 = Color(0xFFF8FAFC)
    val Slate100 = Color(0xFFF1F5F9)
    val Slate200 = Color(0xFFE2E8F0)
    val Slate400 = Color(0xFF94A3B8)
    val Slate500 = Color(0xFF64748B)
    val Slate700 = Color(0xFF334155)
    val Slate900 = Color(0xFF0F172A)

    val Indigo50 = Color(0xFFEEF2FF)
    val Indigo100 = Color(0xFFE0E7FF)
    val Indigo600 = Color(0xFF4F46E5)
    val Indigo700 = Color(0xFF4338CA)

    // Dark Mode (Pure Neutral matching Truster dark:bg-neutral-950 / 900 / 800 / 100)
    val Neutral950 = Color(0xFF0A0A0A)
    val Neutral900 = Color(0xFF171717)
    val Neutral800 = Color(0xFF262626)
    val Neutral700 = Color(0xFF404040)
    val Neutral500 = Color(0xFF737373)
    val Neutral400 = Color(0xFFA3A3A3)
    val Neutral200 = Color(0xFFE5E5E5)
    val Neutral100 = Color(0xFFF5F5F5)

    // Semantic Status Accents
    val Emerald50 = Color(0xFFECFDF5)
    val Emerald200 = Color(0xFFA7F3D0)
    val Emerald500 = Color(0xFF10B981)
    val Emerald700 = Color(0xFF047857)
    val Emerald300 = Color(0xFF6EE7B7)

    val Amber50 = Color(0xFFFFFBEB)
    val Amber200 = Color(0xFFFDE68A)
    val Amber500 = Color(0xFFF59E0B)
    val Amber700 = Color(0xFFB45309)
    val Amber300 = Color(0xFFFCD34D)

    val Rose50 = Color(0xFFFFF1F2)
    val Rose200 = Color(0xFFFECDD3)
    val Rose600 = Color(0xFFE11D48)
    val Rose700 = Color(0xFFBE123C)
    val Rose300 = Color(0xFFFDA4AF)
}

data class VaultExtendedColors(
    val isDark: Boolean,
    val pageBg: Color,
    val cardBg: Color,
    val subtleBg: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val primaryBtnBg: Color,
    val primaryBtnText: Color,
    val accentBg: Color,
    val accentText: Color,
    val emeraldBg: Color,
    val emeraldBorder: Color,
    val emeraldText: Color,
    val amberBg: Color,
    val amberBorder: Color,
    val amberText: Color,
    val roseBg: Color,
    val roseBorder: Color,
    val roseText: Color,
)

private val LightExtended = VaultExtendedColors(
    isDark = false,
    pageBg = VaultColors.Slate50,
    cardBg = Color.White,
    subtleBg = VaultColors.Slate100,
    border = VaultColors.Slate200,
    textPrimary = VaultColors.Slate900,
    textSecondary = VaultColors.Slate500,
    textMuted = VaultColors.Slate400,
    primaryBtnBg = VaultColors.Indigo600,
    primaryBtnText = Color.White,
    accentBg = VaultColors.Indigo50,
    accentText = VaultColors.Indigo700,
    emeraldBg = VaultColors.Emerald50,
    emeraldBorder = VaultColors.Emerald200,
    emeraldText = VaultColors.Emerald700,
    amberBg = VaultColors.Amber50,
    amberBorder = VaultColors.Amber200,
    amberText = VaultColors.Amber700,
    roseBg = VaultColors.Rose50,
    roseBorder = VaultColors.Rose200,
    roseText = VaultColors.Rose700,
)

private val DarkExtended = VaultExtendedColors(
    isDark = true,
    pageBg = VaultColors.Neutral950,
    cardBg = VaultColors.Neutral900,
    subtleBg = VaultColors.Neutral800,
    border = VaultColors.Neutral800,
    textPrimary = VaultColors.Neutral100,
    textSecondary = VaultColors.Neutral400,
    textMuted = VaultColors.Neutral500,
    primaryBtnBg = VaultColors.Neutral100,
    primaryBtnText = VaultColors.Neutral950,
    accentBg = VaultColors.Neutral800,
    accentText = VaultColors.Neutral100,
    emeraldBg = VaultColors.Emerald500.copy(alpha = 0.14f),
    emeraldBorder = VaultColors.Emerald500.copy(alpha = 0.35f),
    emeraldText = VaultColors.Emerald300,
    amberBg = VaultColors.Amber500.copy(alpha = 0.14f),
    amberBorder = VaultColors.Amber500.copy(alpha = 0.35f),
    amberText = VaultColors.Amber300,
    roseBg = VaultColors.Rose600.copy(alpha = 0.14f),
    roseBorder = VaultColors.Rose600.copy(alpha = 0.35f),
    roseText = VaultColors.Rose300,
)

val LocalVaultColors = staticCompositionLocalOf { LightExtended }
val LocalSuppressBackgroundLock = staticCompositionLocalOf<() -> Unit> { {} }

@Composable
fun VaultTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit,
) {
    val isDark = when (themeMode) {
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val ext = if (isDark) DarkExtended else LightExtended
    val scheme = if (isDark) {
        darkColorScheme(
            primary = VaultColors.Neutral100,
            onPrimary = VaultColors.Neutral950,
            background = VaultColors.Neutral950,
            onBackground = VaultColors.Neutral100,
            surface = VaultColors.Neutral900,
            onSurface = VaultColors.Neutral100,
            surfaceVariant = VaultColors.Neutral800,
            onSurfaceVariant = VaultColors.Neutral400,
            outline = VaultColors.Neutral700,
            error = VaultColors.Rose300,
        )
    } else {
        lightColorScheme(
            primary = VaultColors.Indigo600,
            onPrimary = Color.White,
            background = VaultColors.Slate50,
            onBackground = VaultColors.Slate900,
            surface = Color.White,
            onSurface = VaultColors.Slate900,
            surfaceVariant = VaultColors.Slate100,
            onSurfaceVariant = VaultColors.Slate500,
            outline = VaultColors.Slate200,
            error = VaultColors.Rose600,
        )
    }

    CompositionLocalProvider(LocalVaultColors provides ext) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

@Composable
fun VaultCard(
    modifier: Modifier = Modifier,
    padding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = LocalVaultColors.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = c.cardBg,
        border = BorderStroke(1.dp, c.border),
        shadowElevation = if (c.isDark) 0.dp else 1.dp,
    ) {
        Column(modifier = Modifier.padding(padding), content = content)
    }
}

@Composable
fun VaultPill(
    text: String,
    bg: Color,
    border: Color,
    textColor: Color,
    mono: Boolean = false,
) {
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            color = textColor,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
        )
    }
}

@Composable
fun VaultPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: (@Composable () -> Unit)? = null,
) {
    val c = LocalVaultColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = c.primaryBtnBg,
            contentColor = c.primaryBtnText,
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 11.dp),
    ) {
        if (icon != null) {
            icon()
            Spacer(Modifier.width(8.dp))
        }
        Text(text, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
    }
}

@Composable
fun VaultOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    tint: Color? = null,
    icon: (@Composable () -> Unit)? = null,
) {
    val c = LocalVaultColors.current
    val fg = tint ?: c.textPrimary
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, tint?.copy(alpha = 0.4f) ?: c.border),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = fg),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
    ) {
        if (icon != null) {
            icon()
            Spacer(Modifier.width(6.dp))
        }
        Text(text, fontWeight = FontWeight.Medium, fontSize = 13.sp)
    }
}

@Composable
fun VaultBanner(
    text: String,
    isError: Boolean,
    onDismiss: (() -> Unit)? = null,
) {
    val c = LocalVaultColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = if (isError) c.roseBg else c.emeraldBg,
        border = BorderStroke(1.dp, if (isError) c.roseBorder else c.emeraldBorder),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = text,
                color = if (isError) c.roseText else c.emeraldText,
                fontSize = 12.sp,
                modifier = Modifier.weight(1f),
            )
            if (onDismiss != null) {
                Spacer(Modifier.size(8.dp))
                androidx.compose.material3.TextButton(
                    onClick = onDismiss,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                ) {
                    Text(
                        "Dismiss",
                        color = if (isError) c.roseText else c.emeraldText,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}
