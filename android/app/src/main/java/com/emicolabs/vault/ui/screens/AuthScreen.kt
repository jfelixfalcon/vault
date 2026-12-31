package com.emicolabs.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.SettingsBrightness
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.emicolabs.vault.R
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.network.TlsProbeResult
import com.emicolabs.vault.state.ThemeMode
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.state.YubiKeyTask
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultBanner
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun AuthScreen(
    ui: VaultUiState,
    onThemeChange: (ThemeMode) -> Unit,
    onUpdateServer: (String) -> Unit,
    onSubmitAuth: (username: String, password: String, isSetup: Boolean) -> Unit,
    onAndroidBiometricLogin: () -> Unit,
    onYubiKeyLogin: (username: String) -> Unit,
    onOpenOfflineDecrypt: () -> Unit,
    onApproveTlsPin: (TlsProbeResult) -> Unit,
    onDismissTlsPrompt: () -> Unit,
    onClearMessages: () -> Unit,
) {
    val c = LocalVaultColors.current
    val setupRequired = ui.auth?.setupRequired == true
    val hasYubiKeys = ui.auth?.hasYubiKeys == true
    val hasLocalAndroidKey = ui.localAndroidKey != null && ui.biometricAvailable

    var serverInput by remember(ui.serverUrl) { mutableStateOf(ui.serverUrl) }
    var editingServer by remember { mutableStateOf(false) }
    var username by remember { mutableStateOf("admin") }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(c.pageBg)
            .padding(20.dp),
    ) {
        // Top-right theme switcher matching Truster AuthView
        ThemeModeSwitcher(
            current = ui.themeMode,
            onChange = onThemeChange,
            modifier = Modifier.align(Alignment.TopEnd),
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.Center)
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(Modifier.height(24.dp))

            // Brand emblem
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = androidx.compose.ui.graphics.Color(0xFF1E1C44),
                border = BorderStroke(1.dp, c.border),
                modifier = Modifier.size(72.dp),
            ) {
                Image(
                    painter = painterResource(id = R.drawable.vault_brand_icon),
                    contentDescription = "Vault Logo",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(RoundedCornerShape(20.dp)),
                )
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    "Vault",
                    fontSize = 24.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = c.textPrimary,
                )
                Text(
                    if (setupRequired) "Create your vault administrator account."
                    else "Zero-Knowledge Hardware Drive Vault",
                    fontSize = 13.sp,
                    color = c.textSecondary,
                    textAlign = TextAlign.Center,
                )
            }

            // Server endpoint bar
            VaultCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "VAULT SERVER",
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = c.textMuted,
                        )
                        Text(
                            ui.serverUrl,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = c.textPrimary,
                        )
                        if (ui.pinnedTlsSha256.isNotEmpty()) {
                            Text(
                                "TLS Pin: ${shortFingerprint(ui.pinnedTlsSha256)}",
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace,
                                color = c.emeraldText,
                            )
                        }
                    }
                    TextButton(onClick = { editingServer = !editingServer }) {
                        Text(if (editingServer) "Close" else "Change", fontSize = 12.sp)
                    }
                }
                if (editingServer) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = serverInput,
                        onValueChange = { serverInput = it },
                        label = { Text("Server URL (https://...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    )
                    Spacer(Modifier.height(8.dp))
                    VaultPrimaryButton(
                        text = "Connect & Verify TLS",
                        onClick = {
                            editingServer = false
                            onUpdateServer(serverInput)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            if (localError != null) {
                VaultBanner(localError!!, isError = true, onDismiss = { localError = null })
            }
            if (ui.error != null) {
                VaultBanner(ui.error, isError = true, onDismiss = onClearMessages)
            }
            if (ui.banner != null) {
                VaultBanner(ui.banner, isError = false, onDismiss = onClearMessages)
            }

            VaultCard {
                if (ui.loading) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 20.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.size(10.dp))
                        Text("Connecting to ${ui.serverUrl}...", fontSize = 13.sp, color = c.textSecondary)
                    }
                } else {
                    if (!setupRequired && (hasLocalAndroidKey || hasYubiKeys)) {
                        if (hasLocalAndroidKey) {
                            VaultPrimaryButton(
                                text = if (ui.busy) "Authenticating..." else "Sign In & Unlock with Biometrics",
                                enabled = !ui.busy,
                                onClick = onAndroidBiometricLogin,
                                modifier = Modifier.fillMaxWidth(),
                                icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            )
                            Text(
                                "${ui.localAndroidKey!!.label} · ${if (ui.localAndroidKey.strongBoxBacked) "StrongBox HSM" else "TEE Keystore"}",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = c.emeraldText,
                                textAlign = TextAlign.Center,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 4.dp),
                            )
                            if (hasYubiKeys) Spacer(Modifier.height(8.dp))
                        }
                        if (hasYubiKeys) {
                            VaultOutlineButton(
                                text = "Sign in with YubiKey (NFC / USB-C)",
                                onClick = { onYubiKeyLogin(username.trim()) },
                                modifier = Modifier.fillMaxWidth(),
                                icon = { Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            )
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            HorizontalDivider(modifier = Modifier.weight(1f), color = c.border)
                            Text(
                                "  OR ACCOUNT PASSWORD  ",
                                fontSize = 10.sp,
                                color = c.textMuted,
                            )
                            HorizontalDivider(modifier = Modifier.weight(1f), color = c.border)
                        }
                    }

                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text("Username") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Password") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    )
                    if (setupRequired) {
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = confirmPassword,
                            onValueChange = { confirmPassword = it },
                            label = { Text("Confirm Password") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    VaultPrimaryButton(
                        text = if (ui.busy) "Please wait..."
                        else if (setupRequired) "Create Vault Administrator"
                        else "Sign In",
                        enabled = !ui.busy && username.isNotBlank() && password.isNotBlank(),
                        onClick = {
                            localError = null
                            if (setupRequired && password != confirmPassword) {
                                localError = "Passwords do not match."
                            } else if (setupRequired && password.length < 10) {
                                localError = "Administrator password must be at least 10 characters."
                            } else {
                                onSubmitAuth(username, password, setupRequired)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        icon = { Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
            }

            // Offline Local Decryptor shortcut (works in airplane mode with zero server connection!)
            VaultOutlineButton(
                text = "Offline Local .evlt Decryptor (No Server Needed)",
                onClick = onOpenOfflineDecrypt,
                modifier = Modifier.fillMaxWidth(),
                icon = { Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
            )

            Text(
                "Zero-Knowledge E2EE · AES-256-GCM-STREAM · YubiKey CTAP2 PRF · Argon2id",
                fontSize = 11.sp,
                color = c.textMuted,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(16.dp))
        }
    }

    // TLS Pinning Confirmation Dialog (when private Truster Root CA isn't installed in Android Settings yet)
    if (ui.tlsPrompt != null) {
        TlsTrustPinDialog(
            serverUrl = ui.serverUrl,
            probe = ui.tlsPrompt,
            onTrustAndPin = { onApproveTlsPin(ui.tlsPrompt) },
            onCancel = onDismissTlsPrompt,
        )
    }
}

@Composable
fun ThemeModeSwitcher(
    current: ThemeMode,
    onChange: (ThemeMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val c = LocalVaultColors.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = c.subtleBg,
        border = BorderStroke(1.dp, c.border),
    ) {
        Row(modifier = Modifier.padding(2.dp)) {
            val opts = listOf(
                ThemeMode.LIGHT to Icons.Rounded.LightMode,
                ThemeMode.SYSTEM to Icons.Rounded.SettingsBrightness,
                ThemeMode.DARK to Icons.Rounded.DarkMode,
            )
            for ((mode, icon) in opts) {
                val active = current == mode
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = if (active) c.cardBg else androidx.compose.ui.graphics.Color.Transparent,
                ) {
                    IconButton(
                        onClick = { onChange(mode) },
                        modifier = Modifier.size(30.dp),
                    ) {
                        Icon(
                            icon,
                            contentDescription = mode.name,
                            tint = if (active) c.accentText else c.textMuted,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun TlsTrustPinDialog(
    serverUrl: String,
    probe: TlsProbeResult,
    onTrustAndPin: () -> Unit,
    onCancel: () -> Unit,
) {
    val c = LocalVaultColors.current
    Dialog(onDismissRequest = onCancel) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = c.cardBg,
            border = BorderStroke(1.dp, c.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = c.amberText)
                    Text(
                        "Verify & Pin Server TLS Certificate",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                }
                Text(
                    "Your phone does not yet trust the private Root CA for $serverUrl (such as Truster Internal Root CA). Compare the SHA-256 fingerprint below with your Vault server before pinning it:",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = c.subtleBg,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text("Subject: ${probe.subject}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textPrimary)
                        Text("Issuer: ${probe.issuer}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textSecondary)
                        Text("SHA-256 PIN:", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = c.textMuted)
                        Text(
                            probe.sha256Hex.chunked(4).joinToString(":"),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = c.emeraldText,
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(text = "Reject", onClick = onCancel, modifier = Modifier.weight(1f))
                    VaultPrimaryButton(text = "Trust & Pin", onClick = onTrustAndPin, modifier = Modifier.weight(1.3f))
                }
            }
        }
    }
}
