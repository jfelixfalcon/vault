package com.emicolabs.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.state.ThemeMode
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun AuditSettingsScreen(
    ui: VaultUiState,
    onThemeChange: (ThemeMode) -> Unit,
    onLockOnBackgroundChange: (Boolean) -> Unit,
    onVerifyAuditChain: () -> Unit,
    onUpdatePolicy: (autoLockMinutes: Int, requireYubiKeyLogin: Boolean) -> Unit,
    onChangePassword: (current: String, next: String) -> Unit,
    onUpdateServer: (String, Boolean) -> Unit,
    onLogout: () -> Unit,
) {
    val c = LocalVaultColors.current
    val hasYubiKeys = ui.keySlots.any {
        !it.revoked && (it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF ||
            it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE)
    }
    var requireYkMfa by remember(ui.serverInfo?.requireYubiKeyLogin) {
        mutableStateOf(ui.serverInfo?.requireYubiKeyLogin ?: false)
    }
    var autoLockMin by remember(ui.serverInfo?.autoLockMinutes) {
        mutableStateOf(ui.serverInfo?.autoLockMinutes ?: 15)
    }
    var currPass by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var serverInput by remember(ui.serverUrl) { mutableStateOf(ui.serverUrl) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Text("Security & Audit Chain", fontSize = 19.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
        }

        // Appearance & Mobile Security Card
        item {
            VaultCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("Appearance", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                        Text("Matches Truster Light / System / Dark", fontSize = 11.sp, color = c.textSecondary)
                    }
                    ThemeModeSwitcher(current = ui.themeMode, onChange = onThemeChange)
                }
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Lock Vault When App Minimized", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = c.textPrimary)
                        Text("Immediately zeroizes VMK in RAM on background", fontSize = 11.sp, color = c.textSecondary)
                    }
                    Switch(checked = ui.lockOnBackground, onCheckedChange = onLockOnBackgroundChange)
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Require YubiKey Hardware MFA on Login", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = c.textPrimary)
                        Text(
                            if (hasYubiKeys) "Password login also requires FIDO2 YubiKey touch"
                            else "Enroll a YubiKey first",
                            fontSize = 11.sp,
                            color = c.textSecondary,
                        )
                    }
                    Switch(
                        checked = requireYkMfa,
                        enabled = hasYubiKeys || requireYkMfa,
                        onCheckedChange = {
                            requireYkMfa = it
                            onUpdatePolicy(autoLockMin, it)
                        },
                    )
                }
            }
        }

        // Server Connection & TLS Pin Card
        item {
            VaultCard {
                Text("Server & TLS Certificate Pin", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = serverInput,
                    onValueChange = { serverInput = it },
                    label = { Text("Vault Server URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )
                if (ui.pinnedTlsSha256.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Pinned Leaf SHA-256: ${shortFingerprint(ui.pinnedTlsSha256)}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = c.emeraldText,
                    )
                }
                if (ui.serverInfo != null) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Server v${ui.serverInfo.version} · RP ID ${ui.serverInfo.rpId}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = c.textSecondary,
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    VaultOutlineButton(
                        text = "Switch Server",
                        onClick = { onUpdateServer(serverInput, true) },
                        modifier = Modifier.weight(1f),
                    )
                    VaultOutlineButton(
                        text = "Sign Out",
                        tint = c.roseText,
                        onClick = onLogout,
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
            }
        }

        // Change Account Password Card
        item {
            VaultCard {
                Text("Change Account Password (Argon2id)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = currPass,
                    onValueChange = { currPass = it },
                    label = { Text("Current Password") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = newPass,
                    onValueChange = { newPass = it },
                    label = { Text("New Password (min 10 chars)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )
                Spacer(Modifier.height(10.dp))
                VaultPrimaryButton(
                    text = "Update Password",
                    enabled = !ui.busy && currPass.isNotBlank() && newPass.length >= 10,
                    onClick = {
                        val cP = currPass
                        val nP = newPass
                        currPass = ""
                        newPass = ""
                        onChangePassword(cP, nP)
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        // Audit Chain Header & Status
        item {
            val chain = ui.auditChain
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = if (chain?.valid != false) c.emeraldBg else c.roseBg,
                border = BorderStroke(1.dp, if (chain?.valid != false) c.emeraldBorder else c.roseBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = if (chain?.valid != false) c.emeraldText else c.roseText,
                        )
                        Column {
                            Text(
                                if (chain?.valid != false) "SHA-256 Audit Chain Intact (${chain?.totalEvents ?: 0})"
                                else "TAMPERING AT EVENT #${chain?.brokenAtId}",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (chain?.valid != false) c.emeraldText else c.roseText,
                            )
                            if (chain != null) {
                                Text(
                                    "Tip: ${chain.latestHash.take(20)}…",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = if (chain.valid) c.emeraldText.copy(alpha = 0.85f) else c.roseText,
                                )
                            }
                        }
                    }
                    VaultOutlineButton(
                        text = "Verify",
                        onClick = onVerifyAuditChain,
                        icon = { Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp)) },
                    )
                }
            }
        }

        // Audit Log Events
        items(ui.auditEvents.take(40), key = { it.id }) { ev ->
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = c.cardBg,
                border = BorderStroke(1.dp, c.border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(ev.action, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, color = c.textPrimary)
                        Text("#${ev.id} · ${ev.entryHash.take(8)}", fontSize = 10.sp, fontFamily = FontFamily.Monospace, color = c.textMuted)
                    }
                    Text("${ev.actor} · ${ev.targetName.ifBlank { ev.ipAddress }}", fontSize = 11.sp, color = c.textSecondary)
                    if (ev.details.isNotBlank()) {
                        Text(ev.details, fontSize = 11.sp, color = c.textMuted)
                    }
                }
            }
        }
    }
}
