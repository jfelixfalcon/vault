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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.formatBytes
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPill
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun DashboardScreen(
    ui: VaultUiState,
    onOpenUnlock: () -> Unit,
    onLockVault: () -> Unit,
    onScanDesktopUnlockQr: () -> Unit,
    onGoDrives: () -> Unit,
    onGoDecrypt: () -> Unit,
    onGoKeys: () -> Unit,
    onGoAudit: () -> Unit,
) {
    val c = LocalVaultColors.current
    val initialized = ui.vault?.initialized == true
    val activeYubiKeys = ui.keySlots.filter {
        !it.revoked && (it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF ||
            it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE)
    }
    val activeAndroidKeys = ui.keySlots.filter {
        !it.revoked && it.slot.slotType == EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY
    }
    val thisPhoneEnrolled = activeAndroidKeys.any { it.slot.slotId == ui.localAndroidKey?.slotId }
    val activeRecovery = ui.keySlots.firstOrNull { !it.revoked && it.slot.slotType == EvltConstants.SLOT_TYPE_RECOVERY_KEY }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Vault Lock Status Card
        item {
            if (!initialized) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = c.accentBg,
                    border = BorderStroke(1.dp, c.border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Complete Zero-Knowledge Key Setup",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = c.textPrimary,
                        )
                        Text(
                            "Generate your 256-bit Vault Master Key on-device, print your Fallback Recovery Kit, and enroll your YubiKey via NFC or USB-C.",
                            fontSize = 12.sp,
                            color = c.textSecondary,
                        )
                        VaultPrimaryButton(
                            text = "Initialize Vault Keys",
                            onClick = onGoKeys,
                            icon = { Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                    }
                }
            } else {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = if (ui.vaultUnlocked) c.emeraldBg else c.amberBg,
                    border = BorderStroke(1.dp, if (ui.vaultUnlocked) c.emeraldBorder else c.amberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                if (ui.vaultUnlocked) Icons.Rounded.LockOpen else Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = if (ui.vaultUnlocked) c.emeraldText else c.amberText,
                            )
                            Column {
                                Text(
                                    if (ui.vaultUnlocked) "Vault Unlocked" else "Vault Locked",
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (ui.vaultUnlocked) c.emeraldText else c.amberText,
                                )
                                val sub = if (ui.vaultUnlocked) {
                                    val sec = ui.secondsToAutoLock
                                    val timer = if (sec != null) "${sec / 60}:${String.format("%02d", sec % 60)}" else ""
                                    "${ui.unlockedByLabel} · Auto-lock $timer"
                                } else {
                                    "Master key wiped from RAM. Tap YubiKey or scan Recovery QR."
                                }
                                Text(
                                    sub,
                                    fontSize = 11.sp,
                                    color = if (ui.vaultUnlocked) c.emeraldText.copy(alpha = 0.85f) else c.amberText.copy(alpha = 0.9f),
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                        if (ui.vaultUnlocked) {
                            VaultOutlineButton(
                                text = "Lock",
                                tint = c.emeraldText,
                                onClick = onLockVault,
                            )
                        } else {
                            VaultPrimaryButton(
                                text = "Unlock",
                                onClick = onOpenUnlock,
                            )
                        }
                    }
                }
            }
        }

        // Quick Actions Row
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    VaultPrimaryButton(
                        text = "Encrypt Drive",
                        onClick = if (initialized && ui.vaultUnlocked) onGoDrives else if (initialized) onOpenUnlock else onGoKeys,
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                    VaultOutlineButton(
                        text = "Local Decrypt",
                        onClick = onGoDecrypt,
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
                if (thisPhoneEnrolled) {
                    VaultOutlineButton(
                        text = "Unlock Desktop Browser (Scan QR)",
                        onClick = onScanDesktopUnlockQr,
                        modifier = Modifier.fillMaxWidth(),
                        icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
            }
        }

        // 2x2 KPI Grid matching Truster Overview
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    KpiCard(
                        title = "ENCRYPTED DRIVES",
                        value = "${ui.summary?.totalArchives ?: ui.archives.size}",
                        sub = "${formatBytes(ui.summary?.totalCiphertextBytes ?: 0L)} stored",
                        icon = Icons.Rounded.Storage,
                        modifier = Modifier.weight(1f),
                    )
                    KpiCard(
                        title = "HARDWARE KEYS",
                        value = "${activeYubiKeys.size + activeAndroidKeys.size}",
                        sub = "${activeYubiKeys.size} YubiKey · ${activeAndroidKeys.size} Android",
                        icon = Icons.Rounded.Nfc,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    KpiCard(
                        title = "RECOVERY KIT",
                        value = if (activeRecovery != null) {
                            if (activeRecovery.recoveryVerified) "Verified" else "Active"
                        } else "None",
                        sub = activeRecovery?.let { shortFingerprint(it.slot.keyFingerprint, 12) } ?: "Not created",
                        icon = Icons.Rounded.Key,
                        modifier = Modifier.weight(1f),
                    )
                    KpiCard(
                        title = "AUDIT CHAIN",
                        value = if (ui.summary?.auditChainValid != false) "Intact" else "Alert",
                        sub = "${ui.summary?.auditEventsCount ?: ui.auditEvents.size} events · 0 plaintext",
                        icon = Icons.Rounded.Shield,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Recent Encrypted Drives
        item {
            VaultCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "Recent Encrypted Drives",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    VaultPill(
                        text = "${ui.archives.size} sealed",
                        bg = c.subtleBg,
                        border = c.border,
                        textColor = c.textSecondary,
                        mono = true,
                    )
                }
                Spacer(Modifier.height(10.dp))
                if (ui.archives.isEmpty()) {
                    Text(
                        "No encrypted drives yet. Tap \"Encrypt Drive\" to select any phone folder, USB-C drive, or files.",
                        fontSize = 12.sp,
                        color = c.textSecondary,
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        ui.archives.take(5).forEach { arc ->
                            val meta = ui.decryptedMeta[arc.id]
                            Surface(
                                onClick = onGoDrives,
                                shape = RoundedCornerShape(12.dp),
                                color = c.subtleBg,
                                border = BorderStroke(1.dp, c.border),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            meta?.label ?: "vault-${arc.id.take(8)}.evlt (Locked)",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            fontFamily = if (meta != null) FontFamily.Default else FontFamily.Monospace,
                                            color = c.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            "${formatBytes(arc.ciphertextSize)} · ${arc.chunkCount} GCM chunks",
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            color = c.textSecondary,
                                        )
                                    }
                                    VaultPill(
                                        text = "EVLT v1",
                                        bg = c.emeraldBg,
                                        border = c.emeraldBorder,
                                        textColor = c.emeraldText,
                                        mono = true,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Recent Activity preview
        item {
            VaultCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "Recent Audit Activity",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    androidx.compose.material3.TextButton(onClick = onGoAudit) {
                        Text("View chain", fontSize = 12.sp)
                    }
                }
                if (ui.auditEvents.isEmpty()) {
                    Text("No events recorded yet.", fontSize = 12.sp, color = c.textSecondary)
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        ui.auditEvents.take(4).forEach { ev ->
                            Column {
                                Text(
                                    ev.action,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = FontFamily.Monospace,
                                    color = c.textPrimary,
                                )
                                Text(
                                    "${ev.targetName.ifBlank { ev.actor }} — ${ev.details}",
                                    fontSize = 11.sp,
                                    color = c.textSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KpiCard(
    title: String,
    value: String,
    sub: String,
    icon: ImageVector,
    modifier: Modifier = Modifier,
) {
    val c = LocalVaultColors.current
    VaultCard(modifier = modifier, padding = PaddingValues(14.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                title,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                color = c.textMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Icon(icon, contentDescription = null, tint = c.textSecondary, modifier = Modifier.size(16.dp))
        }
        Spacer(Modifier.height(8.dp))
        Text(
            value,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            color = c.textPrimary,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            sub,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace,
            color = c.textSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
