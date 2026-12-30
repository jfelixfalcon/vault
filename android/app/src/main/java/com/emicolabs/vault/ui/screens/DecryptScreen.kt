package com.emicolabs.vault.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.FolderCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.formatBytes
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.state.YubiKeyTask
import com.emicolabs.vault.ui.theme.LocalSuppressBackgroundLock
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPill
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun DecryptScreen(
    ui: VaultUiState,
    offlineOnly: Boolean = false,
    onBackToAuth: (() -> Unit)? = null,
    onPickEvltFile: (Uri) -> Unit,
    onDecryptWithSession: () -> Unit,
    onDecryptWithAndroidKey: () -> Unit,
    onStartYubiKeyOfflineDecrypt: (YubiKeyTask.OfflineDecrypt) -> Unit,
    onDecryptWithRecoveryKey: (String) -> Unit,
    onExportSingleFile: (relPath: String, destUri: Uri) -> Unit,
    onExportAllToFolder: (Uri) -> Unit,
    onClearAndWipe: () -> Unit,
) {
    val c = LocalVaultColors.current
    val suppressAutoLock = LocalSuppressBackgroundLock.current
    val ld = ui.localDecrypt
    var recoveryInput by remember { mutableStateOf("") }
    var showQrScanner by remember { mutableStateOf(false) }
    var pendingExportRelPath by remember { mutableStateOf<String?>(null) }

    val openEvltLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onPickEvltFile(uri)
    }
    val saveSingleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { dest ->
        val rel = pendingExportRelPath
        pendingExportRelPath = null
        if (dest != null && rel != null) onExportSingleFile(rel, dest)
    }
    val exportFolderLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        if (tree != null) onExportAllToFolder(tree)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "Local Offline Decryptor",
                        fontSize = 19.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    Text(
                        "100% on-device AES-256-GCM decryption — works in airplane mode",
                        fontSize = 12.sp,
                        color = c.textSecondary,
                    )
                }
                if (offlineOnly && onBackToAuth != null) {
                    TextButton(onClick = onBackToAuth) { Text("Sign In") }
                }
            }
        }

        // File Picker Card
        item {
            VaultCard {
                Text(
                    if (ld.sourceName.isNotBlank()) "Loaded: ${ld.sourceName}"
                    else "Select any saved .evlt drive archive",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = c.textPrimary,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Choose an encrypted .evlt container from phone storage or a plugged-in USB-C drive. No data is uploaded.",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )
                Spacer(Modifier.height(10.dp))
                VaultPrimaryButton(
                    text = if (ld.sourceName.isNotBlank()) "Pick Another .evlt File" else "Select .evlt File",
                    onClick = {
                        suppressAutoLock()
                        openEvltLauncher.launch(arrayOf("*/*"))
                    },
                    modifier = Modifier.fillMaxWidth(),
                    icon = { Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
                )
            }
        }

        if (ui.transferProgress != null) {
            item {
                VaultCard {
                    Text(ui.transferProgress.title, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = c.primaryBtnBg)
                    Spacer(Modifier.height(4.dp))
                    Text(ui.transferProgress.detail, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textSecondary)
                }
            }
        }

        // Header Inspection + Unlock Controls
        val header = ld.header
        if (header != null && ld.decryptedLabel == null) {
            item {
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Authenticated EVLT Header", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                        VaultPill("v${header.version}", c.emeraldBg, c.emeraldBorder, c.emeraldText, mono = true)
                    }
                    Spacer(Modifier.height(8.dp))
                    Text("Cipher: ${header.cipher}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textSecondary)
                    Text("Archive: ${header.archiveId}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textSecondary)
                    Text("Chunk Size: ${formatBytes(header.chunkSize.toLong())}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = c.textSecondary)
                    Spacer(Modifier.height(8.dp))
                    Text("EMBEDDED KEY SLOTS (${header.keySlots.size})", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = c.textMuted)
                    Spacer(Modifier.height(4.dp))
                    header.keySlots.forEach { slot ->
                        Text(
                            "• [${slot.slotType}] ${slot.label} (${shortFingerprint(slot.keyFingerprint, 12)})",
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            color = c.textPrimary,
                        )
                    }
                }
            }

            item {
                VaultCard {
                    Text("Unlock & Decrypt", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                    Spacer(Modifier.height(10.dp))

                    val canUseSession = !offlineOnly && ui.vaultUnlocked && ui.vault?.vaultId == header.vaultId
                    if (canUseSession) {
                        VaultPrimaryButton(
                            text = "Decrypt with Active Vault Session",
                            enabled = !ui.busy,
                            onClick = onDecryptWithSession,
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                        Spacer(Modifier.height(8.dp))
                    }

                    val localPhoneId = ui.localAndroidKey?.slotId
                    val hasMatchingAndroidSlot = localPhoneId != null && header.keySlots.any {
                        it.slotType == EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY && it.slotId == localPhoneId
                    }
                    if (hasMatchingAndroidSlot) {
                        VaultPrimaryButton(
                            text = "Unlock with This Phone (Biometrics · Offline)",
                            enabled = !ui.busy,
                            onClick = onDecryptWithAndroidKey,
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                        Spacer(Modifier.height(8.dp))
                    }

                    val hasPrfSlot = header.keySlots.any { it.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF }
                    if (hasPrfSlot && ld.sourceUri != null) {
                        VaultOutlineButton(
                            text = "Tap YubiKey (NFC / USB-C Offline PRF)",
                            enabled = !ui.busy,
                            onClick = { onStartYubiKeyOfflineDecrypt(YubiKeyTask.OfflineDecrypt(header, ld.sourceUri)) },
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                        Spacer(Modifier.height(10.dp))
                    }

                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = { recoveryInput = it },
                        label = { Text("Printed Recovery Key (EVK1-...)") },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        maxLines = 3,
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        VaultOutlineButton(
                            text = "Scan QR",
                            onClick = { showQrScanner = true },
                            icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                        VaultPrimaryButton(
                            text = "Decrypt Offline",
                            enabled = !ui.busy && recoveryInput.isNotBlank(),
                            onClick = {
                                val k = recoveryInput
                                recoveryInput = ""
                                onDecryptWithRecoveryKey(k)
                            },
                            modifier = Modifier.weight(1f),
                            icon = { Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                    }
                }
            }
        }

        // Decrypted Files Explorer
        if (ld.decryptedLabel != null) {
            item {
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(ld.decryptedLabel, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                            Text(
                                "${ld.chunksVerified} GCM chunks + ${ld.files.size} SHA-256 verified",
                                fontSize = 11.sp,
                                color = c.emeraldText,
                            )
                            Text(
                                "Unlocked via ${ld.unlockedVia}",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = c.textMuted,
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        VaultPrimaryButton(
                            text = "Extract All to Folder",
                            enabled = !ui.busy,
                            onClick = {
                                suppressAutoLock()
                                exportFolderLauncher.launch(null)
                            },
                            modifier = Modifier.weight(1.3f),
                            icon = { Icon(Icons.Rounded.FolderCopy, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                        VaultOutlineButton(
                            text = "Wipe Temp",
                            tint = c.roseText,
                            onClick = onClearAndWipe,
                            modifier = Modifier.weight(0.9f),
                        )
                    }
                }
            }

            items(ld.files, key = { it.path }) { f ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = c.cardBg,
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
                                f.path,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                                fontFamily = FontFamily.Monospace,
                                color = c.textPrimary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = c.emeraldText, modifier = Modifier.size(13.dp))
                                Text(
                                    "${formatBytes(f.size)} · SHA256 ${f.sha256.take(12)}…",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = c.emeraldText,
                                )
                            }
                        }
                        TextButton(onClick = {
                            pendingExportRelPath = f.path
                            suppressAutoLock()
                            saveSingleLauncher.launch(f.path.substringAfterLast('/'))
                        }) {
                            Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Text(" Save", fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    }

    if (showQrScanner) {
        QrScannerDialog(
            onScanned = { scanned ->
                showQrScanner = false
                recoveryInput = scanned
            },
            onDismiss = { showQrScanner = false },
        )
    }
}
