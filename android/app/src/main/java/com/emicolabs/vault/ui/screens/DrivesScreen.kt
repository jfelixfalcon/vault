package com.emicolabs.vault.ui.screens

import android.net.Uri
import android.provider.OpenableColumns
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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.emicolabs.vault.crypto.formatBytes
import com.emicolabs.vault.network.ArchiveRecord
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.ui.theme.LocalSuppressBackgroundLock
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPill
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun DrivesScreen(
    ui: VaultUiState,
    onOpenUnlock: () -> Unit,
    onGoKeys: () -> Unit,
    onEncryptFolder: (Uri, String, String, Boolean) -> Unit,
    onEncryptFiles: (List<Uri>, String, String, Boolean) -> Unit,
    onDownloadArchiveToUri: (ArchiveRecord, Uri) -> Unit,
    onInspectArchive: (ArchiveRecord) -> Unit,
    onVerifyArchive: (String) -> Unit,
    onResealArchive: (String) -> Unit,
    onShredArchive: (String) -> Unit,
) {
    val c = LocalVaultColors.current
    val suppressAutoLock = LocalSuppressBackgroundLock.current
    val initialized = ui.vault?.initialized == true
    val activeSlotIds = ui.keySlots.filter { !it.revoked }.map { it.slot.slotId }.toSet()

    var showEncryptDialog by remember { mutableStateOf(false) }
    var shredCandidate by remember { mutableStateOf<ArchiveRecord?>(null) }
    var pendingDownloadArchive by remember { mutableStateOf<ArchiveRecord?>(null) }

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destUri ->
        val arc = pendingDownloadArchive
        pendingDownloadArchive = null
        if (destUri != null && arc != null) {
            onDownloadArchiveToUri(arc, destUri)
        }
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
                        "Encrypted Drives",
                        fontSize = 19.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    Text(
                        "Self-contained .evlt AES-256-GCM containers",
                        fontSize = 12.sp,
                        color = c.textSecondary,
                    )
                }
                VaultPrimaryButton(
                    text = "Encrypt",
                    onClick = {
                        when {
                            !initialized -> onGoKeys()
                            !ui.vaultUnlocked -> onOpenUnlock()
                            else -> showEncryptDialog = true
                        }
                    },
                    icon = { Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp)) },
                )
            }
        }

        if (ui.transferProgress != null) {
            item {
                VaultCard {
                    Text(
                        ui.transferProgress.title,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { ui.transferProgress.fraction },
                        modifier = Modifier.fillMaxWidth(),
                        color = c.primaryBtnBg,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        ui.transferProgress.detail,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = c.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        if (ui.archives.isEmpty()) {
            item {
                VaultCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = c.textMuted, modifier = Modifier.size(34.dp))
                        Text("No encrypted drives stored yet", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = c.textPrimary)
                        Text(
                            "Select any mounted USB-C drive, phone folder, or files. Everything is encrypted locally before upload.",
                            fontSize = 12.sp,
                            color = c.textSecondary,
                        )
                    }
                }
            }
        } else {
            items(ui.archives, key = { it.id }) { arc ->
                val meta = ui.decryptedMeta[arc.id]
                val slotsOutOfSync = arc.keySlotIds.toSet() != activeSlotIds && activeSlotIds.isNotEmpty()
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Top,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (meta == null) {
                                    Icon(Icons.Rounded.Lock, contentDescription = null, tint = c.amberText, modifier = Modifier.size(14.dp))
                                }
                                Text(
                                    meta?.label ?: "vault-${arc.id.take(8)}.evlt",
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = if (meta != null) FontFamily.Default else FontFamily.Monospace,
                                    color = c.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (!meta?.notes.isNullOrBlank()) {
                                Text(meta!!.notes!!, fontSize = 12.sp, color = c.textSecondary)
                            } else if (meta == null) {
                                Text(
                                    "Unlock vault to decrypt drive name & file count",
                                    fontSize = 11.sp,
                                    color = c.textMuted,
                                )
                            }
                        }
                        VaultPill("EVLT v1", c.emeraldBg, c.emeraldBorder, c.emeraldText, mono = true)
                    }

                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = c.subtleBg,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column {
                                Text("CIPHERTEXT", fontSize = 9.sp, color = c.textMuted)
                                Text(formatBytes(arc.ciphertextSize), fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = c.textPrimary)
                            }
                            Column {
                                Text("CONTENTS", fontSize = 9.sp, color = c.textMuted)
                                Text(
                                    meta?.let { "${it.fileCount} files" } ?: "${arc.chunkCount} chunks",
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = c.textPrimary,
                                )
                            }
                            Column {
                                Text("KEY SLOTS", fontSize = 9.sp, color = c.textMuted)
                                Text("${arc.keySlotIds.size} embedded", fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = c.textPrimary)
                            }
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Text(
                        "SHA-256: ${arc.ciphertextSha256.take(28)}…",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = c.textMuted,
                    )

                    if (slotsOutOfSync) {
                        Spacer(Modifier.height(8.dp))
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = c.amberBg,
                            border = BorderStroke(1.dp, c.amberBorder),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    "Key slots changed since sealing.",
                                    fontSize = 11.sp,
                                    color = c.amberText,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { onResealArchive(arc.id) }) {
                                    Text("Re-seal", fontSize = 11.sp, color = c.amberText, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            VaultPrimaryButton(
                                text = "Save .evlt",
                                enabled = !ui.busy,
                                onClick = {
                                    pendingDownloadArchive = arc
                                    suppressAutoLock()
                                    saveLauncher.launch("vault-${arc.id.take(8)}.evlt")
                                },
                                icon = { Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(15.dp)) },
                            )
                            VaultOutlineButton(
                                text = "Decrypt",
                                enabled = !ui.busy,
                                onClick = { onInspectArchive(arc) },
                                icon = { Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(15.dp)) },
                            )
                        }
                        Row {
                            IconButton(enabled = !ui.busy, onClick = { onVerifyArchive(arc.id) }) {
                                Icon(Icons.Rounded.CheckCircle, contentDescription = "Verify integrity", tint = c.emeraldText, modifier = Modifier.size(20.dp))
                            }
                            IconButton(enabled = !ui.busy, onClick = { onResealArchive(arc.id) }) {
                                Icon(Icons.Rounded.Sync, contentDescription = "Re-seal slots", tint = c.textSecondary, modifier = Modifier.size(20.dp))
                            }
                            IconButton(enabled = !ui.busy, onClick = { shredCandidate = arc }) {
                                Icon(Icons.Rounded.DeleteForever, contentDescription = "Shred", tint = c.roseText, modifier = Modifier.size(20.dp))
                            }
                        }
                    }
                }
            }
        }
    }

    if (showEncryptDialog) {
        EncryptDriveMobileDialog(
            onDismiss = { showEncryptDialog = false },
            onStartFolder = { uri, label, notes, shred ->
                showEncryptDialog = false
                onEncryptFolder(uri, label, notes, shred)
            },
            onStartFiles = { uris, label, notes, shred ->
                showEncryptDialog = false
                onEncryptFiles(uris, label, notes, shred)
            },
        )
    }

    if (shredCandidate != null) {
        val target = shredCandidate!!
        val name = ui.decryptedMeta[target.id]?.label ?: "vault-${target.id.take(8)}.evlt"
        AlertDialog(
            onDismissRequest = { shredCandidate = null },
            title = { Text("Cryptographically Shred Drive?") },
            text = {
                Text(
                    "The server will overwrite \"$name\" (${formatBytes(target.ciphertextSize)}) with random bytes and permanently delete it. Make sure you already saved your .evlt backup if needed."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    shredCandidate = null
                    onShredArchive(target.id)
                }) {
                    Text("Shred Permanently", color = c.roseText, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { shredCandidate = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
private fun EncryptDriveMobileDialog(
    onDismiss: () -> Unit,
    onStartFolder: (Uri, String, String, Boolean) -> Unit,
    onStartFiles: (List<Uri>, String, String, Boolean) -> Unit,
) {
    val c = LocalVaultColors.current
    val suppressAutoLock = LocalSuppressBackgroundLock.current
    val context = LocalContext.current
    var label by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var autoShred by remember { mutableStateOf(false) }
    var selectedFolder by remember { mutableStateOf<Uri?>(null) }
    var selectedFiles by remember { mutableStateOf<List<Uri>>(emptyList()) }

    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            selectedFolder = uri
            selectedFiles = emptyList()
            if (label.isBlank()) {
                label = androidx.documentfile.provider.DocumentFile.fromTreeUri(context, uri)?.name ?: "Encrypted Folder"
            }
        }
    }
    val filesPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) {
            selectedFiles = uris
            selectedFolder = null
            if (label.isBlank()) {
                label = if (uris.size == 1) {
                    var pickedName = ""
                    context.contentResolver.query(uris[0], arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cur ->
                        if (cur.moveToFirst()) {
                            val idx = cur.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                            if (idx >= 0) pickedName = cur.getString(idx).orEmpty()
                        }
                    }
                    pickedName.ifBlank { "Encrypted File" }
                } else {
                    "${uris.size} Encrypted Files"
                }
            }
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = c.cardBg,
            border = BorderStroke(1.dp, c.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Encrypt & Upload Drive", fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Text(
                    "Select a USB-C drive, phone folder, or files. Everything is encrypted locally with AES-256-GCM before upload.",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(
                        text = "Pick Drive / Folder",
                        onClick = {
                            suppressAutoLock()
                            folderPicker.launch(null)
                        },
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                    VaultOutlineButton(
                        text = "Pick Files",
                        onClick = {
                            suppressAutoLock()
                            filesPicker.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.Rounded.FileUpload, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }

                if (selectedFolder != null) {
                    VaultPill("Folder / USB drive staged", c.emeraldBg, c.emeraldBorder, c.emeraldText)
                } else if (selectedFiles.isNotEmpty()) {
                    VaultPill("${selectedFiles.size} file(s) staged", c.emeraldBg, c.emeraldBorder, c.emeraldText)
                }

                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Drive Label (E2E Encrypted)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Encrypted Notes (Optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = autoShred, onCheckedChange = { autoShred = it })
                    Text(
                        "Auto-shred server copy after first download",
                        fontSize = 12.sp,
                        color = c.textSecondary,
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(text = "Cancel", onClick = onDismiss, modifier = Modifier.weight(1f))
                    VaultPrimaryButton(
                        text = "Encrypt & Seal",
                        enabled = (selectedFolder != null || selectedFiles.isNotEmpty()) && label.isNotBlank(),
                        onClick = {
                            if (selectedFolder != null) {
                                onStartFolder(selectedFolder!!, label.trim(), notes.trim(), autoShred)
                            } else {
                                onStartFiles(selectedFiles, label.trim(), notes.trim(), autoShred)
                            }
                        },
                        modifier = Modifier.weight(1.3f),
                    )
                }
            }
        }
    }
}
