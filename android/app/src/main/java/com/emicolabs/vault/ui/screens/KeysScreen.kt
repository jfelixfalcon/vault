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
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.network.KeySlotRecord
import com.emicolabs.vault.state.VaultUiState
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultCard
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPill
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun KeysScreen(
    ui: VaultUiState,
    onStartVaultInit: () -> Unit,
    onOpenUnlock: () -> Unit,
    onStartEnrollAndroidKey: (label: String) -> Unit,
    onScanDesktopUnlockQr: () -> Unit,
    onStartEnrollYubiKey: (label: String, requirePin: Boolean) -> Unit,
    onStartRotateRecovery: () -> Unit,
    onTestRecoveryKey: (String) -> Unit,
    onRevokeSlot: (String) -> Unit,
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
    val thisPhoneSlot = activeAndroidKeys.firstOrNull { it.slot.slotId == ui.localAndroidKey?.slotId }
    val otherAndroidSlots = activeAndroidKeys.filter { it.slot.slotId != ui.localAndroidKey?.slotId }
    val activeRecovery = ui.keySlots.firstOrNull { !it.revoked && it.slot.slotType == EvltConstants.SLOT_TYPE_RECOVERY_KEY }

    var showEnrollPhoneForm by remember { mutableStateOf(false) }
    var phoneLabel by remember(ui.deviceModelName) { mutableStateOf(ui.deviceModelName) }

    var showEnrollForm by remember { mutableStateOf(false) }
    var ykLabel by remember { mutableStateOf("") }
    var requirePin by remember { mutableStateOf(false) }

    var showTestRK by remember { mutableStateOf(false) }
    var testRKInput by remember { mutableStateOf("") }
    var showQrScanner by remember { mutableStateOf(false) }
    var revokeTarget by remember { mutableStateOf<KeySlotRecord?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column {
                Text("Hardware Keys & Recovery Kit", fontSize = 19.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Text(
                    "Android StrongBox/TEE Biometrics · YubiKey NFC/USB-C · Printable 256-bit Kit",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )
            }
        }

        if (!initialized) {
            item {
                VaultCard {
                    Text(
                        "Initialize Zero-Knowledge Vault Master Key",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = c.textPrimary,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Your phone generates a 256-bit Vault Master Key and a Printable Emergency Fallback Recovery Kit strictly on-device. The server only ever stores AES-256-GCM wrapped key slots.",
                        fontSize = 12.sp,
                        color = c.textSecondary,
                    )
                    Spacer(Modifier.height(12.dp))
                    VaultPrimaryButton(
                        text = if (ui.busy) "Generating 256-bit Keys..." else "Generate Master Key & Printable Kit",
                        enabled = !ui.busy,
                        onClick = onStartVaultInit,
                        modifier = Modifier.fillMaxWidth(),
                        icon = { Icon(Icons.Rounded.Print, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
            }
        } else {
            // Android Device Hardware Key Card
            item {
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "This Android Phone (Hardware Key)",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = c.textPrimary,
                            )
                            Text(
                                "StrongBox / TEE Keystore + Biometrics — unlock phone offline or unlock desktop browser",
                                fontSize = 11.sp,
                                color = c.textSecondary,
                            )
                        }
                        if (thisPhoneSlot != null) {
                            VaultPill(
                                if (thisPhoneSlot.strongBoxBacked || ui.localAndroidKey?.strongBoxBacked == true) "StrongBox HSM" else "TEE Keystore",
                                c.emeraldBg,
                                c.emeraldBorder,
                                c.emeraldText,
                                mono = true,
                            )
                        }
                    }

                    Spacer(Modifier.height(10.dp))

                    if (thisPhoneSlot != null) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = c.emeraldBg,
                            border = BorderStroke(1.dp, c.emeraldBorder),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.Rounded.PhoneAndroid, contentDescription = null, tint = c.emeraldText)
                                    Column {
                                        Text(
                                            thisPhoneSlot.slot.label,
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = c.emeraldText,
                                        )
                                        Text(
                                            "FP ${shortFingerprint(thisPhoneSlot.slot.keyFingerprint)} · Biometric ECDSA P-256",
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            color = c.emeraldText.copy(alpha = 0.85f),
                                        )
                                    }
                                }
                                IconButton(onClick = { revokeTarget = thisPhoneSlot }) {
                                    Icon(Icons.Rounded.Delete, contentDescription = "Revoke this phone", tint = c.roseText, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        VaultPrimaryButton(
                            text = "Scan Desktop Unlock QR",
                            enabled = !ui.busy,
                            onClick = onScanDesktopUnlockQr,
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                    } else if (!ui.biometricAvailable) {
                        Text(
                            "Set up a screen lock PIN, pattern, or fingerprint in Android Settings to enroll this phone as a hardware Vault key.",
                            fontSize = 12.sp,
                            color = c.amberText,
                        )
                    } else if (showEnrollPhoneForm) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = c.subtleBg,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedTextField(
                                    value = phoneLabel,
                                    onValueChange = { phoneLabel = it },
                                    label = { Text("Device Key Label") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(10.dp),
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    VaultOutlineButton(
                                        text = "Cancel",
                                        onClick = { showEnrollPhoneForm = false },
                                        modifier = Modifier.weight(0.8f),
                                    )
                                    VaultPrimaryButton(
                                        text = if (ui.busy) "Enrolling..." else "Confirm Biometrics",
                                        enabled = !ui.busy,
                                        onClick = {
                                            val lbl = phoneLabel.trim().ifBlank { ui.deviceModelName }
                                            showEnrollPhoneForm = false
                                            onStartEnrollAndroidKey(lbl)
                                        },
                                        modifier = Modifier.weight(1.4f),
                                        icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                    )
                                }
                            }
                        }
                    } else {
                        Text(
                            "Seal a non-exportable hardware key in this phone's Android Keystore gated by your fingerprint/face. Unlock your Vault on phone with 1 tap or approve desktop browser unlocks without plugging in a YubiKey.",
                            fontSize = 12.sp,
                            color = c.textSecondary,
                        )
                        Spacer(Modifier.height(10.dp))
                        VaultPrimaryButton(
                            text = if (ui.vaultUnlocked) "Enroll This Phone as Key" else "Unlock Vault to Enroll This Phone",
                            enabled = !ui.busy,
                            onClick = {
                                if (!ui.vaultUnlocked) onOpenUnlock() else showEnrollPhoneForm = true
                            },
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                    }

                    if (otherAndroidSlots.isNotEmpty()) {
                        Spacer(Modifier.height(12.dp))
                        Text("OTHER ENROLLED ANDROID PHONES (${otherAndroidSlots.size})", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = c.textMuted)
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            otherAndroidSlots.forEach { rec ->
                                Surface(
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
                                            Text(rec.slot.label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                                            Text(
                                                "${rec.deviceModel.ifBlank { "Android" }} · FP ${shortFingerprint(rec.slot.keyFingerprint)}",
                                                fontSize = 11.sp,
                                                fontFamily = FontFamily.Monospace,
                                                color = c.textSecondary,
                                            )
                                        }
                                        IconButton(onClick = { revokeTarget = rec }) {
                                            Icon(Icons.Rounded.Delete, contentDescription = "Revoke", tint = c.roseText, modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Hardware YubiKeys Card
            item {
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "Hardware YubiKeys (${activeYubiKeys.size})",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = c.textPrimary,
                            )
                            Text(
                                "Enroll Primary & Backup YubiKeys over NFC or USB-C",
                                fontSize = 11.sp,
                                color = c.textSecondary,
                            )
                        }
                        VaultPrimaryButton(
                            text = "Enroll",
                            onClick = {
                                if (!ui.vaultUnlocked) onOpenUnlock()
                                else showEnrollForm = !showEnrollForm
                            },
                            icon = { Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(15.dp)) },
                        )
                    }

                    if (showEnrollForm) {
                        Spacer(Modifier.height(12.dp))
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = c.subtleBg,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedTextField(
                                    value = ykLabel,
                                    onValueChange = { ykLabel = it },
                                    label = { Text("YubiKey Label (e.g. YubiKey 5C NFC)") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(10.dp),
                                )
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(checked = requirePin, onCheckedChange = { requirePin = it })
                                    Text("Require hardware FIDO2 PIN", fontSize = 12.sp, color = c.textSecondary)
                                }
                                VaultPrimaryButton(
                                    text = "Tap NFC or Plug USB-C YubiKey",
                                    onClick = {
                                        val lbl = ykLabel.trim().ifBlank { "YubiKey #${activeYubiKeys.size + 1}" }
                                        showEnrollForm = false
                                        ykLabel = ""
                                        onStartEnrollYubiKey(lbl, requirePin)
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    icon = { Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(16.dp)) },
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    if (activeYubiKeys.isEmpty()) {
                        Text(
                            "No YubiKeys enrolled yet. Tap Enroll to register your YubiKey 5 NFC or 5C NFC.",
                            fontSize = 12.sp,
                            color = c.textSecondary,
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            activeYubiKeys.forEach { rec ->
                                Surface(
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
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Text(
                                                    rec.slot.label,
                                                    fontSize = 13.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = c.textPrimary,
                                                )
                                                VaultPill(
                                                    if (rec.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF) "CTAP2 PRF" else "Gated",
                                                    c.emeraldBg,
                                                    c.emeraldBorder,
                                                    c.emeraldText,
                                                    mono = true,
                                                )
                                            }
                                            Text(
                                                "FP ${shortFingerprint(rec.slot.keyFingerprint)} · SignCount ${rec.signCount}",
                                                fontSize = 11.sp,
                                                fontFamily = FontFamily.Monospace,
                                                color = c.textSecondary,
                                            )
                                        }
                                        IconButton(onClick = { revokeTarget = rec }) {
                                            Icon(Icons.Rounded.Delete, contentDescription = "Revoke", tint = c.roseText, modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Printable Fallback Recovery Kit Card
            item {
                VaultCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "Printable Fallback Recovery Kit",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = c.textPrimary,
                            )
                            Text(
                                "256-bit offline paper key · PBKDF2-HMAC-SHA256 (600,000 iters)",
                                fontSize = 11.sp,
                                color = c.textSecondary,
                            )
                        }
                        if (activeRecovery != null) {
                            VaultPill(
                                if (activeRecovery.recoveryVerified) "Verified" else "Active",
                                c.emeraldBg,
                                c.emeraldBorder,
                                c.emeraldText,
                            )
                        }
                    }
                    if (activeRecovery != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Fingerprint: ${shortFingerprint(activeRecovery.slot.keyFingerprint)}",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = c.textPrimary,
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        VaultOutlineButton(
                            text = "Test Paper Key",
                            onClick = { showTestRK = !showTestRK },
                            modifier = Modifier.weight(1f),
                            icon = { Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(15.dp)) },
                        )
                        VaultPrimaryButton(
                            text = "Rotate & Print",
                            enabled = !ui.busy,
                            onClick = {
                                if (!ui.vaultUnlocked) onOpenUnlock() else onStartRotateRecovery()
                            },
                            modifier = Modifier.weight(1f),
                            icon = { Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp)) },
                        )
                    }

                    if (showTestRK) {
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = testRKInput,
                            onValueChange = { testRKInput = it },
                            label = { Text("Enter or Scan EVK1-... Recovery Key") },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            maxLines = 3,
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            VaultOutlineButton(
                                text = "Scan QR",
                                onClick = { showQrScanner = true },
                                icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            )
                            VaultPrimaryButton(
                                text = if (ui.busy) "Verifying..." else "Verify Printed Key",
                                enabled = !ui.busy && testRKInput.isNotBlank(),
                                onClick = {
                                    val k = testRKInput
                                    testRKInput = ""
                                    onTestRecoveryKey(k)
                                },
                                modifier = Modifier.weight(1f),
                                icon = { Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            )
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
                testRKInput = scanned
            },
            onDismiss = { showQrScanner = false },
        )
    }

    if (revokeTarget != null) {
        val t = revokeTarget!!
        AlertDialog(
            onDismissRequest = { revokeTarget = null },
            title = { Text("Revoke Key Slot?") },
            text = { Text("Revoke \"${t.slot.label}\" (${shortFingerprint(t.slot.keyFingerprint)})? It will immediately stop working to unlock or sign in.") },
            confirmButton = {
                TextButton(onClick = {
                    revokeTarget = null
                    onRevokeSlot(t.slot.slotId)
                }) {
                    Text("Revoke", color = c.roseText, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { revokeTarget = null }) { Text("Cancel") }
            },
        )
    }
}
