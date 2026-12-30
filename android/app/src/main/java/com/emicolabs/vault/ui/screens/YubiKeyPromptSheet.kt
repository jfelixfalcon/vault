package com.emicolabs.vault.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.emicolabs.vault.state.YubiKeyTask
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPrimaryButton

@Composable
fun YubiKeyPromptDialog(
    task: YubiKeyTask,
    statusMessage: String,
    needsPin: Boolean,
    pinValue: String,
    onPinChange: (String) -> Unit,
    hasPendingUsbDevice: Boolean,
    onRetryUsbWithPin: () -> Unit,
    onCancel: () -> Unit,
) {
    val c = LocalVaultColors.current
    val title = when (task) {
        is YubiKeyTask.Enroll -> "Enroll Hardware YubiKey"
        is YubiKeyTask.UnlockVault -> "Unlock Vault with YubiKey"
        is YubiKeyTask.Login -> "Sign In with YubiKey"
        is YubiKeyTask.OfflineDecrypt -> "Offline YubiKey Decrypt"
    }

    Dialog(onDismissRequest = onCancel) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = c.cardBg,
            border = BorderStroke(1.dp, c.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = c.accentBg,
                    modifier = Modifier.size(64.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Icon(Icons.Rounded.Nfc, contentDescription = null, tint = c.accentText, modifier = Modifier.size(26.dp))
                            Icon(Icons.Rounded.Usb, contentDescription = null, tint = c.accentText, modifier = Modifier.size(26.dp))
                        }
                    }
                }

                Text(
                    text = title,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = c.textPrimary,
                )

                Text(
                    text = statusMessage.ifBlank { "Hold your YubiKey against the back of your phone (NFC) or plug it into USB-C." },
                    fontSize = 12.sp,
                    color = c.textSecondary,
                    textAlign = TextAlign.Center,
                )

                if (needsPin) {
                    OutlinedTextField(
                        value = pinValue,
                        onValueChange = onPinChange,
                        label = { Text("YubiKey FIDO2 PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    )
                    if (hasPendingUsbDevice) {
                        VaultPrimaryButton(
                            text = "Submit PIN to Connected USB YubiKey",
                            enabled = pinValue.isNotEmpty(),
                            onClick = onRetryUsbWithPin,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Text(
                            "After typing your PIN above, tap your YubiKey to NFC again.",
                            fontSize = 11.sp,
                            color = c.amberText,
                            textAlign = TextAlign.Center,
                        )
                    }
                } else {
                    Spacer(Modifier.height(2.dp))
                    CircularProgressIndicator(
                        modifier = Modifier.size(26.dp),
                        strokeWidth = 2.5.dp,
                        color = c.primaryBtnBg,
                    )
                }

                Text(
                    "CTAP2 PRF hardware key derivation runs directly on the YubiKey chip — secrets never leave hardware.",
                    fontSize = 11.sp,
                    color = c.textMuted,
                    textAlign = TextAlign.Center,
                )

                VaultOutlineButton(
                    text = "Cancel",
                    onClick = onCancel,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}
