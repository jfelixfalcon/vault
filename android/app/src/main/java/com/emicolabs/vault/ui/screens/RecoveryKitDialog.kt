package com.emicolabs.vault.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.print.PrintAttributes
import android.print.PrintManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.shortFingerprint
import com.emicolabs.vault.state.RecoveryKitDraft
import com.emicolabs.vault.ui.theme.LocalSuppressBackgroundLock
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPrimaryButton
import com.google.zxing.BarcodeFormat
import com.google.zxing.MultiFormatWriter
import java.io.ByteArrayOutputStream
import android.util.Base64

@Composable
fun RecoveryKitDialog(
    draft: RecoveryKitDraft,
    busy: Boolean,
    onCancel: () -> Unit,
    onConfirm: () -> Unit,
) {
    val context = LocalContext.current
    val c = LocalVaultColors.current
    val suppressAutoLock = LocalSuppressBackgroundLock.current
    val blocks = remember(draft.formattedKey) { draft.formattedKey.split("-").drop(1) }
    val expectedChallenge = remember(blocks) { "${blocks.getOrElse(2) { "" }}-${blocks.getOrElse(13) { "" }}" }
    val qrBitmap = remember(draft.formattedKey) { renderQrBitmap(draft.formattedKey, 360) }

    var ackChecked by remember { mutableStateOf(false) }
    var verifyInput by remember { mutableStateOf("") }
    var copied by remember { mutableStateOf(false) }

    val normalized = verifyInput.trim().uppercase().replace(Regex("\\s+"), "-")
    val matched = normalized == expectedChallenge ||
        normalized.replace("-", "") == expectedChallenge.replace("-", "")

    Dialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(0.95f)
                .padding(vertical = 16.dp),
            shape = RoundedCornerShape(20.dp),
            color = c.cardBg,
            border = BorderStroke(1.dp, c.border),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    if (draft.mode == "init") "Printable Emergency Fallback Recovery Kit"
                    else "Rotate Emergency Fallback Recovery Kit",
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = c.textPrimary,
                )
                Text(
                    "Generated strictly on your phone and NEVER sent to the server. Print or save as PDF now — it is shown once only.",
                    fontSize = 12.sp,
                    color = c.amberText,
                )

                // White Archival Preview Card
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color.White,
                    border = BorderStroke(1.dp, Color(0xFFCBD5E1)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            "VAULT FALLBACK RECOVERY KEY · FP ${shortFingerprint(draft.fingerprint)}",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFF0F172A),
                        )
                        if (qrBitmap != null) {
                            Image(
                                bitmap = qrBitmap.asImageBitmap(),
                                contentDescription = "Recovery Key QR Code",
                                modifier = Modifier
                                    .size(164.dp)
                                    .background(Color.White),
                            )
                        }
                        // 2-column numbered blocks
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            blocks.chunked(2).forEachIndexed { rowIdx, pair ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    pair.forEachIndexed { colIdx, blk ->
                                        val num = rowIdx * 2 + colIdx + 1
                                        Surface(
                                            modifier = Modifier.weight(1f),
                                            shape = RoundedCornerShape(8.dp),
                                            color = Color(0xFFF8FAFC),
                                            border = BorderStroke(1.dp, Color(0xFFE2E8F0)),
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                            ) {
                                                Text(
                                                    String.format("%02d", num),
                                                    fontSize = 10.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = Color(0xFF94A3B8),
                                                )
                                                Text(
                                                    blk,
                                                    fontSize = 13.sp,
                                                    fontWeight = FontWeight.Bold,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = Color(0xFF0F172A),
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Text(
                            draft.formattedKey,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFF334155),
                        )
                    }
                }

                // Print & Copy buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultPrimaryButton(
                        text = "Print / Save PDF",
                        onClick = {
                            suppressAutoLock()
                            printRecoveryKitSheet(context, draft, qrBitmap)
                        },
                        modifier = Modifier.weight(1f),
                        icon = { Icon(Icons.Rounded.Print, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                    VaultOutlineButton(
                        text = if (copied) "Copied" else "Copy Key",
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("Vault Recovery Key", draft.formattedKey))
                            copied = true
                        },
                        icon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }

                // Verification gate
                Text(
                    "Confirm Block #3 and Block #14 (e.g. ABCD-EFGH):",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = c.textPrimary,
                )
                OutlinedTextField(
                    value = verifyInput,
                    onValueChange = { verifyInput = it },
                    placeholder = { Text("XXXX-XXXX") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )

                Row(verticalAlignment = Alignment.Top) {
                    Checkbox(checked = ackChecked, onCheckedChange = { ackChecked = it })
                    Text(
                        "I have printed or securely stored this Fallback Recovery Kit. I understand the server never sees this key.",
                        fontSize = 11.sp,
                        color = c.textSecondary,
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }

                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(
                        text = "Cancel",
                        enabled = !busy,
                        onClick = onCancel,
                        modifier = Modifier.weight(1f),
                    )
                    VaultPrimaryButton(
                        text = if (busy) "Sealing..." else "Confirm & Seal",
                        enabled = !busy && ackChecked && matched,
                        onClick = onConfirm,
                        modifier = Modifier.weight(1.4f),
                    )
                }
            }
        }
    }
}

fun renderQrBitmap(content: String, sizePx: Int): Bitmap? = runCatching {
    val matrix = MultiFormatWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
    val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
    for (x in 0 until sizePx) {
        for (y in 0 until sizePx) {
            bmp.setPixel(x, y, if (matrix.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
        }
    }
    bmp
}.getOrNull()

private fun printRecoveryKitSheet(context: Context, draft: RecoveryKitDraft, qr: Bitmap?) {
    val qrDataUri = if (qr != null) {
        val baos = ByteArrayOutputStream()
        qr.compress(Bitmap.CompressFormat.PNG, 100, baos)
        "data:image/png;base64," + Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
    } else ""

    val blocksHtml = draft.formattedKey.split("-").drop(1).mapIndexed { idx, blk ->
        "<div class='blk'><span>${String.format("%02d", idx + 1)}</span><strong>$blk</strong></div>"
    }.joinToString("")

    val html = """
        <!doctype html>
        <html>
        <head>
        <meta charset="utf-8"/>
        <style>
          body { font-family: -apple-system, sans-serif; color: #0f172a; padding: 24px; }
          .hdr { border-bottom: 2px solid #0f172a; padding-bottom: 12px; display: flex; justify-content: space-between; }
          .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 16px 0; }
          .blk { border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px; display: flex; justify-content: space-between; font-family: monospace; }
          .blk span { color: #94a3b8; font-size: 11px; }
          .full { background: #f1f5f9; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 11px; word-break: break-all; }
          .meta { font-family: monospace; font-size: 11px; color: #475569; margin-top: 14px; }
        </style>
        </head>
        <body>
          <div class="hdr">
            <div>
              <div style="font-size:10px;letter-spacing:1.5px;color:#64748b;">ZERO-KNOWLEDGE ARCHIVAL EMERGENCY KIT</div>
              <h2 style="margin:4px 0;">Vault Fallback Recovery Key</h2>
            </div>
            <div style="text-align:right;font-family:monospace;font-size:11px;">
              <div>FP: ${shortFingerprint(draft.fingerprint)}</div>
              <div>Issued: ${draft.createdAt.take(10)}</div>
            </div>
          </div>
          <div style="display:flex;gap:18px;align-items:center;margin-top:16px;">
            <div style="flex:1;">
              <div class="grid">$blocksHtml</div>
              <div class="full">${draft.formattedKey}</div>
            </div>
            ${if (qrDataUri.isNotEmpty()) "<img src='$qrDataUri' width='160' height='160'/>" else ""}
          </div>
          <div class="meta">
            <div>Vault ID: ${draft.vaultId}</div>
            <div>Cipher: ${EvltConstants.CIPHER_SUITE} · KDF: PBKDF2-HMAC-SHA256 (${EvltConstants.DEFAULT_PBKDF2_ITERATIONS} iters)</div>
            <div>Offline CLI: vault-cli decrypt --file backup.evlt --out ./restored</div>
          </div>
        </body>
        </html>
    """.trimIndent()

    val webView = WebView(context)
    webView.webViewClient = object : WebViewClient() {
        override fun onPageFinished(view: WebView, url: String) {
            val pm = context.getSystemService(Context.PRINT_SERVICE) as PrintManager
            val adapter = view.createPrintDocumentAdapter("Vault-Recovery-Kit-${draft.fingerprint.take(8)}")
            pm.print("Vault Emergency Recovery Kit", adapter, PrintAttributes.Builder().build())
        }
    }
    webView.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null)
}
