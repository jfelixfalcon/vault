package com.emicolabs.vault

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.fragment.app.FragmentActivity
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.hardware.AndroidDeviceKeyManager
import com.emicolabs.vault.network.RemoteUnlockRequestItem
import com.emicolabs.vault.state.VaultViewModel
import com.emicolabs.vault.state.YubiKeyTask
import com.emicolabs.vault.ui.screens.AuditSettingsScreen
import com.emicolabs.vault.ui.screens.AuthScreen
import com.emicolabs.vault.ui.screens.DashboardScreen
import com.emicolabs.vault.ui.screens.DecryptScreen
import com.emicolabs.vault.ui.screens.DrivesScreen
import com.emicolabs.vault.ui.screens.KeysScreen
import com.emicolabs.vault.ui.screens.QrScannerDialog
import com.emicolabs.vault.ui.screens.RecoveryKitDialog
import com.emicolabs.vault.ui.screens.YubiKeyPromptDialog
import com.emicolabs.vault.ui.theme.LocalSuppressBackgroundLock
import com.emicolabs.vault.ui.theme.LocalVaultColors
import com.emicolabs.vault.ui.theme.VaultBanner
import com.emicolabs.vault.ui.theme.VaultOutlineButton
import com.emicolabs.vault.ui.theme.VaultPrimaryButton
import com.emicolabs.vault.ui.theme.VaultTheme
import com.yubico.yubikit.android.YubiKitManager
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable
import com.yubico.yubikit.android.transport.usb.UsbConfiguration
import com.yubico.yubikit.android.transport.usb.UsbYubiKeyDevice

enum class MainTab { OVERVIEW, DRIVES, DECRYPT, KEYS, SETTINGS }

class MainActivity : FragmentActivity() {
    private val vm: VaultViewModel by viewModels()
    private lateinit var yubiKit: YubiKitManager

    private val currentPinState = mutableStateOf("")
    private val usbDeviceState = mutableStateOf<UsbYubiKeyDevice?>(null)
    private val offlineDecryptMode = mutableStateOf(false)
    private val selectedTab = mutableStateOf(MainTab.OVERVIEW)

    @Volatile
    private var biometricInProgress = false

    private fun promptBiometric(
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
    ) {
        biometricInProgress = true
        vm.suppressNextBackgroundLock()
        AndroidDeviceKeyManager.authenticateBiometric(
            activity = this,
            title = title,
            subtitle = subtitle,
            onSuccess = {
                biometricInProgress = false
                onSuccess()
            },
            onError = { err ->
                biometricInProgress = false
                vm.showError(err)
            },
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Industry security best practice: block screenshots, screen recording, and recents preview
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        yubiKit = YubiKitManager(this)
        handleIncomingEvltIntent(intent)

        setContent {
            val ui by vm.ui.collectAsState()
            var showUnlockDialog by remember { mutableStateOf(false) }
            var showDesktopQrScanner by remember { mutableStateOf(false) }

            val hasLocalAndroidKey = ui.localAndroidKey != null &&
                ui.vault?.vaultId == ui.localAndroidKey?.vaultId &&
                ui.keySlots.any {
                    !it.revoked &&
                        it.slot.slotType == EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY &&
                        it.slot.slotId == ui.localAndroidKey?.slotId
                }

            VaultTheme(themeMode = ui.themeMode) {
                CompositionLocalProvider(LocalSuppressBackgroundLock provides vm::suppressNextBackgroundLock) {
                val c = LocalVaultColors.current

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(c.pageBg),
                ) {
                    if (ui.auth?.authenticated != true) {
                        if (offlineDecryptMode.value) {
                            Scaffold(containerColor = c.pageBg) { pad ->
                                Box(modifier = Modifier.padding(pad)) {
                                    Column {
                                        if (ui.error != null) {
                                            Box(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                                                VaultBanner(ui.error!!, isError = true, onDismiss = vm::clearMessages)
                                            }
                                        }
                                        if (ui.banner != null) {
                                            Box(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                                                VaultBanner(ui.banner!!, isError = false, onDismiss = vm::clearMessages)
                                            }
                                        }
                                        DecryptScreen(
                                            ui = ui,
                                            offlineOnly = true,
                                            onBackToAuth = { offlineDecryptMode.value = false },
                                            onPickEvltFile = { vm.inspectLocalEvltFile(this@MainActivity, it) },
                                            onDecryptWithSession = vm::decryptLocalWithActiveSession,
                                            onDecryptWithAndroidKey = {
                                                promptBiometric(
                                                    title = "Decrypt Offline Archive",
                                                    subtitle = "Confirm biometrics to unwrap this .evlt container using Android Keystore",
                                                ) {
                                                    vm.decryptLocalWithAndroidDeviceKey()
                                                }
                                            },
                                            onStartYubiKeyOfflineDecrypt = { task ->
                                                currentPinState.value = ""
                                                vm.startYubiKeyTask(task)
                                                maybeDispatchConnectedUsb()
                                            },
                                            onDecryptWithRecoveryKey = vm::decryptLocalWithRecoveryKey,
                                            onExportSingleFile = { rel, dest ->
                                                vm.exportDecryptedFileToUri(this@MainActivity, rel, dest)
                                            },
                                            onExportAllToFolder = { tree ->
                                                vm.exportAllDecryptedToFolder(this@MainActivity, tree)
                                            },
                                            onClearAndWipe = vm::clearLocalDecryptAndWipe,
                                        )
                                    }
                                }
                            }
                        } else {
                            AuthScreen(
                                ui = ui,
                                onThemeChange = vm::setThemeMode,
                                onUpdateServer = { vm.updateServerConnection(it, clearPin = true) },
                                onSubmitAuth = vm::submitSetupOrLogin,
                                onAndroidBiometricLogin = {
                                    promptBiometric(
                                        title = "Sign In & Unlock Vault",
                                        subtitle = "Confirm biometrics to sign in and unlock your Zero-Knowledge Vault",
                                    ) {
                                        vm.loginWithAndroidDeviceKey(autoUnlockVault = true)
                                    }
                                },
                                onYubiKeyLogin = { user ->
                                    currentPinState.value = ""
                                    vm.startYubiKeyTask(YubiKeyTask.Login(user.ifBlank { "admin" }, null))
                                    maybeDispatchConnectedUsb()
                                },
                                onOpenOfflineDecrypt = { offlineDecryptMode.value = true },
                                onApproveTlsPin = vm::approveTlsPin,
                                onDismissTlsPrompt = vm::dismissTlsPrompt,
                                onClearMessages = vm::clearMessages,
                            )
                        }
                    } else {
                        MainVaultScaffold(
                            ui = ui,
                            selectedTab = selectedTab.value,
                            onSelectTab = {
                                vm.touchActivity()
                                selectedTab.value = it
                            },
                            onRefresh = vm::refreshAll,
                            onOpenUnlock = { showUnlockDialog = true },
                            onLockVault = vm::lockVault,
                            vm = vm,
                            onStartYubiKeyTask = { task ->
                                currentPinState.value = ""
                                vm.startYubiKeyTask(task)
                                maybeDispatchConnectedUsb()
                            },
                            onStartEnrollAndroidKey = { label ->
                                promptBiometric(
                                    title = "Enroll Android Hardware Key",
                                    subtitle = "Authorize Android Keystore (StrongBox/TEE) to seal a biometric Vault key",
                                ) {
                                    vm.enrollThisAndroidDevice(label)
                                }
                            },
                            onDecryptWithAndroidKey = {
                                promptBiometric(
                                    title = "Decrypt Offline Archive",
                                    subtitle = "Confirm biometrics to unwrap this .evlt container using Android Keystore",
                                ) {
                                    vm.decryptLocalWithAndroidDeviceKey()
                                }
                            },
                            onApproveRemoteUnlock = { req ->
                                promptBiometric(
                                    title = "Approve Desktop Vault Unlock",
                                    subtitle = "Code ${req.verificationCode} · ${req.clientLabel}",
                                ) {
                                    vm.approveRemoteUnlock(req)
                                }
                            },
                            onDenyRemoteUnlock = vm::denyRemoteUnlock,
                            onScanDesktopUnlockQr = { showDesktopQrScanner = true },
                        )
                    }

                    // Vault Unlock Modal (Android Biometrics + YubiKey NFC/USB-C + QR/Manual Recovery Key)
                    if (showUnlockDialog && ui.vault?.initialized == true) {
                        VaultUnlockDialog(
                            hasLocalAndroidKey = hasLocalAndroidKey,
                            localAndroidLabel = ui.localAndroidKey?.label ?: "This Phone",
                            hasYubiKeys = ui.keySlots.any {
                                !it.revoked && (it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF ||
                                    it.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE)
                            },
                            busy = ui.busy,
                            onUnlockAndroidBiometric = {
                                showUnlockDialog = false
                                promptBiometric(
                                    title = "Unlock Zero-Knowledge Vault",
                                    subtitle = "Confirm biometrics to unwrap your Vault Master Key in RAM",
                                ) {
                                    vm.unlockVaultWithAndroidDeviceKey()
                                }
                            },
                            onTapYubiKey = {
                                showUnlockDialog = false
                                currentPinState.value = ""
                                vm.startYubiKeyTask(YubiKeyTask.UnlockVault)
                                maybeDispatchConnectedUsb()
                            },
                            onUnlockRecovery = { key ->
                                showUnlockDialog = false
                                vm.unlockWithRecoveryKey(key)
                            },
                            onDismiss = { showUnlockDialog = false },
                        )
                    }

                    // Desktop Unlock QR Code Scanner
                    if (showDesktopQrScanner) {
                        QrScannerDialog(
                            title = "Scan Desktop Unlock QR",
                            subtitle = "Point your camera at the QR code in your desktop browser's Unlock with Phone tab.",
                            onScanned = { scanned ->
                                showDesktopQrScanner = false
                                vm.inspectRemoteUnlockQr(scanned)
                            },
                            onDismiss = { showDesktopQrScanner = false },
                        )
                    }

                    // Inspected Desktop Unlock Confirmation Dialog (from QR Scan)
                    val inspectedReq = ui.inspectedRemoteUnlock
                    if (inspectedReq != null) {
                        RemoteUnlockConfirmDialog(
                            req = inspectedReq,
                            busy = ui.busy,
                            onApprove = {
                                promptBiometric(
                                    title = "Approve Desktop Vault Unlock",
                                    subtitle = "Code ${inspectedReq.verificationCode} · ${inspectedReq.clientLabel}",
                                ) {
                                    vm.approveRemoteUnlock(inspectedReq)
                                }
                            },
                            onDeny = { vm.denyRemoteUnlock(inspectedReq.requestId) },
                            onDismiss = vm::dismissInspectedRemoteUnlock,
                        )
                    }

                    // Hardware-Gated Passphrase Dialog (if a desktop-enrolled non-PRF YubiKey is used)
                    if (ui.pendingGateSlot != null) {
                        HardwareGatePassphraseDialog(
                            slotLabel = ui.pendingGateSlot!!.slot.label,
                            busy = ui.busy,
                            onSubmit = vm::finishHardwareGatePassphrase,
                            onDismiss = vm::clearMessages,
                        )
                    }

                    // Active YubiKey NFC / USB-C Prompt Dialog
                    val activeTask = ui.activeYubiKeyTask
                    if (activeTask != null) {
                        YubiKeyPromptDialog(
                            task = activeTask,
                            statusMessage = ui.yubiKeyStatus,
                            needsPin = ui.yubiKeyNeedsPin,
                            pinValue = currentPinState.value,
                            onPinChange = { currentPinState.value = it },
                            hasPendingUsbDevice = usbDeviceState.value != null,
                            onRetryUsbWithPin = {
                                val dev = usbDeviceState.value
                                if (dev != null) {
                                    val pin = currentPinState.value.takeIf { it.isNotEmpty() }?.toCharArray()
                                    vm.onYubiKeyDiscovered(dev, pin)
                                }
                            },
                            onCancel = {
                                currentPinState.value = ""
                                vm.cancelYubiKeyTask()
                            },
                        )
                    }

                    // Printable Emergency Fallback Recovery Kit Modal
                    val draft = ui.recoveryDraft
                    if (draft != null) {
                        RecoveryKitDialog(
                            draft = draft,
                            busy = ui.busy,
                            onCancel = vm::cancelRecoveryDraft,
                            onConfirm = vm::confirmSealRecoveryDraft,
                        )
                    }
                }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingEvltIntent(intent)
    }

    private fun handleIncomingEvltIntent(intent: Intent?) {
        val uri: Uri? = intent?.data
        if (intent?.action == Intent.ACTION_VIEW && uri != null) {
            vm.inspectLocalEvltFile(this, uri)
            selectedTab.value = MainTab.DECRYPT
            if (vm.ui.value.auth?.authenticated != true) {
                offlineDecryptMode.value = true
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.onAppForegrounded()
        yubiKit.startUsbDiscovery(UsbConfiguration()) { device ->
            usbDeviceState.value = device
            device.setOnClosed {
                if (usbDeviceState.value === device) {
                    usbDeviceState.value = null
                }
            }
            if (vm.ui.value.activeYubiKeyTask != null && !vm.ui.value.yubiKeyNeedsPin) {
                val pin = currentPinState.value.takeIf { it.isNotEmpty() }?.toCharArray()
                vm.onYubiKeyDiscovered(device, pin)
            }
        }
        try {
            yubiKit.startNfcDiscovery(NfcConfiguration(), this) { device ->
                if (vm.ui.value.activeYubiKeyTask != null) {
                    val pin = currentPinState.value.takeIf { it.isNotEmpty() }?.toCharArray()
                    vm.onYubiKeyDiscovered(device, pin)
                }
            }
        } catch (_: NfcNotAvailable) {
            // Device without NFC or NFC disabled — USB-C YubiKey, Android Biometrics & QR still work
        }
    }

    override fun onPause() {
        super.onPause()
        yubiKit.stopUsbDiscovery()
        yubiKit.stopNfcDiscovery(this)
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !biometricInProgress) {
            vm.onAppBackgrounded()
        }
    }

    private fun maybeDispatchConnectedUsb() {
        val dev = usbDeviceState.value
        if (dev != null && vm.ui.value.activeYubiKeyTask != null) {
            val pin = currentPinState.value.takeIf { it.isNotEmpty() }?.toCharArray()
            vm.onYubiKeyDiscovered(dev, pin)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainVaultScaffold(
    ui: com.emicolabs.vault.state.VaultUiState,
    selectedTab: MainTab,
    onSelectTab: (MainTab) -> Unit,
    onRefresh: () -> Unit,
    onOpenUnlock: () -> Unit,
    onLockVault: () -> Unit,
    vm: VaultViewModel,
    onStartYubiKeyTask: (YubiKeyTask) -> Unit,
    onStartEnrollAndroidKey: (String) -> Unit,
    onDecryptWithAndroidKey: () -> Unit,
    onApproveRemoteUnlock: (RemoteUnlockRequestItem) -> Unit,
    onDenyRemoteUnlock: (String) -> Unit,
    onScanDesktopUnlockQr: () -> Unit,
) {
    val c = LocalVaultColors.current
    val context = LocalContext.current

    Scaffold(
        containerColor = c.pageBg,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = c.cardBg,
                    titleContentColor = c.textPrimary,
                ),
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = androidx.compose.ui.graphics.Color(0xFF1E1C44),
                            border = BorderStroke(1.dp, c.border),
                            modifier = Modifier.size(34.dp),
                        ) {
                            Image(
                                painter = painterResource(id = R.drawable.vault_brand_icon),
                                contentDescription = "Vault Logo",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .fillMaxSize()
                                    .clip(RoundedCornerShape(10.dp)),
                            )
                        }
                        Column {
                            Text("Vault", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                            Text("Zero-Knowledge Vault", fontSize = 10.sp, color = c.textMuted)
                        }
                    }
                },
                actions = {
                    if (ui.vault?.initialized == true) {
                        IconButton(onClick = if (ui.vaultUnlocked) onLockVault else onOpenUnlock) {
                            Icon(
                                if (ui.vaultUnlocked) Icons.Rounded.LockOpen else Icons.Rounded.Lock,
                                contentDescription = if (ui.vaultUnlocked) "Lock vault" else "Unlock vault",
                                tint = if (ui.vaultUnlocked) c.emeraldText else c.amberText,
                            )
                        }
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh", tint = c.textSecondary)
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar(containerColor = c.cardBg, tonalElevation = 0.dp) {
                val items = listOf(
                    Triple(MainTab.OVERVIEW, "Overview", Icons.Rounded.Dashboard),
                    Triple(MainTab.DRIVES, "Drives", Icons.Rounded.Storage),
                    Triple(MainTab.DECRYPT, "Decrypt", Icons.Rounded.FileOpen),
                    Triple(MainTab.KEYS, "Keys", Icons.Rounded.Key),
                    Triple(MainTab.SETTINGS, "Audit", Icons.Rounded.Security),
                )
                for ((tab, label, icon) in items) {
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { onSelectTab(tab) },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label, fontSize = 11.sp) },
                    )
                }
            }
        },
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {
            // Live Desktop Unlock Request Banner (auto-surfaces whenever desktop requests Android unlock!)
            val pendingReq = ui.pendingRemoteUnlocks.firstOrNull()
            if (pendingReq != null) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = c.accentBg,
                    border = BorderStroke(1.5.dp, c.primaryBtnBg),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.Computer, contentDescription = null, tint = c.textPrimary)
                                Column {
                                    Text(
                                        "Desktop Unlock Request",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = c.textPrimary,
                                    )
                                    Text(
                                        "${pendingReq.clientLabel}${if (pendingReq.ipAddress.isNotBlank()) " · ${pendingReq.ipAddress}" else ""}",
                                        fontSize = 11.sp,
                                        color = c.textSecondary,
                                    )
                                }
                            }
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = c.cardBg,
                                border = BorderStroke(1.dp, c.border),
                            ) {
                                Text(
                                    pendingReq.verificationCode,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                    color = c.textPrimary,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                )
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            VaultOutlineButton(
                                text = "Deny",
                                tint = c.roseText,
                                enabled = !ui.busy,
                                onClick = { onDenyRemoteUnlock(pendingReq.requestId) },
                                modifier = Modifier.weight(0.75f),
                                icon = { Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            )
                            VaultPrimaryButton(
                                text = "Approve (Biometrics)",
                                enabled = !ui.busy,
                                onClick = { onApproveRemoteUnlock(pendingReq) },
                                modifier = Modifier.weight(1.4f),
                                icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            )
                        }
                    }
                }
            }

            if (ui.error != null) {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                    VaultBanner(ui.error, isError = true, onDismiss = vm::clearMessages)
                }
            }
            if (ui.banner != null) {
                Box(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                    VaultBanner(ui.banner, isError = false, onDismiss = vm::clearMessages)
                }
            }

            when (selectedTab) {
                MainTab.OVERVIEW -> DashboardScreen(
                    ui = ui,
                    onOpenUnlock = onOpenUnlock,
                    onLockVault = onLockVault,
                    onScanDesktopUnlockQr = onScanDesktopUnlockQr,
                    onGoDrives = { onSelectTab(MainTab.DRIVES) },
                    onGoDecrypt = { onSelectTab(MainTab.DECRYPT) },
                    onGoKeys = { onSelectTab(MainTab.KEYS) },
                    onGoAudit = { onSelectTab(MainTab.SETTINGS) },
                )

                MainTab.DRIVES -> DrivesScreen(
                    ui = ui,
                    onOpenUnlock = onOpenUnlock,
                    onGoKeys = { onSelectTab(MainTab.KEYS) },
                    onEncryptFolder = { uri, label, notes, shred ->
                        vm.encryptAndUploadFolderTree(context, uri, label, notes, shred)
                    },
                    onEncryptFiles = { uris, label, notes, shred ->
                        vm.encryptAndUploadFiles(context, uris, label, notes, shred)
                    },
                    onDownloadArchiveToUri = { arc, dest ->
                        vm.downloadEncryptedArchiveToUri(context, arc, dest)
                    },
                    onInspectArchive = { arc ->
                        vm.loadServerArchiveForInspect(arc)
                        onSelectTab(MainTab.DECRYPT)
                    },
                    onVerifyArchive = vm::verifyArchive,
                    onResealArchive = vm::resealArchive,
                    onShredArchive = vm::shredArchive,
                )

                MainTab.DECRYPT -> DecryptScreen(
                    ui = ui,
                    offlineOnly = false,
                    onPickEvltFile = { vm.inspectLocalEvltFile(context, it) },
                    onDecryptWithSession = vm::decryptLocalWithActiveSession,
                    onDecryptWithAndroidKey = onDecryptWithAndroidKey,
                    onStartYubiKeyOfflineDecrypt = onStartYubiKeyTask,
                    onDecryptWithRecoveryKey = vm::decryptLocalWithRecoveryKey,
                    onExportSingleFile = { rel, dest -> vm.exportDecryptedFileToUri(context, rel, dest) },
                    onExportAllToFolder = { tree -> vm.exportAllDecryptedToFolder(context, tree) },
                    onClearAndWipe = vm::clearLocalDecryptAndWipe,
                )

                MainTab.KEYS -> KeysScreen(
                    ui = ui,
                    onStartVaultInit = vm::startVaultInit,
                    onOpenUnlock = onOpenUnlock,
                    onStartEnrollAndroidKey = onStartEnrollAndroidKey,
                    onScanDesktopUnlockQr = onScanDesktopUnlockQr,
                    onStartEnrollYubiKey = { label, requirePin ->
                        onStartYubiKeyTask(
                            YubiKeyTask.Enroll(
                                label = label,
                                userVerification = if (requirePin) "required" else "preferred",
                            )
                        )
                    },
                    onStartRotateRecovery = vm::startRotateRecoveryKey,
                    onTestRecoveryKey = vm::testRecoveryKey,
                    onRevokeSlot = vm::revokeKeySlot,
                )

                MainTab.SETTINGS -> AuditSettingsScreen(
                    ui = ui,
                    onThemeChange = vm::setThemeMode,
                    onLockOnBackgroundChange = vm::setLockOnBackground,
                    onVerifyAuditChain = vm::verifyAuditChain,
                    onUpdatePolicy = vm::updateSecurityPolicy,
                    onChangePassword = vm::changeAccountPassword,
                    onUpdateServer = vm::updateServerConnection,
                    onLogout = vm::logout,
                )
            }
        }
    }
}

@Composable
private fun VaultUnlockDialog(
    hasLocalAndroidKey: Boolean,
    localAndroidLabel: String,
    hasYubiKeys: Boolean,
    busy: Boolean,
    onUnlockAndroidBiometric: () -> Unit,
    onTapYubiKey: () -> Unit,
    onUnlockRecovery: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val c = LocalVaultColors.current
    var rkInput by remember { mutableStateOf("") }
    var showQr by remember { mutableStateOf(false) }

    Dialog(onDismissRequest = onDismiss) {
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
                Text("Unlock Zero-Knowledge Vault", fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Text(
                    "Your 256-bit Master Key is unwrapped strictly inside volatile phone RAM and wiped on lock.",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )

                if (hasLocalAndroidKey) {
                    VaultPrimaryButton(
                        text = "Unlock with $localAndroidLabel (Biometrics)",
                        enabled = !busy,
                        onClick = onUnlockAndroidBiometric,
                        modifier = Modifier.fillMaxWidth(),
                        icon = { Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp)) },
                    )
                }

                if (hasYubiKeys) {
                    if (hasLocalAndroidKey) {
                        VaultOutlineButton(
                            text = "Tap YubiKey (NFC / USB-C)",
                            enabled = !busy,
                            onClick = onTapYubiKey,
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(18.dp)) },
                        )
                    } else {
                        VaultPrimaryButton(
                            text = "Tap YubiKey (NFC / USB-C)",
                            enabled = !busy,
                            onClick = onTapYubiKey,
                            modifier = Modifier.fillMaxWidth(),
                            icon = { Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(18.dp)) },
                        )
                    }
                }

                OutlinedTextField(
                    value = rkInput,
                    onValueChange = { rkInput = it },
                    label = { Text("Printed Fallback Recovery Key (EVK1-...)") },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    maxLines = 3,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(
                        text = "Scan QR",
                        onClick = { showQr = true },
                        icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                    VaultPrimaryButton(
                        text = "Unlock with Key",
                        enabled = !busy && rkInput.isNotBlank(),
                        onClick = { onUnlockRecovery(rkInput) },
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(2.dp))
                VaultOutlineButton(text = "Cancel", onClick = onDismiss, modifier = Modifier.fillMaxWidth())
            }
        }
    }

    if (showQr) {
        QrScannerDialog(
            onScanned = { scanned ->
                showQr = false
                rkInput = scanned
            },
            onDismiss = { showQr = false },
        )
    }
}

@Composable
private fun RemoteUnlockConfirmDialog(
    req: RemoteUnlockRequestItem,
    busy: Boolean,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    onDismiss: () -> Unit,
) {
    val c = LocalVaultColors.current
    Dialog(onDismissRequest = onDismiss) {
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
                    Icon(Icons.Rounded.Computer, contentDescription = null, tint = c.textPrimary)
                    Column {
                        Text("Approve Desktop Unlock?", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                        Text(
                            "${req.clientLabel}${if (req.ipAddress.isNotBlank()) " · ${req.ipAddress}" else ""}",
                            fontSize = 12.sp,
                            color = c.textSecondary,
                        )
                    }
                }
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = c.accentBg,
                    border = BorderStroke(1.dp, c.border),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text("VERIFY MATCHING CODE ON DESKTOP", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = c.textMuted)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            req.verificationCode,
                            fontSize = 24.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = c.textPrimary,
                        )
                    }
                }
                Text(
                    "Your Vault Master Key will be end-to-end encrypted with ephemeral ECDH P-256 directly to that browser session.",
                    fontSize = 12.sp,
                    color = c.textSecondary,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    VaultOutlineButton(
                        text = "Deny",
                        tint = c.roseText,
                        enabled = !busy,
                        onClick = onDeny,
                        modifier = Modifier.weight(0.8f),
                        icon = { Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                    VaultPrimaryButton(
                        text = "Approve",
                        enabled = !busy,
                        onClick = onApprove,
                        modifier = Modifier.weight(1.3f),
                        icon = { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp)) },
                    )
                }
            }
        }
    }
}

@Composable
private fun HardwareGatePassphraseDialog(
    slotLabel: String,
    busy: Boolean,
    onSubmit: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val c = LocalVaultColors.current
    var pass by remember { mutableStateOf("") }
    Dialog(onDismissRequest = onDismiss) {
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
                Text("Hardware-Gated Slot Passphrase", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = c.textPrimary)
                Text("YubiKey \"$slotLabel\" presence verified. Enter its slot passphrase to unwrap the VMK.", fontSize = 12.sp, color = c.textSecondary)
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Slot Passphrase") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    VaultOutlineButton(text = "Cancel", onClick = onDismiss, modifier = Modifier.weight(1f))
                    VaultPrimaryButton(
                        text = "Unlock",
                        enabled = !busy && pass.isNotBlank(),
                        onClick = { onSubmit(pass) },
                        modifier = Modifier.weight(1.2f),
                    )
                }
            }
        }
    }
}
