package com.emicolabs.vault.state

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.emicolabs.vault.crypto.ArchiveMetadata
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.EvltCrypto
import com.emicolabs.vault.crypto.EvltHeader
import com.emicolabs.vault.crypto.EvltStreamDecryptor
import com.emicolabs.vault.crypto.EvltStreamEncryptor
import com.emicolabs.vault.crypto.EvpkPack
import com.emicolabs.vault.crypto.KeySlot
import com.emicolabs.vault.crypto.PackInputFile
import com.emicolabs.vault.crypto.RecoveryKey
import com.emicolabs.vault.crypto.UnpackedFile
import com.emicolabs.vault.crypto.b64Decode
import com.emicolabs.vault.crypto.b64Encode
import com.emicolabs.vault.crypto.bytesToHex
import com.emicolabs.vault.hardware.AndroidDeviceKeyManager
import com.emicolabs.vault.hardware.LocalAndroidDeviceKey
import com.emicolabs.vault.hardware.YubiKeyBridge
import com.emicolabs.vault.hardware.YubiKeyPinRequiredException
import com.emicolabs.vault.network.ArchiveRecord
import com.emicolabs.vault.network.AuditChainStatus
import com.emicolabs.vault.network.AuditEvent
import com.emicolabs.vault.network.AuthStatus
import com.emicolabs.vault.network.DashboardSummary
import com.emicolabs.vault.network.KeySlotRecord
import com.emicolabs.vault.network.RemoteUnlockRequestItem
import com.emicolabs.vault.network.ServerInfo
import com.emicolabs.vault.network.TlsProbeResult
import com.emicolabs.vault.network.UntrustedServerCertificateException
import com.emicolabs.vault.network.VaultApiClient
import com.emicolabs.vault.network.VaultApiException
import com.emicolabs.vault.network.VaultState
import com.yubico.yubikit.core.YubiKeyDevice
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID

sealed class YubiKeyTask {
    data class Enroll(val label: String, val userVerification: String) : YubiKeyTask()
    data object UnlockVault : YubiKeyTask()
    data class Login(val username: String?, val mfaToken: String?) : YubiKeyTask()
    data class OfflineDecrypt(val header: EvltHeader, val uri: Uri) : YubiKeyTask()
}

data class TransferProgress(
    val title: String,
    val detail: String,
    val fraction: Float,
    val chunksCount: Int = 0,
)

data class RecoveryKitDraft(
    val mode: String, // "init" | "rotate"
    val vaultId: String,
    val vmkCopy: ByteArray?,
    val vmkCheckB64: String?,
    val vmkCheckIvB64: String?,
    val formattedKey: String,
    val fingerprint: String,
    val createdAt: String,
    val slot: KeySlot,
)

data class LocalDecryptState(
    val sourceUri: Uri? = null,
    val sourceName: String = "",
    val header: EvltHeader? = null,
    val decryptedLabel: String? = null,
    val manifestSha256: String? = null,
    val chunksVerified: Int = 0,
    val unlockedVia: String? = null,
    val files: List<UnpackedFile> = emptyList(),
    val extractedCacheDir: File? = null,
)

data class VaultUiState(
    val serverUrl: String = VaultPrefs.DEFAULT_SERVER_URL,
    val pinnedTlsSha256: String = "",
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val lockOnBackground: Boolean = true,
    val loading: Boolean = true,
    val busy: Boolean = false,
    val error: String? = null,
    val banner: String? = null,
    val tlsPrompt: TlsProbeResult? = null,

    val auth: AuthStatus? = null,
    val pendingMfaToken: String? = null,

    val summary: DashboardSummary? = null,
    val vault: VaultState? = null,
    val keySlots: List<KeySlotRecord> = emptyList(),
    val archives: List<ArchiveRecord> = emptyList(),
    val decryptedMeta: Map<String, ArchiveMetadata> = emptyMap(),
    val auditEvents: List<AuditEvent> = emptyList(),
    val auditChain: AuditChainStatus? = null,
    val serverInfo: ServerInfo? = null,

    val vaultUnlocked: Boolean = false,
    val unlockedByLabel: String = "",
    val secondsToAutoLock: Int? = null,

    val activeYubiKeyTask: YubiKeyTask? = null,
    val yubiKeyStatus: String = "",
    val yubiKeyNeedsPin: Boolean = false,
    val pendingGateSlot: KeySlotRecord? = null,

    val localAndroidKey: LocalAndroidDeviceKey? = null,
    val biometricAvailable: Boolean = false,
    val deviceModelName: String = "Android Device",
    val pendingRemoteUnlocks: List<RemoteUnlockRequestItem> = emptyList(),
    val inspectedRemoteUnlock: RemoteUnlockRequestItem? = null,

    val recoveryDraft: RecoveryKitDraft? = null,
    val transferProgress: TransferProgress? = null,
    val localDecrypt: LocalDecryptState = LocalDecryptState(),
)

class VaultViewModel(app: Application) : AndroidViewModel(app) {
    val prefs = VaultPrefs(app)
    val api = VaultApiClient(prefs.serverUrl, prefs.pinnedTlsSha256)
    val deviceKeyManager = AndroidDeviceKeyManager(app)

    private val _ui = MutableStateFlow(
        VaultUiState(
            serverUrl = prefs.serverUrl,
            pinnedTlsSha256 = prefs.pinnedTlsSha256,
            themeMode = prefs.themeMode,
            lockOnBackground = prefs.lockOnBackground,
            localAndroidKey = deviceKeyManager.loadLocalKey(),
            biometricAvailable = deviceKeyManager.canAuthenticate(app),
            deviceModelName = deviceKeyManager.deviceModelName(),
        )
    )
    val ui: StateFlow<VaultUiState> = _ui.asStateFlow()

    /** Ephemeral 32-byte Vault Master Key kept ONLY in volatile RAM; zeroized on lock/background/clear. */
    @Volatile
    private var vmk: ByteArray? = null
    @Volatile
    private var suppressNextBackgroundLock = false
    private var lastActivityMs: Long = System.currentTimeMillis()
    private var autoLockJob: Job? = null
    private var remoteUnlockPollJob: Job? = null

    init {
        refreshAuthStatus()
    }

    fun showError(message: String) {
        _ui.update { it.copy(error = message) }
    }

    fun clearMessages() {
        _ui.update { it.copy(error = null, banner = null) }
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.themeMode = mode
        _ui.update { it.copy(themeMode = mode) }
    }

    fun setLockOnBackground(enabled: Boolean) {
        prefs.lockOnBackground = enabled
        _ui.update { it.copy(lockOnBackground = enabled) }
    }

    fun updateServerConnection(url: String, clearPin: Boolean = false) {
        val clean = url.trim().trimEnd('/')
        if (clean.isBlank()) return
        prefs.serverUrl = clean
        if (clearPin) prefs.pinnedTlsSha256 = ""
        api.configure(prefs.serverUrl, prefs.pinnedTlsSha256)
        lockVault()
        _ui.update {
            it.copy(
                serverUrl = prefs.serverUrl,
                pinnedTlsSha256 = prefs.pinnedTlsSha256,
                tlsPrompt = null,
                error = null,
            )
        }
        refreshAuthStatus()
    }

    fun approveTlsPin(probe: TlsProbeResult) {
        prefs.pinnedTlsSha256 = probe.sha256Hex
        api.configure(prefs.serverUrl, prefs.pinnedTlsSha256)
        _ui.update {
            it.copy(
                pinnedTlsSha256 = prefs.pinnedTlsSha256,
                tlsPrompt = null,
                error = null,
                banner = "Pinned server TLS SHA-256 certificate.",
            )
        }
        refreshAuthStatus()
    }

    fun dismissTlsPrompt() {
        _ui.update { it.copy(tlsPrompt = null) }
    }

    fun touchActivity() {
        lastActivityMs = System.currentTimeMillis()
    }

    /**
     * Suppresses the immediate `lockOnBackground` trigger for one transient system activity
     * launched by Vault (SAF file/folder picker, CreateDocument, Print dialog, permission prompt,
     * or Biometric/Device Credential prompt). Automatically re-armed when the app resumes.
     */
    fun suppressNextBackgroundLock() {
        suppressNextBackgroundLock = true
    }

    fun onAppForegrounded() {
        suppressNextBackgroundLock = false
        touchActivity()
        _ui.update {
            it.copy(
                localAndroidKey = deviceKeyManager.loadLocalKey(),
                biometricAvailable = deviceKeyManager.canAuthenticate(getApplication()),
            )
        }
        startRemoteUnlockPollerIfEligible()
    }

    fun onAppBackgrounded() {
        stopRemoteUnlockPoller()
        if (suppressNextBackgroundLock) {
            return
        }
        if (prefs.lockOnBackground && vmk != null) {
            lockVault()
        }
    }

    fun lockVault() {
        vmk?.fill(0)
        vmk = null
        autoLockJob?.cancel()
        autoLockJob = null
        clearDecryptTempCache()
        _ui.update {
            it.copy(
                vaultUnlocked = false,
                unlockedByLabel = "",
                secondsToAutoLock = null,
                decryptedMeta = emptyMap(),
            )
        }
    }

    private fun setUnlockedVmk(newVmk: ByteArray, label: String) {
        vmk?.fill(0)
        vmk = newVmk
        lastActivityMs = System.currentTimeMillis()
        _ui.update {
            it.copy(
                vaultUnlocked = true,
                unlockedByLabel = label,
                pendingGateSlot = null,
                error = null,
            )
        }
        startAutoLockTimer()
        decryptAllArchiveLabels()
    }

    private fun startAutoLockTimer() {
        autoLockJob?.cancel()
        autoLockJob = viewModelScope.launch {
            while (isActive && vmk != null) {
                val mins = _ui.value.vault?.autoLockMinutes
                    ?: _ui.value.serverInfo?.autoLockMinutes
                    ?: 15
                val elapsedSec = ((System.currentTimeMillis() - lastActivityMs) / 1000L).toInt()
                val remaining = mins * 60 - elapsedSec
                if (remaining <= 0) {
                    lockVault()
                    break
                } else {
                    _ui.update { it.copy(secondsToAutoLock = remaining) }
                }
                delay(1000L)
            }
        }
    }

    // --- Auth & Data Refresh ---

    fun refreshAuthStatus() {
        viewModelScope.launch {
            _ui.update { it.copy(loading = true, error = null) }
            try {
                val st = withContext(Dispatchers.IO) { api.authStatus() }
                _ui.update { it.copy(auth = st, loading = false, tlsPrompt = null) }
                if (st.authenticated) {
                    refreshAll()
                }
            } catch (e: UntrustedServerCertificateException) {
                _ui.update { it.copy(loading = false, tlsPrompt = e.probe) }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        loading = false,
                        error = e.message ?: "Unable to connect to ${prefs.serverUrl}",
                    )
                }
            }
        }
    }

    fun refreshAll() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            try {
                val (sum, vsPair, arcs, auditPair, info) = withContext(Dispatchers.IO) {
                    val s = api.dashboard()
                    val v = api.getVaultState()
                    val a = api.listArchives()
                    val au = api.listAuditLogs(200)
                    val inf = api.serverInfo()
                    DataTuple(s, v, a, au, inf)
                }
                // If this phone's local hardware key was revoked remotely (e.g. from desktop), wipe local Keystore keys too
                val loadedLocal = deviceKeyManager.loadLocalKey()
                val syncedLocal = if (loadedLocal != null && loadedLocal.vaultId == vsPair.first.vaultId) {
                    val serverMatch = vsPair.second.firstOrNull { it.slot.slotId == loadedLocal.slotId }
                    if (serverMatch == null || serverMatch.revoked) {
                        deviceKeyManager.clearLocalEnrollment()
                        null
                    } else {
                        loadedLocal
                    }
                } else {
                    loadedLocal
                }
                _ui.update {
                    it.copy(
                        busy = false,
                        summary = sum,
                        vault = vsPair.first,
                        keySlots = vsPair.second,
                        archives = arcs,
                        auditEvents = auditPair.first,
                        auditChain = auditPair.second,
                        serverInfo = info,
                        localAndroidKey = syncedLocal,
                        biometricAvailable = deviceKeyManager.canAuthenticate(getApplication()),
                    )
                }
                decryptAllArchiveLabels()
                startRemoteUnlockPollerIfEligible()
            } catch (e: UntrustedServerCertificateException) {
                _ui.update { it.copy(busy = false, tlsPrompt = e.probe) }
            } catch (e: Exception) {
                if ((e.message ?: "").contains("auth", ignoreCase = true)) {
                    lockVault()
                    refreshAuthStatus()
                } else {
                    _ui.update { it.copy(busy = false, error = e.message ?: "Refresh failed") }
                }
            }
        }
    }

    private data class DataTuple(
        val sum: DashboardSummary,
        val vsPair: Pair<VaultState, List<KeySlotRecord>>,
        val arcs: List<ArchiveRecord>,
        val auditPair: Pair<List<AuditEvent>, AuditChainStatus>,
        val info: ServerInfo,
    )

    private fun decryptAllArchiveLabels() {
        val currentVmk = vmk ?: return
        val arcs = _ui.value.archives
        if (arcs.isEmpty()) return
        viewModelScope.launch(Dispatchers.Default) {
            val map = mutableMapOf<String, ArchiveMetadata>()
            for (arc in arcs) {
                runCatching {
                    val dek = EvltCrypto.unwrapDek(
                        archiveId = arc.id,
                        vaultId = arc.vaultId,
                        cipher = arc.cipherSuite,
                        chunkSize = arc.chunkSize,
                        streamSaltB64 = arc.streamSaltB64,
                        wrappedDekB64 = arc.wrappedDekB64,
                        wrappedDekIvB64 = arc.wrappedDekIvB64,
                        vmk = currentVmk,
                    )
                    try {
                        map[arc.id] = EvltCrypto.decryptMetadata(
                            archiveId = arc.id,
                            vaultId = arc.vaultId,
                            cipher = arc.cipherSuite,
                            chunkSize = arc.chunkSize,
                            streamSaltB64 = arc.streamSaltB64,
                            encryptedMetadataB64 = arc.encryptedMetadataB64,
                            metadataIvB64 = arc.metadataIvB64,
                            dek = dek,
                        )
                    } finally {
                        dek.fill(0)
                    }
                }
            }
            _ui.update { it.copy(decryptedMeta = map) }
        }
    }

    fun submitSetupOrLogin(username: String, password: String, isSetup: Boolean) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                if (isSetup) {
                    val (u, prof) = withContext(Dispatchers.IO) { api.setup(username.trim(), password) }
                    _ui.update {
                        it.copy(
                            busy = false,
                            auth = AuthStatus(false, true, u, prof, false, false, false),
                        )
                    }
                    refreshAll()
                } else {
                    val res = withContext(Dispatchers.IO) { api.login(username.trim(), password) }
                    if (res.mfaRequired && res.mfaToken != null) {
                        _ui.update {
                            it.copy(
                                busy = false,
                                pendingMfaToken = res.mfaToken,
                                activeYubiKeyTask = YubiKeyTask.Login(null, res.mfaToken),
                                yubiKeyStatus = "Hold your YubiKey to NFC or plug into USB-C to verify hardware MFA...",
                                yubiKeyNeedsPin = false,
                            )
                        }
                    } else {
                        _ui.update {
                            it.copy(
                                busy = false,
                                auth = it.auth?.copy(authenticated = true, username = res.username, user = res.user)
                                    ?: AuthStatus(false, true, res.username, res.user, false, false, false),
                            )
                        }
                        refreshAll()
                    }
                }
            } catch (e: UntrustedServerCertificateException) {
                _ui.update { it.copy(busy = false, tlsPrompt = e.probe) }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Authentication failed") }
            }
        }
    }

    fun logout() {
        viewModelScope.launch {
            stopRemoteUnlockPoller()
            lockVault()
            withContext(Dispatchers.IO) { api.logout() }
            _ui.update { it.copy(pendingRemoteUnlocks = emptyList(), inspectedRemoteUnlock = null) }
            refreshAuthStatus()
        }
    }

    // --- Android Hardware Keystore + Biometric Key Slot & Desktop Remote Unlock ---

    private fun activeLocalServerSlot(): KeySlotRecord? {
        val local = _ui.value.localAndroidKey ?: return null
        val vs = _ui.value.vault ?: return null
        if (local.vaultId != vs.vaultId) return null
        return _ui.value.keySlots.firstOrNull {
            !it.revoked &&
                it.slot.slotType == EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY &&
                it.slot.slotId == local.slotId
        }
    }

    private fun startRemoteUnlockPollerIfEligible() {
        val authenticated = _ui.value.auth?.authenticated == true
        val eligible = authenticated && activeLocalServerSlot() != null
        if (!eligible) {
            stopRemoteUnlockPoller()
            _ui.update { it.copy(pendingRemoteUnlocks = emptyList()) }
            return
        }
        if (remoteUnlockPollJob?.isActive == true) return
        remoteUnlockPollJob = viewModelScope.launch {
            while (isActive) {
                try {
                    val list = withContext(Dispatchers.IO) { api.listPendingRemoteUnlocks() }
                    _ui.update { it.copy(pendingRemoteUnlocks = list) }
                } catch (_: Exception) {
                    // Best-effort silent poll
                }
                delay(4000L)
            }
        }
    }

    private fun stopRemoteUnlockPoller() {
        remoteUnlockPollJob?.cancel()
        remoteUnlockPollJob = null
    }

    /**
     * Passwordless 1-tap Sign-In + Vault Unlock using this Android phone's hardware ECDSA P-256
     * and AES-256-GCM Keystore keys. Call immediately after BiometricPrompt succeeds.
     */
    fun loginWithAndroidDeviceKey(autoUnlockVault: Boolean = true) {
        val local = deviceKeyManager.loadLocalKey()
        if (local == null) {
            _ui.update { it.copy(error = "This phone is not enrolled as an Android hardware key yet.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (challengeId, challengeB64) = withContext(Dispatchers.IO) {
                    api.deviceKeyLoginBegin(local.slotId)
                }
                val sigB64 = withContext(Dispatchers.Default) {
                    deviceKeyManager.signMessage(local.slotId, "evlt-v1-device-login:$challengeB64:${local.slotId}")
                }
                val res = withContext(Dispatchers.IO) {
                    api.deviceKeyLoginFinish(challengeId, local.slotId, sigB64)
                }

                // Unwrap VMK inside the same biometric auth window for seamless 1-tap sign-in + unlock!
                var unlockedVmk: ByteArray? = null
                if (autoUnlockVault && res.keySlot != null && res.vault != null && res.vault.vaultId == local.vaultId) {
                    unlockedVmk = withContext(Dispatchers.Default) {
                        val candidate = deviceKeyManager.unwrapVmk(res.keySlot.slot, res.vault.vaultId)
                        if (!res.vault.vmkCheckB64.isNullOrBlank() && !res.vault.vmkCheckIvB64.isNullOrBlank()) {
                            if (!EvltCrypto.verifyVmkCheck(candidate, res.vault.vaultId, res.vault.vmkCheckB64, res.vault.vmkCheckIvB64)) {
                                candidate.fill(0)
                                throw SecurityException("Unwrapped VMK failed sentinel check")
                            }
                        }
                        candidate
                    }
                }

                _ui.update {
                    it.copy(
                        busy = false,
                        auth = it.auth?.copy(authenticated = true, username = res.username, user = res.user)
                            ?: AuthStatus(false, true, res.username, res.user, res.vault?.initialized == true, false, false),
                        vault = res.vault ?: it.vault,
                        banner = if (unlockedVmk != null) "Signed in & unlocked via Android biometrics!" else "Signed in via Android biometrics!",
                    )
                }
                if (unlockedVmk != null) {
                    setUnlockedVmk(unlockedVmk, "Android Key · ${res.keySlot?.slot?.label ?: local.label}")
                }
                refreshAll()
            } catch (e: UntrustedServerCertificateException) {
                _ui.update { it.copy(busy = false, tlsPrompt = e.probe) }
            } catch (e: VaultApiException) {
                if (e.statusCode == 404) {
                    deviceKeyManager.clearLocalEnrollment()
                    _ui.update {
                        it.copy(
                            busy = false,
                            localAndroidKey = null,
                            error = "This phone's hardware key was revoked on the server. Sign in with your password or YubiKey.",
                        )
                    }
                } else {
                    _ui.update { it.copy(busy = false, error = e.message ?: "Biometric sign-in failed") }
                }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Biometric sign-in failed") }
            }
        }
    }

    /** Enrolls this Android phone into StrongBox/TEE Keystore. Call immediately after BiometricPrompt succeeds. */
    fun enrollThisAndroidDevice(label: String) {
        val currentVmk = vmk
        val vs = _ui.value.vault
        if (currentVmk == null || vs == null || !vs.initialized) {
            _ui.update { it.copy(error = "Unlock your vault first before enrolling this Android device as a key.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            var createdSlotId: String? = null
            try {
                val (challengeId, challengeB64) = withContext(Dispatchers.IO) { api.deviceKeyEnrollBegin() }
                val enrollOut = withContext(Dispatchers.Default) {
                    deviceKeyManager.createEnrollment(
                        vaultId = vs.vaultId,
                        vmk = currentVmk,
                        label = label,
                        enrollChallengeB64 = challengeB64,
                    )
                }
                createdSlotId = enrollOut.localKey.slotId

                val saved = withContext(Dispatchers.IO) {
                    api.deviceKeyEnrollFinish(
                        challengeId = challengeId,
                        label = enrollOut.localKey.label,
                        deviceModel = enrollOut.localKey.deviceModel,
                        strongBoxBacked = enrollOut.localKey.strongBoxBacked,
                        pubKeySpkiB64 = enrollOut.localKey.pubKeySpkiB64,
                        signatureB64 = enrollOut.proofSignatureB64,
                        keySlot = enrollOut.keySlot,
                    )
                }
                deviceKeyManager.commitLocalEnrollment(enrollOut.localKey)
                val tier = if (enrollOut.localKey.strongBoxBacked) "StrongBox HSM" else "TEE Hardware Keystore"
                _ui.update {
                    it.copy(
                        busy = false,
                        localAndroidKey = enrollOut.localKey,
                        banner = "Enrolled \"${saved.slot.label}\" ($tier)! You can now unlock this phone with biometrics or approve desktop unlocks.",
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                createdSlotId?.let { deviceKeyManager.cleanupFailedEnrollment(it) }
                _ui.update {
                    it.copy(
                        busy = false,
                        error = e.message ?: "Failed to enroll Android hardware key",
                    )
                }
            }
        }
    }

    /** Unlocks this Vault session using this phone's Android Keystore hardware key. Call right after BiometricPrompt succeeds. */
    fun unlockVaultWithAndroidDeviceKey() {
        val local = deviceKeyManager.loadLocalKey()
        val vs = _ui.value.vault
        if (local == null || vs == null || local.vaultId != vs.vaultId) {
            _ui.update { it.copy(error = "This Android device is not enrolled for the current vault.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (challengeId, challengeB64) = withContext(Dispatchers.IO) {
                    api.deviceKeyAssertBegin(local.slotId)
                }
                val sigB64 = withContext(Dispatchers.Default) {
                    deviceKeyManager.signMessage(local.slotId, "evlt-v1-device-assert:$challengeB64:${local.slotId}")
                }
                val slotRec = withContext(Dispatchers.IO) {
                    api.deviceKeyAssertFinish(challengeId, local.slotId, sigB64)
                }
                val unwrapped = withContext(Dispatchers.Default) {
                    val candidate = deviceKeyManager.unwrapVmk(slotRec.slot, vs.vaultId)
                    if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                        if (!EvltCrypto.verifyVmkCheck(candidate, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)) {
                            candidate.fill(0)
                            throw SecurityException("Unwrapped VMK failed sentinel verification")
                        }
                    }
                    candidate
                }
                setUnlockedVmk(unwrapped, "Android Key · ${slotRec.slot.label}")
                _ui.update { it.copy(busy = false, banner = "Vault unlocked via Android hardware biometrics!") }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        error = e.message ?: "Android hardware key unlock failed",
                    )
                }
            }
        }
    }

    /** 100% offline decryption of a local .evlt archive using this phone's embedded android_device_key slot. */
    fun decryptLocalWithAndroidDeviceKey() {
        val ld = _ui.value.localDecrypt
        val header = ld.header ?: return
        val uri = ld.sourceUri ?: return
        val local = deviceKeyManager.loadLocalKey()
        if (local == null) {
            _ui.update { it.copy(error = "This phone has no enrolled Android hardware key.") }
            return
        }
        val matchingSlot = header.keySlots.firstOrNull {
            it.slotType == EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY && it.slotId == local.slotId
        }
        if (matchingSlot == null) {
            _ui.update {
                it.copy(error = "This .evlt archive does not contain an embedded key slot for this phone. Re-seal the archive first or unlock with YubiKey / Recovery Key.")
            }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val offlineVmk = withContext(Dispatchers.Default) {
                    deviceKeyManager.unwrapVmk(matchingSlot, header.vaultId)
                }
                try {
                    decryptLocalEvltUriWithVmk(uri, offlineVmk, "Android Hardware Key (${matchingSlot.label})")
                } finally {
                    offlineVmk.fill(0)
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        error = e.message ?: "Offline Android hardware key decryption failed",
                    )
                }
            }
        }
    }

    /** Parses a scanned desktop QR code (`vault-unlock://<request_id>`) and fetches request details + SAS code. */
    fun inspectRemoteUnlockQr(rawQr: String) {
        val trimmed = rawQr.trim()
        val reqId = when {
            trimmed.startsWith("vault-unlock://", ignoreCase = true) ->
                trimmed.substringAfter("://").trim().trimEnd('/')
            else -> trimmed
        }
        if (reqId.isBlank() || reqId.contains('/') || reqId.contains(' ')) {
            _ui.update { it.copy(error = "Invalid Desktop Unlock QR code.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val item = withContext(Dispatchers.IO) { api.getRemoteUnlock(reqId) }
                if (item.status != "pending") {
                    _ui.update { it.copy(busy = false, error = "Desktop unlock request is no longer pending (${item.status}).") }
                } else {
                    _ui.update { it.copy(busy = false, inspectedRemoteUnlock = item) }
                }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Desktop unlock request not found or expired") }
            }
        }
    }

    fun dismissInspectedRemoteUnlock() {
        _ui.update { it.copy(inspectedRemoteUnlock = null) }
    }

    /**
     * Approves a desktop browser unlock request via zero-knowledge ephemeral ECDH P-256 + hardware
     * ECDSA P-256 signature. Works seamlessly even if this phone's Vault session is currently locked!
     * Call immediately after BiometricPrompt succeeds.
     */
    fun approveRemoteUnlock(req: RemoteUnlockRequestItem) {
        val local = deviceKeyManager.loadLocalKey()
        val vs = _ui.value.vault
        val slotRec = activeLocalServerSlot()
        if (local == null || vs == null || slotRec == null) {
            _ui.update { it.copy(error = "Enroll this Android phone as a Vault key first.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            var tempVmk: ByteArray? = null
            try {
                val sourceVmk = vmk ?: withContext(Dispatchers.Default) {
                    val unwrapped = deviceKeyManager.unwrapVmk(slotRec.slot, vs.vaultId)
                    if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                        if (!EvltCrypto.verifyVmkCheck(unwrapped, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)) {
                            unwrapped.fill(0)
                            throw SecurityException("Unwrapped VMK failed sentinel verification")
                        }
                    }
                    tempVmk = unwrapped
                    unwrapped
                }

                val (payload, signatureB64) = withContext(Dispatchers.Default) {
                    val cipherPayload = EvltCrypto.encryptVmkForRemoteDesktop(
                        vmk = sourceVmk,
                        desktopPubSpkiB64 = req.desktopPubSpkiB64,
                        challengeB64 = req.challengeB64,
                        requestId = req.requestId,
                        slotId = local.slotId,
                    )
                    val signedMsg = "evlt-v1-remote-approve:${req.requestId}:${req.challengeB64}:${req.desktopPubSpkiB64}:${cipherPayload.phonePubSpkiB64}:${cipherPayload.encryptedVmkB64}:${cipherPayload.ivB64}"
                    val sig = deviceKeyManager.signMessage(local.slotId, signedMsg)
                    cipherPayload to sig
                }

                withContext(Dispatchers.IO) {
                    api.approveRemoteUnlock(
                        requestId = req.requestId,
                        slotId = local.slotId,
                        deviceSignatureB64 = signatureB64,
                        phonePubSpkiB64 = payload.phonePubSpkiB64,
                        encryptedVmkB64 = payload.encryptedVmkB64,
                        ivB64 = payload.ivB64,
                    )
                }

                _ui.update { st ->
                    st.copy(
                        busy = false,
                        inspectedRemoteUnlock = null,
                        pendingRemoteUnlocks = st.pendingRemoteUnlocks.filterNot { it.requestId == req.requestId },
                        banner = "Approved E2EE unlock for ${req.clientLabel} (Code ${req.verificationCode})!",
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        error = e.message ?: "Failed to approve desktop unlock",
                    )
                }
            } finally {
                tempVmk?.fill(0)
            }
        }
    }

    fun denyRemoteUnlock(requestId: String) {
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { api.denyRemoteUnlock(requestId) } }
            _ui.update { st ->
                st.copy(
                    inspectedRemoteUnlock = if (st.inspectedRemoteUnlock?.requestId == requestId) null else st.inspectedRemoteUnlock,
                    pendingRemoteUnlocks = st.pendingRemoteUnlocks.filterNot { it.requestId == requestId },
                    banner = "Denied desktop unlock request.",
                )
            }
        }
    }

    // --- Vault Initialization & Recovery Key ---

    fun startVaultInit() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val draft = withContext(Dispatchers.Default) {
                    val vaultId = UUID.randomUUID().toString()
                    val newVmk = EvltCrypto.randomBytes(32)
                    val rk = RecoveryKey.generate()
                    try {
                        val (checkCt, checkIv) = EvltCrypto.computeVmkCheck(newVmk, vaultId)
                        val slot = RecoveryKey.createSlot(
                            vmk = newVmk,
                            rawRecoveryKey = rk.raw,
                            vaultId = vaultId,
                            label = "Printed Emergency Recovery Kit",
                            iterations = EvltConstants.DEFAULT_PBKDF2_ITERATIONS,
                        )
                        RecoveryKitDraft(
                            mode = "init",
                            vaultId = vaultId,
                            vmkCopy = newVmk,
                            vmkCheckB64 = checkCt,
                            vmkCheckIvB64 = checkIv,
                            formattedKey = rk.formatted,
                            fingerprint = rk.fingerprint,
                            createdAt = Instant.now().toString(),
                            slot = slot,
                        )
                    } finally {
                        rk.raw.fill(0)
                    }
                }
                _ui.update { it.copy(busy = false, recoveryDraft = draft) }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to generate keys") }
            }
        }
    }

    fun startRotateRecoveryKey() {
        val currentVmk = vmk
        val vaultId = _ui.value.vault?.vaultId
        if (currentVmk == null || vaultId.isNullOrBlank()) {
            _ui.update { it.copy(error = "Unlock the vault first to rotate your Fallback Recovery Kit.") }
            return
        }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val draft = withContext(Dispatchers.Default) {
                    val rk = RecoveryKey.generate()
                    try {
                        val slot = RecoveryKey.createSlot(
                            vmk = currentVmk,
                            rawRecoveryKey = rk.raw,
                            vaultId = vaultId,
                            label = "Printed Recovery Kit (${Instant.now().toString().take(10)})",
                            iterations = EvltConstants.DEFAULT_PBKDF2_ITERATIONS,
                        )
                        RecoveryKitDraft(
                            mode = "rotate",
                            vaultId = vaultId,
                            vmkCopy = null,
                            vmkCheckB64 = null,
                            vmkCheckIvB64 = null,
                            formattedKey = rk.formatted,
                            fingerprint = rk.fingerprint,
                            createdAt = Instant.now().toString(),
                            slot = slot,
                        )
                    } finally {
                        rk.raw.fill(0)
                    }
                }
                _ui.update { it.copy(busy = false, recoveryDraft = draft) }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to rotate recovery kit") }
            }
        }
    }

    fun confirmSealRecoveryDraft() {
        val draft = _ui.value.recoveryDraft ?: return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                if (draft.mode == "init") {
                    withContext(Dispatchers.IO) {
                        api.initializeVault(
                            vaultId = draft.vaultId,
                            vmkCheckB64 = draft.vmkCheckB64!!,
                            vmkCheckIvB64 = draft.vmkCheckIvB64!!,
                            recoverySlot = draft.slot,
                            recoveryVerified = true,
                        )
                    }
                    draft.vmkCopy?.let { setUnlockedVmk(it, "Initial Setup Session") }
                    _ui.update {
                        it.copy(
                            busy = false,
                            recoveryDraft = null,
                            banner = "Zero-Knowledge Vault initialized! Now enroll your YubiKey via NFC or USB-C.",
                        )
                    }
                } else {
                    withContext(Dispatchers.IO) {
                        api.rotateRecoveryKey(draft.slot, recoveryVerified = true)
                    }
                    _ui.update {
                        it.copy(
                            busy = false,
                            recoveryDraft = null,
                            banner = "Rotated Fallback Recovery Kit. Re-seal existing drives to sync their headers.",
                        )
                    }
                }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to seal recovery kit") }
            }
        }
    }

    fun cancelRecoveryDraft() {
        _ui.value.recoveryDraft?.vmkCopy?.fill(0)
        _ui.update { it.copy(recoveryDraft = null) }
    }

    fun unlockWithRecoveryKey(recoveryKeyInput: String) {
        val vs = _ui.value.vault ?: return
        val activeSlots = _ui.value.keySlots.filter { !it.revoked }.map { it.slot }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (unwrappedVmk, slot) = withContext(Dispatchers.Default) {
                    val pair = RecoveryKey.unwrapVmk(activeSlots, vs.vaultId, recoveryKeyInput)
                    if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                        val ok = EvltCrypto.verifyVmkCheck(pair.first, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)
                        if (!ok) {
                            pair.first.fill(0)
                            throw SecurityException("Unwrapped master key failed sentinel check")
                        }
                    }
                    pair
                }
                setUnlockedVmk(unwrappedVmk, "Fallback Recovery Kit (${slot.keyFingerprint.take(8)})")
                _ui.update { it.copy(busy = false, banner = "Vault unlocked in volatile RAM.") }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to unlock with recovery key") }
            }
        }
    }

    fun testRecoveryKey(recoveryKeyInput: String) {
        val vs = _ui.value.vault ?: return
        val activeSlots = _ui.value.keySlots.filter { !it.revoked }.map { it.slot }
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null, banner = null) }
            try {
                val slot = withContext(Dispatchers.Default) {
                    val (testVmk, s) = RecoveryKey.unwrapVmk(activeSlots, vs.vaultId, recoveryKeyInput)
                    try {
                        if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                            if (!EvltCrypto.verifyVmkCheck(testVmk, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)) {
                                throw SecurityException("Sentinel verification failed")
                            }
                        }
                        s
                    } finally {
                        testVmk.fill(0)
                    }
                }
                runCatching { withContext(Dispatchers.IO) { api.markRecoveryVerified(slot.slotId) } }
                _ui.update {
                    it.copy(
                        busy = false,
                        banner = "Recovery Key verified OK! Matches FP ${slot.keyFingerprint}.",
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Recovery key verification failed") }
            }
        }
    }

    fun finishHardwareGatePassphrase(passphrase: String) {
        val slot = _ui.value.pendingGateSlot ?: return
        val vs = _ui.value.vault ?: return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val unwrapped = withContext(Dispatchers.Default) {
                    val kek = EvltCrypto.derivePassphraseKek(
                        passphrase,
                        b64Decode(slot.slot.kdfSaltB64),
                        slot.slot.kdfIterations.takeIf { it > 0 } ?: EvltConstants.DEFAULT_PBKDF2_ITERATIONS,
                    )
                    try {
                        val candidate = EvltCrypto.unwrapVmkWithKek(slot.slot, kek, vs.vaultId)
                        if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                            if (!EvltCrypto.verifyVmkCheck(candidate, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)) {
                                candidate.fill(0)
                                throw SecurityException("Incorrect passphrase for hardware-gated YubiKey slot")
                            }
                        }
                        candidate
                    } finally {
                        kek.fill(0)
                    }
                }
                setUnlockedVmk(unwrapped, "YubiKey + Passphrase · ${slot.slot.label}")
                _ui.update { it.copy(busy = false, banner = "Vault unlocked.") }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to unlock slot") }
            }
        }
    }

    // --- YubiKey NFC & USB-C Ceremony Lifecycle ---

    fun startYubiKeyTask(task: YubiKeyTask) {
        val msg = when (task) {
            is YubiKeyTask.Enroll -> "Hold your YubiKey against NFC or plug into USB-C to enroll \"${task.label}\"..."
            is YubiKeyTask.UnlockVault -> "Tap your YubiKey to NFC or plug into USB-C to unlock Vault..."
            is YubiKeyTask.Login -> "Tap your YubiKey to NFC or plug into USB-C to sign in..."
            is YubiKeyTask.OfflineDecrypt -> "Tap your YubiKey to NFC or plug into USB-C to decrypt offline..."
        }
        _ui.update {
            it.copy(
                activeYubiKeyTask = task,
                yubiKeyStatus = msg,
                yubiKeyNeedsPin = false,
                error = null,
            )
        }
    }

    fun cancelYubiKeyTask() {
        _ui.update {
            it.copy(
                activeYubiKeyTask = null,
                yubiKeyStatus = "",
                yubiKeyNeedsPin = false,
            )
        }
    }

    /** Called by MainActivity whenever YubiKit discovers an NFC or USB-C YubiKey while a task is active. */
    fun onYubiKeyDiscovered(device: YubiKeyDevice, pin: CharArray?) {
        val task = _ui.value.activeYubiKeyTask ?: return
        viewModelScope.launch {
            _ui.update { it.copy(yubiKeyStatus = "Communicating with YubiKey secure element...", error = null) }
            try {
                when (task) {
                    is YubiKeyTask.Enroll -> handleYubiKeyEnroll(device, task, pin)
                    is YubiKeyTask.UnlockVault -> handleYubiKeyUnlock(device, pin)
                    is YubiKeyTask.Login -> handleYubiKeyLogin(device, task, pin)
                    is YubiKeyTask.OfflineDecrypt -> handleYubiKeyOfflineDecrypt(device, task, pin)
                }
            } catch (_: YubiKeyPinRequiredException) {
                _ui.update {
                    it.copy(
                        yubiKeyNeedsPin = true,
                        yubiKeyStatus = "Enter your YubiKey FIDO2 PIN, then tap/insert the key again.",
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        activeYubiKeyTask = null,
                        yubiKeyNeedsPin = false,
                        yubiKeyStatus = "",
                        error = e.message ?: "YubiKey ceremony failed",
                    )
                }
            } finally {
                pin?.fill('\u0000')
            }
        }
    }

    private suspend fun handleYubiKeyEnroll(device: YubiKeyDevice, task: YubiKeyTask.Enroll, pin: CharArray?) {
        val currentVmk = vmk ?: throw IllegalStateException("Unlock the vault before enrolling a YubiKey")
        val vs = _ui.value.vault ?: throw IllegalStateException("Vault is not initialized")
        val rpId = _ui.value.serverInfo?.rpId?.ifBlank { api.currentRpId() } ?: api.currentRpId()
        val origin = _ui.value.serverInfo?.rpOrigin?.ifBlank { api.currentOrigin() } ?: api.currentOrigin()

        val (challengeId, pubKey) = withContext(Dispatchers.IO) {
            api.webAuthnRegisterBegin(task.userVerification)
        }
        val enrollOut = withContext(Dispatchers.IO) {
            YubiKeyBridge.enrollYubiKey(
                device = device,
                origin = origin,
                rpId = rpId,
                beginPublicKey = pubKey,
                pin = pin,
                label = task.label,
                vmk = currentVmk,
                vaultId = vs.vaultId,
            )
        }
        val slot = withContext(Dispatchers.IO) {
            api.webAuthnRegisterFinish(
                challengeId = challengeId,
                label = task.label,
                prfSupported = enrollOut.prfSupported,
                credential = enrollOut.credentialJsonStripped,
                keySlot = enrollOut.keySlot,
            )
        }
        _ui.update {
            it.copy(
                activeYubiKeyTask = null,
                yubiKeyNeedsPin = false,
                yubiKeyStatus = "",
                banner = "YubiKey \"${slot.slot.label}\" enrolled with CTAP2 PRF hardware encryption!",
            )
        }
        refreshAll()
    }

    private suspend fun handleYubiKeyUnlock(device: YubiKeyDevice, pin: CharArray?) {
        val vs = _ui.value.vault ?: throw IllegalStateException("Vault is not initialized")
        val rpId = _ui.value.serverInfo?.rpId?.ifBlank { api.currentRpId() } ?: api.currentRpId()
        val origin = _ui.value.serverInfo?.rpOrigin?.ifBlank { api.currentOrigin() } ?: api.currentOrigin()

        val begin = withContext(Dispatchers.IO) { api.webAuthnAssertBegin() }
        val assertOut = withContext(Dispatchers.IO) {
            YubiKeyBridge.assertForServer(
                device = device,
                origin = origin,
                rpId = rpId,
                beginPublicKey = begin.publicKey,
                prfSaltsByCredStdB64 = begin.prfSalts,
                pin = pin,
            )
        }
        val slot = withContext(Dispatchers.IO) {
            api.webAuthnAssertFinish(begin.challengeId, assertOut.assertionJsonStripped)
        }

        if (slot.slot.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE) {
            assertOut.prfOutput?.fill(0)
            _ui.update {
                it.copy(
                    activeYubiKeyTask = null,
                    yubiKeyNeedsPin = false,
                    pendingGateSlot = slot,
                    banner = "YubiKey verified. Enter its slot passphrase to finish unlocking.",
                )
            }
            return
        }

        val prfOut = assertOut.prfOutput
            ?: throw SecurityException("YubiKey signature verified, but no CTAP2 PRF output was returned.")
        val unwrapped = withContext(Dispatchers.Default) {
            val kek = EvltCrypto.deriveYubiKeyPrfKek(prfOut, b64Decode(slot.slot.kdfSaltB64))
            try {
                val candidate = EvltCrypto.unwrapVmkWithKek(slot.slot, kek, vs.vaultId)
                if (!vs.vmkCheckB64.isNullOrBlank() && !vs.vmkCheckIvB64.isNullOrBlank()) {
                    if (!EvltCrypto.verifyVmkCheck(candidate, vs.vaultId, vs.vmkCheckB64, vs.vmkCheckIvB64)) {
                        candidate.fill(0)
                        throw SecurityException("VMK sentinel check failed")
                    }
                }
                candidate
            } finally {
                prfOut.fill(0)
                kek.fill(0)
            }
        }
        setUnlockedVmk(unwrapped, "YubiKey NFC/USB · ${slot.slot.label}")
        _ui.update {
            it.copy(
                activeYubiKeyTask = null,
                yubiKeyNeedsPin = false,
                yubiKeyStatus = "",
                banner = "Vault unlocked via ${slot.slot.label}!",
            )
        }
    }

    private suspend fun handleYubiKeyLogin(device: YubiKeyDevice, task: YubiKeyTask.Login, pin: CharArray?) {
        val rpId = api.currentRpId()
        val origin = api.currentOrigin()
        val (challengeId, pubKey) = withContext(Dispatchers.IO) {
            api.webAuthnLoginBegin(task.username, task.mfaToken)
        }
        val assertOut = withContext(Dispatchers.IO) {
            YubiKeyBridge.assertForServer(
                device = device,
                origin = origin,
                rpId = rpId,
                beginPublicKey = pubKey,
                pin = pin,
            )
        }
        val (u, prof) = withContext(Dispatchers.IO) {
            api.webAuthnLoginFinish(challengeId, task.mfaToken, assertOut.assertionJsonStripped)
        }
        _ui.update {
            it.copy(
                activeYubiKeyTask = null,
                yubiKeyNeedsPin = false,
                yubiKeyStatus = "",
                pendingMfaToken = null,
                auth = AuthStatus(false, true, u, prof, true, true, false),
            )
        }
        refreshAll()
    }

    private suspend fun handleYubiKeyOfflineDecrypt(
        device: YubiKeyDevice,
        task: YubiKeyTask.OfflineDecrypt,
        pin: CharArray?,
    ) {
        val rpId = _ui.value.serverInfo?.rpId?.ifBlank { api.currentRpId() } ?: api.currentRpId()
        val origin = _ui.value.serverInfo?.rpOrigin?.ifBlank { api.currentOrigin() } ?: api.currentOrigin()
        val (offlineVmk, slot) = withContext(Dispatchers.IO) {
            YubiKeyBridge.unlockOfflineHeader(device, task.header, rpId, origin, pin)
        }
        _ui.update { it.copy(activeYubiKeyTask = null, yubiKeyNeedsPin = false, yubiKeyStatus = "") }
        try {
            decryptLocalEvltUriWithVmk(task.uri, offlineVmk, "YubiKey PRF (${slot.label})")
        } finally {
            offlineVmk.fill(0)
        }
    }

    // --- Streaming Drive / Folder / Multi-File Encryption & Upload ---

    fun encryptAndUploadFolderTree(
        context: Context,
        treeUri: Uri,
        label: String,
        notes: String,
        autoShredAfterDownload: Boolean,
    ) {
        viewModelScope.launch {
            val currentVmk = vmk
            val vs = _ui.value.vault
            if (currentVmk == null || vs == null) {
                _ui.update { it.copy(error = "Unlock your vault first to encrypt drives.") }
                return@launch
            }
            val activeSlots = _ui.value.keySlots.filter { !it.revoked }.map { it.slot }
            if (activeSlots.isEmpty()) {
                _ui.update { it.copy(error = "No active key slots available.") }
                return@launch
            }

            _ui.update {
                it.copy(
                    busy = true,
                    error = null,
                    transferProgress = TransferProgress("Scanning Drive / Folder", "Collecting files...", 0f),
                )
            }

            try {
                val inputFiles = withContext(Dispatchers.IO) {
                    val root = DocumentFile.fromTreeUri(context, treeUri)
                        ?: throw IllegalArgumentException("Cannot access selected folder")
                    val collected = mutableListOf<PackInputFile>()
                    fun walk(dir: DocumentFile, prefix: String) {
                        for (child in dir.listFiles()) {
                            val name = child.name ?: continue
                            val rel = if (prefix.isEmpty()) name else "$prefix/$name"
                            if (child.isDirectory) {
                                walk(child, rel)
                            } else if (child.isFile) {
                                val uri = child.uri
                                collected.add(
                                    PackInputFile(
                                        relPath = rel,
                                        size = child.length().coerceAtLeast(0L),
                                        mtimeMs = child.lastModified().takeIf { it > 0 } ?: System.currentTimeMillis(),
                                        mime = child.type ?: "application/octet-stream",
                                        openStream = {
                                            context.contentResolver.openInputStream(uri)
                                                ?: throw IllegalStateException("Cannot read $rel")
                                        },
                                    )
                                )
                            }
                        }
                    }
                    walk(root, "")
                    collected
                }
                if (inputFiles.isEmpty()) {
                    throw IllegalArgumentException("No files found inside the selected drive/folder.")
                }
                runStreamingEncryptUpload(
                    files = inputFiles,
                    label = label.ifBlank { "Encrypted Mobile Drive" },
                    notes = notes,
                    sourceType = "drive",
                    vmk = currentVmk,
                    vaultId = vs.vaultId,
                    keySlots = activeSlots,
                    chunkSize = vs.defaultChunkSize.takeIf { it >= EvltConstants.MIN_CHUNK_SIZE }
                        ?: EvltConstants.DEFAULT_CHUNK_SIZE,
                    autoShred = autoShredAfterDownload,
                )
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        error = e.message ?: "Drive encryption failed",
                    )
                }
            }
        }
    }

    fun encryptAndUploadFiles(
        context: Context,
        uris: List<Uri>,
        label: String,
        notes: String,
        autoShredAfterDownload: Boolean,
    ) {
        viewModelScope.launch {
            val currentVmk = vmk
            val vs = _ui.value.vault
            if (currentVmk == null || vs == null) {
                _ui.update { it.copy(error = "Unlock your vault first to encrypt files.") }
                return@launch
            }
            val activeSlots = _ui.value.keySlots.filter { !it.revoked }.map { it.slot }
            if (activeSlots.isEmpty() || uris.isEmpty()) return@launch

            _ui.update {
                it.copy(
                    busy = true,
                    error = null,
                    transferProgress = TransferProgress("Staging Files", "Preparing ${uris.size} files...", 0f),
                )
            }
            try {
                val inputFiles = withContext(Dispatchers.IO) {
                    uris.mapIndexed { idx, uri ->
                        val (name, size) = queryDisplayNameAndSize(context, uri)
                        val cleanName = name.ifBlank { "file_${idx + 1}.bin" }
                        val actualSize = if (size >= 0) size else {
                            context.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
                        }
                        PackInputFile(
                            relPath = cleanName,
                            size = actualSize.coerceAtLeast(0L),
                            mtimeMs = System.currentTimeMillis(),
                            mime = context.contentResolver.getType(uri) ?: "application/octet-stream",
                            openStream = {
                                context.contentResolver.openInputStream(uri)
                                    ?: throw IllegalStateException("Cannot read $cleanName")
                            },
                        )
                    }
                }
                runStreamingEncryptUpload(
                    files = inputFiles,
                    label = label.ifBlank { inputFiles.first().relPath },
                    notes = notes,
                    sourceType = "files",
                    vmk = currentVmk,
                    vaultId = vs.vaultId,
                    keySlots = activeSlots,
                    chunkSize = vs.defaultChunkSize.takeIf { it >= EvltConstants.MIN_CHUNK_SIZE }
                        ?: EvltConstants.DEFAULT_CHUNK_SIZE,
                    autoShred = autoShredAfterDownload,
                )
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        error = e.message ?: "File encryption failed",
                    )
                }
            }
        }
    }

    private suspend fun runStreamingEncryptUpload(
        files: List<PackInputFile>,
        label: String,
        notes: String,
        sourceType: String,
        vmk: ByteArray,
        vaultId: String,
        keySlots: List<KeySlot>,
        chunkSize: Int,
        autoShred: Boolean,
    ) {
        val archiveId = UUID.randomUUID().toString()
        val createdAt = Instant.now().toString()
        val totalBytes = files.sumOf { it.size }.coerceAtLeast(1L)
        val dek = EvltCrypto.randomBytes(32)
        val streamSalt = EvltCrypto.randomBytes(32)
        var initialized = false

        try {
            val archive = withContext(Dispatchers.IO) {
                val meta = ArchiveMetadata(
                    label = label,
                    notes = notes.ifBlank { null },
                    sourceType = sourceType,
                    fileCount = files.size,
                    totalBytes = files.sumOf { it.size },
                    createdAt = createdAt,
                    samplePaths = files.take(6).map { EvpkPack.sanitizeRelPath(it.relPath) },
                )
                val header = EvltCrypto.sealHeader(
                    archiveId = archiveId,
                    vaultId = vaultId,
                    chunkSize = chunkSize,
                    streamSalt = streamSalt,
                    createdAt = createdAt,
                    vmk = vmk,
                    dek = dek,
                    metadata = meta,
                    keySlots = keySlots,
                )
                val headerFrame = header.encodeHeaderFrame()
                val fullFileHash = MessageDigest.getInstance("SHA-256")
                fullFileHash.update(headerFrame)

                api.initArchiveUpload(b64Encode(headerFrame), autoShred)
                initialized = true

                val lenBuf = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN)
                val enc = EvltStreamEncryptor(header, dek) { chunkIdx, ct ->
                    lenBuf.clear()
                    lenBuf.putInt(ct.size)
                    fullFileHash.update(lenBuf.array())
                    fullFileHash.update(ct)
                    val chunkSha = bytesToHex(MessageDigest.getInstance("SHA-256").digest(ct))
                    api.uploadArchiveChunk(archiveId, chunkIdx, ct, chunkSha)
                    _ui.update {
                        it.copy(
                            transferProgress = it.transferProgress?.copy(chunksCount = chunkIdx + 1)
                                ?: TransferProgress("Encrypting & Streaming", "Chunk #${chunkIdx + 1}", 0f, chunkIdx + 1)
                        )
                    }
                }

                EvpkPack.writeEvpk(enc, label, sourceType, files) { currentFile, bytesRead, filesDone ->
                    val frac = (bytesRead.toFloat() / totalBytes.toFloat()).coerceIn(0f, 0.98f)
                    _ui.update {
                        it.copy(
                            transferProgress = TransferProgress(
                                title = "Encrypting & Uploading (${filesDone}/${files.size})",
                                detail = currentFile,
                                fraction = frac,
                                chunksCount = enc.chunkCount,
                            )
                        )
                    }
                }
                enc.close()

                _ui.update {
                    it.copy(transferProgress = TransferProgress("Sealing Archive", "Verifying full SHA-256...", 1f, enc.chunkCount))
                }
                val finalSha = bytesToHex(fullFileHash.digest())
                api.completeArchiveUpload(archiveId, enc.chunkCount, finalSha)
            }

            _ui.update {
                it.copy(
                    busy = false,
                    transferProgress = null,
                    banner = "Sealed \"${label}\" (${archive.chunkCount} AES-256-GCM chunks). Ready to download as .evlt!",
                )
            }
            refreshAll()
        } catch (e: Exception) {
            if (initialized) {
                withContext(Dispatchers.IO) { api.abortArchiveUpload(archiveId) }
            }
            throw e
        } finally {
            dek.fill(0)
        }
    }

    // --- Archive Operations (Download .evlt, Verify, Reseal, Shred) ---

    fun downloadEncryptedArchiveToUri(context: Context, archive: ArchiveRecord, destUri: Uri) {
        viewModelScope.launch {
            _ui.update {
                it.copy(
                    busy = true,
                    error = null,
                    transferProgress = TransferProgress("Downloading Encrypted .evlt", "Streaming ciphertext...", 0f),
                )
            }
            try {
                withContext(Dispatchers.IO) {
                    api.downloadArchiveStream(archive.id, inspectMode = false) { input, totalLen ->
                        val out = context.contentResolver.openOutputStream(destUri)
                            ?: throw IllegalStateException("Cannot write destination file")
                        out.use { o ->
                            val buf = ByteArray(128 shl 10)
                            var copied = 0L
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                o.write(buf, 0, n)
                                copied += n
                                val frac = if (totalLen > 0) (copied.toFloat() / totalLen.toFloat()).coerceIn(0f, 1f) else 0.5f
                                _ui.update {
                                    it.copy(
                                        transferProgress = TransferProgress(
                                            "Saving Encrypted .evlt",
                                            "Saved ${com.emicolabs.vault.crypto.formatBytes(copied)}",
                                            frac,
                                        )
                                    )
                                }
                            }
                            o.flush()
                        }
                    }
                }
                _ui.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        banner = "Saved self-contained encrypted vault-${archive.id.take(8)}.evlt!",
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _ui.update {
                    it.copy(busy = false, transferProgress = null, error = e.message ?: "Download failed")
                }
            }
        }
    }

    fun verifyArchive(archiveId: String) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (valid, msg) = withContext(Dispatchers.IO) { api.verifyArchive(archiveId) }
                _ui.update {
                    it.copy(
                        busy = false,
                        banner = if (valid) msg else null,
                        error = if (!valid) msg else null,
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Verification failed") }
            }
        }
    }

    fun resealArchive(archiveId: String) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                withContext(Dispatchers.IO) { api.resealArchive(archiveId) }
                _ui.update {
                    it.copy(
                        busy = false,
                        banner = "Re-sealed archive header with active key slots (zero re-encryption).",
                    )
                }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Re-seal failed") }
            }
        }
    }

    fun shredArchive(archiveId: String) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                withContext(Dispatchers.IO) { api.shredArchive(archiveId) }
                _ui.update { it.copy(busy = false, banner = "Archive cryptographically shredded on server.") }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Shred failed") }
            }
        }
    }

    fun revokeKeySlot(slotId: String) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                withContext(Dispatchers.IO) { api.revokeKeySlot(slotId) }
                if (_ui.value.localAndroidKey?.slotId == slotId) {
                    deviceKeyManager.clearLocalEnrollment()
                    stopRemoteUnlockPoller()
                    _ui.update { it.copy(localAndroidKey = null, pendingRemoteUnlocks = emptyList()) }
                }
                _ui.update { it.copy(busy = false, banner = "Key slot revoked.") }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to revoke key slot") }
            }
        }
    }

    fun verifyAuditChain() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val chain = withContext(Dispatchers.IO) { api.verifyAuditChain() }
                _ui.update {
                    it.copy(
                        busy = false,
                        auditChain = chain,
                        banner = if (chain.valid) "SHA-256 Audit Chain verified (${chain.totalEvents} events)." else null,
                        error = if (!chain.valid) "TAMPERING DETECTED at audit event #${chain.brokenAtId}!" else null,
                    )
                }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Audit verification failed") }
            }
        }
    }

    fun updateSecurityPolicy(autoLockMinutes: Int, requireYubiKeyLogin: Boolean) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val info = withContext(Dispatchers.IO) {
                    api.updateSettings(autoLockMinutes = autoLockMinutes, requireYubiKeyLogin = requireYubiKeyLogin)
                }
                _ui.update { it.copy(busy = false, serverInfo = info, banner = "Security policy saved.") }
                refreshAll()
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to update policy") }
            }
        }
    }

    fun changeAccountPassword(currentPass: String, newPass: String) {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                withContext(Dispatchers.IO) { api.changePassword(currentPass, newPass) }
                _ui.update { it.copy(busy = false, banner = "Account password updated and other sessions invalidated.") }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Failed to change password") }
            }
        }
    }

    // --- 100% Offline Local Decryptor ---

    fun inspectLocalEvltFile(context: Context, uri: Uri) {
        viewModelScope.launch {
            clearDecryptTempCache()
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (name, header) = withContext(Dispatchers.IO) {
                    val (displayName, _) = queryDisplayNameAndSize(context, uri)
                    val input = context.contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException("Cannot open selected .evlt file")
                    input.use { stream ->
                        val (hdr, _) = EvltHeader.readHeaderFrame(stream)
                        displayName.ifBlank { "archive.evlt" } to hdr
                    }
                }
                _ui.update {
                    it.copy(
                        busy = false,
                        localDecrypt = LocalDecryptState(sourceUri = uri, sourceName = name, header = header),
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        busy = false,
                        localDecrypt = LocalDecryptState(),
                        error = e.message ?: "Invalid .evlt archive",
                    )
                }
            }
        }
    }

    fun loadServerArchiveForInspect(archive: ArchiveRecord) {
        viewModelScope.launch {
            clearDecryptTempCache()
            _ui.update {
                it.copy(
                    busy = true,
                    error = null,
                    transferProgress = TransferProgress("Fetching Ciphertext", "Downloading .evlt for local decryption...", 0.3f),
                )
            }
            try {
                val tempEvlt = File(getApplication<Application>().cacheDir, "inspect_${archive.id}.evlt")
                val header = withContext(Dispatchers.IO) {
                    api.downloadArchiveStream(archive.id, inspectMode = true) { input, _ ->
                        FileOutputStream(tempEvlt).use { out -> input.copyTo(out) }
                    }
                    FileInputStream(tempEvlt).use { EvltHeader.readHeaderFrame(it).first }
                }
                _ui.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        localDecrypt = LocalDecryptState(
                            sourceUri = Uri.fromFile(tempEvlt),
                            sourceName = "vault-${archive.id.take(8)}.evlt",
                            header = header,
                        ),
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(busy = false, transferProgress = null, error = e.message ?: "Failed to load archive")
                }
            }
        }
    }

    fun decryptLocalWithActiveSession() {
        val currentVmk = vmk ?: run {
            _ui.update { it.copy(error = "Vault session is locked.") }
            return
        }
        val uri = _ui.value.localDecrypt.sourceUri ?: return
        viewModelScope.launch {
            decryptLocalEvltUriWithVmk(uri, currentVmk, "Active Vault Session")
        }
    }

    fun decryptLocalWithRecoveryKey(recoveryKeyInput: String) {
        val ld = _ui.value.localDecrypt
        val header = ld.header ?: return
        val uri = ld.sourceUri ?: return
        viewModelScope.launch {
            _ui.update { it.copy(busy = true, error = null) }
            try {
                val (offlineVmk, slot) = withContext(Dispatchers.Default) {
                    RecoveryKey.unwrapVmk(header.keySlots, header.vaultId, recoveryKeyInput)
                }
                try {
                    decryptLocalEvltUriWithVmk(uri, offlineVmk, "Recovery Key (${slot.keyFingerprint.take(8)})")
                } finally {
                    offlineVmk.fill(0)
                }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, error = e.message ?: "Recovery key decryption failed") }
            }
        }
    }

    private suspend fun decryptLocalEvltUriWithVmk(uri: Uri, targetVmk: ByteArray, unlockedVia: String) {
        val ctx = getApplication<Application>()
        _ui.update {
            it.copy(
                busy = true,
                error = null,
                transferProgress = TransferProgress("Decrypting Locally", "Authenticating AES-256-GCM chunks...", 0.1f),
            )
        }
        clearDecryptTempCache()
        val cacheDir = File(ctx.cacheDir, "decrypted_${UUID.randomUUID()}").apply { mkdirs() }
        try {
            val result = withContext(Dispatchers.IO) {
                val input = if (uri.scheme == "file") {
                    FileInputStream(File(uri.path!!))
                } else {
                    ctx.contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException("Cannot open .evlt file")
                }
                input.use { stream ->
                    val (header, _) = EvltHeader.readHeaderFrame(stream)
                    val dek = EvltCrypto.unwrapDek(header, targetVmk)
                    try {
                        val meta = EvltCrypto.decryptMetadata(header, dek)
                        EvltStreamDecryptor(stream, header, dek).use { dec ->
                            val (packRes, files) = EvpkPack.unpackEvpk(
                                src = dec,
                                openOutputForFile = { relPath, _, _ ->
                                    val dest = File(cacheDir, relPath)
                                    dest.parentFile?.mkdirs()
                                    FileOutputStream(dest)
                                },
                                onFileProgress = { path, done ->
                                    _ui.update {
                                        it.copy(
                                            transferProgress = TransferProgress(
                                                "Verifying & Extracting ($done)",
                                                path,
                                                0.6f,
                                                dec.chunksProcessed,
                                            )
                                        )
                                    }
                                },
                            )
                            Triple(meta, packRes to files, dec.chunksProcessed)
                        }
                    } finally {
                        dek.fill(0)
                    }
                }
            }
            val (meta, pair, chunks) = result
            _ui.update {
                it.copy(
                    busy = false,
                    transferProgress = null,
                    localDecrypt = it.localDecrypt.copy(
                        decryptedLabel = meta.label,
                        manifestSha256 = pair.first.manifestSha256,
                        chunksVerified = chunks,
                        unlockedVia = unlockedVia,
                        files = pair.second,
                        extractedCacheDir = cacheDir,
                    ),
                )
            }
        } catch (e: Exception) {
            cacheDir.deleteRecursively()
            _ui.update {
                it.copy(
                    busy = false,
                    transferProgress = null,
                    error = e.message ?: "Decryption failed",
                )
            }
        }
    }

    fun exportDecryptedFileToUri(context: Context, relPath: String, destUri: Uri) {
        val dir = _ui.value.localDecrypt.extractedCacheDir ?: return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val src = File(dir, relPath)
                    val out = context.contentResolver.openOutputStream(destUri)
                        ?: throw IllegalStateException("Cannot open destination URI")
                    FileInputStream(src).use { i -> out.use { o -> i.copyTo(o) } }
                }
                _ui.update { it.copy(banner = "Saved $relPath to device storage.") }
            } catch (e: Exception) {
                _ui.update { it.copy(error = e.message ?: "Failed to save file") }
            }
        }
    }

    fun exportAllDecryptedToFolder(context: Context, treeUri: Uri) {
        val ld = _ui.value.localDecrypt
        val cacheDir = ld.extractedCacheDir ?: return
        viewModelScope.launch {
            _ui.update {
                it.copy(
                    busy = true,
                    transferProgress = TransferProgress("Exporting Decrypted Drive", "Writing files to folder...", 0.2f),
                )
            }
            try {
                withContext(Dispatchers.IO) {
                    val root = DocumentFile.fromTreeUri(context, treeUri)
                        ?: throw IllegalStateException("Cannot access destination folder")
                    for ((idx, f) in ld.files.withIndex()) {
                        val segments = f.path.split("/")
                        var curDir = root
                        for (s in segments.dropLast(1)) {
                            curDir = curDir.findFile(s) ?: curDir.createDirectory(s)
                                ?: throw IllegalStateException("Cannot create folder $s")
                        }
                        val fileName = segments.last()
                        curDir.findFile(fileName)?.delete()
                        val target = curDir.createFile(f.mime.ifBlank { "application/octet-stream" }, fileName)
                            ?: throw IllegalStateException("Cannot create $fileName")
                        val src = File(cacheDir, f.path)
                        FileInputStream(src).use { input ->
                            context.contentResolver.openOutputStream(target.uri)?.use { out ->
                                input.copyTo(out)
                            }
                        }
                        _ui.update {
                            it.copy(
                                transferProgress = TransferProgress(
                                    "Exporting (${idx + 1}/${ld.files.size})",
                                    f.path,
                                    (idx + 1).toFloat() / ld.files.size.coerceAtLeast(1),
                                )
                            )
                        }
                    }
                }
                _ui.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        banner = "Restored all ${ld.files.size} verified files to selected folder.",
                    )
                }
            } catch (e: Exception) {
                _ui.update { it.copy(busy = false, transferProgress = null, error = e.message ?: "Export failed") }
            }
        }
    }

    fun clearLocalDecryptAndWipe() {
        clearDecryptTempCache()
        _ui.update { it.copy(localDecrypt = LocalDecryptState()) }
    }

    private fun clearDecryptTempCache() {
        _ui.value.localDecrypt.extractedCacheDir?.let { dir ->
            runCatching { dir.deleteRecursively() }
        }
        runCatching {
            getApplication<Application>().cacheDir.listFiles()?.forEach { f ->
                if (f.name.startsWith("inspect_") || f.name.startsWith("decrypted_")) {
                    f.deleteRecursively()
                }
            }
        }
    }

    private fun queryDisplayNameAndSize(context: Context, uri: Uri): Pair<String, Long> {
        var name = ""
        var size = -1L
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (nIdx >= 0) name = c.getString(nIdx) ?: ""
                if (sIdx >= 0 && !c.isNull(sIdx)) size = c.getLong(sIdx)
            }
        }
        return name to size
    }

    override fun onCleared() {
        stopRemoteUnlockPoller()
        lockVault()
        super.onCleared()
    }
}
