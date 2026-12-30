package com.emicolabs.vault.hardware

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.EvltCrypto
import com.emicolabs.vault.crypto.KeySlot
import com.emicolabs.vault.crypto.b64Decode
import com.emicolabs.vault.crypto.b64Encode
import com.emicolabs.vault.crypto.bytesToHex
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class LocalAndroidDeviceKey(
    val slotId: String,
    val vaultId: String,
    val label: String,
    val deviceModel: String,
    val strongBoxBacked: Boolean,
    val fingerprint: String,
    val pubKeySpkiB64: String,
    val encryptedDksB64: String,
    val dksIvB64: String,
)

data class AndroidDeviceEnrollOutput(
    val localKey: LocalAndroidDeviceKey,
    val keySlot: KeySlot,
    val proofSignatureB64: String,
)

/**
 * Hardware-backed Android Keystore (StrongBox HSM / TEE) + BiometricPrompt manager.
 *
 * Security model:
 * - Generates two non-exportable hardware keys inside AndroidKeyStore gated by user authentication
 *   (Biometric Strong or Device Credential with a short 20s auth window so one single biometric
 *   prompt unlocks both hardware AES unseal and hardware ECDSA P-256 signing):
 *     1. ECDSA P-256 signing key (`vault_device_sign_<slotId>`): proves device identity to Vault server
 *        and authenticates E2EE remote desktop unlock handoffs.
 *     2. AES-256-GCM wrapping key (`vault_device_wrap_<slotId>`): seals a random 256-bit Device Key
 *        Secret (DKS) locally. Plaintext DKS never touches disk and never leaves the phone.
 * - Derives KEK = HKDF-SHA256(ikm=DKS, salt=kdf_salt, info="evlt-v1-android-device-kek") to wrap/unwrap
 *   the 256-bit Vault Master Key (VMK) as a standard self-contained `android_device_key` EVLT KeySlot.
 */
class AndroidDeviceKeyManager(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun deviceModelName(): String {
        val mfg = Build.MANUFACTURER?.trim().orEmpty()
        val model = Build.MODEL?.trim().orEmpty()
        if (model.isBlank()) return "Android Device"
        return if (mfg.isNotBlank() && !model.startsWith(mfg, ignoreCase = true)) {
            "${mfg.replaceFirstChar { it.uppercase() }} $model"
        } else {
            model
        }
    }

    fun canAuthenticate(context: Context): Boolean {
        val bm = BiometricManager.from(context)
        val authenticators = allowedAuthenticatorsForApi()
        return bm.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun loadLocalKey(): LocalAndroidDeviceKey? {
        val slotId = prefs.getString(KEY_SLOT_ID, null)?.takeIf { it.isNotBlank() } ?: return null
        val vaultId = prefs.getString(KEY_VAULT_ID, null)?.takeIf { it.isNotBlank() } ?: return null
        val encDks = prefs.getString(KEY_ENC_DKS, null)?.takeIf { it.isNotBlank() } ?: return null
        val dksIv = prefs.getString(KEY_DKS_IV, null)?.takeIf { it.isNotBlank() } ?: return null
        val pubSpki = prefs.getString(KEY_PUB_SPKI, null).orEmpty()

        // Ensure hardware keys still exist in AndroidKeyStore (e.g. survive check after lock reset)
        val ks = loadAndroidKeyStore()
        if (!ks.containsAlias(signAlias(slotId)) || !ks.containsAlias(wrapAlias(slotId))) {
            clearLocalEnrollment()
            return null
        }

        return LocalAndroidDeviceKey(
            slotId = slotId,
            vaultId = vaultId,
            label = prefs.getString(KEY_LABEL, deviceModelName()) ?: deviceModelName(),
            deviceModel = prefs.getString(KEY_MODEL, deviceModelName()) ?: deviceModelName(),
            strongBoxBacked = prefs.getBoolean(KEY_STRONGBOX, false),
            fingerprint = prefs.getString(KEY_FP, "").orEmpty(),
            pubKeySpkiB64 = pubSpki,
            encryptedDksB64 = encDks,
            dksIvB64 = dksIv,
        )
    }

    /**
     * Generates hardware ECDSA P-256 + AES-256-GCM keys in StrongBox (or TEE fallback), seals a
     * fresh 32-byte DKS, wraps VMK into an `android_device_key` KeySlot, and signs the enrollment
     * proof-of-possession challenge. MUST be called right after [authenticateBiometric] succeeds.
     */
    fun createEnrollment(
        vaultId: String,
        vmk: ByteArray,
        label: String,
        enrollChallengeB64: String,
    ): AndroidDeviceEnrollOutput {
        require(vmk.size == 32) { "VMK must be 32 bytes" }

        val slotId = UUID.randomUUID().toString()
        val cleanLabel = label.trim().ifBlank { deviceModelName() }
        val model = deviceModelName()

        // 1. Generate hardware ECDSA P-256 signing keypair (StrongBox first, graceful TEE fallback)
        val (signPubDer, signStrongBox) = generateHardwareSigningKey(signAlias(slotId))

        // 2. Generate hardware AES-256-GCM wrapping key (StrongBox first, graceful TEE fallback)
        val (wrapKey, wrapStrongBox) = try {
            generateHardwareWrapKey(wrapAlias(slotId))
        } catch (e: Exception) {
            deleteKeystoreAlias(signAlias(slotId))
            throw e
        }
        val strongBoxBacked = signStrongBox && wrapStrongBox

        // 3. Seal fresh 32-byte Device Key Secret (DKS) under hardware AES key, derive KEK, wrap VMK
        val dks = EvltCrypto.randomBytes(32)
        val kdfSalt = EvltCrypto.randomBytes(32)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
            cipher.updateAAD(dksAad(vaultId, slotId))
            val encryptedDks = cipher.doFinal(dks)
            val dksIv = cipher.iv

            val kek = EvltCrypto.deriveAndroidDeviceKek(dks, kdfSalt)
            val (wrappedVmkB64, wrapIvB64) = try {
                EvltCrypto.wrapVmkWithKek(vmk, kek, vaultId, slotId, EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY)
            } finally {
                kek.fill(0)
            }

            val fp = bytesToHex(MessageDigest.getInstance("SHA-256").digest(signPubDer).copyOf(8)).uppercase()
            val pubKeySpkiB64 = b64Encode(signPubDer)
            val keySlot = KeySlot(
                slotId = slotId,
                slotType = EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY,
                label = cleanLabel,
                keyFingerprint = fp,
                credentialIdB64 = slotId,
                kdf = EvltConstants.KDF_HKDF_SHA256,
                kdfSaltB64 = b64Encode(kdfSalt),
                wrappedVmkB64 = wrappedVmkB64,
                wrapIvB64 = wrapIvB64,
            )

            // 4. Sign server enrollment challenge inside Android Keystore hardware
            val proofMsg = "evlt-v1-device-enroll:$enrollChallengeB64:$slotId:$wrappedVmkB64"
            val proofSigB64 = signWithAlias(signAlias(slotId), proofMsg)

            val local = LocalAndroidDeviceKey(
                slotId = slotId,
                vaultId = vaultId,
                label = cleanLabel,
                deviceModel = model,
                strongBoxBacked = strongBoxBacked,
                fingerprint = fp,
                pubKeySpkiB64 = pubKeySpkiB64,
                encryptedDksB64 = b64Encode(encryptedDks),
                dksIvB64 = b64Encode(dksIv),
            )
            return AndroidDeviceEnrollOutput(local, keySlot, proofSigB64)
        } catch (e: Exception) {
            deleteKeystoreAlias(signAlias(slotId))
            deleteKeystoreAlias(wrapAlias(slotId))
            throw e
        } finally {
            dks.fill(0)
        }
    }

    /** Persists local sealed DKS metadata ONLY after the server accepts enrollment finish. */
    fun commitLocalEnrollment(local: LocalAndroidDeviceKey) {
        val oldSlotId = prefs.getString(KEY_SLOT_ID, null)
        if (!oldSlotId.isNullOrBlank() && oldSlotId != local.slotId) {
            deleteKeystoreAlias(signAlias(oldSlotId))
            deleteKeystoreAlias(wrapAlias(oldSlotId))
        }
        prefs.edit()
            .putString(KEY_SLOT_ID, local.slotId)
            .putString(KEY_VAULT_ID, local.vaultId)
            .putString(KEY_LABEL, local.label)
            .putString(KEY_MODEL, local.deviceModel)
            .putBoolean(KEY_STRONGBOX, local.strongBoxBacked)
            .putString(KEY_FP, local.fingerprint)
            .putString(KEY_PUB_SPKI, local.pubKeySpkiB64)
            .putString(KEY_ENC_DKS, local.encryptedDksB64)
            .putString(KEY_DKS_IV, local.dksIvB64)
            .apply()
    }

    fun cleanupFailedEnrollment(slotId: String) {
        deleteKeystoreAlias(signAlias(slotId))
        deleteKeystoreAlias(wrapAlias(slotId))
    }

    fun clearLocalEnrollment() {
        val oldSlotId = prefs.getString(KEY_SLOT_ID, null)
        if (!oldSlotId.isNullOrBlank()) {
            deleteKeystoreAlias(signAlias(oldSlotId))
            deleteKeystoreAlias(wrapAlias(oldSlotId))
        }
        prefs.edit().clear().apply()
    }

    /** Signs an arbitrary ASCII challenge/approval string with this device's hardware ECDSA P-256 key. */
    fun signMessage(slotId: String, message: String): String = signWithAlias(signAlias(slotId), message)

    /**
     * Unseals the local Device Key Secret via Android Keystore hardware AES-256-GCM and unwraps
     * the 32-byte Vault Master Key from [slot]. Caller MUST zeroize the returned ByteArray.
     */
    fun unwrapVmk(slot: KeySlot, vaultId: String): ByteArray {
        val local = loadLocalKey()
            ?: throw SecurityException("This Android phone is not enrolled as a Vault key.")
        require(local.slotId == slot.slotId) {
            "Key slot ${slot.slotId} does not belong to this Android phone."
        }
        val ks = loadAndroidKeyStore()
        val wrapKey = (ks.getKey(wrapAlias(local.slotId), null) as? SecretKey)
            ?: throw SecurityException("Android Keystore wrapping key missing (screen lock may have been reset).")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(128, b64Decode(local.dksIvB64)))
        cipher.updateAAD(dksAad(local.vaultId, local.slotId))
        val dks = cipher.doFinal(b64Decode(local.encryptedDksB64))
        try {
            val kek = EvltCrypto.deriveAndroidDeviceKek(dks, b64Decode(slot.kdfSaltB64))
            try {
                return EvltCrypto.unwrapVmkWithKek(slot, kek, vaultId)
            } finally {
                kek.fill(0)
            }
        } finally {
            dks.fill(0)
        }
    }

    // --- Keystore Hardware Generation ---

    private fun generateHardwareSigningKey(alias: String): Pair<ByteArray, Boolean> {
        deleteKeystoreAlias(alias)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                val kp = buildSigningKeyPair(alias, strongBox = true)
                return kp.public.encoded to true
            } catch (_: StrongBoxUnavailableException) {
                // Device lacks dedicated StrongBox HSM chip — fall back cleanly to hardware TEE
            } catch (_: Exception) {
                // Some vendor StrongBox HALs reject combined auth flags — fall back cleanly to TEE
                deleteKeystoreAlias(alias)
            }
        }
        val kp = buildSigningKeyPair(alias, strongBox = false)
        return kp.public.encoded to false
    }

    private fun buildSigningKeyPair(alias: String, strongBox: Boolean): java.security.KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
        applyAuthValidityWindow(builder)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        kpg.initialize(builder.build())
        return kpg.generateKeyPair()
    }

    private fun generateHardwareWrapKey(alias: String): Pair<SecretKey, Boolean> {
        deleteKeystoreAlias(alias)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                val k = buildWrapKey(alias, strongBox = true)
                return k to true
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE
            } catch (_: Exception) {
                deleteKeystoreAlias(alias)
            }
        }
        return buildWrapKey(alias, strongBox = false) to false
    }

    private fun buildWrapKey(alias: String, strongBox: Boolean): SecretKey {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
        applyAuthValidityWindow(builder)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        kg.init(builder.build())
        return kg.generateKey()
    }

    @Suppress("DEPRECATION")
    private fun applyAuthValidityWindow(builder: KeyGenParameterSpec.Builder) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                AUTH_VALIDITY_SECONDS,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS)
        }
    }

    private fun signWithAlias(alias: String, message: String): String {
        val ks = loadAndroidKeyStore()
        val priv = (ks.getKey(alias, null) as? PrivateKey)
            ?: throw SecurityException("Android Keystore signing key missing.")
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv)
        sig.update(message.toByteArray(StandardCharsets.UTF_8))
        return b64Encode(sig.sign())
    }

    private fun loadAndroidKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun deleteKeystoreAlias(alias: String) {
        runCatching {
            val ks = loadAndroidKeyStore()
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }

    private fun signAlias(slotId: String) = "vault_device_sign_$slotId"
    private fun wrapAlias(slotId: String) = "vault_device_wrap_$slotId"
    private fun dksAad(vaultId: String, slotId: String): ByteArray =
        "evlt-v1-dks:$vaultId:$slotId".toByteArray(StandardCharsets.UTF_8)

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PREFS_NAME = "vault_android_device_key_v1"
        private const val AUTH_VALIDITY_SECONDS = 20

        private const val KEY_SLOT_ID = "slot_id"
        private const val KEY_VAULT_ID = "vault_id"
        private const val KEY_LABEL = "label"
        private const val KEY_MODEL = "device_model"
        private const val KEY_STRONGBOX = "strongbox_backed"
        private const val KEY_FP = "fingerprint"
        private const val KEY_PUB_SPKI = "pub_key_spki_b64"
        private const val KEY_ENC_DKS = "encrypted_dks_b64"
        private const val KEY_DKS_IV = "dks_iv_b64"

        fun allowedAuthenticatorsForApi(): Int {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            } else {
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            }
        }

        /** Triggers native Android BiometricPrompt (Fingerprint / Face / Screen Lock Credential). */
        fun authenticateBiometric(
            activity: FragmentActivity,
            title: String,
            subtitle: String,
            onSuccess: () -> Unit,
            onError: (String) -> Unit,
        ) {
            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onSuccess()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                            errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                            errorCode != BiometricPrompt.ERROR_CANCELED
                        ) {
                            onError(errString.toString())
                        }
                    }

                    override fun onAuthenticationFailed() {
                        // System prompt remains visible and lets user retry finger/face
                    }
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(allowedAuthenticatorsForApi())
                .build()
            prompt.authenticate(info)
        }
    }
}
