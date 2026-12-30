package com.emicolabs.vault.network

import com.emicolabs.vault.crypto.KeySlot
import org.json.JSONArray
import org.json.JSONObject

data class UserProfile(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
    val lastLoginAt: String?,
) {
    companion object {
        fun fromJson(o: JSONObject?): UserProfile? {
            if (o == null) return null
            return UserProfile(
                id = o.optString("id", ""),
                username = o.optString("username", ""),
                displayName = o.optString("display_name", o.optString("username", "")),
                role = o.optString("role", "Administrator"),
                lastLoginAt = o.optString("last_login_at", "").ifEmpty { null },
            )
        }
    }
}

data class AuthStatus(
    val setupRequired: Boolean,
    val authenticated: Boolean,
    val username: String,
    val user: UserProfile?,
    val vaultInitialized: Boolean,
    val hasYubiKeys: Boolean,
    val requireYubiKeyLogin: Boolean,
) {
    companion object {
        fun fromJson(o: JSONObject): AuthStatus = AuthStatus(
            setupRequired = o.optBoolean("setup_required", false),
            authenticated = o.optBoolean("authenticated", false),
            username = o.optString("username", ""),
            user = UserProfile.fromJson(o.optJSONObject("user")),
            vaultInitialized = o.optBoolean("vault_initialized", false),
            hasYubiKeys = o.optBoolean("has_yubikeys", false),
            requireYubiKeyLogin = o.optBoolean("require_yubikey_login", false),
        )
    }
}

data class VaultState(
    val initialized: Boolean,
    val vaultId: String,
    val vmkCheckB64: String?,
    val vmkCheckIvB64: String?,
    val cipherSuite: String,
    val defaultChunkSize: Int,
    val autoLockMinutes: Int,
    val requireYubiKeyLogin: Boolean,
) {
    companion object {
        fun fromJson(o: JSONObject): VaultState = VaultState(
            initialized = o.optBoolean("initialized", false),
            vaultId = o.optString("vault_id", ""),
            vmkCheckB64 = o.optString("vmk_check_b64", "").ifEmpty { null },
            vmkCheckIvB64 = o.optString("vmk_check_iv_b64", "").ifEmpty { null },
            cipherSuite = o.optString("cipher_suite", "AES-256-GCM-STREAM-HKDF-SHA256"),
            defaultChunkSize = o.optInt("default_chunk_size", 1 shl 20),
            autoLockMinutes = o.optInt("auto_lock_minutes", 15),
            requireYubiKeyLogin = o.optBoolean("require_yubikey_login", false),
        )
    }
}

data class KeySlotRecord(
    val slot: KeySlot,
    val vaultId: String,
    val aaguid: String,
    val prfSupported: Boolean,
    val signCount: Long,
    val recoveryVerified: Boolean,
    val deviceModel: String,
    val strongBoxBacked: Boolean,
    val revoked: Boolean,
    val createdAt: String,
    val lastUsedAt: String?,
    val revokedAt: String?,
) {
    companion object {
        fun fromJson(o: JSONObject): KeySlotRecord = KeySlotRecord(
            slot = KeySlot.fromJson(o),
            vaultId = o.optString("vault_id", ""),
            aaguid = o.optString("aaguid", ""),
            prfSupported = o.optBoolean("prf_supported", false),
            signCount = o.optLong("sign_count", 0L),
            recoveryVerified = o.optBoolean("recovery_verified", false),
            deviceModel = o.optString("device_model", ""),
            strongBoxBacked = o.optBoolean("strongbox_backed", false),
            revoked = o.optBoolean("revoked", false),
            createdAt = o.optString("created_at", ""),
            lastUsedAt = o.optString("last_used_at", "").ifEmpty { null },
            revokedAt = o.optString("revoked_at", "").ifEmpty { null },
        )
    }
}

data class ArchiveRecord(
    val id: String,
    val vaultId: String,
    val cipherSuite: String,
    val chunkSize: Int,
    val chunkCount: Int,
    val ciphertextSize: Long,
    val ciphertextSha256: String,
    val headerSha256: String,
    val streamSaltB64: String,
    val wrappedDekB64: String,
    val wrappedDekIvB64: String,
    val encryptedMetadataB64: String,
    val metadataIvB64: String,
    val keySlotIds: List<String>,
    val status: String,
    val autoShredAfterDownload: Boolean,
    val downloadCount: Int,
    val createdAt: String,
    val verifiedAt: String?,
) {
    companion object {
        fun fromJson(o: JSONObject): ArchiveRecord {
            val ids = mutableListOf<String>()
            val arr = o.optJSONArray("key_slot_ids") ?: JSONArray()
            for (i in 0 until arr.length()) ids.add(arr.optString(i))
            return ArchiveRecord(
                id = o.getString("id"),
                vaultId = o.getString("vault_id"),
                cipherSuite = o.optString("cipher_suite", "AES-256-GCM-STREAM-HKDF-SHA256"),
                chunkSize = o.optInt("chunk_size", 1 shl 20),
                chunkCount = o.optInt("chunk_count", 0),
                ciphertextSize = o.optLong("ciphertext_size", 0L),
                ciphertextSha256 = o.optString("ciphertext_sha256", ""),
                headerSha256 = o.optString("header_sha256", ""),
                streamSaltB64 = o.optString("stream_salt_b64", ""),
                wrappedDekB64 = o.optString("wrapped_dek_b64", ""),
                wrappedDekIvB64 = o.optString("wrapped_dek_iv_b64", ""),
                encryptedMetadataB64 = o.optString("encrypted_metadata_b64", ""),
                metadataIvB64 = o.optString("metadata_iv_b64", ""),
                keySlotIds = ids,
                status = o.optString("status", "sealed"),
                autoShredAfterDownload = o.optBoolean("auto_shred_after_download", false),
                downloadCount = o.optInt("download_count", 0),
                createdAt = o.optString("created_at", ""),
                verifiedAt = o.optString("verified_at", "").ifEmpty { null },
            )
        }
    }
}

data class AuditEvent(
    val id: Long,
    val entryHash: String,
    val actor: String,
    val action: String,
    val targetName: String,
    val details: String,
    val ipAddress: String,
    val createdAt: String,
) {
    companion object {
        fun fromJson(o: JSONObject): AuditEvent = AuditEvent(
            id = o.optLong("id", 0L),
            entryHash = o.optString("entry_hash", ""),
            actor = o.optString("actor", ""),
            action = o.optString("action", ""),
            targetName = o.optString("target_name", ""),
            details = o.optString("details", ""),
            ipAddress = o.optString("ip_address", ""),
            createdAt = o.optString("created_at", ""),
        )
    }
}

data class AuditChainStatus(
    val valid: Boolean,
    val totalEvents: Int,
    val brokenAtId: Long,
    val latestHash: String,
    val checkedAt: String,
) {
    companion object {
        fun fromJson(o: JSONObject): AuditChainStatus = AuditChainStatus(
            valid = o.optBoolean("valid", false),
            totalEvents = o.optInt("total_events", 0),
            brokenAtId = o.optLong("broken_at_id", 0L),
            latestHash = o.optString("latest_hash", ""),
            checkedAt = o.optString("checked_at", ""),
        )
    }
}

data class DashboardSummary(
    val vaultInitialized: Boolean,
    val totalArchives: Int,
    val totalCiphertextBytes: Long,
    val verifiedArchives: Int,
    val activeYubiKeys: Int,
    val prfYubiKeys: Int,
    val activeAndroidKeys: Int,
    val activeRecoveryKeys: Int,
    val recoveryVerified: Boolean,
    val totalDownloads: Int,
    val auditEventsCount: Int,
    val auditChainValid: Boolean,
    val autoLockMinutes: Int,
) {
    companion object {
        fun fromJson(o: JSONObject): DashboardSummary = DashboardSummary(
            vaultInitialized = o.optBoolean("vault_initialized", false),
            totalArchives = o.optInt("total_archives", 0),
            totalCiphertextBytes = o.optLong("total_ciphertext_bytes", 0L),
            verifiedArchives = o.optInt("verified_archives", 0),
            activeYubiKeys = o.optInt("active_yubikeys", 0),
            prfYubiKeys = o.optInt("prf_yubikeys", 0),
            activeAndroidKeys = o.optInt("active_android_keys", 0),
            activeRecoveryKeys = o.optInt("active_recovery_keys", 0),
            recoveryVerified = o.optBoolean("recovery_verified", false),
            totalDownloads = o.optInt("total_downloads", 0),
            auditEventsCount = o.optInt("audit_events_count", 0),
            auditChainValid = o.optBoolean("audit_chain_valid", true),
            autoLockMinutes = o.optInt("auto_lock_minutes", 15),
        )
    }
}

data class ServerInfo(
    val version: String,
    val serverUrl: String,
    val tlsEnabled: Boolean,
    val tlsFingerprint: String,
    val rpId: String,
    val rpOrigin: String,
    val autoLockMinutes: Int,
    val defaultChunkSize: Int,
    val requireYubiKeyLogin: Boolean,
) {
    companion object {
        fun fromJson(o: JSONObject): ServerInfo = ServerInfo(
            version = o.optString("version", ""),
            serverUrl = o.optString("server_url", ""),
            tlsEnabled = o.optBoolean("tls_enabled", true),
            tlsFingerprint = o.optString("tls_fingerprint", ""),
            rpId = o.optString("rp_id", ""),
            rpOrigin = o.optString("rp_origin", ""),
            autoLockMinutes = o.optInt("auto_lock_minutes", 15),
            defaultChunkSize = o.optInt("default_chunk_size", 1 shl 20),
            requireYubiKeyLogin = o.optBoolean("require_yubikey_login", false),
        )
    }
}

data class TlsProbeResult(
    val subject: String,
    val issuer: String,
    val sha256Hex: String,
    val validFrom: String,
    val validTo: String,
)

data class RemoteUnlockRequestItem(
    val requestId: String,
    val status: String,
    val challengeB64: String,
    val desktopPubSpkiB64: String,
    val verificationCode: String,
    val clientLabel: String,
    val ipAddress: String,
    val createdAt: String,
    val expiresAt: String,
) {
    companion object {
        fun fromJson(o: JSONObject): RemoteUnlockRequestItem = RemoteUnlockRequestItem(
            requestId = o.getString("request_id"),
            status = o.optString("status", "pending"),
            challengeB64 = o.getString("challenge_b64"),
            desktopPubSpkiB64 = o.getString("desktop_pub_spki_b64"),
            verificationCode = o.getString("verification_code"),
            clientLabel = o.optString("client_label", "Desktop Browser"),
            ipAddress = o.optString("ip_address", ""),
            createdAt = o.optString("created_at", ""),
            expiresAt = o.optString("expires_at", ""),
        )
    }
}
