package com.emicolabs.vault.network

import com.emicolabs.vault.crypto.KeySlot
import com.emicolabs.vault.crypto.bytesToHex
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class UntrustedServerCertificateException(
    val probe: TlsProbeResult,
    cause: Throwable,
) : IOException("Server certificate is not trusted by system CAs (SHA-256: ${probe.sha256Hex})", cause)

class VaultApiException(val statusCode: Int, message: String) : IOException(message)

/**
 * Hardened OkHttp client for Vault APIs:
 * - Trusts Android system + user CAs by default
 * - Also honors explicit user-approved SHA-256 TLS leaf certificate pinning (ideal for private
 *   LAN Truster Root CA deployments when the user hasn't installed the CA into Android Settings yet)
 * - Sends explicit Origin header on mutating calls so server CSRF checks pass cleanly
 * - Keeps session cookies strictly in memory (wiped on logout / process exit)
 */
class VaultApiClient(
    private var baseUrl: String,
    private var pinnedSha256: String,
) {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val octetMedia = "application/octet-stream".toMediaType()
    private val cookieStore = ConcurrentHashMap<String, MutableList<Cookie>>()

    @Volatile
    private var client: OkHttpClient = buildClient(pinnedSha256)

    @Volatile
    private var lastObservedCert: X509Certificate? = null

    fun configure(newBaseUrl: String, newPin: String) {
        val cleanUrl = newBaseUrl.trim().trimEnd('/')
        val cleanPin = newPin.trim().replace(":", "").uppercase()
        if (cleanUrl != baseUrl || cleanPin != pinnedSha256) {
            baseUrl = cleanUrl
            pinnedSha256 = cleanPin
            cookieStore.clear()
            client = buildClient(cleanPin)
        }
    }

    fun currentBaseUrl(): String = baseUrl
    fun currentOrigin(): String {
        val u = baseUrl.toHttpUrl()
        val defaultPort = (u.scheme == "https" && u.port == 443) || (u.scheme == "http" && u.port == 80)
        return if (defaultPort) "${u.scheme}://${u.host}" else "${u.scheme}://${u.host}:${u.port}"
    }
    fun currentRpId(): String = baseUrl.toHttpUrl().host

    fun clearSessionCookies() {
        cookieStore.clear()
    }

    /** Connects via TLS solely to inspect the leaf certificate's SHA-256 fingerprint for user verification. */
    fun probeServerCertificate(targetUrl: String = baseUrl): TlsProbeResult {
        val parsed = targetUrl.trim().trimEnd('/').toHttpUrl()
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(trustAll), SecureRandom())
        val socket = ctx.socketFactory.createSocket() as SSLSocket
        socket.use { s ->
            s.connect(InetSocketAddress(parsed.host, parsed.port), 6000)
            s.soTimeout = 6000
            val params = s.sslParameters
            params.serverNames = listOf(javax.net.ssl.SNIHostName(parsed.host))
            s.sslParameters = params
            s.startHandshake()
            val leaf = s.session.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw IOException("Server did not present an X.509 certificate")
            return certToProbe(leaf)
        }
    }

    // --- Auth ---

    fun authStatus(): AuthStatus = AuthStatus.fromJson(getJson("/api/v1/auth/status"))

    fun setup(username: String, password: String): Pair<String, UserProfile?> {
        val body = JSONObject().put("username", username).put("password", password)
        val res = postJson("/api/v1/auth/setup", body)
        return res.optString("username", username) to UserProfile.fromJson(res.optJSONObject("user"))
    }

    data class LoginResponse(
        val username: String,
        val user: UserProfile?,
        val mfaRequired: Boolean,
        val mfaToken: String?,
    )

    fun login(username: String, password: String): LoginResponse {
        val body = JSONObject().put("username", username).put("password", password)
        val res = postJson("/api/v1/auth/login", body)
        return LoginResponse(
            username = res.optString("username", username),
            user = UserProfile.fromJson(res.optJSONObject("user")),
            mfaRequired = res.optBoolean("mfa_required", false),
            mfaToken = res.optString("mfa_token", "").ifEmpty { null },
        )
    }

    fun logout() {
        runCatching { postJson("/api/v1/auth/logout", JSONObject()) }
        cookieStore.clear()
    }

    fun changePassword(currentPassword: String, newPassword: String) {
        val body = JSONObject()
            .put("current_password", currentPassword)
            .put("new_password", newPassword)
        postJson("/api/v1/auth/password", body)
    }

    // --- WebAuthn / YubiKey ---

    fun webAuthnLoginBegin(username: String?, mfaToken: String?): Pair<String, JSONObject> {
        val body = JSONObject()
        if (!username.isNullOrBlank()) body.put("username", username)
        if (!mfaToken.isNullOrBlank()) body.put("mfa_token", mfaToken)
        val res = postJson("/api/v1/webauthn/login/begin", body)
        return res.getString("challenge_id") to res.getJSONObject("publicKey")
    }

    fun webAuthnLoginFinish(challengeId: String, mfaToken: String?, assertion: JSONObject): Pair<String, UserProfile?> {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("assertion", assertion)
        if (!mfaToken.isNullOrBlank()) body.put("mfa_token", mfaToken)
        val res = postJson("/api/v1/webauthn/login/finish", body)
        return res.optString("username", "") to UserProfile.fromJson(res.optJSONObject("user"))
    }

    fun webAuthnRegisterBegin(userVerification: String = "preferred"): Pair<String, JSONObject> {
        val body = JSONObject()
            .put("attachment", "cross-platform")
            .put("user_verification", userVerification)
        val res = postJson("/api/v1/webauthn/register/begin", body)
        return res.getString("challenge_id") to res.getJSONObject("publicKey")
    }

    fun webAuthnRegisterFinish(
        challengeId: String,
        label: String,
        prfSupported: Boolean,
        credential: JSONObject,
        keySlot: KeySlot,
    ): KeySlotRecord {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("label", label)
            .put("prf_supported", prfSupported)
            .put("credential", credential)
            .put("key_slot", keySlot.toJson())
        val res = postJson("/api/v1/webauthn/register/finish", body)
        return KeySlotRecord.fromJson(res.getJSONObject("key_slot"))
    }

    data class AssertBeginResponse(
        val challengeId: String,
        val publicKey: JSONObject,
        val prfSalts: Map<String, String>,
    )

    fun webAuthnAssertBegin(): AssertBeginResponse {
        val res = postJson("/api/v1/webauthn/assert/begin", JSONObject())
        val saltsObj = res.optJSONObject("prf_salts") ?: JSONObject()
        val salts = mutableMapOf<String, String>()
        val keys = saltsObj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            salts[k] = saltsObj.getString(k)
        }
        return AssertBeginResponse(
            challengeId = res.getString("challenge_id"),
            publicKey = res.getJSONObject("publicKey"),
            prfSalts = salts,
        )
    }

    fun webAuthnAssertFinish(challengeId: String, assertion: JSONObject): KeySlotRecord {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("assertion", assertion)
        val res = postJson("/api/v1/webauthn/assert/finish", body)
        return KeySlotRecord.fromJson(res.getJSONObject("key_slot"))
    }

    // --- Android Hardware Device Keys & E2EE Desktop Remote Unlock ---

    data class DeviceLoginResponse(
        val username: String,
        val user: UserProfile?,
        val keySlot: KeySlotRecord?,
        val vault: VaultState?,
    )

    fun deviceKeyLoginBegin(slotId: String): Pair<String, String> {
        val res = postJson("/api/v1/device-keys/login/begin", JSONObject().put("slot_id", slotId))
        return res.getString("challenge_id") to res.getString("challenge_b64")
    }

    fun deviceKeyLoginFinish(challengeId: String, slotId: String, signatureB64: String): DeviceLoginResponse {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("slot_id", slotId)
            .put("signature_b64", signatureB64)
        val res = postJson("/api/v1/device-keys/login/finish", body)
        return DeviceLoginResponse(
            username = res.optString("username", ""),
            user = UserProfile.fromJson(res.optJSONObject("user")),
            keySlot = res.optJSONObject("key_slot")?.let { KeySlotRecord.fromJson(it) },
            vault = res.optJSONObject("vault")?.let { VaultState.fromJson(it) },
        )
    }

    fun deviceKeyEnrollBegin(): Pair<String, String> {
        val res = postJson("/api/v1/device-keys/enroll/begin", JSONObject())
        return res.getString("challenge_id") to res.getString("challenge_b64")
    }

    fun deviceKeyEnrollFinish(
        challengeId: String,
        label: String,
        deviceModel: String,
        strongBoxBacked: Boolean,
        pubKeySpkiB64: String,
        signatureB64: String,
        keySlot: KeySlot,
    ): KeySlotRecord {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("label", label)
            .put("device_model", deviceModel)
            .put("strongbox_backed", strongBoxBacked)
            .put("pub_key_spki_b64", pubKeySpkiB64)
            .put("signature_b64", signatureB64)
            .put("key_slot", keySlot.toJson())
        val res = postJson("/api/v1/device-keys/enroll/finish", body)
        return KeySlotRecord.fromJson(res.getJSONObject("key_slot"))
    }

    fun deviceKeyAssertBegin(slotId: String): Pair<String, String> {
        val res = postJson("/api/v1/device-keys/assert/begin", JSONObject().put("slot_id", slotId))
        return res.getString("challenge_id") to res.getString("challenge_b64")
    }

    fun deviceKeyAssertFinish(challengeId: String, slotId: String, signatureB64: String): KeySlotRecord {
        val body = JSONObject()
            .put("challenge_id", challengeId)
            .put("slot_id", slotId)
            .put("signature_b64", signatureB64)
        val res = postJson("/api/v1/device-keys/assert/finish", body)
        return KeySlotRecord.fromJson(res.getJSONObject("key_slot"))
    }

    fun listPendingRemoteUnlocks(): List<RemoteUnlockRequestItem> {
        val res = getJson("/api/v1/device-unlock/pending")
        val arr = res.optJSONArray("requests")
        val out = mutableListOf<RemoteUnlockRequestItem>()
        if (arr != null) {
            for (i in 0 until arr.length()) {
                out.add(RemoteUnlockRequestItem.fromJson(arr.getJSONObject(i)))
            }
        }
        return out
    }

    fun getRemoteUnlock(requestId: String): RemoteUnlockRequestItem {
        val res = getJson("/api/v1/device-unlock/$requestId")
        return RemoteUnlockRequestItem.fromJson(res)
    }

    fun approveRemoteUnlock(
        requestId: String,
        slotId: String,
        deviceSignatureB64: String,
        phonePubSpkiB64: String,
        encryptedVmkB64: String,
        ivB64: String,
    ) {
        val body = JSONObject()
            .put("slot_id", slotId)
            .put("device_signature_b64", deviceSignatureB64)
            .put("phone_pub_spki_b64", phonePubSpkiB64)
            .put("encrypted_vmk_b64", encryptedVmkB64)
            .put("iv_b64", ivB64)
        postJson("/api/v1/device-unlock/$requestId/approve", body)
    }

    fun denyRemoteUnlock(requestId: String) {
        postJson("/api/v1/device-unlock/$requestId/deny", JSONObject())
    }

    // --- Vault State & Keys ---

    fun dashboard(): DashboardSummary = DashboardSummary.fromJson(getJson("/api/v1/dashboard"))

    fun serverInfo(): ServerInfo = ServerInfo.fromJson(getJson("/api/v1/server/info"))

    fun updateSettings(autoLockMinutes: Int? = null, defaultChunkSize: Int? = null, requireYubiKeyLogin: Boolean? = null): ServerInfo {
        val body = JSONObject()
        if (autoLockMinutes != null) body.put("auto_lock_minutes", autoLockMinutes)
        if (defaultChunkSize != null) body.put("default_chunk_size", defaultChunkSize)
        if (requireYubiKeyLogin != null) body.put("require_yubikey_login", requireYubiKeyLogin)
        return ServerInfo.fromJson(patchJson("/api/v1/server/settings", body))
    }

    fun getVaultState(): Pair<VaultState, List<KeySlotRecord>> {
        val res = getJson("/api/v1/vault/state")
        val vs = VaultState.fromJson(res.getJSONObject("vault"))
        val arr = res.optJSONArray("key_slots")
        val slots = mutableListOf<KeySlotRecord>()
        if (arr != null) {
            for (i in 0 until arr.length()) slots.add(KeySlotRecord.fromJson(arr.getJSONObject(i)))
        }
        return vs to slots
    }

    fun initializeVault(
        vaultId: String,
        vmkCheckB64: String,
        vmkCheckIvB64: String,
        recoverySlot: KeySlot,
        recoveryVerified: Boolean,
    ): Pair<VaultState, List<KeySlotRecord>> {
        val body = JSONObject()
            .put("vault_id", vaultId)
            .put("vmk_check_b64", vmkCheckB64)
            .put("vmk_check_iv_b64", vmkCheckIvB64)
            .put("recovery_slot", recoverySlot.toJson())
            .put("recovery_verified", recoveryVerified)
        val res = postJson("/api/v1/vault/initialize", body)
        val vs = VaultState.fromJson(res.getJSONObject("vault"))
        val arr = res.optJSONArray("key_slots")
        val slots = mutableListOf<KeySlotRecord>()
        if (arr != null) {
            for (i in 0 until arr.length()) slots.add(KeySlotRecord.fromJson(arr.getJSONObject(i)))
        }
        return vs to slots
    }

    fun markRecoveryVerified(slotId: String) {
        postJson("/api/v1/vault/recovery/verify", JSONObject().put("slot_id", slotId))
    }

    fun rotateRecoveryKey(recoverySlot: KeySlot, recoveryVerified: Boolean): List<KeySlotRecord> {
        val body = JSONObject()
            .put("recovery_slot", recoverySlot.toJson())
            .put("recovery_verified", recoveryVerified)
        val res = postJson("/api/v1/vault/recovery/rotate", body)
        val arr = res.optJSONArray("key_slots")
        val slots = mutableListOf<KeySlotRecord>()
        if (arr != null) {
            for (i in 0 until arr.length()) slots.add(KeySlotRecord.fromJson(arr.getJSONObject(i)))
        }
        return slots
    }

    fun revokeKeySlot(slotId: String) {
        deleteJson("/api/v1/vault/key-slots/$slotId")
    }

    // --- Encrypted Archives ---

    fun listArchives(): List<ArchiveRecord> {
        val res = getJson("/api/v1/archives")
        val arr = res.optJSONArray("archives")
        val out = mutableListOf<ArchiveRecord>()
        if (arr != null) {
            for (i in 0 until arr.length()) out.add(ArchiveRecord.fromJson(arr.getJSONObject(i)))
        }
        return out
    }

    fun initArchiveUpload(headerFrameB64: String, autoShredAfterDownload: Boolean): String {
        val body = JSONObject()
            .put("header_frame_b64", headerFrameB64)
            .put("auto_shred_after_download", autoShredAfterDownload)
        val res = postJson("/api/v1/archives/init", body)
        return res.getString("archive_id")
    }

    fun uploadArchiveChunk(archiveId: String, chunkIndex: Int, ciphertext: ByteArray, chunkSha256Hex: String) {
        val req = Request.Builder()
            .url("$baseUrl/api/v1/archives/$archiveId/chunks/$chunkIndex")
            .header("Origin", currentOrigin())
            .header("X-Chunk-SHA256", chunkSha256Hex)
            .put(ciphertext.toRequestBody(octetMedia))
            .build()
        executeChecked(req).use { /* ok */ }
    }

    fun completeArchiveUpload(archiveId: String, chunkCount: Int, ciphertextSha256: String): ArchiveRecord {
        val body = JSONObject()
            .put("chunk_count", chunkCount)
            .put("ciphertext_sha256", ciphertextSha256)
        val res = postJson("/api/v1/archives/$archiveId/complete", body)
        return ArchiveRecord.fromJson(res.getJSONObject("archive"))
    }

    fun abortArchiveUpload(archiveId: String) {
        runCatching { deleteJson("/api/v1/archives/$archiveId/abort") }
    }

    fun downloadArchiveStream(archiveId: String, inspectMode: Boolean = false, onStream: (InputStream, Long) -> Unit) {
        val suffix = if (inspectMode) "?mode=inspect" else ""
        val req = Request.Builder()
            .url("$baseUrl/api/v1/archives/$archiveId/download$suffix")
            .get()
            .build()
        executeChecked(req).use { resp ->
            val body = resp.body ?: throw IOException("Empty download response")
            onStream(body.byteStream(), body.contentLength())
        }
    }

    fun verifyArchive(archiveId: String): Pair<Boolean, String> {
        val res = postJson("/api/v1/archives/$archiveId/verify", JSONObject())
        val valid = res.optBoolean("valid", false)
        val chunks = res.optInt("chunks_verified", 0)
        val sha = res.optString("computed_sha256", "").take(16)
        return valid to if (valid) "Verified $chunks chunks · SHA-256 $sha…" else "INTEGRITY FAILURE · SHA-256 mismatch ($sha…)"
    }

    fun resealArchive(archiveId: String): ArchiveRecord {
        val res = postJson("/api/v1/archives/$archiveId/reseal", JSONObject())
        return ArchiveRecord.fromJson(res.getJSONObject("archive"))
    }

    fun shredArchive(archiveId: String) {
        deleteJson("/api/v1/archives/$archiveId")
    }

    // --- Audit ---

    fun listAuditLogs(limit: Int = 200): Pair<List<AuditEvent>, AuditChainStatus> {
        val res = getJson("/api/v1/audit?limit=$limit")
        val arr = res.optJSONArray("events")
        val events = mutableListOf<AuditEvent>()
        if (arr != null) {
            for (i in 0 until arr.length()) events.add(AuditEvent.fromJson(arr.getJSONObject(i)))
        }
        val chain = AuditChainStatus.fromJson(res.getJSONObject("chain"))
        return events to chain
    }

    fun verifyAuditChain(): AuditChainStatus = AuditChainStatus.fromJson(postJson("/api/v1/audit/verify", JSONObject()))

    // --- HTTP internals ---

    private fun getJson(path: String): JSONObject {
        val req = Request.Builder().url("$baseUrl$path").get().build()
        return parseJsonResponse(req)
    }

    private fun postJson(path: String, body: JSONObject): JSONObject {
        val req = Request.Builder()
            .url("$baseUrl$path")
            .header("Origin", currentOrigin())
            .post(body.toString().toRequestBody(jsonMedia))
            .build()
        return parseJsonResponse(req)
    }

    private fun patchJson(path: String, body: JSONObject): JSONObject {
        val req = Request.Builder()
            .url("$baseUrl$path")
            .header("Origin", currentOrigin())
            .patch(body.toString().toRequestBody(jsonMedia))
            .build()
        return parseJsonResponse(req)
    }

    private fun deleteJson(path: String): JSONObject {
        val req = Request.Builder()
            .url("$baseUrl$path")
            .header("Origin", currentOrigin())
            .delete()
            .build()
        return parseJsonResponse(req)
    }

    private fun parseJsonResponse(req: Request): JSONObject {
        executeChecked(req).use { resp ->
            val raw = resp.body?.string().orEmpty()
            return if (raw.isBlank()) JSONObject() else JSONObject(raw)
        }
    }

    private fun executeChecked(req: Request): okhttp3.Response {
        lastObservedCert = null
        val resp = try {
            client.newCall(req).execute()
        } catch (e: IOException) {
            val observed = lastObservedCert
            if (observed != null) {
                throw UntrustedServerCertificateException(certToProbe(observed), e)
            }
            throw e
        }
        if (!resp.isSuccessful) {
            val txt = resp.body?.string().orEmpty()
            resp.close()
            val msg = runCatching { JSONObject(txt).optString("error") }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: "Request failed (HTTP ${resp.code})"
            throw VaultApiException(resp.code, msg)
        }
        return resp
    }

    private fun buildClient(pinHex: String): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(120, TimeUnit.SECONDS)
            .writeTimeout(120, TimeUnit.SECONDS)
            .cookieJar(object : CookieJar {
                override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                    val list = cookieStore.getOrPut(url.host) { mutableListOf() }
                    synchronized(list) {
                        for (c in cookies) {
                            list.removeAll { it.name == c.name }
                            if (c.expiresAt > System.currentTimeMillis() && c.value.isNotEmpty()) {
                                list.add(c)
                            }
                        }
                    }
                }

                override fun loadForRequest(url: HttpUrl): List<Cookie> {
                    val list = cookieStore[url.host] ?: return emptyList()
                    synchronized(list) {
                        val now = System.currentTimeMillis()
                        list.removeAll { it.expiresAt <= now }
                        return list.toList()
                    }
                }
            })

        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val systemTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        val pinningTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                systemTm.checkClientTrusted(chain, authType)
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                if (leaf != null) {
                    lastObservedCert = leaf
                }
                if (pinHex.isNotEmpty() && leaf != null) {
                    val actual = certSha256Hex(leaf)
                    if (actual.equals(pinHex, ignoreCase = true)) {
                        leaf.checkValidity()
                        return
                    }
                }
                try {
                    systemTm.checkServerTrusted(chain, authType)
                } catch (e: CertificateException) {
                    throw e
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = systemTm.acceptedIssuers
        }

        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf(pinningTm), SecureRandom())
        builder.sslSocketFactory(sslContext.socketFactory, pinningTm)
        return builder.build()
    }

    private fun certSha256Hex(cert: X509Certificate): String =
        bytesToHex(MessageDigest.getInstance("SHA-256").digest(cert.encoded)).uppercase()

    private fun certToProbe(cert: X509Certificate): TlsProbeResult = TlsProbeResult(
        subject = cert.subjectX500Principal.name,
        issuer = cert.issuerX500Principal.name,
        sha256Hex = certSha256Hex(cert),
        validFrom = cert.notBefore.toString(),
        validTo = cert.notAfter.toString(),
    )
}
