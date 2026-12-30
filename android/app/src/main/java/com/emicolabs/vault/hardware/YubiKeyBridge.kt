package com.emicolabs.vault.hardware

import com.emicolabs.vault.crypto.EvltConstants
import com.emicolabs.vault.crypto.EvltCrypto
import com.emicolabs.vault.crypto.EvltHeader
import com.emicolabs.vault.crypto.KeySlot
import com.emicolabs.vault.crypto.b64Decode
import com.emicolabs.vault.crypto.b64Encode
import com.emicolabs.vault.crypto.b64UrlEncode
import com.emicolabs.vault.crypto.bytesToHex
import com.yubico.yubikit.core.YubiKeyDevice
import com.yubico.yubikit.core.application.CommandState
import com.yubico.yubikit.fido.client.PinRequiredClientError
import com.yubico.yubikit.fido.client.WebAuthnClient
import com.yubico.yubikit.fido.client.clientdata.ClientDataProvider
import com.yubico.yubikit.fido.client.extensions.CredPropsExtension
import com.yubico.yubikit.fido.client.extensions.HmacSecretExtension
import com.yubico.yubikit.fido.webauthn.PublicKeyCredential
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialCreationOptions
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRequestOptions
import com.yubico.yubikit.fido.webauthn.SerializationType
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.UUID

sealed class YubiKeyPinException(message: String) : Exception(message)
class YubiKeyPinRequiredException : YubiKeyPinException("This YubiKey requires its FIDO2 PIN.")

data class YubiKeyEnrollOutput(
    val credentialJsonStripped: JSONObject,
    val keySlot: KeySlot,
    val prfSupported: Boolean,
)

data class YubiKeyAssertOutput(
    val credentialIdB64Url: String,
    val assertionJsonStripped: JSONObject,
    val prfOutput: ByteArray?,
)

/**
 * Direct hardware YubiKey NFC & USB-C FIDO2 WebAuthn + CTAP2 PRF bridge using Yubico's
 * official YubiKit SDK.
 *
 * Works 100% locally over NFC & USB-C with ZERO Google Play Services cloud Digital Asset Links,
 * so private LAN deployments (e.g. https://vault.emicolabs.com) AND offline airplane-mode
 * .evlt decryption work seamlessly with the exact same YubiKey credentials enrolled in Chrome!
 */
object YubiKeyBridge {

    private fun defaultExtensions() = listOf(HmacSecretExtension(), CredPropsExtension())

    private fun buildClientData(type: String, challengeB64Url: String, origin: String): ClientDataProvider {
        val json = JSONObject().apply {
            put("type", type)
            put("challenge", challengeB64Url)
            put("origin", origin)
            put("crossOrigin", false)
        }.toString().toByteArray(StandardCharsets.UTF_8)
        return ClientDataProvider.fromClientDataJson(json)
    }

    /**
     * Enrolls a YubiKey over NFC or USB-C, deriving a 32-byte hardware PRF secret inside the
     * YubiKey secure element, wrapping [vmk], zeroizing intermediate keys, and stripping PRF output
     * before returning the WebAuthn attestation JSON for server verification.
     */
    fun enrollYubiKey(
        device: YubiKeyDevice,
        origin: String,
        rpId: String,
        beginPublicKey: JSONObject,
        pin: CharArray?,
        label: String,
        vmk: ByteArray,
        vaultId: String,
        state: CommandState? = null,
    ): YubiKeyEnrollOutput {
        val prfSalt = EvltCrypto.randomBytes(32)
        val prfSaltB64Url = b64UrlEncode(prfSalt)

        val optMap = jsonObjectToMap(beginPublicKey).toMutableMap()
        optMap["extensions"] = mapOf(
            "prf" to mapOf("eval" to mapOf("first" to prfSaltB64Url)),
            "credProps" to true,
        )

        val creationOptions = PublicKeyCredentialCreationOptions.fromMap(optMap, SerializationType.JSON)
        val challengeB64Url = beginPublicKey.getString("challenge")
        val clientData = buildClientData("webauthn.create", challengeB64Url, origin)

        WebAuthnClient.create(device, defaultExtensions()).use { client ->
            val cred: PublicKeyCredential = try {
                client.makeCredential(clientData, creationOptions, rpId, pin, null, state)
            } catch (e: PinRequiredClientError) {
                throw YubiKeyPinRequiredException()
            }

            val credIdB64Url = b64UrlEncode(cred.rawId)
            val strippedAttestation = serializeCredentialStrippingPrf(cred)
            val (prfEnabled, createPrfFirst) = extractPrfFromCredential(cred)

            if (!prfEnabled) {
                throw UnsupportedOperationException(
                    "This security key does not support CTAP2 hmac-secret / WebAuthn PRF. " +
                        "Use a YubiKey 5 Series or Security Key NFC (firmware 5.2+)."
                )
            }

            // YubiKey firmware <5.7 returns prf.enabled=true on makeCredential without hmac-secret-mc output;
            // immediately evaluate PRF on the exact same open session!
            var prfOutput = createPrfFirst
            if (prfOutput == null) {
                val evalChallenge = b64UrlEncode(EvltCrypto.randomBytes(32))
                val evalReqMap = mapOf(
                    "challenge" to evalChallenge,
                    "rpId" to rpId,
                    "userVerification" to "preferred",
                    "allowCredentials" to listOf(
                        mapOf("type" to "public-key", "id" to credIdB64Url)
                    ),
                    "extensions" to mapOf(
                        "prf" to mapOf("eval" to mapOf("first" to prfSaltB64Url))
                    ),
                )
                val evalOpts = PublicKeyCredentialRequestOptions.fromMap(evalReqMap, SerializationType.JSON)
                val evalClientData = buildClientData("webauthn.get", evalChallenge, origin)
                val evalCred = try {
                    client.getAssertion(evalClientData, evalOpts, rpId, pin, state)
                } catch (e: PinRequiredClientError) {
                    throw YubiKeyPinRequiredException()
                }
                prfOutput = extractPrfFromCredential(evalCred).second
            }

            if (prfOutput == null || prfOutput.size < 32) {
                throw IllegalStateException("YubiKey did not return a 32-byte CTAP2 PRF output.")
            }

            val kdfSalt = EvltCrypto.randomBytes(32)
            val slotId = UUID.randomUUID().toString()
            val kek = EvltCrypto.deriveYubiKeyPrfKek(prfOutput, kdfSalt)
            try {
                val (wrappedB64, wrapIvB64) = EvltCrypto.wrapVmkWithKek(
                    vmk = vmk,
                    kek = kek,
                    vaultId = vaultId,
                    slotId = slotId,
                    slotType = EvltConstants.SLOT_TYPE_YUBIKEY_PRF,
                )
                val fp = bytesToHex(
                    MessageDigest.getInstance("SHA-256")
                        .digest(credIdB64Url.toByteArray(StandardCharsets.UTF_8))
                        .copyOfRange(0, 8)
                ).uppercase()

                val slot = KeySlot(
                    slotId = slotId,
                    slotType = EvltConstants.SLOT_TYPE_YUBIKEY_PRF,
                    label = label,
                    keyFingerprint = fp,
                    credentialIdB64 = credIdB64Url,
                    prfSaltB64 = b64Encode(prfSalt),
                    kdf = EvltConstants.KDF_HKDF_SHA256,
                    kdfSaltB64 = b64Encode(kdfSalt),
                    wrappedVmkB64 = wrappedB64,
                    wrapIvB64 = wrapIvB64,
                )
                return YubiKeyEnrollOutput(
                    credentialJsonStripped = strippedAttestation,
                    keySlot = slot,
                    prfSupported = true,
                )
            } finally {
                prfOutput.fill(0)
                kek.fill(0)
            }
        }
    }

    /**
     * Runs a FIDO2 assertion + CTAP2 PRF evalByCredential over NFC or USB-C.
     * Strips the PRF output from [YubiKeyAssertOutput.assertionJsonStripped] so the server never sees it!
     */
    fun assertForServer(
        device: YubiKeyDevice,
        origin: String,
        rpId: String,
        beginPublicKey: JSONObject,
        prfSaltsByCredStdB64: Map<String, String> = emptyMap(),
        pin: CharArray? = null,
        state: CommandState? = null,
    ): YubiKeyAssertOutput {
        val optMap = jsonObjectToMap(beginPublicKey).toMutableMap()
        if (prfSaltsByCredStdB64.isNotEmpty()) {
            // Only include credentials present in allowCredentials (per WebAuthn PRF spec!)
            val allowedIds = mutableSetOf<String>()
            val allowArr = beginPublicKey.optJSONArray("allowCredentials")
            if (allowArr != null) {
                for (i in 0 until allowArr.length()) {
                    allowedIds.add(allowArr.getJSONObject(i).getString("id"))
                }
            }
            val evalByCred = mutableMapOf<String, Map<String, String>>()
            for ((credId, stdSaltB64) in prfSaltsByCredStdB64) {
                if (allowedIds.isEmpty() || allowedIds.contains(credId)) {
                    val saltUrl = b64UrlEncode(b64Decode(stdSaltB64))
                    evalByCred[credId] = mapOf("first" to saltUrl)
                }
            }
            if (evalByCred.isNotEmpty()) {
                optMap["extensions"] = mapOf("prf" to mapOf("evalByCredential" to evalByCred))
            }
        }

        val reqOpts = PublicKeyCredentialRequestOptions.fromMap(optMap, SerializationType.JSON)
        val challengeB64Url = beginPublicKey.getString("challenge")
        val clientData = buildClientData("webauthn.get", challengeB64Url, origin)

        WebAuthnClient.create(device, defaultExtensions()).use { client ->
            val cred = try {
                client.getAssertion(clientData, reqOpts, rpId, pin, state)
            } catch (e: PinRequiredClientError) {
                throw YubiKeyPinRequiredException()
            }
            val credIdB64Url = b64UrlEncode(cred.rawId)
            val stripped = serializeCredentialStrippingPrf(cred)
            val (_, prfFirst) = extractPrfFromCredential(cred)
            return YubiKeyAssertOutput(
                credentialIdB64Url = credIdB64Url,
                assertionJsonStripped = stripped,
                prfOutput = prfFirst,
            )
        }
    }

    /**
     * 100% OFFLINE (Airplane Mode) YubiKey PRF unlock directly against the embedded key_slots
     * of any downloaded .evlt container header!
     */
    fun unlockOfflineHeader(
        device: YubiKeyDevice,
        header: EvltHeader,
        rpId: String,
        origin: String,
        pin: CharArray?,
        state: CommandState? = null,
    ): Pair<ByteArray, KeySlot> {
        val prfSlots = header.keySlots.filter {
            it.slotType == EvltConstants.SLOT_TYPE_YUBIKEY_PRF &&
                !it.credentialIdB64.isNullOrBlank() &&
                !it.prfSaltB64.isNullOrBlank()
        }
        if (prfSlots.isEmpty()) {
            throw IllegalStateException("This .evlt archive has no YubiKey PRF slots; use your Printable Recovery Key.")
        }

        val challenge = b64UrlEncode(EvltCrypto.randomBytes(32))
        val allow = prfSlots.map { mapOf("type" to "public-key", "id" to it.credentialIdB64!!) }
        val evalByCred = prfSlots.associate {
            it.credentialIdB64!! to mapOf("first" to b64UrlEncode(b64Decode(it.prfSaltB64!!)))
        }
        val reqMap = mapOf(
            "challenge" to challenge,
            "rpId" to rpId,
            "userVerification" to "preferred",
            "allowCredentials" to allow,
            "extensions" to mapOf("prf" to mapOf("evalByCredential" to evalByCred)),
        )
        val reqOpts = PublicKeyCredentialRequestOptions.fromMap(reqMap, SerializationType.JSON)
        val clientData = buildClientData("webauthn.get", challenge, origin)

        WebAuthnClient.create(device, defaultExtensions()).use { client ->
            val cred = try {
                client.getAssertion(clientData, reqOpts, rpId, pin, state)
            } catch (e: PinRequiredClientError) {
                throw YubiKeyPinRequiredException()
            }
            val credId = b64UrlEncode(cred.rawId)
            val matchedSlot = prfSlots.firstOrNull { it.credentialIdB64 == credId }
                ?: throw SecurityException("Tapped YubiKey does not match any key slot embedded in this archive.")

            val prfOutput = extractPrfFromCredential(cred).second
                ?: throw SecurityException("YubiKey did not return a CTAP2 PRF output.")
            val kek = EvltCrypto.deriveYubiKeyPrfKek(prfOutput, b64Decode(matchedSlot.kdfSaltB64))
            try {
                val vmk = EvltCrypto.unwrapVmkWithKek(matchedSlot, kek, header.vaultId)
                return vmk to matchedSlot
            } finally {
                prfOutput.fill(0)
                kek.fill(0)
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun extractPrfFromCredential(cred: PublicKeyCredential): Pair<Boolean, ByteArray?> {
        val extMap = cred.clientExtensionResults?.toMap(SerializationType.JSON) ?: return false to null
        val prf = extMap["prf"] as? Map<String, Any?> ?: return false to null
        val enabled = prf["enabled"] as? Boolean ?: false
        val results = prf["results"] as? Map<String, Any?>
        val firstRaw = results?.get("first")
        val firstBytes = when (firstRaw) {
            is String -> com.emicolabs.vault.crypto.b64UrlDecode(firstRaw)
            is ByteArray -> firstRaw.copyOf()
            else -> null
        }
        return (enabled || firstBytes != null) to firstBytes
    }

    private fun serializeCredentialStrippingPrf(cred: PublicKeyCredential): JSONObject {
        val map = cred.toMap(SerializationType.JSON).toMutableMap()
        // CRITICAL SECURITY INVARIANT: Strip PRF output before sending attestation/assertion to server!
        map["clientExtensionResults"] = emptyMap<String, Any>()
        return mapToJsonObject(map)
    }

    private fun jsonObjectToMap(obj: JSONObject): Map<String, Any?> {
        val out = mutableMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.get(k)
            out[k] = jsonValueToKotlin(v)
        }
        return out
    }

    private fun jsonValueToKotlin(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> jsonObjectToMap(v)
        is JSONArray -> (0 until v.length()).map { jsonValueToKotlin(v.get(it)) }
        else -> v
    }

    private fun mapToJsonObject(map: Map<*, *>): JSONObject {
        val obj = JSONObject()
        for ((k, v) in map) {
            if (k != null) {
                obj.put(k.toString(), kotlinValueToJson(v))
            }
        }
        return obj
    }

    private fun kotlinValueToJson(v: Any?): Any? = when (v) {
        null -> JSONObject.NULL
        is Map<*, *> -> mapToJsonObject(v)
        is List<*> -> JSONArray().apply { v.forEach { put(kotlinValueToJson(it)) } }
        is ByteArray -> b64UrlEncode(v)
        else -> v
    }
}
