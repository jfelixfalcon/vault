package com.emicolabs.vault.crypto

import org.json.JSONArray
import org.json.JSONObject
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

object EvltConstants {
    const val FORMAT_VERSION = 1
    const val CIPHER_SUITE = "AES-256-GCM-STREAM-HKDF-SHA256"
    const val DEFAULT_CHUNK_SIZE = 1 shl 20 // 1 MiB
    const val MIN_CHUNK_SIZE = 64 shl 10    // 64 KiB
    const val MAX_CHUNK_SIZE = 16 shl 20    // 16 MiB
    const val MAX_HEADER_SIZE = 1 shl 20    // 1 MiB
    const val DEFAULT_PBKDF2_ITERATIONS = 600_000
    const val MIN_PBKDF2_ITERATIONS = 100_000

    const val SLOT_TYPE_YUBIKEY_PRF = "yubikey_prf"
    const val SLOT_TYPE_RECOVERY_KEY = "recovery_key"
    const val SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE = "yubikey_gate_passphrase"
    const val SLOT_TYPE_ANDROID_DEVICE_KEY = "android_device_key"

    const val KDF_HKDF_SHA256 = "HKDF-SHA256"
    const val KDF_PBKDF2_SHA256 = "PBKDF2-SHA256"

    const val VMK_CHECK_PLAINTEXT = "EVLT-VMK-VALID-V1"
    const val GCM_TAG_SIZE = 16
    const val GCM_TAG_BITS = 128
    const val GCM_NONCE_SIZE = 12

    val CONTAINER_MAGIC = byteArrayOf(0x45, 0x56, 0x4C, 0x54, 0x00, 0x01) // "EVLT\x00\x01"
    val PACK_MAGIC = byteArrayOf(0x45, 0x56, 0x50, 0x4B, 0x01)            // "EVPK\x01"
}

data class KeySlot(
    val slotId: String,
    val slotType: String,
    val label: String,
    val keyFingerprint: String,
    val credentialIdB64: String? = null,
    val prfSaltB64: String? = null,
    val kdf: String,
    val kdfIterations: Int = 0,
    val kdfSaltB64: String,
    val wrappedVmkB64: String,
    val wrapIvB64: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("slot_id", slotId)
        put("slot_type", slotType)
        put("label", label)
        put("key_fingerprint", keyFingerprint)
        if (!credentialIdB64.isNullOrEmpty()) put("credential_id_b64", credentialIdB64)
        if (!prfSaltB64.isNullOrEmpty()) put("prf_salt_b64", prfSaltB64)
        put("kdf", kdf)
        if (kdfIterations > 0) put("kdf_iterations", kdfIterations)
        put("kdf_salt_b64", kdfSaltB64)
        put("wrapped_vmk_b64", wrappedVmkB64)
        put("wrap_iv_b64", wrapIvB64)
    }

    fun validate() {
        require(slotId.isNotBlank()) { "missing slot_id" }
        when (slotType) {
            EvltConstants.SLOT_TYPE_YUBIKEY_PRF -> {
                require(kdf == EvltConstants.KDF_HKDF_SHA256) { "yubikey_prf slot must use HKDF-SHA256" }
                require(!prfSaltB64.isNullOrBlank() && b64Decode(prfSaltB64).size == 32) {
                    "prf_salt_b64 must decode to 32 bytes"
                }
            }
            EvltConstants.SLOT_TYPE_RECOVERY_KEY, EvltConstants.SLOT_TYPE_YUBIKEY_GATE_PASSPHRASE -> {
                require(kdf == EvltConstants.KDF_PBKDF2_SHA256) { "$slotType slot must use PBKDF2-SHA256" }
                require(kdfIterations >= EvltConstants.MIN_PBKDF2_ITERATIONS) {
                    "kdf_iterations $kdfIterations below minimum ${EvltConstants.MIN_PBKDF2_ITERATIONS}"
                }
            }
            EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY -> {
                require(kdf == EvltConstants.KDF_HKDF_SHA256) { "android_device_key slot must use HKDF-SHA256" }
            }
            else -> throw IllegalArgumentException("unsupported slot_type: $slotType")
        }
        require(b64Decode(kdfSaltB64).size == 32) { "kdf_salt_b64 must decode to 32 bytes" }
        require(b64Decode(wrappedVmkB64).size == 32 + EvltConstants.GCM_TAG_SIZE) {
            "wrapped_vmk_b64 must decode to 48 bytes"
        }
        require(b64Decode(wrapIvB64).size == EvltConstants.GCM_NONCE_SIZE) {
            "wrap_iv_b64 must decode to 12 bytes"
        }
    }

    companion object {
        fun fromJson(o: JSONObject): KeySlot = KeySlot(
            slotId = o.getString("slot_id"),
            slotType = o.getString("slot_type"),
            label = o.optString("label", ""),
            keyFingerprint = o.optString("key_fingerprint", ""),
            credentialIdB64 = o.optString("credential_id_b64", "").ifEmpty { null },
            prfSaltB64 = o.optString("prf_salt_b64", "").ifEmpty { null },
            kdf = o.getString("kdf"),
            kdfIterations = o.optInt("kdf_iterations", 0),
            kdfSaltB64 = o.getString("kdf_salt_b64"),
            wrappedVmkB64 = o.getString("wrapped_vmk_b64"),
            wrapIvB64 = o.getString("wrap_iv_b64"),
        )
    }
}

data class ArchiveMetadata(
    val label: String,
    val notes: String? = null,
    val sourceType: String = "drive",
    val fileCount: Int = 0,
    val totalBytes: Long = 0,
    val createdAt: String = "",
    val samplePaths: List<String> = emptyList(),
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("label", label)
        if (!notes.isNullOrBlank()) put("notes", notes)
        put("source_type", sourceType)
        put("file_count", fileCount)
        put("total_bytes", totalBytes)
        put("created_at", createdAt)
        if (samplePaths.isNotEmpty()) {
            put("sample_paths", JSONArray(samplePaths))
        }
    }

    companion object {
        fun fromJson(o: JSONObject): ArchiveMetadata {
            val sp = mutableListOf<String>()
            val arr = o.optJSONArray("sample_paths")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    sp.add(arr.optString(i))
                }
            }
            return ArchiveMetadata(
                label = o.optString("label", "Encrypted Drive"),
                notes = o.optString("notes", "").ifEmpty { null },
                sourceType = o.optString("source_type", "drive"),
                fileCount = o.optInt("file_count", 0),
                totalBytes = o.optLong("total_bytes", 0L),
                createdAt = o.optString("created_at", ""),
                samplePaths = sp,
            )
        }
    }
}

data class EvltHeader(
    val version: Int = EvltConstants.FORMAT_VERSION,
    val archiveId: String,
    val vaultId: String,
    val cipher: String = EvltConstants.CIPHER_SUITE,
    val chunkSize: Int = EvltConstants.DEFAULT_CHUNK_SIZE,
    val streamSaltB64: String,
    val createdAt: String,
    val wrappedDekB64: String,
    val wrappedDekIvB64: String,
    val encryptedMetadataB64: String,
    val metadataIvB64: String,
    val keySlots: List<KeySlot>,
) {
    fun immutableStreamId(): ByteArray = computeImmutableStreamId(
        archiveId = archiveId,
        vaultId = vaultId,
        cipher = cipher,
        chunkSize = chunkSize,
        streamSaltB64 = streamSaltB64,
    )

    fun validate() {
        require(version == EvltConstants.FORMAT_VERSION) { "unsupported EVLT version $version" }
        require(archiveId.isNotBlank() && vaultId.isNotBlank()) { "missing archive_id or vault_id" }
        require(cipher == EvltConstants.CIPHER_SUITE) { "unsupported cipher $cipher" }
        require(chunkSize in EvltConstants.MIN_CHUNK_SIZE..EvltConstants.MAX_CHUNK_SIZE) {
            "chunk_size $chunkSize out of range"
        }
        require(b64Decode(streamSaltB64).size == 32) { "invalid stream_salt_b64" }
        require(b64Decode(wrappedDekB64).size == 32 + EvltConstants.GCM_TAG_SIZE) { "invalid wrapped_dek_b64" }
        require(b64Decode(wrappedDekIvB64).size == EvltConstants.GCM_NONCE_SIZE) { "invalid wrapped_dek_iv_b64" }
        require(b64Decode(encryptedMetadataB64).size >= EvltConstants.GCM_TAG_SIZE) { "invalid encrypted_metadata_b64" }
        require(b64Decode(metadataIvB64).size == EvltConstants.GCM_NONCE_SIZE) { "invalid metadata_iv_b64" }
        require(keySlots.isNotEmpty()) { "at least one key slot is required" }
        keySlots.forEach { it.validate() }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("version", version)
        put("archive_id", archiveId)
        put("vault_id", vaultId)
        put("cipher", cipher)
        put("chunk_size", chunkSize)
        put("stream_salt_b64", streamSaltB64)
        put("created_at", createdAt)
        put("wrapped_dek_b64", wrappedDekB64)
        put("wrapped_dek_iv_b64", wrappedDekIvB64)
        put("encrypted_metadata_b64", encryptedMetadataB64)
        put("metadata_iv_b64", metadataIvB64)
        val slots = JSONArray()
        keySlots.forEach { slots.put(it.toJson()) }
        put("key_slots", slots)
    }

    fun encodeHeaderFrame(): ByteArray {
        validate()
        val jsonBytes = toJson().toString().toByteArray(StandardCharsets.UTF_8)
        require(jsonBytes.size <= EvltConstants.MAX_HEADER_SIZE) { "EVLT header exceeds max size" }
        val buf = ByteBuffer.allocate(EvltConstants.CONTAINER_MAGIC.size + 4 + jsonBytes.size)
            .order(ByteOrder.BIG_ENDIAN)
        buf.put(EvltConstants.CONTAINER_MAGIC)
        buf.putInt(jsonBytes.size)
        buf.put(jsonBytes)
        return buf.array()
    }

    companion object {
        fun fromJson(o: JSONObject): EvltHeader {
            val slotsArr = o.getJSONArray("key_slots")
            val slots = mutableListOf<KeySlot>()
            for (i in 0 until slotsArr.length()) {
                slots.add(KeySlot.fromJson(slotsArr.getJSONObject(i)))
            }
            return EvltHeader(
                version = o.getInt("version"),
                archiveId = o.getString("archive_id"),
                vaultId = o.getString("vault_id"),
                cipher = o.getString("cipher"),
                chunkSize = o.getInt("chunk_size"),
                streamSaltB64 = o.getString("stream_salt_b64"),
                createdAt = o.optString("created_at", ""),
                wrappedDekB64 = o.getString("wrapped_dek_b64"),
                wrappedDekIvB64 = o.getString("wrapped_dek_iv_b64"),
                encryptedMetadataB64 = o.getString("encrypted_metadata_b64"),
                metadataIvB64 = o.getString("metadata_iv_b64"),
                keySlots = slots,
            )
        }

        fun readHeaderFrame(input: InputStream): Pair<EvltHeader, Long> {
            val dis = DataInputStream(input)
            val magic = ByteArray(EvltConstants.CONTAINER_MAGIC.size)
            try {
                dis.readFully(magic)
            } catch (e: EOFException) {
                throw IllegalArgumentException("Not a valid EVLT v1 encrypted container", e)
            }
            if (!magic.contentEquals(EvltConstants.CONTAINER_MAGIC)) {
                throw IllegalArgumentException("Invalid file signature — not an EVLT v1 archive")
            }
            val headerLen = dis.readInt()
            if (headerLen <= 0 || headerLen > EvltConstants.MAX_HEADER_SIZE) {
                throw IllegalArgumentException("Invalid EVLT header length: $headerLen")
            }
            val jsonBytes = ByteArray(headerLen)
            dis.readFully(jsonBytes)
            val header = fromJson(JSONObject(String(jsonBytes, StandardCharsets.UTF_8)))
            header.validate()
            return header to (magic.size + 4L + headerLen)
        }
    }
}

fun computeImmutableStreamId(
    archiveId: String,
    vaultId: String,
    cipher: String,
    chunkSize: Int,
    streamSaltB64: String,
): ByteArray {
    val canonical = "evlt-v1|$archiveId|$vaultId|$cipher|$chunkSize|$streamSaltB64"
    return MessageDigest.getInstance("SHA-256")
        .digest(canonical.toByteArray(StandardCharsets.UTF_8))
}

fun b64Encode(data: ByteArray): String = Base64.getEncoder().encodeToString(data)

fun b64Decode(b64: String): ByteArray = Base64.getDecoder().decode(b64.trim())

fun b64UrlEncode(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

fun b64UrlDecode(b64url: String): ByteArray {
    val clean = b64url.trim().replace('+', '-').replace('/', '_').trimEnd('=')
    return Base64.getUrlDecoder().decode(clean)
}

fun bytesToHex(bytes: ByteArray): String {
    val sb = StringBuilder(bytes.size * 2)
    for (b in bytes) {
        sb.append(String.format("%02x", b.toInt() and 0xFF))
    }
    return sb.toString()
}

fun shortFingerprint(fp: String, len: Int = 16): String {
    if (fp.isBlank()) return "—"
    val clean = fp.uppercase().take(len)
    return clean.chunked(4).joinToString(":")
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KiB", "MiB", "GiB", "TiB")
    var v = bytes.toDouble()
    var idx = 0
    while (v >= 1024.0 && idx < units.lastIndex) {
        v /= 1024.0
        idx++
    }
    return when {
        v >= 100.0 -> String.format("%.0f %s", v, units[idx])
        v >= 10.0 -> String.format("%.1f %s", v, units[idx])
        else -> String.format("%.2f %s", v, units[idx])
    }
}
