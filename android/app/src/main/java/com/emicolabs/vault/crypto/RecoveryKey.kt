package com.emicolabs.vault.crypto

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class GeneratedRecoveryKey(
    val raw: ByteArray,
    val formatted: String,
    val fingerprint: String,
)

/**
 * Exact byte-for-byte Kotlin implementation of EVK1 Recovery Keys matching Go (internal/evlt/recovery.go)
 * and Web TypeScript (web/src/crypto/recovery.ts).
 */
object RecoveryKey {
    private const val ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val PREFIX = "EVK1"
    private const val RAW_LEN = 32
    private const val CHECK_LEN = 3
    private const val CHAR_LEN = 56
    private val rng = SecureRandom()

    fun generate(): GeneratedRecoveryKey {
        val raw = ByteArray(RAW_LEN).also { rng.nextBytes(it) }
        return GeneratedRecoveryKey(
            raw = raw,
            formatted = format(raw),
            fingerprint = fingerprint(raw),
        )
    }

    fun format(raw32: ByteArray): String {
        require(raw32.size == RAW_LEN) { "Recovery key must be 32 bytes" }
        val payload = ByteArray(RAW_LEN + CHECK_LEN)
        System.arraycopy(raw32, 0, payload, 0, RAW_LEN)
        val sum = checksum(raw32)
        System.arraycopy(sum, 0, payload, RAW_LEN, CHECK_LEN)

        val chars = encodeBase32(payload)
        val groups = mutableListOf(PREFIX)
        var i = 0
        while (i < chars.length) {
            groups.add(chars.substring(i, minOf(i + 4, chars.length)))
            i += 4
        }
        return groups.joinToString("-")
    }

    fun parse(input: String): ByteArray {
        var clean = input.trim().uppercase().replace(Regex("[\\s-]+"), "")
        if (clean.startsWith(PREFIX)) {
            clean = clean.removePrefix(PREFIX)
        }
        if (clean.length != CHAR_LEN) {
            throw IllegalArgumentException(
                "Invalid recovery key length: expected $CHAR_LEN characters after $PREFIX-, got ${clean.length}"
            )
        }
        val payload = decodeBase32(clean)
        val raw = payload.copyOfRange(0, RAW_LEN)
        val givenCheck = payload.copyOfRange(RAW_LEN, RAW_LEN + CHECK_LEN)
        val expectedCheck = checksum(raw).copyOfRange(0, CHECK_LEN)
        if (!MessageDigest.isEqual(givenCheck, expectedCheck)) {
            raw.fill(0)
            throw IllegalArgumentException("Recovery key checksum mismatch — check each 4-character block for a typo")
        }
        return raw
    }

    fun fingerprint(raw32: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("evlt-rk1-fp:".toByteArray(StandardCharsets.UTF_8))
        md.update(raw32)
        return bytesToHex(md.digest().copyOfRange(0, 8)).uppercase()
    }

    /**
     * Pure RFC 2898 PBKDF2-HMAC-SHA256 accepting arbitrary raw binary password bytes
     * (Java's PBEKeySpec takes char[] which mangles arbitrary binary bytes >= 0x80 via UTF-8,
     * so implementing PBKDF2 directly over javax.crypto.Mac HmacSHA256 guarantees 100% byte-for-byte
     * parity with Go's pbkdf2.Key([]byte, ...) and Web Crypto's PBKDF2 raw Uint8Array!).
     */
    fun pbkdf2HmacSha256(passwordBytes: ByteArray, salt: ByteArray, iterations: Int, keyLen: Int = 32): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(passwordBytes, "HmacSHA256"))
        val hashLen = 32
        val blocks = (keyLen + hashLen - 1) / hashLen
        val out = ByteArray(blocks * hashLen)
        val intBlock = ByteArray(4)
        val u = ByteArray(hashLen)
        val t = ByteArray(hashLen)

        for (block in 1..blocks) {
            intBlock[0] = (block ushr 24).toByte()
            intBlock[1] = (block ushr 16).toByte()
            intBlock[2] = (block ushr 8).toByte()
            intBlock[3] = block.toByte()

            mac.reset()
            mac.update(salt)
            mac.update(intBlock)
            mac.doFinal(u, 0)
            System.arraycopy(u, 0, t, 0, hashLen)

            for (iter in 2..iterations) {
                mac.reset()
                mac.update(u)
                mac.doFinal(u, 0)
                for (j in 0 until hashLen) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }
            System.arraycopy(t, 0, out, (block - 1) * hashLen, hashLen)
        }
        u.fill(0)
        t.fill(0)
        return out.copyOf(keyLen)
    }

    fun createSlot(
        vmk: ByteArray,
        rawRecoveryKey: ByteArray,
        vaultId: String,
        label: String = "Printed Fallback Recovery Kit",
        iterations: Int = EvltConstants.DEFAULT_PBKDF2_ITERATIONS,
    ): KeySlot {
        val slotId = UUID.randomUUID().toString()
        val kdfSalt = ByteArray(32).also { rng.nextBytes(it) }
        val kek = pbkdf2HmacSha256(rawRecoveryKey, kdfSalt, iterations, 32)
        try {
            val (wrappedB64, ivB64) = EvltCrypto.wrapVmkWithKek(
                vmk = vmk,
                kek = kek,
                vaultId = vaultId,
                slotId = slotId,
                slotType = EvltConstants.SLOT_TYPE_RECOVERY_KEY,
            )
            return KeySlot(
                slotId = slotId,
                slotType = EvltConstants.SLOT_TYPE_RECOVERY_KEY,
                label = label,
                keyFingerprint = fingerprint(rawRecoveryKey),
                kdf = EvltConstants.KDF_PBKDF2_SHA256,
                kdfIterations = iterations,
                kdfSaltB64 = b64Encode(kdfSalt),
                wrappedVmkB64 = wrappedB64,
                wrapIvB64 = ivB64,
            )
        } finally {
            kek.fill(0)
        }
    }

    fun unwrapVmk(slots: List<KeySlot>, vaultId: String, recoveryKeyInput: String): Pair<ByteArray, KeySlot> {
        val raw = parse(recoveryKeyInput)
        try {
            val candidates = slots.filter { it.slotType == EvltConstants.SLOT_TYPE_RECOVERY_KEY }
            if (candidates.isEmpty()) {
                throw IllegalStateException("No fallback recovery key slot exists in this vault/archive")
            }
            for (slot in candidates) {
                val salt = b64Decode(slot.kdfSaltB64)
                val iters = if (slot.kdfIterations > 0) slot.kdfIterations else EvltConstants.DEFAULT_PBKDF2_ITERATIONS
                val kek = pbkdf2HmacSha256(raw, salt, iters, 32)
                try {
                    val vmk = EvltCrypto.unwrapVmkWithKek(slot, kek, vaultId)
                    return vmk to slot
                } catch (_: Exception) {
                    // Try next recovery slot if rotated
                } finally {
                    kek.fill(0)
                }
            }
            throw SecurityException("Recovery key checksum is valid, but it does not match this vault or archive")
        } finally {
            raw.fill(0)
        }
    }

    private fun checksum(raw32: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("evlt-rk1-checksum:".toByteArray(StandardCharsets.UTF_8))
        md.update(raw32)
        return md.digest()
    }

    private fun encodeBase32(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var acc = 0
        var bits = 0
        for (b in data) {
            acc = (acc shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(ALPHABET[(acc ushr bits) and 0x1F])
            }
        }
        if (bits > 0) {
            sb.append(ALPHABET[(acc shl (5 - bits)) and 0x1F])
        }
        return sb.toString()
    }

    private fun decodeBase32(s: String): ByteArray {
        val out = ByteArray((s.length * 5) / 8)
        var outIdx = 0
        var acc = 0
        var bits = 0
        for (i in s.indices) {
            val ch = s[i]
            val idx = ALPHABET.indexOf(ch)
            if (idx < 0) {
                throw IllegalArgumentException(
                    "Unexpected character '$ch' at position ${i + 1} (0/O and 1/I/L are never used)"
                )
            }
            acc = (acc shl 5) or idx
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out[outIdx++] = ((acc ushr bits) and 0xFF).toByte()
            }
        }
        return out
    }
}
