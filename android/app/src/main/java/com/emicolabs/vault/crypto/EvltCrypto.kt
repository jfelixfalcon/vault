package com.emicolabs.vault.crypto

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class RemoteUnlockCipherPayload(
    val phonePubSpkiB64: String,
    val encryptedVmkB64: String,
    val ivB64: String,
)

object EvltCrypto {
    private val rng = SecureRandom()

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { rng.nextBytes(it) }

    fun zeroize(buf: ByteArray?) {
        buf?.fill(0)
    }

    /** RFC 5869 HKDF-SHA256 */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(actualSalt, ikm)
        val infoBytes = info.toByteArray(StandardCharsets.UTF_8)
        val okm = ByteArrayOutputStream(length)
        var t = ByteArray(0)
        var counter = 1
        while (okm.size() < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(infoBytes)
            mac.update(counter.toByte())
            t = mac.doFinal()
            okm.write(t)
            counter++
        }
        prk.fill(0)
        t.fill(0)
        return okm.toByteArray().copyOf(length)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(EvltConstants.GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(EvltConstants.GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        return try {
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw SecurityException("Cryptographic authentication failed (wrong key or tampered ciphertext)", e)
        }
    }

    fun deriveYubiKeyPrfKek(prfOutput: ByteArray, kdfSalt: ByteArray): ByteArray =
        hkdfSha256(prfOutput, kdfSalt, "evlt-v1-yubikey-prf-kek", 32)

    fun deriveAndroidDeviceKek(deviceKeySecret: ByteArray, kdfSalt: ByteArray): ByteArray =
        hkdfSha256(deviceKeySecret, kdfSalt, "evlt-v1-android-device-kek", 32)

    fun derivePassphraseKek(passphrase: String, kdfSalt: ByteArray, iterations: Int): ByteArray =
        RecoveryKey.pbkdf2HmacSha256(passphrase.toByteArray(StandardCharsets.UTF_8), kdfSalt, iterations, 32)

    /**
     * End-to-end encrypts a 32-byte VMK for a desktop browser's ephemeral ECDH P-256 public key
     * using HKDF-SHA256 ("evlt-v1-phone-unlock-v1") + AES-256-GCM.
     */
    fun encryptVmkForRemoteDesktop(
        vmk: ByteArray,
        desktopPubSpkiB64: String,
        challengeB64: String,
        requestId: String,
        slotId: String,
    ): RemoteUnlockCipherPayload {
        require(vmk.size == 32) { "VMK must be 32 bytes" }
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        val ephemeralPair = kpg.generateKeyPair()

        val kf = KeyFactory.getInstance("EC")
        val desktopPub = kf.generatePublic(X509EncodedKeySpec(b64Decode(desktopPubSpkiB64)))

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ephemeralPair.private)
        ka.doPhase(desktopPub, true)
        val shared = ka.generateSecret()
        val transportKey = try {
            hkdfSha256(shared, challengeB64.toByteArray(StandardCharsets.UTF_8), "evlt-v1-phone-unlock-v1", 32)
        } finally {
            shared.fill(0)
        }

        return try {
            val iv = randomBytes(EvltConstants.GCM_NONCE_SIZE)
            val aad = "evlt-v1-phone-unlock:$requestId:$slotId".toByteArray(StandardCharsets.UTF_8)
            val ct = aesGcmEncrypt(transportKey, iv, vmk, aad)
            RemoteUnlockCipherPayload(
                phonePubSpkiB64 = b64Encode(ephemeralPair.public.encoded),
                encryptedVmkB64 = b64Encode(ct),
                ivB64 = b64Encode(iv),
            )
        } finally {
            transportKey.fill(0)
        }
    }

    /** Mirror of Web Crypto's decryptRemoteUnlockedVMK (used for unit verification). */
    fun decryptVmkFromRemotePhone(
        desktopPrivateKey: PrivateKey,
        phonePubSpkiB64: String,
        challengeB64: String,
        requestId: String,
        slotId: String,
        encryptedVmkB64: String,
        ivB64: String,
    ): ByteArray {
        val kf = KeyFactory.getInstance("EC")
        val phonePub = kf.generatePublic(X509EncodedKeySpec(b64Decode(phonePubSpkiB64)))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(desktopPrivateKey)
        ka.doPhase(phonePub, true)
        val shared = ka.generateSecret()
        val transportKey = try {
            hkdfSha256(shared, challengeB64.toByteArray(StandardCharsets.UTF_8), "evlt-v1-phone-unlock-v1", 32)
        } finally {
            shared.fill(0)
        }
        return try {
            val aad = "evlt-v1-phone-unlock:$requestId:$slotId".toByteArray(StandardCharsets.UTF_8)
            aesGcmDecrypt(transportKey, b64Decode(ivB64), b64Decode(encryptedVmkB64), aad)
        } finally {
            transportKey.fill(0)
        }
    }

    private fun slotAad(vaultId: String, slotId: String, slotType: String): ByteArray =
        "evlt-v1-slot:$vaultId:$slotId:$slotType".toByteArray(StandardCharsets.UTF_8)

    private fun dekAad(streamId: ByteArray): ByteArray =
        "evlt-v1-dek:".toByteArray(StandardCharsets.UTF_8) + streamId

    private fun metaAad(streamId: ByteArray): ByteArray =
        "evlt-v1-meta:".toByteArray(StandardCharsets.UTF_8) + streamId

    fun chunkNonce(prefix7: ByteArray, index: Int, isFinal: Boolean): ByteArray {
        val out = ByteArray(EvltConstants.GCM_NONCE_SIZE)
        System.arraycopy(prefix7, 0, out, 0, 7)
        ByteBuffer.wrap(out, 7, 4).order(ByteOrder.BIG_ENDIAN).putInt(index)
        out[11] = if (isFinal) 1 else 0
        return out
    }

    fun chunkAad(streamId32: ByteArray, index: Int, isFinal: Boolean): ByteArray {
        val out = ByteArray(37)
        System.arraycopy(streamId32, 0, out, 0, 32)
        ByteBuffer.wrap(out, 32, 4).order(ByteOrder.BIG_ENDIAN).putInt(index)
        out[36] = if (isFinal) 1 else 0
        return out
    }

    fun wrapVmkWithKek(
        vmk: ByteArray,
        kek: ByteArray,
        vaultId: String,
        slotId: String,
        slotType: String,
    ): Pair<String, String> {
        require(vmk.size == 32 && kek.size == 32) { "VMK and KEK must be 32 bytes" }
        val iv = randomBytes(EvltConstants.GCM_NONCE_SIZE)
        val ct = aesGcmEncrypt(kek, iv, vmk, slotAad(vaultId, slotId, slotType))
        return b64Encode(ct) to b64Encode(iv)
    }

    fun unwrapVmkWithKek(slot: KeySlot, kek: ByteArray, vaultId: String): ByteArray {
        require(kek.size == 32) { "KEK must be 32 bytes" }
        val ct = b64Decode(slot.wrappedVmkB64)
        val iv = b64Decode(slot.wrapIvB64)
        val vmk = aesGcmDecrypt(kek, iv, ct, slotAad(vaultId, slot.slotId, slot.slotType))
        if (vmk.size != 32) {
            vmk.fill(0)
            throw SecurityException("Invalid unwrapped VMK length")
        }
        return vmk
    }

    fun computeVmkCheck(vmk: ByteArray, vaultId: String): Pair<String, String> {
        val vaultBytes = vaultId.toByteArray(StandardCharsets.UTF_8)
        val checkKey = hkdfSha256(vmk, vaultBytes, "evlt-v1-vmk-check", 32)
        try {
            val iv = randomBytes(EvltConstants.GCM_NONCE_SIZE)
            val ct = aesGcmEncrypt(
                checkKey,
                iv,
                EvltConstants.VMK_CHECK_PLAINTEXT.toByteArray(StandardCharsets.UTF_8),
                vaultBytes,
            )
            return b64Encode(ct) to b64Encode(iv)
        } finally {
            checkKey.fill(0)
        }
    }

    fun verifyVmkCheck(vmk: ByteArray, vaultId: String, checkB64: String, checkIvB64: String): Boolean {
        val vaultBytes = vaultId.toByteArray(StandardCharsets.UTF_8)
        val checkKey = hkdfSha256(vmk, vaultBytes, "evlt-v1-vmk-check", 32)
        return try {
            val pt = aesGcmDecrypt(checkKey, b64Decode(checkIvB64), b64Decode(checkB64), vaultBytes)
            String(pt, StandardCharsets.UTF_8) == EvltConstants.VMK_CHECK_PLAINTEXT
        } catch (_: Exception) {
            false
        } finally {
            checkKey.fill(0)
        }
    }

    fun sealHeader(
        archiveId: String,
        vaultId: String,
        chunkSize: Int,
        streamSalt: ByteArray,
        createdAt: String,
        vmk: ByteArray,
        dek: ByteArray,
        metadata: ArchiveMetadata,
        keySlots: List<KeySlot>,
    ): EvltHeader {
        val saltB64 = b64Encode(streamSalt)
        val streamId = computeImmutableStreamId(archiveId, vaultId, EvltConstants.CIPHER_SUITE, chunkSize, saltB64)

        val dekIv = randomBytes(EvltConstants.GCM_NONCE_SIZE)
        val wrappedDek = aesGcmEncrypt(vmk, dekIv, dek, dekAad(streamId))

        val metaKey = hkdfSha256(dek, streamSalt, "evlt-v1-meta-key", 32)
        val metaIv = randomBytes(EvltConstants.GCM_NONCE_SIZE)
        val encMeta = try {
            aesGcmEncrypt(
                metaKey,
                metaIv,
                metadata.toJson().toString().toByteArray(StandardCharsets.UTF_8),
                metaAad(streamId),
            )
        } finally {
            metaKey.fill(0)
        }

        return EvltHeader(
            version = EvltConstants.FORMAT_VERSION,
            archiveId = archiveId,
            vaultId = vaultId,
            cipher = EvltConstants.CIPHER_SUITE,
            chunkSize = chunkSize,
            streamSaltB64 = saltB64,
            createdAt = createdAt,
            wrappedDekB64 = b64Encode(wrappedDek),
            wrappedDekIvB64 = b64Encode(dekIv),
            encryptedMetadataB64 = b64Encode(encMeta),
            metadataIvB64 = b64Encode(metaIv),
            keySlots = keySlots,
        )
    }

    fun unwrapDek(
        archiveId: String,
        vaultId: String,
        cipher: String,
        chunkSize: Int,
        streamSaltB64: String,
        wrappedDekB64: String,
        wrappedDekIvB64: String,
        vmk: ByteArray,
    ): ByteArray {
        val streamId = computeImmutableStreamId(archiveId, vaultId, cipher, chunkSize, streamSaltB64)
        val dek = aesGcmDecrypt(vmk, b64Decode(wrappedDekIvB64), b64Decode(wrappedDekB64), dekAad(streamId))
        if (dek.size != 32) {
            dek.fill(0)
            throw SecurityException("Invalid unwrapped DEK length")
        }
        return dek
    }

    fun unwrapDek(header: EvltHeader, vmk: ByteArray): ByteArray = unwrapDek(
        archiveId = header.archiveId,
        vaultId = header.vaultId,
        cipher = header.cipher,
        chunkSize = header.chunkSize,
        streamSaltB64 = header.streamSaltB64,
        wrappedDekB64 = header.wrappedDekB64,
        wrappedDekIvB64 = header.wrappedDekIvB64,
        vmk = vmk,
    )

    fun decryptMetadata(
        archiveId: String,
        vaultId: String,
        cipher: String,
        chunkSize: Int,
        streamSaltB64: String,
        encryptedMetadataB64: String,
        metadataIvB64: String,
        dek: ByteArray,
    ): ArchiveMetadata {
        val streamId = computeImmutableStreamId(archiveId, vaultId, cipher, chunkSize, streamSaltB64)
        val metaKey = hkdfSha256(dek, b64Decode(streamSaltB64), "evlt-v1-meta-key", 32)
        try {
            val pt = aesGcmDecrypt(
                metaKey,
                b64Decode(metadataIvB64),
                b64Decode(encryptedMetadataB64),
                metaAad(streamId),
            )
            return ArchiveMetadata.fromJson(JSONObject(String(pt, StandardCharsets.UTF_8)))
        } finally {
            metaKey.fill(0)
        }
    }

    fun decryptMetadata(header: EvltHeader, dek: ByteArray): ArchiveMetadata = decryptMetadata(
        archiveId = header.archiveId,
        vaultId = header.vaultId,
        cipher = header.cipher,
        chunkSize = header.chunkSize,
        streamSaltB64 = header.streamSaltB64,
        encryptedMetadataB64 = header.encryptedMetadataB64,
        metadataIvB64 = header.metadataIvB64,
        dek = dek,
    )
}

/**
 * Streaming STREAM AES-256-GCM chunk encryptor with 1-byte lookahead guaranteeing
 * the final chunk always carries isFinal=1. Emits each sealed ciphertext chunk to [onChunk].
 */
class EvltStreamEncryptor(
    header: EvltHeader,
    dek: ByteArray,
    private val onChunk: (chunkIndex: Int, ciphertext: ByteArray) -> Unit,
) : OutputStream() {
    private val chunkSize = header.chunkSize
    private val streamId = header.immutableStreamId()
    private val chunkKey: ByteArray
    private val noncePrefix: ByteArray
    private val buf = ByteArray(chunkSize + 1)
    private var bufLen = 0
    private var closed = false
    var chunkCount: Int = 0
        private set

    init {
        header.validate()
        val salt = b64Decode(header.streamSaltB64)
        chunkKey = EvltCrypto.hkdfSha256(dek, salt, "evlt-v1-chunk-key", 32)
        noncePrefix = EvltCrypto.hkdfSha256(dek, salt, "evlt-v1-nonce-prefix", 7)
    }

    override fun write(b: Int) {
        write(byteArrayOf(b.toByte()), 0, 1)
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        check(!closed) { "EvltStreamEncryptor already closed" }
        var offset = off
        var remaining = len
        while (remaining > 0) {
            val space = (chunkSize + 1) - bufLen
            val take = minOf(remaining, space)
            System.arraycopy(b, offset, buf, bufLen, take)
            bufLen += take
            offset += take
            remaining -= take

            if (bufLen > chunkSize) {
                flushChunk(buf.copyOfRange(0, chunkSize), isFinal = false)
                val leftover = bufLen - chunkSize
                System.arraycopy(buf, chunkSize, buf, 0, leftover)
                bufLen = leftover
            }
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        try {
            flushChunk(buf.copyOfRange(0, bufLen), isFinal = true)
        } finally {
            buf.fill(0)
            chunkKey.fill(0)
            noncePrefix.fill(0)
        }
    }

    private fun flushChunk(plain: ByteArray, isFinal: Boolean) {
        val nonce = EvltCrypto.chunkNonce(noncePrefix, chunkCount, isFinal)
        val aad = EvltCrypto.chunkAad(streamId, chunkCount, isFinal)
        val ct = EvltCrypto.aesGcmEncrypt(chunkKey, nonce, plain, aad)
        onChunk(chunkCount, ct)
        chunkCount++
    }
}

/**
 * Streaming STREAM AES-256-GCM chunk decryptor positioned right after the HeaderFrame.
 * Rejects tampered GCM tags, reordered chunks, silent truncation, and trailing garbage bytes.
 */
class EvltStreamDecryptor(
    private val src: InputStream,
    header: EvltHeader,
    dek: ByteArray,
) : InputStream(), Closeable {
    private val dis = DataInputStream(src)
    private val chunkSize = header.chunkSize
    private val streamId = header.immutableStreamId()
    private val chunkKey: ByteArray
    private val noncePrefix: ByteArray
    private var pending: ByteArray = ByteArray(0)
    private var pendingOff = 0
    private var done = false
    var chunksProcessed: Int = 0
        private set

    init {
        header.validate()
        val salt = b64Decode(header.streamSaltB64)
        chunkKey = EvltCrypto.hkdfSha256(dek, salt, "evlt-v1-chunk-key", 32)
        noncePrefix = EvltCrypto.hkdfSha256(dek, salt, "evlt-v1-nonce-prefix", 7)
    }

    override fun read(): Int {
        val single = ByteArray(1)
        val n = read(single, 0, 1)
        return if (n < 0) -1 else (single[0].toInt() and 0xFF)
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pendingOff >= pending.size) {
            if (done) return -1
            readNextChunk()
        }
        val avail = pending.size - pendingOff
        val take = minOf(avail, len)
        System.arraycopy(pending, pendingOff, b, off, take)
        pendingOff += take
        return take
    }

    override fun close() {
        chunkKey.fill(0)
        noncePrefix.fill(0)
        pending.fill(0)
    }

    private fun readNextChunk() {
        val ctLen = try {
            dis.readInt()
        } catch (e: EOFException) {
            throw SecurityException("Encrypted archive is truncated (missing final authenticated chunk)", e)
        }
        val maxCt = chunkSize + EvltConstants.GCM_TAG_SIZE
        if (ctLen < EvltConstants.GCM_TAG_SIZE || ctLen > maxCt) {
            throw SecurityException("Invalid encrypted chunk ciphertext length: $ctLen")
        }
        val ct = ByteArray(ctLen)
        try {
            dis.readFully(ct)
        } catch (e: EOFException) {
            throw SecurityException("Encrypted archive chunk is truncated", e)
        }

        val isFinal: Boolean
        val pt: ByteArray
        if (ctLen < maxCt) {
            pt = EvltCrypto.aesGcmDecrypt(
                chunkKey,
                EvltCrypto.chunkNonce(noncePrefix, chunksProcessed, true),
                ct,
                EvltCrypto.chunkAad(streamId, chunksProcessed, true),
            )
            isFinal = true
        } else {
            val nonFinalAttempt = try {
                EvltCrypto.aesGcmDecrypt(
                    chunkKey,
                    EvltCrypto.chunkNonce(noncePrefix, chunksProcessed, false),
                    ct,
                    EvltCrypto.chunkAad(streamId, chunksProcessed, false),
                )
            } catch (_: SecurityException) {
                null
            }
            if (nonFinalAttempt != null) {
                pt = nonFinalAttempt
                isFinal = false
            } else {
                pt = EvltCrypto.aesGcmDecrypt(
                    chunkKey,
                    EvltCrypto.chunkNonce(noncePrefix, chunksProcessed, true),
                    ct,
                    EvltCrypto.chunkAad(streamId, chunksProcessed, true),
                )
                isFinal = true
            }
        }

        chunksProcessed++
        pending = pt
        pendingOff = 0
        if (isFinal) {
            if (src.read() != -1) {
                throw SecurityException("Trailing unauthenticated bytes after final chunk")
            }
            done = true
        }
    }
}
