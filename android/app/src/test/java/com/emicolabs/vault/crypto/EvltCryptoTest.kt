package com.emicolabs.vault.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.time.Instant

class EvltCryptoTest {

    @Test
    fun recoveryKeyRoundTripAndChecksum() {
        val gen = RecoveryKey.generate()
        assertTrue(gen.formatted.startsWith("EVK1-"))
        assertEquals(16, gen.fingerprint.length)

        val parsed = RecoveryKey.parse("  ${gen.formatted.lowercase()}\n ")
        assertArrayEquals(gen.raw, parsed)

        // Flip last character -> must fail 24-bit checksum
        val chars = gen.formatted.toCharArray()
        chars[chars.lastIndex] = if (chars[chars.lastIndex] == '2') '3' else '2'
        try {
            RecoveryKey.parse(String(chars))
            fail("Expected checksum failure")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun streamEncryptDecryptAndTamperResistance() {
        val vaultId = "vault-android-test-1"
        val archiveId = "arch-android-test-1"
        val vmk = EvltCrypto.randomBytes(32)
        val dek = EvltCrypto.randomBytes(32)
        val streamSalt = EvltCrypto.randomBytes(32)

        val rk = RecoveryKey.generate()
        val rkSlot = RecoveryKey.createSlot(
            vmk = vmk,
            rawRecoveryKey = rk.raw,
            vaultId = vaultId,
            label = "Android Paper Key",
            iterations = EvltConstants.MIN_PBKDF2_ITERATIONS,
        )

        val (checkCt, checkIv) = EvltCrypto.computeVmkCheck(vmk, vaultId)
        assertTrue(EvltCrypto.verifyVmkCheck(vmk, vaultId, checkCt, checkIv))

        val payload = EvltCrypto.randomBytes(175_000) // ~3 chunks at 64 KiB
        val header = EvltCrypto.sealHeader(
            archiveId = archiveId,
            vaultId = vaultId,
            chunkSize = EvltConstants.MIN_CHUNK_SIZE,
            streamSalt = streamSalt,
            createdAt = Instant.now().toString(),
            vmk = vmk,
            dek = dek,
            metadata = ArchiveMetadata(
                label = "Pixel USB Drive",
                notes = "Cold storage",
                sourceType = "drive",
                fileCount = 2,
                totalBytes = payload.size.toLong(),
                createdAt = Instant.now().toString(),
            ),
            keySlots = listOf(rkSlot),
        )

        val containerOut = ByteArrayOutputStream()
        val headerFrame = header.encodeHeaderFrame()
        containerOut.write(headerFrame)

        val dos = DataOutputStream(containerOut)
        val enc = EvltStreamEncryptor(header, dek) { _, ct ->
            dos.writeInt(ct.size)
            dos.write(ct)
        }
        val files = listOf(
            PackInputFile("docs/hello.txt", 13, 1700000000000L, "text/plain") {
                ByteArrayInputStream("Hello Android".toByteArray())
            },
            PackInputFile("bin/drive.img", payload.size.toLong(), 1700000000000L, "application/octet-stream") {
                ByteArrayInputStream(payload)
            },
        )
        val packRes = EvpkPack.writeEvpk(enc, "Pixel USB Drive", "drive", files)
        enc.close()
        assertEquals(3, enc.chunkCount)

        val containerBytes = containerOut.toByteArray()

        // 1. Happy-path decrypt using ONLY the printable recovery key
        val bis = ByteArrayInputStream(containerBytes)
        val (parsedHdr, _) = EvltHeader.readHeaderFrame(bis)
        val (unwrappedVmk, _) = RecoveryKey.unwrapVmk(parsedHdr.keySlots, parsedHdr.vaultId, rk.formatted)
        val unwrappedDek = EvltCrypto.unwrapDek(parsedHdr, unwrappedVmk)
        val meta = EvltCrypto.decryptMetadata(parsedHdr, unwrappedDek)
        assertEquals("Pixel USB Drive", meta.label)

        val restored = mutableMapOf<String, ByteArrayOutputStream>()
        EvltStreamDecryptor(bis, parsedHdr, unwrappedDek).use { dec ->
            val (unpackRes, unpackedFiles) = EvpkPack.unpackEvpk(dec, openOutputForFile = { path, _, _ ->
                ByteArrayOutputStream().also { restored[path] = it }
            })
            assertEquals(packRes.manifestSha256, unpackRes.manifestSha256)
            assertEquals(2, unpackedFiles.size)
            assertEquals(3, dec.chunksProcessed)
        }
        assertEquals("Hello Android", String(restored["docs/hello.txt"]!!.toByteArray()))
        assertArrayEquals(payload, restored["bin/drive.img"]!!.toByteArray())

        // 2. Tamper test: flip 1 bit in final chunk -> MUST throw SecurityException
        val tampered = containerBytes.copyOf()
        tampered[tampered.lastIndex - 20] = (tampered[tampered.lastIndex - 20].toInt() xor 0x01).toByte()
        try {
            val tis = ByteArrayInputStream(tampered)
            val (th, _) = EvltHeader.readHeaderFrame(tis)
            EvltStreamDecryptor(tis, th, unwrappedDek).use { it.readBytes() }
            fail("Expected auth failure on tampered ciphertext")
        } catch (_: SecurityException) {
            // expected
        }

        // 3. Truncation test: drop final chunks -> MUST fail due to isFinal authentication
        val c0Len = ByteBuffer.wrap(containerBytes, headerFrame.size, 4).order(ByteOrder.BIG_ENDIAN).int
        val truncated = containerBytes.copyOf(headerFrame.size + 4 + c0Len)
        try {
            val tis2 = ByteArrayInputStream(truncated)
            val (th2, _) = EvltHeader.readHeaderFrame(tis2)
            EvltStreamDecryptor(tis2, th2, unwrappedDek).use { it.readBytes() }
            fail("Expected truncation failure")
        } catch (_: SecurityException) {
            // expected
        }

        // 4. Path traversal guardrails
        for (bad in listOf("../etc/passwd", "/etc/shadow", "a/../../b", "C:\\Windows\\cmd.exe", "a\u0000b")) {
            try {
                EvpkPack.sanitizeRelPath(bad)
                fail("Expected rejection for $bad")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun crossPlatformGoCliInterop() {
        val dirPath = System.getenv("VAULT_INTEROP_DIR") ?: return
        val rkFormatted = System.getenv("VAULT_INTEROP_RK") ?: return
        val dir = java.io.File(dirPath)

        // Direction 1: Decrypt .evlt produced by Go vault-cli inside Android Kotlin engine
        val fromGo = java.io.File(dir, "from-go.evlt")
        fromGo.inputStream().use { input ->
            val (hdr, _) = EvltHeader.readHeaderFrame(input)
            val (vmk, _) = RecoveryKey.unwrapVmk(hdr.keySlots, hdr.vaultId, rkFormatted)
            val dek = EvltCrypto.unwrapDek(hdr, vmk)
            val meta = EvltCrypto.decryptMetadata(hdr, dek)
            assertEquals("Go To Android Drive", meta.label)
            val extracted = mutableMapOf<String, ByteArrayOutputStream>()
            EvltStreamDecryptor(input, hdr, dek).use { dec ->
                val (_, files) = EvpkPack.unpackEvpk(dec, openOutputForFile = { p, _, _ ->
                    ByteArrayOutputStream().also { extracted[p] = it }
                })
                assertEquals(1, files.size)
            }
            assertEquals("Encrypted by Go CLI for Android!", String(extracted["note.txt"]!!.toByteArray()))
        }

        // Direction 2: Encrypt .evlt from Android Kotlin engine for Go vault-cli to verify & decrypt
        val vaultId = "22222222-3333-4444-8555-666666666666"
        val vmk = EvltCrypto.randomBytes(32)
        val dek = EvltCrypto.randomBytes(32)
        val salt = EvltCrypto.randomBytes(32)
        val rkRaw = RecoveryKey.parse(rkFormatted)
        val rkSlot = RecoveryKey.createSlot(vmk, rkRaw, vaultId, "Android Interop Key", EvltConstants.MIN_PBKDF2_ITERATIONS)
        val payload = "Encrypted on Android phone for Go CLI!".toByteArray()
        val hdr = EvltCrypto.sealHeader(
            archiveId = "33333333-4444-4555-8666-777777777777",
            vaultId = vaultId,
            chunkSize = EvltConstants.MIN_CHUNK_SIZE,
            streamSalt = salt,
            createdAt = Instant.now().toString(),
            vmk = vmk,
            dek = dek,
            metadata = ArchiveMetadata("Android To Go Drive", null, "drive", 1, payload.size.toLong(), Instant.now().toString()),
            keySlots = listOf(rkSlot),
        )
        val outFile = java.io.File(dir, "from-android.evlt")
        outFile.outputStream().use { fos ->
            fos.write(hdr.encodeHeaderFrame())
            val dos = DataOutputStream(fos)
            val enc = EvltStreamEncryptor(hdr, dek) { _, ct ->
                dos.writeInt(ct.size)
                dos.write(ct)
            }
            EvpkPack.writeEvpk(
                enc,
                "Android To Go Drive",
                "drive",
                listOf(PackInputFile("mobile/secret.txt", payload.size.toLong(), 1700000000000L, "text/plain") { ByteArrayInputStream(payload) }),
            )
            enc.close()
        }
    }

    @Test
    fun androidDeviceKeySlotAndRemoteEcdhRoundTrip() {
        val vaultId = "44444444-5555-4666-8777-888888888888"
        val slotId = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        val vmk = EvltCrypto.randomBytes(32)
        val dks = EvltCrypto.randomBytes(32)
        val kdfSalt = EvltCrypto.randomBytes(32)

        // 1. Verify android_device_key KEK derivation & slot wrap/unwrap
        val kek = EvltCrypto.deriveAndroidDeviceKek(dks, kdfSalt)
        val (wrappedVmkB64, wrapIvB64) = EvltCrypto.wrapVmkWithKek(
            vmk, kek, vaultId, slotId, EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY
        )
        val slot = KeySlot(
            slotId = slotId,
            slotType = EvltConstants.SLOT_TYPE_ANDROID_DEVICE_KEY,
            label = "Pixel 9 Pro",
            keyFingerprint = "ABCDEF0123456789",
            credentialIdB64 = slotId,
            kdf = EvltConstants.KDF_HKDF_SHA256,
            kdfSaltB64 = b64Encode(kdfSalt),
            wrappedVmkB64 = wrappedVmkB64,
            wrapIvB64 = wrapIvB64,
        )
        slot.validate()
        val unwrapped = EvltCrypto.unwrapVmkWithKek(slot, kek, vaultId)
        assertArrayEquals(vmk, unwrapped)

        // 2. Verify ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM remote desktop handoff
        val kpg = java.security.KeyPairGenerator.getInstance("EC")
        kpg.initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        val desktopPair = kpg.generateKeyPair()
        val desktopPubSpki = b64Encode(desktopPair.public.encoded)
        val challengeB64 = b64Encode(EvltCrypto.randomBytes(32))
        val requestId = "req-test-12345"

        val sealed = EvltCrypto.encryptVmkForRemoteDesktop(
            vmk = vmk,
            desktopPubSpkiB64 = desktopPubSpki,
            challengeB64 = challengeB64,
            requestId = requestId,
            slotId = slotId,
        )
        val recovered = EvltCrypto.decryptVmkFromRemotePhone(
            desktopPrivateKey = desktopPair.private,
            phonePubSpkiB64 = sealed.phonePubSpkiB64,
            challengeB64 = challengeB64,
            requestId = requestId,
            slotId = slotId,
            encryptedVmkB64 = sealed.encryptedVmkB64,
            ivB64 = sealed.ivB64,
        )
        assertArrayEquals(vmk, recovered)

        // 3. Wrong requestId AAD MUST fail authentication
        try {
            EvltCrypto.decryptVmkFromRemotePhone(
                desktopPrivateKey = desktopPair.private,
                phonePubSpkiB64 = sealed.phonePubSpkiB64,
                challengeB64 = challengeB64,
                requestId = "wrong-request-id",
                slotId = slotId,
                encryptedVmkB64 = sealed.encryptedVmkB64,
                ivB64 = sealed.ivB64,
            )
            fail("Expected AES-GCM AAD authentication failure")
        } catch (_: SecurityException) {
            // expected
        }
    }
}
