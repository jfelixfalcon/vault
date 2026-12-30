package com.emicolabs.vault.crypto

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant

data class PackInputFile(
    val relPath: String,
    val size: Long,
    val mtimeMs: Long,
    val mime: String = "application/octet-stream",
    val openStream: () -> InputStream,
)

data class UnpackedFile(
    val path: String,
    val size: Long,
    val mtimeMs: Long,
    val mime: String,
    val sha256: String,
)

data class PackResult(
    val fileCount: Int,
    val totalBytes: Long,
    val manifestSha256: String,
)

object EvpkPack {
    private const val TAG_FILE: Int = 0x01
    private const val TAG_END: Int = 0xFF
    private const val MAX_JSON_SIZE = 4 shl 20

    fun sanitizeRelPath(raw: String): String {
        require(!raw.contains('\u0000')) { "Path contains null byte" }
        val norm = raw.replace('\\', '/')
        require(norm.isNotEmpty()) { "Empty path" }
        require(!norm.startsWith("/")) { "Absolute path rejected: $raw" }
        require(!(norm.length >= 2 && norm[1] == ':')) { "Absolute drive path rejected: $raw" }
        val parts = norm.split('/').filter { it.isNotEmpty() && it != "." }
        require(parts.isNotEmpty()) { "Invalid empty path: $raw" }
        for (seg in parts) {
            require(seg != "..") { "Path traversal rejected: $raw" }
        }
        return parts.joinToString("/")
    }

    fun writeEvpk(
        dst: OutputStream,
        label: String,
        sourceType: String,
        files: List<PackInputFile>,
        onFileProgress: ((currentFile: String, bytesRead: Long, filesDone: Int) -> Unit)? = null,
    ): PackResult {
        val dos = DataOutputStream(dst)
        val totalExpected = files.sumOf { it.size }
        val hdrJson = JSONObject().apply {
            put("label", label)
            put("source_type", sourceType)
            put("created_at", Instant.now().toString())
            put("file_count", files.size)
            put("total_bytes", totalExpected)
        }.toString().toByteArray(StandardCharsets.UTF_8)

        dos.write(EvltConstants.PACK_MAGIC)
        dos.writeInt(hdrJson.size)
        dos.write(hdrJson)

        val manifestHash = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(256 shl 10)
        var actualBytes = 0L
        var filesDone = 0

        for (f in files) {
            val cleanPath = sanitizeRelPath(f.relPath)
            val entryJson = JSONObject().apply {
                put("path", cleanPath)
                put("size", f.size)
                put("mtime_ms", f.mtimeMs)
                put("mime", f.mime.ifBlank { "application/octet-stream" })
            }.toString().toByteArray(StandardCharsets.UTF_8)

            dos.writeByte(TAG_FILE)
            dos.writeInt(entryJson.size)
            dos.write(entryJson)

            val fileHash = MessageDigest.getInstance("SHA-256")
            var remaining = f.size
            f.openStream().use { input ->
                while (remaining > 0L) {
                    val toRead = minOf(buf.size.toLong(), remaining).toInt()
                    val n = input.read(buf, 0, toRead)
                    if (n <= 0) {
                        throw IllegalStateException("File $cleanPath changed size during encryption")
                    }
                    dos.write(buf, 0, n)
                    fileHash.update(buf, 0, n)
                    remaining -= n
                    actualBytes += n
                    onFileProgress?.invoke(cleanPath, actualBytes, filesDone)
                }
            }
            val digest = fileHash.digest()
            dos.write(digest)
            val line = "$cleanPath\u0000${f.size}\u0000${bytesToHex(digest)}\n"
            manifestHash.update(line.toByteArray(StandardCharsets.UTF_8))
            filesDone++
            onFileProgress?.invoke(cleanPath, actualBytes, filesDone)
        }

        val manifestHex = bytesToHex(manifestHash.digest())
        val trailerJson = JSONObject().apply {
            put("file_count", files.size)
            put("total_bytes", actualBytes)
            put("manifest_sha256", manifestHex)
        }.toString().toByteArray(StandardCharsets.UTF_8)

        dos.writeByte(TAG_END)
        dos.writeInt(trailerJson.size)
        dos.write(trailerJson)
        dos.flush()

        return PackResult(files.size, actualBytes, manifestHex)
    }

    /**
     * Streams an EVPK v1 archive from [src], authenticating every per-file SHA-256 and
     * the manifest SHA-256. Passes each file's OutputStream factory (if non-null) so callers
     * can stream decrypted files directly to disk / Android SAF URIs without buffering RAM.
     */
    fun unpackEvpk(
        src: InputStream,
        openOutputForFile: ((path: String, mime: String, size: Long) -> OutputStream?)? = null,
        onFileProgress: ((path: String, filesDone: Int) -> Unit)? = null,
    ): Pair<PackResult, List<UnpackedFile>> {
        val dis = DataInputStream(src)
        val magic = ByteArray(EvltConstants.PACK_MAGIC.size)
        dis.readFully(magic)
        if (!magic.contentEquals(EvltConstants.PACK_MAGIC)) {
            throw SecurityException("Corrupted EVPK archive magic")
        }
        readLengthPrefixed(dis) // stream header JSON

        val manifestHash = MessageDigest.getInstance("SHA-256")
        val unpacked = mutableListOf<UnpackedFile>()
        val buf = ByteArray(256 shl 10)
        var totalBytes = 0L

        while (true) {
            val tag = dis.readUnsignedByte()
            when (tag) {
                TAG_FILE -> {
                    val entryBytes = readLengthPrefixed(dis)
                    val entry = JSONObject(String(entryBytes, StandardCharsets.UTF_8))
                    val cleanPath = sanitizeRelPath(entry.getString("path"))
                    val size = entry.getLong("size")
                    require(size >= 0L) { "Negative file size" }
                    val mtimeMs = entry.optLong("mtime_ms", 0L)
                    val mime = entry.optString("mime", "application/octet-stream")

                    onFileProgress?.invoke(cleanPath, unpacked.size)

                    val fileHash = MessageDigest.getInstance("SHA-256")
                    val out = openOutputForFile?.invoke(cleanPath, mime, size)
                    var remaining = size
                    try {
                        while (remaining > 0L) {
                            val toRead = minOf(buf.size.toLong(), remaining).toInt()
                            val n = dis.read(buf, 0, toRead)
                            if (n <= 0) throw SecurityException("Truncated file $cleanPath in archive")
                            fileHash.update(buf, 0, n)
                            out?.write(buf, 0, n)
                            remaining -= n
                        }
                    } finally {
                        out?.flush()
                        out?.close()
                    }

                    val expectedSum = ByteArray(32)
                    dis.readFully(expectedSum)
                    val actualSum = fileHash.digest()
                    if (!MessageDigest.isEqual(actualSum, expectedSum)) {
                        throw SecurityException("Per-file SHA-256 mismatch for $cleanPath")
                    }

                    val hexSum = bytesToHex(actualSum)
                    manifestHash.update("$cleanPath\u0000$size\u0000$hexSum\n".toByteArray(StandardCharsets.UTF_8))
                    totalBytes += size
                    unpacked.add(UnpackedFile(cleanPath, size, mtimeMs, mime, hexSum))
                }

                TAG_END -> {
                    val trailerBytes = readLengthPrefixed(dis)
                    val trailer = JSONObject(String(trailerBytes, StandardCharsets.UTF_8))
                    val actualManifest = bytesToHex(manifestHash.digest())
                    if (
                        trailer.getInt("file_count") != unpacked.size ||
                        trailer.getLong("total_bytes") != totalBytes ||
                        trailer.getString("manifest_sha256") != actualManifest
                    ) {
                        throw SecurityException("Archive manifest SHA-256 integrity mismatch")
                    }
                    // Drain decryptor to confirm authenticated isFinal chunk & no trailing bytes
                    while (src.read(buf) != -1) {
                        // noop
                    }
                    return PackResult(unpacked.size, totalBytes, actualManifest) to unpacked
                }

                else -> throw SecurityException("Unknown EVPK record tag 0x${tag.toString(16)}")
            }
        }
    }

    private fun readLengthPrefixed(dis: DataInputStream): ByteArray {
        val len = dis.readInt()
        if (len < 0 || len > MAX_JSON_SIZE) {
            throw SecurityException("EVPK metadata record length $len exceeds safety limit")
        }
        val out = ByteArray(len)
        dis.readFully(out)
        return out
    }
}
