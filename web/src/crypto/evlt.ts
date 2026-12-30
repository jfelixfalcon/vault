import type { ArchiveMetadata, ArchiveRecord, EvltHeader, KeySlot } from '../types';
import {
  asBuf,
  concatBytes,
  equalBytes,
  fromBase64,
  generateUUID,
  randomBytes,
  readUint32BE,
  toBase64,
  toHex,
  uint32BE,
  utf8Decode,
  utf8Encode,
  zeroize,
} from './encoding';
import { sha256Sync, StreamingSHA256 } from './sha256';

export const EVLT_VERSION = 1;
export const EVLT_CIPHER_SUITE = 'AES-256-GCM-STREAM-HKDF-SHA256';
export const EVLT_DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1 MiB
export const EVLT_GCM_TAG_SIZE = 16;

const CONTAINER_MAGIC = new Uint8Array([0x45, 0x56, 0x4c, 0x54, 0x00, 0x01]); // "EVLT\x00\x01"
const PACK_MAGIC = new Uint8Array([0x45, 0x56, 0x50, 0x4b, 0x01]); // "EVPK\x01"
const PACK_TAG_FILE = 0x01;
const PACK_TAG_END = 0xff;
const VMK_CHECK_PLAINTEXT = 'EVLT-VMK-VALID-V1';

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  byteLen: number
): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey('raw', asBuf(ikm), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: asBuf(salt),
      info: utf8Encode(info),
    },
    base,
    byteLen * 8
  );
  return new Uint8Array(bits);
}

export function computeImmutableStreamId(params: {
  archive_id: string;
  vault_id: string;
  cipher: string;
  chunk_size: number;
  stream_salt_b64: string;
}): Uint8Array<ArrayBuffer> {
  const canonical = `evlt-v1|${params.archive_id}|${params.vault_id}|${params.cipher}|${params.chunk_size}|${params.stream_salt_b64}`;
  return sha256Sync(utf8Encode(canonical));
}

function dekAAD(streamId: Uint8Array): Uint8Array<ArrayBuffer> {
  return concatBytes(utf8Encode('evlt-v1-dek:'), streamId);
}

function metaAAD(streamId: Uint8Array): Uint8Array<ArrayBuffer> {
  return concatBytes(utf8Encode('evlt-v1-meta:'), streamId);
}

function chunkNonce(prefix: Uint8Array, index: number, isFinal: boolean): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(12));
  out.set(prefix.subarray(0, 7), 0);
  new DataView(out.buffer).setUint32(7, index >>> 0, false);
  out[11] = isFinal ? 1 : 0;
  return out;
}

function chunkAAD(streamId: Uint8Array, index: number, isFinal: boolean): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(37));
  out.set(streamId.subarray(0, 32), 0);
  new DataView(out.buffer).setUint32(32, index >>> 0, false);
  out[36] = isFinal ? 1 : 0;
  return out;
}

export async function computeVMKCheck(
  vmk: Uint8Array,
  vaultId: string
): Promise<{ vmk_check_b64: string; vmk_check_iv_b64: string }> {
  const checkKeyBytes = await hkdfSha256(vmk, utf8Encode(vaultId), 'evlt-v1-vmk-check', 32);
  try {
    const key = await crypto.subtle.importKey('raw', checkKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8Encode(vaultId) },
      key,
      utf8Encode(VMK_CHECK_PLAINTEXT)
    );
    return {
      vmk_check_b64: toBase64(new Uint8Array(ct)),
      vmk_check_iv_b64: toBase64(iv),
    };
  } finally {
    zeroize(checkKeyBytes);
  }
}

export async function verifyVMKCheck(
  vmk: Uint8Array,
  vaultId: string,
  checkB64: string,
  checkIVB64: string
): Promise<boolean> {
  const checkKeyBytes = await hkdfSha256(vmk, utf8Encode(vaultId), 'evlt-v1-vmk-check', 32);
  try {
    const key = await crypto.subtle.importKey('raw', checkKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(checkIVB64), additionalData: utf8Encode(vaultId) },
      key,
      fromBase64(checkB64)
    );
    return utf8Decode(new Uint8Array(pt)) === VMK_CHECK_PLAINTEXT;
  } catch {
    return false;
  } finally {
    zeroize(checkKeyBytes);
  }
}

export async function unwrapArchiveDEK(
  info: {
    archive_id: string;
    vault_id: string;
    cipher: string;
    chunk_size: number;
    stream_salt_b64: string;
    wrapped_dek_b64: string;
    wrapped_dek_iv_b64: string;
  },
  vmk: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const streamId = computeImmutableStreamId(info);
  const vmkKey = await crypto.subtle.importKey('raw', asBuf(vmk), { name: 'AES-GCM' }, false, ['decrypt']);
  const pt = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64(info.wrapped_dek_iv_b64),
      additionalData: dekAAD(streamId),
    },
    vmkKey,
    fromBase64(info.wrapped_dek_b64)
  );
  const dek = new Uint8Array(pt);
  if (dek.length !== 32) throw new Error('Invalid DEK size');
  return dek;
}

export async function decryptArchiveMetadataFromRecord(
  rec: ArchiveRecord,
  vmk: Uint8Array
): Promise<ArchiveMetadata> {
  const info = {
    archive_id: rec.id,
    vault_id: rec.vault_id,
    cipher: rec.cipher_suite,
    chunk_size: rec.chunk_size,
    stream_salt_b64: rec.stream_salt_b64,
    wrapped_dek_b64: rec.wrapped_dek_b64,
    wrapped_dek_iv_b64: rec.wrapped_dek_iv_b64,
  };
  const dek = await unwrapArchiveDEK(info, vmk);
  try {
    return await decryptArchiveMetadataWithDEK(
      info,
      rec.encrypted_metadata_b64,
      rec.metadata_iv_b64,
      dek
    );
  } finally {
    zeroize(dek);
  }
}

export async function decryptArchiveMetadataWithDEK(
  info: {
    archive_id: string;
    vault_id: string;
    cipher: string;
    chunk_size: number;
    stream_salt_b64: string;
  },
  encryptedMetaB64: string,
  metaIVB64: string,
  dek: Uint8Array
): Promise<ArchiveMetadata> {
  const streamId = computeImmutableStreamId(info);
  const streamSalt = fromBase64(info.stream_salt_b64);
  const metaKeyBytes = await hkdfSha256(dek, streamSalt, 'evlt-v1-meta-key', 32);
  try {
    const metaKey = await crypto.subtle.importKey('raw', metaKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const pt = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: fromBase64(metaIVB64),
        additionalData: metaAAD(streamId),
      },
      metaKey,
      fromBase64(encryptedMetaB64)
    );
    return JSON.parse(utf8Decode(new Uint8Array(pt))) as ArchiveMetadata;
  } finally {
    zeroize(metaKeyBytes);
  }
}

export function encodeHeaderFrame(header: EvltHeader): Uint8Array<ArrayBuffer> {
  const jsonBytes = utf8Encode(JSON.stringify(header));
  return concatBytes(CONTAINER_MAGIC, uint32BE(jsonBytes.length), jsonBytes);
}

export function sanitizeRelPath(raw: string): string {
  const norm = raw.replace(/\\/g, '/').replace(/^\/+/, '');
  const segments = norm.split('/').filter((s) => s !== '' && s !== '.');
  if (segments.length === 0) throw new Error(`Invalid empty path: ${raw}`);
  for (const s of segments) {
    if (s === '..' || s.includes('\0')) {
      throw new Error(`Unsafe archive path rejected: ${raw}`);
    }
  }
  if (/^[a-zA-Z]:/.test(segments[0])) {
    throw new Error(`Drive letter path rejected: ${raw}`);
  }
  return segments.join('/');
}

export interface DriveInputFile {
  file: File;
  relPath: string;
}

export interface EncryptProgress {
  phase: 'sealing' | 'encrypting' | 'finalizing';
  currentFile: string;
  filesDone: number;
  totalFiles: number;
  bytesRead: number;
  totalBytes: number;
  chunksUploaded: number;
  bytesPerSec: number;
}

/**
 * Streams an entire drive/folder/file set through EVPK v1 packing + AES-256-GCM-STREAM encryption
 * in 1 MiB chunks and uploads ONLY authenticated ciphertext chunks to the server.
 * Zero plaintext bytes ever touch the wire or disk on the server.
 */
export async function encryptAndUploadDrive(opts: {
  files: DriveInputFile[];
  label: string;
  notes?: string;
  sourceType: 'drive' | 'folder' | 'files';
  vmk: Uint8Array;
  vaultId: string;
  keySlots: KeySlot[];
  chunkSize?: number;
  autoShredAfterDownload?: boolean;
  signal?: AbortSignal;
  onProgress?: (p: EncryptProgress) => void;
  initUpload: (headerFrameB64: string, autoShred: boolean, signal?: AbortSignal) => Promise<{ archive_id: string }>;
  uploadChunk: (
    archiveId: string,
    index: number,
    ciphertext: Uint8Array<ArrayBuffer>,
    chunkSha256Hex: string,
    signal?: AbortSignal
  ) => Promise<void>;
  completeUpload: (
    archiveId: string,
    chunkCount: number,
    ciphertextSha256: string,
    signal?: AbortSignal
  ) => Promise<ArchiveRecord>;
  abortUpload: (archiveId: string) => Promise<void>;
}): Promise<{ archive: ArchiveRecord; ciphertextSha256: string; chunkCount: number }> {
  const chunkSize = opts.chunkSize || EVLT_DEFAULT_CHUNK_SIZE;
  const archiveId = generateUUID();
  const createdAt = new Date().toISOString();
  const totalBytes = opts.files.reduce((acc, f) => acc + f.file.size, 0);

  opts.onProgress?.({
    phase: 'sealing',
    currentFile: 'Deriving fresh 256-bit DEK & header...',
    filesDone: 0,
    totalFiles: opts.files.length,
    bytesRead: 0,
    totalBytes,
    chunksUploaded: 0,
    bytesPerSec: 0,
  });

  const dek = randomBytes(32);
  const streamSalt = randomBytes(32);
  const streamSaltB64 = toBase64(streamSalt);

  const headerBase = {
    archive_id: archiveId,
    vault_id: opts.vaultId,
    cipher: EVLT_CIPHER_SUITE,
    chunk_size: chunkSize,
    stream_salt_b64: streamSaltB64,
  };
  const streamId = computeImmutableStreamId(headerBase);

  const chunkKeyBytes = await hkdfSha256(dek, streamSalt, 'evlt-v1-chunk-key', 32);
  const noncePrefix = await hkdfSha256(dek, streamSalt, 'evlt-v1-nonce-prefix', 7);
  const metaKeyBytes = await hkdfSha256(dek, streamSalt, 'evlt-v1-meta-key', 32);

  let uploadInitialized = false;

  try {
    // 1. Wrap DEK under VMK
    const vmkKey = await crypto.subtle.importKey('raw', asBuf(opts.vmk), { name: 'AES-GCM' }, false, ['encrypt']);
    const dekIV = randomBytes(12);
    const wrappedDEK = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: dekIV, additionalData: dekAAD(streamId) },
        vmkKey,
        dek
      )
    );

    // 2. Encrypt ArchiveMetadata under DEK's meta subkey
    const metaKey = await crypto.subtle.importKey('raw', metaKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    const metaIV = randomBytes(12);
    const metaObj: ArchiveMetadata = {
      label: opts.label.trim() || 'Encrypted Drive',
      notes: opts.notes?.trim() || undefined,
      source_type: opts.sourceType,
      file_count: opts.files.length,
      total_bytes: totalBytes,
      created_at: createdAt,
      sample_paths: opts.files.slice(0, 6).map((f) => sanitizeRelPath(f.relPath)),
    };
    const encMeta = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: metaIV, additionalData: metaAAD(streamId) },
        metaKey,
        utf8Encode(JSON.stringify(metaObj))
      )
    );

    const header: EvltHeader = {
      version: EVLT_VERSION,
      archive_id: archiveId,
      vault_id: opts.vaultId,
      cipher: EVLT_CIPHER_SUITE,
      chunk_size: chunkSize,
      stream_salt_b64: streamSaltB64,
      created_at: createdAt,
      wrapped_dek_b64: toBase64(wrappedDEK),
      wrapped_dek_iv_b64: toBase64(dekIV),
      encrypted_metadata_b64: toBase64(encMeta),
      metadata_iv_b64: toBase64(metaIV),
      key_slots: opts.keySlots,
    };

    const headerFrame = encodeHeaderFrame(header);
    const fileSha = new StreamingSHA256();
    fileSha.update(headerFrame);

    // 3. Initialize server upload session with validated EVLT header frame
    await opts.initUpload(toBase64(headerFrame), Boolean(opts.autoShredAfterDownload), opts.signal);
    uploadInitialized = true;

    // 4. Streaming EVPK packer -> lookahead chunk buffer -> AES-256-GCM -> chunk upload
    const chunkKey = await crypto.subtle.importKey('raw', chunkKeyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    const buf = new Uint8Array(new ArrayBuffer(chunkSize + 1));
    let bufLen = 0;
    let chunkIndex = 0;
    let bytesRead = 0;
    let filesDone = 0;
    let currentFile = opts.files[0]?.relPath ?? '';
    const startMs = performance.now();

    const flushChunk = async (plain: Uint8Array, isFinal: boolean) => {
      if (opts.signal?.aborted) throw new DOMException('Upload aborted', 'AbortError');
      const nonce = chunkNonce(noncePrefix, chunkIndex, isFinal);
      const aad = chunkAAD(streamId, chunkIndex, isFinal);
      const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, chunkKey, asBuf(plain))
      );
      const lenPrefix = uint32BE(ct.length);
      fileSha.update(lenPrefix);
      fileSha.update(ct);
      const chunkHashHex = toHex(sha256Sync(ct));

      await opts.uploadChunk(archiveId, chunkIndex, ct, chunkHashHex, opts.signal);
      chunkIndex++;

      const elapsedSec = Math.max((performance.now() - startMs) / 1000, 0.05);
      opts.onProgress?.({
        phase: 'encrypting',
        currentFile,
        filesDone,
        totalFiles: opts.files.length,
        bytesRead,
        totalBytes,
        chunksUploaded: chunkIndex,
        bytesPerSec: bytesRead / elapsedSec,
      });
    };

    const writeStream = async (data: Uint8Array) => {
      let off = 0;
      while (off < data.length) {
        const space = chunkSize + 1 - bufLen;
        const take = Math.min(data.length - off, space);
        buf.set(data.subarray(off, off + take), bufLen);
        bufLen += take;
        off += take;

        if (bufLen > chunkSize) {
          // Keep 1-byte lookahead so isFinal is always exact!
          await flushChunk(buf.subarray(0, chunkSize), false);
          const rem = bufLen - chunkSize;
          buf.copyWithin(0, chunkSize, bufLen);
          bufLen = rem;
        }
      }
    };

    // Emit EVPK stream header
    const packHdrBytes = utf8Encode(
      JSON.stringify({
        label: metaObj.label,
        source_type: opts.sourceType,
        created_at: createdAt,
        file_count: opts.files.length,
        total_bytes: totalBytes,
      })
    );
    await writeStream(PACK_MAGIC);
    await writeStream(uint32BE(packHdrBytes.length));
    await writeStream(packHdrBytes);

    const manifestHash = new StreamingSHA256();
    const READ_SLICE = 512 * 1024; // 512 KiB file slice keeps RAM tiny

    for (const item of opts.files) {
      if (opts.signal?.aborted) throw new DOMException('Upload aborted', 'AbortError');
      const cleanPath = sanitizeRelPath(item.relPath);
      currentFile = cleanPath;

      const entryBytes = utf8Encode(
        JSON.stringify({
          path: cleanPath,
          size: item.file.size,
          mtime_ms: item.file.lastModified || Date.now(),
          mime: item.file.type || 'application/octet-stream',
        })
      );
      await writeStream(new Uint8Array([PACK_TAG_FILE]));
      await writeStream(uint32BE(entryBytes.length));
      await writeStream(entryBytes);

      const perFileHash = new StreamingSHA256();
      let offset = 0;
      while (offset < item.file.size) {
        if (opts.signal?.aborted) throw new DOMException('Upload aborted', 'AbortError');
        const end = Math.min(offset + READ_SLICE, item.file.size);
        const sliceArr = new Uint8Array(await item.file.slice(offset, end).arrayBuffer());
        perFileHash.update(sliceArr);
        await writeStream(sliceArr);
        offset = end;
        bytesRead += sliceArr.length;
      }

      const digest = perFileHash.digest();
      await writeStream(digest);
      manifestHash.update(utf8Encode(`${cleanPath}\0${item.file.size}\0${toHex(digest)}\n`));
      filesDone++;
    }

    // Emit EVPK end trailer
    const trailerBytes = utf8Encode(
      JSON.stringify({
        file_count: opts.files.length,
        total_bytes: totalBytes,
        manifest_sha256: manifestHash.digestHex(),
      })
    );
    await writeStream(new Uint8Array([PACK_TAG_END]));
    await writeStream(uint32BE(trailerBytes.length));
    await writeStream(trailerBytes);

    // Flush final authenticated chunk (with isFinal=1)
    await flushChunk(buf.subarray(0, bufLen), true);

    opts.onProgress?.({
      phase: 'finalizing',
      currentFile: 'Verifying SHA-256 & sealing container...',
      filesDone: opts.files.length,
      totalFiles: opts.files.length,
      bytesRead: totalBytes,
      totalBytes,
      chunksUploaded: chunkIndex,
      bytesPerSec: totalBytes / Math.max((performance.now() - startMs) / 1000, 0.05),
    });

    const fullShaHex = fileSha.digestHex();
    const archive = await opts.completeUpload(archiveId, chunkIndex, fullShaHex, opts.signal);
    return { archive, ciphertextSha256: fullShaHex, chunkCount: chunkIndex };
  } catch (err) {
    if (uploadInitialized) {
      await opts.abortUpload(archiveId).catch(() => {});
    }
    throw err;
  } finally {
    zeroize(dek);
    zeroize(chunkKeyBytes);
    zeroize(noncePrefix);
    zeroize(metaKeyBytes);
  }
}

/**
 * Parses ONLY the header prefix of any .evlt Blob/File (even multi-GB files) in O(1) memory.
 */
export async function parseEvltHeaderFromBlob(
  blob: Blob
): Promise<{ header: EvltHeader; headerBytes: number }> {
  if (blob.size < CONTAINER_MAGIC.length + 4) {
    throw new Error('File is too small to be an EVLT v1 encrypted container.');
  }
  const prefix = new Uint8Array(await blob.slice(0, CONTAINER_MAGIC.length + 4).arrayBuffer());
  if (!equalBytes(prefix.subarray(0, CONTAINER_MAGIC.length), CONTAINER_MAGIC)) {
    throw new Error('Invalid file signature — this is not an EVLT v1 encrypted archive.');
  }
  const headerLen = readUint32BE(prefix, CONTAINER_MAGIC.length);
  if (headerLen === 0 || headerLen > 1024 * 1024) {
    throw new Error(`Invalid EVLT header length (${headerLen} bytes).`);
  }
  const headerBytes = CONTAINER_MAGIC.length + 4 + headerLen;
  if (blob.size < headerBytes) {
    throw new Error('Encrypted archive header is truncated.');
  }
  const jsonBytes = new Uint8Array(await blob.slice(CONTAINER_MAGIC.length + 4, headerBytes).arrayBuffer());
  const header = JSON.parse(utf8Decode(jsonBytes)) as EvltHeader;
  if (header.version !== EVLT_VERSION || header.cipher !== EVLT_CIPHER_SUITE) {
    throw new Error(`Unsupported EVLT container version/cipher (${header.version} / ${header.cipher}).`);
  }
  return { header, headerBytes };
}

export interface DecryptedFileEntry {
  path: string;
  size: number;
  mtimeMs: number;
  mime: string;
  sha256: string;
  blob?: Blob;
  writtenToDisk?: boolean;
}

export interface DecryptProgress {
  chunksDecrypted: number;
  bytesProcessed: number;
  totalBytes: number;
  currentFile: string;
}

/**
 * Streams and authenticates every chunk of an .evlt Blob/File strictly client-side in browser memory,
 * verifies every file's SHA-256 and the archive manifest SHA-256, and optionally writes directly
 * to a local directory via the File System Access API.
 */
export async function decryptEvltBlob(opts: {
  blob: Blob;
  vmk: Uint8Array;
  onProgress?: (p: DecryptProgress) => void;
  extractToDirHandle?: FileSystemDirectoryHandle | null;
}): Promise<{
  header: EvltHeader;
  metadata: ArchiveMetadata;
  files: DecryptedFileEntry[];
  manifestSha256: string;
  chunksVerified: number;
}> {
  const { header, headerBytes } = await parseEvltHeaderFromBlob(opts.blob);
  const dek = await unwrapArchiveDEK(header, opts.vmk);
  const streamSalt = fromBase64(header.stream_salt_b64);
  const streamId = computeImmutableStreamId(header);
  const chunkKeyBytes = await hkdfSha256(dek, streamSalt, 'evlt-v1-chunk-key', 32);
  const noncePrefix = await hkdfSha256(dek, streamSalt, 'evlt-v1-nonce-prefix', 7);

  try {
    const metadata = await decryptArchiveMetadataWithDEK(
      header,
      header.encrypted_metadata_b64,
      header.metadata_iv_b64,
      dek
    );
    const chunkKey = await crypto.subtle.importKey('raw', chunkKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);

    // Streaming chunk reader over blob.slice
    let blobOffset = headerBytes;
    let chunkIndex = 0;
    let streamDone = false;
    let pending: Uint8Array = new Uint8Array(0);
    let pendingOff = 0;

    const readNextDecryptedChunk = async (): Promise<Uint8Array | null> => {
      if (streamDone) return null;
      if (blobOffset + 4 > opts.blob.size) {
        throw new Error('Archive is truncated (missing final authenticated chunk).');
      }
      const lenBuf = new Uint8Array(await opts.blob.slice(blobOffset, blobOffset + 4).arrayBuffer());
      blobOffset += 4;
      const ctLen = readUint32BE(lenBuf, 0);
      const maxCT = header.chunk_size + EVLT_GCM_TAG_SIZE;
      if (ctLen < EVLT_GCM_TAG_SIZE || ctLen > maxCT) {
        throw new Error(`Invalid encrypted chunk length (${ctLen}).`);
      }
      if (blobOffset + ctLen > opts.blob.size) {
        throw new Error('Archive chunk is truncated.');
      }
      const ct = new Uint8Array(await opts.blob.slice(blobOffset, blobOffset + ctLen).arrayBuffer());
      blobOffset += ctLen;

      let pt: Uint8Array;
      let isFinal = false;

      if (ctLen < maxCT) {
        try {
          pt = new Uint8Array(
            await crypto.subtle.decrypt(
              {
                name: 'AES-GCM',
                iv: chunkNonce(noncePrefix, chunkIndex, true),
                additionalData: chunkAAD(streamId, chunkIndex, true),
              },
              chunkKey,
              ct
            )
          );
          isFinal = true;
        } catch {
          throw new Error(`Chunk ${chunkIndex} authentication failed (tampered or corrupted ciphertext).`);
        }
      } else {
        try {
          pt = new Uint8Array(
            await crypto.subtle.decrypt(
              {
                name: 'AES-GCM',
                iv: chunkNonce(noncePrefix, chunkIndex, false),
                additionalData: chunkAAD(streamId, chunkIndex, false),
              },
              chunkKey,
              ct
            )
          );
        } catch {
          try {
            pt = new Uint8Array(
              await crypto.subtle.decrypt(
                {
                  name: 'AES-GCM',
                  iv: chunkNonce(noncePrefix, chunkIndex, true),
                  additionalData: chunkAAD(streamId, chunkIndex, true),
                },
                chunkKey,
                ct
              )
            );
            isFinal = true;
          } catch {
            throw new Error(`Chunk ${chunkIndex} authentication failed (tampered or corrupted ciphertext).`);
          }
        }
      }

      chunkIndex++;
      if (isFinal) {
        if (blobOffset !== opts.blob.size) {
          throw new Error('Archive contains trailing unauthenticated bytes after final chunk.');
        }
        streamDone = true;
      }
      return pt;
    };

    const readExact = async (n: number): Promise<Uint8Array<ArrayBuffer>> => {
      const out = new Uint8Array(new ArrayBuffer(n));
      let filled = 0;
      while (filled < n) {
        if (pendingOff >= pending.length) {
          const next = await readNextDecryptedChunk();
          if (!next) throw new Error('Unexpected end of decrypted EVPK stream.');
          pending = next;
          pendingOff = 0;
        }
        const avail = pending.length - pendingOff;
        const take = Math.min(avail, n - filled);
        out.set(pending.subarray(pendingOff, pendingOff + take), filled);
        pendingOff += take;
        filled += take;
      }
      return out;
    };

    const readLengthPrefixed = async (): Promise<Uint8Array<ArrayBuffer>> => {
      const lenBytes = await readExact(4);
      const len = readUint32BE(lenBytes, 0);
      if (len > 4 * 1024 * 1024) throw new Error(`EVPK metadata record too large (${len})`);
      return readExact(len);
    };

    // Verify EVPK magic & header
    const magic = await readExact(PACK_MAGIC.length);
    if (!equalBytes(magic, PACK_MAGIC)) {
      throw new Error('Decrypted stream does not match EVPK v1 archive format.');
    }
    await readLengthPrefixed(); // stream header JSON

    const manifestHash = new StreamingSHA256();
    const files: DecryptedFileEntry[] = [];
    let totalExtracted = 0;

    while (true) {
      const tagBuf = await readExact(1);
      const tag = tagBuf[0];

      if (tag === PACK_TAG_FILE) {
        const entryRaw = await readLengthPrefixed();
        const entry = JSON.parse(utf8Decode(entryRaw)) as {
          path: string;
          size: number;
          mtime_ms: number;
          mime: string;
        };
        const cleanPath = sanitizeRelPath(entry.path);
        opts.onProgress?.({
          chunksDecrypted: chunkIndex,
          bytesProcessed: blobOffset,
          totalBytes: opts.blob.size,
          currentFile: cleanPath,
        });

        const fileHash = new StreamingSHA256();
        let writable: FileSystemWritableFileStream | null = null;
        const blobParts: BlobPart[] = [];

        if (opts.extractToDirHandle) {
          const segments = cleanPath.split('/');
          let dir = opts.extractToDirHandle;
          for (let i = 0; i < segments.length - 1; i++) {
            dir = await dir.getDirectoryHandle(segments[i], { create: true });
          }
          const fh = await dir.getFileHandle(segments[segments.length - 1], { create: true });
          writable = await fh.createWritable();
        }

        let remaining = entry.size;
        try {
          while (remaining > 0) {
            if (pendingOff >= pending.length) {
              const next = await readNextDecryptedChunk();
              if (!next) throw new Error(`Truncated file data for ${cleanPath}`);
              pending = next;
              pendingOff = 0;
            }
            const avail = pending.length - pendingOff;
            const take = Math.min(avail, remaining);
            const slice = asBuf(pending.subarray(pendingOff, pendingOff + take));
            pendingOff += take;
            remaining -= take;

            fileHash.update(slice);
            if (writable) {
              await writable.write(slice);
            } else {
              blobParts.push(slice);
            }
          }
        } finally {
          if (writable) {
            await writable.close();
          }
        }

        const expectedDigest = await readExact(32);
        const actualDigest = fileHash.digest();
        if (!equalBytes(actualDigest, expectedDigest)) {
          throw new Error(`Per-file SHA-256 verification FAILED for "${cleanPath}"!`);
        }

        const hexSum = toHex(actualDigest);
        manifestHash.update(utf8Encode(`${cleanPath}\0${entry.size}\0${hexSum}\n`));
        totalExtracted += entry.size;

        files.push({
          path: cleanPath,
          size: entry.size,
          mtimeMs: entry.mtime_ms,
          mime: entry.mime || 'application/octet-stream',
          sha256: hexSum,
          blob: writable ? undefined : new Blob(blobParts, { type: entry.mime || 'application/octet-stream' }),
          writtenToDisk: Boolean(writable),
        });
      } else if (tag === PACK_TAG_END) {
        const trailerRaw = await readLengthPrefixed();
        const trailer = JSON.parse(utf8Decode(trailerRaw)) as {
          file_count: number;
          total_bytes: number;
          manifest_sha256: string;
        };
        const actualManifest = manifestHash.digestHex();
        if (
          trailer.file_count !== files.length ||
          trailer.total_bytes !== totalExtracted ||
          trailer.manifest_sha256 !== actualManifest
        ) {
          throw new Error('Archive manifest SHA-256 integrity check FAILED!');
        }
        // Drain to make sure we reached authenticated isFinal chunk cleanly
        while (!streamDone) {
          const extra = await readNextDecryptedChunk();
          if (extra && extra.length > 0) {
            throw new Error('Unexpected data after EVPK trailer');
          }
        }
        opts.onProgress?.({
          chunksDecrypted: chunkIndex,
          bytesProcessed: opts.blob.size,
          totalBytes: opts.blob.size,
          currentFile: 'All files authenticated & verified',
        });
        return {
          header,
          metadata,
          files,
          manifestSha256: actualManifest,
          chunksVerified: chunkIndex,
        };
      } else {
        throw new Error(`Unknown EVPK record tag 0x${tag.toString(16)}`);
      }
    }
  } finally {
    zeroize(dek);
    zeroize(chunkKeyBytes);
    zeroize(noncePrefix);
  }
}

// --- Pure client-side ZIP builder (Store mode, standard CRC-32) for 1-click restored drive download ---

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export async function buildDecryptedZipBlob(files: DecryptedFileEntry[]): Promise<Blob> {
  const parts: BlobPart[] = [];
  const centralDir: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;

  for (const f of files) {
    if (!f.blob) continue;
    const data = new Uint8Array(await f.blob.arrayBuffer());
    const nameBytes = utf8Encode(f.path);
    const crc = crc32(data);

    // Local file header (30 bytes + name)
    const lfh = new Uint8Array(new ArrayBuffer(30 + nameBytes.length));
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true); // version needed 2.0
    lv.setUint16(6, 0x0800, true); // UTF-8 flag
    lv.setUint16(8, 0, true); // store
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    lfh.set(nameBytes, 30);

    // Central directory header (46 bytes + name)
    const cdh = new Uint8Array(new ArrayBuffer(46 + nameBytes.length));
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    cdh.set(nameBytes, 46);

    parts.push(lfh, asBuf(data));
    centralDir.push(cdh);
    offset += lfh.length + data.length;
  }

  let cdSize = 0;
  for (const cd of centralDir) {
    parts.push(cd);
    cdSize += cd.length;
  }

  const eocd = new Uint8Array(new ArrayBuffer(22));
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, centralDir.length, true);
  ev.setUint16(10, centralDir.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);
  parts.push(eocd);

  return new Blob(parts, { type: 'application/zip' });
}
