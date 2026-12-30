import { useRef, useState } from 'react';
import {
  HardDrive,
  FolderOpen,
  FileUp,
  Lock,
  ShieldCheck,
  X,
  AlertCircle,
  Loader2,
  Usb,
  Smartphone,
  KeyRound,
  Download,
  Flame,
  CheckCircle2,
} from 'lucide-react';
import { api, formatBytes, shortFP } from '../api';
import {
  encryptAndUploadDrive,
  EVLT_DEFAULT_CHUNK_SIZE,
  type DriveInputFile,
  type EncryptProgress,
} from '../crypto/evlt';
import type { ArchiveRecord, KeySlotRecord } from '../types';

interface EncryptDriveModalProps {
  open: boolean;
  vaultId: string;
  vmk: Uint8Array | null;
  keySlots: KeySlotRecord[];
  defaultChunkSize: number;
  onRequireUnlock: () => void;
  onClose: () => void;
  onSealed: (archive: ArchiveRecord) => void;
}

// Recursively traverse dropped folders via FileSystemEntry API (webkitGetAsEntry)
async function collectEntriesFromDataTransfer(dt: DataTransfer): Promise<{
  files: DriveInputFile[];
  sourceType: 'drive' | 'folder' | 'files';
  inferredLabel: string;
}> {
  const collected: DriveInputFile[] = [];
  let hasDir = false;
  let rootName = '';

  const walkEntry = async (entry: FileSystemEntry, prefix: string): Promise<void> => {
    if (entry.isFile) {
      const fe = entry as FileSystemFileEntry;
      const file = await new Promise<File>((resolve, reject) => fe.file(resolve, reject));
      const relPath = prefix ? `${prefix}/${file.name}` : file.name;
      collected.push({ file, relPath });
    } else if (entry.isDirectory) {
      hasDir = true;
      const de = entry as FileSystemDirectoryEntry;
      const reader = de.createReader();
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      while (true) {
        const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
          reader.readEntries(resolve, reject)
        );
        if (batch.length === 0) break;
        for (const child of batch) {
          await walkEntry(child, nextPrefix);
        }
      }
    }
  };

  const items = Array.from(dt.items);
  const entries: FileSystemEntry[] = [];
  for (const item of items) {
    const fn = (item as DataTransferItem & { webkitGetAsEntry?: () => FileSystemEntry | null })
      .webkitGetAsEntry;
    if (typeof fn === 'function') {
      const e = fn.call(item);
      if (e) entries.push(e);
    }
  }

  if (entries.length > 0) {
    rootName = entries.length === 1 ? entries[0].name : `${entries.length} items`;
    for (const e of entries) {
      await walkEntry(e, '');
    }
  } else {
    const rawFiles = Array.from(dt.files);
    rootName = rawFiles.length === 1 ? rawFiles[0].name : `${rawFiles.length} files`;
    for (const f of rawFiles) {
      const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      collected.push({ file: f, relPath: rel });
    }
  }

  return {
    files: collected,
    sourceType: hasDir ? 'drive' : 'files',
    inferredLabel: rootName,
  };
}

export function EncryptDriveModal({
  open,
  vaultId,
  vmk,
  keySlots,
  defaultChunkSize,
  onRequireUnlock,
  onClose,
  onSealed,
}: EncryptDriveModalProps) {
  const activeSlots = keySlots.filter((s) => !s.revoked);
  const [files, setFiles] = useState<DriveInputFile[]>([]);
  const [sourceType, setSourceType] = useState<'drive' | 'folder' | 'files'>('drive');
  const [label, setLabel] = useState('');
  const [notes, setNotes] = useState('');
  const [selectedSlotIds, setSelectedSlotIds] = useState<string[]>(() =>
    activeSlots.map((s) => s.slot_id)
  );
  const [downloadImmediately, setDownloadImmediately] = useState(false);
  const [autoShred, setAutoShred] = useState(false);
  const [dragOver, setDragOver] = useState(false);

  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<EncryptProgress | null>(null);
  const [sealedArchive, setSealedArchive] = useState<ArchiveRecord | null>(null);
  const [error, setError] = useState('');

  const abortRef = useRef<AbortController | null>(null);
  const dirInputRef = useRef<HTMLInputElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  if (!open) return null;

  // Keep selectedSlotIds synchronized if slots changed since mount
  const effectiveSlotIds =
    selectedSlotIds.length > 0
      ? selectedSlotIds.filter((id) => activeSlots.some((s) => s.slot_id === id))
      : activeSlots.map((s) => s.slot_id);

  const totalBytes = files.reduce((acc, f) => acc + f.file.size, 0);

  function toggleSlot(id: string) {
    setSelectedSlotIds((prev) => {
      const base = prev.length > 0 ? prev : activeSlots.map((s) => s.slot_id);
      if (base.includes(id)) {
        if (base.length <= 1) return base; // always keep at least 1 key slot
        return base.filter((x) => x !== id);
      }
      return [...base, id];
    });
  }

  function handleDirectorySelected(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    const arr = Array.from(fileList).map((f) => ({
      file: f,
      relPath: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name,
    }));
    setFiles(arr);
    setSourceType('drive');
    if (!label) {
      const firstRoot = arr[0].relPath.split('/')[0] || 'Encrypted Drive';
      setLabel(firstRoot);
    }
    setError('');
  }

  function handleFilesSelected(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    const arr = Array.from(fileList).map((f) => ({ file: f, relPath: f.name }));
    setFiles(arr);
    setSourceType('files');
    if (!label) {
      setLabel(arr.length === 1 ? arr[0].file.name : `${arr.length} Encrypted Files`);
    }
    setError('');
  }

  async function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    setDragOver(false);
    setError('');
    try {
      const res = await collectEntriesFromDataTransfer(e.dataTransfer);
      if (res.files.length === 0) {
        setError('No regular files found in the dropped drive or folder.');
        return;
      }
      setFiles(res.files);
      setSourceType(res.sourceType);
      if (!label && res.inferredLabel) {
        setLabel(res.inferredLabel);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read dropped files');
    }
  }

  async function handleStartEncrypt(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!vmk) {
      onRequireUnlock();
      return;
    }
    if (files.length === 0) {
      setError('Select a drive, folder, disk image, or files to encrypt first.');
      return;
    }
    const chosenSlots = activeSlots
      .filter((s) => effectiveSlotIds.includes(s.slot_id))
      .map((s) => ({
        slot_id: s.slot_id,
        slot_type: s.slot_type,
        label: s.label,
        key_fingerprint: s.key_fingerprint,
        credential_id_b64: s.credential_id_b64 || undefined,
        prf_salt_b64: s.prf_salt_b64 || undefined,
        kdf: s.kdf,
        kdf_iterations: s.kdf_iterations || undefined,
        kdf_salt_b64: s.kdf_salt_b64,
        wrapped_vmk_b64: s.wrapped_vmk_b64,
        wrap_iv_b64: s.wrap_iv_b64,
      }));
    if (chosenSlots.length === 0) {
      setError('At least one key slot must be selected.');
      return;
    }

    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setBusy(true);
    setSealedArchive(null);

    try {
      const res = await encryptAndUploadDrive({
        files,
        label: label.trim() || 'Encrypted Drive',
        notes: notes.trim(),
        sourceType,
        vmk,
        vaultId,
        keySlots: chosenSlots,
        chunkSize: defaultChunkSize || EVLT_DEFAULT_CHUNK_SIZE,
        autoShredAfterDownload: autoShred,
        signal: ctrl.signal,
        onProgress: setProgress,
        initUpload: (header_frame_b64, auto_shred_after_download, sig) =>
          api.initArchiveUpload({ header_frame_b64, auto_shred_after_download }, sig),
        uploadChunk: (id, idx, ct, hash, sig) => api.uploadArchiveChunk(id, idx, ct, hash, sig),
        completeUpload: async (id, chunk_count, ciphertext_sha256, sig) => {
          const done = await api.completeArchiveUpload(
            id,
            { chunk_count, ciphertext_sha256 },
            sig
          );
          return done.archive;
        },
        abortUpload: async (id) => {
          await api.abortArchiveUpload(id);
        },
      });

      setSealedArchive(res.archive);
      onSealed(res.archive);

      if (downloadImmediately) {
        const a = document.createElement('a');
        a.href = `/api/v1/archives/${encodeURIComponent(res.archive.id)}/download`;
        a.download = `vault-${res.archive.id.slice(0, 8)}.evlt`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setError('Encryption upload cancelled and partial ciphertext shredded on server.');
      } else {
        setError(err instanceof Error ? err.message : 'Encryption upload failed');
      }
    } finally {
      setBusy(false);
      abortRef.current = null;
    }
  }

  function handleAbort() {
    abortRef.current?.abort();
  }

  function resetAndClose() {
    if (busy) return;
    setFiles([]);
    setLabel('');
    setNotes('');
    setProgress(null);
    setSealedArchive(null);
    setError('');
    onClose();
  }

  const pct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100))
      : progress?.phase === 'finalizing'
        ? 100
        : 0;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-xs p-4 overflow-y-auto">
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/90 dark:border-neutral-800 shadow-2xl w-full max-w-2xl my-6 overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-600 dark:bg-neutral-800 text-white dark:text-neutral-100 flex items-center justify-center">
              <HardDrive className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                Encrypt &amp; Upload Drive
              </h3>
              <p className="text-xs text-slate-500 dark:text-neutral-400">
                Client-side AES-256-GCM-STREAM · Zero plaintext ever leaves your device
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={resetAndClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 disabled:opacity-40 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
          {sealedArchive ? (
            <div className="space-y-5 py-2">
              <div className="rounded-2xl border border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-500/10 p-5 flex items-start gap-3">
                <CheckCircle2 className="w-6 h-6 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                <div className="space-y-1 text-sm">
                  <div className="font-semibold text-emerald-950 dark:text-emerald-200">
                    Drive Sealed &amp; Verified ({sealedArchive.chunk_count} Authenticated Chunks)
                  </div>
                  <p className="text-xs text-emerald-800 dark:text-emerald-300/90">
                    Only the self-contained encrypted <code className="font-mono">.evlt</code> container is stored. You can download and save it to external cold storage right now.
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-neutral-800 bg-slate-50/60 dark:bg-neutral-800/40 p-4 space-y-2 text-xs font-mono">
                <div className="flex justify-between gap-4">
                  <span className="text-slate-500 dark:text-neutral-400">Archive ID</span>
                  <span className="text-slate-900 dark:text-neutral-100">{sealedArchive.id}</span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-slate-500 dark:text-neutral-400">Ciphertext Size</span>
                  <span className="text-slate-900 dark:text-neutral-100">
                    {formatBytes(sealedArchive.ciphertext_size)}
                  </span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-slate-500 dark:text-neutral-400">Ciphertext SHA-256</span>
                  <span className="text-slate-900 dark:text-neutral-100 truncate max-w-xs" title={sealedArchive.ciphertext_sha256}>
                    {sealedArchive.ciphertext_sha256}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2.5">
                {!autoShred && (
                  <a
                    href={`/api/v1/archives/${encodeURIComponent(sealedArchive.id)}/download`}
                    download={`vault-${sealedArchive.id.slice(0, 8)}.evlt`}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium transition"
                  >
                    <Download className="w-4 h-4" />
                    Download Encrypted .evlt
                  </a>
                )}
                <button
                  type="button"
                  onClick={resetAndClose}
                  className="px-4 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-sm font-medium text-slate-700 dark:text-neutral-200 hover:bg-slate-50 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleStartEncrypt} className="space-y-5">
              {!vmk && (
                <div className="rounded-xl border border-amber-200 dark:border-amber-500/30 bg-amber-50/80 dark:bg-amber-500/10 p-3.5 flex items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
                  <span>Vault is locked. Unlock with your YubiKey or Recovery Key to encrypt drives.</span>
                  <button
                    type="button"
                    onClick={onRequireUnlock}
                    className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium shrink-0 cursor-pointer"
                  >
                    Unlock Now
                  </button>
                </div>
              )}

              {error && (
                <div className="flex items-start gap-2.5 p-3.5 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {/* Dropzone & Drive/File pickers */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={handleDrop}
                className={`rounded-2xl border-2 border-dashed p-6 text-center transition ${
                  dragOver
                    ? 'border-indigo-500 bg-indigo-50/60 dark:bg-neutral-800'
                    : 'border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/30'
                }`}
              >
                <input
                  ref={dirInputRef}
                  type="file"
                  multiple
                  {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
                  className="hidden"
                  onChange={(e) => handleDirectorySelected(e.target.files)}
                />
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => handleFilesSelected(e.target.files)}
                />

                {files.length === 0 ? (
                  <div className="space-y-3">
                    <HardDrive className="w-9 h-9 text-slate-400 dark:text-neutral-500 mx-auto" />
                    <div>
                      <p className="text-sm font-medium text-slate-800 dark:text-neutral-200">
                        Drop a mounted drive, folder, or disk image here
                      </p>
                      <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
                        Files are packed and encrypted in 1 MiB authenticated chunks locally — even multi-GB drives stream smoothly.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => dirInputRef.current?.click()}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium transition cursor-pointer"
                      >
                        <FolderOpen className="w-3.5 h-3.5" />
                        Select Drive / Folder
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => fileInputRef.current?.click()}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-xs font-medium transition cursor-pointer"
                      >
                        <FileUp className="w-3.5 h-3.5" />
                        Select Disk Image / Files
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3 text-left">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                          {files.length.toLocaleString()} file{files.length !== 1 ? 's' : ''} staged ({formatBytes(totalBytes)})
                        </div>
                        <div className="text-xs text-slate-500 dark:text-neutral-400">
                          Source: {sourceType} · Preserves full directory tree &amp; per-file SHA-256 digests
                        </div>
                      </div>
                      {!busy && (
                        <button
                          type="button"
                          onClick={() => setFiles([])}
                          className="text-xs font-medium text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                        >
                          Clear
                        </button>
                      )}
                    </div>
                    <div className="max-h-28 overflow-y-auto rounded-xl bg-white dark:bg-neutral-900 border border-slate-200/80 dark:border-neutral-800 divide-y divide-slate-100 dark:divide-neutral-800 text-xs font-mono">
                      {files.slice(0, 8).map((f, idx) => (
                        <div key={idx} className="px-3 py-1.5 flex items-center justify-between gap-3">
                          <span className="truncate text-slate-700 dark:text-neutral-300">{f.relPath}</span>
                          <span className="text-slate-400 dark:text-neutral-500 shrink-0">
                            {formatBytes(f.file.size)}
                          </span>
                        </div>
                      ))}
                      {files.length > 8 && (
                        <div className="px-3 py-1.5 text-slate-400 dark:text-neutral-500">
                          + {(files.length - 8).toLocaleString()} more files...
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* Encrypted Metadata Fields */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                    Drive Label <span className="normal-case text-emerald-600 dark:text-emerald-400">(E2E Encrypted)</span>
                  </label>
                  <input
                    type="text"
                    required
                    disabled={busy}
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    placeholder="e.g. Samsung T7 Cold Backup 2026"
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                    Encrypted Notes <span className="normal-case text-slate-400">(Optional)</span>
                  </label>
                  <input
                    type="text"
                    disabled={busy}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="e.g. Tax docs & SSH keys"
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700"
                  />
                </div>
              </div>

              {/* Embedded Key Slots Selector */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
                    Embedded Key Slots (Self-Contained .evlt Header)
                  </label>
                  <span className="text-[11px] text-slate-400 dark:text-neutral-500">
                    {effectiveSlotIds.length} of {activeSlots.length} active keys
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {activeSlots.map((slot) => {
                    const checked = effectiveSlotIds.includes(slot.slot_id);
                    const isRecovery = slot.slot_type === 'recovery_key';
                    return (
                      <label
                        key={slot.slot_id}
                        className={`flex items-center gap-2.5 p-2.5 rounded-xl border text-xs transition cursor-pointer ${
                          checked
                            ? 'border-indigo-300 dark:border-neutral-600 bg-indigo-50/50 dark:bg-neutral-800'
                            : 'border-slate-200/80 dark:border-neutral-800 opacity-65'
                        }`}
                      >
                        <input
                          type="checkbox"
                          disabled={busy}
                          checked={checked}
                          onChange={() => toggleSlot(slot.slot_id)}
                          className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600"
                        />
                        {isRecovery ? (
                          <KeyRound className="w-4 h-4 text-amber-500 shrink-0" />
                        ) : slot.slot_type === 'android_device_key' ? (
                          <Smartphone className="w-4 h-4 text-emerald-500 shrink-0" />
                        ) : (
                          <Usb className="w-4 h-4 text-indigo-500 dark:text-neutral-300 shrink-0" />
                        )}
                        <div className="min-w-0 flex-1">
                          <div className="font-medium text-slate-900 dark:text-neutral-100 truncate">
                            {slot.label}
                          </div>
                          <div className="font-mono text-[10px] text-slate-400 dark:text-neutral-500">
                            {shortFP(slot.key_fingerprint)}
                          </div>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              {/* Download & Retention Options */}
              <div className="rounded-xl border border-slate-200/80 dark:border-neutral-800 bg-slate-50/60 dark:bg-neutral-800/30 p-3.5 space-y-2.5 text-xs">
                <label className="flex items-center gap-2.5 text-slate-700 dark:text-neutral-300 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={downloadImmediately}
                    onChange={(e) => setDownloadImmediately(e.target.checked)}
                    className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600"
                  />
                  <Download className="w-3.5 h-3.5 text-indigo-500 dark:text-neutral-300 shrink-0" />
                  <span>Automatically download encrypted <code className="font-mono">.evlt</code> file once sealed</span>
                </label>
                <label className="flex items-center gap-2.5 text-slate-700 dark:text-neutral-300 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={autoShred}
                    onChange={(e) => {
                      setAutoShred(e.target.checked);
                      if (e.target.checked) setDownloadImmediately(true);
                    }}
                    className="rounded border-slate-300 dark:border-neutral-600 text-rose-600"
                  />
                  <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                  <span>
                    Zero-retention mode: cryptographically shred server copy immediately after download
                  </span>
                </label>
              </div>

              {/* Live Streaming Encryption Progress */}
              {busy && progress && (
                <div className="rounded-2xl border border-indigo-200 dark:border-neutral-700 bg-indigo-50/50 dark:bg-neutral-800/60 p-4 space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-indigo-900 dark:text-neutral-100 flex items-center gap-2">
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      {progress.phase === 'sealing'
                        ? 'Sealing header...'
                        : progress.phase === 'finalizing'
                          ? 'Verifying full SHA-256 & sealing...'
                          : `Encrypting & streaming chunk #${progress.chunksUploaded}...`}
                    </span>
                    <span className="font-mono text-indigo-700 dark:text-neutral-300">
                      {pct}% · {formatBytes(progress.bytesPerSec)}/s
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-indigo-100 dark:bg-neutral-900 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-indigo-600 dark:bg-neutral-200 transition-all duration-150"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-neutral-400">
                    <span className="truncate max-w-md">{progress.currentFile}</span>
                    <span className="shrink-0">
                      {progress.filesDone}/{progress.totalFiles} files
                    </span>
                  </div>
                </div>
              )}

              {/* Footer */}
              <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-neutral-800">
                <div className="inline-flex items-center gap-1.5 text-[11px] text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Plaintext never leaves browser</span>
                </div>
                <div className="flex items-center gap-2.5">
                  {busy ? (
                    <button
                      type="button"
                      onClick={handleAbort}
                      className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-sm font-medium cursor-pointer"
                    >
                      Abort &amp; Shred Partial
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={resetAndClose}
                        className="px-4 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-sm font-medium text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-800 cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        disabled={!vmk || files.length === 0}
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-45 text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
                      >
                        <Lock className="w-4 h-4" />
                        Encrypt &amp; Seal Drive
                      </button>
                    </>
                  )}
                </div>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
