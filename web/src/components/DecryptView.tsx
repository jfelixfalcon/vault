import { useEffect, useRef, useState } from 'react';
import {
  FileKey2,
  Upload,
  Usb,
  Smartphone,
  KeyRound,
  Unlock,
  CheckCircle2,
  Download,
  FolderOutput,
  FileArchive,
  AlertCircle,
  Loader2,
  Terminal,
  ShieldCheck,
  Search,
} from 'lucide-react';
import { formatBytes, shortFP } from '../api';
import { zeroize } from '../crypto/encoding';
import {
  buildDecryptedZipBlob,
  decryptEvltBlob,
  parseEvltHeaderFromBlob,
  type DecryptedFileEntry,
  type DecryptProgress,
} from '../crypto/evlt';
import { unwrapVMKWithRecoveryKey } from '../crypto/recovery';
import { unlockLocalArchiveWithYubiKey } from '../crypto/webauthn';
import type { ArchiveMetadata, ArchiveRecord, EvltHeader, ServerInfo } from '../types';

interface DecryptViewProps {
  vaultId: string;
  sessionVmk: Uint8Array | null;
  serverArchiveToInspect: ArchiveRecord | null;
  serverInfo: ServerInfo | null;
  onClearServerArchive: () => void;
}

export function DecryptView({
  vaultId,
  sessionVmk,
  serverArchiveToInspect,
  serverInfo,
  onClearServerArchive,
}: DecryptViewProps) {
  const [sourceBlob, setSourceBlob] = useState<Blob | null>(null);
  const [sourceName, setSourceName] = useState('');
  const [header, setHeader] = useState<EvltHeader | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<DecryptProgress | null>(null);
  const [error, setError] = useState('');

  const [result, setResult] = useState<{
    metadata: ArchiveMetadata;
    files: DecryptedFileEntry[];
    manifestSha256: string;
    chunksVerified: number;
    unlockedVia: string;
  } | null>(null);
  const [fileQuery, setFileQuery] = useState('');
  const [buildingZip, setBuildingZip] = useState(false);

  const inputRef = useRef<HTMLInputElement>(null);

  // If user clicked "Decrypt" on a vault-stored archive, fetch its ciphertext blob cleanly
  useEffect(() => {
    if (!serverArchiveToInspect) return;
    let active = true;
    setBusy(true);
    setError('');
    setResult(null);
    fetch(`/api/v1/archives/${encodeURIComponent(serverArchiveToInspect.id)}/download?mode=inspect`, {
      credentials: 'same-origin',
    })
      .then(async (res) => {
        if (!res.ok) throw new Error(`Failed to fetch encrypted archive (${res.status})`);
        return res.blob();
      })
      .then(async (blob) => {
        if (!active) return;
        const parsed = await parseEvltHeaderFromBlob(blob);
        setSourceBlob(blob);
        setSourceName(`vault-${serverArchiveToInspect.id.slice(0, 8)}.evlt`);
        setHeader(parsed.header);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load archive');
      })
      .finally(() => {
        if (active) setBusy(false);
      });
    return () => {
      active = false;
    };
  }, [serverArchiveToInspect]);

  async function loadLocalFile(file: File) {
    setError('');
    setResult(null);
    onClearServerArchive();
    try {
      const parsed = await parseEvltHeaderFromBlob(file);
      setSourceBlob(file);
      setSourceName(file.name);
      setHeader(parsed.header);
    } catch (err) {
      setSourceBlob(null);
      setHeader(null);
      setError(err instanceof Error ? err.message : 'Invalid .evlt file');
    }
  }

  async function runDecryptWithVMK(
    vmk: Uint8Array,
    unlockedVia: string,
    shouldZeroizeVmk: boolean,
    extractToDir: boolean
  ) {
    if (!sourceBlob) return;
    setError('');
    setBusy(true);
    try {
      let dirHandle: FileSystemDirectoryHandle | null = null;
      if (extractToDir) {
        const picker = (
          window as Window & {
            showDirectoryPicker?: (o?: { mode?: string }) => Promise<FileSystemDirectoryHandle>;
          }
        ).showDirectoryPicker;
        if (!picker) {
          throw new Error(
            'Direct folder extraction requires a Chromium browser with File System Access API. Use standard decrypt + Download .zip instead.'
          );
        }
        dirHandle = await picker({ mode: 'readwrite' });
      }
      const res = await decryptEvltBlob({
        blob: sourceBlob,
        vmk,
        onProgress: setProgress,
        extractToDirHandle: dirHandle,
      });
      setResult({
        metadata: res.metadata,
        files: res.files,
        manifestSha256: res.manifestSha256,
        chunksVerified: res.chunksVerified,
        unlockedVia,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decryption failed');
    } finally {
      if (shouldZeroizeVmk) zeroize(vmk);
      setBusy(false);
    }
  }

  async function handleDecryptSession(extractToDir = false) {
    if (!sessionVmk || !header) return;
    await runDecryptWithVMK(sessionVmk, 'Active Vault Session', false, extractToDir);
  }

  async function handleDecryptYubiKey(extractToDir = false) {
    if (!header) return;
    setError('');
    setBusy(true);
    try {
      const { vmk, slot } = await unlockLocalArchiveWithYubiKey(header);
      await runDecryptWithVMK(vmk, `YubiKey PRF (${slot.label})`, true, extractToDir);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'YubiKey unlock failed');
      setBusy(false);
    }
  }

  async function handleDecryptRecoveryKey(e: React.FormEvent, extractToDir = false) {
    e.preventDefault();
    if (!header) return;
    setError('');
    setBusy(true);
    try {
      const { vmk, slot } = await unwrapVMKWithRecoveryKey(
        header.key_slots,
        header.vault_id,
        recoveryKeyInput
      );
      setRecoveryKeyInput('');
      await runDecryptWithVMK(
        vmk,
        `Printable Recovery Key (${shortFP(slot.key_fingerprint)})`,
        true,
        extractToDir
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery key decryption failed');
      setBusy(false);
    }
  }

  function downloadSingleFile(entry: DecryptedFileEntry) {
    if (!entry.blob) return;
    const url = URL.createObjectURL(entry.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = entry.path.split('/').pop() || 'file';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async function handleDownloadZip() {
    if (!result) return;
    setBuildingZip(true);
    try {
      const zip = await buildDecryptedZipBlob(result.files);
      const url = URL.createObjectURL(zip);
      const a = document.createElement('a');
      a.href = url;
      const safeName = (result.metadata.label || 'restored-drive').replace(/[^a-zA-Z0-9._-]+/g, '_');
      a.download = `${safeName}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } finally {
      setBuildingZip(false);
    }
  }

  const supportsDirPicker =
    typeof window !== 'undefined' &&
    typeof (window as Window & { showDirectoryPicker?: unknown }).showDirectoryPicker === 'function';

  const canUseSession = Boolean(sessionVmk && header && header.vault_id === vaultId);
  const hasPrfSlot = Boolean(header?.key_slots.some((s) => s.slot_type === 'yubikey_prf'));

  const filteredFiles = (result?.files ?? []).filter(
    (f) => !fileQuery.trim() || f.path.toLowerCase().includes(fileQuery.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
          Local Offline Decryptor
        </h2>
        <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
          Decrypt any downloaded <code className="font-mono text-xs">.evlt</code> drive archive 100% locally inside your browser — zero bytes are uploaded.
        </p>
      </div>

      {error && (
        <div className="rounded-2xl border border-rose-200 dark:border-rose-500/30 bg-rose-50/80 dark:bg-rose-500/10 p-4 flex items-start gap-2.5 text-xs text-rose-700 dark:text-rose-300">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragOver(false);
          const f = e.dataTransfer.files?.[0];
          if (f) loadLocalFile(f);
        }}
        className={`bg-white dark:bg-neutral-900 rounded-2xl border-2 border-dashed p-8 text-center transition shadow-2xs ${
          dragOver
            ? 'border-indigo-500 bg-indigo-50/50 dark:bg-neutral-800'
            : 'border-slate-200 dark:border-neutral-800'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".evlt,application/octet-stream"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) loadLocalFile(f);
          }}
        />
        <FileKey2 className="w-9 h-9 text-indigo-500 dark:text-neutral-400 mx-auto mb-3" />
        <p className="text-sm font-medium text-slate-800 dark:text-neutral-200">
          {sourceName ? `Loaded: ${sourceName} (${formatBytes(sourceBlob?.size ?? 0)})` : 'Drop a downloaded .evlt archive here to inspect & decrypt locally'}
        </p>
        <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1">
          Works completely client-side with your YubiKey or Printed Fallback Recovery Key — even for archives saved on cold-storage drives.
        </p>
        <button
          type="button"
          onClick={() => inputRef.current?.click()}
          className="mt-4 inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
        >
          <Upload className="w-3.5 h-3.5" />
          {sourceName ? 'Choose Another .evlt File' : 'Select .evlt File'}
        </button>
      </div>

      {/* Parsed Header & Unlock Controls */}
      {header && !result && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Header Inspection */}
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 space-y-4 shadow-2xs">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                Container Header (Authenticated)
              </h3>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-mono bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                EVLT v{header.version}
              </span>
            </div>
            <div className="space-y-2 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 dark:text-neutral-500">Cipher Suite</span>
                <span className="text-slate-800 dark:text-neutral-200">{header.cipher}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 dark:text-neutral-500">Archive ID</span>
                <span className="text-slate-800 dark:text-neutral-200">{header.archive_id}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 dark:text-neutral-500">Chunk Size</span>
                <span className="text-slate-800 dark:text-neutral-200">{formatBytes(header.chunk_size)}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 dark:text-neutral-500">Created</span>
                <span className="text-slate-800 dark:text-neutral-200">
                  {new Date(header.created_at).toLocaleString()}
                </span>
              </div>
            </div>
            <div className="pt-3 border-t border-slate-100 dark:border-neutral-800 space-y-2">
              <div className="text-[11px] uppercase tracking-wider font-medium text-slate-400 dark:text-neutral-500">
                Embedded Key Slots ({header.key_slots.length})
              </div>
              <div className="space-y-1.5">
                {header.key_slots.map((s) => (
                  <div
                    key={s.slot_id}
                    className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-neutral-800/60 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {s.slot_type === 'recovery_key' ? (
                        <KeyRound className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                      ) : s.slot_type === 'android_device_key' ? (
                        <Smartphone className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                      ) : (
                        <Usb className="w-3.5 h-3.5 text-indigo-500 dark:text-neutral-300 shrink-0" />
                      )}
                      <span className="font-medium text-slate-800 dark:text-neutral-200 truncate">
                        {s.label}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] text-slate-400 dark:text-neutral-500 shrink-0">
                      {shortFP(s.key_fingerprint)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Unlock Methods */}
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 space-y-4 shadow-2xs">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Unlock &amp; Decrypt Archive
            </h3>

            {busy && progress && (
              <div className="rounded-xl bg-indigo-50/70 dark:bg-neutral-800 p-3.5 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 font-medium text-indigo-900 dark:text-neutral-100">
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    Decrypting chunk #{progress.chunksDecrypted}…
                  </span>
                  <span className="font-mono text-indigo-700 dark:text-neutral-300">
                    {progress.totalBytes > 0
                      ? Math.round((progress.bytesProcessed / progress.totalBytes) * 100)
                      : 0}
                    %
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-neutral-400 truncate">
                  {progress.currentFile}
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              {canUseSession && (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleDecryptSession(false)}
                    className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-50 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                  >
                    <Unlock className="w-4 h-4" />
                    Decrypt with Active Vault Session
                  </button>
                  {supportsDirPicker && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleDecryptSession(true)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-neutral-700 hover:bg-slate-50 dark:hover:bg-neutral-800 text-xs font-medium text-slate-700 dark:text-neutral-200 cursor-pointer"
                    >
                      <FolderOutput className="w-4 h-4" />
                      Extract to Folder
                    </button>
                  )}
                </div>
              )}

              {hasPrfSlot && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleDecryptYubiKey(false)}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700 disabled:opacity-50 text-slate-800 dark:text-neutral-100 text-xs font-medium cursor-pointer"
                >
                  <Usb className="w-4 h-4 text-indigo-500 dark:text-neutral-300" />
                  Tap YubiKey (Direct CTAP2 PRF Unlock)
                </button>
              )}

              <div className="relative flex items-center py-1">
                <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
                <span className="shrink mx-3 text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                  or printed fallback recovery key
                </span>
                <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
              </div>

              <form onSubmit={(e) => handleDecryptRecoveryKey(e, false)} className="space-y-3">
                <textarea
                  rows={2}
                  required
                  value={recoveryKeyInput}
                  onChange={(e) => setRecoveryKeyInput(e.target.value)}
                  placeholder="EVK1-XXXX-XXXX-XXXX-..."
                  className="w-full font-mono uppercase rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3 py-2 text-xs text-slate-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700"
                />
                <button
                  type="submit"
                  disabled={busy || !recoveryKeyInput.trim()}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 dark:bg-neutral-800 dark:hover:bg-neutral-700 disabled:opacity-50 text-white text-xs font-medium cursor-pointer"
                >
                  {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                  Decrypt Offline with Recovery Key
                </button>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* Decrypted File Tree */}
      {result && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  {result.metadata.label}
                </h3>
                <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                  {result.chunksVerified} GCM chunks + {result.files.length} SHA-256 verified
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-neutral-400 font-mono">
                Unlocked via {result.unlockedVia} · Manifest {result.manifestSha256.slice(0, 20)}…
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {result.files.some((f) => f.blob) && (
                <button
                  type="button"
                  disabled={buildingZip}
                  onClick={handleDownloadZip}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  {buildingZip ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <FileArchive className="w-3.5 h-3.5" />
                  )}
                  Download All as .zip
                </button>
              )}
              <button
                type="button"
                onClick={() => setResult(null)}
                className="px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs font-medium text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-800 cursor-pointer"
              >
                Close &amp; Wipe Memory
              </button>
            </div>
          </div>

          <div className="px-5 py-3 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between gap-4">
            <div className="relative w-full sm:w-72">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={fileQuery}
                onChange={(e) => setFileQuery(e.target.value)}
                placeholder="Filter decrypted files..."
                className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-neutral-700 bg-slate-50 dark:bg-neutral-800 text-xs text-slate-900 dark:text-neutral-100 focus:outline-none"
              />
            </div>
            <span className="text-xs font-mono text-slate-500 dark:text-neutral-400 shrink-0">
              {formatBytes(result.metadata.total_bytes)} total
            </span>
          </div>

          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                  <th className="py-2.5 px-5">File Path</th>
                  <th className="py-2.5 px-3">Size</th>
                  <th className="py-2.5 px-3">Verified SHA-256</th>
                  <th className="py-2.5 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80">
                {filteredFiles.map((f) => (
                  <tr key={f.path} className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50">
                    <td className="py-2.5 px-5 font-mono text-slate-800 dark:text-neutral-200">
                      {f.path}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500 dark:text-neutral-400 whitespace-nowrap">
                      {formatBytes(f.size)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        {f.sha256.slice(0, 14)}…
                      </span>
                    </td>
                    <td className="py-2.5 px-5 text-right">
                      {f.writtenToDisk ? (
                        <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                          Extracted to disk
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => downloadSingleFile(f)}
                          className="inline-flex items-center gap-1 text-indigo-600 dark:text-neutral-200 hover:underline font-medium cursor-pointer"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Save
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Standalone Offline CLI Card */}
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 space-y-3 shadow-2xs">
        <div className="flex items-center gap-2">
          <Terminal className="w-4 h-4 text-slate-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
            Zero-Dependency Offline CLI Recovery (<code className="font-mono">vault-cli</code>)
          </h3>
        </div>
        <p className="text-xs text-slate-500 dark:text-neutral-400">
          Every downloaded <code className="font-mono">.evlt</code> container embeds its own encrypted key slots. Even years from now without this server or browser, decrypt your drives on Linux, macOS, or Windows with your Printed Fallback Recovery Key:
        </p>
        <pre className="rounded-xl bg-slate-950 text-slate-100 p-3.5 text-xs font-mono overflow-x-auto">
{`# Inspect header & key slots without unlocking
vault-cli inspect vault-backup.evlt

# Verify every AES-256-GCM chunk & per-file SHA-256 without writing plaintext
vault-cli verify --file vault-backup.evlt

# Decrypt entire drive back to disk with path-traversal protection
vault-cli decrypt --file vault-backup.evlt --out ./restored-drive`}
        </pre>
        {serverInfo?.available_cli_binaries && serverInfo.available_cli_binaries.length > 0 && (
          <div className="flex flex-wrap gap-2 pt-1">
            {serverInfo.available_cli_binaries.map((bin) => (
              <a
                key={bin}
                href={`/downloads/cli/${encodeURIComponent(bin)}`}
                download={bin}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-neutral-700 hover:bg-slate-50 dark:hover:bg-neutral-800 text-xs font-mono text-slate-700 dark:text-neutral-200 transition"
              >
                <Download className="w-3.5 h-3.5" />
                {bin}
              </a>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
