import { useState } from 'react';
import {
  Plus,
  HardDrive,
  Download,
  Lock,
  Unlock,
  CheckCircle2,
  ShieldCheck,
  RefreshCw,
  Flame,
  Copy,
  Check,
  FolderSearch,
  AlertCircle,
  Loader2,
} from 'lucide-react';
import { api, formatBytes, formatRelativeTime } from '../api';
import type { ArchiveMetadata, ArchiveRecord, KeySlotRecord } from '../types';

interface ArchivesViewProps {
  vaultInitialized: boolean;
  vaultUnlocked: boolean;
  archives: ArchiveRecord[];
  decryptedMeta: Record<string, ArchiveMetadata>;
  keySlots: KeySlotRecord[];
  onRefresh: () => void;
  onOpenEncrypt: () => void;
  onOpenUnlock: () => void;
  onInspectArchive: (archive: ArchiveRecord) => void;
  onGoToKeys: () => void;
}

export function ArchivesView({
  vaultInitialized,
  vaultUnlocked,
  archives,
  decryptedMeta,
  keySlots,
  onRefresh,
  onOpenEncrypt,
  onOpenUnlock,
  onInspectArchive,
  onGoToKeys,
}: ArchivesViewProps) {
  const [busyId, setBusyId] = useState('');
  const [copiedId, setCopiedId] = useState('');
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  const activeSlots = keySlots.filter((s) => !s.revoked);

  function copySHA(id: string, sha: string) {
    navigator.clipboard.writeText(sha);
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1800);
  }

  async function handleVerify(arc: ArchiveRecord) {
    setBusyId(arc.id);
    setBanner(null);
    try {
      const res = await api.verifyArchive(arc.id);
      if (res.valid) {
        setBanner({
          type: 'ok',
          msg: `Integrity verified for vault-${arc.id.slice(0, 8)}.evlt (${res.chunks_verified} chunks · SHA-256 matches exactly).`,
        });
      } else {
        setBanner({
          type: 'err',
          msg: `INTEGRITY FAILURE on vault-${arc.id.slice(0, 8)}.evlt! Expected ${res.expected_sha256.slice(0, 16)}…, got ${res.computed_sha256.slice(0, 16)}….`,
        });
      }
      onRefresh();
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Bit-rot verification failed',
      });
    } finally {
      setBusyId('');
    }
  }

  async function handleReseal(arc: ArchiveRecord) {
    setBusyId(arc.id);
    setBanner(null);
    try {
      await api.resealArchive(arc.id);
      setBanner({
        type: 'ok',
        msg: `Re-sealed header of vault-${arc.id.slice(0, 8)}.evlt with ${activeSlots.length} active key slots (zero re-encryption required).`,
      });
      onRefresh();
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to re-seal archive header',
      });
    } finally {
      setBusyId('');
    }
  }

  async function handleShred(arc: ArchiveRecord) {
    const label = decryptedMeta[arc.id]?.label || `vault-${arc.id.slice(0, 8)}.evlt`;
    if (
      !confirm(
        `Cryptographically shred "${label}"?\n\nThe server will overwrite all ${formatBytes(arc.ciphertext_size)} of ciphertext with CSPRNG bytes and permanently delete it. Make sure you have already downloaded and saved your .evlt backup if needed.`
      )
    ) {
      return;
    }
    setBusyId(arc.id);
    setBanner(null);
    try {
      await api.shredArchive(arc.id);
      setBanner({ type: 'ok', msg: `Cryptographically shredded "${label}".` });
      onRefresh();
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to shred archive',
      });
    } finally {
      setBusyId('');
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Encrypted Drives
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Self-contained <code className="font-mono text-xs">.evlt</code> AES-256-GCM containers ready for cold-storage download or in-browser restoration.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {!vaultUnlocked && vaultInitialized && (
            <button
              onClick={onOpenUnlock}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-sm font-medium whitespace-nowrap transition cursor-pointer"
            >
              <Unlock className="w-4 h-4" />
              Unlock Labels
            </button>
          )}
          <button
            onClick={vaultInitialized ? (vaultUnlocked ? onOpenEncrypt : onOpenUnlock) : onGoToKeys}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium whitespace-nowrap shadow-2xs transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Encrypt Drive
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`rounded-2xl border p-4 flex items-center gap-2.5 text-xs ${
            banner.type === 'ok'
              ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/80 dark:bg-emerald-500/10 text-emerald-800 dark:text-emerald-300'
              : 'border-rose-200 dark:border-rose-500/30 bg-rose-50/80 dark:bg-rose-500/10 text-rose-800 dark:text-rose-300'
          }`}
        >
          {banner.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0" />
          )}
          <span>{banner.msg}</span>
        </div>
      )}

      {archives.length === 0 ? (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-12 text-center shadow-2xs">
          <HardDrive className="w-9 h-9 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
          <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
            No encrypted drive containers yet
          </p>
          <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1 max-w-md mx-auto">
            Upload a mounted USB drive, folder, or raw disk image. Everything is encrypted in-browser with AES-256-GCM before a single byte leaves your machine.
          </p>
          <button
            onClick={vaultInitialized ? (vaultUnlocked ? onOpenEncrypt : onOpenUnlock) : onGoToKeys}
            className="mt-4 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            {vaultInitialized ? 'Encrypt First Drive' : 'Initialize Vault Keys'}
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {archives.map((arc) => {
            const meta = decryptedMeta[arc.id];
            const isBusy = busyId === arc.id;
            const activeIds = new Set(activeSlots.map((s) => s.slot_id));
            const slotsOutOfSync =
              arc.key_slot_ids.length !== activeSlots.length ||
              arc.key_slot_ids.some((id) => !activeIds.has(id));

            return (
              <div
                key={arc.id}
                className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs flex flex-col justify-between gap-4"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {meta ? (
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100 truncate">
                            {meta.label}
                          </h3>
                        ) : (
                          <h3 className="text-sm font-mono font-semibold text-slate-600 dark:text-neutral-300 flex items-center gap-1.5">
                            <Lock className="w-3.5 h-3.5 text-amber-500" />
                            vault-{arc.id.slice(0, 8)}.evlt
                          </h3>
                        )}
                      </div>
                      {meta?.notes ? (
                        <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5 truncate">
                          {meta.notes}
                        </p>
                      ) : !meta ? (
                        <p className="text-xs text-slate-400 dark:text-neutral-500 mt-0.5">
                          Unlock vault to decrypt drive name &amp; file count
                        </p>
                      ) : null}
                    </div>
                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30 shrink-0">
                      <ShieldCheck className="w-3 h-3" />
                      EVLT v1
                    </span>
                  </div>

                  {/* Metadata stats */}
                  <div className="grid grid-cols-3 gap-2 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800 p-3 text-xs">
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                        Ciphertext
                      </div>
                      <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                        {formatBytes(arc.ciphertext_size)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                        Contents
                      </div>
                      <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                        {meta ? `${meta.file_count} files` : `${arc.chunk_count} chunks`}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                        Key Slots
                      </div>
                      <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                        {arc.key_slot_ids.length} embedded
                      </div>
                    </div>
                  </div>

                  {/* SHA-256 Fingerprint */}
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-neutral-400">
                    <span className="truncate" title={arc.ciphertext_sha256}>
                      SHA-256: {arc.ciphertext_sha256.slice(0, 24)}…
                    </span>
                    <button
                      type="button"
                      onClick={() => copySHA(arc.id, arc.ciphertext_sha256)}
                      className="inline-flex items-center gap-1 text-slate-400 hover:text-indigo-600 dark:hover:text-neutral-200 shrink-0 cursor-pointer"
                    >
                      {copiedId === arc.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      {copiedId === arc.id ? 'Copied' : 'Copy'}
                    </button>
                  </div>

                  {slotsOutOfSync && activeSlots.length > 0 && (
                    <div className="rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 px-3 py-2 flex items-center justify-between gap-2 text-[11px] text-amber-800 dark:text-amber-300">
                      <span>Key slots changed since sealing. Re-seal header to sync new YubiKeys/Recovery Kit.</span>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleReseal(arc)}
                        className="font-semibold underline shrink-0 cursor-pointer"
                      >
                        Re-seal
                      </button>
                    </div>
                  )}

                  <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-neutral-500">
                    <span>Sealed {formatRelativeTime(arc.created_at)}</span>
                    <span>
                      {arc.verified_at ? `Verified ${formatRelativeTime(arc.verified_at)}` : 'Unverified'} ·{' '}
                      {arc.download_count} download{arc.download_count !== 1 ? 's' : ''}
                    </span>
                  </div>
                </div>

                {/* Action Bar */}
                <div className="pt-3 border-t border-slate-100 dark:border-neutral-800 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <a
                      href={`/api/v1/archives/${encodeURIComponent(arc.id)}/download`}
                      download={`vault-${arc.id.slice(0, 8)}.evlt`}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium transition"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download .evlt
                    </a>
                    <button
                      type="button"
                      onClick={() => onInspectArchive(arc)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-xs font-medium transition cursor-pointer"
                    >
                      <FolderSearch className="w-3.5 h-3.5" />
                      Decrypt
                    </button>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={isBusy}
                      title="Verify ciphertext SHA-256 bit-rot check"
                      onClick={() => handleVerify(arc)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 hover:bg-slate-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                    >
                      {isBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckCircle2 className="w-4 h-4" />}
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      title="Re-seal header with current active YubiKeys & Recovery Key"
                      onClick={() => handleReseal(arc)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-indigo-600 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                    >
                      <RefreshCw className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      title="Cryptographically shred archive from server"
                      onClick={() => handleShred(arc)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition cursor-pointer"
                    >
                      <Flame className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
