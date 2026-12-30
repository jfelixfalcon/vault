import {
  ShieldCheck,
  HardDrive,
  Usb,
  KeyRound,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Lock,
  Unlock,
  Download,
  FileKey2,
} from 'lucide-react';
import { formatBytes, formatRelativeTime, shortFP } from '../api';
import type {
  ArchiveMetadata,
  ArchiveRecord,
  AuditEvent,
  DashboardSummary,
  KeySlotRecord,
} from '../types';

interface DashboardViewProps {
  summary: DashboardSummary | null;
  archives: ArchiveRecord[];
  decryptedMeta: Record<string, ArchiveMetadata>;
  keySlots: KeySlotRecord[];
  audit: AuditEvent[];
  vaultUnlocked: boolean;
  onNavigate: (tab: 'archives' | 'decrypt' | 'keys' | 'audit') => void;
  onOpenEncrypt: () => void;
  onOpenUnlock: () => void;
}

export function DashboardView({
  summary,
  archives,
  decryptedMeta,
  keySlots,
  audit,
  vaultUnlocked,
  onNavigate,
  onOpenEncrypt,
  onOpenUnlock,
}: DashboardViewProps) {
  const initialized = summary?.vault_initialized ?? false;
  const totalArchives = summary?.total_archives ?? archives.length;
  const verifiedArchives = summary?.verified_archives ?? 0;
  const verifiedPct = totalArchives > 0 ? Math.round((verifiedArchives / totalArchives) * 100) : 100;

  const activeRecovery = keySlots.find((s) => !s.revoked && s.slot_type === 'recovery_key');
  const activeYubiKeys = keySlots.filter(
    (s) => !s.revoked && (s.slot_type === 'yubikey_prf' || s.slot_type === 'yubikey_gate_passphrase')
  );
  const activeAndroidKeys = keySlots.filter(
    (s) => !s.revoked && s.slot_type === 'android_device_key'
  );
  const totalHardwareKeys =
    (summary?.active_yubikeys ?? activeYubiKeys.length) +
    (summary?.active_android_keys ?? activeAndroidKeys.length);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Vault Overview
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Zero-knowledge client-side encrypted drive storage with YubiKey FIDO2 &amp; printable recovery keys.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onNavigate('decrypt')}
            className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-sm font-medium shadow-2xs transition cursor-pointer"
          >
            Local Decryptor
          </button>
          {initialized ? (
            <button
              onClick={vaultUnlocked ? onOpenEncrypt : onOpenUnlock}
              className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
            >
              {vaultUnlocked ? '+ Encrypt Drive' : 'Unlock Vault'}
            </button>
          ) : (
            <button
              onClick={() => onNavigate('keys')}
              className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
            >
              Initialize Vault Keys
            </button>
          )}
        </div>
      </div>

      {/* Actionable Security Posture Banners */}
      {!initialized ? (
        <div className="rounded-2xl border border-indigo-200 dark:border-neutral-700 bg-indigo-50/70 dark:bg-neutral-900 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <KeyRound className="w-5 h-5 text-indigo-600 dark:text-neutral-200 mt-0.5 shrink-0" />
            <div className="text-sm">
              <p className="font-medium text-indigo-950 dark:text-neutral-100">
                Complete Zero-Knowledge Key Setup
              </p>
              <p className="text-indigo-800/90 dark:text-neutral-400 text-xs mt-0.5">
                Generate your 256-bit Vault Master Key inside your browser, print your Emergency Fallback Recovery Kit, and enroll your YubiKey(s).
              </p>
            </div>
          </div>
          <button
            onClick={() => onNavigate('keys')}
            className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium shrink-0 cursor-pointer"
          >
            Start Key Setup
          </button>
        </div>
      ) : activeYubiKeys.length === 0 && activeAndroidKeys.length === 0 ? (
        <div className="rounded-2xl border border-amber-200 dark:border-amber-500/30 bg-amber-50/80 dark:bg-amber-500/10 p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="flex-1 text-sm">
            <p className="font-medium text-amber-900 dark:text-amber-200">
              No hardware key enrolled yet
            </p>
            <p className="text-amber-700 dark:text-amber-300/90 text-xs mt-0.5">
              Enroll a YubiKey or your Android phone (StrongBox/TEE biometrics) for hardware-backed encryption and single-tap vault unlock.
            </p>
          </div>
          <button
            onClick={() => onNavigate('keys')}
            className="text-xs font-medium text-amber-800 dark:text-amber-300 hover:text-amber-950 dark:hover:text-amber-100 underline shrink-0 cursor-pointer"
          >
            Enroll Key
          </button>
        </div>
      ) : !vaultUnlocked ? (
        <div className="rounded-2xl border border-slate-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 p-4 flex items-center justify-between gap-3 shadow-2xs">
          <div className="flex items-center gap-3 text-sm">
            <span className="p-2 rounded-xl bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400">
              <Lock className="w-4 h-4" />
            </span>
            <div>
              <p className="font-medium text-slate-900 dark:text-neutral-100">
                Vault Locked — Master Key Wiped From Memory
              </p>
              <p className="text-xs text-slate-500 dark:text-neutral-400">
                Encrypted archive names stay hidden until you tap your YubiKey or enter your Recovery Key.
              </p>
            </div>
          </div>
          <button
            onClick={onOpenUnlock}
            className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium shrink-0 cursor-pointer"
          >
            Unlock
          </button>
        </div>
      ) : null}

      {/* KPI Cards (Exact Truster 4-card grid) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Encrypted Drives
            </span>
            <span className="p-2 rounded-xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-300">
              <HardDrive className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {totalArchives}
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">
              {formatBytes(summary?.total_ciphertext_bytes ?? 0)} stored
            </span>
          </div>
          <div className="mt-3 h-1.5 w-full rounded-full bg-slate-100 dark:bg-neutral-800 overflow-hidden">
            <div
              className="h-full rounded-full bg-emerald-500 transition-all duration-500"
              style={{ width: `${verifiedPct}%` }}
            />
          </div>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Hardware Keys
            </span>
            <span className="p-2 rounded-xl bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <Usb className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {totalHardwareKeys}
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">enrolled</span>
          </div>
          <p className="mt-2.5 text-xs text-slate-400 dark:text-neutral-500">
            {summary?.active_yubikeys ?? activeYubiKeys.length} YubiKey · {summary?.active_android_keys ?? activeAndroidKeys.length} Android HSM
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Fallback Kit
            </span>
            <span
              className={`p-2 rounded-xl ${
                activeRecovery
                  ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  : 'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400'
              }`}
            >
              <KeyRound className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {activeRecovery ? (activeRecovery.recovery_verified ? 'Verified' : 'Active') : 'None'}
            </span>
          </div>
          <p className="mt-2.5 text-xs font-mono text-slate-400 dark:text-neutral-500 truncate">
            {activeRecovery ? `FP ${shortFP(activeRecovery.key_fingerprint)}` : 'Not initialized'}
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Security Posture
            </span>
            <span
              className={`p-2 rounded-xl ${
                summary?.audit_chain_valid !== false
                  ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  : 'bg-rose-50 dark:bg-rose-500/15 text-rose-600 dark:text-rose-400'
              }`}
            >
              <ShieldCheck className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {vaultUnlocked ? 'Unlocked' : 'Locked'}
            </span>
            {vaultUnlocked ? (
              <Unlock className="w-4 h-4 text-emerald-500" />
            ) : (
              <Lock className="w-4 h-4 text-slate-400" />
            )}
          </div>
          <p className="mt-2.5 text-xs text-slate-400 dark:text-neutral-500">
            Audit chain {summary?.audit_chain_valid !== false ? 'verified' : 'BROKEN'} · 0 plaintext on disk
          </p>
        </div>
      </div>

      {/* Main two-column area */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Encrypted Drives */}
        <div className="lg:col-span-2 bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FileKey2 className="w-4 h-4 text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                Encrypted Drive Containers (.evlt)
              </h3>
            </div>
            <button
              onClick={() => onNavigate('archives')}
              className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 dark:text-neutral-300 hover:text-indigo-800 dark:hover:text-white cursor-pointer"
            >
              View all <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {archives.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                No encrypted drives stored yet
              </p>
              <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1 max-w-md mx-auto">
                Select any mounted USB drive, folder, or disk image. Your browser encrypts it chunk-by-chunk before uploading and produces a self-contained downloadable <code className="font-mono">.evlt</code> container.
              </p>
              <button
                onClick={initialized ? (vaultUnlocked ? onOpenEncrypt : onOpenUnlock) : () => onNavigate('keys')}
                className="mt-4 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium transition cursor-pointer"
              >
                {!initialized
                  ? 'Initialize Vault Keys First'
                  : vaultUnlocked
                    ? 'Encrypt First Drive'
                    : 'Unlock Vault to Encrypt'}
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] font-medium uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                    <th className="py-3 px-5">Encrypted Drive</th>
                    <th className="py-3 px-3">Ciphertext</th>
                    <th className="py-3 px-3">Integrity</th>
                    <th className="py-3 px-3">Created</th>
                    <th className="py-3 px-5 text-right">Download</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80 text-sm">
                  {archives.slice(0, 8).map((arc) => {
                    const meta = decryptedMeta[arc.id];
                    return (
                      <tr
                        key={arc.id}
                        className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50 transition"
                      >
                        <td className="py-3 px-5">
                          <div className="font-medium text-slate-900 dark:text-neutral-100 flex items-center gap-1.5">
                            {meta ? (
                              <span>{meta.label}</span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-slate-500 dark:text-neutral-400 font-mono text-xs">
                                <Lock className="w-3 h-3" />
                                vault-{arc.id.slice(0, 8)}.evlt
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-slate-400 dark:text-neutral-500 font-mono">
                            {meta
                              ? `${meta.file_count.toLocaleString()} files · ${arc.chunk_count} chunks`
                              : `${arc.chunk_count} AES-256-GCM chunks · SHA256 ${arc.ciphertext_sha256.slice(0, 12)}…`}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-xs font-mono text-slate-700 dark:text-neutral-300">
                          {formatBytes(arc.ciphertext_size)}
                        </td>
                        <td className="py-3 px-3">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                            <CheckCircle2 className="w-3 h-3" />
                            Sealed
                          </span>
                        </td>
                        <td className="py-3 px-3 text-xs text-slate-500 dark:text-neutral-400">
                          {formatRelativeTime(arc.created_at)}
                        </td>
                        <td className="py-3 px-5 text-right">
                          <a
                            href={`/api/v1/archives/${encodeURIComponent(arc.id)}/download`}
                            download={`vault-${arc.id.slice(0, 8)}.evlt`}
                            title="Download self-contained encrypted .evlt container"
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-neutral-700 hover:bg-slate-100 dark:hover:bg-neutral-800 text-xs font-medium text-slate-700 dark:text-neutral-200 transition"
                          >
                            <Download className="w-3.5 h-3.5" />
                            .evlt
                          </a>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent Activity */}
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Recent Activity
            </h3>
            <button
              onClick={() => onNavigate('audit')}
              className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 dark:text-neutral-300 hover:text-indigo-800 dark:hover:text-white cursor-pointer"
            >
              Audit chain <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-neutral-800/80 max-h-96 overflow-y-auto">
            {audit.length === 0 ? (
              <p className="p-6 text-xs text-slate-400 dark:text-neutral-500 text-center">
                No audit events recorded yet.
              </p>
            ) : (
              audit.slice(0, 8).map((ev) => (
                <div key={ev.id} className="px-5 py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-slate-700 dark:text-neutral-200">
                      {ev.action}
                    </span>
                    <span className="text-slate-400 dark:text-neutral-500 shrink-0">
                      {formatRelativeTime(ev.created_at)}
                    </span>
                  </div>
                  <p className="text-slate-600 dark:text-neutral-400 mt-0.5 truncate">
                    {ev.target_name || ev.actor}
                    {ev.details ? ` — ${ev.details}` : ''}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
