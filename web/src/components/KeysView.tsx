import { useMemo, useState } from 'react';
import {
  Usb,
  Smartphone,
  KeyRound,
  Plus,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  AlertTriangle,
  Trash2,
  Lock,
  Unlock,
  RefreshCw,
  Loader2,
  FlaskConical,
  Sparkles,
  Printer,
} from 'lucide-react';
import { api, formatRelativeTime, shortFP } from '../api';
import { generateUUID, randomBytes, zeroize } from '../crypto/encoding';
import { computeVMKCheck, verifyVMKCheck } from '../crypto/evlt';
import {
  createRecoveryKeySlot,
  DEFAULT_PBKDF2_ITERATIONS,
  generateRecoveryKey,
  unwrapVMKWithRecoveryKey,
} from '../crypto/recovery';
import {
  completeHardwareGatedEnrollment,
  detectWebAuthnCapabilities,
  enrollYubiKey,
  type PendingHardwareGateEnrollment,
} from '../crypto/webauthn';
import type { KeySlot, KeySlotRecord, VaultState } from '../types';
import { RecoveryKitPrintModal } from './RecoveryKitPrintModal';

interface KeysViewProps {
  vault: VaultState | null;
  keySlots: KeySlotRecord[];
  vmk: Uint8Array | null;
  unlockedByLabel: string;
  onUnlocked: (vmk: Uint8Array<ArrayBuffer>, label: string) => void;
  onLockVault: () => void;
  onOpenUnlock: () => void;
  onRefresh: () => void;
}

export function KeysView({
  vault,
  keySlots,
  vmk,
  unlockedByLabel,
  onUnlocked,
  onLockVault,
  onOpenUnlock,
  onRefresh,
}: KeysViewProps) {
  const caps = useMemo(() => detectWebAuthnCapabilities(), []);

  // Init or Rotate Recovery Kit Modal state
  const [kitDraft, setKitDraft] = useState<{
    mode: 'init' | 'rotate';
    vaultId: string;
    vmkCopy?: Uint8Array<ArrayBuffer>;
    vmkCheckB64?: string;
    vmkCheckIVB64?: string;
    formattedKey: string;
    fingerprint: string;
    createdAt: string;
    slot: KeySlot;
  } | null>(null);
  const [sealingKit, setSealingKit] = useState(false);

  // Enroll YubiKey state
  const [showEnrollYK, setShowEnrollYK] = useState(false);
  const [ykLabel, setYkLabel] = useState('');
  const [ykAttachment, setYkAttachment] = useState<'cross-platform' | 'any'>('cross-platform');
  const [ykUV, setYkUV] = useState<'preferred' | 'required'>('preferred');
  const [ykBusy, setYkBusy] = useState(false);
  const [ykStatus, setYkStatus] = useState('');
  const [ykError, setYkError] = useState('');
  const [pendingGate, setPendingGate] = useState<PendingHardwareGateEnrollment | null>(null);
  const [gatePassphrase, setGatePassphrase] = useState('');
  const [gatePassConfirm, setGatePassConfirm] = useState('');

  // Test Recovery Key dry-run state
  const [showTestRK, setShowTestRK] = useState(false);
  const [testRKInput, setTestRKInput] = useState('');
  const [testRKBusy, setTestRKBusy] = useState(false);
  const [testRKResult, setTestRKResult] = useState<{ ok: boolean; msg: string } | null>(null);

  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);
  const [revokingId, setRevokingId] = useState('');

  const initialized = Boolean(vault?.initialized);
  const activeYubiKeys = keySlots.filter(
    (s) => !s.revoked && (s.slot_type === 'yubikey_prf' || s.slot_type === 'yubikey_gate_passphrase')
  );
  const activeAndroidKeys = keySlots.filter(
    (s) => !s.revoked && s.slot_type === 'android_device_key'
  );
  const activeRecovery = keySlots.find((s) => !s.revoked && s.slot_type === 'recovery_key');
  const revokedSlots = keySlots.filter((s) => s.revoked);

  async function handleStartVaultInit() {
    setBanner(null);
    setSealingKit(true);
    try {
      const newVaultId = generateUUID();
      const newVmk = randomBytes(32);
      const rk = generateRecoveryKey();
      try {
        const check = await computeVMKCheck(newVmk, newVaultId);
        const slot = await createRecoveryKeySlot(
          newVmk,
          rk.raw,
          newVaultId,
          'Printed Emergency Recovery Kit',
          DEFAULT_PBKDF2_ITERATIONS
        );
        setKitDraft({
          mode: 'init',
          vaultId: newVaultId,
          vmkCopy: newVmk,
          vmkCheckB64: check.vmk_check_b64,
          vmkCheckIVB64: check.vmk_check_iv_b64,
          formattedKey: rk.formatted,
          fingerprint: rk.fingerprint,
          createdAt: new Date().toISOString(),
          slot,
        });
      } finally {
        zeroize(rk.raw);
      }
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to generate cryptographic keys',
      });
    } finally {
      setSealingKit(false);
    }
  }

  async function handleStartRotateRecovery() {
    if (!vault?.vault_id || !vmk) {
      onOpenUnlock();
      return;
    }
    setBanner(null);
    setSealingKit(true);
    try {
      const rk = generateRecoveryKey();
      try {
        const slot = await createRecoveryKeySlot(
          vmk,
          rk.raw,
          vault.vault_id,
          `Printed Recovery Kit (${new Date().toISOString().slice(0, 10)})`,
          DEFAULT_PBKDF2_ITERATIONS
        );
        setKitDraft({
          mode: 'rotate',
          vaultId: vault.vault_id,
          formattedKey: rk.formatted,
          fingerprint: rk.fingerprint,
          createdAt: new Date().toISOString(),
          slot,
        });
      } finally {
        zeroize(rk.raw);
      }
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to prepare new recovery kit',
      });
    } finally {
      setSealingKit(false);
    }
  }

  async function handleConfirmKitSealed(verifiedByChallenge: boolean) {
    if (!kitDraft) return;
    setSealingKit(true);
    try {
      if (kitDraft.mode === 'init') {
        await api.initializeVault({
          vault_id: kitDraft.vaultId,
          vmk_check_b64: kitDraft.vmkCheckB64!,
          vmk_check_iv_b64: kitDraft.vmkCheckIVB64!,
          recovery_slot: kitDraft.slot,
          recovery_verified: verifiedByChallenge,
        });
        if (kitDraft.vmkCopy) {
          onUnlocked(kitDraft.vmkCopy, 'Initial Setup Session');
        }
        setBanner({
          type: 'ok',
          msg: 'Zero-Knowledge Vault initialized! Now enroll your Primary & Backup YubiKeys below.',
        });
      } else {
        await api.rotateRecoveryKey({
          recovery_slot: kitDraft.slot,
          recovery_verified: verifiedByChallenge,
        });
        setBanner({
          type: 'ok',
          msg: `Fallback Recovery Kit rotated to FP ${shortFP(kitDraft.fingerprint)}. Tip: re-seal existing archives in Encrypted Drives to update their embedded headers.`,
        });
      }
      setKitDraft(null);
      onRefresh();
    } finally {
      setSealingKit(false);
    }
  }

  function handleCancelKitDraft() {
    if (kitDraft?.vmkCopy) zeroize(kitDraft.vmkCopy);
    setKitDraft(null);
  }

  async function handleEnrollYubiKeySubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!vault?.vault_id || !vmk) {
      onOpenUnlock();
      return;
    }
    setYkError('');
    setYkBusy(true);
    setPendingGate(null);
    try {
      const label = ykLabel.trim() || `YubiKey #${activeYubiKeys.length + 1}`;
      const res = await enrollYubiKey({
        label,
        attachment: ykAttachment,
        userVerification: ykUV,
        vmk,
        vaultId: vault.vault_id,
        onStatus: setYkStatus,
      });
      if (res.status === 'prf_unsupported') {
        setPendingGate(res.pending);
        setYkStatus('');
        return;
      }
      setShowEnrollYK(false);
      setYkLabel('');
      setYkStatus('');
      setBanner({
        type: 'ok',
        msg: `YubiKey "${res.slot.label}" enrolled with hardware CTAP2 PRF encryption!`,
      });
      onRefresh();
    } catch (err) {
      setYkError(err instanceof Error ? err.message : 'YubiKey enrollment failed');
    } finally {
      setYkBusy(false);
    }
  }

  async function handleCompleteHardwareGate(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingGate || !vault?.vault_id || !vmk) return;
    setYkError('');
    if (gatePassphrase.length < 10) {
      setYkError('Passphrase must be at least 10 characters.');
      return;
    }
    if (gatePassphrase !== gatePassConfirm) {
      setYkError('Passphrases do not match.');
      return;
    }
    setYkBusy(true);
    try {
      const slot = await completeHardwareGatedEnrollment({
        pending: pendingGate,
        passphrase: gatePassphrase,
        vmk,
        vaultId: vault.vault_id,
      });
      setPendingGate(null);
      setGatePassphrase('');
      setGatePassConfirm('');
      setShowEnrollYK(false);
      setYkLabel('');
      setBanner({
        type: 'ok',
        msg: `YubiKey "${slot.label}" enrolled in Hardware-Gated Passphrase Mode.`,
      });
      onRefresh();
    } catch (err) {
      setYkError(err instanceof Error ? err.message : 'Failed to complete hardware-gated enrollment');
    } finally {
      setYkBusy(false);
    }
  }

  async function handleRevokeSlot(slot: KeySlotRecord) {
    if (
      !confirm(
        `Revoke "${slot.label}" (${shortFP(slot.key_fingerprint)})?\n\nThis key will immediately stop working to unlock or sign in to this Vault. Make sure you have another active YubiKey or printed Recovery Kit.`
      )
    ) {
      return;
    }
    setRevokingId(slot.slot_id);
    setBanner(null);
    try {
      await api.revokeKeySlot(slot.slot_id);
      setBanner({ type: 'ok', msg: `Revoked key slot "${slot.label}".` });
      onRefresh();
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Failed to revoke key slot',
      });
    } finally {
      setRevokingId('');
    }
  }

  async function handleTestRecoveryKey(e: React.FormEvent) {
    e.preventDefault();
    if (!vault?.vault_id) return;
    setTestRKResult(null);
    setTestRKBusy(true);
    try {
      const activeSlots = keySlots.filter((s) => !s.revoked);
      const { vmk: testVmk, slot } = await unwrapVMKWithRecoveryKey(
        activeSlots,
        vault.vault_id,
        testRKInput
      );
      try {
        if (vault.vmk_check_b64 && vault.vmk_check_iv_b64) {
          const ok = await verifyVMKCheck(testVmk, vault.vault_id, vault.vmk_check_b64, vault.vmk_check_iv_b64);
          if (!ok) throw new Error('Key decrypted a mismatched master key sentinel.');
        }
        await api.markRecoveryVerified(slot.slot_id).catch(() => {});
        setTestRKResult({
          ok: true,
          msg: `Verified OK! Printed Recovery Key (FP ${shortFP(slot.key_fingerprint)}) cleanly unwrapped & authenticated the Vault Master Key.`,
        });
        setTestRKInput('');
        onRefresh();
      } finally {
        zeroize(testVmk);
      }
    } catch (err) {
      setTestRKResult({
        ok: false,
        msg: err instanceof Error ? err.message : 'Recovery key test failed',
      });
    } finally {
      setTestRKBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Hardware Keys &amp; Recovery Kit
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Multi-slot envelope key management — enroll YubiKeys, hardware-backed Android phones, and manage your printable offline fallback key.
          </p>
        </div>
        {initialized && (
          <div className="flex items-center gap-2">
            {vmk ? (
              <button
                type="button"
                onClick={onLockVault}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-amber-200 dark:border-amber-500/30 bg-amber-50 dark:bg-amber-500/10 text-amber-800 dark:text-amber-300 text-xs font-medium cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5" />
                Lock Vault Now
              </button>
            ) : (
              <button
                type="button"
                onClick={onOpenUnlock}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
              >
                <Unlock className="w-3.5 h-3.5" />
                Unlock Vault
              </button>
            )}
          </div>
        )}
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

      {/* Initial Vault Master Key Setup Wizard */}
      {!initialized ? (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-8 shadow-2xs space-y-6">
          <div className="flex items-start gap-4">
            <div className="w-12 h-12 rounded-2xl bg-indigo-600 dark:bg-neutral-800 text-white dark:text-neutral-100 flex items-center justify-center shrink-0">
              <Sparkles className="w-6 h-6" />
            </div>
            <div className="space-y-1.5">
              <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
                Initialize Your Zero-Knowledge Vault Master Key
              </h3>
              <p className="text-sm text-slate-500 dark:text-neutral-400 max-w-2xl">
                Before encrypting drives, your browser generates a cryptographically random 256-bit <strong>Vault Master Key (VMK)</strong> and a <strong>Printable Emergency Fallback Recovery Key</strong>. Neither key is ever transmitted to the server — only AES-256-GCM wrapped key slots are stored.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="rounded-xl border border-slate-200/80 dark:border-neutral-800 bg-slate-50/60 dark:bg-neutral-800/40 p-4 space-y-1">
              <div className="font-semibold text-slate-900 dark:text-neutral-100">1. Print Fallback Key</div>
              <p className="text-slate-500 dark:text-neutral-400">
                Receive a 256-bit checksum-protected paper kit with offline QR code &amp; CLI recovery commands.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/80 dark:border-neutral-800 bg-slate-50/60 dark:bg-neutral-800/40 p-4 space-y-1">
              <div className="font-semibold text-slate-900 dark:text-neutral-100">2. Enroll YubiKey(s)</div>
              <p className="text-slate-500 dark:text-neutral-400">
                Register Primary &amp; Backup YubiKeys using FIDO2 CTAP2 PRF so keys never leave hardware.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/80 dark:border-neutral-800 bg-slate-50/60 dark:bg-neutral-800/40 p-4 space-y-1">
              <div className="font-semibold text-slate-900 dark:text-neutral-100">3. Encrypt &amp; Download Drives</div>
              <p className="text-slate-500 dark:text-neutral-400">
                Every <code className="font-mono">.evlt</code> archive embeds your key slots so cold-storage backups stay self-contained forever.
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={sealingKit}
            onClick={handleStartVaultInit}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-sm font-medium shadow-sm transition cursor-pointer"
          >
            {sealingKit ? <Loader2 className="w-4 h-4 animate-spin" /> : <Printer className="w-4 h-4" />}
            {sealingKit ? 'Generating 256-bit Keys (PBKDF2 600k)...' : 'Generate Vault Master Key & Printable Recovery Kit'}
          </button>
        </div>
      ) : (
        <>
          {/* WebAuthn Capability & Session Status Strip */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-4 flex items-center justify-between gap-3 shadow-2xs">
              <div className="flex items-center gap-3">
                <span
                  className={`p-2.5 rounded-xl ${
                    vmk
                      ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                      : 'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {vmk ? <Unlock className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
                </span>
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-neutral-100">
                    {vmk ? `Vault Unlocked (${unlockedByLabel})` : 'Vault Locked'}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 dark:text-neutral-500">
                    Vault ID: {vault?.vault_id}
                  </div>
                </div>
              </div>
            </div>

            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-4 flex items-center gap-3 shadow-2xs">
              <span
                className={`p-2.5 rounded-xl shrink-0 ${
                  caps.likelySupportsPRF
                    ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200'
                    : 'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400'
                }`}
              >
                <Usb className="w-4 h-4" />
              </span>
              <div className="text-xs">
                <div className="font-semibold text-slate-900 dark:text-neutral-100">
                  WebAuthn FIDO2 / CTAP2 PRF Status
                </div>
                <div className="text-slate-500 dark:text-neutral-400 mt-0.5">{caps.note}</div>
              </div>
            </div>
          </div>

          {/* Hardware YubiKeys Section */}
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5">
                <Usb className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                    Hardware YubiKeys ({activeYubiKeys.length})
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-neutral-400">
                    Enroll at least two YubiKeys (primary + backup) for effortless single-tap encryption &amp; unlock.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  if (!vmk) {
                    onOpenUnlock();
                    return;
                  }
                  setShowEnrollYK((v) => !v);
                  setPendingGate(null);
                  setYkError('');
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Enroll YubiKey
              </button>
            </div>

            {showEnrollYK && (
              <div className="p-5 bg-slate-50/70 dark:bg-neutral-800/40 border-b border-slate-100 dark:border-neutral-800 space-y-4">
                {ykError && (
                  <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{ykError}</span>
                  </div>
                )}

                {pendingGate ? (
                  <form onSubmit={handleCompleteHardwareGate} className="space-y-4">
                    <div className="rounded-xl border border-amber-200 dark:border-amber-500/30 bg-amber-50 dark:bg-amber-500/10 p-3.5 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2.5">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                      <div>
                        <strong>WebAuthn PRF Not Reported by Key/Browser:</strong> Your security key registered cleanly, but did not return a CTAP2 <code className="font-mono">hmac-secret</code> PRF key. You can finish enrolling <strong>{pendingGate.label}</strong> in <strong>Hardware-Gated Passphrase Mode</strong> (unlocking requires touching this YubiKey + entering the slot passphrase below), or cancel and retry with a YubiKey 5 in Chrome/Edge/Safari.
                      </div>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                          Hardware-Gated Slot Passphrase
                        </label>
                        <input
                          type="password"
                          required
                          minLength={10}
                          value={gatePassphrase}
                          onChange={(e) => setGatePassphrase(e.target.value)}
                          placeholder="At least 10 characters"
                          className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                          Confirm Slot Passphrase
                        </label>
                        <input
                          type="password"
                          required
                          minLength={10}
                          value={gatePassConfirm}
                          onChange={(e) => setGatePassConfirm(e.target.value)}
                          placeholder="Repeat passphrase"
                          className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100"
                        />
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="submit"
                        disabled={ykBusy}
                        className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                      >
                        {ykBusy ? 'Sealing Slot...' : 'Complete Hardware-Gated Enrollment'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setPendingGate(null)}
                        className="px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs text-slate-600 dark:text-neutral-300 cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : (
                  <form onSubmit={handleEnrollYubiKeySubmit} className="space-y-4">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                          YubiKey Label
                        </label>
                        <input
                          type="text"
                          required
                          value={ykLabel}
                          onChange={(e) => setYkLabel(e.target.value)}
                          placeholder="e.g. YubiKey 5C NFC (Keychain)"
                          className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                          Authenticator Type
                        </label>
                        <select
                          value={ykAttachment}
                          onChange={(e) => setYkAttachment(e.target.value as 'cross-platform' | 'any')}
                          className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100"
                        >
                          <option value="cross-platform">Hardware Security Key (YubiKey / USB / NFC)</option>
                          <option value="any">Any FIDO2 / Passkey Authenticator</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                          FIDO2 PIN Verification
                        </label>
                        <select
                          value={ykUV}
                          onChange={(e) => setYkUV(e.target.value as 'preferred' | 'required')}
                          className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100"
                        >
                          <option value="preferred">Preferred (use PIN if set)</option>
                          <option value="required">Required (enforce hardware PIN)</option>
                        </select>
                      </div>
                    </div>
                    {ykStatus && (
                      <div className="text-xs text-indigo-600 dark:text-neutral-300 font-medium flex items-center gap-2">
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        {ykStatus}
                      </div>
                    )}
                    <div className="flex items-center gap-2">
                      <button
                        type="submit"
                        disabled={ykBusy}
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                      >
                        {ykBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Usb className="w-3.5 h-3.5" />}
                        {ykBusy ? 'Waiting for YubiKey...' : 'Plug In & Touch YubiKey'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowEnrollYK(false)}
                        className="px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs text-slate-600 dark:text-neutral-300 cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}

            {activeYubiKeys.length === 0 ? (
              <div className="p-8 text-center">
                <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                  No YubiKeys enrolled yet
                </p>
                <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1">
                  Insert a YubiKey 5 Series or Security Key NFC and click <strong>Enroll YubiKey</strong> to wrap your Vault Master Key inside hardware.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-neutral-800">
                {activeYubiKeys.map((slot) => (
                  <div
                    key={slot.slot_id}
                    className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="flex items-start gap-3">
                      <span className="p-2.5 rounded-xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200 mt-0.5">
                        <Usb className="w-4 h-4" />
                      </span>
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                            {slot.label}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                              slot.slot_type === 'yubikey_prf'
                                ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30'
                                : 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/30'
                            }`}
                          >
                            {slot.slot_type === 'yubikey_prf' ? 'CTAP2 PRF Hardware' : 'Hardware-Gated Passphrase'}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-slate-500 dark:text-neutral-400 mt-1 flex flex-wrap gap-x-4 gap-y-0.5">
                          <span>FP: {shortFP(slot.key_fingerprint)}</span>
                          <span>SignCount: {slot.sign_count}</span>
                          <span>Last used: {formatRelativeTime(slot.last_used_at)}</span>
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={revokingId === slot.slot_id}
                      onClick={() => handleRevokeSlot(slot)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-rose-200 dark:border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 text-xs font-medium transition self-start sm:self-center cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Android Hardware Keys Section */}
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5">
                <Smartphone className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                    Android Hardware Keys ({activeAndroidKeys.length})
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-neutral-400">
                    StrongBox / TEE Keystore + Biometrics — unlock on phone offline or approve desktop browser unlock via E2EE ECDH.
                  </p>
                </div>
              </div>
              <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300">
                Enroll from Vault Android App
              </span>
            </div>

            {activeAndroidKeys.length === 0 ? (
              <div className="p-8 text-center">
                <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                  No Android phones enrolled as vault keys yet
                </p>
                <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1 max-w-lg mx-auto">
                  Open the <strong>Vault Android App</strong> on your phone, unlock your vault once, and tap{' '}
                  <strong>Keys → Enroll This Phone</strong>. Your phone will seal a biometric hardware key in Android Keystore and appear here automatically.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-neutral-800">
                {activeAndroidKeys.map((slot) => (
                  <div
                    key={slot.slot_id}
                    className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="flex items-start gap-3">
                      <span className="p-2.5 rounded-xl bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 mt-0.5">
                        <Smartphone className="w-4 h-4" />
                      </span>
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                            {slot.label}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                              slot.strongbox_backed
                                ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30'
                                : 'bg-indigo-50 dark:bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-200 dark:border-indigo-500/30'
                            }`}
                          >
                            {slot.strongbox_backed ? 'StrongBox HSM · Biometric' : 'TEE Keystore · Biometric'}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-slate-500 dark:text-neutral-400 mt-1 flex flex-wrap gap-x-4 gap-y-0.5">
                          {slot.device_model && <span>Model: {slot.device_model}</span>}
                          <span>FP: {shortFP(slot.key_fingerprint)}</span>
                          <span>Last used: {formatRelativeTime(slot.last_used_at)}</span>
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={revokingId === slot.slot_id}
                      onClick={() => handleRevokeSlot(slot)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-rose-200 dark:border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 text-xs font-medium transition self-start sm:self-center cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Printable Fallback Recovery Kit Section */}
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-4 h-4 text-amber-500" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                    Printable Emergency Fallback Recovery Kit
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-neutral-400">
                    256-bit offline paper backup embedded in every <code className="font-mono">.evlt</code> container header.
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setShowTestRK((v) => !v);
                    setTestRKResult(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-xs font-medium cursor-pointer"
                >
                  <FlaskConical className="w-3.5 h-3.5" />
                  Test Printed Key
                </button>
                <button
                  type="button"
                  disabled={sealingKit}
                  onClick={handleStartRotateRecovery}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Rotate &amp; Print New Kit
                </button>
              </div>
            </div>

            {activeRecovery && (
              <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                      {activeRecovery.label}
                    </span>
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                      <ShieldCheck className="w-3 h-3" />
                      {activeRecovery.recovery_verified ? 'Paper Backup Verified' : 'Active'}
                    </span>
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-neutral-400 flex flex-wrap gap-x-4 gap-y-0.5">
                    <span>Fingerprint: {shortFP(activeRecovery.key_fingerprint)}</span>
                    <span>
                      KDF: {activeRecovery.kdf} ({(activeRecovery.kdf_iterations || DEFAULT_PBKDF2_ITERATIONS).toLocaleString()} iters)
                    </span>
                    <span>Created: {formatRelativeTime(activeRecovery.created_at)}</span>
                  </div>
                </div>
              </div>
            )}

            {showTestRK && (
              <form
                onSubmit={handleTestRecoveryKey}
                className="p-5 bg-slate-50/70 dark:bg-neutral-800/40 border-t border-slate-100 dark:border-neutral-800 space-y-3"
              >
                <div className="text-xs font-medium text-slate-700 dark:text-neutral-200">
                  Dry-Run Verify Your Printed Paper Key (100% Client-Side)
                </div>
                <textarea
                  rows={2}
                  required
                  value={testRKInput}
                  onChange={(e) => setTestRKInput(e.target.value)}
                  placeholder="EVK1-XXXX-XXXX-XXXX-..."
                  className="w-full font-mono uppercase rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 px-3 py-2 text-xs text-slate-900 dark:text-neutral-100"
                />
                {testRKResult && (
                  <div
                    className={`p-3 rounded-xl text-xs border flex items-center gap-2 ${
                      testRKResult.ok
                        ? 'bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300'
                        : 'bg-rose-50 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {testRKResult.ok ? (
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                    ) : (
                      <AlertCircle className="w-4 h-4 shrink-0" />
                    )}
                    <span>{testRKResult.msg}</span>
                  </div>
                )}
                <button
                  type="submit"
                  disabled={testRKBusy || !testRKInput.trim()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-50 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  {testRKBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                  {testRKBusy ? 'Running 600,000 PBKDF2 Iterations...' : 'Verify Printed Key'}
                </button>
              </form>
            )}
          </div>

          {/* Revoked Key History */}
          {revokedSlots.length > 0 && (
            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 space-y-3 shadow-2xs opacity-80">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                Revoked / Rotated Key Slots ({revokedSlots.length})
              </h3>
              <div className="divide-y divide-slate-100 dark:divide-neutral-800 text-xs">
                {revokedSlots.map((sl) => (
                  <div key={sl.slot_id} className="py-2 flex items-center justify-between gap-2">
                    <span className="text-slate-500 dark:text-neutral-400 line-through">
                      {sl.label} ({shortFP(sl.key_fingerprint)})
                    </span>
                    <span className="font-mono text-slate-400 dark:text-neutral-500">
                      Revoked {formatRelativeTime(sl.revoked_at)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {/* Printable Emergency Recovery Kit Modal */}
      {kitDraft && (
        <RecoveryKitPrintModal
          open
          title={
            kitDraft.mode === 'init'
              ? 'Step 1: Print Your Emergency Fallback Recovery Kit'
              : 'Rotate & Print New Emergency Fallback Recovery Kit'
          }
          vaultId={kitDraft.vaultId}
          formattedKey={kitDraft.formattedKey}
          fingerprint={kitDraft.fingerprint}
          createdAt={kitDraft.createdAt}
          confirmLabel={
            kitDraft.mode === 'init'
              ? 'I Printed & Stored This Kit — Initialize Vault'
              : 'I Printed & Stored This Kit — Rotate Recovery Key'
          }
          submitting={sealingKit}
          onCancel={handleCancelKitDraft}
          onConfirmSealed={handleConfirmKitSealed}
        />
      )}
    </div>
  );
}
