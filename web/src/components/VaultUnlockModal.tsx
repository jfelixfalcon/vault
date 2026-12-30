import { useCallback, useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  Lock,
  Usb,
  Smartphone,
  KeyRound,
  AlertCircle,
  Loader2,
  X,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import { api } from '../api';
import {
  decryptRemoteUnlockedVMK,
  detectClientLabel,
  generateDesktopEphemeralECDH,
} from '../crypto/deviceUnlock';
import { verifyVMKCheck } from '../crypto/evlt';
import { unwrapVMKWithRecoveryKey } from '../crypto/recovery';
import {
  finishHardwareGatedUnlock,
  unlockVaultWithYubiKey,
} from '../crypto/webauthn';
import { zeroize } from '../crypto/encoding';
import type { KeySlotRecord, RemoteUnlockCreateResponse, VaultState } from '../types';

interface VaultUnlockModalProps {
  open: boolean;
  vault: VaultState;
  keySlots: KeySlotRecord[];
  onClose: () => void;
  onUnlocked: (vmk: Uint8Array<ArrayBuffer>, unlockedByLabel: string) => void;
}

export function VaultUnlockModal({
  open,
  vault,
  keySlots,
  onClose,
  onUnlocked,
}: VaultUnlockModalProps) {
  const activeYubiKeys = keySlots.filter(
    (s) => !s.revoked && (s.slot_type === 'yubikey_prf' || s.slot_type === 'yubikey_gate_passphrase')
  );
  const activeAndroidKeys = keySlots.filter(
    (s) => !s.revoked && s.slot_type === 'android_device_key'
  );

  const [mode, setMode] = useState<'yubikey' | 'android' | 'recovery'>(() => {
    if (activeYubiKeys.length > 0) return 'yubikey';
    if (activeAndroidKeys.length > 0) return 'android';
    return 'recovery';
  });
  const [recoveryInput, setRecoveryInput] = useState('');
  const [gateSlot, setGateSlot] = useState<KeySlotRecord | null>(null);
  const [gatePassphrase, setGatePassphrase] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  // Android E2EE Remote Unlock state
  const [remoteReq, setRemoteReq] = useState<RemoteUnlockCreateResponse | null>(null);
  const [remoteQrUrl, setRemoteQrUrl] = useState('');
  const [remoteState, setRemoteState] = useState<'idle' | 'starting' | 'waiting' | 'denied' | 'expired'>('idle');
  const [secondsLeft, setSecondsLeft] = useState(0);
  const ephemeralPrivRef = useRef<CryptoKey | null>(null);
  const activeReqIdRef = useRef<string | null>(null);

  const cancelPendingRemote = useCallback(() => {
    const reqId = activeReqIdRef.current;
    activeReqIdRef.current = null;
    ephemeralPrivRef.current = null;
    setRemoteReq(null);
    setRemoteQrUrl('');
    setRemoteState('idle');
    setSecondsLeft(0);
    if (reqId) {
      api.denyRemoteUnlock(reqId).catch(() => {});
    }
  }, []);

  const startAndroidRemoteUnlock = useCallback(async () => {
    setError('');
    setRemoteState('starting');
    try {
      const ecdh = await generateDesktopEphemeralECDH();
      const created = await api.createRemoteUnlock(ecdh.publicSpkiB64, detectClientLabel());
      const qrDataUrl = await QRCode.toDataURL(`vault-unlock://${created.request_id}`, {
        width: 196,
        margin: 1,
        color: { dark: '#0f172a', light: '#ffffff' },
      });
      ephemeralPrivRef.current = ecdh.privateKey;
      activeReqIdRef.current = created.request_id;
      setRemoteReq(created);
      setRemoteQrUrl(qrDataUrl);
      setRemoteState('waiting');
      setSecondsLeft(Math.max(1, Math.round((new Date(created.expires_at).getTime() - Date.now()) / 1000)));
    } catch (err) {
      setRemoteState('idle');
      setError(err instanceof Error ? err.message : 'Failed to initiate Android unlock request');
    }
  }, []);

  // Automatically start remote unlock when opening Android mode with enrolled device(s)
  useEffect(() => {
    if (!open || mode !== 'android') {
      cancelPendingRemote();
      return;
    }
    if (activeAndroidKeys.length === 0) return;
    startAndroidRemoteUnlock();
    return () => {
      cancelPendingRemote();
    };
  }, [open, mode, activeAndroidKeys.length, startAndroidRemoteUnlock, cancelPendingRemote]);

  // Countdown + Polling while waiting for Android biometric approval
  useEffect(() => {
    if (!open || mode !== 'android' || remoteState !== 'waiting' || !remoteReq) return;

    let cancelled = false;
    const req = remoteReq;

    const countdownTimer = setInterval(() => {
      const rem = Math.max(0, Math.round((new Date(req.expires_at).getTime() - Date.now()) / 1000));
      setSecondsLeft(rem);
      if (rem <= 0) {
        activeReqIdRef.current = null;
        ephemeralPrivRef.current = null;
        setRemoteState('expired');
      }
    }, 1000);

    const pollTimer = setInterval(async () => {
      if (cancelled || activeReqIdRef.current !== req.request_id) return;
      try {
        const res = await api.getRemoteUnlock(req.request_id, true);
        if (cancelled) return;
        if (res.status === 'approved') {
          const privKey = ephemeralPrivRef.current;
          activeReqIdRef.current = null;
          ephemeralPrivRef.current = null;
          if (!privKey || !res.phone_pub_spki_b64 || !res.encrypted_vmk_b64 || !res.iv_b64 || !res.slot_id) {
            setError('Incomplete encrypted handoff payload from server.');
            setRemoteState('expired');
            return;
          }
          const vmk = await decryptRemoteUnlockedVMK({
            desktopPrivateKey: privKey,
            phonePubSpkiB64: res.phone_pub_spki_b64,
            challengeB64: req.challenge_b64,
            requestId: req.request_id,
            slotId: res.slot_id,
            encryptedVmkB64: res.encrypted_vmk_b64,
            ivB64: res.iv_b64,
          });
          if (vault.vmk_check_b64 && vault.vmk_check_iv_b64) {
            const ok = await verifyVMKCheck(vmk, vault.vault_id, vault.vmk_check_b64, vault.vmk_check_iv_b64);
            if (!ok) {
              zeroize(vmk);
              setError('VMK sentinel verification failed after Android ECDH decrypt.');
              setRemoteState('expired');
              return;
            }
          }
          onUnlocked(vmk, `Android Phone · ${res.slot_label || 'Hardware Key'}`);
          onClose();
        } else if (res.status === 'denied') {
          activeReqIdRef.current = null;
          ephemeralPrivRef.current = null;
          setRemoteState('denied');
          setError('Unlock request was denied on your Android device.');
        }
      } catch (err) {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : '';
        if (msg.toLowerCase().includes('not found') || msg.toLowerCase().includes('expired')) {
          activeReqIdRef.current = null;
          ephemeralPrivRef.current = null;
          setRemoteState('expired');
        }
      }
    }, 1500);

    return () => {
      cancelled = true;
      clearInterval(countdownTimer);
      clearInterval(pollTimer);
    };
  }, [open, mode, remoteState, remoteReq, vault.vault_id, vault.vmk_check_b64, vault.vmk_check_iv_b64, onUnlocked, onClose]);

  if (!open) return null;

  async function handleYubiKeyUnlock() {
    setError('');
    setBusy(true);
    setGateSlot(null);
    try {
      const res = await unlockVaultWithYubiKey({
        vaultId: vault.vault_id,
        vmkCheckB64: vault.vmk_check_b64,
        vmkCheckIVB64: vault.vmk_check_iv_b64,
        onStatus: setStatusMsg,
      });
      if (res.status === 'needs_passphrase') {
        setGateSlot(res.slot);
        setStatusMsg('');
        return;
      }
      setStatusMsg('');
      onUnlocked(res.vmk, `YubiKey · ${res.slot.label}`);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'YubiKey unlock failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleGatePassphraseSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!gateSlot) return;
    setError('');
    setBusy(true);
    try {
      const vmk = await finishHardwareGatedUnlock({
        slot: gateSlot,
        passphrase: gatePassphrase,
        vaultId: vault.vault_id,
        vmkCheckB64: vault.vmk_check_b64,
        vmkCheckIVB64: vault.vmk_check_iv_b64,
      });
      setGatePassphrase('');
      setGateSlot(null);
      onUnlocked(vmk, `YubiKey + Passphrase · ${gateSlot.label}`);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unwrap vault master key');
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoveryUnlock(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    setStatusMsg('Deriving 256-bit KEK via PBKDF2-HMAC-SHA256 (600,000 iterations)...');
    try {
      const activeSlots = keySlots.filter((s) => !s.revoked);
      const { vmk, slot } = await unwrapVMKWithRecoveryKey(activeSlots, vault.vault_id, recoveryInput);
      if (vault.vmk_check_b64 && vault.vmk_check_iv_b64) {
        const ok = await verifyVMKCheck(vmk, vault.vault_id, vault.vmk_check_b64, vault.vmk_check_iv_b64);
        if (!ok) {
          zeroize(vmk);
          throw new Error('VMK sentinel verification failed.');
        }
      }
      setRecoveryInput('');
      setStatusMsg('');
      onUnlocked(vmk, `Fallback Recovery Kit (${slot.key_fingerprint.slice(0, 8)})`);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unlock with recovery key');
    } finally {
      setBusy(false);
      setStatusMsg('');
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-xs p-4">
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/90 dark:border-neutral-800 shadow-2xl w-full max-w-md overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200 flex items-center justify-center">
              <Lock className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                Unlock Zero-Knowledge Vault
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-neutral-400">
                Master key is unwrapped strictly inside browser memory
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              cancelPendingRemote();
              onClose();
            }}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {/* 3-way Mode switcher */}
          <div className="grid grid-cols-3 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-neutral-800">
            <button
              type="button"
              onClick={() => {
                setMode('yubikey');
                setError('');
              }}
              className={`flex items-center justify-center gap-1 py-2 rounded-lg text-xs font-medium transition cursor-pointer ${
                mode === 'yubikey'
                  ? 'bg-white dark:bg-neutral-700 text-indigo-700 dark:text-neutral-100 shadow-2xs'
                  : 'text-slate-500 dark:text-neutral-400 hover:text-slate-900 dark:hover:text-neutral-200'
              }`}
            >
              <Usb className="w-3.5 h-3.5" />
              YubiKey ({activeYubiKeys.length})
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('android');
                setError('');
                setGateSlot(null);
              }}
              className={`flex items-center justify-center gap-1 py-2 rounded-lg text-xs font-medium transition cursor-pointer ${
                mode === 'android'
                  ? 'bg-white dark:bg-neutral-700 text-indigo-700 dark:text-neutral-100 shadow-2xs'
                  : 'text-slate-500 dark:text-neutral-400 hover:text-slate-900 dark:hover:text-neutral-200'
              }`}
            >
              <Smartphone className="w-3.5 h-3.5" />
              Phone ({activeAndroidKeys.length})
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('recovery');
                setError('');
                setGateSlot(null);
              }}
              className={`flex items-center justify-center gap-1 py-2 rounded-lg text-xs font-medium transition cursor-pointer ${
                mode === 'recovery'
                  ? 'bg-white dark:bg-neutral-700 text-indigo-700 dark:text-neutral-100 shadow-2xs'
                  : 'text-slate-500 dark:text-neutral-400 hover:text-slate-900 dark:hover:text-neutral-200'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              Recovery
            </button>
          </div>

          {error && (
            <div className="flex items-start gap-2.5 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {mode === 'yubikey' ? (
            gateSlot ? (
              <form onSubmit={handleGatePassphraseSubmit} className="space-y-4">
                <div className="p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>
                    YubiKey <strong>{gateSlot.label}</strong> presence verified. Enter its hardware-gated passphrase to unwrap the VMK.
                  </span>
                </div>
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                    Slot Passphrase
                  </label>
                  <input
                    type="password"
                    required
                    autoFocus
                    value={gatePassphrase}
                    onChange={(e) => setGatePassphrase(e.target.value)}
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700"
                    placeholder="Enter hardware-gated passphrase"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 transition cursor-pointer"
                >
                  {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Lock className="w-4 h-4" />}
                  {busy ? 'Unwrapping VMK...' : 'Unlock Vault'}
                </button>
              </form>
            ) : activeYubiKeys.length === 0 ? (
              <div className="text-center py-6 space-y-2">
                <Usb className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto" />
                <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                  No YubiKeys enrolled yet
                </p>
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Unlock with your Android Phone or Printed Fallback Recovery Key first, then enroll your YubiKeys in <strong>Keys &amp; Recovery</strong>.
                </p>
                <button
                  type="button"
                  onClick={() => setMode(activeAndroidKeys.length > 0 ? 'android' : 'recovery')}
                  className="mt-2 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  {activeAndroidKeys.length > 0 ? 'Unlock with Android Phone' : 'Use Printed Recovery Key'}
                </button>
              </div>
            ) : (
              <div className="space-y-4 text-center py-2">
                <div className="w-12 h-12 rounded-2xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200 flex items-center justify-center mx-auto">
                  <Usb className="w-6 h-6" />
                </div>
                <div>
                  <p className="text-sm font-medium text-slate-900 dark:text-neutral-100">
                    Tap Any Enrolled YubiKey
                  </p>
                  <p className="text-xs text-slate-500 dark:text-neutral-400 mt-1">
                    Your YubiKey derives the decryption key inside its secure element via WebAuthn CTAP2 PRF. The key never leaves hardware or your browser.
                  </p>
                </div>
                {statusMsg && (
                  <p className="text-xs text-indigo-600 dark:text-neutral-300 font-medium">{statusMsg}</p>
                )}
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleYubiKeyUnlock}
                  className="w-full flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 shadow-sm transition cursor-pointer"
                >
                  {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Usb className="w-4 h-4" />}
                  {busy ? 'Waiting for YubiKey...' : 'Touch YubiKey to Unlock'}
                </button>
              </div>
            )
          ) : mode === 'android' ? (
            activeAndroidKeys.length === 0 ? (
              <div className="text-center py-6 space-y-2.5">
                <Smartphone className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto" />
                <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                  No Android Phone Enrolled Yet
                </p>
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Open the <strong>Vault Android App</strong>, unlock the vault once, and tap{' '}
                  <strong>Keys → Enroll This Phone</strong> to turn your phone&apos;s StrongBox/TEE hardware keystore + biometrics into a vault key.
                </p>
                <button
                  type="button"
                  onClick={() => setMode(activeYubiKeys.length > 0 ? 'yubikey' : 'recovery')}
                  className="mt-1 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  Use Another Method
                </button>
              </div>
            ) : remoteState === 'starting' ? (
              <div className="py-10 text-center space-y-3">
                <Loader2 className="w-7 h-7 animate-spin text-indigo-600 dark:text-neutral-300 mx-auto" />
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Generating ephemeral ECDH P-256 session keys...
                </p>
              </div>
            ) : remoteState === 'waiting' && remoteReq ? (
              <div className="space-y-4 text-center">
                <div className="flex flex-col items-center gap-3">
                  {remoteQrUrl && (
                    <div className="p-2.5 rounded-2xl bg-white border border-slate-200 shadow-xs inline-block">
                      <img src={remoteQrUrl} alt="Android Vault Unlock QR" className="w-44 h-44" />
                    </div>
                  )}
                  <div className="w-full rounded-xl bg-indigo-50/70 dark:bg-neutral-800/80 border border-indigo-200/80 dark:border-neutral-700 px-4 py-3">
                    <div className="text-[10px] font-semibold uppercase tracking-widest text-indigo-600 dark:text-neutral-400">
                      Verification Code (Confirm on Phone)
                    </div>
                    <div className="text-2xl font-mono font-bold tracking-[0.22em] text-indigo-950 dark:text-neutral-100 mt-1">
                      {remoteReq.verification_code}
                    </div>
                  </div>
                </div>
                <p className="text-xs text-slate-500 dark:text-neutral-400 leading-relaxed">
                  Open the <strong>Vault Android app</strong> — a biometric approval prompt appears automatically, or tap <strong>Scan Desktop QR</strong>. The Vault Master Key is end-to-end encrypted with ephemeral ECDH P-256 so the server never sees it.
                </p>
                <div className="flex items-center justify-center gap-2 text-xs font-mono text-indigo-600 dark:text-neutral-300">
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Waiting for biometric approval · expires in {secondsLeft}s</span>
                </div>
              </div>
            ) : (
              <div className="py-6 text-center space-y-3">
                <Smartphone className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto" />
                <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                  {remoteState === 'denied' ? 'Request Denied on Phone' : 'Unlock Request Expired'}
                </p>
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Generate a fresh single-use ephemeral ECDH challenge to approve from your phone.
                </p>
                <button
                  type="button"
                  onClick={startAndroidRemoteUnlock}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Generate New Unlock Request
                </button>
              </div>
            )
          ) : (
            <form onSubmit={handleRecoveryUnlock} className="space-y-4">
              <div>
                <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                  Printed Fallback Recovery Key
                </label>
                <textarea
                  rows={3}
                  required
                  value={recoveryInput}
                  onChange={(e) => setRecoveryInput(e.target.value)}
                  placeholder="EVK1-XXXX-XXXX-XXXX-..."
                  className="w-full font-mono uppercase rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-xs text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                />
                <p className="text-[11px] text-slate-400 dark:text-neutral-500 mt-1">
                  Hyphens and spaces are optional. 24-bit SHA-256 checksum instantly catches typos.
                </p>
              </div>
              {statusMsg && (
                <p className="text-xs text-indigo-600 dark:text-neutral-300 font-medium">{statusMsg}</p>
              )}
              <button
                type="submit"
                disabled={busy || !recoveryInput.trim()}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 shadow-sm transition cursor-pointer"
              >
                {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                {busy ? 'Deriving Key & Unwrapping...' : 'Unlock with Recovery Key'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
