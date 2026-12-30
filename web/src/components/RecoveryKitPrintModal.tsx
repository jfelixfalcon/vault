import { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  Printer,
  Copy,
  Check,
  ShieldAlert,
  CheckCircle2,
  X,
  KeyRound,
  AlertTriangle,
} from 'lucide-react';
import { shortFP } from '../api';
import { EVLT_CIPHER_SUITE } from '../crypto/evlt';
import { DEFAULT_PBKDF2_ITERATIONS } from '../crypto/recovery';

interface RecoveryKitPrintModalProps {
  open: boolean;
  title?: string;
  subtitle?: string;
  vaultId: string;
  formattedKey: string;
  fingerprint: string;
  createdAt: string;
  confirmLabel?: string;
  submitting?: boolean;
  onCancel?: () => void;
  onConfirmSealed: (verifiedByChallenge: boolean) => Promise<void> | void;
}

export function RecoveryKitPrintModal({
  open,
  title = 'Printable Emergency Fallback Recovery Kit',
  subtitle = 'This 256-bit key is generated strictly inside your browser and NEVER sent to the server.',
  vaultId,
  formattedKey,
  fingerprint,
  createdAt,
  confirmLabel = 'I Have Printed & Stored This Kit — Seal Vault',
  submitting = false,
  onCancel,
  onConfirmSealed,
}: RecoveryKitPrintModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [copied, setCopied] = useState(false);
  const [printed, setPrinted] = useState(false);
  const [ackChecked, setAckChecked] = useState(false);
  const [verifyInput, setVerifyInput] = useState('');
  const [error, setError] = useState('');

  // Split "EVK1-XXXX-XXXX-..." into display blocks
  const blocks = useMemo(() => formattedKey.split('-').slice(1), [formattedKey]);
  // Pick two deterministic blocks (e.g. block #3 and block #14) for human print-verification challenge
  const challengeIndices = useMemo(() => [2, 13], []);
  const expectedChallenge = useMemo(
    () => challengeIndices.map((i) => blocks[i] ?? '').join('-'),
    [blocks, challengeIndices]
  );

  useEffect(() => {
    if (!open || !formattedKey) return;
    let active = true;
    QRCode.toDataURL(formattedKey, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 180,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [open, formattedKey]);

  if (!open) return null;

  function handlePrint() {
    document.body.classList.add('printing-recovery-kit');
    const cleanup = () => {
      document.body.classList.remove('printing-recovery-kit');
      window.removeEventListener('afterprint', cleanup);
    };
    window.addEventListener('afterprint', cleanup);
    setPrinted(true);
    window.print();
    // Fallback cleanup for browsers that don't fire afterprint reliably
    setTimeout(() => document.body.classList.remove('printing-recovery-kit'), 2000);
  }

  function handleCopy() {
    navigator.clipboard.writeText(formattedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const normalizedInput = verifyInput.trim().toUpperCase().replace(/\s+/g, '-');
  const challengeMatched =
    normalizedInput === expectedChallenge ||
    normalizedInput.replace(/-/g, '') === expectedChallenge.replace(/-/g, '');

  async function handleConfirm() {
    setError('');
    if (!ackChecked) {
      setError('Confirm that you have printed or stored this Emergency Recovery Kit in a secure physical location.');
      return;
    }
    if (!challengeMatched) {
      setError(
        `Please confirm Block #${challengeIndices[0] + 1} and Block #${challengeIndices[1] + 1} from your printed sheet (format: XXXX-XXXX).`
      );
      return;
    }
    try {
      await onConfirmSealed(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to seal recovery key slot');
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-xs p-4 overflow-y-auto">
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/90 dark:border-neutral-800 shadow-2xl w-full max-w-3xl my-6 overflow-hidden">
        {/* Top Modal Header (hidden in print) */}
        <div className="no-print px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400 flex items-center justify-center">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">{title}</h3>
              <p className="text-xs text-slate-500 dark:text-neutral-400">{subtitle}</p>
            </div>
          </div>
          {onCancel && (
            <button
              type="button"
              onClick={onCancel}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <div className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
          {/* Warning banner (hidden in print) */}
          <div className="no-print rounded-xl border border-amber-200 dark:border-amber-500/30 bg-amber-50/80 dark:bg-amber-500/10 p-3.5 flex items-start gap-2.5 text-xs text-amber-900 dark:text-amber-200">
            <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold">Shown Once Only:</span> After you confirm, this recovery key is zeroized from browser RAM and never stored on the server. Anyone with this paper sheet can decrypt your downloaded <code className="font-mono">.evlt</code> drives — store it in a locked fireproof safe or safety deposit box.
            </div>
          </div>

          {/* Printable Archival Sheet */}
          <div
            id="recovery-kit-print-sheet"
            className="rounded-2xl border-2 border-slate-900/15 dark:border-neutral-700 bg-white text-slate-900 p-6 space-y-5 shadow-2xs"
          >
            <div className="flex items-start justify-between gap-4 border-b-2 border-slate-900 pb-4">
              <div>
                <div className="text-[11px] font-mono uppercase tracking-widest text-slate-500">
                  ZERO-KNOWLEDGE ARCHIVAL EMERGENCY KIT · KEEP PHYSICALLY SECURE
                </div>
                <h2 className="text-xl font-bold tracking-tight text-slate-950 mt-1">
                  Vault Fallback Recovery Key
                </h2>
                <p className="text-xs text-slate-600 mt-1">
                  Unlocks your Vault and independently decrypts any downloaded <span className="font-mono font-semibold">.evlt</span> encrypted drive archive offline — even if all YubiKeys are lost or the Vault server is permanently offline.
                </p>
              </div>
              <div className="shrink-0 text-right font-mono text-[11px] text-slate-600 space-y-0.5">
                <div>
                  <span className="text-slate-400">KEY FP:</span>{' '}
                  <span className="font-semibold text-slate-900">{shortFP(fingerprint)}</span>
                </div>
                <div>
                  <span className="text-slate-400">VAULT:</span>{' '}
                  <span className="text-slate-900">{vaultId.slice(0, 18)}…</span>
                </div>
                <div>
                  <span className="text-slate-400">ISSUED:</span>{' '}
                  <span>{new Date(createdAt).toISOString().slice(0, 10)}</span>
                </div>
              </div>
            </div>

            {/* Key Grid + Local Offline QR Code */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 items-center">
              <div className="md:col-span-2 space-y-3">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  256-Bit Recovery Key (Prefix: EVK1 · 24-Bit Checksum Protected)
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {blocks.map((blk, i) => (
                    <div
                      key={i}
                      className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-2 flex items-center justify-between"
                    >
                      <span className="text-[10px] font-mono text-slate-400">
                        {String(i + 1).padStart(2, '0')}
                      </span>
                      <span className="font-mono text-sm font-bold tracking-wider text-slate-950">
                        {blk}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="rounded-lg bg-slate-100 border border-slate-200 px-3 py-2 font-mono text-[11px] text-slate-800 break-all select-all">
                  {formattedKey}
                </div>
              </div>

              <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-slate-50 p-3 text-center">
                {qrDataUrl ? (
                  <img
                    src={qrDataUrl}
                    alt="Fallback Recovery Key QR Code"
                    className="w-40 h-40 rounded bg-white p-1 border border-slate-200"
                  />
                ) : (
                  <div className="w-40 h-40 flex items-center justify-center text-xs text-slate-400">
                    Generating QR...
                  </div>
                )}
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 mt-2">
                  Offline QR Backup (Generated Locally)
                </span>
              </div>
            </div>

            {/* Technical & Offline Recovery Instructions */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 text-[11px] text-slate-700">
              <div className="space-y-1.5">
                <div className="font-semibold uppercase tracking-wider text-slate-900">
                  Cryptographic Specification
                </div>
                <div className="font-mono text-[10.5px] space-y-0.5 text-slate-600">
                  <div>Container: EVLT v1 (Self-Contained Multi-Slot Header)</div>
                  <div>Cipher: {EVLT_CIPHER_SUITE}</div>
                  <div>Recovery KDF: PBKDF2-HMAC-SHA256 ({DEFAULT_PBKDF2_ITERATIONS.toLocaleString()} iters)</div>
                  <div>Full Vault ID: {vaultId}</div>
                </div>
              </div>
              <div className="space-y-1.5">
                <div className="font-semibold uppercase tracking-wider text-slate-900">
                  Offline Recovery Instructions
                </div>
                <ol className="list-decimal list-inside space-y-0.5 text-slate-600">
                  <li>Open Vault Web UI → <strong>Local Decryptor</strong> and drop your <code className="font-mono">.evlt</code> file, OR</li>
                  <li>Run offline CLI: <code className="font-mono bg-slate-100 px-1 rounded">vault-cli decrypt --file backup.evlt --out ./restored</code></li>
                  <li>Enter the <code className="font-mono">EVK1-…</code> key above when prompted.</li>
                </ol>
              </div>
            </div>

            {/* Archival write-in lines for physical paper custody */}
            <div className="grid grid-cols-2 gap-4 pt-3 border-t border-dashed border-slate-300 text-[11px] text-slate-500">
              <div>
                <div className="uppercase tracking-wider text-[10px]">Physical Storage Location:</div>
                <div className="border-b border-slate-400 h-6 mt-1" />
              </div>
              <div>
                <div className="uppercase tracking-wider text-[10px]">Custodian / Safe Verification Date:</div>
                <div className="border-b border-slate-400 h-6 mt-1" />
              </div>
            </div>
          </div>

          {/* Print & Copy Action Bar */}
          <div className="no-print flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={handlePrint}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
              >
                <Printer className="w-4 h-4" />
                Print Recovery Kit (PDF / Paper)
              </button>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700 text-slate-700 dark:text-neutral-200 text-sm font-medium transition cursor-pointer"
              >
                {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
                {copied ? 'Copied Key' : 'Copy Key'}
              </button>
            </div>
            {printed && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                Print dialog launched
              </span>
            )}
          </div>

          {/* Mandatory Verification Gate before sealing */}
          <div className="no-print rounded-2xl border border-slate-200 dark:border-neutral-800 bg-slate-50/70 dark:bg-neutral-800/40 p-4 space-y-3">
            <div className="text-xs font-semibold text-slate-900 dark:text-neutral-100">
              Confirm Paper Backup Before Sealing
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center">
              <div className="text-xs text-slate-600 dark:text-neutral-400">
                Type <span className="font-semibold text-slate-900 dark:text-neutral-100">Block #{challengeIndices[0] + 1}</span> and{' '}
                <span className="font-semibold text-slate-900 dark:text-neutral-100">Block #{challengeIndices[1] + 1}</span> from your printed kit (separated by a hyphen):
              </div>
              <input
                type="text"
                value={verifyInput}
                onChange={(e) => setVerifyInput(e.target.value)}
                placeholder="e.g. ABCD-EFGH"
                className={`w-full font-mono uppercase rounded-xl border px-3 py-2 text-sm bg-white dark:bg-neutral-900 text-slate-900 dark:text-neutral-100 focus:outline-none focus:ring-2 transition ${
                  challengeMatched
                    ? 'border-emerald-400 dark:border-emerald-500 focus:ring-emerald-100 dark:focus:ring-emerald-500/20'
                    : 'border-slate-200 dark:border-neutral-700 focus:border-indigo-500 dark:focus:border-neutral-500 focus:ring-indigo-100 dark:focus:ring-neutral-700/50'
                }`}
              />
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-neutral-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={ackChecked}
                onChange={(e) => setAckChecked(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 dark:border-neutral-600 text-indigo-600"
              />
              <span>
                I have printed and stored this Fallback Recovery Kit securely. I understand the server never receives this key and cannot recover my encrypted drives if I lose both my YubiKeys and this sheet.
              </span>
            </label>

            {error && (
              <div className="flex items-center gap-2 text-xs text-rose-600 dark:text-rose-400">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="no-print px-6 py-4 border-t border-slate-100 dark:border-neutral-800 flex items-center justify-end gap-2.5 bg-slate-50/50 dark:bg-neutral-900">
          {onCancel && (
            <button
              type="button"
              onClick={onCancel}
              className="px-4 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-sm font-medium text-slate-600 dark:text-neutral-300 hover:bg-slate-100 dark:hover:bg-neutral-800 cursor-pointer"
            >
              Cancel
            </button>
          )}
          <button
            type="button"
            disabled={submitting || !ackChecked || !challengeMatched}
            onClick={handleConfirm}
            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 disabled:opacity-45 text-white text-sm font-medium shadow-2xs transition cursor-pointer"
          >
            {submitting ? 'Sealing Wrapped Key Slot...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
