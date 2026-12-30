import { useEffect, useState } from 'react';
import {
  Shield,
  Copy,
  Check,
  KeyRound,
  Save,
  AlertCircle,
  CheckCircle2,
  Package,
  Download,
  Lock,
  Smartphone,
} from 'lucide-react';
import { api, formatBytes, formatRelativeTime } from '../api';
import { EVLT_CIPHER_SUITE } from '../crypto/evlt';
import type { ServerInfo, UserProfile } from '../types';
import { UserAvatar } from './UserAvatar';

interface SettingsViewProps {
  info: ServerInfo | null;
  user?: UserProfile | null;
  hasYubiKeys: boolean;
  onUpdated: (info: ServerInfo) => void;
}

export function SettingsView({ info, user, hasYubiKeys, onUpdated }: SettingsViewProps) {
  const [serverURL, setServerURL] = useState(info?.server_url ?? '');
  const [autoLockMin, setAutoLockMin] = useState(info?.auto_lock_minutes ?? 15);
  const [chunkSize, setChunkSize] = useState(info?.default_chunk_size ?? 1048576);
  const [requireYKLogin, setRequireYKLogin] = useState(info?.require_yubikey_login ?? false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyMsg, setPolicyMsg] = useState('');
  const [policyErr, setPolicyErr] = useState('');

  const [currPass, setCurrPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [savingPass, setSavingPass] = useState(false);
  const [passMsg, setPassMsg] = useState('');
  const [passErr, setPassErr] = useState('');

  const [copied, setCopied] = useState('');

  useEffect(() => {
    if (info) {
      setServerURL(info.server_url);
      setAutoLockMin(info.auto_lock_minutes);
      setChunkSize(info.default_chunk_size);
      setRequireYKLogin(info.require_yubikey_login);
    }
  }, [info]);

  function copy(key: string, val: string) {
    navigator.clipboard.writeText(val);
    setCopied(key);
    setTimeout(() => setCopied(''), 1800);
  }

  async function handleSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    setPolicyErr('');
    setPolicyMsg('');
    setSavingPolicy(true);
    try {
      const updated = await api.updateSettings({
        server_url: serverURL.trim(),
        auto_lock_minutes: autoLockMin,
        default_chunk_size: chunkSize,
        require_yubikey_login: requireYKLogin,
      });
      onUpdated(updated);
      setPolicyMsg('Vault security policy updated.');
    } catch (err) {
      setPolicyErr(err instanceof Error ? err.message : 'Failed to update settings');
    } finally {
      setSavingPolicy(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setPassErr('');
    setPassMsg('');
    if (newPass.length < 10) {
      setPassErr('New password must be at least 10 characters.');
      return;
    }
    setSavingPass(true);
    try {
      await api.changePassword(currPass, newPass);
      setCurrPass('');
      setNewPass('');
      setPassMsg('Administrator password updated and other sessions invalidated.');
    } catch (err) {
      setPassErr(err instanceof Error ? err.message : 'Failed to change password');
    } finally {
      setSavingPass(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
          Security Policy &amp; Settings
        </h2>
        <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
          Configure memory auto-lock, streaming chunk size, YubiKey MFA login policy, and offline CLI binaries.
        </p>
      </div>

      {/* Account Profile Card */}
      {user && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 flex items-center justify-between gap-4 shadow-2xs">
          <div className="flex items-center gap-3.5">
            <UserAvatar user={user} size="lg" showOnlineDot />
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                {user.display_name || user.username}
              </div>
              <div className="text-xs text-slate-500 dark:text-neutral-400">
                {user.role} · Last login {formatRelativeTime(user.last_login_at)}
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300">
            Argon2id (64 MiB)
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Vault Security Policy */}
        <form
          onSubmit={handleSavePolicy}
          className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 space-y-4 shadow-2xs"
        >
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Vault Security Policy
            </h3>
          </div>

          {policyMsg && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300 text-xs">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{policyMsg}</span>
            </div>
          )}
          {policyErr && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{policyErr}</span>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              Browser Memory Auto-Lock (Minutes)
            </label>
            <select
              value={autoLockMin}
              onChange={(e) => setAutoLockMin(Number(e.target.value))}
              className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100"
            >
              <option value={5}>5 minutes (High Security)</option>
              <option value={15}>15 minutes (Recommended)</option>
              <option value={30}>30 minutes</option>
              <option value={60}>60 minutes</option>
            </select>
            <p className="text-[11px] text-slate-400 dark:text-neutral-500 mt-1">
              Automatically zeroizes the unwrapped Vault Master Key from browser RAM after inactivity.
            </p>
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              Streaming AES-256-GCM Chunk Size
            </label>
            <select
              value={chunkSize}
              onChange={(e) => setChunkSize(Number(e.target.value))}
              className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100"
            >
              <option value={524288}>512 KiB</option>
              <option value={1048576}>1 MiB (Recommended)</option>
              <option value={4194304}>4 MiB (Fast LAN / Large Drives)</option>
              <option value={8388608}>8 MiB</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              Public Server URL
            </label>
            <input
              type="url"
              value={serverURL}
              onChange={(e) => setServerURL(e.target.value)}
              placeholder="https://vault.example.com"
              className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100"
            />
          </div>

          <label className="flex items-start gap-2.5 p-3 rounded-xl border border-slate-200/80 dark:border-neutral-800 bg-slate-50/50 dark:bg-neutral-800/40 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={requireYKLogin}
              disabled={!hasYubiKeys && !requireYKLogin}
              onChange={(e) => setRequireYKLogin(e.target.checked)}
              className="mt-0.5 rounded border-slate-300 dark:border-neutral-600 text-indigo-600"
            />
            <div>
              <div className="font-medium text-slate-800 dark:text-neutral-200">
                Require YubiKey Hardware MFA on Web Login
              </div>
              <div className="text-slate-500 dark:text-neutral-400 mt-0.5">
                {hasYubiKeys
                  ? 'Password login will require a FIDO2 YubiKey touch before issuing a session cookie.'
                  : 'Enroll at least one YubiKey first to enable mandatory hardware MFA.'}
              </div>
            </div>
          </label>

          <button
            type="submit"
            disabled={savingPolicy}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" />
            {savingPolicy ? 'Saving...' : 'Save Security Policy'}
          </button>
        </form>

        {/* Change Password */}
        <form
          onSubmit={handleChangePassword}
          className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 space-y-4 shadow-2xs"
        >
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Change Account Password
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-neutral-400">
            Account password protects web access only — it does NOT encrypt your drives (only your YubiKeys and Printed Recovery Kit can unwrap your Vault Master Key).
          </p>

          {passMsg && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300 text-xs">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{passMsg}</span>
            </div>
          )}
          {passErr && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{passErr}</span>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              Current Password
            </label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={currPass}
              onChange={(e) => setCurrPass(e.target.value)}
              className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              New Password (Min 10 Characters)
            </label>
            <input
              type="password"
              required
              minLength={10}
              autoComplete="new-password"
              value={newPass}
              onChange={(e) => setNewPass(e.target.value)}
              className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100"
            />
          </div>

          <button
            type="submit"
            disabled={savingPass}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5" />
            {savingPass ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      {/* Cryptographic & Transport Identity */}
      {info && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 space-y-4 shadow-2xs">
          <div className="flex items-center gap-2">
            <Package className="w-4 h-4 text-slate-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Cryptographic Runtime &amp; Offline CLI Tools
            </h3>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                Cipher &amp; Container Suite
              </div>
              <div className="text-slate-800 dark:text-neutral-200">{EVLT_CIPHER_SUITE}</div>
              <div className="text-slate-500 dark:text-neutral-400">
                Chunk Size: {formatBytes(info.default_chunk_size)} · Server v{info.version}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800 space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                WebAuthn Relying Party (FIDO2)
              </div>
              <div className="text-slate-800 dark:text-neutral-200">RP ID: {info.rp_id}</div>
              <div className="text-slate-500 dark:text-neutral-400 truncate">Origin: {info.rp_origin}</div>
            </div>

            {info.tls_fingerprint && (
              <div className="md:col-span-2 p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                    Server TLS Certificate SHA-256 Pin
                  </div>
                  <div className="text-slate-800 dark:text-neutral-200 truncate mt-0.5">
                    {info.tls_fingerprint}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => copy('tls', info.tls_fingerprint)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-neutral-700 text-slate-600 dark:text-neutral-300 shrink-0 cursor-pointer"
                >
                  {copied === 'tls' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied === 'tls' ? 'Copied' : 'Copy'}
                </button>
              </div>
            )}
          </div>

          {info.android_apk_available && (
            <div className="pt-3 border-t border-slate-100 dark:border-neutral-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                <span className="p-2 rounded-xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200 mt-0.5">
                  <Smartphone className="w-4 h-4" />
                </span>
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-neutral-100">
                    Vault for Android (Native Kotlin + YubiKey NFC/USB-C)
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-neutral-400 mt-0.5">
                    Includes direct YubiKey CTAP2 PRF over NFC &amp; USB-C, Camera QR Recovery Kit scanner, FLAG_SECURE screenshot protection, and 100% offline .evlt decryption.
                  </p>
                </div>
              </div>
              <a
                href="/downloads/android/vault-android.apk"
                download="vault-android.apk"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium shrink-0 transition"
              >
                <Download className="w-3.5 h-3.5" />
                Download vault-android.apk
              </a>
            </div>
          )}

          {info.available_cli_binaries && info.available_cli_binaries.length > 0 && (
            <div className="pt-2 space-y-2">
              <div className="text-xs font-medium text-slate-700 dark:text-neutral-300">
                Download Prebuilt Standalone Offline <code className="font-mono">vault-cli</code> Binaries
              </div>
              <div className="flex flex-wrap gap-2">
                {info.available_cli_binaries.map((bin) => (
                  <a
                    key={bin}
                    href={`/downloads/cli/${encodeURIComponent(bin)}`}
                    download={bin}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 hover:bg-slate-50 dark:hover:bg-neutral-800 text-xs font-mono text-slate-700 dark:text-neutral-200 transition"
                  >
                    <Download className="w-3.5 h-3.5" />
                    {bin}
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
