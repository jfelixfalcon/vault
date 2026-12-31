import { useEffect, useState } from 'react';
import { Lock, AlertCircle, KeyRound, Usb, Loader2 } from 'lucide-react';
import { api } from '../api';
import { loginWithYubiKey } from '../crypto/webauthn';
import type { ThemeMode } from '../theme';
import type { UserProfile } from '../types';
import { ThemeToggle } from './ThemeToggle';
import { GoogleBadgeIcon } from './UserAvatar';

interface AuthViewProps {
  setupRequired: boolean;
  hasYubiKeys: boolean;
  oidcEnabled: boolean;
  oidcProviderName: string;
  disableLocalLogin: boolean;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onAuthenticated: (username: string, user?: UserProfile | null) => void;
}

export function AuthView({
  setupRequired,
  hasYubiKeys,
  oidcEnabled,
  oidcProviderName,
  disableLocalLogin,
  theme,
  onThemeChange,
  onAuthenticated,
}: AuthViewProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [mfaToken, setMfaToken] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [ykLoading, setYkLoading] = useState(false);

  // Surface any OIDC callback error returned via ?auth_error=...
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const authErr = params.get('auth_error');
    if (authErr) {
      setError(authErr);
      params.delete('auth_error');
      const next = params.toString()
        ? `${window.location.pathname}?${params.toString()}`
        : window.location.pathname;
      window.history.replaceState({}, '', next);
    }
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (setupRequired && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (setupRequired && password.length < 10) {
      setError('Administrator password must be at least 10 characters.');
      return;
    }
    setLoading(true);
    try {
      if (setupRequired) {
        const res = await api.setup(username, password);
        onAuthenticated(res.username, res.user);
      } else {
        const res = await api.login(username, password);
        if (res.mfa_required && res.mfa_token) {
          setMfaToken(res.mfa_token);
          await triggerYubiKeyAuth(res.mfa_token);
          return;
        }
        onAuthenticated(res.username, res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  async function triggerYubiKeyAuth(tokenOverride?: string) {
    setError('');
    setYkLoading(true);
    try {
      const tok = tokenOverride ?? (mfaToken || undefined);
      const res = await loginWithYubiKey({
        username: tok ? undefined : username.trim() || 'admin',
        mfaToken: tok,
      });
      onAuthenticated(res.username, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'YubiKey authentication failed');
    } finally {
      setYkLoading(false);
    }
  }

  const isGoogle = oidcProviderName.toLowerCase().includes('google');
  const showOidcButton = oidcEnabled && !setupRequired;
  const showYubiKeyButton = hasYubiKeys && !setupRequired;
  const showLocalForm = !disableLocalLogin || setupRequired;

  return (
    <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-slate-50 via-white to-indigo-50/40 dark:from-neutral-950 dark:via-neutral-950 dark:to-neutral-900 p-6 relative">
      <div className="absolute top-5 right-5">
        <ThemeToggle theme={theme} onChange={onThemeChange} />
      </div>

      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-[#0a0c16] border border-slate-200/80 dark:border-neutral-700/80 overflow-hidden shadow-lg shadow-cyan-500/15 dark:shadow-violet-500/20 mb-4">
            <img
              src="/vault-logo.png"
              alt="Vault"
              className="w-full h-full object-cover"
            />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-neutral-100">
            Vault
          </h1>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-1">
            {setupRequired
              ? 'Create your vault administrator account to begin zero-knowledge setup.'
              : mfaToken
                ? 'Touch your enrolled YubiKey to complete hardware MFA verification.'
                : 'Sign in to access your zero-knowledge encrypted drive vault.'}
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-sm p-7 space-y-5">
          {error && (
            <div className="flex items-start gap-2.5 p-3.5 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-sm">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {mfaToken ? (
            <div className="space-y-4 text-center py-2">
              <div className="inline-flex items-center justify-center w-12 h-12 rounded-2xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-200 mx-auto">
                <Usb className="w-6 h-6" />
              </div>
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-neutral-100">
                  Hardware YubiKey Required
                </p>
                <p className="text-xs text-slate-500 dark:text-neutral-400 mt-1">
                  Insert and touch your registered YubiKey to verify physical presence.
                </p>
              </div>
              <button
                type="button"
                disabled={ykLoading}
                onClick={() => triggerYubiKeyAuth()}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 shadow-sm transition cursor-pointer"
              >
                {ykLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                {ykLoading ? 'Waiting for YubiKey touch...' : 'Verify with YubiKey'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMfaToken('');
                  setError('');
                }}
                className="text-xs text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200 cursor-pointer"
              >
                Back to sign in
              </button>
            </div>
          ) : (
            <>
              {(showOidcButton || showYubiKeyButton) && (
                <div className="space-y-2.5">
                  {showOidcButton && (
                    <a
                      href="/api/v1/auth/oidc/login"
                      className="w-full flex items-center justify-center gap-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 shadow-sm transition"
                    >
                      {isGoogle ? (
                        <span className="w-5 h-5 rounded-full bg-white flex items-center justify-center shrink-0">
                          <GoogleBadgeIcon className="w-3.5 h-3.5" />
                        </span>
                      ) : (
                        <KeyRound className="w-4 h-4 shrink-0" />
                      )}
                      Sign in with {oidcProviderName || 'OIDC SSO'}
                    </a>
                  )}

                  {showYubiKeyButton && (
                    <button
                      type="button"
                      disabled={ykLoading}
                      onClick={() => triggerYubiKeyAuth()}
                      className="w-full flex items-center justify-center gap-2.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700/80 text-slate-800 dark:text-neutral-100 font-medium text-sm py-2.5 px-4 shadow-2xs transition cursor-pointer"
                    >
                      {ykLoading ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Usb className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
                      )}
                      {ykLoading ? 'Touch your YubiKey...' : 'Sign in with YubiKey (FIDO2)'}
                    </button>
                  )}
                </div>
              )}

              {(showOidcButton || showYubiKeyButton) && showLocalForm && (
                <div className="relative flex items-center py-0.5">
                  <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
                  <span className="shrink mx-3 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                    or account password
                  </span>
                  <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
                </div>
              )}

              {showLocalForm && (
                <form onSubmit={handleSubmit} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                      Username
                    </label>
                    <input
                      type="text"
                      required
                      autoComplete="username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                      placeholder="admin"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                      Password
                    </label>
                    <input
                      type="password"
                      required
                      minLength={setupRequired ? 10 : 1}
                      autoComplete={setupRequired ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                      placeholder={setupRequired ? 'At least 10 characters' : '••••••••'}
                    />
                  </div>

                  {setupRequired && (
                    <div>
                      <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                        Confirm Password
                      </label>
                      <input
                        type="password"
                        required
                        minLength={10}
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                        placeholder="Repeat password"
                      />
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={loading}
                    className={`w-full flex items-center justify-center gap-2 rounded-xl font-medium text-sm py-2.5 px-4 shadow-sm transition cursor-pointer disabled:opacity-60 ${
                      showOidcButton
                        ? 'border border-slate-200 dark:border-neutral-700 bg-slate-900 hover:bg-slate-800 dark:bg-neutral-800 dark:hover:bg-neutral-700 text-white'
                        : 'bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950'
                    }`}
                  >
                    <Lock className="w-4 h-4" />
                    {loading
                      ? 'Please wait...'
                      : setupRequired
                        ? 'Create Vault Administrator'
                        : 'Sign In'}
                  </button>
                </form>
              )}
            </>
          )}

          <p className="text-xs text-center text-slate-400 dark:text-neutral-500">
            Zero-Knowledge E2EE · OIDC PKCE · AES-256-GCM-STREAM · YubiKey &amp; Android HSM
          </p>
        </div>
      </div>
    </div>
  );
}
