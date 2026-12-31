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
  Globe,
  Sparkles,
  FlaskConical,
  Building2,
  Clock,
  ShieldCheck,
} from 'lucide-react';
import { api, formatBytes, formatRelativeTime } from '../api';
import { EVLT_CIPHER_SUITE } from '../crypto/evlt';
import type {
  OIDCConfigView,
  OIDCDiscoveryResult,
  ServerInfo,
  UserProfile,
} from '../types';
import { ProviderBadge, UserAvatar } from './UserAvatar';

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

  // OIDC SSO config state
  const [oidcLoaded, setOidcLoaded] = useState(false);
  const [oidcEnabled, setOidcEnabled] = useState(false);
  const [oidcProviderName, setOidcProviderName] = useState('Google');
  const [oidcIssuer, setOidcIssuer] = useState('');
  const [oidcClientID, setOidcClientID] = useState('');
  const [oidcClientSecret, setOidcClientSecret] = useState('');
  const [oidcHasSecret, setOidcHasSecret] = useState(false);
  const [oidcRedirectURL, setOidcRedirectURL] = useState('');
  const [oidcComputedRedirect, setOidcComputedRedirect] = useState('');
  const [oidcScopes, setOidcScopes] = useState('openid, email, profile');
  const [oidcAllowedEmails, setOidcAllowedEmails] = useState('');
  const [oidcAllowedDomains, setOidcAllowedDomains] = useState('');
  const [oidcDisableLocal, setOidcDisableLocal] = useState(false);
  const [savingOidc, setSavingOidc] = useState(false);
  const [oidcMsg, setOidcMsg] = useState('');
  const [oidcErr, setOidcErr] = useState('');
  const [testingOidc, setTestingOidc] = useState(false);
  const [discoveryRes, setDiscoveryRes] = useState<OIDCDiscoveryResult | null>(null);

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

  useEffect(() => {
    let active = true;
    api
      .getOIDCConfig()
      .then((cfg: OIDCConfigView) => {
        if (!active) return;
        setOidcEnabled(cfg.enabled);
        setOidcProviderName(cfg.provider_name || 'Google');
        setOidcIssuer(cfg.issuer_url || '');
        setOidcClientID(cfg.client_id || '');
        setOidcHasSecret(cfg.has_client_secret);
        setOidcRedirectURL(cfg.redirect_url || '');
        setOidcComputedRedirect(cfg.computed_redirect_url || '');
        setOidcScopes((cfg.scopes ?? ['openid', 'email', 'profile']).join(', '));
        setOidcAllowedEmails((cfg.allowed_emails ?? []).join(', '));
        setOidcAllowedDomains((cfg.allowed_domains ?? []).join(', '));
        setOidcDisableLocal(cfg.disable_local_login);
        setOidcLoaded(true);
      })
      .catch(() => setOidcLoaded(true));
    return () => {
      active = false;
    };
  }, []);

  function copy(key: string, val: string) {
    navigator.clipboard.writeText(val);
    setCopied(key);
    setTimeout(() => setCopied(''), 1800);
  }

  function applyGooglePreset() {
    setOidcProviderName('Google');
    setOidcIssuer('https://accounts.google.com');
    setOidcScopes('openid, email, profile');
    setDiscoveryRes(null);
    setOidcErr('');
    setOidcMsg(
      'Google Cloud OIDC preset applied. Enter your OAuth Client ID, Client Secret, and Allowed Emails/Domains.'
    );
  }

  async function handleTestDiscovery() {
    setOidcErr('');
    setOidcMsg('');
    setDiscoveryRes(null);
    if (!oidcIssuer.trim()) {
      setOidcErr('Enter an OIDC Issuer URL first (e.g. https://accounts.google.com).');
      return;
    }
    setTestingOidc(true);
    try {
      const res = await api.testOIDCDiscovery(oidcIssuer.trim());
      setDiscoveryRes(res);
    } catch (err) {
      setOidcErr(err instanceof Error ? err.message : 'Discovery test failed');
    } finally {
      setTestingOidc(false);
    }
  }

  async function handleSaveOIDC(e: React.FormEvent) {
    e.preventDefault();
    setOidcErr('');
    setOidcMsg('');
    setSavingOidc(true);
    try {
      const splitCSV = (v: string) =>
        v
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      const saved = await api.updateOIDCConfig({
        enabled: oidcEnabled,
        provider_name: oidcProviderName.trim() || 'Google',
        issuer_url: oidcIssuer.trim(),
        client_id: oidcClientID.trim(),
        client_secret: oidcClientSecret.trim() || undefined,
        redirect_url: oidcRedirectURL.trim(),
        scopes: splitCSV(oidcScopes),
        allowed_emails: splitCSV(oidcAllowedEmails),
        allowed_domains: splitCSV(oidcAllowedDomains),
        disable_local_login: oidcDisableLocal,
      });
      setOidcHasSecret(saved.has_client_secret);
      setOidcComputedRedirect(saved.computed_redirect_url);
      setOidcClientSecret('');
      setOidcMsg(
        saved.enabled
          ? `OIDC SSO (${saved.provider_name}) saved and active. Client secret stored encrypted at rest (AES-256-GCM).`
          : 'OIDC configuration saved (currently disabled).'
      );
    } catch (err) {
      setOidcErr(err instanceof Error ? err.message : 'Failed to save OIDC settings');
    } finally {
      setSavingOidc(false);
    }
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

  const inputCls =
    'w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50';

  const isOidcUser = Boolean(user?.auth_provider && user.auth_provider.toLowerCase() !== 'local');

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
          Security Policy &amp; Settings
        </h2>
        <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
          Configure OIDC Single Sign-On, memory auto-lock, streaming chunk size, YubiKey MFA login policy, and offline tools.
        </p>
      </div>

      {/* Signed-in Enterprise User Profile Card */}
      {user && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-2xs">
          <div className="flex items-center gap-4 min-w-0">
            <UserAvatar user={user} size="lg" showOnlineDot />
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-base font-semibold text-slate-900 dark:text-neutral-100 truncate">
                  {user.display_name || user.username}
                </span>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                  <ShieldCheck className="w-3 h-3" />
                  {user.role || 'Administrator'}
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-neutral-400 truncate">
                {user.email || user.username}
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                <ProviderBadge provider={user.auth_provider || 'local'} />
                {user.hosted_domain && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 border border-slate-200/80 dark:border-neutral-700">
                    <Building2 className="w-3 h-3" />
                    {user.hosted_domain}
                  </span>
                )}
                {user.last_login_at && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-slate-400 dark:text-neutral-500">
                    <Clock className="w-3 h-3" />
                    Last sign-in {formatRelativeTime(user.last_login_at)}
                  </span>
                )}
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 self-start sm:self-center">
            {isOidcUser ? 'OIDC PKCE S256' : 'Argon2id (64 MiB)'}
          </span>
        </div>
      )}

      {/* OIDC Single Sign-On (Google Cloud Ready — matches Truster 1:1) */}
      <form
        onSubmit={handleSaveOIDC}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                OIDC Single Sign-On (Google Cloud Ready)
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
              Sign into the Vault web app via Google / OIDC PKCE. Your encrypted drives remain zero-knowledge and still unlock with your YubiKey, Android Phone, or Recovery Kit.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={applyGooglePreset}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-indigo-200 dark:border-neutral-700 bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-200 hover:bg-indigo-100 dark:hover:bg-neutral-700 text-xs font-medium transition cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Use Google Cloud Preset
            </button>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-neutral-300 cursor-pointer">
              <input
                type="checkbox"
                checked={oidcEnabled}
                onChange={(e) => setOidcEnabled(e.target.checked)}
                className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600 dark:accent-neutral-300 focus:ring-indigo-500 dark:focus:ring-neutral-500"
              />
              Enable OIDC
            </label>
          </div>
        </div>

        {/* Redirect URI callout for Google Cloud Console */}
        <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-700 dark:text-neutral-200">
              Authorized Redirect URI (add this in Google Cloud Console → APIs &amp; Services → Credentials → OAuth 2.0 Client)
            </span>
            <button
              type="button"
              onClick={() => copy('oidc-redirect', oidcRedirectURL || oidcComputedRedirect)}
              className="p-1.5 rounded-lg bg-white dark:bg-neutral-800 border border-slate-200 dark:border-neutral-700 text-slate-500 dark:text-neutral-300 hover:text-slate-900 dark:hover:text-white cursor-pointer shrink-0"
              title="Copy Redirect URI"
            >
              {copied === 'oidc-redirect' ? (
                <Check className="w-3.5 h-3.5 text-emerald-500" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
          <div className="font-mono text-xs text-indigo-700 dark:text-neutral-200 break-all">
            {oidcRedirectURL || oidcComputedRedirect || 'Loading...'}
          </div>
        </div>

        {oidcErr && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{oidcErr}</span>
          </div>
        )}
        {oidcMsg && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs">
            <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{oidcMsg}</span>
          </div>
        )}
        {discoveryRes && (
          <div className="p-3.5 rounded-xl bg-emerald-50/70 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs space-y-1">
            <div className="font-medium text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" />
              OIDC Discovery succeeded for {discoveryRes.issuer}
            </div>
            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 break-all">
              Auth: {discoveryRes.authorization_endpoint}
            </div>
            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 break-all">
              JWKS: {discoveryRes.jwks_uri}
            </div>
          </div>
        )}

        {oidcLoaded && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Provider Display Name
                </label>
                <input
                  type="text"
                  value={oidcProviderName}
                  onChange={(e) => setOidcProviderName(e.target.value)}
                  placeholder="Google"
                  className={inputCls}
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Issuer URL
                </label>
                <div className="flex gap-2">
                  <input
                    type="url"
                    value={oidcIssuer}
                    onChange={(e) => setOidcIssuer(e.target.value)}
                    placeholder="https://accounts.google.com"
                    className={`${inputCls} font-mono`}
                  />
                  <button
                    type="button"
                    onClick={handleTestDiscovery}
                    disabled={testingOidc}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700 text-slate-700 dark:text-neutral-200 text-xs font-medium shrink-0 cursor-pointer"
                  >
                    <FlaskConical className="w-3.5 h-3.5" />
                    {testingOidc ? 'Testing...' : 'Test'}
                  </button>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  OAuth 2.0 Client ID
                </label>
                <input
                  type="text"
                  value={oidcClientID}
                  onChange={(e) => setOidcClientID(e.target.value)}
                  placeholder="1234567890-abc.apps.googleusercontent.com"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs font-medium text-slate-600 dark:text-neutral-300">
                    OAuth 2.0 Client Secret
                  </label>
                  {oidcHasSecret && (
                    <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                      Stored encrypted (AES-256-GCM)
                    </span>
                  )}
                </div>
                <input
                  type="password"
                  value={oidcClientSecret}
                  onChange={(e) => setOidcClientSecret(e.target.value)}
                  placeholder={oidcHasSecret ? 'Leave blank to keep existing secret' : 'GOCSPX-...'}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Allowed Emails (comma-separated)
                </label>
                <input
                  type="text"
                  value={oidcAllowedEmails}
                  onChange={(e) => setOidcAllowedEmails(e.target.value)}
                  placeholder="you@gmail.com, ops@example.com"
                  className={inputCls}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Allowed Google Workspace Domains
                </label>
                <input
                  type="text"
                  value={oidcAllowedDomains}
                  onChange={(e) => setOidcAllowedDomains(e.target.value)}
                  placeholder="yourdomain.com (verifies Google hd claim)"
                  className={inputCls}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Redirect URI Override (optional)
                </label>
                <input
                  type="text"
                  value={oidcRedirectURL}
                  onChange={(e) => setOidcRedirectURL(e.target.value)}
                  placeholder="Auto-computed from Public Server URL"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Scopes
                </label>
                <input
                  type="text"
                  value={oidcScopes}
                  onChange={(e) => setOidcScopes(e.target.value)}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-neutral-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oidcDisableLocal}
                  disabled={!oidcEnabled}
                  onChange={(e) => setOidcDisableLocal(e.target.checked)}
                  className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600 dark:accent-neutral-300 focus:ring-indigo-500 dark:focus:ring-neutral-500 disabled:opacity-40"
                />
                Disable local password login (OIDC / YubiKey / Android biometrics only — test SSO first!)
              </label>

              <button
                type="submit"
                disabled={savingOidc}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer shrink-0"
              >
                <Save className="w-3.5 h-3.5" />
                {savingOidc ? 'Saving OIDC...' : 'Save OIDC Settings'}
              </button>
            </div>
          </div>
        )}
      </form>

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
              className={inputCls}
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
              className={inputCls}
            >
              <option value={524288}>512 KiB</option>
              <option value={1048576}>1 MiB (Recommended)</option>
              <option value={4194304}>4 MiB (Fast LAN / Large Drives)</option>
              <option value={8388608}>8 MiB</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
              Public Server URL (also used for OIDC Redirect URI)
            </label>
            <input
              type="url"
              value={serverURL}
              onChange={(e) => setServerURL(e.target.value)}
              placeholder="https://vault.emicolabs.com"
              className={`${inputCls} font-mono`}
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
                Require YubiKey Hardware MFA on Local Password Login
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
              Change Local Account Password
            </h3>
          </div>
          <p className="text-xs text-slate-500 dark:text-neutral-400">
            Account password protects local web access only — it does NOT encrypt your drives (only your YubiKeys, enrolled Android Phone, and Printed Recovery Kit can unwrap your Vault Master Key).
          </p>

          {isOidcUser ? (
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 text-xs text-slate-600 dark:text-neutral-300">
              You are signed in via <strong>{user?.auth_provider} SSO</strong>. Password management is handled by your OIDC identity provider.
            </div>
          ) : (
            <>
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
                  className={inputCls}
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
                  className={inputCls}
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
            </>
          )}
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
                    Vault for Android (Native Kotlin + Biometric HSM + YubiKey NFC/USB-C)
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-neutral-400 mt-0.5">
                    1-tap Android Keystore biometric sign-in &amp; unlock, E2EE desktop remote unlock, YubiKey CTAP2 PRF over NFC/USB-C, QR Recovery scanner, and offline .evlt decryption.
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
