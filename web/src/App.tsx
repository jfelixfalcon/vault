import { useCallback, useEffect, useRef, useState } from 'react';
import {
  LayoutDashboard,
  HardDrive,
  FileKey2,
  KeyRound,
  Activity,
  Settings,
  LogOut,
  Lock,
  Unlock,
} from 'lucide-react';
import { api } from './api';
import { useTheme } from './theme';
import { zeroize } from './crypto/encoding';
import { decryptArchiveMetadataFromRecord } from './crypto/evlt';
import type {
  ArchiveMetadata,
  ArchiveRecord,
  AuditChainStatus,
  AuditEvent,
  AuthStatus,
  DashboardSummary,
  KeySlotRecord,
  ServerInfo,
  VaultState,
} from './types';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { ArchivesView } from './components/ArchivesView';
import { DecryptView } from './components/DecryptView';
import { KeysView } from './components/KeysView';
import { AuditView } from './components/AuditView';
import { SettingsView } from './components/SettingsView';
import { ThemeToggle } from './components/ThemeToggle';
import { SidebarUserCard, UserAvatar } from './components/UserAvatar';
import { VaultUnlockModal } from './components/VaultUnlockModal';
import { EncryptDriveModal } from './components/EncryptDriveModal';

type Tab = 'dashboard' | 'archives' | 'decrypt' | 'keys' | 'audit' | 'settings';

export default function App() {
  const { theme, setTheme } = useTheme();
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [tab, setTab] = useState<Tab>('dashboard');

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [vaultState, setVaultState] = useState<VaultState | null>(null);
  const [keySlots, setKeySlots] = useState<KeySlotRecord[]>([]);
  const [archives, setArchives] = useState<ArchiveRecord[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [auditChain, setAuditChain] = useState<AuditChainStatus | null>(null);
  const [serverInfo, setServerInfo] = useState<ServerInfo | null>(null);
  const [liveConnected, setLiveConnected] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  // Ephemeral in-memory Vault Master Key (NEVER persisted to localStorage, sessionStorage, cookies, or server!)
  const vmkRef = useRef<Uint8Array<ArrayBuffer> | null>(null);
  const [vmkVersion, setVmkVersion] = useState(0);
  const [unlockedByLabel, setUnlockedByLabel] = useState('');
  const [decryptedMeta, setDecryptedMeta] = useState<Record<string, ArchiveMetadata>>({});
  const [secondsToAutoLock, setSecondsToAutoLock] = useState<number | null>(null);
  const lastActivityRef = useRef<number>(Date.now());

  const [showUnlockModal, setShowUnlockModal] = useState(false);
  const [showEncryptModal, setShowEncryptModal] = useState(false);
  const [inspectArchive, setInspectArchive] = useState<ArchiveRecord | null>(null);

  const lockVault = useCallback(() => {
    if (vmkRef.current) {
      zeroize(vmkRef.current);
      vmkRef.current = null;
    }
    setUnlockedByLabel('');
    setDecryptedMeta({});
    setSecondsToAutoLock(null);
    setVmkVersion((v) => v + 1);
  }, []);

  const handleUnlocked = useCallback((newVmk: Uint8Array<ArrayBuffer>, label: string) => {
    if (vmkRef.current) zeroize(vmkRef.current);
    vmkRef.current = newVmk;
    setUnlockedByLabel(label);
    lastActivityRef.current = Date.now();
    setVmkVersion((v) => v + 1);
  }, []);

  const loadAuth = useCallback(async () => {
    try {
      const st = await api.authStatus();
      setAuth(st);
    } catch {
      setAuth({
        setup_required: false,
        authenticated: false,
        username: '',
        vault_initialized: false,
        has_yubikeys: false,
        require_yubikey_login: false,
      });
    }
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      const [sum, vsRes, arcs, auditRes, info] = await Promise.all([
        api.dashboard(),
        api.getVaultState(),
        api.listArchives(),
        api.listAuditLogs(200),
        api.serverInfo(),
      ]);
      setSummary(sum);
      setVaultState(vsRes.vault);
      setKeySlots(vsRes.key_slots);
      setArchives(arcs);
      setAudit(auditRes.events);
      setAuditChain(auditRes.chain);
      setServerInfo(info);
    } catch (err) {
      if (err instanceof Error && err.message.toLowerCase().includes('auth')) {
        lockVault();
        loadAuth();
      }
    } finally {
      setRefreshing(false);
    }
  }, [loadAuth, lockVault]);

  useEffect(() => {
    loadAuth();
  }, [loadAuth]);

  useEffect(() => {
    if (!auth?.authenticated) return;
    refreshAll();

    const es = new EventSource('/api/v1/events');
    es.addEventListener('connected', () => setLiveConnected(true));
    es.addEventListener('update', () => {
      refreshAll();
    });
    es.onerror = () => setLiveConnected(false);

    const timer = setInterval(refreshAll, 20000);
    return () => {
      es.close();
      clearInterval(timer);
    };
  }, [auth?.authenticated, refreshAll]);

  // Whenever VMK is unlocked or archives refresh, decrypt archive labels strictly in-browser!
  useEffect(() => {
    const vmk = vmkRef.current;
    if (!vmk || archives.length === 0) {
      if (!vmk) setDecryptedMeta({});
      return;
    }
    let active = true;
    Promise.all(
      archives.map(async (arc) => {
        try {
          const meta = await decryptArchiveMetadataFromRecord(arc, vmk);
          return [arc.id, meta] as const;
        } catch {
          return null;
        }
      })
    ).then((pairs) => {
      if (!active) return;
      const next: Record<string, ArchiveMetadata> = {};
      for (const p of pairs) {
        if (p) next[p[0]] = p[1];
      }
      setDecryptedMeta(next);
    });
    return () => {
      active = false;
    };
  }, [archives, vmkVersion]);

  // Inactivity Auto-Lock timer + zeroize VMK on tab unload
  const autoLockMinutes = vaultState?.auto_lock_minutes || serverInfo?.auto_lock_minutes || 15;
  useEffect(() => {
    const onUnload = () => {
      if (vmkRef.current) zeroize(vmkRef.current);
    };
    window.addEventListener('beforeunload', onUnload);
    return () => window.removeEventListener('beforeunload', onUnload);
  }, []);

  useEffect(() => {
    if (!vmkRef.current) {
      setSecondsToAutoLock(null);
      return;
    }
    const touch = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener('pointerdown', touch, { passive: true });
    window.addEventListener('keydown', touch, { passive: true });

    const interval = setInterval(() => {
      if (!vmkRef.current) return;
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const remaining = autoLockMinutes * 60 - elapsedSec;
      if (remaining <= 0) {
        lockVault();
      } else {
        setSecondsToAutoLock(remaining);
      }
    }, 1000);

    return () => {
      window.removeEventListener('pointerdown', touch);
      window.removeEventListener('keydown', touch);
      clearInterval(interval);
    };
  }, [autoLockMinutes, lockVault, vmkVersion]);

  async function handleLogout() {
    lockVault();
    await api.logout();
    loadAuth();
  }

  if (!auth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-neutral-950 text-slate-400 text-sm">
        Loading Vault...
      </div>
    );
  }

  if (!auth.authenticated) {
    return (
      <AuthView
        setupRequired={auth.setup_required}
        hasYubiKeys={auth.has_yubikeys}
        oidcEnabled={Boolean(auth.oidc_enabled)}
        oidcProviderName={auth.oidc_provider_name || 'OIDC SSO'}
        disableLocalLogin={Boolean(auth.disable_local_login)}
        theme={theme}
        onThemeChange={setTheme}
        onAuthenticated={(username, user) =>
          setAuth({ ...auth, setup_required: false, authenticated: true, username, user: user ?? null })
        }
      />
    );
  }

  const vaultUnlocked = Boolean(vmkRef.current);
  const activeKeyCount = keySlots.filter((s) => !s.revoked).length;
  const hasYubiKeys = keySlots.some(
    (s) => !s.revoked && (s.slot_type === 'yubikey_prf' || s.slot_type === 'yubikey_gate_passphrase')
  );

  const navItems: { id: Tab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'dashboard', label: 'Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
    {
      id: 'archives',
      label: 'Encrypted Drives',
      icon: <HardDrive className="w-4 h-4" />,
      badge: archives.length,
    },
    { id: 'decrypt', label: 'Local Decryptor', icon: <FileKey2 className="w-4 h-4" /> },
    {
      id: 'keys',
      label: 'Keys & Recovery',
      icon: <KeyRound className="w-4 h-4" />,
      badge: activeKeyCount,
    },
    { id: 'audit', label: 'Audit Chain', icon: <Activity className="w-4 h-4" /> },
    { id: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4" /> },
  ];

  const autoLockDisplay =
    secondsToAutoLock !== null
      ? `${Math.floor(secondsToAutoLock / 60)}:${String(secondsToAutoLock % 60).padStart(2, '0')}`
      : '';

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-50 dark:bg-neutral-950 text-slate-900 dark:text-neutral-100 transition-colors duration-150">
      {/* Sidebar — Matches Truster 1:1 */}
      <aside className="no-print w-full md:w-64 bg-white dark:bg-neutral-900 border-b md:border-b-0 md:border-r border-slate-200/80 dark:border-neutral-800 flex flex-col shrink-0">
        <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#0a0c16] border border-slate-200/70 dark:border-neutral-700/80 overflow-hidden flex items-center justify-center shadow-sm shadow-cyan-500/15 dark:shadow-violet-500/15 shrink-0">
              <img
                src="/vault-logo.png"
                alt="Vault"
                className="w-full h-full object-cover"
              />
            </div>
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-neutral-100 leading-tight">
                Vault
              </div>
              <div className="text-[11px] text-slate-400 dark:text-neutral-500">
                Zero-Knowledge Vault
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span
              title={liveConnected ? 'Live updates connected' : 'Reconnecting live stream'}
              className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-neutral-400"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  liveConnected ? 'bg-emerald-500 animate-pulse' : 'bg-slate-300 dark:bg-neutral-600'
                }`}
              />
              {liveConnected ? 'Live' : 'Sync'}
            </span>
            <div className="md:hidden flex items-center gap-2">
              <ThemeToggle theme={theme} onChange={setTheme} />
              <button
                type="button"
                onClick={() => setTab('settings')}
                title={auth.user?.display_name || auth.username}
                className="cursor-pointer"
              >
                <UserAvatar user={auth.user} fallbackName={auth.username} size="sm" />
              </button>
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {/* Vault Lock Status Pill in Sidebar */}
        {vaultState?.initialized && (
          <div className="px-3 pt-3">
            {vaultUnlocked ? (
              <div className="rounded-xl border border-emerald-200/90 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-500/10 px-3 py-2 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-800 dark:text-emerald-300">
                    <Unlock className="w-3.5 h-3.5 shrink-0" />
                    Unlocked
                  </div>
                  <div className="text-[10px] font-mono text-emerald-700/80 dark:text-emerald-400/80 truncate">
                    Auto-lock {autoLockDisplay || `${autoLockMinutes}m`}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={lockVault}
                  className="px-2 py-1 rounded-lg bg-white dark:bg-neutral-900 border border-emerald-200 dark:border-emerald-500/30 text-[11px] font-medium text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  Lock
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setShowUnlockModal(true)}
                className="w-full rounded-xl border border-amber-200/90 dark:border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/10 hover:bg-amber-100/70 dark:hover:bg-amber-500/15 px-3 py-2 flex items-center justify-between gap-2 text-left transition cursor-pointer"
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-800 dark:text-amber-300">
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  Vault Locked
                </div>
                <span className="text-[11px] font-medium text-amber-700 dark:text-amber-300 underline">
                  Unlock
                </span>
              </button>
            )}
          </div>
        )}

        <nav className="p-3 flex md:flex-col gap-1 overflow-x-auto flex-1">
          {navItems.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-xl text-sm font-medium transition whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                    : 'text-slate-600 dark:text-neutral-400 hover:bg-slate-50 dark:hover:bg-neutral-800/70 hover:text-slate-900 dark:hover:text-neutral-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge !== undefined && (
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-mono ${
                      active
                        ? 'bg-indigo-100 dark:bg-neutral-700 text-indigo-700 dark:text-neutral-200'
                        : 'bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden md:flex flex-col gap-2.5 px-3 py-3 border-t border-slate-100 dark:border-neutral-800 text-xs text-slate-500 dark:text-neutral-400">
          <div className="flex items-center justify-between px-2">
            <span className="text-[11px] font-medium text-slate-400 dark:text-neutral-500">
              Appearance
            </span>
            <ThemeToggle theme={theme} onChange={setTheme} />
          </div>
          <SidebarUserCard
            user={auth.user}
            fallbackUsername={auth.username}
            refreshing={refreshing}
            vaultUnlocked={vaultUnlocked}
            onLockVault={lockVault}
            onRefresh={refreshAll}
            onOpenSettings={() => setTab('settings')}
            onLogout={handleLogout}
          />
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-5 sm:p-8 max-w-7xl w-full mx-auto">
        {tab === 'dashboard' && (
          <DashboardView
            summary={summary}
            archives={archives}
            decryptedMeta={decryptedMeta}
            keySlots={keySlots}
            audit={audit}
            vaultUnlocked={vaultUnlocked}
            onNavigate={(next) => setTab(next)}
            onOpenEncrypt={() => setShowEncryptModal(true)}
            onOpenUnlock={() => setShowUnlockModal(true)}
          />
        )}
        {tab === 'archives' && (
          <ArchivesView
            vaultInitialized={Boolean(vaultState?.initialized)}
            vaultUnlocked={vaultUnlocked}
            archives={archives}
            decryptedMeta={decryptedMeta}
            keySlots={keySlots}
            onRefresh={refreshAll}
            onOpenEncrypt={() => setShowEncryptModal(true)}
            onOpenUnlock={() => setShowUnlockModal(true)}
            onInspectArchive={(arc) => {
              setInspectArchive(arc);
              setTab('decrypt');
            }}
            onGoToKeys={() => setTab('keys')}
          />
        )}
        {tab === 'decrypt' && (
          <DecryptView
            vaultId={vaultState?.vault_id ?? ''}
            sessionVmk={vmkRef.current}
            serverArchiveToInspect={inspectArchive}
            serverInfo={serverInfo}
            onClearServerArchive={() => setInspectArchive(null)}
          />
        )}
        {tab === 'keys' && (
          <KeysView
            vault={vaultState}
            keySlots={keySlots}
            vmk={vmkRef.current}
            unlockedByLabel={unlockedByLabel}
            onUnlocked={handleUnlocked}
            onLockVault={lockVault}
            onOpenUnlock={() => setShowUnlockModal(true)}
            onRefresh={refreshAll}
          />
        )}
        {tab === 'audit' && (
          <AuditView
            events={audit}
            chain={auditChain}
            onChainChecked={(next) => setAuditChain(next)}
          />
        )}
        {tab === 'settings' && (
          <SettingsView
            info={serverInfo}
            user={auth.user}
            hasYubiKeys={hasYubiKeys}
            onUpdated={(next) => setServerInfo(next)}
          />
        )}
      </main>

      {/* Modals */}
      {vaultState?.initialized && (
        <>
          <VaultUnlockModal
            open={showUnlockModal}
            vault={vaultState}
            keySlots={keySlots}
            onClose={() => setShowUnlockModal(false)}
            onUnlocked={handleUnlocked}
          />
          <EncryptDriveModal
            open={showEncryptModal}
            vaultId={vaultState.vault_id}
            vmk={vmkRef.current}
            keySlots={keySlots}
            defaultChunkSize={vaultState.default_chunk_size}
            onRequireUnlock={() => setShowUnlockModal(true)}
            onClose={() => setShowEncryptModal(false)}
            onSealed={() => {
              refreshAll();
            }}
          />
        </>
      )}
    </div>
  );
}
