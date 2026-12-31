import { useEffect, useRef, useState } from 'react';
import {
  Building2,
  ChevronUp,
  Clock,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { formatRelativeTime } from '../api';
import type { UserProfile } from '../types';

function computeInitials(name: string, email: string): string {
  const src = (name || email || 'A').trim();
  const parts = src.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

export function GoogleBadgeIcon({ className = 'w-3.5 h-3.5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.745 12.27c0-.79-.07-1.54-.19-2.27h-11.3v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
      />
      <path
        fill="#34A853"
        d="M12.255 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96h-3.98v3.09C3.515 21.3 7.565 24 12.255 24z"
      />
      <path
        fill="#FBBC05"
        d="M5.525 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62h-3.98a11.86 11.86 0 000 10.76l3.98-3.09z"
      />
      <path
        fill="#EA4335"
        d="M12.255 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C18.205 1.19 15.495 0 12.255 0c-4.69 0-8.74 2.7-10.71 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
      />
    </svg>
  );
}

interface UserAvatarProps {
  user?: UserProfile | null;
  fallbackName?: string;
  size?: 'sm' | 'md' | 'lg';
  showOnlineDot?: boolean;
}

export function UserAvatar({
  user,
  fallbackName = 'Admin',
  size = 'md',
  showOnlineDot = false,
}: UserAvatarProps) {
  const [imgFailed, setImgFailed] = useState(false);

  const picture = user?.picture_url;
  useEffect(() => {
    setImgFailed(false);
  }, [picture]);

  const dims =
    size === 'lg'
      ? 'w-12 h-12 text-sm'
      : size === 'sm'
        ? 'w-7 h-7 text-[11px]'
        : 'w-9 h-9 text-xs';

  const initials = computeInitials(
    user?.display_name || user?.username || fallbackName,
    user?.email || ''
  );

  return (
    <div className="relative shrink-0">
      {picture && !imgFailed ? (
        <img
          src={picture}
          alt={user?.display_name || user?.username || 'User avatar'}
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
          className={`${dims} rounded-full object-cover ring-1 ring-slate-200 dark:ring-neutral-700 bg-slate-100 dark:bg-neutral-800`}
        />
      ) : (
        <div
          className={`${dims} rounded-full flex items-center justify-center font-semibold tracking-tight bg-indigo-100 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-200 ring-1 ring-indigo-200/70 dark:ring-neutral-700 select-none`}
        >
          {initials}
        </div>
      )}
      {showOnlineDot && (
        <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-500 ring-2 ring-white dark:ring-neutral-900" />
      )}
    </div>
  );
}

interface ProviderBadgeProps {
  provider: string;
}

export function ProviderBadge({ provider }: ProviderBadgeProps) {
  const lower = (provider || 'local').toLowerCase();
  const isGoogle = lower.includes('google');
  const isLocal = lower === 'local';

  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-100 dark:bg-neutral-800 text-slate-700 dark:text-neutral-200 border border-slate-200/80 dark:border-neutral-700">
      {isGoogle ? (
        <GoogleBadgeIcon className="w-3 h-3 shrink-0" />
      ) : (
        <KeyRound className="w-3 h-3 text-slate-400 dark:text-neutral-400 shrink-0" />
      )}
      {isLocal ? 'Local Account' : `${provider} SSO`}
    </span>
  );
}

interface SidebarUserCardProps {
  user?: UserProfile | null;
  fallbackUsername: string;
  refreshing: boolean;
  vaultUnlocked: boolean;
  onLockVault: () => void;
  onRefresh: () => void;
  onOpenSettings: () => void;
  onLogout: () => void;
}

export function SidebarUserCard({
  user,
  fallbackUsername,
  refreshing,
  vaultUnlocked,
  onLockVault,
  onRefresh,
  onOpenSettings,
  onLogout,
}: SidebarUserCardProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    function handleOutside(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [open]);

  const displayName = user?.display_name || user?.username || fallbackUsername;
  const email = user?.email || (user?.username?.includes('@') ? user.username : '');
  const subLabel = email && email !== displayName ? email : user?.role || 'Vault Administrator';

  return (
    <div ref={containerRef} className="relative">
      {open && (
        <div className="absolute bottom-full left-0 right-0 mb-2 z-40 rounded-2xl bg-white dark:bg-neutral-900 border border-slate-200/90 dark:border-neutral-800 shadow-xl overflow-hidden">
          <div className="p-4 space-y-3 border-b border-slate-100 dark:border-neutral-800">
            <div className="flex items-center gap-3">
              <UserAvatar user={user} fallbackName={fallbackUsername} size="lg" />
              <div className="min-w-0">
                <div className="text-sm font-semibold text-slate-900 dark:text-neutral-100 truncate">
                  {displayName}
                </div>
                {email && (
                  <div className="text-xs text-slate-500 dark:text-neutral-400 truncate" title={email}>
                    {email}
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                <ShieldCheck className="w-3 h-3" />
                Zero-Knowledge
              </span>
              <ProviderBadge provider={user?.auth_provider || 'local'} />
              {user?.hosted_domain && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 border border-slate-200/80 dark:border-neutral-700">
                  <Building2 className="w-3 h-3" />
                  {user.hosted_domain}
                </span>
              )}
            </div>

            {user?.last_login_at && (
              <div className="flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-neutral-500">
                <Clock className="w-3 h-3" />
                Signed in {formatRelativeTime(user.last_login_at)}
              </div>
            )}
          </div>

          <div className="p-1.5 space-y-0.5 text-xs">
            {vaultUnlocked && (
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onLockVault();
                }}
                className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-500/15 transition cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5" />
                Lock Vault &amp; Wipe Keys
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onOpenSettings();
              }}
              className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-slate-700 dark:text-neutral-200 hover:bg-slate-50 dark:hover:bg-neutral-800 transition cursor-pointer"
            >
              <Settings className="w-3.5 h-3.5 text-slate-400 dark:text-neutral-400" />
              Security Policy &amp; Settings
            </button>
            <button
              type="button"
              onClick={() => {
                onRefresh();
                setOpen(false);
              }}
              className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-slate-700 dark:text-neutral-200 hover:bg-slate-50 dark:hover:bg-neutral-800 transition cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-slate-400 dark:text-neutral-400 ${
                  refreshing ? 'animate-spin' : ''
                }`}
              />
              Refresh Vault State
            </button>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onLogout();
              }}
              className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      )}

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full flex items-center gap-2.5 p-2 rounded-xl hover:bg-slate-50 dark:hover:bg-neutral-800/80 border border-transparent hover:border-slate-200/80 dark:hover:border-neutral-800 transition text-left cursor-pointer"
      >
        <UserAvatar user={user} fallbackName={fallbackUsername} size="md" showOnlineDot />
        <div className="min-w-0 flex-1">
          <div className="text-xs font-semibold text-slate-900 dark:text-neutral-100 truncate">
            {displayName}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-neutral-400 truncate" title={subLabel}>
            {subLabel}
          </div>
        </div>
        <ChevronUp
          className={`w-4 h-4 text-slate-400 dark:text-neutral-500 shrink-0 transition-transform ${
            open ? 'rotate-180' : ''
          }`}
        />
      </button>
    </div>
  );
}
