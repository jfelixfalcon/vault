import { useEffect, useRef, useState } from 'react';
import {
  ChevronUp,
  Clock,
  Lock,
  LogOut,
  RefreshCw,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { formatRelativeTime } from '../api';
import type { UserProfile } from '../types';

function computeInitials(name: string): string {
  const src = (name || 'A').trim();
  const parts = src.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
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
  const dims =
    size === 'lg'
      ? 'w-12 h-12 text-sm'
      : size === 'sm'
        ? 'w-7 h-7 text-[11px]'
        : 'w-9 h-9 text-xs';

  const initials = computeInitials(user?.display_name || user?.username || fallbackName);

  return (
    <div className="relative shrink-0">
      <div
        className={`${dims} rounded-full flex items-center justify-center font-semibold tracking-tight bg-indigo-100 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-200 ring-1 ring-indigo-200/70 dark:ring-neutral-700 select-none`}
      >
        {initials}
      </div>
      {showOnlineDot && (
        <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-500 ring-2 ring-white dark:ring-neutral-900" />
      )}
    </div>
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
  const subLabel = user?.role || 'Vault Administrator';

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
                <div className="text-xs text-slate-500 dark:text-neutral-400 truncate">
                  {subLabel}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                <ShieldCheck className="w-3 h-3" />
                Zero-Knowledge
              </span>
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
          <div className="text-[11px] text-slate-500 dark:text-neutral-400 truncate">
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
