import { useState } from 'react';
import { Activity, Search, ShieldCheck, ShieldAlert, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { AuditChainStatus, AuditEvent } from '../types';

interface AuditViewProps {
  events: AuditEvent[];
  chain: AuditChainStatus | null;
  onChainChecked: (next: AuditChainStatus) => void;
}

export function AuditView({ events, chain, onChainChecked }: AuditViewProps) {
  const [query, setQuery] = useState('');
  const [verifying, setVerifying] = useState(false);

  const filtered = events.filter((ev) => {
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      ev.action.toLowerCase().includes(q) ||
      ev.actor.toLowerCase().includes(q) ||
      ev.target_name.toLowerCase().includes(q) ||
      ev.details.toLowerCase().includes(q) ||
      ev.ip_address.toLowerCase().includes(q) ||
      ev.entry_hash.toLowerCase().includes(q)
    );
  });

  async function handleVerifyChain() {
    setVerifying(true);
    try {
      const res = await api.verifyAuditChain();
      onChainChecked(res);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Tamper-Evident Audit Log
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            SHA-256 hash-chained log of every key ceremony, archive seal, download, bit-rot verify, and cryptographic shred.
          </p>
        </div>
        <div className="flex items-center gap-2.5 w-full sm:w-auto">
          <div className="relative flex-1 sm:w-64">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter action, actor, hash..."
              className="w-full pl-9 pr-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
            />
          </div>
          <button
            type="button"
            disabled={verifying}
            onClick={handleVerifyChain}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-xs font-medium text-slate-700 dark:text-neutral-200 shrink-0 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
            Verify Chain
          </button>
        </div>
      </div>

      {/* Hash-Chain Status Banner */}
      {chain && (
        <div
          className={`rounded-2xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs ${
            chain.valid
              ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-500/10 text-emerald-900 dark:text-emerald-200'
              : 'border-rose-200 dark:border-rose-500/30 bg-rose-50/80 dark:bg-rose-500/10 text-rose-900 dark:text-rose-200'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {chain.valid ? (
              <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />
            )}
            <div>
              <div className="font-semibold">
                {chain.valid
                  ? `Cryptographic SHA-256 Audit Chain Intact (${chain.total_events} events verified)`
                  : `TAMPERING DETECTED: Audit chain broken at Event #${chain.broken_at_id}!`}
              </div>
              <div className="font-mono text-[11px] opacity-80 mt-0.5">
                Tip Hash: {chain.latest_hash}
              </div>
            </div>
          </div>
          <span className="font-mono text-[11px] opacity-75 shrink-0">
            Checked {new Date(chain.checked_at).toLocaleTimeString()}
          </span>
        </div>
      )}

      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-12 text-center">
            <Activity className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
            <p className="text-sm text-slate-500 dark:text-neutral-400">
              No audit events match your filter.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                  <th className="py-3 px-5">Time</th>
                  <th className="py-3 px-3">Action</th>
                  <th className="py-3 px-3">Actor</th>
                  <th className="py-3 px-3">Target</th>
                  <th className="py-3 px-3">Details</th>
                  <th className="py-3 px-3">Chain Hash</th>
                  <th className="py-3 px-5 text-right">Source IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80">
                {filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50">
                    <td className="py-3 px-5 text-slate-500 dark:text-neutral-400 whitespace-nowrap">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-md font-mono font-medium ${
                          ev.action.includes('rejected') ||
                          ev.action.includes('failed') ||
                          ev.action.includes('clone') ||
                          ev.action.includes('shred') ||
                          ev.action.includes('revoked')
                            ? 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            : ev.action.includes('sealed') ||
                                ev.action.includes('enrolled') ||
                                ev.action.includes('verified') ||
                                ev.action.includes('initialized')
                              ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-slate-100 dark:bg-neutral-800 text-slate-700 dark:text-neutral-300'
                        }`}
                      >
                        {ev.action}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-medium text-slate-700 dark:text-neutral-200">
                      {ev.actor}
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-neutral-300 font-mono">
                      {ev.target_name || ev.target_id || '—'}
                    </td>
                    <td
                      className="py-3 px-3 text-slate-500 dark:text-neutral-400 max-w-md truncate"
                      title={ev.details}
                    >
                      {ev.details || '—'}
                    </td>
                    <td
                      className="py-3 px-3 font-mono text-[11px] text-slate-400 dark:text-neutral-500"
                      title={ev.entry_hash}
                    >
                      #{ev.id} · {ev.entry_hash.slice(0, 10)}…
                    </td>
                    <td className="py-3 px-5 text-right font-mono text-slate-400 dark:text-neutral-500">
                      {ev.ip_address || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
