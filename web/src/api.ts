import type {
  ArchiveRecord,
  AuditChainStatus,
  AuditEvent,
  AuthStatus,
  DashboardSummary,
  EvltHeader,
  KeySlot,
  KeySlotRecord,
  OIDCConfigUpdate,
  OIDCConfigView,
  OIDCDiscoveryResult,
  RemoteUnlockCreateResponse,
  RemoteUnlockStatusResponse,
  ServerInfo,
  UserProfile,
  VaultState,
} from './types';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
  });
  const text = await res.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    throw new Error(typeof data.error === 'string' ? data.error : `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  // Auth
  authStatus: () => request<AuthStatus>('/api/v1/auth/status'),
  setup: (username: string, password: string) =>
    request<{ username: string; user?: UserProfile | null }>('/api/v1/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    }),
  login: (username: string, password: string) =>
    request<{
      username: string;
      user?: UserProfile | null;
      mfa_required?: boolean;
      mfa_token?: string;
    }>('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ status: string }>('/api/v1/auth/logout', { method: 'POST' }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ status: string }>('/api/v1/auth/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password, new_password }),
    }),

  // OIDC SSO
  getOIDCConfig: () => request<OIDCConfigView>('/api/v1/oidc/config'),
  updateOIDCConfig: (payload: OIDCConfigUpdate) =>
    request<OIDCConfigView>('/api/v1/oidc/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  testOIDCDiscovery: (issuer_url: string) =>
    request<OIDCDiscoveryResult>('/api/v1/oidc/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ issuer_url }),
    }),

  // WebAuthn / YubiKey
  webAuthnLoginBegin: (payload: { username?: string; mfa_token?: string }) =>
    request<{ challenge_id: string; publicKey: Record<string, unknown> }>('/api/v1/webauthn/login/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  webAuthnLoginFinish: (payload: { challenge_id: string; mfa_token?: string; assertion: unknown }) =>
    request<{ username: string; user?: UserProfile | null }>('/api/v1/webauthn/login/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  webAuthnRegisterBegin: (payload: { attachment?: 'cross-platform' | 'any'; user_verification?: 'preferred' | 'required' }) =>
    request<{ challenge_id: string; publicKey: Record<string, unknown> }>('/api/v1/webauthn/register/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  webAuthnRegisterFinish: (payload: {
    challenge_id: string;
    label: string;
    prf_supported: boolean;
    credential: unknown;
    key_slot: KeySlot;
  }) =>
    request<{ key_slot: KeySlotRecord }>('/api/v1/webauthn/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  webAuthnAssertBegin: () =>
    request<{
      challenge_id: string;
      publicKey: Record<string, unknown>;
      prf_salts: Record<string, string>;
    }>('/api/v1/webauthn/assert/begin', { method: 'POST' }),
  webAuthnAssertFinish: (payload: { challenge_id: string; assertion: unknown }) =>
    request<{ key_slot: KeySlotRecord }>('/api/v1/webauthn/assert/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  // Cross-Device Android Remote Unlock (Zero-Knowledge Ephemeral ECDH P-256)
  createRemoteUnlock: (desktop_pub_spki_b64: string, client_label: string) =>
    request<RemoteUnlockCreateResponse>('/api/v1/device-unlock/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ desktop_pub_spki_b64, client_label }),
    }),
  getRemoteUnlock: (id: string, claim = false) =>
    request<RemoteUnlockStatusResponse>(
      `/api/v1/device-unlock/${encodeURIComponent(id)}${claim ? '?claim=1' : ''}`
    ),
  denyRemoteUnlock: (id: string) =>
    request<{ status: string }>(`/api/v1/device-unlock/${encodeURIComponent(id)}/deny`, {
      method: 'POST',
    }),

  // Vault State & Keys
  dashboard: () => request<DashboardSummary>('/api/v1/dashboard'),
  serverInfo: () => request<ServerInfo>('/api/v1/server/info'),
  updateSettings: (payload: {
    server_url?: string;
    auto_lock_minutes?: number;
    default_chunk_size?: number;
    require_yubikey_login?: boolean;
  }) =>
    request<ServerInfo>('/api/v1/server/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  getVaultState: () =>
    request<{ vault: VaultState; key_slots: KeySlotRecord[] }>('/api/v1/vault/state'),
  initializeVault: (payload: {
    vault_id: string;
    vmk_check_b64: string;
    vmk_check_iv_b64: string;
    recovery_slot: KeySlot;
    recovery_verified: boolean;
  }) =>
    request<{ vault: VaultState; key_slots: KeySlotRecord[] }>('/api/v1/vault/initialize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  markRecoveryVerified: (slot_id: string) =>
    request<{ status: string }>('/api/v1/vault/recovery/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ slot_id }),
    }),
  rotateRecoveryKey: (payload: { recovery_slot: KeySlot; recovery_verified: boolean }) =>
    request<{ key_slots: KeySlotRecord[] }>('/api/v1/vault/recovery/rotate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  revokeKeySlot: (slotId: string) =>
    request<{ key_slot: KeySlotRecord }>(`/api/v1/vault/key-slots/${encodeURIComponent(slotId)}`, {
      method: 'DELETE',
    }),

  // Encrypted Archives
  listArchives: async () => {
    const res = await request<{ archives: ArchiveRecord[] }>('/api/v1/archives');
    return res.archives;
  },
  getArchive: (id: string) =>
    request<{ archive: ArchiveRecord; header: EvltHeader }>(`/api/v1/archives/${encodeURIComponent(id)}`),
  initArchiveUpload: (payload: { header_frame_b64: string; auto_shred_after_download: boolean }, signal?: AbortSignal) =>
    request<{ archive_id: string; chunk_size: number; header_bytes: number }>('/api/v1/archives/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    }),
  uploadArchiveChunk: async (
    archiveId: string,
    index: number,
    ciphertext: Uint8Array<ArrayBuffer>,
    chunkSha256Hex: string,
    signal?: AbortSignal
  ) => {
    const res = await fetch(`/api/v1/archives/${encodeURIComponent(archiveId)}/chunks/${index}`, {
      method: 'PUT',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Chunk-SHA256': chunkSha256Hex,
      },
      body: ciphertext,
      signal,
    });
    if (!res.ok) {
      const txt = await res.text();
      let msg = `Chunk ${index} upload failed (${res.status})`;
      try {
        const j = JSON.parse(txt);
        if (j.error) msg = j.error;
      } catch {
        // ignore
      }
      throw new Error(msg);
    }
    return res.json();
  },
  completeArchiveUpload: (
    archiveId: string,
    payload: { chunk_count: number; ciphertext_sha256: string },
    signal?: AbortSignal
  ) =>
    request<{ archive: ArchiveRecord }>(`/api/v1/archives/${encodeURIComponent(archiveId)}/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    }),
  abortArchiveUpload: (archiveId: string) =>
    request<{ status: string }>(`/api/v1/archives/${encodeURIComponent(archiveId)}/abort`, {
      method: 'DELETE',
    }),
  verifyArchive: (archiveId: string) =>
    request<{
      valid: boolean;
      expected_sha256: string;
      computed_sha256: string;
      chunks_verified: number;
      header_bytes: number;
    }>(`/api/v1/archives/${encodeURIComponent(archiveId)}/verify`, { method: 'POST' }),
  resealArchive: (archiveId: string) =>
    request<{ archive: ArchiveRecord }>(`/api/v1/archives/${encodeURIComponent(archiveId)}/reseal`, {
      method: 'POST',
    }),
  shredArchive: (archiveId: string) =>
    request<{ status: string }>(`/api/v1/archives/${encodeURIComponent(archiveId)}`, {
      method: 'DELETE',
    }),

  // Audit
  listAuditLogs: (limit = 200) =>
    request<{ events: AuditEvent[]; chain: AuditChainStatus }>(`/api/v1/audit?limit=${limit}`),
  verifyAuditChain: () =>
    request<AuditChainStatus>('/api/v1/audit/verify', { method: 'POST' }),
};

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const diffSec = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (diffSec < 5) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[exp]}`;
}

export function shortFP(fp: string, len = 16): string {
  if (!fp) return '—';
  const clean = fp.toUpperCase();
  const sliced = clean.slice(0, len);
  return sliced.match(/.{1,4}/g)?.join(':') ?? sliced;
}
