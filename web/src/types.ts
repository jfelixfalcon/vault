export interface UserProfile {
  id: string;
  username: string;
  display_name: string;
  email?: string;
  picture_url?: string;
  auth_provider?: string;
  hosted_domain?: string;
  role: string;
  created_at: string;
  last_login_at?: string | null;
}

export interface AuthStatus {
  setup_required: boolean;
  authenticated: boolean;
  username: string;
  user?: UserProfile | null;
  vault_initialized: boolean;
  has_yubikeys: boolean;
  has_android_keys?: boolean;
  require_yubikey_login: boolean;
  oidc_enabled?: boolean;
  oidc_provider_name?: string;
  disable_local_login?: boolean;
}

export interface OIDCConfigView {
  enabled: boolean;
  provider_name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  redirect_url: string;
  computed_redirect_url: string;
  scopes: string[];
  allowed_emails: string[];
  allowed_domains: string[];
  disable_local_login: boolean;
}

export interface OIDCConfigUpdate {
  enabled: boolean;
  provider_name: string;
  issuer_url: string;
  client_id: string;
  client_secret?: string;
  redirect_url: string;
  scopes: string[];
  allowed_emails: string[];
  allowed_domains: string[];
  disable_local_login: boolean;
}

export interface OIDCDiscoveryResult {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint: string;
}

export type KeySlotType =
  | 'yubikey_prf'
  | 'recovery_key'
  | 'yubikey_gate_passphrase'
  | 'android_device_key';

export interface KeySlot {
  slot_id: string;
  slot_type: KeySlotType;
  label: string;
  key_fingerprint: string;
  credential_id_b64?: string;
  prf_salt_b64?: string;
  kdf: 'HKDF-SHA256' | 'PBKDF2-SHA256';
  kdf_iterations?: number;
  kdf_salt_b64: string;
  wrapped_vmk_b64: string;
  wrap_iv_b64: string;
}

export interface KeySlotRecord extends KeySlot {
  vault_id: string;
  aaguid?: string;
  transports?: string[];
  prf_supported: boolean;
  sign_count: number;
  recovery_verified: boolean;
  device_model?: string;
  strongbox_backed?: boolean;
  revoked: boolean;
  created_at: string;
  last_used_at?: string | null;
  revoked_at?: string | null;
}

export interface VaultState {
  initialized: boolean;
  vault_id: string;
  vmk_check_b64?: string;
  vmk_check_iv_b64?: string;
  cipher_suite: string;
  default_chunk_size: number;
  auto_lock_minutes: number;
  require_yubikey_login: boolean;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface EvltHeader {
  version: number;
  archive_id: string;
  vault_id: string;
  cipher: string;
  chunk_size: number;
  stream_salt_b64: string;
  created_at: string;
  wrapped_dek_b64: string;
  wrapped_dek_iv_b64: string;
  encrypted_metadata_b64: string;
  metadata_iv_b64: string;
  key_slots: KeySlot[];
}

export interface ArchiveMetadata {
  label: string;
  notes?: string;
  source_type: 'drive' | 'folder' | 'files';
  file_count: number;
  total_bytes: number;
  created_at: string;
  sample_paths?: string[];
}

export interface ArchiveRecord {
  id: string;
  vault_id: string;
  cipher_suite: string;
  chunk_size: number;
  chunk_count: number;
  ciphertext_size: number;
  ciphertext_sha256: string;
  header_sha256: string;
  immutable_stream_id_b64: string;
  stream_salt_b64: string;
  wrapped_dek_b64: string;
  wrapped_dek_iv_b64: string;
  encrypted_metadata_b64: string;
  metadata_iv_b64: string;
  key_slot_ids: string[];
  status: 'uploading' | 'sealed' | 'shredded';
  auto_shred_after_download: boolean;
  download_count: number;
  created_at: string;
  verified_at?: string | null;
  last_downloaded_at?: string | null;
}

export interface AuditEvent {
  id: number;
  prev_hash: string;
  entry_hash: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  target_name: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface AuditChainStatus {
  valid: boolean;
  total_events: number;
  broken_at_id?: number;
  latest_hash: string;
  checked_at: string;
}

export interface DashboardSummary {
  vault_initialized: boolean;
  total_archives: number;
  total_ciphertext_bytes: number;
  verified_archives: number;
  active_yubikeys: number;
  prf_yubikeys: number;
  active_android_keys?: number;
  active_recovery_keys: number;
  recovery_verified: boolean;
  total_downloads: number;
  audit_events_count: number;
  audit_chain_valid: boolean;
  auto_lock_minutes: number;
  cipher_suite: string;
}

export interface ServerInfo {
  version: string;
  server_url: string;
  tls_enabled: boolean;
  tls_fingerprint: string;
  rp_id: string;
  rp_origin: string;
  auto_lock_minutes: number;
  default_chunk_size: number;
  require_yubikey_login: boolean;
  available_cli_binaries: string[];
  android_apk_available?: boolean;
}

export interface RemoteUnlockCreateResponse {
  request_id: string;
  challenge_b64: string;
  verification_code: string;
  expires_at: string;
}

export interface RemoteUnlockStatusResponse {
  request_id: string;
  status: 'pending' | 'approved' | 'denied';
  challenge_b64: string;
  desktop_pub_spki_b64: string;
  verification_code: string;
  client_label: string;
  ip_address: string;
  expires_at: string;
  slot_id?: string;
  slot_label?: string;
  phone_pub_spki_b64?: string;
  encrypted_vmk_b64?: string;
  iv_b64?: string;
}
