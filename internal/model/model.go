package model

import (
	"time"

	"vault/internal/evlt"
)

// UserProfile represents the authenticated administrator account.
type UserProfile struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Email        string     `json:"email,omitempty"`
	PictureURL   string     `json:"picture_url,omitempty"`
	AuthProvider string     `json:"auth_provider,omitempty"`
	HostedDomain string     `json:"hosted_domain,omitempty"`
	Role         string     `json:"role"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// OIDCConfig stores OIDC Single Sign-On provider settings (client secret encrypted at rest).
type OIDCConfig struct {
	Enabled           bool     `json:"enabled"`
	ProviderName      string   `json:"provider_name"`
	IssuerURL         string   `json:"issuer_url"`
	ClientID          string   `json:"client_id"`
	ClientSecret      string   `json:"client_secret,omitempty"`
	RedirectURL       string   `json:"redirect_url"`
	Scopes            []string `json:"scopes"`
	AllowedEmails     []string `json:"allowed_emails"`
	AllowedDomains    []string `json:"allowed_domains"`
	DisableLocalLogin bool     `json:"disable_local_login"`
}

// OIDCConfigView is the redacted representation returned to the Settings UI (never exposes client secret).
type OIDCConfigView struct {
	Enabled             bool     `json:"enabled"`
	ProviderName        string   `json:"provider_name"`
	IssuerURL           string   `json:"issuer_url"`
	ClientID            string   `json:"client_id"`
	HasClientSecret     bool     `json:"has_client_secret"`
	RedirectURL         string   `json:"redirect_url"`
	ComputedRedirectURL string   `json:"computed_redirect_url"`
	Scopes              []string `json:"scopes"`
	AllowedEmails       []string `json:"allowed_emails"`
	AllowedDomains      []string `json:"allowed_domains"`
	DisableLocalLogin   bool     `json:"disable_local_login"`
}

// VaultState describes the initialized zero-knowledge vault parameters (never holds VMK).
type VaultState struct {
	Initialized         bool       `json:"initialized"`
	VaultID             string     `json:"vault_id"`
	VMKCheckB64         string     `json:"vmk_check_b64,omitempty"`
	VMKCheckIVB64       string     `json:"vmk_check_iv_b64,omitempty"`
	CipherSuite         string     `json:"cipher_suite"`
	DefaultChunkSize    int        `json:"default_chunk_size"`
	AutoLockMinutes     int        `json:"auto_lock_minutes"`
	RequireYubiKeyLogin bool       `json:"require_yubikey_login"`
	CreatedAt           *time.Time `json:"created_at,omitempty"`
	UpdatedAt           *time.Time `json:"updated_at,omitempty"`
}

// KeySlotRecord persists a wrapped VMK slot (YubiKey PRF, Printable Recovery Key, or Hardware-Gated Passphrase).
type KeySlotRecord struct {
	evlt.KeySlot
	VaultID          string     `json:"vault_id"`
	AAGUID           string     `json:"aaguid,omitempty"`
	Transports       []string   `json:"transports,omitempty"`
	PRFSupported     bool       `json:"prf_supported"`
	SignCount        uint32     `json:"sign_count"`
	DeviceModel      string     `json:"device_model,omitempty"`
	StrongBoxBacked  bool       `json:"strongbox_backed,omitempty"`
	RecoveryVerified bool       `json:"recovery_verified"`
	Revoked          bool       `json:"revoked"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

// AndroidDeviceKeyRecord stores the public ECDSA P-256 verification key for an enrolled Android phone.
type AndroidDeviceKeyRecord struct {
	SlotID          string     `json:"slot_id"`
	UserID          string     `json:"user_id"`
	Label           string     `json:"label"`
	DeviceModel     string     `json:"device_model"`
	StrongBoxBacked bool       `json:"strongbox_backed"`
	PubKeySPKIB64   string     `json:"pub_key_spki_b64"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	Revoked         bool       `json:"revoked"`
}

// WebAuthnCredentialRecord stores a server-verified FIDO2 credential for YubiKey auth & slot binding.
type WebAuthnCredentialRecord struct {
	CredentialIDB64 string     `json:"credential_id_b64"`
	UserID          string     `json:"user_id"`
	Label           string     `json:"label"`
	RawCredJSON     string     `json:"-"`
	AAGUID          string     `json:"aaguid"`
	Transports      []string   `json:"transports"`
	PRFSupported    bool       `json:"prf_supported"`
	SignCount       uint32     `json:"sign_count"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	Revoked         bool       `json:"revoked"`
}

// ArchiveStatus indicates the lifecycle state of an encrypted .evlt drive archive on disk.
type ArchiveStatus string

const (
	ArchiveStatusUploading ArchiveStatus = "uploading"
	ArchiveStatusSealed    ArchiveStatus = "sealed"
	ArchiveStatusShredded  ArchiveStatus = "shredded"
)

// ArchiveRecord stores strictly ciphertext metadata for an encrypted drive container (.evlt).
// Original filenames, drive labels, notes, and DEKs are never stored unencrypted.
type ArchiveRecord struct {
	ID                     string        `json:"id"`
	VaultID                string        `json:"vault_id"`
	CipherSuite            string        `json:"cipher_suite"`
	ChunkSize              int           `json:"chunk_size"`
	ChunkCount             int           `json:"chunk_count"`
	CiphertextSize         int64         `json:"ciphertext_size"`
	CiphertextSHA256       string        `json:"ciphertext_sha256"`
	HeaderSHA256           string        `json:"header_sha256"`
	ImmutableStreamIDB64   string        `json:"immutable_stream_id_b64"`
	StreamSaltB64          string        `json:"stream_salt_b64"`
	WrappedDEKB64          string        `json:"wrapped_dek_b64"`
	WrappedDEKIVB64        string        `json:"wrapped_dek_iv_b64"`
	EncryptedMetadataB64   string        `json:"encrypted_metadata_b64"`
	MetadataIVB64          string        `json:"metadata_iv_b64"`
	KeySlotIDs             []string      `json:"key_slot_ids"`
	Status                 ArchiveStatus `json:"status"`
	AutoShredAfterDownload bool          `json:"auto_shred_after_download"`
	DownloadCount          int           `json:"download_count"`
	CreatedAt              time.Time     `json:"created_at"`
	VerifiedAt             *time.Time    `json:"verified_at,omitempty"`
	LastDownloadedAt       *time.Time    `json:"last_downloaded_at,omitempty"`
}

// AuditEvent is a single immutable hash-chained security event.
type AuditEvent struct {
	ID         int64     `json:"id"`
	PrevHash   string    `json:"prev_hash"`
	EntryHash  string    `json:"entry_hash"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	TargetName string    `json:"target_name"`
	Details    string    `json:"details"`
	IPAddress  string    `json:"ip_address"`
	CreatedAt  time.Time `json:"created_at"`
}

// AuditChainStatus reports cryptographic verification of the SHA-256 audit chain.
type AuditChainStatus struct {
	Valid       bool      `json:"valid"`
	TotalEvents int       `json:"total_events"`
	BrokenAtID  int64     `json:"broken_at_id,omitempty"`
	LatestHash  string    `json:"latest_hash"`
	CheckedAt   time.Time `json:"checked_at"`
}

// DashboardSummary aggregates high-level security posture and vault metrics.
type DashboardSummary struct {
	VaultInitialized     bool   `json:"vault_initialized"`
	TotalArchives        int    `json:"total_archives"`
	TotalCiphertextBytes int64  `json:"total_ciphertext_bytes"`
	VerifiedArchives     int    `json:"verified_archives"`
	ActiveYubiKeys       int    `json:"active_yubikeys"`
	PRFYubiKeys          int    `json:"prf_yubikeys"`
	ActiveAndroidKeys    int    `json:"active_android_keys"`
	ActiveRecoveryKeys   int    `json:"active_recovery_keys"`
	RecoveryVerified     bool   `json:"recovery_verified"`
	TotalDownloads       int    `json:"total_downloads"`
	AuditEventsCount     int    `json:"audit_events_count"`
	AuditChainValid      bool   `json:"audit_chain_valid"`
	AutoLockMinutes      int    `json:"auto_lock_minutes"`
	CipherSuite          string `json:"cipher_suite"`
}

// ServerInfo exposes non-sensitive server cryptographic configuration & CLI downloads.
type ServerInfo struct {
	Version              string   `json:"version"`
	ServerURL            string   `json:"server_url"`
	TLSEnabled           bool     `json:"tls_enabled"`
	TLSFingerprint       string   `json:"tls_fingerprint"`
	RPID                 string   `json:"rp_id"`
	RPOrigin             string   `json:"rp_origin"`
	AutoLockMinutes      int      `json:"auto_lock_minutes"`
	DefaultChunkSize     int      `json:"default_chunk_size"`
	RequireYubiKeyLogin  bool     `json:"require_yubikey_login"`
	AvailableCLIBinaries []string `json:"available_cli_binaries"`
	AndroidAPKAvailable  bool     `json:"android_apk_available"`
}
