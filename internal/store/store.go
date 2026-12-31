package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"vault/internal/crypto"
	"vault/internal/evlt"
	"vault/internal/model"
)

const auditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// Store wraps pure-Go SQLite persistence for Vault.
type Store struct {
	db *sql.DB
}

// Open initializes or opens the SQLite database at dbPath with WAL and foreign keys.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("mkdir db dir: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	if dbPath == ":memory:" {
		if _, err := db.Exec(`PRAGMA foreign_keys = ON;`); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate db: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'Administrator',
		created_at TEXT NOT NULL,
		last_login_at TEXT
	);

	CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		username TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS vault_config (
		id TEXT PRIMARY KEY,
		vault_id TEXT NOT NULL UNIQUE,
		vmk_check_b64 TEXT NOT NULL,
		vmk_check_iv_b64 TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS webauthn_credentials (
		credential_id_b64 TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		label TEXT NOT NULL,
		raw_cred_json TEXT NOT NULL,
		aaguid TEXT NOT NULL DEFAULT '',
		transports_json TEXT NOT NULL DEFAULT '[]',
		prf_supported INTEGER NOT NULL DEFAULT 0,
		sign_count INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		last_used_at TEXT,
		revoked INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS android_device_keys (
		slot_id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		label TEXT NOT NULL,
		device_model TEXT NOT NULL DEFAULT '',
		strongbox_backed INTEGER NOT NULL DEFAULT 0,
		pub_key_spki_b64 TEXT NOT NULL,
		created_at TEXT NOT NULL,
		last_used_at TEXT,
		revoked INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS key_slots (
		slot_id TEXT PRIMARY KEY,
		vault_id TEXT NOT NULL,
		slot_type TEXT NOT NULL,
		label TEXT NOT NULL,
		key_fingerprint TEXT NOT NULL DEFAULT '',
		credential_id_b64 TEXT NOT NULL DEFAULT '',
		prf_salt_b64 TEXT NOT NULL DEFAULT '',
		kdf TEXT NOT NULL,
		kdf_iterations INTEGER NOT NULL DEFAULT 0,
		kdf_salt_b64 TEXT NOT NULL,
		wrapped_vmk_b64 TEXT NOT NULL,
		wrap_iv_b64 TEXT NOT NULL,
		recovery_verified INTEGER NOT NULL DEFAULT 0,
		revoked INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		last_used_at TEXT,
		revoked_at TEXT
	);

	CREATE TABLE IF NOT EXISTS archives (
		id TEXT PRIMARY KEY,
		vault_id TEXT NOT NULL,
		cipher_suite TEXT NOT NULL,
		chunk_size INTEGER NOT NULL,
		chunk_count INTEGER NOT NULL DEFAULT 0,
		ciphertext_size INTEGER NOT NULL DEFAULT 0,
		ciphertext_sha256 TEXT NOT NULL DEFAULT '',
		header_sha256 TEXT NOT NULL DEFAULT '',
		immutable_stream_id_b64 TEXT NOT NULL,
		stream_salt_b64 TEXT NOT NULL,
		wrapped_dek_b64 TEXT NOT NULL,
		wrapped_dek_iv_b64 TEXT NOT NULL,
		encrypted_metadata_b64 TEXT NOT NULL,
		metadata_iv_b64 TEXT NOT NULL,
		key_slot_ids_json TEXT NOT NULL DEFAULT '[]',
		header_json TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'uploading',
		auto_shred_after_download INTEGER NOT NULL DEFAULT 0,
		download_count INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		verified_at TEXT,
		last_downloaded_at TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_archives_status ON archives(status, created_at DESC);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		prev_hash TEXT NOT NULL,
		entry_hash TEXT NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		target_type TEXT NOT NULL,
		target_id TEXT NOT NULL,
		target_name TEXT NOT NULL,
		details TEXT NOT NULL DEFAULT '',
		ip_address TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_audit_id ON audit_logs(id DESC);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	defaults := map[string]string{
		"auto_lock_minutes":     "15",
		"default_chunk_size":    strconv.Itoa(evlt.DefaultChunkSize),
		"require_yubikey_login": "false",
	}
	for k, v := range defaults {
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)`, k, v); err != nil {
			return err
		}
	}

	// Idempotent migrations for OIDC enterprise user profile columns on existing Vault DBs.
	userCols := []struct {
		name string
		ddl  string
	}{
		{"email", "TEXT NOT NULL DEFAULT ''"},
		{"picture_url", "TEXT NOT NULL DEFAULT ''"},
		{"auth_provider", "TEXT NOT NULL DEFAULT 'local'"},
		{"hosted_domain", "TEXT NOT NULL DEFAULT ''"},
		{"oidc_subject", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range userCols {
		if err := s.addColumnIfMissing("users", col.name, col.ddl); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) addColumnIfMissing(table, col, ddl string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, col) {
			return nil
		}
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, col, ddl))
	return err
}

// --- Settings ---

func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) GetIntSetting(key string, fallback int) int {
	v, err := s.GetSetting(key)
	if err != nil {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return fallback
	}
	return n
}

func (s *Store) GetBoolSetting(key string, fallback bool) bool {
	v, err := s.GetSetting(key)
	if err != nil {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}

// --- Users & Sessions ---

func (s *Store) HasUsers() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count)
	return count > 0, err
}

func (s *Store) CreateUser(username, password string) (string, error) {
	username = strings.TrimSpace(username)
	if len(username) < 3 {
		return "", errors.New("username must be at least 3 characters")
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(
		`INSERT INTO users(id, username, display_name, password_hash, role, created_at, last_login_at) VALUES(?, ?, ?, ?, 'Administrator', ?, ?)`,
		id, username, username, hash, now, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return "", ErrConflict
		}
		return "", err
	}
	return id, nil
}

func (s *Store) AuthenticateUser(username, password string) (string, string, error) {
	var id, dbUser, hash string
	err := s.db.QueryRow(`SELECT id, username, password_hash FROM users WHERE username = ?`, strings.TrimSpace(username)).
		Scan(&id, &dbUser, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if !crypto.VerifyPassword(password, hash) {
		return "", "", errors.New("invalid credentials")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, id)
	return id, dbUser, nil
}

func (s *Store) UpdateUserPassword(userID, newPassword string) error {
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetUserProfile(userID string) (*model.UserProfile, error) {
	var p model.UserProfile
	var createdAt string
	var lastLogin sql.NullString
	err := s.db.QueryRow(
		`SELECT id, username, display_name, email, picture_url, auth_provider, hosted_domain, role, created_at, last_login_at FROM users WHERE id = ?`,
		userID,
	).Scan(&p.ID, &p.Username, &p.DisplayName, &p.Email, &p.PictureURL, &p.AuthProvider, &p.HostedDomain, &p.Role, &createdAt, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if p.DisplayName == "" {
		p.DisplayName = p.Username
	}
	if p.AuthProvider == "" {
		p.AuthProvider = "local"
	}
	p.CreatedAt = parseTime(createdAt)
	if lastLogin.Valid && lastLogin.String != "" {
		t := parseTime(lastLogin.String)
		p.LastLoginAt = &t
	}
	return &p, nil
}

// UpsertOIDCUser creates or refreshes an OIDC administrator user profile with enterprise attributes.
func (s *Store) UpsertOIDCUser(email, displayName, pictureURL, providerName, hostedDomain, subject string) (*model.UserProfile, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, errors.New("email is required")
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = email
	}
	providerName = strings.TrimSpace(providerName)
	if providerName == "" {
		providerName = "OIDC"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	var id string
	err := s.db.QueryRow(`SELECT id FROM users WHERE username = ? OR (oidc_subject != '' AND oidc_subject = ?)`, email, subject).Scan(&id)
	if err == nil {
		_, err = s.db.Exec(`
			UPDATE users SET
				username = ?,
				display_name = ?,
				email = ?,
				picture_url = ?,
				auth_provider = ?,
				hosted_domain = ?,
				oidc_subject = ?,
				last_login_at = ?
			WHERE id = ?`,
			email, displayName, email, pictureURL, providerName, hostedDomain, subject, nowStr, id,
		)
		if err != nil {
			return nil, err
		}
		return s.GetUserProfile(id)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	id = uuid.NewString()
	_, err = s.db.Exec(`
		INSERT INTO users(id, username, display_name, password_hash, email, picture_url, auth_provider, hosted_domain, oidc_subject, role, created_at, last_login_at)
		VALUES(?, ?, ?, '!oidc-no-local-password!', ?, ?, ?, ?, ?, 'Administrator', ?, ?)`,
		id, email, displayName, email, pictureURL, providerName, hostedDomain, subject, nowStr, nowStr,
	)
	if err != nil {
		return nil, err
	}
	return s.GetUserProfile(id)
}

// LoadOIDCConfig loads and decrypts the persisted OIDC configuration from settings.
func (s *Store) LoadOIDCConfig(box *crypto.SecretBox) (model.OIDCConfig, error) {
	var cfg model.OIDCConfig
	raw, err := s.GetSetting("oidc_config_json")
	if errors.Is(err, ErrNotFound) || raw == "" {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, err
	}
	encSecret, err := s.GetSetting("oidc_client_secret_enc")
	if err == nil && encSecret != "" && box != nil {
		plain, derr := box.Decrypt(encSecret)
		if derr != nil {
			return cfg, fmt.Errorf("decrypt OIDC client secret: %w", derr)
		}
		cfg.ClientSecret = plain
	}
	return cfg, nil
}

// SaveOIDCConfig persists OIDC settings with the client secret encrypted via AES-256-GCM.
func (s *Store) SaveOIDCConfig(cfg model.OIDCConfig, box *crypto.SecretBox) error {
	secret := cfg.ClientSecret
	cfgNoSecret := cfg
	cfgNoSecret.ClientSecret = ""
	raw, err := json.Marshal(cfgNoSecret)
	if err != nil {
		return err
	}
	if err := s.SetSetting("oidc_config_json", string(raw)); err != nil {
		return err
	}
	if secret != "" && box != nil {
		enc, err := box.Encrypt(secret)
		if err != nil {
			return fmt.Errorf("encrypt OIDC client secret: %w", err)
		}
		if err := s.SetSetting("oidc_client_secret_enc", enc); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetUserByUsername(username string) (*model.UserProfile, error) {
	var id string
	err := s.db.QueryRow(`SELECT id FROM users WHERE username = ?`, strings.TrimSpace(username)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetUserProfile(id)
}

func (s *Store) CreateSession(userID, username string, ttl time.Duration) (string, time.Time, error) {
	rawToken, err := crypto.RandomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = s.db.Exec(
		`INSERT INTO sessions(token_hash, user_id, username, expires_at, created_at) VALUES(?, ?, ?, ?, ?)`,
		crypto.SHA256Hex(rawToken), userID, username, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return "", time.Time{}, err
	}
	// Opportunistically clean expired sessions
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now.Format(time.RFC3339Nano))
	return rawToken, exp, nil
}

func (s *Store) ValidateSession(rawToken string) (string, string, error) {
	var userID, username, expiresStr string
	err := s.db.QueryRow(
		`SELECT user_id, username, expires_at FROM sessions WHERE token_hash = ?`,
		crypto.SHA256Hex(rawToken),
	).Scan(&userID, &username, &expiresStr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	exp := parseTime(expiresStr)
	if time.Now().UTC().After(exp) {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, crypto.SHA256Hex(rawToken))
		return "", "", errors.New("session expired")
	}
	return userID, username, nil
}

func (s *Store) DeleteSession(rawToken string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, crypto.SHA256Hex(rawToken))
	return err
}

func (s *Store) DeleteOtherSessions(userID, keepRawToken string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, crypto.SHA256Hex(keepRawToken))
	return err
}

// --- Vault Config & Key Slots ---

func (s *Store) GetVaultState() (*model.VaultState, error) {
	st := &model.VaultState{
		Initialized:         false,
		CipherSuite:         evlt.CipherSuite,
		DefaultChunkSize:    s.GetIntSetting("default_chunk_size", evlt.DefaultChunkSize),
		AutoLockMinutes:     s.GetIntSetting("auto_lock_minutes", 15),
		RequireYubiKeyLogin: s.GetBoolSetting("require_yubikey_login", false),
	}
	var vaultID, checkB64, checkIV, createdStr, updatedStr string
	err := s.db.QueryRow(
		`SELECT vault_id, vmk_check_b64, vmk_check_iv_b64, created_at, updated_at FROM vault_config WHERE id = 'primary'`,
	).Scan(&vaultID, &checkB64, &checkIV, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	st.Initialized = true
	st.VaultID = vaultID
	st.VMKCheckB64 = checkB64
	st.VMKCheckIVB64 = checkIV
	ct := parseTime(createdStr)
	ut := parseTime(updatedStr)
	st.CreatedAt = &ct
	st.UpdatedAt = &ut
	return st, nil
}

// InitializeVault atomically creates the primary vault record along with its initial key slots (e.g. Recovery Key).
func (s *Store) InitializeVault(vaultID, vmkCheckB64, vmkCheckIVB64 string, initialSlots []evlt.KeySlot, recoveryVerified bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existing int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM vault_config WHERE id = 'primary'`).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return ErrConflict
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(
		`INSERT INTO vault_config(id, vault_id, vmk_check_b64, vmk_check_iv_b64, created_at, updated_at) VALUES('primary', ?, ?, ?, ?, ?)`,
		vaultID, vmkCheckB64, vmkCheckIVB64, now, now,
	); err != nil {
		return err
	}

	for _, slot := range initialSlots {
		rv := 0
		if slot.SlotType == evlt.SlotTypeRecoveryKey && recoveryVerified {
			rv = 1
		}
		if _, err := tx.Exec(`
			INSERT INTO key_slots(
				slot_id, vault_id, slot_type, label, key_fingerprint,
				credential_id_b64, prf_salt_b64, kdf, kdf_iterations,
				kdf_salt_b64, wrapped_vmk_b64, wrap_iv_b64,
				recovery_verified, revoked, created_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
			slot.SlotID, vaultID, slot.SlotType, slot.Label, slot.KeyFingerprint,
			slot.CredentialIDB64, slot.PRFSaltB64, slot.KDF, slot.KDFIterations,
			slot.KDFSaltB64, slot.WrappedVMKB64, slot.WrapIVB64,
			rv, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) InsertKeySlot(vaultID string, slot evlt.KeySlot, recoveryVerified bool) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rv := 0
	if recoveryVerified {
		rv = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO key_slots(
			slot_id, vault_id, slot_type, label, key_fingerprint,
			credential_id_b64, prf_salt_b64, kdf, kdf_iterations,
			kdf_salt_b64, wrapped_vmk_b64, wrap_iv_b64,
			recovery_verified, revoked, created_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
		slot.SlotID, vaultID, slot.SlotType, slot.Label, slot.KeyFingerprint,
		slot.CredentialIDB64, slot.PRFSaltB64, slot.KDF, slot.KDFIterations,
		slot.KDFSaltB64, slot.WrappedVMKB64, slot.WrapIVB64,
		rv, now,
	)
	return err
}

func (s *Store) MarkRecoverySlotVerified(slotID string) error {
	res, err := s.db.Exec(`UPDATE key_slots SET recovery_verified = 1 WHERE slot_id = ? AND slot_type = ? AND revoked = 0`, slotID, evlt.SlotTypeRecoveryKey)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TouchKeySlotUsed(slotID string) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE key_slots SET last_used_at = ? WHERE slot_id = ?`, now, slotID)
}

func (s *Store) RevokeKeySlot(slotID string) (*model.KeySlotRecord, error) {
	// Safety guardrail: refuse revoking the very last active key slot so the user cannot lock themselves out permanently!
	var activeCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM key_slots WHERE revoked = 0`).Scan(&activeCount); err != nil {
		return nil, err
	}
	slot, err := s.GetKeySlot(slotID)
	if err != nil {
		return nil, err
	}
	if slot.Revoked {
		return slot, nil
	}
	if activeCount <= 1 {
		return nil, errors.New("cannot revoke the last active key slot; add another YubiKey or recovery key first")
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`UPDATE key_slots SET revoked = 1, revoked_at = ? WHERE slot_id = ?`, now, slotID); err != nil {
		return nil, err
	}
	if slot.CredentialIDB64 != "" {
		_, _ = s.db.Exec(`UPDATE webauthn_credentials SET revoked = 1 WHERE credential_id_b64 = ?`, slot.CredentialIDB64)
	}
	if slot.SlotType == evlt.SlotTypeAndroidDeviceKey {
		_, _ = s.db.Exec(`UPDATE android_device_keys SET revoked = 1 WHERE slot_id = ?`, slot.SlotID)
	}
	return s.GetKeySlot(slotID)
}

func (s *Store) RotateRecoverySlot(vaultID string, newSlot evlt.KeySlot, verified bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`UPDATE key_slots SET revoked = 1, revoked_at = ? WHERE slot_type = ? AND revoked = 0`, now, evlt.SlotTypeRecoveryKey); err != nil {
		return err
	}
	rv := 0
	if verified {
		rv = 1
	}
	if _, err := tx.Exec(`
		INSERT INTO key_slots(
			slot_id, vault_id, slot_type, label, key_fingerprint,
			credential_id_b64, prf_salt_b64, kdf, kdf_iterations,
			kdf_salt_b64, wrapped_vmk_b64, wrap_iv_b64,
			recovery_verified, revoked, created_at
		) VALUES(?, ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, 0, ?)`,
		newSlot.SlotID, vaultID, newSlot.SlotType, newSlot.Label, newSlot.KeyFingerprint,
		newSlot.KDF, newSlot.KDFIterations,
		newSlot.KDFSaltB64, newSlot.WrappedVMKB64, newSlot.WrapIVB64,
		rv, now,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetKeySlot(slotID string) (*model.KeySlotRecord, error) {
	slots, err := s.listKeySlotsWhere(`ks.slot_id = ?`, slotID)
	if err != nil {
		return nil, err
	}
	if len(slots) == 0 {
		return nil, ErrNotFound
	}
	return &slots[0], nil
}

func (s *Store) GetActiveKeySlotByCredential(credIDB64 string) (*model.KeySlotRecord, error) {
	slots, err := s.listKeySlotsWhere(`ks.credential_id_b64 = ? AND ks.revoked = 0`, credIDB64)
	if err != nil {
		return nil, err
	}
	if len(slots) == 0 {
		return nil, ErrNotFound
	}
	return &slots[0], nil
}

func (s *Store) ListKeySlots(includeRevoked bool) ([]model.KeySlotRecord, error) {
	if includeRevoked {
		return s.listKeySlotsWhere(`1 = 1`)
	}
	return s.listKeySlotsWhere(`ks.revoked = 0`)
}

func (s *Store) listKeySlotsWhere(where string, args ...any) ([]model.KeySlotRecord, error) {
	query := `
		SELECT
			ks.slot_id, ks.vault_id, ks.slot_type, ks.label, ks.key_fingerprint,
			ks.credential_id_b64, ks.prf_salt_b64, ks.kdf, ks.kdf_iterations,
			ks.kdf_salt_b64, ks.wrapped_vmk_b64, ks.wrap_iv_b64,
			ks.recovery_verified, ks.revoked, ks.created_at, ks.last_used_at, ks.revoked_at,
			COALESCE(wc.aaguid, ''), COALESCE(wc.transports_json, '[]'),
			COALESCE(wc.prf_supported, 0), COALESCE(wc.sign_count, 0),
			COALESCE(adk.device_model, ''), COALESCE(adk.strongbox_backed, 0)
		FROM key_slots ks
		LEFT JOIN webauthn_credentials wc ON wc.credential_id_b64 = ks.credential_id_b64
		LEFT JOIN android_device_keys adk ON adk.slot_id = ks.slot_id
		WHERE ` + where + `
		ORDER BY ks.revoked ASC, ks.created_at DESC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.KeySlotRecord, 0)
	for rows.Next() {
		var r model.KeySlotRecord
		var rvInt, revInt, prfInt, sbInt int
		var createdStr, transportsJSON string
		var lastUsed, revokedAt sql.NullString
		var signCount int64
		if err := rows.Scan(
			&r.SlotID, &r.VaultID, &r.SlotType, &r.Label, &r.KeyFingerprint,
			&r.CredentialIDB64, &r.PRFSaltB64, &r.KDF, &r.KDFIterations,
			&r.KDFSaltB64, &r.WrappedVMKB64, &r.WrapIVB64,
			&rvInt, &revInt, &createdStr, &lastUsed, &revokedAt,
			&r.AAGUID, &transportsJSON, &prfInt, &signCount,
			&r.DeviceModel, &sbInt,
		); err != nil {
			return nil, err
		}
		r.RecoveryVerified = rvInt != 0
		r.Revoked = revInt != 0
		r.PRFSupported = prfInt != 0 || r.SlotType == evlt.SlotTypeYubiKeyPRF
		r.StrongBoxBacked = sbInt != 0
		r.SignCount = uint32(signCount)
		r.CreatedAt = parseTime(createdStr)
		if lastUsed.Valid && lastUsed.String != "" {
			t := parseTime(lastUsed.String)
			r.LastUsedAt = &t
		}
		if revokedAt.Valid && revokedAt.String != "" {
			t := parseTime(revokedAt.String)
			r.RevokedAt = &t
		}
		_ = json.Unmarshal([]byte(transportsJSON), &r.Transports)
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- WebAuthn Credentials ---

func (s *Store) SaveWebAuthnCredential(rec model.WebAuthnCredentialRecord) error {
	transportsJSON, _ := json.Marshal(rec.Transports)
	prfInt := 0
	if rec.PRFSupported {
		prfInt = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`
		INSERT INTO webauthn_credentials(
			credential_id_b64, user_id, label, raw_cred_json, aaguid,
			transports_json, prf_supported, sign_count, created_at, revoked
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		rec.CredentialIDB64, rec.UserID, rec.Label, rec.RawCredJSON, rec.AAGUID,
		string(transportsJSON), prfInt, rec.SignCount, now,
	)
	return err
}

func (s *Store) ListActiveWebAuthnCredentials(userID string) ([]model.WebAuthnCredentialRecord, error) {
	return s.listWebAuthnWhere(`user_id = ? AND revoked = 0`, userID)
}

func (s *Store) ListAllActiveWebAuthnCredentials() ([]model.WebAuthnCredentialRecord, error) {
	return s.listWebAuthnWhere(`revoked = 0`)
}

func (s *Store) listWebAuthnWhere(where string, args ...any) ([]model.WebAuthnCredentialRecord, error) {
	rows, err := s.db.Query(`
		SELECT credential_id_b64, user_id, label, raw_cred_json, aaguid,
		       transports_json, prf_supported, sign_count, created_at, last_used_at, revoked
		FROM webauthn_credentials
		WHERE `+where+`
		ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.WebAuthnCredentialRecord, 0)
	for rows.Next() {
		var r model.WebAuthnCredentialRecord
		var transportsJSON, createdStr string
		var prfInt, revInt int
		var signCount int64
		var lastUsed sql.NullString
		if err := rows.Scan(
			&r.CredentialIDB64, &r.UserID, &r.Label, &r.RawCredJSON, &r.AAGUID,
			&transportsJSON, &prfInt, &signCount, &createdStr, &lastUsed, &revInt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(transportsJSON), &r.Transports)
		r.PRFSupported = prfInt != 0
		r.SignCount = uint32(signCount)
		r.CreatedAt = parseTime(createdStr)
		if lastUsed.Valid && lastUsed.String != "" {
			t := parseTime(lastUsed.String)
			r.LastUsedAt = &t
		}
		r.Revoked = revInt != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWebAuthnCredentialSignCount(credIDB64, rawCredJSON string, signCount uint32) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`UPDATE webauthn_credentials SET raw_cred_json = ?, sign_count = ?, last_used_at = ? WHERE credential_id_b64 = ?`,
		rawCredJSON, signCount, now, credIDB64,
	)
	return err
}

// --- Android Hardware Device Keys ---

func (s *Store) SaveAndroidDeviceKey(rec model.AndroidDeviceKeyRecord, vaultID string, slot evlt.KeySlot) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	sb := 0
	if rec.StrongBoxBacked {
		sb = 1
	}
	if _, err := tx.Exec(`
		INSERT INTO android_device_keys(slot_id, user_id, label, device_model, strongbox_backed, pub_key_spki_b64, created_at, revoked)
		VALUES(?, ?, ?, ?, ?, ?, ?, 0)`,
		rec.SlotID, rec.UserID, rec.Label, rec.DeviceModel, sb, rec.PubKeySPKIB64, now,
	); err != nil {
		return err
	}

	if _, err := tx.Exec(`
		INSERT INTO key_slots(
			slot_id, vault_id, slot_type, label, key_fingerprint,
			credential_id_b64, prf_salt_b64, kdf, kdf_iterations,
			kdf_salt_b64, wrapped_vmk_b64, wrap_iv_b64,
			recovery_verified, revoked, created_at
		) VALUES(?, ?, ?, ?, ?, ?, '', ?, 0, ?, ?, ?, 0, 0, ?)`,
		slot.SlotID, vaultID, slot.SlotType, slot.Label, slot.KeyFingerprint,
		slot.CredentialIDB64, slot.KDF,
		slot.KDFSaltB64, slot.WrappedVMKB64, slot.WrapIVB64, now,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetActiveAndroidDeviceKey(slotID, userID string) (*model.AndroidDeviceKeyRecord, error) {
	var r model.AndroidDeviceKeyRecord
	var sbInt, revInt int
	var createdStr string
	var lastUsed sql.NullString
	err := s.db.QueryRow(`
		SELECT slot_id, user_id, label, device_model, strongbox_backed, pub_key_spki_b64, created_at, last_used_at, revoked
		FROM android_device_keys
		WHERE slot_id = ? AND user_id = ? AND revoked = 0`,
		slotID, userID,
	).Scan(&r.SlotID, &r.UserID, &r.Label, &r.DeviceModel, &sbInt, &r.PubKeySPKIB64, &createdStr, &lastUsed, &revInt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.StrongBoxBacked = sbInt != 0
	r.Revoked = revInt != 0
	r.CreatedAt = parseTime(createdStr)
	if lastUsed.Valid && lastUsed.String != "" {
		t := parseTime(lastUsed.String)
		r.LastUsedAt = &t
	}
	return &r, nil
}

func (s *Store) GetActiveAndroidDeviceKeyBySlotID(slotID string) (*model.AndroidDeviceKeyRecord, error) {
	var r model.AndroidDeviceKeyRecord
	var sbInt, revInt int
	var createdStr string
	var lastUsed sql.NullString
	err := s.db.QueryRow(`
		SELECT slot_id, user_id, label, device_model, strongbox_backed, pub_key_spki_b64, created_at, last_used_at, revoked
		FROM android_device_keys
		WHERE slot_id = ? AND revoked = 0`,
		slotID,
	).Scan(&r.SlotID, &r.UserID, &r.Label, &r.DeviceModel, &sbInt, &r.PubKeySPKIB64, &createdStr, &lastUsed, &revInt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.StrongBoxBacked = sbInt != 0
	r.Revoked = revInt != 0
	r.CreatedAt = parseTime(createdStr)
	if lastUsed.Valid && lastUsed.String != "" {
		t := parseTime(lastUsed.String)
		r.LastUsedAt = &t
	}
	return &r, nil
}

func (s *Store) TouchAndroidDeviceKeyUsed(slotID string) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE android_device_keys SET last_used_at = ? WHERE slot_id = ?`, now, slotID)
	s.TouchKeySlotUsed(slotID)
}

// --- Archives ---

func (s *Store) CreateArchiveUpload(rec model.ArchiveRecord, headerJSON string) error {
	slotIDsJSON, _ := json.Marshal(rec.KeySlotIDs)
	autoShred := 0
	if rec.AutoShredAfterDownload {
		autoShred = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO archives(
			id, vault_id, cipher_suite, chunk_size, chunk_count,
			ciphertext_size, ciphertext_sha256, header_sha256,
			immutable_stream_id_b64, stream_salt_b64,
			wrapped_dek_b64, wrapped_dek_iv_b64,
			encrypted_metadata_b64, metadata_iv_b64,
			key_slot_ids_json, header_json, status,
			auto_shred_after_download, download_count, created_at
		) VALUES(?, ?, ?, ?, 0, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
		rec.ID, rec.VaultID, rec.CipherSuite, rec.ChunkSize,
		rec.CiphertextSize, rec.HeaderSHA256,
		rec.ImmutableStreamIDB64, rec.StreamSaltB64,
		rec.WrappedDEKB64, rec.WrappedDEKIVB64,
		rec.EncryptedMetadataB64, rec.MetadataIVB64,
		string(slotIDsJSON), headerJSON, string(model.ArchiveStatusUploading),
		autoShred, rec.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) SealArchive(id string, chunkCount int, ciphertextSize int64, ciphertextSHA256 string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(`
		UPDATE archives
		SET status = ?, chunk_count = ?, ciphertext_size = ?, ciphertext_sha256 = ?, verified_at = ?
		WHERE id = ? AND status = ?`,
		string(model.ArchiveStatusSealed), chunkCount, ciphertextSize, ciphertextSHA256, now, id, string(model.ArchiveStatusUploading),
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateArchiveHeader(id string, headerJSON, headerSHA256 string, slotIDs []string, newCiphertextSize int64, newCiphertextSHA256 string) error {
	slotIDsJSON, _ := json.Marshal(slotIDs)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(`
		UPDATE archives
		SET header_json = ?, header_sha256 = ?, key_slot_ids_json = ?,
		    ciphertext_size = ?, ciphertext_sha256 = ?, verified_at = ?
		WHERE id = ? AND status = ?`,
		headerJSON, headerSHA256, string(slotIDsJSON),
		newCiphertextSize, newCiphertextSHA256, now, id, string(model.ArchiveStatusSealed),
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) MarkArchiveVerified(id string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE archives SET verified_at = ? WHERE id = ?`, now, id)
	return err
}

func (s *Store) RecordArchiveDownload(id string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE archives SET download_count = download_count + 1, last_downloaded_at = ? WHERE id = ?`, now, id)
	return err
}

func (s *Store) DeleteArchiveRecord(id string) error {
	res, err := s.db.Exec(`DELETE FROM archives WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetArchive(id string) (*model.ArchiveRecord, string, error) {
	row := s.db.QueryRow(`
		SELECT
			id, vault_id, cipher_suite, chunk_size, chunk_count,
			ciphertext_size, ciphertext_sha256, header_sha256,
			immutable_stream_id_b64, stream_salt_b64,
			wrapped_dek_b64, wrapped_dek_iv_b64,
			encrypted_metadata_b64, metadata_iv_b64,
			key_slot_ids_json, header_json, status,
			auto_shred_after_download, download_count,
			created_at, verified_at, last_downloaded_at
		FROM archives WHERE id = ?`, id)
	return scanArchiveRow(row)
}

func (s *Store) ListArchives() ([]model.ArchiveRecord, error) {
	rows, err := s.db.Query(`
		SELECT
			id, vault_id, cipher_suite, chunk_size, chunk_count,
			ciphertext_size, ciphertext_sha256, header_sha256,
			immutable_stream_id_b64, stream_salt_b64,
			wrapped_dek_b64, wrapped_dek_iv_b64,
			encrypted_metadata_b64, metadata_iv_b64,
			key_slot_ids_json, header_json, status,
			auto_shred_after_download, download_count,
			created_at, verified_at, last_downloaded_at
		FROM archives
		WHERE status = ?
		ORDER BY created_at DESC`, string(model.ArchiveStatusSealed))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ArchiveRecord, 0)
	for rows.Next() {
		rec, _, err := scanArchiveRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanArchiveRow(sc rowScanner) (*model.ArchiveRecord, string, error) {
	var r model.ArchiveRecord
	var slotIDsJSON, headerJSON, statusStr, createdStr string
	var autoShred int
	var verifiedAt, lastDL sql.NullString
	err := sc.Scan(
		&r.ID, &r.VaultID, &r.CipherSuite, &r.ChunkSize, &r.ChunkCount,
		&r.CiphertextSize, &r.CiphertextSHA256, &r.HeaderSHA256,
		&r.ImmutableStreamIDB64, &r.StreamSaltB64,
		&r.WrappedDEKB64, &r.WrappedDEKIVB64,
		&r.EncryptedMetadataB64, &r.MetadataIVB64,
		&slotIDsJSON, &headerJSON, &statusStr,
		&autoShred, &r.DownloadCount,
		&createdStr, &verifiedAt, &lastDL,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	_ = json.Unmarshal([]byte(slotIDsJSON), &r.KeySlotIDs)
	r.Status = model.ArchiveStatus(statusStr)
	r.AutoShredAfterDownload = autoShred != 0
	r.CreatedAt = parseTime(createdStr)
	if verifiedAt.Valid && verifiedAt.String != "" {
		t := parseTime(verifiedAt.String)
		r.VerifiedAt = &t
	}
	if lastDL.Valid && lastDL.String != "" {
		t := parseTime(lastDL.String)
		r.LastDownloadedAt = &t
	}
	return &r, headerJSON, nil
}

func scanArchiveRows(rows *sql.Rows) (*model.ArchiveRecord, string, error) {
	return scanArchiveRow(rows)
}

// --- Tamper-Evident Hash-Chained Audit Log ---

func computeAuditEntryHash(prevHash, createdAt, actor, action, targetType, targetID, targetName, details, ip string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s|%s|%s", prevHash, createdAt, actor, action, targetType, targetID, targetName, details, ip)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) LogAudit(actor, action, targetType, targetID, targetName, details, ip string) {
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	prevHash := auditGenesisHash
	_ = tx.QueryRow(`SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&prevHash)

	createdAt := time.Now().UTC().Format(time.RFC3339Nano)
	entryHash := computeAuditEntryHash(prevHash, createdAt, actor, action, targetType, targetID, targetName, details, ip)
	_, err = tx.Exec(`
		INSERT INTO audit_logs(prev_hash, entry_hash, actor, action, target_type, target_id, target_name, details, ip_address, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		prevHash, entryHash, actor, action, targetType, targetID, targetName, details, ip, createdAt,
	)
	if err == nil {
		_ = tx.Commit()
	}
}

func (s *Store) ListAuditLogs(limit int) ([]model.AuditEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(`
		SELECT id, prev_hash, entry_hash, actor, action, target_type, target_id, target_name, details, ip_address, created_at
		FROM audit_logs
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.AuditEvent, 0)
	for rows.Next() {
		var ev model.AuditEvent
		var createdStr string
		if err := rows.Scan(
			&ev.ID, &ev.PrevHash, &ev.EntryHash, &ev.Actor, &ev.Action,
			&ev.TargetType, &ev.TargetID, &ev.TargetName, &ev.Details, &ev.IPAddress, &createdStr,
		); err != nil {
			return nil, err
		}
		ev.CreatedAt = parseTime(createdStr)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// VerifyAuditChain walks every audit record in insertion order and validates the SHA-256 hash chain.
func (s *Store) VerifyAuditChain() (*model.AuditChainStatus, error) {
	rows, err := s.db.Query(`
		SELECT id, prev_hash, entry_hash, actor, action, target_type, target_id, target_name, details, ip_address, created_at
		FROM audit_logs
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	status := &model.AuditChainStatus{
		Valid:      true,
		LatestHash: auditGenesisHash,
		CheckedAt:  time.Now().UTC(),
	}
	expectedPrev := auditGenesisHash
	for rows.Next() {
		var id int64
		var prevHash, entryHash, actor, action, targetType, targetID, targetName, details, ip, createdStr string
		if err := rows.Scan(&id, &prevHash, &entryHash, &actor, &action, &targetType, &targetID, &targetName, &details, &ip, &createdStr); err != nil {
			return nil, err
		}
		status.TotalEvents++
		recomputed := computeAuditEntryHash(prevHash, createdStr, actor, action, targetType, targetID, targetName, details, ip)
		if prevHash != expectedPrev || entryHash != recomputed {
			status.Valid = false
			status.BrokenAtID = id
			return status, nil
		}
		expectedPrev = entryHash
		status.LatestHash = entryHash
	}
	return status, rows.Err()
}

// --- Dashboard Summary ---

func (s *Store) GetDashboardSummary() (*model.DashboardSummary, error) {
	vs, err := s.GetVaultState()
	if err != nil {
		return nil, err
	}
	sum := &model.DashboardSummary{
		VaultInitialized: vs.Initialized,
		AutoLockMinutes:  vs.AutoLockMinutes,
		CipherSuite:      evlt.CipherSuite,
	}

	_ = s.db.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(ciphertext_size), 0),
			COALESCE(SUM(CASE WHEN verified_at IS NOT NULL AND verified_at != '' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(download_count), 0)
		FROM archives WHERE status = ?`, string(model.ArchiveStatusSealed)).
		Scan(&sum.TotalArchives, &sum.TotalCiphertextBytes, &sum.VerifiedArchives, &sum.TotalDownloads)

	_ = s.db.QueryRow(`
		SELECT COUNT(*) FROM key_slots
		WHERE revoked = 0 AND slot_type IN (?, ?)`,
		evlt.SlotTypeYubiKeyPRF, evlt.SlotTypeYubiKeyGatePassphrase).
		Scan(&sum.ActiveYubiKeys)

	_ = s.db.QueryRow(`
		SELECT COUNT(*) FROM key_slots
		WHERE revoked = 0 AND slot_type = ?`,
		evlt.SlotTypeYubiKeyPRF).
		Scan(&sum.PRFYubiKeys)

	_ = s.db.QueryRow(`
		SELECT COUNT(*) FROM key_slots
		WHERE revoked = 0 AND slot_type = ?`,
		evlt.SlotTypeAndroidDeviceKey).
		Scan(&sum.ActiveAndroidKeys)

	var rkVerifiedCount int
	_ = s.db.QueryRow(`
		SELECT COUNT(*), COALESCE(SUM(recovery_verified), 0) FROM key_slots
		WHERE revoked = 0 AND slot_type = ?`,
		evlt.SlotTypeRecoveryKey).
		Scan(&sum.ActiveRecoveryKeys, &rkVerifiedCount)
	sum.RecoveryVerified = rkVerifiedCount > 0

	chain, err := s.VerifyAuditChain()
	if err == nil {
		sum.AuditEventsCount = chain.TotalEvents
		sum.AuditChainValid = chain.Valid
	}
	return sum, nil
}

func parseTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}
