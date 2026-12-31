package server

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"hash"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"vault/internal/crypto"
	"vault/internal/store"
)

const sessionCookieName = "vault_session"

// Config holds runtime configuration for the Vault HTTP server.
type Config struct {
	Version        string
	ServerURL      string
	TLSEnabled     bool
	TLSFingerprint string
	RPID           string
	RPOrigin       string
	StorageDir     string
	CLIDir         string
	AndroidDir     string
	WebFS          fs.FS
	SecretBox      *crypto.SecretBox
	OIDCHTTPClient *http.Client
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

type webAuthnChallenge struct {
	session   *webauthn.SessionData
	userID    string
	username  string
	purpose   string // "register", "unlock", "login"
	expiresAt time.Time
}

type mfaPending struct {
	userID    string
	username  string
	expiresAt time.Time
}

type uploadSession struct {
	mu            sync.Mutex
	archiveID     string
	vaultID       string
	userID        string
	partPath      string
	file          *os.File
	hasher        hash.Hash
	chunkSize     int
	nextChunkIdx  int
	bytesWritten  int64
	headerBytes   int64
	autoShred     bool
	createdAt     time.Time
	lastTouchedAt time.Time
}

// Server wires HTTP routes, security middleware, WebAuthn FIDO2, chunked ciphertext storage, SSE, and SPA.
type Server struct {
	store     *store.Store
	cfg       Config
	secretBox *crypto.SecretBox
	mux       *http.ServeMux

	sseMu      sync.RWMutex
	sseClients map[chan string]struct{}

	rateMu    sync.Mutex
	rateState map[string]*rateWindow

	waMu          sync.Mutex
	waChallenges  map[string]webAuthnChallenge
	mfaChallenges map[string]mfaPending

	devMu         sync.Mutex
	devChallenges map[string]deviceKeyChallenge
	remoteUnlocks map[string]*remoteUnlockRequest

	uploadsMu sync.Mutex
	uploads   map[string]*uploadSession
}

// New constructs the hardened HTTP server and ensures the encrypted storage directory exists (0700).
func New(st *store.Store, cfg Config) (*Server, error) {
	if cfg.StorageDir == "" {
		return nil, fmt.Errorf("storage directory is required")
	}
	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create storage dir: %w", err)
	}
	box := cfg.SecretBox
	if box == nil {
		var err error
		box, err = crypto.NewEphemeralSecretBox()
		if err != nil {
			return nil, fmt.Errorf("init secret box: %w", err)
		}
	}
	s := &Server{
		store:         st,
		cfg:           cfg,
		secretBox:     box,
		mux:           http.NewServeMux(),
		sseClients:    make(map[chan string]struct{}),
		rateState:     make(map[string]*rateWindow),
		waChallenges:  make(map[string]webAuthnChallenge),
		mfaChallenges: make(map[string]mfaPending),
		devChallenges: make(map[string]deviceKeyChallenge),
		remoteUnlocks: make(map[string]*remoteUnlockRequest),
		uploads:       make(map[string]*uploadSession),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.csrfProtect(s.mux))
}

func (s *Server) registerRoutes() {
	// Health
	s.mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": s.cfg.Version,
		})
	})

	// Auth endpoints
	s.mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("POST /api/v1/auth/password", s.requireAdmin(s.handleChangePassword))

	// OIDC Single Sign-On (Authorization Code + PKCE S256)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("GET /api/v1/oidc/config", s.requireAdmin(s.handleGetOIDCConfig))
	s.mux.HandleFunc("PUT /api/v1/oidc/config", s.requireAdmin(s.handleUpdateOIDCConfig))
	s.mux.HandleFunc("POST /api/v1/oidc/test", s.requireAdmin(s.handleTestOIDCDiscovery))

	// WebAuthn / YubiKey FIDO2 endpoints
	s.mux.HandleFunc("POST /api/v1/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	s.mux.HandleFunc("POST /api/v1/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	s.mux.HandleFunc("POST /api/v1/webauthn/register/begin", s.requireAdmin(s.handleWebAuthnRegisterBegin))
	s.mux.HandleFunc("POST /api/v1/webauthn/register/finish", s.requireAdmin(s.handleWebAuthnRegisterFinish))
	s.mux.HandleFunc("POST /api/v1/webauthn/assert/begin", s.requireAdmin(s.handleWebAuthnAssertBegin))
	s.mux.HandleFunc("POST /api/v1/webauthn/assert/finish", s.requireAdmin(s.handleWebAuthnAssertFinish))

	// Android Hardware Keystore Device Keys & Zero-Knowledge Remote Desktop Unlock
	s.mux.HandleFunc("POST /api/v1/device-keys/login/begin", s.handleDeviceKeyLoginBegin)
	s.mux.HandleFunc("POST /api/v1/device-keys/login/finish", s.handleDeviceKeyLoginFinish)
	s.mux.HandleFunc("POST /api/v1/device-keys/enroll/begin", s.requireAdmin(s.handleDeviceKeyEnrollBegin))
	s.mux.HandleFunc("POST /api/v1/device-keys/enroll/finish", s.requireAdmin(s.handleDeviceKeyEnrollFinish))
	s.mux.HandleFunc("POST /api/v1/device-keys/assert/begin", s.requireAdmin(s.handleDeviceKeyAssertBegin))
	s.mux.HandleFunc("POST /api/v1/device-keys/assert/finish", s.requireAdmin(s.handleDeviceKeyAssertFinish))
	s.mux.HandleFunc("POST /api/v1/device-unlock/request", s.requireAdmin(s.handleRemoteUnlockCreate))
	s.mux.HandleFunc("GET /api/v1/device-unlock/pending", s.requireAdmin(s.handleRemoteUnlockListPending))
	s.mux.HandleFunc("GET /api/v1/device-unlock/{id}", s.requireAdmin(s.handleRemoteUnlockGet))
	s.mux.HandleFunc("POST /api/v1/device-unlock/{id}/approve", s.requireAdmin(s.handleRemoteUnlockApprove))
	s.mux.HandleFunc("POST /api/v1/device-unlock/{id}/deny", s.requireAdmin(s.handleRemoteUnlockDeny))

	// Dashboard, Server Info, Settings, SSE, Audit
	s.mux.HandleFunc("GET /api/v1/dashboard", s.requireAdmin(s.handleDashboard))
	s.mux.HandleFunc("GET /api/v1/server/info", s.requireAdmin(s.handleServerInfo))
	s.mux.HandleFunc("PATCH /api/v1/server/settings", s.requireAdmin(s.handleUpdateSettings))
	s.mux.HandleFunc("GET /api/v1/audit", s.requireAdmin(s.handleAuditLogs))
	s.mux.HandleFunc("POST /api/v1/audit/verify", s.requireAdmin(s.handleVerifyAuditChain))
	s.mux.HandleFunc("GET /api/v1/events", s.requireAdmin(s.handleSSE))

	// Vault Key Management (Zero-Knowledge: server only ever sees wrapped VMK slots)
	s.mux.HandleFunc("GET /api/v1/vault/state", s.requireAdmin(s.handleGetVaultState))
	s.mux.HandleFunc("POST /api/v1/vault/initialize", s.requireAdmin(s.handleInitializeVault))
	s.mux.HandleFunc("POST /api/v1/vault/recovery/verify", s.requireAdmin(s.handleMarkRecoveryVerified))
	s.mux.HandleFunc("POST /api/v1/vault/recovery/rotate", s.requireAdmin(s.handleRotateRecoveryKey))
	s.mux.HandleFunc("DELETE /api/v1/vault/key-slots/{slotId}", s.requireAdmin(s.handleRevokeKeySlot))

	// Encrypted Drive Archives (Zero-Knowledge: strictly validated EVLT v1 ciphertext only!)
	s.mux.HandleFunc("GET /api/v1/archives", s.requireAdmin(s.handleListArchives))
	s.mux.HandleFunc("GET /api/v1/archives/{id}", s.requireAdmin(s.handleGetArchive))
	s.mux.HandleFunc("POST /api/v1/archives/init", s.requireAdmin(s.handleArchiveInit))
	s.mux.HandleFunc("PUT /api/v1/archives/{id}/chunks/{index}", s.requireAdmin(s.handleArchiveUploadChunk))
	s.mux.HandleFunc("POST /api/v1/archives/{id}/complete", s.requireAdmin(s.handleArchiveComplete))
	s.mux.HandleFunc("DELETE /api/v1/archives/{id}/abort", s.requireAdmin(s.handleArchiveAbort))
	s.mux.HandleFunc("GET /api/v1/archives/{id}/download", s.requireAdmin(s.handleArchiveDownload))
	s.mux.HandleFunc("POST /api/v1/archives/{id}/verify", s.requireAdmin(s.handleArchiveVerify))
	s.mux.HandleFunc("POST /api/v1/archives/{id}/reseal", s.requireAdmin(s.handleArchiveReseal))
	s.mux.HandleFunc("DELETE /api/v1/archives/{id}", s.requireAdmin(s.handleArchiveShred))

	// Offline vault-cli binaries & Android APK downloads
	s.mux.HandleFunc("GET /downloads/cli/{filename}", s.requireAdmin(s.handleDownloadCLI))
	s.mux.HandleFunc("GET /downloads/android/vault-android.apk", s.requireAdmin(s.handleDownloadAndroidAPK))

	// Embedded Web UI SPA
	if s.cfg.WebFS != nil {
		s.mux.Handle("/", s.spaHandler(s.cfg.WebFS))
	}
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/downloads/") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
		}
		if s.cfg.TLSEnabled {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// csrfProtect enforces strict same-origin checks on all mutating API requests.
func (s *Server) csrfProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" {
				if fetchSite != "same-origin" && fetchSite != "none" {
					writeError(w, http.StatusForbidden, "cross-site request blocked")
					return
				}
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					// Also allow explicit configured RPOrigin (e.g., reverse proxy / Vite dev proxy)
					if s.cfg.RPOrigin == "" || !strings.EqualFold(origin, s.cfg.RPOrigin) {
						writeError(w, http.StatusForbidden, "origin mismatch")
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type adminHandler func(w http.ResponseWriter, r *http.Request, userID, username string)

func (s *Server) requireAdmin(fn adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		userID, username, err := s.store.ValidateSession(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		fn(w, r, userID, username)
	}
}

func (s *Server) Broadcast(eventType string) {
	s.sseMu.RLock()
	defer s.sseMu.RUnlock()
	for ch := range s.sseClients {
		select {
		case ch <- eventType:
		default:
		}
	}
}

func (s *Server) allowRate(key string, max int, window time.Duration) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	w, ok := s.rateState[key]
	if !ok || now.After(w.resetAt) {
		s.rateState[key] = &rateWindow{count: 1, resetAt: now.Add(window)}
		return true
	}
	if w.count >= max {
		return false
	}
	w.count++
	return true
}

func (s *Server) effectiveServerURL(r *http.Request) string {
	if saved, err := s.store.GetSetting("server_url"); err == nil && strings.TrimSpace(saved) != "" {
		return strings.TrimRight(strings.TrimSpace(saved), "/")
	}
	if strings.TrimSpace(s.cfg.ServerURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.cfg.ServerURL), "/")
	}
	scheme := "http"
	if s.cfg.TLSEnabled || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8443"
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func (s *Server) effectiveRP(r *http.Request) (rpID string, rpOrigins []string) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if s.cfg.RPID != "" {
		rpID = s.cfg.RPID
	}
	if s.cfg.RPOrigin != "" {
		rpOrigins = append(rpOrigins, strings.TrimRight(s.cfg.RPOrigin, "/"))
	}
	if origin != "" {
		if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
			if rpID == "" {
				rpID = u.Hostname()
			}
			rpOrigins = appendUniqueStr(rpOrigins, u.Scheme+"://"+u.Host)
		}
	}
	effURL := s.effectiveServerURL(r)
	if u, err := url.Parse(effURL); err == nil && u.Hostname() != "" {
		if rpID == "" {
			rpID = u.Hostname()
		}
		rpOrigins = appendUniqueStr(rpOrigins, u.Scheme+"://"+u.Host)
	}
	if rpID == "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		rpID = host
	}
	if rpID == "" {
		rpID = "localhost"
	}
	if len(rpOrigins) == 0 {
		rpOrigins = []string{"https://" + rpID}
	}
	return rpID, rpOrigins
}

func (s *Server) availableCLIBinaries() []string {
	if s.cfg.CLIDir == "" {
		return nil
	}
	entries, err := os.ReadDir(s.cfg.CLIDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "vault-cli-") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleDownloadCLI(w http.ResponseWriter, r *http.Request, _, username string) {
	name := path.Base(strings.TrimSpace(r.PathValue("filename")))
	if !strings.HasPrefix(name, "vault-cli-") || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		writeError(w, http.StatusBadRequest, "invalid CLI binary name")
		return
	}
	if s.cfg.CLIDir == "" {
		writeError(w, http.StatusNotFound, "CLI binaries directory not configured")
		return
	}
	full := filepath.Join(s.cfg.CLIDir, name)
	fi, err := os.Stat(full)
	if err != nil || fi.IsDir() {
		writeError(w, http.StatusNotFound, "CLI binary not found")
		return
	}
	s.store.LogAudit(username, "cli.downloaded", "cli", name, name, "Downloaded offline vault-cli binary", clientIP(r))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, full)
}

func (s *Server) androidAPKPath() string {
	if s.cfg.AndroidDir == "" {
		return ""
	}
	return filepath.Join(s.cfg.AndroidDir, "vault-android.apk")
}

func (s *Server) androidAPKAvailable() bool {
	p := s.androidAPKPath()
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func (s *Server) handleDownloadAndroidAPK(w http.ResponseWriter, r *http.Request, _, username string) {
	p := s.androidAPKPath()
	if !s.androidAPKAvailable() {
		writeError(w, http.StatusNotFound, "Android APK is not installed on this server")
		return
	}
	s.store.LogAudit(username, "android.apk_downloaded", "mobile", "vault-android.apk", "vault-android.apk", "Downloaded native Android APK", clientIP(r))
	w.Header().Set("Content-Disposition", `attachment; filename="vault-android.apk"`)
	w.Header().Set("Content-Type", "application/vnd.android.package-archive")
	http.ServeFile(w, r, p)
}

func (s *Server) spaHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" {
			cleanPath = "index.html"
		}
		f, err := webFS.Open(cleanPath)
		if err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		indexBytes, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexBytes)
	})
}

// secureShredFile overwrites a file's contents with CSPRNG bytes, fsyncs, and removes it.
func secureShredFile(targetPath string) error {
	f, err := os.OpenFile(targetPath, os.O_WRONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	info, statErr := f.Stat()
	if statErr == nil && info.Size() > 0 {
		remaining := info.Size()
		buf := make([]byte, 256<<10)
		for remaining > 0 {
			chunk := int64(len(buf))
			if remaining < chunk {
				chunk = remaining
			}
			_, _ = rand.Read(buf[:chunk])
			if _, err := f.Write(buf[:chunk]); err != nil {
				break
			}
			remaining -= chunk
		}
		_ = f.Sync()
	}
	_ = f.Close()
	return os.Remove(targetPath)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("writeJSON error: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20) // 4 MiB max JSON payload
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	if host == "127.0.0.1" || host == "::1" {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if first, _, ok := strings.Cut(xff, ","); ok {
				return strings.TrimSpace(first)
			}
			return xff
		}
	}
	return host
}

func appendUniqueStr(list []string, val string) []string {
	for _, s := range list {
		if strings.EqualFold(s, val) {
			return list
		}
	}
	return append(list, val)
}
