package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vault/internal/certutil"
	"vault/internal/crypto"
	"vault/internal/server"
	"vault/internal/store"
	"vault/web"
)

var Version = "0.1.0"

func main() {
	listenAddr := flag.String("listen", envOr("VAULT_LISTEN", ":8443"), "HTTP/HTTPS listen address")
	dataDir := flag.String("data-dir", envOr("VAULT_DATA_DIR", "./data"), "Directory for SQLite DB, TLS certs, and encrypted .evlt storage")
	storageDir := flag.String("storage-dir", envOr("VAULT_STORAGE_DIR", ""), "Directory for encrypted .evlt containers (defaults to <data-dir>/storage)")
	cliDir := flag.String("cli-dir", envOr("VAULT_CLI_DIR", "./dist/cli"), "Directory containing prebuilt offline vault-cli binaries")
	androidDir := flag.String("android-dir", envOr("VAULT_ANDROID_DIR", "./dist/android"), "Directory containing native vault-android.apk")
	serverURL := flag.String("server-url", envOr("VAULT_SERVER_URL", ""), "Public URL advertised for this Vault instance (e.g. https://vault.example.com)")
	rpID := flag.String("rp-id", envOr("VAULT_RP_ID", ""), "WebAuthn Relying Party ID (defaults to hostname, e.g. localhost or vault.example.com)")
	rpOrigin := flag.String("rp-origin", envOr("VAULT_RP_ORIGIN", ""), "WebAuthn Relying Party Origin (e.g. https://vault.example.com)")
	tlsCert := flag.String("tls-cert", envOr("VAULT_TLS_CERT", ""), "Path to custom TLS certificate PEM (auto-generated if omitted)")
	tlsKey := flag.String("tls-key", envOr("VAULT_TLS_KEY", ""), "Path to custom TLS private key PEM (auto-generated if omitted)")
	tlsHosts := flag.String("tls-hosts", envOr("VAULT_TLS_HOSTS", ""), "Comma-separated extra IPs/hostnames for auto-generated TLS SANs")
	insecureHTTP := flag.Bool("insecure-http", envBool("VAULT_INSECURE_HTTP", false), "Disable built-in TLS (use on localhost dev or behind a TLS reverse proxy)")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	effStorageDir := strings.TrimSpace(*storageDir)
	if effStorageDir == "" {
		effStorageDir = filepath.Join(*dataDir, "storage")
	}
	if err := os.MkdirAll(effStorageDir, 0o700); err != nil {
		log.Fatalf("create storage dir: %v", err)
	}

	// Clean up any orphaned partial ciphertext uploads left over from an abrupt shutdown.
	if entries, err := os.ReadDir(effStorageDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".evlt.part") {
				_ = os.Remove(filepath.Join(effStorageDir, e.Name()))
			}
		}
	}

	st, err := store.Open(filepath.Join(*dataDir, "vault.db"))
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	secretBox, err := crypto.LoadOrCreateSecretBox(filepath.Join(*dataDir, "secrets.key"))
	if err != nil {
		log.Fatalf("initialize secrets encryption key: %v", err)
	}

	// Optional non-interactive admin bootstrap via environment variable.
	if bootPass := os.Getenv("VAULT_ADMIN_PASSWORD"); bootPass != "" {
		if hasUsers, err := st.HasUsers(); err == nil && !hasUsers {
			bootUser := envOr("VAULT_ADMIN_USER", "admin")
			if _, err := st.CreateUser(bootUser, bootPass); err != nil {
				log.Printf("warning: failed to bootstrap admin user: %v", err)
			} else {
				log.Printf("Bootstrapped initial vault administrator %q from environment", bootUser)
			}
		}
	}

	var tlsFP string
	certPath := *tlsCert
	keyPath := *tlsKey
	if !*insecureHTTP {
		if certPath == "" {
			certPath = filepath.Join(*dataDir, "tls", "server.crt")
		}
		if keyPath == "" {
			keyPath = filepath.Join(*dataDir, "tls", "server.key")
		}
		var extras []string
		for _, h := range strings.Split(*tlsHosts, ",") {
			if t := strings.TrimSpace(h); t != "" {
				extras = append(extras, t)
			}
		}
		tlsFP, err = certutil.EnsureServerTLS(certPath, keyPath, extras)
		if err != nil {
			log.Fatalf("ensure server TLS certificate: %v", err)
		}
	}

	webFS, err := web.Assets()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}

	srv, err := server.New(st, server.Config{
		Version:        Version,
		ServerURL:      *serverURL,
		TLSEnabled:     !*insecureHTTP,
		TLSFingerprint: tlsFP,
		RPID:           strings.TrimSpace(*rpID),
		RPOrigin:       strings.TrimSpace(*rpOrigin),
		StorageDir:     effStorageDir,
		CLIDir:         *cliDir,
		AndroidDir:     *androidDir,
		WebFS:          webFS,
		SecretBox:      secretBox,
	})
	if err != nil {
		log.Fatalf("initialize vault server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      0, // required for SSE and multi-GB .evlt downloads
		IdleTimeout:       120 * time.Second,
	}

	if !*insecureHTTP {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Vault Server v%s listening on %s (TLS=%v, Storage=%s)", Version, *listenAddr, !*insecureHTTP, effStorageDir)
		if !*insecureHTTP {
			log.Printf("Server TLS SHA-256 Pin: %s", tlsFP)
			errCh <- httpSrv.ListenAndServeTLS(certPath, keyPath)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %v, shutting down Vault server...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "1" || v == "true" || v == "yes" {
		return true
	}
	if v == "0" || v == "false" || v == "no" {
		return false
	}
	return fallback
}
