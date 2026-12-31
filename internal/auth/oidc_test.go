package auth

import (
	"testing"
	"time"

	"vault/internal/crypto"
	"vault/internal/model"
)

func TestValidateOIDCConfig_FailClosedAllowlist(t *testing.T) {
	cfg := model.OIDCConfig{
		Enabled:      true,
		IssuerURL:    GoogleIssuerURL,
		ClientID:     "12345.apps.googleusercontent.com",
		ClientSecret: "secret-value",
	}
	if err := ValidateOIDCConfig(cfg); err == nil {
		t.Fatalf("expected error when neither allowed_emails nor allowed_domains is configured")
	}

	cfg.AllowedEmails = []string{"admin@example.com"}
	if err := ValidateOIDCConfig(cfg); err != nil {
		t.Fatalf("expected valid config with allowed_emails, got %v", err)
	}

	cfg.IssuerURL = "http://insecure-idp.example.com"
	if err := ValidateOIDCConfig(cfg); err == nil {
		t.Fatalf("expected error for non-HTTPS issuer URL")
	}
}

func TestIsIdentityAllowed_GoogleWorkspaceHDEnforcement(t *testing.T) {
	googleCfg := model.OIDCConfig{
		Enabled:        true,
		IssuerURL:      GoogleIssuerURL,
		AllowedEmails:  []string{"owner@gmail.com"},
		AllowedDomains: []string{"corp.example.com"},
	}

	if !IsIdentityAllowed(googleCfg, "Owner@Gmail.com", "") {
		t.Fatalf("expected exact allowed email to pass")
	}
	if IsIdentityAllowed(googleCfg, "stranger@gmail.com", "") {
		t.Fatalf("expected unlisted gmail account to be denied")
	}
	if !IsIdentityAllowed(googleCfg, "alice@corp.example.com", "corp.example.com") {
		t.Fatalf("expected matching Google Workspace hd claim to pass")
	}
	if IsIdentityAllowed(googleCfg, "alice@corp.example.com", "") {
		t.Fatalf("expected Google domain check without hd claim to be denied")
	}
}

func TestSealAndOpenPendingState(t *testing.T) {
	box, err := crypto.NewEphemeralSecretBox()
	if err != nil {
		t.Fatal(err)
	}
	orig := &PendingOIDCState{
		State:       "st-123",
		Nonce:       "nc-456",
		Verifier:    "pkce-verifier-789",
		RedirectURL: "https://vault.emicolabs.com/api/v1/auth/oidc/callback",
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
	}
	sealed, err := SealPendingState(box, orig)
	if err != nil {
		t.Fatalf("SealPendingState: %v", err)
	}
	opened, err := OpenPendingState(box, sealed)
	if err != nil {
		t.Fatalf("OpenPendingState: %v", err)
	}
	if opened.State != orig.State || opened.Nonce != orig.Nonce || opened.Verifier != orig.Verifier {
		t.Fatalf("round-trip mismatch: %+v vs %+v", opened, orig)
	}

	otherBox, _ := crypto.NewEphemeralSecretBox()
	if _, err := OpenPendingState(otherBox, sealed); err == nil {
		t.Fatalf("expected decryption failure with wrong key")
	}
}
