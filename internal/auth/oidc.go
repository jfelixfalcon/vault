package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"vault/internal/crypto"
	"vault/internal/model"
)

const GoogleIssuerURL = "https://accounts.google.com"

// PendingOIDCState is serialized and AES-GCM encrypted into an HttpOnly cookie during OIDC login.
type PendingOIDCState struct {
	State       string    `json:"state"`
	Nonce       string    `json:"nonce"`
	Verifier    string    `json:"verifier"`
	RedirectURL string    `json:"redirect_url"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// VerifiedIdentity represents a verified OIDC user after ID token & allowlist checks.
type VerifiedIdentity struct {
	Subject      string
	Email        string
	Name         string
	PictureURL   string
	HostedDomain string
}

// DiscoveryResult summarizes live OIDC discovery metadata for the Settings UI test button.
type DiscoveryResult struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// ValidateOIDCConfig enforces DevSecOps guardrails before enabling OIDC.
func ValidateOIDCConfig(cfg model.OIDCConfig) error {
	if !cfg.Enabled {
		return nil
	}
	issuer := strings.TrimSpace(cfg.IssuerURL)
	if !strings.HasPrefix(issuer, "https://") && !strings.HasPrefix(issuer, "http://127.0.0.1") && !strings.HasPrefix(issuer, "http://localhost") {
		return errors.New("OIDC issuer URL must use https://")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return errors.New("OIDC client ID is required")
	}
	if strings.TrimSpace(cfg.ClientSecret) == "" {
		return errors.New("OIDC client secret is required")
	}
	// Fail-closed guardrail: never allow arbitrary public IdP accounts to access your Vault.
	if len(normalizeList(cfg.AllowedEmails)) == 0 && len(normalizeList(cfg.AllowedDomains)) == 0 {
		return errors.New("configure at least one allowed email or allowed domain before enabling OIDC")
	}
	return nil
}

// NormalizeOIDCConfig cleans whitespace, lowercases emails/domains, and sets sensible defaults.
func NormalizeOIDCConfig(cfg model.OIDCConfig) model.OIDCConfig {
	cfg.ProviderName = strings.TrimSpace(cfg.ProviderName)
	if cfg.ProviderName == "" {
		if strings.Contains(strings.ToLower(cfg.IssuerURL), "google") {
			cfg.ProviderName = "Google"
		} else {
			cfg.ProviderName = "OIDC SSO"
		}
	}
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.RedirectURL = strings.TrimSpace(cfg.RedirectURL)

	scopes := normalizeList(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	} else {
		if !slices.Contains(scopes, oidc.ScopeOpenID) {
			scopes = append([]string{oidc.ScopeOpenID}, scopes...)
		}
		if !slices.Contains(scopes, "email") {
			scopes = append(scopes, "email")
		}
	}
	cfg.Scopes = scopes
	cfg.AllowedEmails = normalizeList(cfg.AllowedEmails)
	cfg.AllowedDomains = normalizeList(cfg.AllowedDomains)
	return cfg
}

// TestDiscovery verifies that the OIDC issuer exposes a valid /.well-known/openid-configuration.
func TestDiscovery(ctx context.Context, issuerURL string, httpClient *http.Client) (*DiscoveryResult, error) {
	issuerURL = strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if issuerURL == "" {
		return nil, errors.New("issuer URL is required")
	}
	if httpClient != nil {
		ctx = oidc.ClientContext(ctx, httpClient)
	}
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery failed: %w", err)
	}
	var claims struct {
		Issuer   string `json:"issuer"`
		AuthURL  string `json:"authorization_endpoint"`
		TokenURL string `json:"token_endpoint"`
		JWKSURL  string `json:"jwks_uri"`
		UserInfo string `json:"userinfo_endpoint"`
	}
	_ = provider.Claims(&claims)
	return &DiscoveryResult{
		Issuer:                firstNonEmpty(claims.Issuer, issuerURL),
		AuthorizationEndpoint: firstNonEmpty(claims.AuthURL, provider.Endpoint().AuthURL),
		TokenEndpoint:         firstNonEmpty(claims.TokenURL, provider.Endpoint().TokenURL),
		JWKSURI:               claims.JWKSURL,
		UserinfoEndpoint:      claims.UserInfo,
	}, nil
}

// StartOIDCAuth builds an OIDC Authorization Code + PKCE (S256) redirect URL and pending state.
func StartOIDCAuth(ctx context.Context, cfg model.OIDCConfig, redirectURL string, httpClient *http.Client) (string, *PendingOIDCState, error) {
	cfg = NormalizeOIDCConfig(cfg)
	if err := ValidateOIDCConfig(cfg); err != nil {
		return "", nil, err
	}
	if httpClient != nil {
		ctx = oidc.ClientContext(ctx, httpClient)
	}
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return "", nil, fmt.Errorf("OIDC provider discovery failed: %w", err)
	}

	state, err := crypto.RandomHex(24)
	if err != nil {
		return "", nil, err
	}
	nonce, err := crypto.RandomHex(24)
	if err != nil {
		return "", nil, err
	}
	verifier := oauth2.GenerateVerifier()

	oauthCfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURL,
		Scopes:       cfg.Scopes,
	}

	opts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	}
	if cfg.IssuerURL == GoogleIssuerURL && len(cfg.AllowedDomains) == 1 && len(cfg.AllowedEmails) == 0 {
		opts = append(opts, oauth2.SetAuthURLParam("hd", cfg.AllowedDomains[0]))
	}

	authURL := oauthCfg.AuthCodeURL(state, opts...)
	pending := &PendingOIDCState{
		State:       state,
		Nonce:       nonce,
		Verifier:    verifier,
		RedirectURL: redirectURL,
		ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
	}
	return authURL, pending, nil
}

// CompleteOIDCAuth verifies state, exchanges the authorization code with PKCE,
// verifies the JWT ID token signature & nonce, and enforces the email/domain allowlist.
func CompleteOIDCAuth(ctx context.Context, cfg model.OIDCConfig, pending *PendingOIDCState, code, returnedState string, httpClient *http.Client) (*VerifiedIdentity, error) {
	cfg = NormalizeOIDCConfig(cfg)
	if err := ValidateOIDCConfig(cfg); err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, errors.New("missing OIDC login session state")
	}
	if time.Now().UTC().After(pending.ExpiresAt) {
		return nil, errors.New("OIDC login session expired; please try again")
	}
	if subtle.ConstantTimeCompare([]byte(returnedState), []byte(pending.State)) != 1 {
		return nil, errors.New("OIDC state mismatch (possible CSRF)")
	}
	if strings.TrimSpace(code) == "" {
		return nil, errors.New("missing authorization code")
	}

	if httpClient != nil {
		ctx = oidc.ClientContext(ctx, httpClient)
	}
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("OIDC provider discovery failed: %w", err)
	}

	oauthCfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  pending.RedirectURL,
		Scopes:       cfg.Scopes,
	}

	token, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		return nil, fmt.Errorf("OIDC token exchange failed: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("OIDC provider response did not include an id_token")
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("ID token verification failed: %w", err)
	}

	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
		Name          string `json:"name"`
		GivenName     string `json:"given_name"`
		FamilyName    string `json:"family_name"`
		Picture       string `json:"picture"`
		Nonce         string `json:"nonce"`
		HostedDomain  string `json:"hd"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("decode ID token claims: %w", err)
	}

	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(pending.Nonce)) != 1 {
		return nil, errors.New("ID token nonce mismatch")
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		return nil, errors.New("ID token did not contain an email claim")
	}
	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return nil, errors.New("OIDC account email address is not verified")
	}

	if !IsIdentityAllowed(cfg, email, claims.HostedDomain) {
		return nil, fmt.Errorf("account %q is not authorized by Vault's OIDC allowlist", email)
	}

	displayName := strings.TrimSpace(claims.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(strings.TrimSpace(claims.GivenName) + " " + strings.TrimSpace(claims.FamilyName))
	}
	if displayName == "" {
		if at := strings.Index(email, "@"); at > 0 {
			displayName = email[:at]
		} else {
			displayName = email
		}
	}

	// Only accept HTTPS avatar URLs to avoid mixed content or unsafe URI schemes.
	pictureURL := strings.TrimSpace(claims.Picture)
	if !strings.HasPrefix(pictureURL, "https://") {
		pictureURL = ""
	}

	return &VerifiedIdentity{
		Subject:      claims.Subject,
		Email:        email,
		Name:         displayName,
		PictureURL:   pictureURL,
		HostedDomain: strings.ToLower(strings.TrimSpace(claims.HostedDomain)),
	}, nil
}

// IsIdentityAllowed evaluates the fail-closed email and domain allowlist.
// For Google OIDC domain checks, it also verifies the Google `hd` (hosted domain) claim.
func IsIdentityAllowed(cfg model.OIDCConfig, email, hostedDomain string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	hostedDomain = strings.ToLower(strings.TrimSpace(hostedDomain))
	if email == "" {
		return false
	}

	allowedEmails := normalizeList(cfg.AllowedEmails)
	if slices.Contains(allowedEmails, email) {
		return true
	}

	allowedDomains := normalizeList(cfg.AllowedDomains)
	if len(allowedDomains) == 0 {
		return false
	}

	at := strings.LastIndex(email, "@")
	if at <= 0 || at >= len(email)-1 {
		return false
	}
	emailDomain := email[at+1:]
	if !slices.Contains(allowedDomains, emailDomain) {
		return false
	}

	// For Google Identity, verify that the authoritative `hd` claim matches the allowed Google Workspace domain.
	if strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/") == GoogleIssuerURL {
		return hostedDomain != "" && hostedDomain == emailDomain
	}
	return true
}

// SealPendingState encodes and encrypts PendingOIDCState for safe cookie transport.
func SealPendingState(box *crypto.SecretBox, pending *PendingOIDCState) (string, error) {
	raw, err := json.Marshal(pending)
	if err != nil {
		return "", err
	}
	return box.Encrypt(string(raw))
}

// OpenPendingState decrypts and decodes PendingOIDCState from the login cookie.
func OpenPendingState(box *crypto.SecretBox, sealed string) (*PendingOIDCState, error) {
	plain, err := box.Decrypt(sealed)
	if err != nil {
		return nil, err
	}
	var p PendingOIDCState
	if err := json.Unmarshal([]byte(plain), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func normalizeList(in []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
