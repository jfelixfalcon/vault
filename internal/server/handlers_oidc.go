package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vault/internal/auth"
	"vault/internal/model"
)

const oidcStateCookieName = "vault_oidc_state"

func (s *Server) oidcRedirectURL(r *http.Request, cfg model.OIDCConfig) string {
	if strings.TrimSpace(cfg.RedirectURL) != "" {
		return strings.TrimSpace(cfg.RedirectURL)
	}
	return s.effectiveServerURL(r) + "/api/v1/auth/oidc/callback"
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("oidclogin:"+ip, 20, 5*time.Minute) {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Too many sign-in attempts; try again shortly"), http.StatusFound)
		return
	}

	cfg, err := s.store.LoadOIDCConfig(s.secretBox)
	if err != nil || !cfg.Enabled {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("OIDC sign-in is not enabled"), http.StatusFound)
		return
	}

	redirectURL := s.oidcRedirectURL(r, cfg)
	authURL, pending, err := auth.StartOIDCAuth(r.Context(), cfg, redirectURL, s.cfg.OIDCHTTPClient)
	if err != nil {
		s.store.LogAudit("oidc", "auth.oidc_start_failed", "oidc", "", cfg.ProviderName, err.Error(), ip)
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Failed to start OIDC login: "+err.Error()), http.StatusFound)
		return
	}

	sealed, err := auth.SealPendingState(s.secretBox, pending)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Failed to initialize OIDC login state"), http.StatusFound)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    sealed,
		Path:     "/api/v1/auth/oidc/",
		Expires:  pending.ExpiresAt,
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	// Always clear the one-time OIDC state cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc/",
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	ip := clientIP(r)
	if idpErr := r.URL.Query().Get("error"); idpErr != "" {
		desc := r.URL.Query().Get("error_description")
		msg := idpErr
		if desc != "" {
			msg += ": " + desc
		}
		s.store.LogAudit("oidc", "auth.oidc_failed", "user", "", "", msg, ip)
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape(msg), http.StatusFound)
		return
	}

	stateCookie, err := r.Cookie(oidcStateCookieName)
	if err != nil || stateCookie.Value == "" {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Missing OIDC login state cookie; please retry"), http.StatusFound)
		return
	}

	pending, err := auth.OpenPendingState(s.secretBox, stateCookie.Value)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Invalid OIDC state cookie"), http.StatusFound)
		return
	}

	cfg, err := s.store.LoadOIDCConfig(s.secretBox)
	if err != nil || !cfg.Enabled {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("OIDC is not enabled"), http.StatusFound)
		return
	}

	identity, err := auth.CompleteOIDCAuth(r.Context(), cfg, pending, r.URL.Query().Get("code"), r.URL.Query().Get("state"), s.cfg.OIDCHTTPClient)
	if err != nil {
		s.store.LogAudit("oidc", "auth.oidc_denied", "user", "", "", err.Error(), ip)
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}

	profile, err := s.store.UpsertOIDCUser(
		identity.Email,
		identity.Name,
		identity.PictureURL,
		cfg.ProviderName,
		identity.HostedDomain,
		identity.Subject,
	)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Failed to provision OIDC session"), http.StatusFound)
		return
	}

	tok, exp, err := s.store.CreateSession(profile.ID, profile.Username, 12*time.Hour)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("Failed to create session"), http.StatusFound)
		return
	}

	s.setSessionCookie(w, tok, exp)
	details := fmt.Sprintf("Signed in via OIDC (%s) name=%q", cfg.ProviderName, profile.DisplayName)
	if identity.HostedDomain != "" {
		details += fmt.Sprintf(" hd=%s", identity.HostedDomain)
	}
	s.store.LogAudit(profile.Username, "auth.oidc_login", "user", profile.ID, profile.Username, details, ip)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleGetOIDCConfig(w http.ResponseWriter, r *http.Request, _, _ string) {
	cfg, err := s.store.LoadOIDCConfig(s.secretBox)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load OIDC configuration")
		return
	}
	norm := auth.NormalizeOIDCConfig(cfg)
	view := model.OIDCConfigView{
		Enabled:             cfg.Enabled,
		ProviderName:        norm.ProviderName,
		IssuerURL:           cfg.IssuerURL,
		ClientID:            cfg.ClientID,
		HasClientSecret:     cfg.ClientSecret != "",
		RedirectURL:         cfg.RedirectURL,
		ComputedRedirectURL: s.oidcRedirectURL(r, cfg),
		Scopes:              norm.Scopes,
		AllowedEmails:       norm.AllowedEmails,
		AllowedDomains:      norm.AllowedDomains,
		DisableLocalLogin:   cfg.DisableLocalLogin,
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleUpdateOIDCConfig(w http.ResponseWriter, r *http.Request, _, username string) {
	var req model.OIDCConfig
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	existing, _ := s.store.LoadOIDCConfig(s.secretBox)
	if strings.TrimSpace(req.ClientSecret) == "" {
		req.ClientSecret = existing.ClientSecret
	}

	req = auth.NormalizeOIDCConfig(req)
	if !req.Enabled {
		req.DisableLocalLogin = false
	}
	if err := auth.ValidateOIDCConfig(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.SaveOIDCConfig(req, s.secretBox); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save OIDC configuration")
		return
	}

	s.store.LogAudit(username, "oidc.updated", "oidc", "config", req.ProviderName,
		fmt.Sprintf("enabled=%v issuer=%s allowed_emails=%d allowed_domains=%d disable_local=%v",
			req.Enabled, req.IssuerURL, len(req.AllowedEmails), len(req.AllowedDomains), req.DisableLocalLogin),
		clientIP(r))

	s.handleGetOIDCConfig(w, r, "", username)
}

func (s *Server) handleTestOIDCDiscovery(w http.ResponseWriter, r *http.Request, _, _ string) {
	var req struct {
		IssuerURL string `json:"issuer_url"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res, err := auth.TestDiscovery(r.Context(), req.IssuerURL, s.cfg.OIDCHTTPClient)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
