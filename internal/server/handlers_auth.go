package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"vault/internal/auth"
	"vault/internal/crypto"
	"vault/internal/evlt"
	"vault/internal/store"
)

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	hasUsers, err := s.store.HasUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query auth state")
		return
	}

	authenticated := false
	username := ""
	var userProfile any
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if uid, u, err := s.store.ValidateSession(cookie.Value); err == nil {
			authenticated = true
			username = u
			if prof, perr := s.store.GetUserProfile(uid); perr == nil {
				userProfile = prof
			}
		}
	}

	vs, _ := s.store.GetVaultState()
	hasYubiKey := false
	hasAndroidKey := false
	if slots, err := s.store.ListKeySlots(false); err == nil {
		for _, sl := range slots {
			switch sl.SlotType {
			case evlt.SlotTypeYubiKeyPRF, evlt.SlotTypeYubiKeyGatePassphrase:
				hasYubiKey = true
			case evlt.SlotTypeAndroidDeviceKey:
				hasAndroidKey = true
			}
		}
	}

	oidcCfg, _ := s.store.LoadOIDCConfig(s.secretBox)
	oidcNorm := auth.NormalizeOIDCConfig(oidcCfg)

	writeJSON(w, http.StatusOK, map[string]any{
		"setup_required":        !hasUsers,
		"authenticated":         authenticated,
		"username":              username,
		"user":                  userProfile,
		"vault_initialized":     vs != nil && vs.Initialized,
		"has_yubikeys":          hasYubiKey,
		"has_android_keys":      hasAndroidKey,
		"require_yubikey_login": vs != nil && vs.RequireYubiKeyLogin && hasYubiKey,
		"oidc_enabled":          oidcCfg.Enabled,
		"oidc_provider_name":    oidcNorm.ProviderName,
		"disable_local_login":   oidcCfg.Enabled && oidcCfg.DisableLocalLogin,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("setup:"+ip, 10, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many setup attempts")
		return
	}
	hasUsers, err := s.store.HasUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check setup state")
		return
	}
	if hasUsers {
		writeError(w, http.StatusForbidden, "initial setup has already been completed")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 3 {
		writeError(w, http.StatusBadRequest, "username must be at least 3 characters")
		return
	}
	if len(req.Password) < 10 {
		writeError(w, http.StatusBadRequest, "password must be at least 10 characters")
		return
	}

	userID, err := s.store.CreateUser(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tok, exp, err := s.store.CreateSession(userID, req.Username, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setSessionCookie(w, tok, exp)
	s.store.LogAudit(req.Username, "auth.setup", "user", userID, req.Username, "Initial vault administrator created (Argon2id)", ip)
	prof, _ := s.store.GetUserProfile(userID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"username": req.Username,
		"user":     prof,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("login:"+ip, 10, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again in a few minutes")
		return
	}
	if oidcCfg, err := s.store.LoadOIDCConfig(s.secretBox); err == nil && oidcCfg.Enabled && oidcCfg.DisableLocalLogin {
		writeError(w, http.StatusForbidden, "local password login is disabled; sign in with OIDC")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	userID, username, err := s.store.AuthenticateUser(req.Username, req.Password)
	if err != nil {
		s.store.LogAudit(strings.TrimSpace(req.Username), "auth.login_failed", "user", "", strings.TrimSpace(req.Username), "Invalid username or password", ip)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	// Enforce YubiKey hardware MFA on web login when enabled and user has enrolled credentials.
	if s.store.GetBoolSetting("require_yubikey_login", false) {
		creds, _ := s.store.ListActiveWebAuthnCredentials(userID)
		if len(creds) > 0 {
			mfaTok, err := crypto.RandomToken(32)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to initiate hardware MFA")
				return
			}
			s.waMu.Lock()
			s.mfaChallenges[mfaTok] = mfaPending{
				userID:    userID,
				username:  username,
				expiresAt: time.Now().Add(3 * time.Minute),
			}
			s.waMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"mfa_required": true,
				"mfa_token":    mfaTok,
				"username":     username,
			})
			return
		}
	}

	tok, exp, err := s.store.CreateSession(userID, username, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setSessionCookie(w, tok, exp)
	s.store.LogAudit(username, "auth.login", "user", userID, username, "Signed in with password", ip)
	prof, _ := s.store.GetUserProfile(userID)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": username,
		"user":     prof,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if userID, username, err := s.store.ValidateSession(cookie.Value); err == nil {
			s.store.LogAudit(username, "auth.logout", "user", userID, username, "Signed out", clientIP(r))
		}
		_ = s.store.DeleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if len(req.NewPassword) < 10 {
		writeError(w, http.StatusBadRequest, "new password must be at least 10 characters")
		return
	}
	if _, _, err := s.store.AuthenticateUser(username, req.CurrentPassword); err != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if err := s.store.UpdateUserPassword(userID, req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		_ = s.store.DeleteOtherSessions(userID, cookie.Value)
	}
	s.store.LogAudit(username, "auth.password_changed", "user", userID, username, "Password updated and other sessions invalidated", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   s.cfg.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}
