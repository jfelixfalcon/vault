package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"vault/internal/evlt"
	"vault/internal/model"
	"vault/internal/store"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, _, _ string) {
	sum, err := s.store.GetDashboardSummary()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load dashboard summary")
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleServerInfo(w http.ResponseWriter, r *http.Request, _, _ string) {
	rpID, rpOrigins := s.effectiveRP(r)
	rpOrigin := ""
	if len(rpOrigins) > 0 {
		rpOrigin = rpOrigins[0]
	}
	writeJSON(w, http.StatusOK, model.ServerInfo{
		Version:              s.cfg.Version,
		ServerURL:            s.effectiveServerURL(r),
		TLSEnabled:           s.cfg.TLSEnabled,
		TLSFingerprint:       s.cfg.TLSFingerprint,
		RPID:                 rpID,
		RPOrigin:             rpOrigin,
		AutoLockMinutes:      s.store.GetIntSetting("auto_lock_minutes", 15),
		DefaultChunkSize:     s.store.GetIntSetting("default_chunk_size", evlt.DefaultChunkSize),
		RequireYubiKeyLogin:  s.store.GetBoolSetting("require_yubikey_login", false),
		AvailableCLIBinaries: s.availableCLIBinaries(),
		AndroidAPKAvailable:  s.androidAPKAvailable(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		ServerURL           *string `json:"server_url"`
		AutoLockMinutes     *int    `json:"auto_lock_minutes"`
		DefaultChunkSize    *int    `json:"default_chunk_size"`
		RequireYubiKeyLogin *bool   `json:"require_yubikey_login"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings payload")
		return
	}
	if req.ServerURL != nil {
		_ = s.store.SetSetting("server_url", strings.TrimSpace(*req.ServerURL))
	}
	if req.AutoLockMinutes != nil {
		mins := *req.AutoLockMinutes
		if mins < 1 || mins > 240 {
			writeError(w, http.StatusBadRequest, "auto_lock_minutes must be between 1 and 240")
			return
		}
		_ = s.store.SetSetting("auto_lock_minutes", strconv.Itoa(mins))
	}
	if req.DefaultChunkSize != nil {
		cs := *req.DefaultChunkSize
		if cs < evlt.MinChunkSize || cs > evlt.MaxChunkSize {
			writeError(w, http.StatusBadRequest, "default_chunk_size out of allowed range (64 KiB - 16 MiB)")
			return
		}
		_ = s.store.SetSetting("default_chunk_size", strconv.Itoa(cs))
	}
	if req.RequireYubiKeyLogin != nil {
		if *req.RequireYubiKeyLogin {
			slots, _ := s.store.ListKeySlots(false)
			hasYK := false
			for _, sl := range slots {
				if sl.CredentialIDB64 != "" {
					hasYK = true
					break
				}
			}
			if !hasYK {
				writeError(w, http.StatusBadRequest, "enroll at least one YubiKey before requiring hardware MFA login")
				return
			}
		}
		_ = s.store.SetSetting("require_yubikey_login", strconv.FormatBool(*req.RequireYubiKeyLogin))
	}

	s.store.LogAudit(username, "settings.updated", "server", "settings", "Security Policy", "Updated vault security settings", clientIP(r))
	s.Broadcast("settings_updated")
	s.handleServerInfo(w, r, "", username)
}

func (s *Server) handleGetVaultState(w http.ResponseWriter, r *http.Request, _, _ string) {
	vs, err := s.store.GetVaultState()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load vault state")
		return
	}
	slots, err := s.store.ListKeySlots(true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load key slots")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault":     vs,
		"key_slots": slots,
	})
}

func (s *Server) handleInitializeVault(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		VaultID          string       `json:"vault_id"`
		VMKCheckB64      string       `json:"vmk_check_b64"`
		VMKCheckIVB64    string       `json:"vmk_check_iv_b64"`
		RecoverySlot     evlt.KeySlot `json:"recovery_slot"`
		RecoveryVerified bool         `json:"recovery_verified"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vault initialization payload")
		return
	}
	req.VaultID = strings.TrimSpace(req.VaultID)
	if len(req.VaultID) < 8 {
		writeError(w, http.StatusBadRequest, "vault_id is required")
		return
	}
	if ct, err := base64.StdEncoding.DecodeString(req.VMKCheckB64); err != nil || len(ct) < evlt.GCMTagSize {
		writeError(w, http.StatusBadRequest, "invalid vmk_check_b64")
		return
	}
	if iv, err := base64.StdEncoding.DecodeString(req.VMKCheckIVB64); err != nil || len(iv) != evlt.GCMNonceSize {
		writeError(w, http.StatusBadRequest, "invalid vmk_check_iv_b64")
		return
	}
	if req.RecoverySlot.SlotType != evlt.SlotTypeRecoveryKey {
		writeError(w, http.StatusBadRequest, "initial vault setup requires a fallback recovery_key slot")
		return
	}
	if err := req.RecoverySlot.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid recovery key slot: %v", err))
		return
	}

	if err := s.store.InitializeVault(req.VaultID, req.VMKCheckB64, req.VMKCheckIVB64, []evlt.KeySlot{req.RecoverySlot}, req.RecoveryVerified); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "vault is already initialized")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.store.LogAudit(username, "vault.initialized", "vault", req.VaultID, "Primary Vault",
		fmt.Sprintf("Zero-knowledge VMK initialized with Recovery Kit FP=%s (PBKDF2 %d iters)", req.RecoverySlot.KeyFingerprint, req.RecoverySlot.KDFIterations), clientIP(r))
	s.Broadcast("vault_initialized")

	vs, _ := s.store.GetVaultState()
	slots, _ := s.store.ListKeySlots(true)
	writeJSON(w, http.StatusCreated, map[string]any{
		"vault":     vs,
		"key_slots": slots,
	})
}

func (s *Server) handleMarkRecoveryVerified(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		SlotID string `json:"slot_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if err := s.store.MarkRecoverySlotVerified(req.SlotID); err != nil {
		writeError(w, http.StatusNotFound, "recovery slot not found")
		return
	}
	s.store.LogAudit(username, "recovery.verified", "key_slot", req.SlotID, "Fallback Recovery Kit", "User verified printed fallback recovery key works offline", clientIP(r))
	s.Broadcast("keys_updated")
	writeJSON(w, http.StatusOK, map[string]string{"status": "verified"})
}

func (s *Server) handleRotateRecoveryKey(w http.ResponseWriter, r *http.Request, _, username string) {
	vs, err := s.store.GetVaultState()
	if err != nil || !vs.Initialized {
		writeError(w, http.StatusPreconditionFailed, "vault is not initialized")
		return
	}
	var req struct {
		RecoverySlot     evlt.KeySlot `json:"recovery_slot"`
		RecoveryVerified bool         `json:"recovery_verified"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if req.RecoverySlot.SlotType != evlt.SlotTypeRecoveryKey {
		writeError(w, http.StatusBadRequest, "slot_type must be recovery_key")
		return
	}
	if err := req.RecoverySlot.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid recovery key slot: %v", err))
		return
	}
	if err := s.store.RotateRecoverySlot(vs.VaultID, req.RecoverySlot, req.RecoveryVerified); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.LogAudit(username, "recovery.rotated", "key_slot", req.RecoverySlot.SlotID, req.RecoverySlot.Label,
		fmt.Sprintf("Rotated printable fallback recovery kit to FP=%s", req.RecoverySlot.KeyFingerprint), clientIP(r))
	s.Broadcast("keys_updated")

	slots, _ := s.store.ListKeySlots(true)
	writeJSON(w, http.StatusOK, map[string]any{
		"key_slots": slots,
	})
}

func (s *Server) handleRevokeKeySlot(w http.ResponseWriter, r *http.Request, _, username string) {
	slotID := strings.TrimSpace(r.PathValue("slotId"))
	if slotID == "" {
		writeError(w, http.StatusBadRequest, "missing slotId")
		return
	}
	revoked, err := s.store.RevokeKeySlot(slotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "key slot not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.LogAudit(username, "key_slot.revoked", "key_slot", revoked.SlotID, revoked.Label,
		fmt.Sprintf("Revoked %s slot (FP=%s)", revoked.SlotType, revoked.KeyFingerprint), clientIP(r))
	s.Broadcast("keys_updated")
	writeJSON(w, http.StatusOK, map[string]any{"key_slot": revoked})
}
