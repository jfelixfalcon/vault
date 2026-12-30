package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"vault/internal/crypto"
	"vault/internal/evlt"
	"vault/internal/model"
)

type deviceKeyChallenge struct {
	userID       string
	slotID       string
	challengeB64 string
	purpose      string // "enroll" | "assert" | "login"
	expiresAt    time.Time
}

type remoteUnlockRequest struct {
	requestID        string
	userID           string
	challengeB64     string
	desktopPubSPKI   string
	verificationCode string
	clientLabel      string
	ipAddress        string
	status           string // "pending" | "approved" | "denied"
	createdAt        time.Time
	expiresAt        time.Time

	// Populated only when Android phone approves (end-to-end encrypted for desktop ephemeral ECDH key!)
	approvedSlotID    string
	approvedSlotLabel string
	phonePubSPKI      string
	encryptedVMKB64   string
	ivB64             string
}

func parseP256SPKIPublicKey(spkiB64 string) (*ecdsa.PublicKey, []byte, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(spkiB64))
	if err != nil {
		return nil, nil, errors.New("public key must be valid base64 SPKI DER")
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid SPKI public key: %w", err)
	}
	ecPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, nil, errors.New("public key must be an ECDSA/ECDH P-256 key")
	}
	return ecPub, der, nil
}

func verifyP256Signature(pub *ecdsa.PublicKey, message string, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) == 0 {
		return errors.New("invalid base64 signature")
	}
	digest := sha256.Sum256([]byte(message))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("ECDSA P-256 hardware signature verification failed")
	}
	return nil
}

// computeSASCode produces an unambiguous 6-character code ("ABC-DEF") from desktopPub + challenge
// so the user can visually compare desktop & Android screens to prevent MITM relays.
func computeSASCode(desktopPubSPKI, challengeB64 string) string {
	const alpha = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	h := sha256.Sum256([]byte("evlt-v1-sas:" + desktopPubSPKI + ":" + challengeB64))
	var b [6]byte
	for i := 0; i < 6; i++ {
		b[i] = alpha[int(h[i])%len(alpha)]
	}
	return string(b[:3]) + "-" + string(b[3:])
}

// --- 1. Android Hardware Device Key Enrollment (2-step ECDSA P-256 Challenge-Response) ---

func (s *Server) handleDeviceKeyEnrollBegin(w http.ResponseWriter, r *http.Request, userID, _ string) {
	vs, err := s.store.GetVaultState()
	if err != nil || !vs.Initialized {
		writeError(w, http.StatusPreconditionFailed, "vault must be initialized before enrolling an Android device key")
		return
	}
	challengeID, err := crypto.RandomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	rawChallenge, err := crypto.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	s.devChallenges[challengeID] = deviceKeyChallenge{
		userID:       userID,
		challengeB64: rawChallenge,
		purpose:      "enroll",
		expiresAt:    time.Now().Add(3 * time.Minute),
	}
	s.devMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":  challengeID,
		"challenge_b64": rawChallenge,
	})
}

func (s *Server) handleDeviceKeyEnrollFinish(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		ChallengeID     string       `json:"challenge_id"`
		Label           string       `json:"label"`
		DeviceModel     string       `json:"device_model"`
		StrongBoxBacked bool         `json:"strongbox_backed"`
		PubKeySPKIB64   string       `json:"pub_key_spki_b64"`
		SignatureB64    string       `json:"signature_b64"`
		KeySlot         evlt.KeySlot `json:"key_slot"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid device enrollment payload")
		return
	}

	vs, err := s.store.GetVaultState()
	if err != nil || !vs.Initialized {
		writeError(w, http.StatusPreconditionFailed, "vault must be initialized first")
		return
	}

	s.devMu.Lock()
	ch, ok := s.devChallenges[req.ChallengeID]
	delete(s.devChallenges, req.ChallengeID)
	s.devMu.Unlock()
	if !ok || ch.userID != userID || ch.purpose != "enroll" || time.Now().After(ch.expiresAt) {
		writeError(w, http.StatusBadRequest, "device enrollment challenge expired or invalid")
		return
	}

	if req.KeySlot.SlotType != evlt.SlotTypeAndroidDeviceKey {
		writeError(w, http.StatusBadRequest, "slot_type must be android_device_key")
		return
	}
	if err := req.KeySlot.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid wrapped key slot: %v", err))
		return
	}

	pub, der, err := parseP256SPKIPublicKey(req.PubKeySPKIB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify proof-of-possession signature made inside Android Keystore hardware
	proofMsg := fmt.Sprintf("evlt-v1-device-enroll:%s:%s:%s", ch.challengeB64, req.KeySlot.SlotID, req.KeySlot.WrappedVMKB64)
	if err := verifyP256Signature(pub, proofMsg, req.SignatureB64); err != nil {
		s.store.LogAudit(username, "android_key.enroll_failed", "key_slot", req.KeySlot.SlotID, req.Label, err.Error(), clientIP(r))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = strings.TrimSpace(req.DeviceModel)
	}
	if label == "" {
		label = "Android Hardware Key"
	}

	fpSum := sha256.Sum256(der)
	fp := strings.ToUpper(hex.EncodeToString(fpSum[:8]))
	req.KeySlot.Label = label
	req.KeySlot.KeyFingerprint = fp
	req.KeySlot.CredentialIDB64 = req.KeySlot.SlotID

	rec := model.AndroidDeviceKeyRecord{
		SlotID:          req.KeySlot.SlotID,
		UserID:          userID,
		Label:           label,
		DeviceModel:     strings.TrimSpace(req.DeviceModel),
		StrongBoxBacked: req.StrongBoxBacked,
		PubKeySPKIB64:   strings.TrimSpace(req.PubKeySPKIB64),
	}
	if err := s.store.SaveAndroidDeviceKey(rec, vs.VaultID, req.KeySlot); err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("failed to save Android device key: %v", err))
		return
	}

	slotRec, _ := s.store.GetKeySlot(req.KeySlot.SlotID)
	hwTier := "TEE Keystore"
	if req.StrongBoxBacked {
		hwTier = "StrongBox HSM"
	}
	s.store.LogAudit(username, "android_key.enrolled", "key_slot", req.KeySlot.SlotID, label,
		fmt.Sprintf("%s (%s) · Biometric ECDSA P-256 · FP=%s", hwTier, rec.DeviceModel, fp), clientIP(r))
	s.Broadcast("keys_updated")

	writeJSON(w, http.StatusCreated, map[string]any{
		"key_slot": slotRec,
	})
}

// --- 2. Android Device Key Local Unlock Verification ---

func (s *Server) handleDeviceKeyAssertBegin(w http.ResponseWriter, r *http.Request, userID, _ string) {
	var req struct {
		SlotID string `json:"slot_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.SlotID) == "" {
		writeError(w, http.StatusBadRequest, "slot_id is required")
		return
	}
	if _, err := s.store.GetActiveAndroidDeviceKey(req.SlotID, userID); err != nil {
		writeError(w, http.StatusNotFound, "active Android device key not found (may have been revoked)")
		return
	}
	challengeID, err := crypto.RandomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	rawChallenge, err := crypto.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	s.devChallenges[challengeID] = deviceKeyChallenge{
		userID:       userID,
		slotID:       req.SlotID,
		challengeB64: rawChallenge,
		purpose:      "assert",
		expiresAt:    time.Now().Add(2 * time.Minute),
	}
	s.devMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":  challengeID,
		"challenge_b64": rawChallenge,
	})
}

func (s *Server) handleDeviceKeyAssertFinish(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		ChallengeID  string `json:"challenge_id"`
		SlotID       string `json:"slot_id"`
		SignatureB64 string `json:"signature_b64"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid assertion payload")
		return
	}

	s.devMu.Lock()
	ch, ok := s.devChallenges[req.ChallengeID]
	delete(s.devChallenges, req.ChallengeID)
	s.devMu.Unlock()
	if !ok || ch.userID != userID || ch.slotID != req.SlotID || ch.purpose != "assert" || time.Now().After(ch.expiresAt) {
		writeError(w, http.StatusBadRequest, "challenge expired or invalid")
		return
	}

	devKey, err := s.store.GetActiveAndroidDeviceKey(req.SlotID, userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Android device key revoked or not found")
		return
	}
	pub, _, err := parseP256SPKIPublicKey(devKey.PubKeySPKIB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "corrupted stored public key")
		return
	}
	msg := fmt.Sprintf("evlt-v1-device-assert:%s:%s", ch.challengeB64, req.SlotID)
	if err := verifyP256Signature(pub, msg, req.SignatureB64); err != nil {
		s.store.LogAudit(username, "android_key.unlock_failed", "key_slot", req.SlotID, devKey.Label, err.Error(), clientIP(r))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	slot, err := s.store.GetKeySlot(req.SlotID)
	if err != nil || slot.Revoked {
		writeError(w, http.StatusNotFound, "key slot not available")
		return
	}
	s.store.TouchAndroidDeviceKeyUsed(req.SlotID)
	s.store.LogAudit(username, "vault.android_key_verified", "key_slot", slot.SlotID, slot.Label,
		fmt.Sprintf("Verified biometric Android Keystore ECDSA P-256 signature (%s)", devKey.DeviceModel), clientIP(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"key_slot": slot,
	})
}

// --- 2b. Passwordless Android Hardware Biometric Sign-In (ECDSA P-256 Challenge-Response) ---

func (s *Server) handleDeviceKeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("devlogin:"+ip, 15, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many device sign-in attempts; try again shortly")
		return
	}
	var req struct {
		SlotID string `json:"slot_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.SlotID) == "" {
		writeError(w, http.StatusBadRequest, "slot_id is required")
		return
	}
	devKey, err := s.store.GetActiveAndroidDeviceKeyBySlotID(strings.TrimSpace(req.SlotID))
	if err != nil {
		writeError(w, http.StatusNotFound, "enrolled Android device key not found or revoked")
		return
	}
	challengeID, err := crypto.RandomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	rawChallenge, err := crypto.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	s.devChallenges[challengeID] = deviceKeyChallenge{
		userID:       devKey.UserID,
		slotID:       devKey.SlotID,
		challengeB64: rawChallenge,
		purpose:      "login",
		expiresAt:    time.Now().Add(2 * time.Minute),
	}
	s.devMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":  challengeID,
		"challenge_b64": rawChallenge,
	})
}

func (s *Server) handleDeviceKeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("devlogin:"+ip, 15, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many device sign-in attempts; try again shortly")
		return
	}
	var req struct {
		ChallengeID  string `json:"challenge_id"`
		SlotID       string `json:"slot_id"`
		SignatureB64 string `json:"signature_b64"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid device login payload")
		return
	}

	s.devMu.Lock()
	ch, ok := s.devChallenges[req.ChallengeID]
	delete(s.devChallenges, req.ChallengeID)
	s.devMu.Unlock()
	if !ok || ch.slotID != req.SlotID || ch.purpose != "login" || time.Now().After(ch.expiresAt) {
		writeError(w, http.StatusBadRequest, "device sign-in challenge expired or invalid")
		return
	}

	devKey, err := s.store.GetActiveAndroidDeviceKey(req.SlotID, ch.userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "enrolled Android device key revoked or not found")
		return
	}
	prof, err := s.store.GetUserProfile(devKey.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "user account not found")
		return
	}
	pub, _, err := parseP256SPKIPublicKey(devKey.PubKeySPKIB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "corrupted device public key")
		return
	}

	msg := fmt.Sprintf("evlt-v1-device-login:%s:%s", ch.challengeB64, req.SlotID)
	if err := verifyP256Signature(pub, msg, req.SignatureB64); err != nil {
		s.store.LogAudit(prof.Username, "auth.android_login_failed", "key_slot", req.SlotID, devKey.Label, err.Error(), ip)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	tok, exp, err := s.store.CreateSession(prof.ID, prof.Username, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, tok, exp)
	s.store.TouchAndroidDeviceKeyUsed(req.SlotID)

	hwTier := "TEE Keystore"
	if devKey.StrongBoxBacked {
		hwTier = "StrongBox HSM"
	}
	s.store.LogAudit(prof.Username, "auth.android_device_login", "key_slot", req.SlotID, devKey.Label,
		fmt.Sprintf("Passwordless biometric sign-in via %s (%s)", hwTier, devKey.DeviceModel), ip)

	slot, _ := s.store.GetKeySlot(req.SlotID)
	vs, _ := s.store.GetVaultState()
	writeJSON(w, http.StatusOK, map[string]any{
		"username": prof.Username,
		"user":     prof,
		"key_slot": slot,
		"vault":    vs,
	})
}

// --- 3. Zero-Knowledge Cross-Device Remote Desktop Unlock (Ephemeral ECDH P-256 Handoff) ---

func (s *Server) handleRemoteUnlockCreate(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		DesktopPubSPKIB64 string `json:"desktop_pub_spki_b64"`
		ClientLabel       string `json:"client_label"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remote unlock payload")
		return
	}
	if _, _, err := parseP256SPKIPublicKey(req.DesktopPubSPKIB64); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid desktop ephemeral ECDH public key: %v", err))
		return
	}

	reqID, err := crypto.RandomToken(18)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to allocate request id")
		return
	}
	challengeB64, err := crypto.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to allocate challenge")
		return
	}

	clientLabel := strings.TrimSpace(req.ClientLabel)
	if clientLabel == "" {
		clientLabel = "Desktop Browser"
	}
	now := time.Now().UTC()
	exp := now.Add(2 * time.Minute)
	sas := computeSASCode(strings.TrimSpace(req.DesktopPubSPKIB64), challengeB64)

	entry := &remoteUnlockRequest{
		requestID:        reqID,
		userID:           userID,
		challengeB64:     challengeB64,
		desktopPubSPKI:   strings.TrimSpace(req.DesktopPubSPKIB64),
		verificationCode: sas,
		clientLabel:      clientLabel,
		ipAddress:        clientIP(r),
		status:           "pending",
		createdAt:        now,
		expiresAt:        exp,
	}

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	s.remoteUnlocks[reqID] = entry
	s.devMu.Unlock()

	s.store.LogAudit(username, "vault.remote_unlock_requested", "vault", reqID, clientLabel,
		fmt.Sprintf("Awaiting Android biometric approval (SAS=%s)", sas), clientIP(r))
	s.Broadcast("device_unlock_requested")

	writeJSON(w, http.StatusCreated, map[string]any{
		"request_id":        reqID,
		"challenge_b64":     challengeB64,
		"verification_code": sas,
		"expires_at":        exp,
	})
}

func (s *Server) handleRemoteUnlockListPending(w http.ResponseWriter, r *http.Request, userID, _ string) {
	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	out := make([]map[string]any, 0)
	for _, req := range s.remoteUnlocks {
		if req.userID == userID && req.status == "pending" {
			out = append(out, map[string]any{
				"request_id":          req.requestID,
				"challenge_b64":       req.challengeB64,
				"desktop_pub_spki_b64": req.desktopPubSPKI,
				"verification_code":   req.verificationCode,
				"client_label":        req.clientLabel,
				"ip_address":          req.ipAddress,
				"created_at":          req.createdAt,
				"expires_at":          req.expiresAt,
			})
		}
	}
	s.devMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"requests": out,
	})
}

func (s *Server) handleRemoteUnlockGet(w http.ResponseWriter, r *http.Request, userID, _ string) {
	id := strings.TrimSpace(r.PathValue("id"))
	claim := r.URL.Query().Get("claim") == "1"

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	req, ok := s.remoteUnlocks[id]
	if !ok || req.userID != userID {
		s.devMu.Unlock()
		writeError(w, http.StatusNotFound, "unlock request not found or expired")
		return
	}

	resp := map[string]any{
		"request_id":          req.requestID,
		"status":              req.status,
		"challenge_b64":       req.challengeB64,
		"desktop_pub_spki_b64": req.desktopPubSPKI,
		"verification_code":   req.verificationCode,
		"client_label":        req.clientLabel,
		"ip_address":          req.ipAddress,
		"expires_at":          req.expiresAt,
	}
	if req.status == "approved" && claim {
		resp["slot_id"] = req.approvedSlotID
		resp["slot_label"] = req.approvedSlotLabel
		resp["phone_pub_spki_b64"] = req.phonePubSPKI
		resp["encrypted_vmk_b64"] = req.encryptedVMKB64
		resp["iv_b64"] = req.ivB64
		// Single-use: wipe immediately after desktop claims the E2EE payload!
		delete(s.remoteUnlocks, id)
	} else if req.status == "denied" && claim {
		delete(s.remoteUnlocks, id)
	}
	s.devMu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRemoteUnlockApprove(w http.ResponseWriter, r *http.Request, userID, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SlotID          string `json:"slot_id"`
		DeviceSignature string `json:"device_signature_b64"`
		PhonePubSPKI    string `json:"phone_pub_spki_b64"`
		EncryptedVMKB64 string `json:"encrypted_vmk_b64"`
		IVB64           string `json:"iv_b64"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid approval payload")
		return
	}
	if _, _, err := parseP256SPKIPublicKey(req.PhonePubSPKI); err != nil {
		writeError(w, http.StatusBadRequest, "invalid phone ephemeral ECDH public key")
		return
	}
	if ct, err := base64.StdEncoding.DecodeString(req.EncryptedVMKB64); err != nil || len(ct) != 32+evlt.GCMTagSize {
		writeError(w, http.StatusBadRequest, "encrypted_vmk_b64 must be 48 bytes (32B VMK + 16B GCM tag)")
		return
	}
	if iv, err := base64.StdEncoding.DecodeString(req.IVB64); err != nil || len(iv) != evlt.GCMNonceSize {
		writeError(w, http.StatusBadRequest, "iv_b64 must be 12 bytes")
		return
	}

	devKey, err := s.store.GetActiveAndroidDeviceKey(req.SlotID, userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "enrolled Android device key not found or revoked")
		return
	}
	pub, _, err := parseP256SPKIPublicKey(devKey.PubKeySPKIB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "corrupted device public key")
		return
	}

	s.devMu.Lock()
	s.pruneExpiredDeviceStateLocked()
	entry, ok := s.remoteUnlocks[id]
	if !ok || entry.userID != userID || entry.status != "pending" {
		s.devMu.Unlock()
		writeError(w, http.StatusNotFound, "pending unlock request not found or expired")
		return
	}

	// Verify hardware ECDSA P-256 signature binding the entire E2EE handoff (prevents any MITM tampering)
	signedPayload := fmt.Sprintf("evlt-v1-remote-approve:%s:%s:%s:%s:%s:%s",
		entry.requestID, entry.challengeB64, entry.desktopPubSPKI,
		strings.TrimSpace(req.PhonePubSPKI), strings.TrimSpace(req.EncryptedVMKB64), strings.TrimSpace(req.IVB64))
	if err := verifyP256Signature(pub, signedPayload, req.DeviceSignature); err != nil {
		s.devMu.Unlock()
		s.store.LogAudit(username, "vault.remote_unlock_failed", "key_slot", devKey.SlotID, devKey.Label, err.Error(), clientIP(r))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	entry.status = "approved"
	entry.approvedSlotID = devKey.SlotID
	entry.approvedSlotLabel = devKey.Label
	entry.phonePubSPKI = strings.TrimSpace(req.PhonePubSPKI)
	entry.encryptedVMKB64 = strings.TrimSpace(req.EncryptedVMKB64)
	entry.ivB64 = strings.TrimSpace(req.IVB64)
	clientLabel := entry.clientLabel
	sas := entry.verificationCode
	s.devMu.Unlock()

	s.store.TouchAndroidDeviceKeyUsed(devKey.SlotID)
	s.store.LogAudit(username, "vault.android_remote_unlock", "key_slot", devKey.SlotID, devKey.Label,
		fmt.Sprintf("Approved E2EE ECDH desktop unlock for %s (SAS=%s)", clientLabel, sas), clientIP(r))
	s.Broadcast("device_unlock_approved")

	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) handleRemoteUnlockDeny(w http.ResponseWriter, r *http.Request, userID, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.devMu.Lock()
	entry, ok := s.remoteUnlocks[id]
	if ok && entry.userID == userID {
		entry.status = "denied"
	}
	s.devMu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "unlock request not found")
		return
	}
	s.store.LogAudit(username, "vault.remote_unlock_denied", "vault", id, entry.clientLabel, "Denied by Android device", clientIP(r))
	s.Broadcast("device_unlock_denied")
	writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
}

func (s *Server) pruneExpiredDeviceStateLocked() {
	now := time.Now()
	for k, v := range s.devChallenges {
		if now.After(v.expiresAt) {
			delete(s.devChallenges, k)
		}
	}
	for k, v := range s.remoteUnlocks {
		if now.After(v.expiresAt) {
			delete(s.remoteUnlocks, k)
		}
	}
}
