package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"vault/internal/crypto"
	"vault/internal/evlt"
	"vault/internal/model"
)

type waUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Server) buildWebAuthn(r *http.Request) (*webauthn.WebAuthn, error) {
	rpID, rpOrigins := s.effectiveRP(r)
	return webauthn.New(&webauthn.Config{
		RPDisplayName: "Vault — Zero-Knowledge Drive Vault",
		RPID:          rpID,
		RPOrigins:     rpOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.CrossPlatform,
			ResidentKey:             protocol.ResidentKeyRequirementPreferred,
			UserVerification:        protocol.VerificationPreferred,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts: webauthn.TimeoutsConfig{
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    120 * time.Second,
				TimeoutUVD: 120 * time.Second,
			},
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    120 * time.Second,
				TimeoutUVD: 120 * time.Second,
			},
		},
	})
}

func (s *Server) loadWAUser(userID string) (*waUser, error) {
	prof, err := s.store.GetUserProfile(userID)
	if err != nil {
		return nil, err
	}
	// Vault is a single-vault system: any authenticated Vault administrator (local or OIDC)
	// can unlock with any active YubiKey enrolled on this vault.
	recs, err := s.store.ListAllActiveWebAuthnCredentials()
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(recs))
	for _, rec := range recs {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(rec.RawCredJSON), &c); err == nil {
			creds = append(creds, c)
		}
	}
	return &waUser{
		id:          []byte(prof.ID),
		name:        prof.Username,
		displayName: prof.DisplayName,
		creds:       creds,
	}, nil
}

func (s *Server) storeWAChallenge(ch webAuthnChallenge) (string, error) {
	id, err := crypto.RandomToken(24)
	if err != nil {
		return "", err
	}
	s.waMu.Lock()
	defer s.waMu.Unlock()
	now := time.Now()
	for k, v := range s.waChallenges {
		if now.After(v.expiresAt) {
			delete(s.waChallenges, k)
		}
	}
	s.waChallenges[id] = ch
	return id, nil
}

func (s *Server) consumeWAChallenge(id, expectedPurpose string) (*webAuthnChallenge, error) {
	s.waMu.Lock()
	defer s.waMu.Unlock()
	ch, ok := s.waChallenges[id]
	if !ok {
		return nil, fmt.Errorf("WebAuthn challenge expired or not found")
	}
	delete(s.waChallenges, id)
	if time.Now().After(ch.expiresAt) {
		return nil, fmt.Errorf("WebAuthn challenge expired")
	}
	if ch.purpose != expectedPurpose {
		return nil, fmt.Errorf("invalid WebAuthn challenge purpose")
	}
	return &ch, nil
}

// handleWebAuthnRegisterBegin starts a FIDO2 hardware key registration ceremony (requesting CTAP2 PRF extension).
func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		Attachment       string `json:"attachment"`        // "cross-platform" (default for YubiKey) or "any"
		UserVerification string `json:"user_verification"` // "preferred" or "required"
	}
	_ = decodeJSON(w, r, &req)

	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("WebAuthn configuration error: %v", err))
		return
	}
	user, err := s.loadWAUser(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user credentials")
		return
	}

	sel := protocol.AuthenticatorSelection{
		ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		UserVerification: protocol.VerificationPreferred,
	}
	if strings.ToLower(strings.TrimSpace(req.Attachment)) != "any" {
		sel.AuthenticatorAttachment = protocol.CrossPlatform
	}
	if strings.EqualFold(strings.TrimSpace(req.UserVerification), "required") {
		sel.UserVerification = protocol.VerificationRequired
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(user.creds))
	for _, c := range user.creds {
		exclusions = append(exclusions, c.Descriptor())
	}

	creation, session, err := wa.BeginRegistration(
		user,
		webauthn.WithAuthenticatorSelection(sel),
		webauthn.WithExclusions(exclusions),
		webauthn.WithExtensions(
			webauthn.WithExtensionPRFSupport(),
			webauthn.WithExtensionCredProps(),
		),
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("begin registration failed: %v", err))
		return
	}

	challengeID, err := s.storeWAChallenge(webAuthnChallenge{
		session:   session,
		userID:    userID,
		username:  username,
		purpose:   "register",
		expiresAt: time.Now().Add(3 * time.Minute),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"publicKey":    creation.Response,
	})
}

// handleWebAuthnRegisterFinish verifies the WebAuthn attestation and stores the verified YubiKey + wrapped VMK KeySlot.
func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		ChallengeID  string          `json:"challenge_id"`
		Label        string          `json:"label"`
		PRFSupported bool            `json:"prf_supported"`
		Credential   json.RawMessage `json:"credential"`
		KeySlot      evlt.KeySlot    `json:"key_slot"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid registration payload")
		return
	}

	req.Label = strings.TrimSpace(req.Label)
	if req.Label == "" {
		req.Label = "YubiKey Hardware Key"
	}
	if err := req.KeySlot.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid wrapped key slot: %v", err))
		return
	}
	if req.KeySlot.SlotType != evlt.SlotTypeYubiKeyPRF && req.KeySlot.SlotType != evlt.SlotTypeYubiKeyGatePassphrase {
		writeError(w, http.StatusBadRequest, "unsupported YubiKey slot type")
		return
	}

	vs, err := s.store.GetVaultState()
	if err != nil || !vs.Initialized {
		writeError(w, http.StatusPreconditionFailed, "vault must be initialized before enrolling a YubiKey")
		return
	}

	ch, err := s.consumeWAChallenge(req.ChallengeID, "register")
	if err != nil || ch.userID != userID {
		writeError(w, http.StatusBadRequest, "WebAuthn registration challenge expired or invalid")
		return
	}

	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, err := s.loadWAUser(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid WebAuthn credential response: %v", err))
		return
	}

	cred, err := wa.CreateCredential(user, *ch.session, parsed)
	if err != nil {
		s.store.LogAudit(username, "yubikey.enroll_failed", "yubikey", "", req.Label, err.Error(), clientIP(r))
		writeError(w, http.StatusBadRequest, fmt.Sprintf("WebAuthn attestation verification failed: %v", err))
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	rawCredJSON, err := json.Marshal(cred)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to serialize verified credential")
		return
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	aaguid := hex.EncodeToString(cred.Authenticator.AAGUID)

	if err := s.store.SaveWebAuthnCredential(model.WebAuthnCredentialRecord{
		CredentialIDB64: credIDB64,
		UserID:          userID,
		Label:           req.Label,
		RawCredJSON:     string(rawCredJSON),
		AAGUID:          aaguid,
		Transports:      transports,
		PRFSupported:    req.PRFSupported,
		SignCount:       cred.Authenticator.SignCount,
	}); err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("failed to save credential: %v", err))
		return
	}

	// Ensure KeySlot binds to the exact verified credential ID and label.
	req.KeySlot.CredentialIDB64 = credIDB64
	req.KeySlot.Label = req.Label
	if req.KeySlot.KeyFingerprint == "" {
		req.KeySlot.KeyFingerprint = strings.ToUpper(crypto.SHA256Hex(credIDB64)[:16])
	}
	if err := s.store.InsertKeySlot(vs.VaultID, req.KeySlot, false); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to save wrapped key slot: %v", err))
		return
	}

	slotRec, _ := s.store.GetKeySlot(req.KeySlot.SlotID)
	modeDesc := "Hardware-Gated Passphrase"
	if req.KeySlot.SlotType == evlt.SlotTypeYubiKeyPRF {
		modeDesc = "FIDO2 CTAP2 PRF (Hardware-Derived KEK)"
	}
	s.store.LogAudit(username, "yubikey.enrolled", "key_slot", req.KeySlot.SlotID, req.Label,
		fmt.Sprintf("%s · AAGUID=%s · FP=%s", modeDesc, aaguid, req.KeySlot.KeyFingerprint), clientIP(r))
	s.Broadcast("keys_updated")

	writeJSON(w, http.StatusCreated, map[string]any{
		"key_slot": slotRec,
	})
}

// handleWebAuthnAssertBegin starts a YubiKey hardware assertion to unlock the Vault Master Key.
func (s *Server) handleWebAuthnAssertBegin(w http.ResponseWriter, r *http.Request, userID, username string) {
	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, err := s.loadWAUser(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load credentials")
		return
	}
	if len(user.creds) == 0 {
		writeError(w, http.StatusBadRequest, "no enrolled YubiKeys found")
		return
	}

	assertion, session, err := wa.BeginLogin(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("begin assertion failed: %v", err))
		return
	}

	challengeID, err := s.storeWAChallenge(webAuthnChallenge{
		session:   session,
		userID:    userID,
		username:  username,
		purpose:   "unlock",
		expiresAt: time.Now().Add(3 * time.Minute),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}

	// Provide public per-credential PRF salts so the browser can evaluate PRF in a single tap via evalByCredential.
	slots, _ := s.store.ListKeySlots(false)
	prfSalts := make(map[string]string)
	for _, sl := range slots {
		if sl.SlotType == evlt.SlotTypeYubiKeyPRF && sl.CredentialIDB64 != "" && sl.PRFSaltB64 != "" {
			prfSalts[sl.CredentialIDB64] = sl.PRFSaltB64
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"publicKey":    assertion.Response,
		"prf_salts":    prfSalts,
	})
}

// handleWebAuthnAssertFinish verifies the YubiKey assertion (including signCount clone detection)
// and releases the corresponding client-encrypted KeySlot so the browser can unwrap VMK locally.
func (s *Server) handleWebAuthnAssertFinish(w http.ResponseWriter, r *http.Request, userID, username string) {
	var req struct {
		ChallengeID string          `json:"challenge_id"`
		Assertion   json.RawMessage `json:"assertion"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid assertion payload")
		return
	}

	ch, err := s.consumeWAChallenge(req.ChallengeID, "unlock")
	if err != nil || ch.userID != userID {
		writeError(w, http.StatusBadRequest, "WebAuthn challenge expired or invalid")
		return
	}

	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, err := s.loadWAUser(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Assertion)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid assertion response: %v", err))
		return
	}

	cred, err := wa.ValidateLogin(user, *ch.session, parsed)
	if err != nil {
		s.store.LogAudit(username, "yubikey.unlock_failed", "vault", "", "unlock", err.Error(), clientIP(r))
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("YubiKey verification failed: %v", err))
		return
	}
	if cred.Authenticator.CloneWarning {
		s.store.LogAudit(username, "yubikey.clone_warning", "yubikey", base64.RawURLEncoding.EncodeToString(cred.ID),
			"signCount anomaly", "Possible cloned authenticator detected; assertion rejected", clientIP(r))
		writeError(w, http.StatusForbidden, "security alert: authenticator signCount anomaly detected (possible clone)")
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	if rawCred, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdateWebAuthnCredentialSignCount(credIDB64, string(rawCred), cred.Authenticator.SignCount)
	}

	slot, err := s.store.GetActiveKeySlotByCredential(credIDB64)
	if err != nil {
		writeError(w, http.StatusNotFound, "no active vault key slot associated with this YubiKey")
		return
	}
	s.store.TouchKeySlotUsed(slot.SlotID)
	s.store.LogAudit(username, "vault.yubikey_verified", "key_slot", slot.SlotID, slot.Label,
		fmt.Sprintf("FIDO2 signature verified (signCount=%d)", cred.Authenticator.SignCount), clientIP(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"key_slot": slot,
	})
}

// handleWebAuthnLoginBegin initiates either passwordless YubiKey login or step-2 MFA login.
func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.allowRate("walogin:"+ip, 15, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many authentication attempts")
		return
	}

	var req struct {
		Username string `json:"username"`
		MFAToken string `json:"mfa_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	var userID, username string
	if req.MFAToken != "" {
		s.waMu.Lock()
		pend, ok := s.mfaChallenges[req.MFAToken]
		if ok && time.Now().Before(pend.expiresAt) {
			userID = pend.userID
			username = pend.username
		}
		s.waMu.Unlock()
		if userID == "" {
			writeError(w, http.StatusUnauthorized, "MFA session expired; please sign in again")
			return
		}
	} else {
		prof, err := s.store.GetUserByUsername(req.Username)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "no enrolled YubiKey found for this user")
			return
		}
		userID = prof.ID
		username = prof.Username
	}

	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, err := s.loadWAUser(userID)
	if err != nil || len(user.creds) == 0 {
		writeError(w, http.StatusUnauthorized, "no enrolled YubiKeys found for this account")
		return
	}

	assertion, session, err := wa.BeginLogin(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("begin WebAuthn login failed: %v", err))
		return
	}

	challengeID, err := s.storeWAChallenge(webAuthnChallenge{
		session:   session,
		userID:    userID,
		username:  username,
		purpose:   "login",
		expiresAt: time.Now().Add(3 * time.Minute),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"publicKey":    assertion.Response,
	})
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	var req struct {
		ChallengeID string          `json:"challenge_id"`
		MFAToken    string          `json:"mfa_token"`
		Assertion   json.RawMessage `json:"assertion"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	if req.MFAToken != "" {
		s.waMu.Lock()
		delete(s.mfaChallenges, req.MFAToken)
		s.waMu.Unlock()
	}

	ch, err := s.consumeWAChallenge(req.ChallengeID, "login")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "WebAuthn login challenge expired or invalid")
		return
	}

	wa, err := s.buildWebAuthn(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, err := s.loadWAUser(ch.userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "user not found")
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Assertion)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid WebAuthn assertion: %v", err))
		return
	}

	cred, err := wa.ValidateLogin(user, *ch.session, parsed)
	if err != nil {
		s.store.LogAudit(ch.username, "auth.yubikey_login_failed", "user", ch.userID, ch.username, err.Error(), ip)
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("YubiKey login failed: %v", err))
		return
	}
	if cred.Authenticator.CloneWarning {
		s.store.LogAudit(ch.username, "yubikey.clone_warning", "user", ch.userID, ch.username, "Clone warning during login", ip)
		writeError(w, http.StatusForbidden, "authenticator signCount anomaly detected")
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	if rawCred, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdateWebAuthnCredentialSignCount(credIDB64, string(rawCred), cred.Authenticator.SignCount)
	}

	tok, exp, err := s.store.CreateSession(ch.userID, ch.username, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, tok, exp)
	s.store.LogAudit(ch.username, "auth.yubikey_login", "user", ch.userID, ch.username,
		fmt.Sprintf("Signed in via FIDO2 YubiKey (signCount=%d)", cred.Authenticator.SignCount), ip)
	prof, _ := s.store.GetUserProfile(ch.userID)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": ch.username,
		"user":     prof,
	})
}
