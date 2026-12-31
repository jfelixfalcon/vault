package server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"

	"vault/internal/evlt"
	"vault/internal/store"
)

func newTestServer(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	storageDir := t.TempDir()
	srv, err := New(st, Config{
		Version:    "test",
		StorageDir: storageDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, storageDir
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestEndToEndZeroKnowledgeArchiveLifecycle(t *testing.T) {
	srv, _, storageDir := newTestServer(t)
	h := srv.Handler()

	// 1. Setup admin account
	rr := doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "SuperSecurePassword123!",
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup failed (%d): %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}

	// 2. Verify security headers & CSRF origin rejection
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	csrfReq.Host = "vault.local"
	csrfReq.Header.Set("Origin", "https://evil.attacker.com")
	csrfRR := httptest.NewRecorder()
	h.ServeHTTP(csrfRR, csrfReq)
	if csrfRR.Code != http.StatusForbidden {
		t.Fatalf("expected CSRF origin mismatch 403, got %d", csrfRR.Code)
	}
	if csrfRR.Header().Get("X-Frame-Options") != "DENY" || csrfRR.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing required security headers")
	}

	// 3. Initialize Zero-Knowledge Vault with Recovery Key slot (server never sees VMK or Recovery Key)
	vaultID := uuid.NewString()
	vmk := make([]byte, 32)
	_, _ = rand.Read(vmk)
	rawRK, formattedRK, _, err := evlt.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	rkSlot, err := evlt.CreateRecoveryKeySlot(vmk, rawRK, vaultID, uuid.NewString(), "Printed Fallback Key", evlt.MinPBKDF2Iterations)
	if err != nil {
		t.Fatal(err)
	}
	checkCT, checkIV, err := evlt.ComputeVMKCheck(vmk, vaultID)
	if err != nil {
		t.Fatal(err)
	}

	rr = doJSON(t, h, http.MethodPost, "/api/v1/vault/initialize", map[string]any{
		"vault_id":          vaultID,
		"vmk_check_b64":     checkCT,
		"vmk_check_iv_b64":  checkIV,
		"recovery_slot":     rkSlot,
		"recovery_verified": true,
	}, cookies)
	if rr.Code != http.StatusCreated {
		t.Fatalf("vault init failed (%d): %s", rr.Code, rr.Body.String())
	}

	// 4. Hard guardrail test: server MUST reject plaintext / non-EVLT upload!
	badRR := doJSON(t, h, http.MethodPost, "/api/v1/archives/init", map[string]any{
		"header_frame_b64": base64.StdEncoding.EncodeToString([]byte("THIS IS UNENCRYPTED PLAINTEXT FILE DATA")),
	}, cookies)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected plaintext upload rejection 400, got %d: %s", badRR.Code, badRR.Body.String())
	}

	// 5. Client-side encrypt a multi-file drive into EVLT v1 chunks and stream upload to server!
	archiveID := uuid.NewString()
	dek := make([]byte, 32)
	streamSalt := make([]byte, 32)
	_, _ = rand.Read(dek)
	_, _ = rand.Read(streamSalt)

	srcDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(srcDir, "secrets.txt"), []byte("top secret drive contents 12345"), 0o600)
	files, srcType, totalBytes, err := evlt.CollectDirectoryFiles(srcDir)
	if err != nil {
		t.Fatal(err)
	}

	hdr := &evlt.Header{
		Version:       evlt.FormatVersion,
		ArchiveID:     archiveID,
		VaultID:       vaultID,
		Cipher:        evlt.CipherSuite,
		ChunkSize:     evlt.MinChunkSize,
		StreamSaltB64: base64.StdEncoding.EncodeToString(streamSalt),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		KeySlots:      []evlt.KeySlot{rkSlot},
	}
	meta := evlt.ArchiveMetadata{
		Label:      "Backup NVMe Drive",
		SourceType: srcType,
		FileCount:  len(files),
		TotalBytes: totalBytes,
		CreatedAt:  hdr.CreatedAt,
	}
	if err := evlt.SealHeader(hdr, vmk, dek, meta); err != nil {
		t.Fatal(err)
	}
	headerFrame, _, err := evlt.EncodeHeaderFrame(hdr)
	if err != nil {
		t.Fatal(err)
	}

	// Encrypt stream locally into chunk frames
	var chunkFramesBuf bytes.Buffer
	enc, err := evlt.NewStreamEncryptor(&chunkFramesBuf, hdr, dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evlt.WriteEVPK(enc, meta.Label, srcType, files); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}

	// Full expected ciphertext SHA256
	fullHash := sha256.New()
	fullHash.Write(headerFrame)
	fullHash.Write(chunkFramesBuf.Bytes())
	expectedCipherSHA := hex.EncodeToString(fullHash.Sum(nil))

	// Upload init
	initRR := doJSON(t, h, http.MethodPost, "/api/v1/archives/init", map[string]any{
		"header_frame_b64": base64.StdEncoding.EncodeToString(headerFrame),
	}, cookies)
	if initRR.Code != http.StatusCreated {
		t.Fatalf("archive init failed (%d): %s", initRR.Code, initRR.Body.String())
	}

	// Parse each framed chunk and PUT to /chunks/{i}
	cr := bytes.NewReader(chunkFramesBuf.Bytes())
	chunkIdx := 0
	for cr.Len() > 0 {
		var lb [4]byte
		if _, err := io.ReadFull(cr, lb[:]); err != nil {
			t.Fatal(err)
		}
		ctLen := binary.BigEndian.Uint32(lb[:])
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(cr, ct); err != nil {
			t.Fatal(err)
		}
		chunkSum := sha256.Sum256(ct)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/archives/"+archiveID+"/chunks/0", bytes.NewReader(ct))
		req.Header.Set("X-Chunk-SHA256", hex.EncodeToString(chunkSum[:]))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		crr := httptest.NewRecorder()
		h.ServeHTTP(crr, req)
		if crr.Code != http.StatusOK {
			t.Fatalf("chunk upload failed (%d): %s", crr.Code, crr.Body.String())
		}
		chunkIdx++
	}

	// Complete upload
	compRR := doJSON(t, h, http.MethodPost, "/api/v1/archives/"+archiveID+"/complete", map[string]any{
		"chunk_count":       chunkIdx,
		"ciphertext_sha256": expectedCipherSHA,
	}, cookies)
	if compRR.Code != http.StatusOK {
		t.Fatalf("archive complete failed (%d): %s", compRR.Code, compRR.Body.String())
	}

	// Confirm NO plaintext bytes exist on disk in storageDir!
	diskBytes, err := os.ReadFile(filepath.Join(storageDir, archiveID+".evlt"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(diskBytes, []byte("top secret drive contents")) || bytes.Contains(diskBytes, []byte("Backup NVMe Drive")) || bytes.Contains(diskBytes, []byte("secrets.txt")) {
		t.Fatalf("SECURITY FAILURE: plaintext data or metadata leaked into stored .evlt file!")
	}

	// 6. Server-side bit-rot integrity verify
	verRR := doJSON(t, h, http.MethodPost, "/api/v1/archives/"+archiveID+"/verify", nil, cookies)
	if verRR.Code != http.StatusOK {
		t.Fatalf("verify failed (%d): %s", verRR.Code, verRR.Body.String())
	}
	var verResp struct {
		Valid bool `json:"valid"`
	}
	_ = json.Unmarshal(verRR.Body.Bytes(), &verResp)
	if !verResp.Valid {
		t.Fatalf("expected valid bit-rot verification")
	}

	// 7. Download .evlt container and decrypt completely offline using ONLY the printed Recovery Key!
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/archives/"+archiveID+"/download", nil)
	for _, c := range cookies {
		dlReq.AddCookie(c)
	}
	dlRR := httptest.NewRecorder()
	h.ServeHTTP(dlRR, dlReq)
	if dlRR.Code != http.StatusOK {
		t.Fatalf("download failed (%d): %s", dlRR.Code, dlRR.Body.String())
	}

	dlReader := bytes.NewReader(dlRR.Body.Bytes())
	dlHdr, _, _, err := evlt.ReadHeaderFrame(dlReader)
	if err != nil {
		t.Fatalf("downloaded .evlt invalid header: %v", err)
	}
	recVMK, _, err := evlt.UnwrapVMKWithRecoveryKey(dlHdr, formattedRK)
	if err != nil {
		t.Fatalf("offline recovery unwrap failed: %v", err)
	}
	recDEK, err := evlt.UnwrapDEK(dlHdr, recVMK)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := evlt.NewStreamDecryptor(dlReader, dlHdr, recDEK)
	if err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	_, _, unpacked, err := evlt.UnpackEVPK(dec, outDir)
	if err != nil {
		t.Fatalf("offline EVPK unpack failed: %v", err)
	}
	if len(unpacked) != 1 || unpacked[0].Path != "secrets.txt" {
		t.Fatalf("unexpected unpacked files: %+v", unpacked)
	}
	restored, _ := os.ReadFile(filepath.Join(outDir, "secrets.txt"))
	if string(restored) != "top secret drive contents 12345" {
		t.Fatalf("restored contents mismatch: %q", string(restored))
	}

	// 8. Cryptographic shred archive and confirm deleted from disk
	shredRR := doJSON(t, h, http.MethodDelete, "/api/v1/archives/"+archiveID, nil, cookies)
	if shredRR.Code != http.StatusOK {
		t.Fatalf("shred failed (%d): %s", shredRR.Code, shredRR.Body.String())
	}
	if _, err := os.Stat(filepath.Join(storageDir, archiveID+".evlt")); !os.IsNotExist(err) {
		t.Fatalf("expected shredded file to be removed from storage")
	}

	// 9. Verify tamper-evident audit hash chain covers the entire lifecycle
	auditRR := doJSON(t, h, http.MethodPost, "/api/v1/audit/verify", nil, cookies)
	if auditRR.Code != http.StatusOK {
		t.Fatalf("audit verify failed (%d): %s", auditRR.Code, auditRR.Body.String())
	}
	var chain struct {
		Valid       bool `json:"valid"`
		TotalEvents int  `json:"total_events"`
	}
	_ = json.Unmarshal(auditRR.Body.Bytes(), &chain)
	if !chain.Valid || chain.TotalEvents < 5 {
		t.Fatalf("unexpected audit chain status: %+v", chain)
	}
}

func TestAndroidDeviceKeyEnrollAssertAndRemoteECDHUnlock(t *testing.T) {
	srv, _, _ := newTestServer(t)
	h := srv.Handler()

	// 1. Setup admin & initialize vault
	rr := doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "SuperSecurePassword123!",
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup failed (%d): %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()

	vaultID := uuid.NewString()
	vmk := make([]byte, 32)
	_, _ = rand.Read(vmk)
	rawRK, _, _, err := evlt.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	rkSlot, err := evlt.CreateRecoveryKeySlot(vmk, rawRK, vaultID, uuid.NewString(), "Fallback Key", evlt.MinPBKDF2Iterations)
	if err != nil {
		t.Fatal(err)
	}
	checkCT, checkIV, err := evlt.ComputeVMKCheck(vmk, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	if rr := doJSON(t, h, http.MethodPost, "/api/v1/vault/initialize", map[string]any{
		"vault_id":          vaultID,
		"vmk_check_b64":     checkCT,
		"vmk_check_iv_b64":  checkIV,
		"recovery_slot":     rkSlot,
		"recovery_verified": true,
	}, cookies); rr.Code != http.StatusCreated {
		t.Fatalf("vault init failed (%d): %s", rr.Code, rr.Body.String())
	}

	// 2. Simulate Android Keystore hardware ECDSA P-256 signing key + sealed 32-byte DKS
	devSignPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devPubDER, err := x509.MarshalPKIXPublicKey(&devSignPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	devPubSPKI := base64.StdEncoding.EncodeToString(devPubDER)

	signWithDevice := func(msg string) string {
		digest := sha256.Sum256([]byte(msg))
		sig, err := ecdsa.SignASN1(rand.Reader, devSignPriv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}

	// Enroll begin
	ebRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/enroll/begin", nil, cookies)
	if ebRR.Code != http.StatusOK {
		t.Fatalf("enroll begin failed (%d): %s", ebRR.Code, ebRR.Body.String())
	}
	var enrollBegin struct {
		ChallengeID  string `json:"challenge_id"`
		ChallengeB64 string `json:"challenge_b64"`
	}
	_ = json.Unmarshal(ebRR.Body.Bytes(), &enrollBegin)

	// Derive KEK from random 32-byte DKS using HKDF-SHA256 & wrap VMK
	slotID := uuid.NewString()
	dks := make([]byte, 32)
	kdfSalt := make([]byte, 32)
	wrapIV := make([]byte, evlt.GCMNonceSize)
	_, _ = rand.Read(dks)
	_, _ = rand.Read(kdfSalt)
	_, _ = rand.Read(wrapIV)

	kek := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dks, kdfSalt, []byte("evlt-v1-android-device-kek")), kek); err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	slotAAD := []byte(fmt.Sprintf("evlt-v1-slot:%s:%s:%s", vaultID, slotID, evlt.SlotTypeAndroidDeviceKey))
	wrappedVMK := gcm.Seal(nil, wrapIV, vmk, slotAAD)
	wrappedVMKB64 := base64.StdEncoding.EncodeToString(wrappedVMK)

	androidSlot := evlt.KeySlot{
		SlotID:        slotID,
		SlotType:      evlt.SlotTypeAndroidDeviceKey,
		Label:         "Pixel 9 Pro",
		KDF:           evlt.KDFHKDFSHA256,
		KDFSaltB64:    base64.StdEncoding.EncodeToString(kdfSalt),
		WrappedVMKB64: wrappedVMKB64,
		WrapIVB64:     base64.StdEncoding.EncodeToString(wrapIV),
	}
	proofMsg := fmt.Sprintf("evlt-v1-device-enroll:%s:%s:%s", enrollBegin.ChallengeB64, slotID, wrappedVMKB64)

	// Enroll finish
	efRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/enroll/finish", map[string]any{
		"challenge_id":     enrollBegin.ChallengeID,
		"label":            "Pixel 9 Pro",
		"device_model":     "Google Pixel 9 Pro",
		"strongbox_backed": true,
		"pub_key_spki_b64": devPubSPKI,
		"signature_b64":    signWithDevice(proofMsg),
		"key_slot":         androidSlot,
	}, cookies)
	if efRR.Code != http.StatusCreated {
		t.Fatalf("enroll finish failed (%d): %s", efRR.Code, efRR.Body.String())
	}

	// Verify dashboard reports active_android_keys = 1
	dashRR := doJSON(t, h, http.MethodGet, "/api/v1/dashboard", nil, cookies)
	if dashRR.Code != http.StatusOK {
		t.Fatalf("dashboard failed: %d", dashRR.Code)
	}
	var dash struct {
		ActiveAndroidKeys int `json:"active_android_keys"`
	}
	_ = json.Unmarshal(dashRR.Body.Bytes(), &dash)
	if dash.ActiveAndroidKeys != 1 {
		t.Fatalf("expected active_android_keys=1, got %d", dash.ActiveAndroidKeys)
	}

	// 3. Test Android local unlock assertion (reject forged sig, accept valid sig)
	abRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/assert/begin", map[string]string{
		"slot_id": slotID,
	}, cookies)
	if abRR.Code != http.StatusOK {
		t.Fatalf("assert begin failed (%d): %s", abRR.Code, abRR.Body.String())
	}
	var assertBegin struct {
		ChallengeID  string `json:"challenge_id"`
		ChallengeB64 string `json:"challenge_b64"`
	}
	_ = json.Unmarshal(abRR.Body.Bytes(), &assertBegin)

	badAssertRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/assert/finish", map[string]string{
		"challenge_id":  assertBegin.ChallengeID,
		"slot_id":       slotID,
		"signature_b64": signWithDevice("wrong-message"),
	}, cookies)
	if badAssertRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected bad signature 401, got %d: %s", badAssertRR.Code, badAssertRR.Body.String())
	}

	// Fresh challenge for valid assertion
	abRR2 := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/assert/begin", map[string]string{
		"slot_id": slotID,
	}, cookies)
	_ = json.Unmarshal(abRR2.Body.Bytes(), &assertBegin)
	assertMsg := fmt.Sprintf("evlt-v1-device-assert:%s:%s", assertBegin.ChallengeB64, slotID)
	afRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/assert/finish", map[string]string{
		"challenge_id":  assertBegin.ChallengeID,
		"slot_id":       slotID,
		"signature_b64": signWithDevice(assertMsg),
	}, cookies)
	if afRR.Code != http.StatusOK {
		t.Fatalf("valid assert finish failed (%d): %s", afRR.Code, afRR.Body.String())
	}

	// 4. Test Zero-Knowledge E2EE Remote Desktop Unlock (ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + ECDSA sig)
	desktopPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	desktopPubDER, err := x509.MarshalPKIXPublicKey(desktopPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	desktopPubSPKI := base64.StdEncoding.EncodeToString(desktopPubDER)

	reqRR := doJSON(t, h, http.MethodPost, "/api/v1/device-unlock/request", map[string]string{
		"desktop_pub_spki_b64": desktopPubSPKI,
		"client_label":         "Chrome on Linux",
	}, cookies)
	if reqRR.Code != http.StatusCreated {
		t.Fatalf("remote unlock create failed (%d): %s", reqRR.Code, reqRR.Body.String())
	}
	var createResp struct {
		RequestID        string `json:"request_id"`
		ChallengeB64     string `json:"challenge_b64"`
		VerificationCode string `json:"verification_code"`
	}
	_ = json.Unmarshal(reqRR.Body.Bytes(), &createResp)
	if len(createResp.VerificationCode) != 7 {
		t.Fatalf("expected XXX-YYY SAS code, got %q", createResp.VerificationCode)
	}

	// Phone lists pending unlock requests
	pendRR := doJSON(t, h, http.MethodGet, "/api/v1/device-unlock/pending", nil, cookies)
	if pendRR.Code != http.StatusOK {
		t.Fatalf("pending list failed (%d): %s", pendRR.Code, pendRR.Body.String())
	}
	var pendResp struct {
		Requests []struct {
			RequestID        string `json:"request_id"`
			ChallengeB64     string `json:"challenge_b64"`
			DesktopPubSPKI   string `json:"desktop_pub_spki_b64"`
			VerificationCode string `json:"verification_code"`
		} `json:"requests"`
	}
	_ = json.Unmarshal(pendRR.Body.Bytes(), &pendResp)
	if len(pendResp.Requests) != 1 || pendResp.Requests[0].RequestID != createResp.RequestID {
		t.Fatalf("unexpected pending requests: %+v", pendResp.Requests)
	}

	// Phone generates ephemeral ECDH P-256 key, computes shared secret, wraps VMK with HKDF + AES-GCM, signs with hardware ECDSA
	phonePriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	phonePubDER, err := x509.MarshalPKIXPublicKey(phonePriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	phonePubSPKI := base64.StdEncoding.EncodeToString(phonePubDER)

	parsedDesktopPubAny, err := x509.ParsePKIXPublicKey(desktopPubDER)
	if err != nil {
		t.Fatal(err)
	}
	desktopECDHPub, err := parsedDesktopPubAny.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	phoneShared, err := phonePriv.ECDH(desktopECDHPub)
	if err != nil {
		t.Fatal(err)
	}
	transportKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, phoneShared, []byte(createResp.ChallengeB64), []byte("evlt-v1-phone-unlock-v1")), transportKey); err != nil {
		t.Fatal(err)
	}
	tBlk, _ := aes.NewCipher(transportKey)
	tGCM, _ := cipher.NewGCM(tBlk)
	tIV := make([]byte, evlt.GCMNonceSize)
	_, _ = rand.Read(tIV)
	tAAD := []byte(fmt.Sprintf("evlt-v1-phone-unlock:%s:%s", createResp.RequestID, slotID))
	encVMK := tGCM.Seal(nil, tIV, vmk, tAAD)
	encVMKB64 := base64.StdEncoding.EncodeToString(encVMK)
	tIVB64 := base64.StdEncoding.EncodeToString(tIV)

	approveSignedPayload := fmt.Sprintf("evlt-v1-remote-approve:%s:%s:%s:%s:%s:%s",
		createResp.RequestID, createResp.ChallengeB64, desktopPubSPKI, phonePubSPKI, encVMKB64, tIVB64)
	appRR := doJSON(t, h, http.MethodPost, "/api/v1/device-unlock/"+createResp.RequestID+"/approve", map[string]string{
		"slot_id":              slotID,
		"device_signature_b64": signWithDevice(approveSignedPayload),
		"phone_pub_spki_b64":   phonePubSPKI,
		"encrypted_vmk_b64":    encVMKB64,
		"iv_b64":               tIVB64,
	}, cookies)
	if appRR.Code != http.StatusOK {
		t.Fatalf("remote unlock approve failed (%d): %s", appRR.Code, appRR.Body.String())
	}

	// Desktop claims single-use encrypted VMK payload & decrypts with its ephemeral private key
	claimRR := doJSON(t, h, http.MethodGet, "/api/v1/device-unlock/"+createResp.RequestID+"?claim=1", nil, cookies)
	if claimRR.Code != http.StatusOK {
		t.Fatalf("claim failed (%d): %s", claimRR.Code, claimRR.Body.String())
	}
	var claimResp struct {
		Status          string `json:"status"`
		SlotID          string `json:"slot_id"`
		PhonePubSPKI    string `json:"phone_pub_spki_b64"`
		EncryptedVMKB64 string `json:"encrypted_vmk_b64"`
		IVB64           string `json:"iv_b64"`
	}
	_ = json.Unmarshal(claimRR.Body.Bytes(), &claimResp)
	if claimResp.Status != "approved" || claimResp.SlotID != slotID {
		t.Fatalf("unexpected claim response: %+v", claimResp)
	}

	// Second claim MUST fail 404 (single-use wiped from server RAM)
	replayRR := doJSON(t, h, http.MethodGet, "/api/v1/device-unlock/"+createResp.RequestID+"?claim=1", nil, cookies)
	if replayRR.Code != http.StatusNotFound {
		t.Fatalf("expected single-use replay to 404, got %d", replayRR.Code)
	}

	// Desktop ECDH decrypts VMK and confirms exact byte-for-byte match
	rawPhoneDER, _ := base64.StdEncoding.DecodeString(claimResp.PhonePubSPKI)
	parsedPhoneAny, _ := x509.ParsePKIXPublicKey(rawPhoneDER)
	phoneECDHPub, _ := parsedPhoneAny.(*ecdsa.PublicKey).ECDH()
	desktopShared, err := desktopPriv.ECDH(phoneECDHPub)
	if err != nil {
		t.Fatal(err)
	}
	dTransportKey := make([]byte, 32)
	_, _ = io.ReadFull(hkdf.New(sha256.New, desktopShared, []byte(createResp.ChallengeB64), []byte("evlt-v1-phone-unlock-v1")), dTransportKey)
	dBlk, _ := aes.NewCipher(dTransportKey)
	dGCM, _ := cipher.NewGCM(dBlk)
	ctBytes, _ := base64.StdEncoding.DecodeString(claimResp.EncryptedVMKB64)
	ivBytes, _ := base64.StdEncoding.DecodeString(claimResp.IVB64)
	recoveredVMK, err := dGCM.Open(nil, ivBytes, ctBytes, []byte(fmt.Sprintf("evlt-v1-phone-unlock:%s:%s", createResp.RequestID, claimResp.SlotID)))
	if err != nil {
		t.Fatalf("desktop ECDH VMK decrypt failed: %v", err)
	}
	if !bytes.Equal(recoveredVMK, vmk) {
		t.Fatalf("recovered VMK does not match original VMK")
	}

	// 5. Test Deny flow
	reqRR2 := doJSON(t, h, http.MethodPost, "/api/v1/device-unlock/request", map[string]string{
		"desktop_pub_spki_b64": desktopPubSPKI,
		"client_label":         "Suspicious Browser",
	}, cookies)
	var createResp2 struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(reqRR2.Body.Bytes(), &createResp2)
	if denyRR := doJSON(t, h, http.MethodPost, "/api/v1/device-unlock/"+createResp2.RequestID+"/deny", nil, cookies); denyRR.Code != http.StatusOK {
		t.Fatalf("deny failed (%d): %s", denyRR.Code, denyRR.Body.String())
	}
	claimDeny := doJSON(t, h, http.MethodGet, "/api/v1/device-unlock/"+createResp2.RequestID+"?claim=1", nil, cookies)
	if claimDeny.Code != http.StatusOK || !bytes.Contains(claimDeny.Body.Bytes(), []byte(`"denied"`)) {
		t.Fatalf("expected denied status, got %d: %s", claimDeny.Code, claimDeny.Body.String())
	}

	// 5b. Test Passwordless Android Hardware Biometric Sign-In (without session cookies!)
	lbRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/login/begin", map[string]string{
		"slot_id": slotID,
	}, nil)
	if lbRR.Code != http.StatusOK {
		t.Fatalf("device login begin failed (%d): %s", lbRR.Code, lbRR.Body.String())
	}
	var loginBegin struct {
		ChallengeID  string `json:"challenge_id"`
		ChallengeB64 string `json:"challenge_b64"`
	}
	_ = json.Unmarshal(lbRR.Body.Bytes(), &loginBegin)

	// Forged signature MUST be rejected 401
	badLoginRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/login/finish", map[string]string{
		"challenge_id":  loginBegin.ChallengeID,
		"slot_id":       slotID,
		"signature_b64": signWithDevice("forged-login"),
	}, nil)
	if badLoginRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected forged device login 401, got %d", badLoginRR.Code)
	}

	// Valid hardware signature mints session cookie + returns key_slot & vault for 1-tap unlock
	lbRR2 := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/login/begin", map[string]string{
		"slot_id": slotID,
	}, nil)
	_ = json.Unmarshal(lbRR2.Body.Bytes(), &loginBegin)
	loginMsg := fmt.Sprintf("evlt-v1-device-login:%s:%s", loginBegin.ChallengeB64, slotID)
	lfRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/login/finish", map[string]string{
		"challenge_id":  loginBegin.ChallengeID,
		"slot_id":       slotID,
		"signature_b64": signWithDevice(loginMsg),
	}, nil)
	if lfRR.Code != http.StatusOK {
		t.Fatalf("valid device login finish failed (%d): %s", lfRR.Code, lfRR.Body.String())
	}
	devCookies := lfRR.Result().Cookies()
	if len(devCookies) == 0 {
		t.Fatalf("expected session cookie from Android device login")
	}
	// Verify minted session cookie accesses authenticated dashboard
	devDashRR := doJSON(t, h, http.MethodGet, "/api/v1/dashboard", nil, devCookies)
	if devDashRR.Code != http.StatusOK {
		t.Fatalf("device login session failed auth check (%d)", devDashRR.Code)
	}

	// 6. Test Revocation disables Android device key immediately
	if revRR := doJSON(t, h, http.MethodDelete, "/api/v1/vault/key-slots/"+slotID, nil, cookies); revRR.Code != http.StatusOK {
		t.Fatalf("revoke failed (%d): %s", revRR.Code, revRR.Body.String())
	}
	if afterRevRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/assert/begin", map[string]string{"slot_id": slotID}, cookies); afterRevRR.Code != http.StatusNotFound {
		t.Fatalf("expected revoked key assert to fail 404, got %d", afterRevRR.Code)
	}
	if afterRevLoginRR := doJSON(t, h, http.MethodPost, "/api/v1/device-keys/login/begin", map[string]string{"slot_id": slotID}, nil); afterRevLoginRR.Code != http.StatusNotFound {
		t.Fatalf("expected revoked key login to fail 404, got %d", afterRevLoginRR.Code)
	}
}

func TestOIDCConfigEncryptionDisableLocalAndCrossIdentityUnlock(t *testing.T) {
	srv, st, _ := newTestServer(t)
	h := srv.Handler()

	// 1. Setup initial local admin
	rr := doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "SuperSecurePassword123!",
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rr.Code, rr.Body.String())
	}
	adminCookies := rr.Result().Cookies()

	// 2. Fail-closed validation: enabling OIDC without allowlist MUST fail 400
	badCfg := doJSON(t, h, http.MethodPut, "/api/v1/oidc/config", map[string]any{
		"enabled":       true,
		"provider_name": "Google",
		"issuer_url":    "https://accounts.google.com",
		"client_id":     "cid-123",
		"client_secret": "super-secret-xyz",
	}, adminCookies)
	if badCfg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty allowlist, got %d: %s", badCfg.Code, badCfg.Body.String())
	}

	// 3. Save valid OIDC config with disable_local_login = true
	saveRR := doJSON(t, h, http.MethodPut, "/api/v1/oidc/config", map[string]any{
		"enabled":             true,
		"provider_name":       "Google",
		"issuer_url":          "https://accounts.google.com",
		"client_id":           "cid-123.apps.googleusercontent.com",
		"client_secret":       "GOCSPX-top-secret-client-value",
		"allowed_emails":      []string{"owner@emicolabs.com"},
		"disable_local_login": true,
	}, adminCookies)
	if saveRR.Code != http.StatusOK {
		t.Fatalf("save OIDC failed (%d): %s", saveRR.Code, saveRR.Body.String())
	}
	if bytes.Contains(saveRR.Body.Bytes(), []byte("GOCSPX-top-secret-client-value")) {
		t.Fatalf("SECURITY FAILURE: plaintext OIDC client secret leaked in GET/PUT response!")
	}
	// Verify stored secret in SQLite is AES-GCM encrypted (not plaintext)
	rawEnc, err := st.GetSetting("oidc_client_secret_enc")
	if err != nil || !bytes.HasPrefix([]byte(rawEnc), []byte("enc:v1:")) || bytes.Contains([]byte(rawEnc), []byte("GOCSPX")) {
		t.Fatalf("expected enc:v1: encrypted client secret in SQLite, got %q (err=%v)", rawEnc, err)
	}

	// 4. Verify /api/v1/auth/status advertises OIDC & disable_local_login
	stRR := doJSON(t, h, http.MethodGet, "/api/v1/auth/status", nil, nil)
	var authSt struct {
		OIDCEnabled       bool   `json:"oidc_enabled"`
		OIDCProviderName  string `json:"oidc_provider_name"`
		DisableLocalLogin bool   `json:"disable_local_login"`
	}
	_ = json.Unmarshal(stRR.Body.Bytes(), &authSt)
	if !authSt.OIDCEnabled || authSt.OIDCProviderName != "Google" || !authSt.DisableLocalLogin {
		t.Fatalf("unexpected auth status: %+v", authSt)
	}

	// 5. Verify local password login is rejected 403 when disable_local_login is true
	localLogin := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "SuperSecurePassword123!",
	}, nil)
	if localLogin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when disable_local_login=true, got %d", localLogin.Code)
	}

	// 6. Verify OIDC user session can create a desktop remote unlock request that the local admin's Android app sees!
	oidcProf, err := st.UpsertOIDCUser("owner@emicolabs.com", "Felix", "https://lh3.googleusercontent.com/avatar.png", "Google", "emicolabs.com", "sub-999")
	if err != nil {
		t.Fatal(err)
	}
	oidcTok, exp, err := st.CreateSession(oidcProf.ID, oidcProf.Username, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	oidcCookies := []*http.Cookie{{Name: sessionCookieName, Value: oidcTok, Expires: exp}}

	desktopPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	desktopPubDER, _ := x509.MarshalPKIXPublicKey(desktopPriv.PublicKey())
	reqRR := doJSON(t, h, http.MethodPost, "/api/v1/device-unlock/request", map[string]string{
		"desktop_pub_spki_b64": base64.StdEncoding.EncodeToString(desktopPubDER),
		"client_label":         "Chrome (OIDC)",
	}, oidcCookies)
	if reqRR.Code != http.StatusCreated {
		t.Fatalf("OIDC desktop remote unlock request failed (%d): %s", reqRR.Code, reqRR.Body.String())
	}
	// Local admin session (Android phone) MUST immediately see the OIDC desktop unlock request!
	pendRR := doJSON(t, h, http.MethodGet, "/api/v1/device-unlock/pending", nil, adminCookies)
	if pendRR.Code != http.StatusOK || !bytes.Contains(pendRR.Body.Bytes(), []byte("Chrome (OIDC)")) {
		t.Fatalf("expected Android admin session to see OIDC desktop unlock request, got %d: %s", pendRR.Code, pendRR.Body.String())
	}
}
