package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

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
