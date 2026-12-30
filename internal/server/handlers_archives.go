package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vault/internal/evlt"
	"vault/internal/model"
	"vault/internal/store"
)

func (s *Server) archivePath(id string) string {
	return filepath.Join(s.cfg.StorageDir, id+".evlt")
}

func (s *Server) archivePartPath(id string) string {
	return filepath.Join(s.cfg.StorageDir, id+".evlt.part")
}

func validArchiveID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Server) handleListArchives(w http.ResponseWriter, r *http.Request, _, _ string) {
	archives, err := s.store.ListArchives()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list archives")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"archives": archives,
	})
}

func (s *Server) handleGetArchive(w http.ResponseWriter, r *http.Request, _, _ string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive ID")
		return
	}
	rec, headerJSON, err := s.store.GetArchive(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "archive not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var hdr evlt.Header
	_ = json.Unmarshal([]byte(headerJSON), &hdr)
	writeJSON(w, http.StatusOK, map[string]any{
		"archive": rec,
		"header":  hdr,
	})
}

// handleArchiveInit initializes a streaming ciphertext upload session.
// SECURITY GUARDRAIL: Rejects any payload that is not a cryptographically valid EVLT v1 header frame.
func (s *Server) handleArchiveInit(w http.ResponseWriter, r *http.Request, userID, username string) {
	vs, err := s.store.GetVaultState()
	if err != nil || !vs.Initialized {
		writeError(w, http.StatusPreconditionFailed, "initialize vault keys before uploading encrypted drives")
		return
	}

	var req struct {
		HeaderFrameB64         string `json:"header_frame_b64"`
		AutoShredAfterDownload bool   `json:"auto_shred_after_download"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid upload init payload")
		return
	}
	headerFrame, err := base64.StdEncoding.DecodeString(req.HeaderFrameB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "header_frame_b64 must be valid base64")
		return
	}

	// Hard zero-plaintext guardrail: parse and verify EVLT v1 magic, header JSON, wrapped DEK, encrypted metadata, key slots.
	hdr, rawHeaderJSON, err := evlt.ParseHeaderFrameBytes(headerFrame)
	if err != nil {
		s.store.LogAudit(username, "archive.rejected", "archive", "", "unencrypted_or_invalid", err.Error(), clientIP(r))
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unencrypted or invalid container rejected: %v", err))
		return
	}
	if !validArchiveID(hdr.ArchiveID) {
		writeError(w, http.StatusBadRequest, "invalid archive_id format")
		return
	}
	if hdr.VaultID != vs.VaultID {
		writeError(w, http.StatusBadRequest, "archive vault_id does not match active vault")
		return
	}

	partPath := s.archivePartPath(hdr.ArchiveID)
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		writeError(w, http.StatusConflict, "archive upload with this ID already exists")
		return
	}

	hasher := sha256.New()
	if _, err := f.Write(headerFrame); err != nil {
		_ = f.Close()
		_ = os.Remove(partPath)
		writeError(w, http.StatusInternalServerError, "failed to write encrypted header")
		return
	}
	_, _ = hasher.Write(headerFrame)

	headerHash := sha256.Sum256(rawHeaderJSON)
	streamID := hdr.ImmutableStreamID()
	slotIDs := make([]string, 0, len(hdr.KeySlots))
	for _, sl := range hdr.KeySlots {
		slotIDs = append(slotIDs, sl.SlotID)
	}

	rec := model.ArchiveRecord{
		ID:                     hdr.ArchiveID,
		VaultID:                hdr.VaultID,
		CipherSuite:            hdr.Cipher,
		ChunkSize:              hdr.ChunkSize,
		CiphertextSize:         int64(len(headerFrame)),
		HeaderSHA256:           hex.EncodeToString(headerHash[:]),
		ImmutableStreamIDB64:   base64.StdEncoding.EncodeToString(streamID[:]),
		StreamSaltB64:          hdr.StreamSaltB64,
		WrappedDEKB64:          hdr.WrappedDEKB64,
		WrappedDEKIVB64:        hdr.WrappedDEKIVB64,
		EncryptedMetadataB64:   hdr.EncryptedMetadataB64,
		MetadataIVB64:          hdr.MetadataIVB64,
		KeySlotIDs:             slotIDs,
		Status:                 model.ArchiveStatusUploading,
		AutoShredAfterDownload: req.AutoShredAfterDownload,
		CreatedAt:              time.Now().UTC(),
	}

	if err := s.store.CreateArchiveUpload(rec, string(rawHeaderJSON)); err != nil {
		_ = f.Close()
		_ = os.Remove(partPath)
		writeError(w, http.StatusConflict, fmt.Sprintf("failed to initialize archive record: %v", err))
		return
	}

	now := time.Now()
	sess := &uploadSession{
		archiveID:     hdr.ArchiveID,
		vaultID:       hdr.VaultID,
		userID:        userID,
		partPath:      partPath,
		file:          f,
		hasher:        hasher,
		chunkSize:     hdr.ChunkSize,
		nextChunkIdx:  0,
		bytesWritten:  int64(len(headerFrame)),
		headerBytes:   int64(len(headerFrame)),
		autoShred:     req.AutoShredAfterDownload,
		createdAt:     now,
		lastTouchedAt: now,
	}

	s.uploadsMu.Lock()
	s.uploads[hdr.ArchiveID] = sess
	s.uploadsMu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"archive_id":   hdr.ArchiveID,
		"chunk_size":   hdr.ChunkSize,
		"header_bytes": len(headerFrame),
	})
}

// handleArchiveUploadChunk receives a single client-encrypted AES-256-GCM chunk and appends it to .evlt.part.
func (s *Server) handleArchiveUploadChunk(w http.ResponseWriter, r *http.Request, userID, _ string) {
	id := strings.TrimSpace(r.PathValue("id"))
	idxStr := strings.TrimSpace(r.PathValue("index"))
	idx, err := strconv.Atoi(idxStr)
	if !validArchiveID(id) || err != nil || idx < 0 {
		writeError(w, http.StatusBadRequest, "invalid archive id or chunk index")
		return
	}

	s.uploadsMu.Lock()
	sess, ok := s.uploads[id]
	s.uploadsMu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "active upload session not found")
		return
	}
	if sess.userID != userID {
		writeError(w, http.StatusForbidden, "upload session belongs to another user")
		return
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	if idx != sess.nextChunkIdx {
		writeError(w, http.StatusConflict, fmt.Sprintf("expected chunk %d, got %d", sess.nextChunkIdx, idx))
		return
	}

	maxChunkCT := int64(sess.chunkSize + evlt.GCMTagSize)
	r.Body = http.MaxBytesReader(w, r.Body, maxChunkCT+1)
	ct, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "encrypted chunk exceeds declared chunk_size + GCM tag")
		return
	}
	if len(ct) < evlt.GCMTagSize || int64(len(ct)) > maxChunkCT {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid encrypted chunk length %d", len(ct)))
		return
	}

	// Optional end-to-end transport SHA-256 verification per chunk
	if expectedHash := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Chunk-SHA256"))); expectedHash != "" {
		sum := sha256.Sum256(ct)
		if hex.EncodeToString(sum[:]) != expectedHash {
			writeError(w, http.StatusBadRequest, "chunk transport SHA-256 mismatch")
			return
		}
	}

	var lenPrefix [4]byte
	binary.BigEndian.PutUint32(lenPrefix[:], uint32(len(ct)))
	if _, err := sess.file.Write(lenPrefix[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write chunk frame length")
		return
	}
	if _, err := sess.file.Write(ct); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write encrypted chunk")
		return
	}
	_, _ = sess.hasher.Write(lenPrefix[:])
	_, _ = sess.hasher.Write(ct)

	sess.nextChunkIdx++
	sess.bytesWritten += int64(4 + len(ct))
	sess.lastTouchedAt = time.Now()

	writeJSON(w, http.StatusOK, map[string]any{
		"chunk_index":   idx,
		"bytes_written": sess.bytesWritten,
	})
}

// handleArchiveComplete seals an encrypted .evlt upload, verifies full ciphertext SHA-256, and atomically publishes it.
func (s *Server) handleArchiveComplete(w http.ResponseWriter, r *http.Request, userID, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}

	var req struct {
		ChunkCount       int    `json:"chunk_count"`
		CiphertextSHA256 string `json:"ciphertext_sha256"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid completion payload")
		return
	}

	s.uploadsMu.Lock()
	sess, ok := s.uploads[id]
	if ok && sess.userID == userID {
		delete(s.uploads, id)
	}
	s.uploadsMu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "active upload session not found")
		return
	}
	if sess.userID != userID {
		writeError(w, http.StatusForbidden, "upload session belongs to another user")
		return
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.nextChunkIdx == 0 {
		_ = sess.file.Close()
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusBadRequest, "cannot seal archive with zero encrypted chunks")
		return
	}
	if req.ChunkCount > 0 && req.ChunkCount != sess.nextChunkIdx {
		_ = sess.file.Close()
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusBadRequest, fmt.Sprintf("chunk count mismatch: uploaded %d, expected %d", sess.nextChunkIdx, req.ChunkCount))
		return
	}

	actualSHA := hex.EncodeToString(sess.hasher.Sum(nil))
	if req.CiphertextSHA256 != "" && !strings.EqualFold(req.CiphertextSHA256, actualSHA) {
		_ = sess.file.Close()
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusBadRequest, "full ciphertext SHA-256 mismatch; upload aborted and shredded")
		return
	}

	if err := sess.file.Sync(); err != nil {
		_ = sess.file.Close()
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusInternalServerError, "failed to sync encrypted archive to disk")
		return
	}
	if err := sess.file.Close(); err != nil {
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusInternalServerError, "failed to close encrypted archive")
		return
	}

	finalPath := s.archivePath(id)
	if err := os.Rename(sess.partPath, finalPath); err != nil {
		_ = secureShredFile(sess.partPath)
		_ = s.store.DeleteArchiveRecord(id)
		writeError(w, http.StatusInternalServerError, "failed to finalize encrypted archive")
		return
	}
	_ = os.Chmod(finalPath, 0o600)

	if err := s.store.SealArchive(id, sess.nextChunkIdx, sess.bytesWritten, actualSHA); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to seal archive in database")
		return
	}

	rec, _, _ := s.store.GetArchive(id)
	s.store.LogAudit(username, "archive.sealed", "archive", id, id[:8]+".evlt",
		fmt.Sprintf("Sealed %d AES-256-GCM chunks (%d bytes ciphertext, SHA256=%s…)", sess.nextChunkIdx, sess.bytesWritten, actualSHA[:16]), clientIP(r))
	s.Broadcast("archives_updated")

	writeJSON(w, http.StatusOK, map[string]any{
		"archive": rec,
	})
}

func (s *Server) handleArchiveAbort(w http.ResponseWriter, r *http.Request, userID, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}
	s.uploadsMu.Lock()
	sess, ok := s.uploads[id]
	if ok && sess.userID == userID {
		delete(s.uploads, id)
	}
	s.uploadsMu.Unlock()
	if ok {
		sess.mu.Lock()
		_ = sess.file.Close()
		_ = secureShredFile(sess.partPath)
		sess.mu.Unlock()
	} else {
		_ = secureShredFile(s.archivePartPath(id))
	}
	_ = s.store.DeleteArchiveRecord(id)
	s.store.LogAudit(username, "archive.upload_aborted", "archive", id, id[:8]+".evlt", "Partial ciphertext upload aborted and shredded", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "aborted"})
}

// handleArchiveDownload streams the raw self-contained .evlt ciphertext container with Range support.
func (s *Server) handleArchiveDownload(w http.ResponseWriter, r *http.Request, _, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}
	rec, _, err := s.store.GetArchive(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "archive not found")
		return
	}
	if rec.Status != model.ArchiveStatusSealed {
		writeError(w, http.StatusConflict, "archive is not yet sealed")
		return
	}
	p := s.archivePath(id)
	f, err := os.Open(p)
	if err != nil {
		writeError(w, http.StatusNotFound, "encrypted archive file missing on storage")
		return
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		writeError(w, http.StatusInternalServerError, "failed to stat archive")
		return
	}

	isInspectFetch := r.URL.Query().Get("mode") == "inspect"
	filename := fmt.Sprintf("vault-%s.evlt", id[:8])
	if !isInspectFetch {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Archive-SHA256", rec.CiphertextSHA256)
	w.Header().Set("Cache-Control", "no-store")

	http.ServeContent(w, r, filename, fi.ModTime(), f)
	_ = f.Close()

	if !isInspectFetch && r.Header.Get("Range") == "" {
		_ = s.store.RecordArchiveDownload(id)
		s.store.LogAudit(username, "archive.downloaded", "archive", id, filename,
			fmt.Sprintf("Downloaded encrypted .evlt container (%d bytes)", rec.CiphertextSize), clientIP(r))

		if rec.AutoShredAfterDownload {
			_ = secureShredFile(p)
			_ = s.store.DeleteArchiveRecord(id)
			s.store.LogAudit(username, "archive.auto_shredded", "archive", id, filename,
				"Auto-shredded encrypted server copy after cold-storage download", clientIP(r))
		}
		s.Broadcast("archives_updated")
	}
}

// handleArchiveVerify performs a server-side bit-rot & container integrity check over the encrypted .evlt file on disk.
func (s *Server) handleArchiveVerify(w http.ResponseWriter, r *http.Request, _, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}
	rec, _, err := s.store.GetArchive(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "archive not found")
		return
	}
	p := s.archivePath(id)
	f, err := os.Open(p)
	if err != nil {
		writeError(w, http.StatusNotFound, "encrypted file missing on disk")
		return
	}
	defer f.Close()

	hasher := sha256.New()
	tee := io.TeeReader(f, hasher)

	hdr, _, headerBytes, err := evlt.ReadHeaderFrame(tee)
	if err != nil {
		s.store.LogAudit(username, "archive.verify_failed", "archive", id, id[:8]+".evlt", fmt.Sprintf("Header corruption: %v", err), clientIP(r))
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("header integrity failure: %v", err))
		return
	}

	// Walk all chunk frames to verify framing & compute complete file SHA-256
	chunks := 0
	var lenBuf [4]byte
	for {
		_, err := io.ReadFull(tee, lenBuf[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.store.LogAudit(username, "archive.verify_failed", "archive", id, id[:8]+".evlt", "Truncated chunk frame length", clientIP(r))
			writeError(w, http.StatusInternalServerError, "ciphertext framing corruption detected")
			return
		}
		ctLen := binary.BigEndian.Uint32(lenBuf[:])
		if int(ctLen) < evlt.GCMTagSize || int(ctLen) > hdr.ChunkSize+evlt.GCMTagSize {
			writeError(w, http.StatusInternalServerError, "invalid chunk frame length on disk")
			return
		}
		if _, err := io.CopyN(io.Discard, tee, int64(ctLen)); err != nil {
			writeError(w, http.StatusInternalServerError, "truncated encrypted chunk on disk")
			return
		}
		chunks++
	}

	computedSHA := hex.EncodeToString(hasher.Sum(nil))
	matches := strings.EqualFold(computedSHA, rec.CiphertextSHA256) && chunks == rec.ChunkCount
	if !matches {
		s.store.LogAudit(username, "archive.verify_failed", "archive", id, id[:8]+".evlt",
			fmt.Sprintf("Bit-rot or tampering detected! expected=%s got=%s", rec.CiphertextSHA256[:16], computedSHA[:16]), clientIP(r))
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":           false,
			"expected_sha256": rec.CiphertextSHA256,
			"computed_sha256": computedSHA,
			"chunks_verified": chunks,
			"header_bytes":    headerBytes,
		})
		return
	}

	_ = s.store.MarkArchiveVerified(id)
	s.store.LogAudit(username, "archive.verified", "archive", id, id[:8]+".evlt",
		fmt.Sprintf("Bit-rot check passed (%d chunks, SHA256=%s…)", chunks, computedSHA[:16]), clientIP(r))
	s.Broadcast("archives_updated")

	writeJSON(w, http.StatusOK, map[string]any{
		"valid":           true,
		"expected_sha256": rec.CiphertextSHA256,
		"computed_sha256": computedSHA,
		"chunks_verified": chunks,
		"header_bytes":    headerBytes,
	})
}

// handleArchiveReseal replaces the .evlt file's header key_slots with the vault's currently active key slots
// (e.g., after enrolling a new backup YubiKey or rotating the printed recovery key) WITHOUT re-encrypting chunks.
func (s *Server) handleArchiveReseal(w http.ResponseWriter, r *http.Request, _, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}
	rec, _, err := s.store.GetArchive(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "archive not found")
		return
	}

	activeSlots, err := s.store.ListKeySlots(false)
	if err != nil || len(activeSlots) == 0 {
		writeError(w, http.StatusBadRequest, "no active key slots available to seal archive")
		return
	}
	newSlots := make([]evlt.KeySlot, 0, len(activeSlots))
	slotIDs := make([]string, 0, len(activeSlots))
	for _, sl := range activeSlots {
		newSlots = append(newSlots, sl.KeySlot)
		slotIDs = append(slotIDs, sl.SlotID)
	}

	srcPath := s.archivePath(id)
	srcFile, err := os.Open(srcPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "archive file not found on disk")
		return
	}
	defer srcFile.Close()

	hdr, _, _, err := evlt.ReadHeaderFrame(srcFile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to parse archive header: %v", err))
		return
	}
	hdr.KeySlots = newSlots
	newFrame, newRawJSON, err := evlt.EncodeHeaderFrame(hdr)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	tmpPath := srcPath + ".reseal.tmp"
	dstFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create temp reseal file")
		return
	}
	hasher := sha256.New()
	mw := io.MultiWriter(dstFile, hasher)

	if _, err := mw.Write(newFrame); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, "failed to write updated header")
		return
	}
	copiedChunksBytes, err := io.Copy(mw, srcFile)
	if err != nil {
		_ = dstFile.Close()
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, "failed to copy ciphertext chunks during reseal")
		return
	}
	if err := dstFile.Sync(); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, "fsync failed during reseal")
		return
	}
	_ = dstFile.Close()
	_ = srcFile.Close()

	if err := os.Rename(tmpPath, srcPath); err != nil {
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, "failed to commit resealed archive")
		return
	}

	newTotalSize := int64(len(newFrame)) + copiedChunksBytes
	newCipherSHA := hex.EncodeToString(hasher.Sum(nil))
	hdrSum := sha256.Sum256(newRawJSON)
	newHeaderSHA := hex.EncodeToString(hdrSum[:])

	if err := s.store.UpdateArchiveHeader(rec.ID, string(newRawJSON), newHeaderSHA, slotIDs, newTotalSize, newCipherSHA); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update archive metadata")
		return
	}

	updated, _, _ := s.store.GetArchive(rec.ID)
	s.store.LogAudit(username, "archive.resealed", "archive", rec.ID, rec.ID[:8]+".evlt",
		fmt.Sprintf("Re-sealed header with %d active key slots without re-encrypting chunks", len(newSlots)), clientIP(r))
	s.Broadcast("archives_updated")

	writeJSON(w, http.StatusOK, map[string]any{
		"archive": updated,
	})
}

// handleArchiveShred cryptographically overwrites and deletes an encrypted archive from the server.
func (s *Server) handleArchiveShred(w http.ResponseWriter, r *http.Request, _, username string) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !validArchiveID(id) {
		writeError(w, http.StatusBadRequest, "invalid archive id")
		return
	}
	rec, _, err := s.store.GetArchive(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "archive not found")
		return
	}
	if err := secureShredFile(s.archivePath(id)); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to shred archive: %v", err))
		return
	}
	_ = secureShredFile(s.archivePartPath(id))
	if err := s.store.DeleteArchiveRecord(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.LogAudit(username, "archive.shredded", "archive", id, id[:8]+".evlt",
		fmt.Sprintf("Overwrote with CSPRNG and shredded %d bytes ciphertext", rec.CiphertextSize), clientIP(r))
	s.Broadcast("archives_updated")
	writeJSON(w, http.StatusOK, map[string]string{"status": "shredded"})
}
