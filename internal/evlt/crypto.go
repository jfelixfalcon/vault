package evlt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// ZeroBytes overwrites sensitive key material in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// DeriveHKDF derives length bytes using HKDF-SHA256.
func DeriveHKDF(ikm, salt []byte, info string, length int) ([]byte, error) {
	r := hkdf.New(sha256.New, ikm, salt, []byte(info))
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeriveRecoveryKEK stretches the 256-bit recovery key with PBKDF2-HMAC-SHA256.
func DeriveRecoveryKEK(rawRecoveryKey, kdfSalt []byte, iterations int) []byte {
	return pbkdf2.Key(rawRecoveryKey, kdfSalt, iterations, 32, sha256.New)
}

// DeriveYubiKeyPRFKEK derives a 256-bit KEK from a 32-byte WebAuthn CTAP2 PRF output.
func DeriveYubiKeyPRFKEK(prfOutput, kdfSalt []byte) ([]byte, error) {
	return DeriveHKDF(prfOutput, kdfSalt, "evlt-v1-yubikey-prf-kek", 32)
}

// DerivePassphraseKEK stretches a passphrase with PBKDF2-HMAC-SHA256.
func DerivePassphraseKEK(passphrase string, kdfSalt []byte, iterations int) []byte {
	return pbkdf2.Key([]byte(passphrase), kdfSalt, iterations, 32, sha256.New)
}

func slotAAD(vaultID, slotID, slotType string) []byte {
	return []byte("evlt-v1-slot:" + vaultID + ":" + slotID + ":" + slotType)
}

// WrapVMKWithKEK encrypts a 32-byte VMK into a KeySlot's WrappedVMKB64 / WrapIVB64 using AES-256-GCM.
func WrapVMKWithKEK(vmk, kek []byte, vaultID, slotID, slotType string) (wrappedB64, ivB64 string, err error) {
	if len(vmk) != 32 || len(kek) != 32 {
		return "", "", errors.New("vmk and kek must be 32 bytes")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	iv := make([]byte, GCMNonceSize)
	if _, err := rand.Read(iv); err != nil {
		return "", "", err
	}
	ct := gcm.Seal(nil, iv, vmk, slotAAD(vaultID, slotID, slotType))
	return base64.StdEncoding.EncodeToString(ct), base64.StdEncoding.EncodeToString(iv), nil
}

// UnwrapVMKWithKEK decrypts a KeySlot's wrapped VMK using kek and authenticates the slot AAD.
func UnwrapVMKWithKEK(slot KeySlot, kek []byte, vaultID string) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errors.New("kek must be 32 bytes")
	}
	ct, err := base64.StdEncoding.DecodeString(slot.WrappedVMKB64)
	if err != nil {
		return nil, ErrAuthFailed
	}
	iv, err := base64.StdEncoding.DecodeString(slot.WrapIVB64)
	if err != nil || len(iv) != GCMNonceSize {
		return nil, ErrAuthFailed
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	vmk, err := gcm.Open(nil, iv, ct, slotAAD(vaultID, slot.SlotID, slot.SlotType))
	if err != nil || len(vmk) != 32 {
		return nil, ErrAuthFailed
	}
	return vmk, nil
}

// CreateRecoveryKeySlot wraps vmk under a formatted or raw 256-bit recovery key.
func CreateRecoveryKeySlot(vmk, rawRecoveryKey []byte, vaultID, slotID, label string, iterations int) (KeySlot, error) {
	if iterations < MinPBKDF2Iterations {
		iterations = DefaultPBKDF2Iterations
	}
	kdfSalt := make([]byte, 32)
	if _, err := rand.Read(kdfSalt); err != nil {
		return KeySlot{}, err
	}
	kek := DeriveRecoveryKEK(rawRecoveryKey, kdfSalt, iterations)
	defer ZeroBytes(kek)

	wrappedB64, ivB64, err := WrapVMKWithKEK(vmk, kek, vaultID, slotID, SlotTypeRecoveryKey)
	if err != nil {
		return KeySlot{}, err
	}
	return KeySlot{
		SlotID:         slotID,
		SlotType:       SlotTypeRecoveryKey,
		Label:          label,
		KeyFingerprint: RecoveryKeyFingerprint(rawRecoveryKey),
		KDF:            KDFPBKDF2SHA256,
		KDFIterations:  iterations,
		KDFSaltB64:     base64.StdEncoding.EncodeToString(kdfSalt),
		WrappedVMKB64:  wrappedB64,
		WrapIVB64:      ivB64,
	}, nil
}

// UnwrapVMKWithRecoveryKey searches header.KeySlots for a recovery_key slot and unwraps the VMK.
func UnwrapVMKWithRecoveryKey(header *Header, recoveryKeyInput string) ([]byte, *KeySlot, error) {
	rawKey, err := ParseRecoveryKey(recoveryKeyInput)
	if err != nil {
		return nil, nil, err
	}
	defer ZeroBytes(rawKey)

	var lastErr error
	foundRecoverySlot := false
	for i := range header.KeySlots {
		slot := header.KeySlots[i]
		if slot.SlotType != SlotTypeRecoveryKey {
			continue
		}
		foundRecoverySlot = true
		kdfSalt, err := base64.StdEncoding.DecodeString(slot.KDFSaltB64)
		if err != nil {
			lastErr = ErrAuthFailed
			continue
		}
		kek := DeriveRecoveryKEK(rawKey, kdfSalt, slot.KDFIterations)
		vmk, uerr := UnwrapVMKWithKEK(slot, kek, header.VaultID)
		ZeroBytes(kek)
		if uerr == nil {
			s := slot
			return vmk, &s, nil
		}
		lastErr = uerr
	}
	if !foundRecoverySlot {
		return nil, nil, errors.New("archive header does not contain a fallback recovery key slot")
	}
	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, ErrAuthFailed
}

// ComputeVMKCheck creates an authenticated sentinel verifying VMK correctness without leaking VMK.
func ComputeVMKCheck(vmk []byte, vaultID string) (ctB64, ivB64 string, err error) {
	checkKey, err := DeriveHKDF(vmk, []byte(vaultID), "evlt-v1-vmk-check", 32)
	if err != nil {
		return "", "", err
	}
	defer ZeroBytes(checkKey)

	block, err := aes.NewCipher(checkKey)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	iv := make([]byte, GCMNonceSize)
	if _, err := rand.Read(iv); err != nil {
		return "", "", err
	}
	ct := gcm.Seal(nil, iv, []byte(VMKCheckPlaintext), []byte(vaultID))
	return base64.StdEncoding.EncodeToString(ct), base64.StdEncoding.EncodeToString(iv), nil
}

// VerifyVMKCheck verifies a VMK against its authenticated sentinel.
func VerifyVMKCheck(vmk []byte, vaultID, ctB64, ivB64 string) error {
	checkKey, err := DeriveHKDF(vmk, []byte(vaultID), "evlt-v1-vmk-check", 32)
	if err != nil {
		return err
	}
	defer ZeroBytes(checkKey)

	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return ErrAuthFailed
	}
	iv, err := base64.StdEncoding.DecodeString(ivB64)
	if err != nil || len(iv) != GCMNonceSize {
		return ErrAuthFailed
	}
	block, err := aes.NewCipher(checkKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	pt, err := gcm.Open(nil, iv, ct, []byte(vaultID))
	if err != nil || string(pt) != VMKCheckPlaintext {
		return ErrAuthFailed
	}
	return nil
}

func dekAAD(streamID [32]byte) []byte {
	out := make([]byte, 0, len("evlt-v1-dek:")+32)
	out = append(out, "evlt-v1-dek:"...)
	out = append(out, streamID[:]...)
	return out
}

func metaAAD(streamID [32]byte) []byte {
	out := make([]byte, 0, len("evlt-v1-meta:")+32)
	out = append(out, "evlt-v1-meta:"...)
	out = append(out, streamID[:]...)
	return out
}

func chunkNonce(prefix []byte, index uint32, isFinal bool) []byte {
	nonce := make([]byte, GCMNonceSize)
	copy(nonce[:7], prefix[:7])
	binary.BigEndian.PutUint32(nonce[7:11], index)
	if isFinal {
		nonce[11] = 1
	} else {
		nonce[11] = 0
	}
	return nonce
}

func chunkAAD(streamID [32]byte, index uint32, isFinal bool) []byte {
	aad := make([]byte, 32+4+1)
	copy(aad[:32], streamID[:])
	binary.BigEndian.PutUint32(aad[32:36], index)
	if isFinal {
		aad[36] = 1
	} else {
		aad[36] = 0
	}
	return aad
}

// SealHeader wraps a fresh DEK under VMK and encrypts ArchiveMetadata under the DEK's meta subkey.
func SealHeader(h *Header, vmk, dek []byte, meta ArchiveMetadata) error {
	if len(vmk) != 32 || len(dek) != 32 {
		return errors.New("vmk and dek must be 32 bytes")
	}
	streamSalt, err := base64.StdEncoding.DecodeString(h.StreamSaltB64)
	if err != nil || len(streamSalt) != 32 {
		return errors.New("invalid stream_salt_b64")
	}
	streamID := h.ImmutableStreamID()

	// Wrap DEK with VMK
	vmkBlock, err := aes.NewCipher(vmk)
	if err != nil {
		return err
	}
	vmkGCM, err := cipher.NewGCM(vmkBlock)
	if err != nil {
		return err
	}
	dekIV := make([]byte, GCMNonceSize)
	if _, err := rand.Read(dekIV); err != nil {
		return err
	}
	wrappedDEK := vmkGCM.Seal(nil, dekIV, dek, dekAAD(streamID))
	h.WrappedDEKB64 = base64.StdEncoding.EncodeToString(wrappedDEK)
	h.WrappedDEKIVB64 = base64.StdEncoding.EncodeToString(dekIV)

	// Encrypt metadata with HKDF-derived meta_key
	metaKey, err := DeriveHKDF(dek, streamSalt, "evlt-v1-meta-key", 32)
	if err != nil {
		return err
	}
	defer ZeroBytes(metaKey)

	metaBlock, err := aes.NewCipher(metaKey)
	if err != nil {
		return err
	}
	metaGCM, err := cipher.NewGCM(metaBlock)
	if err != nil {
		return err
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	metaIV := make([]byte, GCMNonceSize)
	if _, err := rand.Read(metaIV); err != nil {
		return err
	}
	encMeta := metaGCM.Seal(nil, metaIV, metaJSON, metaAAD(streamID))
	h.EncryptedMetadataB64 = base64.StdEncoding.EncodeToString(encMeta)
	h.MetadataIVB64 = base64.StdEncoding.EncodeToString(metaIV)
	return nil
}

// UnwrapDEK unwraps the archive DEK using the Vault Master Key (VMK).
func UnwrapDEK(h *Header, vmk []byte) ([]byte, error) {
	if len(vmk) != 32 {
		return nil, errors.New("vmk must be 32 bytes")
	}
	ct, err := base64.StdEncoding.DecodeString(h.WrappedDEKB64)
	if err != nil {
		return nil, ErrAuthFailed
	}
	iv, err := base64.StdEncoding.DecodeString(h.WrappedDEKIVB64)
	if err != nil || len(iv) != GCMNonceSize {
		return nil, ErrAuthFailed
	}
	block, err := aes.NewCipher(vmk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	dek, err := gcm.Open(nil, iv, ct, dekAAD(h.ImmutableStreamID()))
	if err != nil || len(dek) != 32 {
		return nil, ErrAuthFailed
	}
	return dek, nil
}

// DecryptMetadata decrypts and parses the Header's EncryptedMetadataB64 using DEK.
func DecryptMetadata(h *Header, dek []byte) (*ArchiveMetadata, error) {
	streamSalt, err := base64.StdEncoding.DecodeString(h.StreamSaltB64)
	if err != nil || len(streamSalt) != 32 {
		return nil, ErrInvalidHeader
	}
	metaKey, err := DeriveHKDF(dek, streamSalt, "evlt-v1-meta-key", 32)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(metaKey)

	ct, err := base64.StdEncoding.DecodeString(h.EncryptedMetadataB64)
	if err != nil {
		return nil, ErrAuthFailed
	}
	iv, err := base64.StdEncoding.DecodeString(h.MetadataIVB64)
	if err != nil || len(iv) != GCMNonceSize {
		return nil, ErrAuthFailed
	}
	block, err := aes.NewCipher(metaKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, iv, ct, metaAAD(h.ImmutableStreamID()))
	if err != nil {
		return nil, ErrAuthFailed
	}
	var meta ArchiveMetadata
	if err := json.Unmarshal(pt, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// StreamEncryptor writes framed STREAM AES-256-GCM encrypted chunks to dst.
// It buffers one chunk plus a 1-byte lookahead so the final chunk always carries isFinal=1.
type StreamEncryptor struct {
	dst         io.Writer
	gcm         cipher.AEAD
	noncePrefix []byte
	streamID    [32]byte
	chunkSize   int
	chunkIndex  uint32
	buf         []byte
	closed      bool
	chunkKey    []byte
}

// NewStreamEncryptor constructs a streaming chunk encryptor initialized for header h and DEK.
// Note: Caller must write the encoded HeaderFrame to dst before writing chunks.
func NewStreamEncryptor(dst io.Writer, h *Header, dek []byte) (*StreamEncryptor, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	streamSalt, err := base64.StdEncoding.DecodeString(h.StreamSaltB64)
	if err != nil || len(streamSalt) != 32 {
		return nil, ErrInvalidHeader
	}
	chunkKey, err := DeriveHKDF(dek, streamSalt, "evlt-v1-chunk-key", 32)
	if err != nil {
		return nil, err
	}
	noncePrefix, err := DeriveHKDF(dek, streamSalt, "evlt-v1-nonce-prefix", 7)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	block, err := aes.NewCipher(chunkKey)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	return &StreamEncryptor{
		dst:         dst,
		gcm:         gcm,
		noncePrefix: noncePrefix,
		streamID:    h.ImmutableStreamID(),
		chunkSize:   h.ChunkSize,
		buf:         make([]byte, 0, h.ChunkSize+1),
		chunkKey:    chunkKey,
	}, nil
}

func (e *StreamEncryptor) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("stream encryptor closed")
	}
	written := len(p)
	for len(p) > 0 {
		// Keep at least 1 byte lookahead so we never mark a non-final chunk as final or vice versa.
		space := (e.chunkSize + 1) - len(e.buf)
		take := len(p)
		if take > space {
			take = space
		}
		e.buf = append(e.buf, p[:take]...)
		p = p[take:]

		if len(e.buf) > e.chunkSize {
			if err := e.flushChunk(e.buf[:e.chunkSize], false); err != nil {
				return 0, err
			}
			// Retain the lookahead byte(s)
			rem := copy(e.buf, e.buf[e.chunkSize:])
			e.buf = e.buf[:rem]
		}
	}
	return written, nil
}

// Close flushes the final authenticated chunk (with isFinal=1) and zeroizes subkeys.
func (e *StreamEncryptor) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	defer func() {
		ZeroBytes(e.chunkKey)
		ZeroBytes(e.noncePrefix)
	}()
	return e.flushChunk(e.buf, true)
}

// ChunkCount returns how many encrypted chunks have been written so far.
func (e *StreamEncryptor) ChunkCount() uint32 {
	return e.chunkIndex
}

func (e *StreamEncryptor) flushChunk(plain []byte, isFinal bool) error {
	nonce := chunkNonce(e.noncePrefix, e.chunkIndex, isFinal)
	aad := chunkAAD(e.streamID, e.chunkIndex, isFinal)
	ct := e.gcm.Seal(nil, nonce, plain, aad)

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
	if _, err := e.dst.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := e.dst.Write(ct); err != nil {
		return err
	}
	e.chunkIndex++
	return nil
}

// StreamDecryptor reads and authenticates framed STREAM AES-256-GCM chunks from src.
type StreamDecryptor struct {
	src         io.Reader
	gcm         cipher.AEAD
	noncePrefix []byte
	streamID    [32]byte
	chunkSize   int
	chunkIndex  uint32
	pending     []byte
	done        bool
	chunkKey    []byte
}

// NewStreamDecryptor constructs a streaming decryptor positioned immediately after the HeaderFrame.
func NewStreamDecryptor(src io.Reader, h *Header, dek []byte) (*StreamDecryptor, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	streamSalt, err := base64.StdEncoding.DecodeString(h.StreamSaltB64)
	if err != nil || len(streamSalt) != 32 {
		return nil, ErrInvalidHeader
	}
	chunkKey, err := DeriveHKDF(dek, streamSalt, "evlt-v1-chunk-key", 32)
	if err != nil {
		return nil, err
	}
	noncePrefix, err := DeriveHKDF(dek, streamSalt, "evlt-v1-nonce-prefix", 7)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	block, err := aes.NewCipher(chunkKey)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		ZeroBytes(chunkKey)
		return nil, err
	}
	return &StreamDecryptor{
		src:         src,
		gcm:         gcm,
		noncePrefix: noncePrefix,
		streamID:    h.ImmutableStreamID(),
		chunkSize:   h.ChunkSize,
		chunkKey:    chunkKey,
	}, nil
}

// Close zeroes internal derived subkey material.
func (d *StreamDecryptor) Close() {
	ZeroBytes(d.chunkKey)
	ZeroBytes(d.noncePrefix)
}

func (d *StreamDecryptor) Read(p []byte) (int, error) {
	for len(d.pending) == 0 {
		if d.done {
			return 0, io.EOF
		}
		if err := d.readNextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}

func (d *StreamDecryptor) readNextChunk() error {
	var lenBuf [4]byte
	_, err := io.ReadFull(d.src, lenBuf[:])
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrTruncatedArchive
		}
		return err
	}
	ctLen := binary.BigEndian.Uint32(lenBuf[:])
	maxCT := uint32(d.chunkSize + GCMTagSize)
	if ctLen < GCMTagSize || ctLen > maxCT {
		return fmt.Errorf("%w: invalid chunk ciphertext size %d", ErrAuthFailed, ctLen)
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(d.src, ct); err != nil {
		return ErrTruncatedArchive
	}

	// Peek or try non-final first when chunk is full size, or final when smaller than full chunk.
	// Because isFinal is bound into BOTH nonce and AAD, only the exact right finality bit decrypts cleanly.
	var pt []byte
	isFinal := false

	if int(ctLen) < d.chunkSize+GCMTagSize {
		// Must be the final chunk.
		pt, err = d.gcm.Open(nil, chunkNonce(d.noncePrefix, d.chunkIndex, true), ct, chunkAAD(d.streamID, d.chunkIndex, true))
		if err != nil {
			return ErrAuthFailed
		}
		isFinal = true
	} else {
		// Could be a full-size intermediate chunk OR an exact chunk_size final chunk.
		pt, err = d.gcm.Open(nil, chunkNonce(d.noncePrefix, d.chunkIndex, false), ct, chunkAAD(d.streamID, d.chunkIndex, false))
		if err != nil {
			pt, err = d.gcm.Open(nil, chunkNonce(d.noncePrefix, d.chunkIndex, true), ct, chunkAAD(d.streamID, d.chunkIndex, true))
			if err != nil {
				return ErrAuthFailed
			}
			isFinal = true
		}
	}

	d.chunkIndex++
	d.pending = pt
	if isFinal {
		// Enforce no trailing unauthenticated garbage bytes after final chunk!
		var extra [1]byte
		n, rerr := d.src.Read(extra[:])
		if n > 0 {
			return fmt.Errorf("%w: trailing unauthenticated bytes after final chunk", ErrAuthFailed)
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		d.done = true
	}
	return nil
}

// ChunksProcessed returns how many authenticated chunks have been decrypted.
func (d *StreamDecryptor) ChunksProcessed() uint32 {
	return d.chunkIndex
}
