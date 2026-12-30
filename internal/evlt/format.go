package evlt

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// FormatVersion is the binary container format version.
	FormatVersion = 1

	// CipherSuite identifies the authenticated streaming AEAD construction.
	CipherSuite = "AES-256-GCM-STREAM-HKDF-SHA256"

	// DefaultChunkSize is 1 MiB per authenticated plaintext chunk.
	DefaultChunkSize = 1 << 20
	MinChunkSize     = 64 << 10
	MaxChunkSize     = 16 << 20

	// MaxHeaderSize bounds JSON header parsing to prevent DoS allocations.
	MaxHeaderSize = 1 << 20

	// DefaultPBKDF2Iterations follows OWASP 2024+ recommendations for PBKDF2-HMAC-SHA256.
	DefaultPBKDF2Iterations = 600000
	MinPBKDF2Iterations     = 100000

	// Key slot types.
	SlotTypeYubiKeyPRF            = "yubikey_prf"
	SlotTypeRecoveryKey           = "recovery_key"
	SlotTypeYubiKeyGatePassphrase = "yubikey_gate_passphrase"
	SlotTypeAndroidDeviceKey      = "android_device_key"

	// KDF identifiers.
	KDFHKDFSHA256   = "HKDF-SHA256"
	KDFPBKDF2SHA256 = "PBKDF2-SHA256"

	// VMKCheckPlaintext is the sentinel string encrypted under the VMK verification subkey.
	VMKCheckPlaintext = "EVLT-VMK-VALID-V1"

	// GCMTagSize is 16 bytes for standard AES-256-GCM.
	GCMTagSize = 16
	// GCMNonceSize is 12 bytes for standard AES-256-GCM.
	GCMNonceSize = 12
)

var (
	// ContainerMagic identifies an EVLT v1 encrypted vault container ("EVLT\x00\x01").
	ContainerMagic = []byte{'E', 'V', 'L', 'T', 0x00, 0x01}

	// PackMagic identifies the inner plaintext streaming archive ("EVPK\x01").
	PackMagic = []byte{'E', 'V', 'P', 'K', 0x01}

	ErrInvalidMagic     = errors.New("not a valid EVLT v1 encrypted container")
	ErrInvalidHeader    = errors.New("invalid EVLT container header")
	ErrAuthFailed       = errors.New("cryptographic authentication failed (wrong key or tampered ciphertext)")
	ErrTruncatedArchive = errors.New("encrypted archive is truncated (missing final authenticated chunk)")
)

// KeySlot represents a single wrapped copy of the 256-bit Vault Master Key (VMK).
// Embedded in both the server database and inside every .evlt file header so
// downloaded archives remain self-contained and decryptable offline forever.
type KeySlot struct {
	SlotID          string `json:"slot_id"`
	SlotType        string `json:"slot_type"`
	Label           string `json:"label"`
	KeyFingerprint  string `json:"key_fingerprint"`
	CredentialIDB64 string `json:"credential_id_b64,omitempty"`
	PRFSaltB64      string `json:"prf_salt_b64,omitempty"`
	KDF             string `json:"kdf"`
	KDFIterations   int    `json:"kdf_iterations,omitempty"`
	KDFSaltB64      string `json:"kdf_salt_b64"`
	WrappedVMKB64   string `json:"wrapped_vmk_b64"`
	WrapIVB64       string `json:"wrap_iv_b64"`
}

// Header is the authenticated metadata header at the start of every .evlt file.
type Header struct {
	Version              int       `json:"version"`
	ArchiveID            string    `json:"archive_id"`
	VaultID              string    `json:"vault_id"`
	Cipher               string    `json:"cipher"`
	ChunkSize            int       `json:"chunk_size"`
	StreamSaltB64        string    `json:"stream_salt_b64"`
	CreatedAt            string    `json:"created_at"`
	WrappedDEKB64        string    `json:"wrapped_dek_b64"`
	WrappedDEKIVB64      string    `json:"wrapped_dek_iv_b64"`
	EncryptedMetadataB64 string    `json:"encrypted_metadata_b64"`
	MetadataIVB64        string    `json:"metadata_iv_b64"`
	KeySlots             []KeySlot `json:"key_slots"`
}

// ArchiveMetadata is encrypted end-to-end inside Header.EncryptedMetadataB64;
// the server never sees unencrypted drive names, notes, or file counts.
type ArchiveMetadata struct {
	Label       string `json:"label"`
	Notes       string `json:"notes,omitempty"`
	SourceType  string `json:"source_type"` // "drive", "folder", "files"
	FileCount   int    `json:"file_count"`
	TotalBytes  int64  `json:"total_bytes"`
	CreatedAt   string `json:"created_at"`
	SamplePaths []string `json:"sample_paths,omitempty"`
}

// Validate checks structural and cryptographic parameter invariants of an EVLT header.
func (h *Header) Validate() error {
	if h.Version != FormatVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, h.Version)
	}
	if strings.TrimSpace(h.ArchiveID) == "" || strings.TrimSpace(h.VaultID) == "" {
		return fmt.Errorf("%w: missing archive_id or vault_id", ErrInvalidHeader)
	}
	if h.Cipher != CipherSuite {
		return fmt.Errorf("%w: unsupported cipher %q", ErrInvalidHeader, h.Cipher)
	}
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk_size %d out of allowed bounds [%d, %d]", ErrInvalidHeader, h.ChunkSize, MinChunkSize, MaxChunkSize)
	}
	salt, err := base64.StdEncoding.DecodeString(h.StreamSaltB64)
	if err != nil || len(salt) != 32 {
		return fmt.Errorf("%w: stream_salt_b64 must decode to 32 bytes", ErrInvalidHeader)
	}
	wrappedDEK, err := base64.StdEncoding.DecodeString(h.WrappedDEKB64)
	if err != nil || len(wrappedDEK) != 32+GCMTagSize {
		return fmt.Errorf("%w: wrapped_dek_b64 must decode to 48 bytes", ErrInvalidHeader)
	}
	dekIV, err := base64.StdEncoding.DecodeString(h.WrappedDEKIVB64)
	if err != nil || len(dekIV) != GCMNonceSize {
		return fmt.Errorf("%w: wrapped_dek_iv_b64 must decode to 12 bytes", ErrInvalidHeader)
	}
	encMeta, err := base64.StdEncoding.DecodeString(h.EncryptedMetadataB64)
	if err != nil || len(encMeta) < GCMTagSize {
		return fmt.Errorf("%w: encrypted_metadata_b64 invalid", ErrInvalidHeader)
	}
	metaIV, err := base64.StdEncoding.DecodeString(h.MetadataIVB64)
	if err != nil || len(metaIV) != GCMNonceSize {
		return fmt.Errorf("%w: metadata_iv_b64 must decode to 12 bytes", ErrInvalidHeader)
	}
	if len(h.KeySlots) == 0 {
		return fmt.Errorf("%w: at least one key slot is required", ErrInvalidHeader)
	}
	for i, s := range h.KeySlots {
		if err := s.Validate(); err != nil {
			return fmt.Errorf("%w: key_slots[%d]: %v", ErrInvalidHeader, i, err)
		}
	}
	return nil
}

// Validate checks a single KeySlot's fields and cryptographic parameter bounds.
func (s KeySlot) Validate() error {
	if strings.TrimSpace(s.SlotID) == "" {
		return errors.New("missing slot_id")
	}
	switch s.SlotType {
	case SlotTypeYubiKeyPRF:
		if s.KDF != KDFHKDFSHA256 {
			return fmt.Errorf("yubikey_prf slot must use %s", KDFHKDFSHA256)
		}
		if ps, err := base64.StdEncoding.DecodeString(s.PRFSaltB64); err != nil || len(ps) != 32 {
			return errors.New("prf_salt_b64 must decode to 32 bytes")
		}
	case SlotTypeAndroidDeviceKey:
		if s.KDF != KDFHKDFSHA256 {
			return fmt.Errorf("android_device_key slot must use %s", KDFHKDFSHA256)
		}
	case SlotTypeRecoveryKey, SlotTypeYubiKeyGatePassphrase:
		if s.KDF != KDFPBKDF2SHA256 {
			return fmt.Errorf("%s slot must use %s", s.SlotType, KDFPBKDF2SHA256)
		}
		if s.KDFIterations < MinPBKDF2Iterations {
			return fmt.Errorf("kdf_iterations %d below minimum %d", s.KDFIterations, MinPBKDF2Iterations)
		}
	default:
		return fmt.Errorf("unsupported slot_type %q", s.SlotType)
	}
	if ks, err := base64.StdEncoding.DecodeString(s.KDFSaltB64); err != nil || len(ks) != 32 {
		return errors.New("kdf_salt_b64 must decode to 32 bytes")
	}
	if wv, err := base64.StdEncoding.DecodeString(s.WrappedVMKB64); err != nil || len(wv) != 32+GCMTagSize {
		return errors.New("wrapped_vmk_b64 must decode to 48 bytes")
	}
	if iv, err := base64.StdEncoding.DecodeString(s.WrapIVB64); err != nil || len(iv) != GCMNonceSize {
		return errors.New("wrap_iv_b64 must decode to 12 bytes")
	}
	return nil
}

// ImmutableStreamID computes the canonical 32-byte identity bound into every chunk's AAD,
// the wrapped DEK's AAD, and the encrypted metadata's AAD. Because key_slots are excluded,
// key slots can be re-sealed later without re-encrypting gigabytes of chunk ciphertext.
func (h *Header) ImmutableStreamID() [32]byte {
	canonical := "evlt-v1|" + h.ArchiveID + "|" + h.VaultID + "|" + h.Cipher + "|" +
		strconv.Itoa(h.ChunkSize) + "|" + h.StreamSaltB64
	return sha256.Sum256([]byte(canonical))
}

// EncodeHeaderFrame serializes Magic + uint32(len) + HeaderJSON.
func EncodeHeaderFrame(h *Header) ([]byte, []byte, error) {
	if err := h.Validate(); err != nil {
		return nil, nil, err
	}
	rawJSON, err := json.Marshal(h)
	if err != nil {
		return nil, nil, err
	}
	if len(rawJSON) > MaxHeaderSize {
		return nil, nil, fmt.Errorf("%w: header exceeds %d bytes", ErrInvalidHeader, MaxHeaderSize)
	}
	frame := make([]byte, len(ContainerMagic)+4+len(rawJSON))
	copy(frame[:len(ContainerMagic)], ContainerMagic)
	binary.BigEndian.PutUint32(frame[len(ContainerMagic):len(ContainerMagic)+4], uint32(len(rawJSON)))
	copy(frame[len(ContainerMagic)+4:], rawJSON)
	return frame, rawJSON, nil
}

// ReadHeaderFrame reads and validates an EVLT v1 header from r, leaving r positioned
// at the first encrypted chunk frame. Returns header, raw header JSON, and total header frame bytes read.
func ReadHeaderFrame(r io.Reader) (*Header, []byte, int64, error) {
	prefix := make([]byte, len(ContainerMagic)+4)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %v", ErrInvalidMagic, err)
	}
	for i := range ContainerMagic {
		if prefix[i] != ContainerMagic[i] {
			return nil, nil, 0, ErrInvalidMagic
		}
	}
	headerLen := binary.BigEndian.Uint32(prefix[len(ContainerMagic):])
	if headerLen == 0 || headerLen > MaxHeaderSize {
		return nil, nil, 0, fmt.Errorf("%w: invalid header length %d", ErrInvalidHeader, headerLen)
	}
	rawJSON := make([]byte, headerLen)
	if _, err := io.ReadFull(r, rawJSON); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: truncated header: %v", ErrInvalidHeader, err)
	}
	var h Header
	if err := json.Unmarshal(rawJSON, &h); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if err := h.Validate(); err != nil {
		return nil, nil, 0, err
	}
	return &h, rawJSON, int64(len(prefix)) + int64(headerLen), nil
}

// ParseHeaderFrameBytes validates a complete header frame slice (used by server API on upload init).
func ParseHeaderFrameBytes(frame []byte) (*Header, []byte, error) {
	if len(frame) < len(ContainerMagic)+4 {
		return nil, nil, ErrInvalidMagic
	}
	for i := range ContainerMagic {
		if frame[i] != ContainerMagic[i] {
			return nil, nil, ErrInvalidMagic
		}
	}
	headerLen := binary.BigEndian.Uint32(frame[len(ContainerMagic) : len(ContainerMagic)+4])
	if headerLen == 0 || headerLen > MaxHeaderSize {
		return nil, nil, fmt.Errorf("%w: invalid header length %d", ErrInvalidHeader, headerLen)
	}
	if uint64(len(frame)) != uint64(len(ContainerMagic)+4)+uint64(headerLen) {
		return nil, nil, fmt.Errorf("%w: header frame byte length mismatch", ErrInvalidHeader)
	}
	rawJSON := frame[len(ContainerMagic)+4:]
	var h Header
	if err := json.Unmarshal(rawJSON, &h); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if err := h.Validate(); err != nil {
		return nil, nil, err
	}
	return &h, rawJSON, nil
}
