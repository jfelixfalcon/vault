package evlt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// Unambiguous Base32 alphabet (32 chars = 5 bits/char; excludes 0, 1, I, L, O).
	recoveryAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	recoveryPrefix   = "EVK1"
	recoveryRawLen   = 32 // 256 bits entropy
	recoveryCheckLen = 3  // 24-bit SHA-256 checksum
	recoveryTotalLen = recoveryRawLen + recoveryCheckLen // 35 bytes = 280 bits = 56 Base32 chars
	recoveryCharLen  = 56
)

var (
	ErrInvalidRecoveryKey  = errors.New("invalid recovery key format")
	ErrRecoveryKeyChecksum = errors.New("recovery key checksum mismatch — check for a typo")
)

// GenerateRecoveryKey creates a new 256-bit cryptographically random fallback recovery key.
// Returns raw 32-byte key, human-printable formatted key (EVK1-XXXX-...), and 16-hex fingerprint.
func GenerateRecoveryKey() (raw []byte, formatted string, fingerprint string, err error) {
	raw = make([]byte, recoveryRawLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", "", err
	}
	formatted, err = FormatRecoveryKey(raw)
	if err != nil {
		return nil, "", "", err
	}
	fingerprint = RecoveryKeyFingerprint(raw)
	return raw, formatted, fingerprint, nil
}

// FormatRecoveryKey encodes a 32-byte raw recovery key with a 24-bit SHA-256 checksum
// into 14 hyphen-separated 4-character groups prefixed with "EVK1-".
func FormatRecoveryKey(raw []byte) (string, error) {
	if len(raw) != recoveryRawLen {
		return "", fmt.Errorf("%w: expected 32 bytes", ErrInvalidRecoveryKey)
	}
	payload := make([]byte, recoveryTotalLen)
	copy(payload[:recoveryRawLen], raw)
	sum := recoveryChecksum(raw)
	copy(payload[recoveryRawLen:], sum[:recoveryCheckLen])

	chars := encodeBase32Unambiguous(payload)
	var parts []string
	parts = append(parts, recoveryPrefix)
	for i := 0; i < len(chars); i += 4 {
		parts = append(parts, chars[i:i+4])
	}
	return strings.Join(parts, "-"), nil
}

// ParseRecoveryKey validates and decodes a formatted EVK1 recovery key back into its 32 raw bytes.
// Whitespace and hyphens are ignored; input is case-insensitive.
func ParseRecoveryKey(input string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(input))
	clean = strings.ReplaceAll(clean, "-", "")
	clean = strings.ReplaceAll(clean, " ", "")
	clean = strings.ReplaceAll(clean, "\n", "")
	clean = strings.ReplaceAll(clean, "\r", "")
	clean = strings.ReplaceAll(clean, "\t", "")

	if strings.HasPrefix(clean, recoveryPrefix) {
		clean = strings.TrimPrefix(clean, recoveryPrefix)
	}
	if len(clean) != recoveryCharLen {
		return nil, fmt.Errorf("%w: expected %d Base32 characters after %s prefix, got %d", ErrInvalidRecoveryKey, recoveryCharLen, recoveryPrefix, len(clean))
	}

	payload, err := decodeBase32Unambiguous(clean)
	if err != nil {
		return nil, err
	}
	raw := payload[:recoveryRawLen]
	givenCheck := payload[recoveryRawLen:]
	expectedCheck := recoveryChecksum(raw)
	if !bytes.Equal(givenCheck, expectedCheck[:recoveryCheckLen]) {
		return nil, ErrRecoveryKeyChecksum
	}
	out := make([]byte, recoveryRawLen)
	copy(out, raw)
	return out, nil
}

// RecoveryKeyFingerprint computes a non-sensitive 16-char uppercase hex identifier for a recovery key.
func RecoveryKeyFingerprint(raw []byte) string {
	h := sha256.New()
	h.Write([]byte("evlt-rk1-fp:"))
	h.Write(raw)
	sum := h.Sum(nil)
	return strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func recoveryChecksum(raw []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("evlt-rk1-checksum:"))
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func encodeBase32Unambiguous(data []byte) string {
	// 35 bytes = 280 bits -> exact multiple of 5 (56 symbols).
	var sb strings.Builder
	sb.Grow((len(data)*8 + 4) / 5)
	var acc uint32
	var bits uint
	for _, b := range data {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			idx := (acc >> bits) & 0x1F
			sb.WriteByte(recoveryAlphabet[idx])
		}
	}
	if bits > 0 {
		idx := (acc << (5 - bits)) & 0x1F
		sb.WriteByte(recoveryAlphabet[idx])
	}
	return sb.String()
}

func decodeBase32Unambiguous(s string) ([]byte, error) {
	out := make([]byte, 0, len(s)*5/8)
	var acc uint32
	var bits uint
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(recoveryAlphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("%w: unexpected character %q at position %d (remember 0/O and 1/I/L are never used)", ErrInvalidRecoveryKey, s[i], i+1)
		}
		acc = (acc << 5) | uint32(idx)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte((acc>>bits)&0xFF))
		}
	}
	return out, nil
}
