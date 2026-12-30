package evlt

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryKeyRoundTripAndChecksum(t *testing.T) {
	raw, formatted, fp, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	if !strings.HasPrefix(formatted, "EVK1-") {
		t.Fatalf("unexpected prefix: %s", formatted)
	}
	if len(fp) != 16 {
		t.Fatalf("expected 16-char hex fingerprint, got %q", fp)
	}

	// Case-insensitive and whitespace-tolerant parsing
	parsed, err := ParseRecoveryKey("  " + strings.ToLower(formatted) + "\n")
	if err != nil {
		t.Fatalf("ParseRecoveryKey failed: %v", err)
	}
	if !bytes.Equal(parsed, raw) {
		t.Fatalf("parsed key mismatch")
	}

	// Flip a valid Base32 character -> must trigger checksum error
	mut := []byte(formatted)
	last := mut[len(mut)-1]
	if last == '2' {
		mut[len(mut)-1] = '3'
	} else {
		mut[len(mut)-1] = '2'
	}
	if _, err := ParseRecoveryKey(string(mut)); err == nil {
		t.Fatalf("expected checksum error for mutated recovery key")
	}
}

func TestStreamEncryptDecryptAndTamperResistance(t *testing.T) {
	vaultID := "vault-test-1"
	archiveID := "arch-test-1"

	vmk := make([]byte, 32)
	dek := make([]byte, 32)
	streamSalt := make([]byte, 32)
	_, _ = rand.Read(vmk)
	_, _ = rand.Read(dek)
	_, _ = rand.Read(streamSalt)

	rawRK, formattedRK, _, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	// Use minimum iterations in unit test for fast execution
	rkSlot, err := CreateRecoveryKeySlot(vmk, rawRK, vaultID, "slot-rk-1", "Paper Recovery Kit", MinPBKDF2Iterations)
	if err != nil {
		t.Fatal(err)
	}

	hdr := &Header{
		Version:       FormatVersion,
		ArchiveID:     archiveID,
		VaultID:       vaultID,
		Cipher:        CipherSuite,
		ChunkSize:     MinChunkSize, // 64 KiB for multi-chunk test
		StreamSaltB64: base64.StdEncoding.EncodeToString(streamSalt),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		KeySlots:      []KeySlot{rkSlot},
	}
	meta := ArchiveMetadata{
		Label:      "Secret USB Drive",
		Notes:      "Cold backup",
		SourceType: "drive",
		FileCount:  2,
		TotalBytes: 200000,
		CreatedAt:  hdr.CreatedAt,
	}
	if err := SealHeader(hdr, vmk, dek, meta); err != nil {
		t.Fatalf("SealHeader: %v", err)
	}

	// Build a multi-chunk payload (~180 KiB -> 3 chunks)
	plaintext := make([]byte, 180000)
	_, _ = rand.Read(plaintext)

	var container bytes.Buffer
	frame, _, err := EncodeHeaderFrame(hdr)
	if err != nil {
		t.Fatal(err)
	}
	container.Write(frame)

	enc, err := NewStreamEncryptor(&container, hdr, dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if enc.ChunkCount() != 3 {
		t.Fatalf("expected 3 chunks, got %d", enc.ChunkCount())
	}

	containerBytes := container.Bytes()

	// 1. Happy path decrypt via Recovery Key
	r := bytes.NewReader(containerBytes)
	parsedHdr, _, _, err := ReadHeaderFrame(r)
	if err != nil {
		t.Fatal(err)
	}
	recoveredVMK, _, err := UnwrapVMKWithRecoveryKey(parsedHdr, formattedRK)
	if err != nil {
		t.Fatalf("UnwrapVMKWithRecoveryKey: %v", err)
	}
	recoveredDEK, err := UnwrapDEK(parsedHdr, recoveredVMK)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	recoveredMeta, err := DecryptMetadata(parsedHdr, recoveredDEK)
	if err != nil {
		t.Fatalf("DecryptMetadata: %v", err)
	}
	if recoveredMeta.Label != "Secret USB Drive" {
		t.Fatalf("unexpected label: %q", recoveredMeta.Label)
	}
	dec, err := NewStreamDecryptor(r, parsedHdr, recoveredDEK)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	gotPlain, err := io.ReadAll(dec)
	if err != nil {
		t.Fatalf("decrypt ReadAll: %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("decrypted plaintext does not match original")
	}

	// 2. Tamper test: flip 1 bit in ciphertext chunk -> MUST fail auth
	tampered := append([]byte(nil), containerBytes...)
	tampered[len(tampered)-25] ^= 0x01
	tr := bytes.NewReader(tampered)
	th, _, _, _ := ReadHeaderFrame(tr)
	tdec, _ := NewStreamDecryptor(tr, th, recoveredDEK)
	if _, err := io.ReadAll(tdec); err == nil {
		t.Fatalf("expected authentication error on tampered ciphertext")
	}

	// 3. Truncation test: drop final chunk -> MUST fail (isFinal prevents silent truncation)
	chunksStart := len(frame)
	c0Len := binary.BigEndian.Uint32(containerBytes[chunksStart : chunksStart+4])
	truncated := containerBytes[:chunksStart+4+int(c0Len)]
	tr2 := bytes.NewReader(truncated)
	th2, _, _, _ := ReadHeaderFrame(tr2)
	tdec2, _ := NewStreamDecryptor(tr2, th2, recoveredDEK)
	if _, err := io.ReadAll(tdec2); err == nil {
		t.Fatalf("expected truncation error when dropping final chunks")
	}

	// 4. Extension test: append trailing garbage -> MUST fail
	extended := append(append([]byte(nil), containerBytes...), 0xDE, 0xAD, 0xBE, 0xEF)
	tr3 := bytes.NewReader(extended)
	th3, _, _, _ := ReadHeaderFrame(tr3)
	tdec3, _ := NewStreamDecryptor(tr3, th3, recoveredDEK)
	if _, err := io.ReadAll(tdec3); err == nil {
		t.Fatalf("expected error on trailing bytes after final chunk")
	}

	// 5. Chunk reorder test: swap chunk 0 and chunk 1 -> MUST fail due to chunk index in nonce & AAD
	c1Start := chunksStart + 4 + int(c0Len)
	c1Len := binary.BigEndian.Uint32(containerBytes[c1Start : c1Start+4])
	c2Start := c1Start + 4 + int(c1Len)
	var reordered bytes.Buffer
	reordered.Write(frame)
	reordered.Write(containerBytes[c1Start:c2Start])
	reordered.Write(containerBytes[chunksStart:c1Start])
	reordered.Write(containerBytes[c2Start:])
	tr4 := bytes.NewReader(reordered.Bytes())
	th4, _, _, _ := ReadHeaderFrame(tr4)
	tdec4, _ := NewStreamDecryptor(tr4, th4, recoveredDEK)
	if _, err := io.ReadAll(tdec4); err == nil {
		t.Fatalf("expected authentication error when swapping chunk 0 and chunk 1")
	}
}

func TestEVPKPackAndUnpackDrive(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(srcDir, "docs", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "README.txt"), []byte("hello vault drive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "docs", "nested", "empty.bin"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}

	files, srcType, total, err := CollectDirectoryFiles(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	if srcType != "drive" || len(files) != 2 || total != 17 {
		t.Fatalf("unexpected collected files: type=%s count=%d total=%d", srcType, len(files), total)
	}

	var packed bytes.Buffer
	trailer, err := WriteEVPK(&packed, "My External SSD", srcType, files)
	if err != nil {
		t.Fatal(err)
	}

	hdr, unpackedTrailer, unpackedFiles, err := UnpackEVPK(&packed, outDir)
	if err != nil {
		t.Fatalf("UnpackEVPK: %v", err)
	}
	if hdr.Label != "My External SSD" || unpackedTrailer.ManifestSHA256 != trailer.ManifestSHA256 || len(unpackedFiles) != 2 {
		t.Fatalf("unpacked archive mismatch")
	}
	got, err := os.ReadFile(filepath.Join(outDir, "README.txt"))
	if err != nil || string(got) != "hello vault drive" {
		t.Fatalf("extracted file mismatch: %q (%v)", string(got), err)
	}
}

func TestSanitizeRelPathBlocksTraversal(t *testing.T) {
	bad := []string{
		"../etc/passwd",
		"foo/../../etc/shadow",
		"/etc/passwd",
		"C:\\Windows\\System32\\cmd.exe",
		"a\x00b.txt",
		".",
		"",
	}
	for _, p := range bad {
		if _, err := SanitizeRelPath(p); err == nil {
			t.Fatalf("expected path %q to be rejected", p)
		}
	}
}
