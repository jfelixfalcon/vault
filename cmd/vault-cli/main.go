package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"vault/internal/evlt"
)

var Version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "inspect":
		err = cmdInspect(args)
	case "verify":
		err = cmdVerify(args)
	case "decrypt":
		err = cmdDecrypt(args)
	case "encrypt":
		err = cmdEncrypt(args)
	case "version", "-v", "--version":
		fmt.Printf("vault-cli v%s (EVLT v%d / %s)\n", Version, evlt.FormatVersion, evlt.CipherSuite)
		return
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `vault-cli v%s — Offline Zero-Knowledge Drive Vault Tool (EVLT v1)

Usage:
  vault-cli inspect <archive.evlt>
  vault-cli verify  --file <archive.evlt> [--recovery-key <EVK1-...>]
  vault-cli decrypt --file <archive.evlt> --out <dir> [--recovery-key <EVK1-...>]
  vault-cli encrypt --in <drive-or-file> --out <archive.evlt> [--label <name>] [--recovery-key <EVK1-...>]

Tip: You may also supply the recovery key via VAULT_RECOVERY_KEY or interactive stdin prompt.
`, Version)
}

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	fileFlag := fs.String("file", "", "Path to .evlt archive")
	_ = fs.Parse(args)
	target := *fileFlag
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		return fmt.Errorf("specify an .evlt file path")
	}

	f, err := os.Open(target)
	if err != nil {
		return err
	}
	defer f.Close()

	fi, _ := f.Stat()
	hdr, _, headerBytes, err := evlt.ReadHeaderFrame(f)
	if err != nil {
		return err
	}
	fmt.Printf("EVLT Container v%d\n", hdr.Version)
	fmt.Printf("  File:          %s (%d bytes)\n", target, fi.Size())
	fmt.Printf("  Archive ID:    %s\n", hdr.ArchiveID)
	fmt.Printf("  Vault ID:      %s\n", hdr.VaultID)
	fmt.Printf("  Cipher Suite:  %s\n", hdr.Cipher)
	fmt.Printf("  Chunk Size:    %d bytes\n", hdr.ChunkSize)
	fmt.Printf("  Header Size:   %d bytes\n", headerBytes)
	fmt.Printf("  Created At:    %s\n", hdr.CreatedAt)
	fmt.Printf("  Key Slots (%d):\n", len(hdr.KeySlots))
	for _, s := range hdr.KeySlots {
		fmt.Printf("    - [%s] %s (fingerprint: %s, kdf: %s)\n", s.SlotType, s.Label, s.KeyFingerprint, s.KDF)
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	filePath := fs.String("file", "", "Path to .evlt archive")
	rkFlag := fs.String("recovery-key", "", "Printed EVK1 fallback recovery key")
	_ = fs.Parse(args)
	if *filePath == "" && fs.NArg() > 0 {
		*filePath = fs.Arg(0)
	}
	if *filePath == "" {
		return fmt.Errorf("--file is required")
	}
	rk, err := resolveRecoveryKey(*rkFlag)
	if err != nil {
		return err
	}
	return decryptOrVerify(*filePath, "", rk)
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	filePath := fs.String("file", "", "Path to .evlt archive")
	outDir := fs.String("out", "", "Output directory for decrypted files")
	rkFlag := fs.String("recovery-key", "", "Printed EVK1 fallback recovery key")
	_ = fs.Parse(args)
	if *filePath == "" {
		return fmt.Errorf("--file is required")
	}
	if *outDir == "" {
		return fmt.Errorf("--out directory is required")
	}
	rk, err := resolveRecoveryKey(*rkFlag)
	if err != nil {
		return err
	}
	return decryptOrVerify(*filePath, *outDir, rk)
}

func decryptOrVerify(filePath, outDir, recoveryKey string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	hdr, _, _, err := evlt.ReadHeaderFrame(f)
	if err != nil {
		return err
	}

	fmt.Println("Deriving KEK from recovery key (PBKDF2-HMAC-SHA256)...")
	vmk, slot, err := evlt.UnwrapVMKWithRecoveryKey(hdr, recoveryKey)
	if err != nil {
		return err
	}
	defer evlt.ZeroBytes(vmk)

	dek, err := evlt.UnwrapDEK(hdr, vmk)
	if err != nil {
		return err
	}
	defer evlt.ZeroBytes(dek)

	meta, err := evlt.DecryptMetadata(hdr, dek)
	if err != nil {
		return err
	}
	fmt.Printf("Unlocked archive %q via slot %q (fingerprint %s)\n", meta.Label, slot.Label, slot.KeyFingerprint)
	fmt.Printf("Expected files: %d (%d bytes)\n", meta.FileCount, meta.TotalBytes)

	dec, err := evlt.NewStreamDecryptor(f, hdr, dek)
	if err != nil {
		return err
	}
	defer dec.Close()

	_, trailer, files, err := evlt.UnpackEVPK(dec, outDir)
	if err != nil {
		return err
	}

	// Ensure trailing chunks/EOF verification completes cleanly.
	if _, err := io.Copy(io.Discard, dec); err != nil {
		return err
	}

	if outDir == "" {
		fmt.Printf("VERIFIED OK: %d files (%d bytes), %d authenticated chunks, manifest SHA-256=%s\n",
			len(files), trailer.TotalBytes, dec.ChunksProcessed(), trailer.ManifestSHA256)
	} else {
		fmt.Printf("DECRYPTED OK: %d files (%d bytes) restored to %s (%d chunks, manifest SHA-256=%s)\n",
			len(files), trailer.TotalBytes, outDir, dec.ChunksProcessed(), trailer.ManifestSHA256)
	}
	return nil
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	inPath := fs.String("in", "", "Directory/drive or file to encrypt")
	outPath := fs.String("out", "", "Destination .evlt archive path")
	label := fs.String("label", "", "Encrypted label for this drive/archive")
	rkFlag := fs.String("recovery-key", "", "Existing EVK1 recovery key (generates a fresh one if omitted)")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}

	files, srcType, totalBytes, err := evlt.CollectDirectoryFiles(*inPath)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no regular files found in %q", *inPath)
	}

	var rawRK []byte
	var formattedRK string
	var fp string
	if strings.TrimSpace(*rkFlag) != "" {
		rawRK, err = evlt.ParseRecoveryKey(*rkFlag)
		if err != nil {
			return err
		}
		formattedRK, _ = evlt.FormatRecoveryKey(rawRK)
		fp = evlt.RecoveryKeyFingerprint(rawRK)
	} else {
		rawRK, formattedRK, fp, err = evlt.GenerateRecoveryKey()
		if err != nil {
			return err
		}
		fmt.Println("================================================================")
		fmt.Println("GENERATED NEW FALLBACK RECOVERY KEY (PRINT & STORE SECURELY!):")
		fmt.Printf("  %s\n", formattedRK)
		fmt.Printf("  Fingerprint: %s\n", fp)
		fmt.Println("================================================================")
	}
	defer evlt.ZeroBytes(rawRK)

	vaultID := uuid.NewString()
	archiveID := uuid.NewString()
	vmk := make([]byte, 32)
	dek := make([]byte, 32)
	streamSalt := make([]byte, 32)
	if _, err := rand.Read(vmk); err != nil {
		return err
	}
	defer evlt.ZeroBytes(vmk)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	defer evlt.ZeroBytes(dek)
	if _, err := rand.Read(streamSalt); err != nil {
		return err
	}

	rkSlot, err := evlt.CreateRecoveryKeySlot(vmk, rawRK, vaultID, uuid.NewString(), "CLI Fallback Recovery Key", evlt.DefaultPBKDF2Iterations)
	if err != nil {
		return err
	}

	archiveLabel := strings.TrimSpace(*label)
	if archiveLabel == "" {
		archiveLabel = filepath.Base(*inPath)
	}
	now := time.Now().UTC().Format(time.RFC3339)

	hdr := &evlt.Header{
		Version:       evlt.FormatVersion,
		ArchiveID:     archiveID,
		VaultID:       vaultID,
		Cipher:        evlt.CipherSuite,
		ChunkSize:     evlt.DefaultChunkSize,
		StreamSaltB64: base64.StdEncoding.EncodeToString(streamSalt),
		CreatedAt:     now,
		KeySlots:      []evlt.KeySlot{rkSlot},
	}
	meta := evlt.ArchiveMetadata{
		Label:      archiveLabel,
		SourceType: srcType,
		FileCount:  len(files),
		TotalBytes: totalBytes,
		CreatedAt:  now,
	}
	if err := evlt.SealHeader(hdr, vmk, dek, meta); err != nil {
		return err
	}
	frame, _, err := evlt.EncodeHeaderFrame(hdr)
	if err != nil {
		return err
	}

	outFile, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer outFile.Close()

	hasher := sha256.New()
	mw := io.MultiWriter(outFile, hasher)
	if _, err := mw.Write(frame); err != nil {
		return err
	}

	enc, err := evlt.NewStreamEncryptor(mw, hdr, dek)
	if err != nil {
		return err
	}
	trailer, err := evlt.WriteEVPK(enc, archiveLabel, srcType, files)
	if err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	if err := outFile.Sync(); err != nil {
		return err
	}

	fmt.Printf("ENCRYPTED OK: %s\n", *outPath)
	fmt.Printf("  Files:             %d (%d bytes plaintext)\n", trailer.FileCount, trailer.TotalBytes)
	fmt.Printf("  Chunks:            %d\n", enc.ChunkCount())
	fmt.Printf("  Ciphertext SHA256: %s\n", hex.EncodeToString(hasher.Sum(nil)))
	fmt.Printf("  Manifest SHA256:   %s\n", trailer.ManifestSHA256)
	fmt.Printf("  Recovery Key FP:   %s\n", fp)
	return nil
}

func resolveRecoveryKey(flagVal string) (string, error) {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal), nil
	}
	if env := strings.TrimSpace(os.Getenv("VAULT_RECOVERY_KEY")); env != "" {
		return env, nil
	}
	fmt.Fprint(os.Stderr, "Enter Fallback Recovery Key (EVK1-...): ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(strings.TrimSpace(line)) == 0 {
		return "", fmt.Errorf("failed to read recovery key: %w", err)
	}
	return strings.TrimSpace(line), nil
}
