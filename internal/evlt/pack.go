package evlt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	packTagFile byte = 0x01
	packTagEnd  byte = 0xFF

	maxPackJSONSize = 4 << 20 // 4 MiB safety bound for any single metadata record
)

// PackStreamHeader begins an EVPK v1 plaintext archive stream.
type PackStreamHeader struct {
	Label      string `json:"label"`
	SourceType string `json:"source_type"`
	CreatedAt  string `json:"created_at"`
	FileCount  int    `json:"file_count"`
	TotalBytes int64  `json:"total_bytes"`
}

// PackFileEntry describes a single file inside an EVPK v1 stream.
type PackFileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	MtimeMs int64  `json:"mtime_ms"`
	MIME    string `json:"mime"`
}

// PackTrailer terminates an EVPK v1 stream with a manifest SHA-256 over all files.
type PackTrailer struct {
	FileCount      int    `json:"file_count"`
	TotalBytes     int64  `json:"total_bytes"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// UnpackedFileInfo summarizes a single decrypted and verified file.
type UnpackedFileInfo struct {
	Path    string
	Size    int64
	MtimeMs int64
	MIME    string
	SHA256  string
}

// PackSourceFile describes an input file to pack into EVPK v1.
type PackSourceFile struct {
	RelPath string
	AbsPath string
	Size    int64
	MtimeMs int64
	MIME    string
}

// SanitizeRelPath prevents path traversal, absolute paths, drive prefixes, and null bytes.
func SanitizeRelPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("path contains null byte")
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	if norm == "" {
		return "", errors.New("empty path")
	}
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("absolute path rejected: %q", raw)
	}
	// Reject Windows drive letters like "C:/..."
	if len(norm) >= 2 && norm[1] == ':' {
		return "", fmt.Errorf("absolute drive path rejected: %q", raw)
	}
	// Reject any raw ".." segment even if it cancels out (defense in depth)
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal rejected: %q", raw)
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path traversal rejected: %q", raw)
	}
	return cleaned, nil
}

// CollectDirectoryFiles walks rootDir and gathers all regular files (skipping symlinks for safety).
func CollectDirectoryFiles(rootPath string) ([]PackSourceFile, string, int64, error) {
	info, err := os.Stat(rootPath)
	if err != nil {
		return nil, "", 0, err
	}
	var files []PackSourceFile
	var totalBytes int64
	if !info.IsDir() {
		rel, err := SanitizeRelPath(filepath.Base(rootPath))
		if err != nil {
			return nil, "", 0, err
		}
		return []PackSourceFile{{
			RelPath: rel,
			AbsPath: rootPath,
			Size:    info.Size(),
			MtimeMs: info.ModTime().UnixMilli(),
			MIME:    "application/octet-stream",
		}}, "files", info.Size(), nil
	}

	err = filepath.WalkDir(rootPath, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never follow symlinks outside drive root
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(rootPath, p)
		if err != nil {
			return err
		}
		cleanRel, err := SanitizeRelPath(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		files = append(files, PackSourceFile{
			RelPath: cleanRel,
			AbsPath: p,
			Size:    fi.Size(),
			MtimeMs: fi.ModTime().UnixMilli(),
			MIME:    "application/octet-stream",
		})
		totalBytes += fi.Size()
		return nil
	})
	if err != nil {
		return nil, "", 0, err
	}
	return files, "drive", totalBytes, nil
}

// WriteEVPK streams a list of files into EVPK v1 format onto dst.
func WriteEVPK(dst io.Writer, label, sourceType string, files []PackSourceFile) (*PackTrailer, error) {
	var totalBytes int64
	for _, f := range files {
		totalBytes += f.Size
	}

	hdr := PackStreamHeader{
		Label:      label,
		SourceType: sourceType,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		FileCount:  len(files),
		TotalBytes: totalBytes,
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	if _, err := dst.Write(PackMagic); err != nil {
		return nil, err
	}
	if err := writeUint32BE(dst, uint32(len(hdrJSON))); err != nil {
		return nil, err
	}
	if _, err := dst.Write(hdrJSON); err != nil {
		return nil, err
	}

	manifestHash := sha256.New()
	var actualBytes int64
	copyBuf := make([]byte, 256<<10)

	for _, f := range files {
		cleanPath, err := SanitizeRelPath(f.RelPath)
		if err != nil {
			return nil, err
		}
		entry := PackFileEntry{
			Path:    cleanPath,
			Size:    f.Size,
			MtimeMs: f.MtimeMs,
			MIME:    f.MIME,
		}
		if entry.MIME == "" {
			entry.MIME = "application/octet-stream"
		}
		entryJSON, err := json.Marshal(entry)
		if err != nil {
			return nil, err
		}
		if _, err := dst.Write([]byte{packTagFile}); err != nil {
			return nil, err
		}
		if err := writeUint32BE(dst, uint32(len(entryJSON))); err != nil {
			return nil, err
		}
		if _, err := dst.Write(entryJSON); err != nil {
			return nil, err
		}

		fh, err := os.Open(f.AbsPath)
		if err != nil {
			return nil, err
		}
		fileHash := sha256.New()
		mw := io.MultiWriter(dst, fileHash)
		n, copyErr := io.CopyBuffer(mw, io.LimitReader(fh, f.Size), copyBuf)
		_ = fh.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if n != f.Size {
			return nil, fmt.Errorf("file %q changed size while packing (%d != %d)", f.RelPath, n, f.Size)
		}
		sum := fileHash.Sum(nil)
		if _, err := dst.Write(sum); err != nil {
			return nil, err
		}
		actualBytes += n
		fmt.Fprintf(manifestHash, "%s\x00%d\x00%s\n", cleanPath, f.Size, hex.EncodeToString(sum))
	}

	trailer := &PackTrailer{
		FileCount:      len(files),
		TotalBytes:     actualBytes,
		ManifestSHA256: hex.EncodeToString(manifestHash.Sum(nil)),
	}
	trailerJSON, err := json.Marshal(trailer)
	if err != nil {
		return nil, err
	}
	if _, err := dst.Write([]byte{packTagEnd}); err != nil {
		return nil, err
	}
	if err := writeUint32BE(dst, uint32(len(trailerJSON))); err != nil {
		return nil, err
	}
	if _, err := dst.Write(trailerJSON); err != nil {
		return nil, err
	}
	return trailer, nil
}

// UnpackEVPK reads an EVPK v1 stream from src, verifies every per-file SHA-256 and the
// archive manifest SHA-256, and optionally writes extracted files into outDir (if non-empty).
// When outDir is empty, runs in pure integrity verification mode without writing plaintext to disk!
func UnpackEVPK(src io.Reader, outDir string) (*PackStreamHeader, *PackTrailer, []UnpackedFileInfo, error) {
	magic := make([]byte, len(PackMagic))
	if _, err := io.ReadFull(src, magic); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid EVPK stream header: %w", err)
	}
	if !bytes.Equal(magic, PackMagic) {
		return nil, nil, nil, errors.New("corrupted EVPK archive magic")
	}
	hdrJSON, err := readLengthPrefixedBytes(src, maxPackJSONSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read EVPK stream header: %w", err)
	}
	var hdr PackStreamHeader
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return nil, nil, nil, fmt.Errorf("parse EVPK stream header: %w", err)
	}

	var absOutDir string
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return nil, nil, nil, err
		}
		absOutDir, err = filepath.Abs(outDir)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	manifestHash := sha256.New()
	var results []UnpackedFileInfo
	var totalBytes int64
	copyBuf := make([]byte, 256<<10)

	for {
		var tag [1]byte
		if _, err := io.ReadFull(src, tag[:]); err != nil {
			return nil, nil, nil, fmt.Errorf("unexpected EOF in EVPK stream: %w", err)
		}

		switch tag[0] {
		case packTagFile:
			entryJSON, err := readLengthPrefixedBytes(src, maxPackJSONSize)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("read EVPK file entry: %w", err)
			}
			var entry PackFileEntry
			if err := json.Unmarshal(entryJSON, &entry); err != nil {
				return nil, nil, nil, fmt.Errorf("parse EVPK file entry: %w", err)
			}
			if entry.Size < 0 {
				return nil, nil, nil, errors.New("negative file size in archive")
			}
			cleanPath, err := SanitizeRelPath(entry.Path)
			if err != nil {
				return nil, nil, nil, err
			}

			fileHash := sha256.New()
			var dstWriter io.Writer = fileHash
			var outFile *os.File
			var destPath string

			if absOutDir != "" {
				destPath = filepath.Join(absOutDir, filepath.FromSlash(cleanPath))
				// Defense-in-depth containment check
				relCheck, rerr := filepath.Rel(absOutDir, destPath)
				if rerr != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
					return nil, nil, nil, fmt.Errorf("blocked path escape: %q", cleanPath)
				}
				if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
					return nil, nil, nil, err
				}
				outFile, err = os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					return nil, nil, nil, err
				}
				dstWriter = io.MultiWriter(outFile, fileHash)
			}

			n, copyErr := io.CopyBuffer(dstWriter, io.LimitReader(src, entry.Size), copyBuf)
			if outFile != nil {
				closeErr := outFile.Close()
				if copyErr == nil {
					copyErr = closeErr
				}
			}
			if copyErr != nil {
				return nil, nil, nil, fmt.Errorf("extract %q: %w", cleanPath, copyErr)
			}
			if n != entry.Size {
				return nil, nil, nil, fmt.Errorf("truncated file %q (%d != %d)", cleanPath, n, entry.Size)
			}

			var expectedSum [32]byte
			if _, err := io.ReadFull(src, expectedSum[:]); err != nil {
				return nil, nil, nil, fmt.Errorf("missing SHA-256 trailer for %q: %w", cleanPath, err)
			}
			actualSum := fileHash.Sum(nil)
			if !bytes.Equal(actualSum, expectedSum[:]) {
				if destPath != "" {
					_ = os.Remove(destPath)
				}
				return nil, nil, nil, fmt.Errorf("SHA-256 integrity mismatch for file %q", cleanPath)
			}

			if destPath != "" && entry.MtimeMs > 0 {
				t := time.UnixMilli(entry.MtimeMs)
				_ = os.Chtimes(destPath, t, t)
			}

			hexSum := hex.EncodeToString(actualSum)
			fmt.Fprintf(manifestHash, "%s\x00%d\x00%s\n", cleanPath, entry.Size, hexSum)
			totalBytes += entry.Size
			results = append(results, UnpackedFileInfo{
				Path:    cleanPath,
				Size:    entry.Size,
				MtimeMs: entry.MtimeMs,
				MIME:    entry.MIME,
				SHA256:  hexSum,
			})

		case packTagEnd:
			trailerJSON, err := readLengthPrefixedBytes(src, maxPackJSONSize)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("read EVPK trailer: %w", err)
			}
			var trailer PackTrailer
			if err := json.Unmarshal(trailerJSON, &trailer); err != nil {
				return nil, nil, nil, fmt.Errorf("parse EVPK trailer: %w", err)
			}
			actualManifest := hex.EncodeToString(manifestHash.Sum(nil))
			if trailer.FileCount != len(results) || trailer.TotalBytes != totalBytes || trailer.ManifestSHA256 != actualManifest {
				return nil, nil, nil, errors.New("EVPK archive manifest integrity mismatch")
			}
			return &hdr, &trailer, results, nil

		default:
			return nil, nil, nil, fmt.Errorf("unknown EVPK record tag 0x%02x", tag[0])
		}
	}
}

func writeUint32BE(w io.Writer, v uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, err := w.Write(b[:])
	return err
}

func readLengthPrefixedBytes(r io.Reader, maxLen uint32) ([]byte, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(b[:])
	if n > maxLen {
		return nil, fmt.Errorf("record length %d exceeds limit %d", n, maxLen)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
