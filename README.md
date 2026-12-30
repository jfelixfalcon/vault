# Vault — Zero-Knowledge Hardware Drive Vault

State-of-the-art zero-knowledge drive encryption vault designed with the same clean visual theme and single-binary Go + React architecture as **Truster**. Upload entire mounted drives, folders, or disk images, encrypt them strictly client-side using **YubiKey FIDO2 (CTAP2 PRF)** and a **Printable Emergency Fallback Recovery Kit**, store only authenticated ciphertext, and download self-contained `.evlt` containers to save anywhere offline.

## Security Architecture & Industry Best Practices

- **Strict Zero-Knowledge End-to-End Encryption (Zero Plaintext on Server)**:
  - Plaintext files, drive labels, directory trees, file sizes, Data Encryption Keys (DEKs), Vault Master Keys (VMKs), YubiKey PRF outputs, and Fallback Recovery Keys **never leave the browser** (or `vault-cli`).
  - The server enforces a hard API boundary guardrail: every upload is verified for valid `EVLT\x00\x01` container framing, wrapped DEK, encrypted metadata, and active key slots — unencrypted uploads are rejected and logged.
  - Stored containers on disk live in `data/storage/{uuid}.evlt` (`0600`) with opaque UUID filenames and zero plaintext metadata.
- **Authenticated Streaming Encryption (`EVLT v1` / `AES-256-GCM-STREAM-HKDF-SHA256`)**:
  - Every drive/archive gets a fresh 256-bit random **DEK** and 256-bit `stream_salt`.
  - Files and folder hierarchies are packed via `EVPK v1` with per-file SHA-256 digests and an archive-wide manifest SHA-256, then streamed in 1 MiB (configurable) AES-256-GCM chunks using deterministic nonces (`HKDF_nonce_prefix || uint32_be(index) || isFinal`) and AAD binding immutable header identity, chunk index, and finality — preventing nonce reuse, chunk reordering, splicing, silent truncation, and trailing extension.
  - Constant low memory usage (~10–15 MiB peak) allows encrypting and decrypting multi-gigabyte drives directly in the browser without OOM.
- **Hardware YubiKey Encryption (`WebAuthn FIDO2 + CTAP2 PRF`)**:
  - Enrolls Primary and Backup YubiKeys (YubiKey 5 Series / Security Key NFC) via real server-verified WebAuthn FIDO2 (`go-webauthn`), including origin/RP ID verification and monotonic `signCount` clone detection.
  - Uses the WebAuthn Level 3 **`prf` (`hmac-secret`)** extension so key derivation occurs inside the YubiKey secure element. PRF outputs are stripped from assertion payloads before contacting the server and zeroized in browser RAM immediately after wrapping/unwrapping the VMK.
  - Automatically falls back to honest **Hardware-Gated Passphrase Mode** if an older security key or browser lacks CTAP2 PRF (requiring both live FIDO2 touch + local passphrase).
- **Printable Emergency Fallback Recovery Kit (`EVK1`)**:
  - 256 bits of CSPRNG entropy encoded in an unambiguous Base32 alphabet (no `0/O/1/I/L`) with an embedded **24-bit SHA-256 typo-detection checksum** (`EVK1-XXXX-…`), locally generated offline QR code, archival high-contrast `@media print` sheet, and mandatory verification challenge before sealing.
  - Key Encryption Key derived via **PBKDF2-HMAC-SHA256 (600,000 iterations)** per OWASP 2024+ guidance.
  - Every downloaded `.evlt` archive embeds its encrypted Key Slots right inside its authenticated header so cold-storage backups remain **100% self-contained and independently decryptable forever** — even if the Vault server disappears completely.
- **Defense-in-Depth Hardening**:
  - Argon2id (`t=3, m=64 MiB, p=4`) administrator passwords, SHA-256 hashed `HttpOnly; SameSite=Strict; Secure` session cookies, strict CSRF Origin & `Sec-Fetch-Site` enforcement, CSP/HSTS/X-Frame-Options headers, per-IP rate limiting, auto-lock memory zeroization, bit-rot verification, CSPRNG cryptographic shredding, and a **SHA-256 hash-chained tamper-evident audit log**.

## Quick Start

```bash
# Build React frontend, vault-server, and cross-platform offline vault-cli binaries
make all

# Run the server with built-in auto-generated ECDSA P-256 TLS
./dist/vault-server --listen :8443 --data-dir ./data --cli-dir ./dist/cli

# Or run on localhost HTTP for local development (WebAuthn & Web Crypto work natively on localhost)
./dist/vault-server --listen 127.0.0.1:8080 --insecure-http --data-dir ./data --cli-dir ./dist/cli
```

Open `https://localhost:8443` (or `http://localhost:8080`), create your administrator account, print & verify your Emergency Fallback Recovery Kit, enroll your YubiKey(s), and start encrypting drives!

> **Note for LAN deployments:** WebAuthn FIDO2 requires HTTPS on a valid domain name (such as `https://vault.example.com`) or `localhost` — browsers disallow WebAuthn on raw LAN IP addresses. Use `--tls-hosts vault.example.com --rp-id vault.example.com --rp-origin https://vault.example.com` (or place behind a TLS reverse proxy with `--insecure-http`).

## Offline CLI Recovery (`vault-cli`)

Prebuilt `vault-cli` binaries for Linux, macOS, and Windows are compiled by `make cli` and downloadable directly from the Web UI (**Local Decryptor** and **Settings** tabs):

```bash
# Inspect .evlt header & embedded key slots without unlocking
./dist/vault-cli inspect vault-backup.evlt

# Verify every AES-256-GCM chunk and per-file SHA-256 without writing plaintext
./dist/vault-cli verify --file vault-backup.evlt

# Decrypt an entire drive back to disk with path-traversal protection
./dist/vault-cli decrypt --file vault-backup.evlt --out ./restored-drive

# Encrypt a local directory/drive directly from CLI
./dist/vault-cli encrypt --in /mnt/usb-drive --out cold-backup.evlt --label "USB Cold Backup"
```

## Vault for Android (`android/`)

A native Kotlin + Jetpack Compose Android app (`com.emicolabs.vault`) matching the Truster / Vault Light, System, and Dark theme:

- **Direct Hardware YubiKey over NFC & USB-C** (`YubiKit 3.0.1` FIDO2 CTAP2 + WebAuthn Level 3 `prf`): works on private LAN servers and 100% offline in airplane mode without Google Play Services cloud Digital Asset Links, interoperable with YubiKeys enrolled on desktop Chrome.
- **Byte-for-Byte Compatible `EVLT v1` + `EVPK v1` Streaming Crypto**: encrypt phone folders, USB-C OTG flash drives, or files locally before upload, save `.evlt` archives to phone/USB storage, or decrypt any `.evlt` completely offline.
- **Local Camera QR Scanner & Android Print Support**: scan your Printed Fallback Recovery Kit QR code on-device (CameraX + ZXing, zero cloud telemetry) and print new Recovery Kits directly via Android PrintManager.
- **Mobile Hardening**: `FLAG_SECURE` screenshot/recording block, zero cloud backups (`allowBackup=false`), background auto-lock VMK RAM zeroization, and custom SHA-256 TLS certificate pinning for private Root CA servers.

```bash
# Build & test the Android APK using Docker (no local Android SDK required)
make android
```

Once built, deploying via `./deploy/deploy-pi.sh` automatically hosts `vault-android.apk` in **Settings → Vault for Android** on your Vault server for one-tap installation on your phone.

## Running Tests

```bash
make test
```
