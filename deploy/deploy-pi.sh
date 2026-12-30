#!/usr/bin/env bash
set -euo pipefail

PI_HOST="${PI_HOST:-}"
PI_USER="${PI_USER:-jfelix}"
SSH_KEY="${SSH_KEY:-}"
SERVER_PORT="${SERVER_PORT:-8445}"
DOMAIN="${DOMAIN:-vault.emicolabs.com}"
SERVER_URL="${SERVER_URL:-https://${DOMAIN}}"
TLS_HOSTS="${TLS_HOSTS:-${DOMAIN},${PI_HOST}}"

if [[ -z "$PI_HOST" ]]; then
  echo "Usage: PI_HOST=<host-or-ip> [PI_USER=jfelix] [DOMAIN=vault.emicolabs.com] [SSH_KEY=~/.ssh/id_ed25519] $0" >&2
  exit 1
fi

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o BatchMode=yes)
if [[ -n "$SSH_KEY" ]]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

TARGET="${PI_USER}@${PI_HOST}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Detecting target architecture on ${TARGET}..."
REMOTE_ARCH="$(ssh "${SSH_OPTS[@]}" "$TARGET" "uname -m")"
case "$REMOTE_ARCH" in
  aarch64|arm64)
    SERVER_BIN="dist/vault-server-linux-arm64"
    MAKE_TARGET="server-arm64"
    ;;
  armv7l|armv6l)
    SERVER_BIN="dist/vault-server-linux-armv7"
    MAKE_TARGET="server-armv7"
    ;;
  x86_64|amd64)
    SERVER_BIN="dist/vault-server"
    MAKE_TARGET="server"
    ;;
  *)
    echo "Unsupported remote architecture: ${REMOTE_ARCH}" >&2
    exit 1
    ;;
esac
echo "    Detected ${REMOTE_ARCH} -> building ${MAKE_TARGET}"

echo "==> Building embedded Web UI..."
make web

echo "==> Cross-compiling vault-server (${MAKE_TARGET})..."
make "$MAKE_TARGET"

echo "==> Cross-compiling standalone offline vault-cli binaries..."
make cli

echo "==> Uploading binaries and deployment configs to ${TARGET}..."
ssh "${SSH_OPTS[@]}" "$TARGET" "mkdir -p /tmp/vault-deploy/cli /tmp/vault-deploy/android"
scp "${SSH_OPTS[@]}" "$SERVER_BIN" "${TARGET}:/tmp/vault-deploy/vault-server"
scp "${SSH_OPTS[@]}" dist/cli/vault-cli-* "${TARGET}:/tmp/vault-deploy/cli/"
if [[ -f dist/android/vault-android.apk ]]; then
  scp "${SSH_OPTS[@]}" dist/android/vault-android.apk "${TARGET}:/tmp/vault-deploy/android/vault-android.apk"
fi
scp "${SSH_OPTS[@]}" deploy/vault.service "${TARGET}:/tmp/vault-deploy/vault.service"
scp "${SSH_OPTS[@]}" deploy/nginx-vault.conf "${TARGET}:/tmp/vault-deploy/nginx-vault.conf"

echo "==> Installing Vault service, Truster-CA-signed TLS, BIND9 DNS zone, and nginx proxy on ${PI_HOST}..."
ssh "${SSH_OPTS[@]}" "$TARGET" bash -s -- "$DOMAIN" "$SERVER_URL" "$TLS_HOSTS" "$SERVER_PORT" "$PI_HOST" <<'REMOTE'
set -euo pipefail
DOMAIN="$1"
SERVER_URL="$2"
TLS_HOSTS="$3"
SERVER_PORT="$4"
PI_HOST="$5"

if ! id -u vault >/dev/null 2>&1; then
  sudo useradd --system --home-dir /var/lib/vault --shell /usr/sbin/nologin vault
fi

sudo mkdir -p /var/lib/vault/storage /var/lib/vault/cli /var/lib/vault/android /var/lib/vault/tls /etc/vault
sudo install -m 0755 /tmp/vault-deploy/vault-server /usr/local/bin/vault-server
sudo install -m 0755 /tmp/vault-deploy/cli/vault-cli-* /var/lib/vault/cli/
if [[ -f /tmp/vault-deploy/android/vault-android.apk ]]; then
  sudo install -m 0644 /tmp/vault-deploy/android/vault-android.apk /var/lib/vault/android/vault-android.apk
fi

# Issue an ECDSA P-256 TLS certificate signed by Truster Internal Root CA if present (trusted across fleet!)
if ! sudo test -f /var/lib/vault/tls/server.crt && sudo test -f /var/lib/truster/tls/ca.crt && sudo test -f /var/lib/truster/tls/ca.key; then
  echo "==> Signing TLS certificate for ${DOMAIN} with Truster Internal Root CA..."
  TMP_TLS="$(mktemp -d)"
  trap 'rm -rf "$TMP_TLS"' EXIT
  HOST_NAME="$(hostname -s || echo localhost)"
  cat > "${TMP_TLS}/san.cnf" <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
O = Vault Zero-Knowledge Storage
CN = ${DOMAIN}

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${DOMAIN}, DNS:localhost, DNS:${HOST_NAME}, IP:127.0.0.1, IP:::1, IP:${PI_HOST}
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "${TMP_TLS}/server.key"
  openssl req -new -key "${TMP_TLS}/server.key" -out "${TMP_TLS}/server.csr" -config "${TMP_TLS}/san.cnf"
  sudo openssl x509 -req \
    -in "${TMP_TLS}/server.csr" \
    -CA /var/lib/truster/tls/ca.crt \
    -CAkey /var/lib/truster/tls/ca.key \
    -CAcreateserial \
    -CAserial "${TMP_TLS}/ca.srl" \
    -out "${TMP_TLS}/leaf.crt" \
    -days 825 \
    -sha256 \
    -extensions v3_req \
    -extfile "${TMP_TLS}/san.cnf"
  sudo cp /var/lib/truster/tls/ca.crt "${TMP_TLS}/ca.crt"
  cat "${TMP_TLS}/leaf.crt" "${TMP_TLS}/ca.crt" > "${TMP_TLS}/fullchain.crt"
  openssl verify -CAfile "${TMP_TLS}/ca.crt" "${TMP_TLS}/leaf.crt"
  sudo install -m 0644 -o vault -g vault "${TMP_TLS}/fullchain.crt" /var/lib/vault/tls/server.crt
  sudo install -m 0600 -o vault -g vault "${TMP_TLS}/server.key" /var/lib/vault/tls/server.key
fi

sudo chown -R vault:vault /var/lib/vault
sudo chmod 0700 /var/lib/vault /var/lib/vault/storage /var/lib/vault/tls

# Install hardened systemd unit
sed -e "s|https://vault.emicolabs.com|${SERVER_URL}|g" \
    -e "s|--rp-id vault.emicolabs.com|--rp-id ${DOMAIN}|g" \
    -e "s|--tls-hosts vault.emicolabs.com|--tls-hosts ${TLS_HOSTS}|g" \
    -e "s|:8445|:${SERVER_PORT}|g" \
  /tmp/vault-deploy/vault.service | sudo tee /etc/systemd/system/vault.service >/dev/null

sudo systemctl daemon-reload
sudo systemctl enable vault.service
sudo systemctl restart vault.service

# Wait briefly for TLS cert if auto-generated by vault-server
for _ in $(seq 1 20); do
  if sudo test -f /var/lib/vault/tls/server.crt; then
    break
  fi
  sleep 0.25
done

# Configure BIND9 primary zone for ${DOMAIN} if BIND9 is present and zone doesn't exist yet
if [[ -d /etc/bind/zones ]] && ! sudo grep -q "zone \"${DOMAIN}\"" /etc/bind/named.conf.local; then
  echo "==> Creating BIND9 primary zone for ${DOMAIN} -> ${PI_HOST}..."
  ZONE_FILE="/etc/bind/zones/db.${DOMAIN}"
  SERIAL="$(date +%Y%m%d)01"
  BASE_DOMAIN="${DOMAIN#*.}"
  sudo tee "$ZONE_FILE" >/dev/null <<EOF
\$TTL    604800
@       IN      SOA     ns1.${DOMAIN}. admin.${BASE_DOMAIN}. (
                        ${SERIAL}      ; Serial (YYYYMMDDnn)
                            604800      ; Refresh
                             86400      ; Retry
                           2419200      ; Expire
                            604800 )    ; Negative Cache TTL
;
; Name server records
@       IN      NS      ns1.${DOMAIN}.

; Host A records
ns1     IN      A       ${PI_HOST}
@       IN      A       ${PI_HOST}
EOF
  if id -u truster >/dev/null 2>&1 && getent group bind >/dev/null 2>&1; then
    sudo chown truster:bind "$ZONE_FILE"
    sudo chmod 0664 "$ZONE_FILE"
  fi
  sudo named-checkzone "$DOMAIN" "$ZONE_FILE"
  sudo tee -a /etc/bind/named.conf.local >/dev/null <<EOF

zone "${DOMAIN}" {
    type primary;
    file "${ZONE_FILE}";
    allow-transfer { none; };
};
EOF
  sudo named-checkconf
  sudo rndc reload
fi

# Configure nginx reverse proxy site
if [[ -d /etc/nginx/sites-available ]]; then
  echo "==> Configuring nginx reverse proxy for ${DOMAIN}..."
  sed -e "s|vault.emicolabs.com|${DOMAIN}|g" \
      -e "s|:8445|:${SERVER_PORT}|g" \
    /tmp/vault-deploy/nginx-vault.conf | sudo tee "/etc/nginx/sites-available/${DOMAIN}" >/dev/null
  sudo ln -sf "/etc/nginx/sites-available/${DOMAIN}" "/etc/nginx/sites-enabled/${DOMAIN}"
  sudo nginx -t
  sudo systemctl reload nginx
fi

rm -rf /tmp/vault-deploy

sleep 1
sudo systemctl --no-pager --lines=12 status vault.service || true
REMOTE

echo ""
echo "==> Vault deployed successfully! Access at ${SERVER_URL}"
