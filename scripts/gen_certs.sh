#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="${1:-certs}"
PRIMARY_HOST="${PRIMARY_HOST:-exp-primary.vsi.technology}"
ALT_HOST="${ALT_HOST:-exp-alt.vsi.technology}"
SERVER_IP="${SERVER_IP:-129.159.229.155}"

mkdir -p "$CERT_DIR"
umask 077

echo "[1/4] Generating Local Root CA (ECDSA P-256)..."
openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/ca.key"
chmod 600 "$CERT_DIR/ca.key"
openssl req -x509 -new -key "$CERT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=SNI-Experiment-Local-CA" \
  -out "$CERT_DIR/ca.crt"
chmod 644 "$CERT_DIR/ca.crt"

sign_server_cert() {
  local name="$1"
  local san="$2"

  echo "[+] Generating server key & cert for $name ($san)..."
  openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/${name}.key"
  chmod 600 "$CERT_DIR/${name}.key"

  openssl req -new -key "$CERT_DIR/${name}.key" \
    -subj "/CN=${name}.vsi.technology" \
    -out "$CERT_DIR/${name}.csr"

  cat > "$CERT_DIR/${name}.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san}
EOF

  openssl x509 -req -in "$CERT_DIR/${name}.csr" \
    -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -out "$CERT_DIR/${name}.crt" -days 90 -sha256 \
    -extfile "$CERT_DIR/${name}.ext"
  chmod 644 "$CERT_DIR/${name}.crt"
}

echo "[2/4] Signing primary server certificate..."
sign_server_cert "primary" "DNS:${PRIMARY_HOST},IP:${SERVER_IP},IP:127.0.0.1"

echo "[3/4] Signing alt server certificate..."
sign_server_cert "alt" "DNS:${ALT_HOST}"

echo "[4/4] Verifying certificate chain..."
openssl verify -CAfile "$CERT_DIR/ca.crt" "$CERT_DIR/primary.crt"
openssl verify -CAfile "$CERT_DIR/ca.crt" "$CERT_DIR/alt.crt"

echo "Done. Certificates written to $CERT_DIR/"
