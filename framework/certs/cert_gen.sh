#!/usr/bin/env bash
set -euo pipefail

OUTDIR="$(cd "$(dirname "$0")" && pwd)/out"
mkdir -p "$OUTDIR"

# --- CA (root of trust, never used directly for TLS) ---
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$OUTDIR/ca.key" -out "$OUTDIR/ca.pem" \
  -days 3650 -nodes \
  -subj "/CN=portal-ca"

# --- Server ext (SAN controls what SNI values are accepted) ---
cat > "$OUTDIR/server_ext.cnf" << 'EOF'
[v3_req]
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,DNS:portal.test,IP:127.0.0.1
EOF

# --- Client ext ---
cat > "$OUTDIR/client_ext.cnf" << 'EOF'
[v3_req]
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=DNS:client
EOF

# --- Server cert ---
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$OUTDIR/server.key" -out "$OUTDIR/server.csr" \
  -nodes \
  -subj "/CN=portal-server"

openssl x509 -req \
  -in "$OUTDIR/server.csr" \
  -CA "$OUTDIR/ca.pem" -CAkey "$OUTDIR/ca.key" \
  -CAcreateserial \
  -out "$OUTDIR/server.pem" \
  -days 3650 \
  -extensions v3_req \
  -extfile "$OUTDIR/server_ext.cnf"

# --- Client cert ---
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$OUTDIR/client.key" -out "$OUTDIR/client.csr" \
  -nodes \
  -subj "/CN=portal-client"

openssl x509 -req \
  -in "$OUTDIR/client.csr" \
  -CA "$OUTDIR/ca.pem" -CAkey "$OUTDIR/ca.key" \
  -CAcreateserial \
  -out "$OUTDIR/client.pem" \
  -days 3650 \
  -extensions v3_req \
  -extfile "$OUTDIR/client_ext.cnf"

# --- Convert to DER (portal uses SSL_FILETYPE_ASN1) ---
openssl x509 -in "$OUTDIR/server.pem" -outform der -out "$OUTDIR/server.crt.der"
openssl ec   -in "$OUTDIR/server.key" -outform der -out "$OUTDIR/server.key.der" 2>/dev/null

openssl x509 -in "$OUTDIR/client.pem" -outform der -out "$OUTDIR/client.crt.der"
openssl ec   -in "$OUTDIR/client.key" -outform der -out "$OUTDIR/client.key.der" 2>/dev/null

openssl x509 -in "$OUTDIR/ca.pem" -outform der -out "$OUTDIR/ca.crt.der"

# --- SPKI SHA-256 hash (for cert pinning) ---
openssl x509 -in "$OUTDIR/server.pem" -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary > "$OUTDIR/server.spki.sha256"

openssl x509 -in "$OUTDIR/client.pem" -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary > "$OUTDIR/client.spki.sha256"

# --- Cleanup intermediates ---
rm -f "$OUTDIR"/*.csr "$OUTDIR"/*.cnf "$OUTDIR"/*.srl

echo ""
echo "Generated in $OUTDIR:"
echo "  ca.pem / ca.crt.der                 — CA root of trust"
echo "  server.pem / server.crt.der         — server cert (SAN: localhost, portal.test, 127.0.0.1)"
echo "  server.key / server.key.der         — server private key"
echo "  client.pem / client.crt.der         — client cert"
echo "  client.key / client.key.der         — client private key"
echo "  server.spki.sha256                  — server SPKI pin (32 bytes)"
echo "  client.spki.sha256                  — client SPKI pin (32 bytes)"
echo ""
echo "SNI testing:"
echo "  With SNI:    use 'localhost' or 'portal.test' — matches server SAN"
echo "  Without SNI: skip wolfSSL_UseSNI call — handshake still works"
