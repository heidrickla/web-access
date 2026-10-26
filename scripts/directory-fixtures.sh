#!/usr/bin/env bash
# A domain controller's certificate chain for src/directory.rs's tests: a root CA that is in no
# certificate store, an intermediate, and a server certificate for localhost, 127.0.0.1 and ::1.
# Needs openssl. The CA keys are thrown away: a rerun makes new keys and replaces every fixture.
set -euo pipefail
# Git Bash would rewrite the -subj values as Windows paths.
export MSYS2_ARG_CONV_EXCL='/CN'
out="$(cd "$(dirname "$0")/.." && pwd)/tests/fixtures"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

cat > "$work/ext.cnf" <<'EOF'
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1, IP:::1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

key "$work/root.key"
openssl req -x509 -new -key "$work/root.key" -sha256 -days 36500 \
  -subj "/CN=web-access directory test root" \
  -config "$work/ext.cnf" -extensions root -out "$out/dc-root.pem"

key "$work/int.key"
openssl req -new -key "$work/int.key" -subj "/CN=web-access directory test intermediate" -out "$work/int.csr"
openssl x509 -req -in "$work/int.csr" -CA "$out/dc-root.pem" -CAkey "$work/root.key" -CAserial "$work/root.srl" -CAcreateserial \
  -sha256 -days 36500 -extfile "$work/ext.cnf" -extensions intermediate -out "$out/dc-intermediate.pem" 2>/dev/null

key "$out/dc-server-key.pem"
openssl req -new -key "$out/dc-server-key.pem" -subj "/CN=localhost" -out "$work/server.csr"
openssl x509 -req -in "$work/server.csr" -CA "$out/dc-intermediate.pem" -CAkey "$work/int.key" -CAserial "$work/int.srl" \
  -CAcreateserial -sha256 -days 36500 -extfile "$work/ext.cnf" -extensions server \
  -out "$out/dc-server-cert.pem" 2>/dev/null
