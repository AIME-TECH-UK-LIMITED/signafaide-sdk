#!/bin/sh
# The RFC 3161 test fixtures of spec 1.4 (SPEC §4.1): a local test time-stamping authority made
# with OpenSSL, and its time-stamp tokens over the anchor_hash of the vectors' anchor 1
# (4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b). Everything is synthetic
# and made fresh on each run: the private keys stay in a temporary folder and are deleted, so only
# certificates and tokens are committed. Rerunning it changes every file here, and the vectors
# must then be made again (cargo run --bin gen-vectors in core/).
#
# Made with OpenSSL 3.0.13 on 2026-12-15:  sh spec/tsa/make.sh
set -eu
cd "$(dirname "$0")"
ANCHOR=4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b
OTHER=$(printf 'another anchor' | openssl dgst -sha256 -r | cut -d' ' -f1)
K=$(mktemp -d)
trap 'rm -rf "$K"' EXIT

cat > "$K/ext.cnf" <<'X'
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
X
cat > "$K/ts.cnf" <<'X'
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = $ENV::K/serial
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = $ENV::ESS
X
echo 01 > "$K/serial"
export K

issue() {  # name, key file, subject, issuer cert, issuer key, extensions section, serial
  openssl req -new -key "$2" -subj "$3" -out "$K/$1.csr"
  openssl x509 -req -in "$K/$1.csr" -CA "$4" -CAkey "$5" -set_serial "$7" -days 7300 -sha256 \
    -extfile "$K/ext.cnf" -extensions "$6" -out "$1.pem"
}
token() {  # out, digest, signer cert, signer key, chain file, ESS alg
  openssl ts -query -digest "$2" -sha256 -cert -no_nonce -out "$K/q.tsq"
  ESS=$6 openssl ts -reply -config "$K/ts.cnf" -queryfile "$K/q.tsq" -signer "$3" -inkey "$4" \
    -chain "$5" -token_out -out "$1"
}

# RSA: a root, an intermediate CA and the TSA's certificate (RSA 2048, SHA-256, ESSCertIDv2).
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$K/root-rsa.key" 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$K/inter-rsa.key" 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$K/tsa-rsa.key" 2>/dev/null
openssl req -new -x509 -key "$K/root-rsa.key" -subj "/CN=signafAIde Test TSA Root RSA" -days 7300 -sha256 \
  -config "$K/ext.cnf" -extensions ca -out root-rsa.pem
issue inter-rsa "$K/inter-rsa.key" "/CN=signafAIde Test TSA Intermediate RSA" root-rsa.pem "$K/root-rsa.key" ca 2
issue tsa-rsa "$K/tsa-rsa.key" "/CN=signafAIde Test TSA RSA" inter-rsa.pem "$K/inter-rsa.key" tsa 3
cat inter-rsa.pem > "$K/chain-rsa.pem"
token rsa.tsr "$ANCHOR" tsa-rsa.pem "$K/tsa-rsa.key" "$K/chain-rsa.pem" sha256
token rsa-other-anchor.tsr "$OTHER" tsa-rsa.pem "$K/tsa-rsa.key" "$K/chain-rsa.pem" sha256

# ECDSA: a P-384 root and the TSA's P-256 certificate, signed directly by the root (ESSCertID, SHA-1).
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$K/root-ec.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$K/tsa-ec.key"
openssl req -new -x509 -key "$K/root-ec.key" -subj "/CN=signafAIde Test TSA Root EC" -days 7300 -sha384 \
  -config "$K/ext.cnf" -extensions ca -out root-ec.pem
issue tsa-ec "$K/tsa-ec.key" "/CN=signafAIde Test TSA EC" root-ec.pem "$K/root-ec.key" tsa 4
cat tsa-ec.pem > "$K/chain-ec.pem"
token ec.tsr "$ANCHOR" tsa-ec.pem "$K/tsa-ec.key" "$K/chain-ec.pem" sha1

# A root the tokens do not chain to.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$K/other.key"
openssl req -new -x509 -key "$K/other.key" -subj "/CN=signafAIde Test Unrelated Root" -days 7300 -sha256 \
  -config "$K/ext.cnf" -extensions ca -out other-root.pem

# OpenSSL's own verifier accepts the tokens (and refuses the one over another digest).
openssl ts -verify -digest "$ANCHOR" -token_in -in rsa.tsr -CAfile root-rsa.pem -untrusted inter-rsa.pem
openssl ts -verify -digest "$ANCHOR" -token_in -in ec.tsr -CAfile root-ec.pem
! openssl ts -verify -digest "$ANCHOR" -token_in -in rsa-other-anchor.tsr -CAfile root-rsa.pem -untrusted inter-rsa.pem 2>/dev/null
