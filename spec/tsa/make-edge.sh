#!/bin/sh
# Edge-case RFC 3161 fixtures of spec 1.4 (SPEC §4.1), beside the ones make.sh makes: tokens a
# verifier must not verify, and one the witness accepts, each over the anchor_hash of the
# vectors' anchor 1 and each with a nonce (so the witness's checks can be tested on them too).
# Self-contained, with its own synthetic test root: rerunning it changes only the edge-*
# files, and the vectors must then be made again (cargo run --bin gen-vectors in core/).
#
#   edge-root.pem       an RSA test root (a CA with keyCertSign)
#   edge-ok.tsr         a TSA's RSA certificate from edge-root: verifies, and the witness takes it
#   edge-bigexp.tsr     a TSA's RSA key with public exponent 2^33 + 1: no verifier uses it (§4.1)
#   edge-critical.tsr   a TSA's certificate with a critical extension no verifier knows
#   edge-p521.tsr       a TSA's ECDSA P-521 key: not an algorithm of §4.1
#   edge-nokcs-root.pem a root whose keyUsage has no keyCertSign, and
#   edge-nokcs.tsr      a TSA's certificate it issued: it is not an issuer (RFC 5280 §6.1.4 (n))
#
# Made with OpenSSL 3.0.13 on 2026-12-15:  sh spec/tsa/make-edge.sh
set -eu
cd "$(dirname "$0")"
ANCHOR=4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b
K=$(mktemp -d)
trap 'rm -rf "$K"' EXIT

cat > "$K/ext.cnf" <<'X'
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ca_nokcs]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,cRLSign
subjectKeyIdentifier = hash
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa_critical]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
1.3.6.1.4.1.99999.2 = critical,DER:05:00
X
cat > "$K/ts.cnf" <<'X'
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = $ENV::K/serial
signer_digest = $ENV::DIG
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
X
echo 01 > "$K/serial"
export K

root() {  # out, key, subject, extensions section
  openssl req -new -x509 -key "$2" -subj "$3" -days 7300 -sha256 -config "$K/ext.cnf" -extensions "$4" -out "$1"
}
issue() {  # out, key, subject, issuer cert, issuer key, extensions section, serial
  openssl req -new -key "$2" -subj "$3" -out "$K/csr"
  openssl x509 -req -in "$K/csr" -CA "$4" -CAkey "$5" -set_serial "$7" -days 7300 -sha256 \
    -extfile "$K/ext.cnf" -extensions "$6" -out "$1"
}
token() {  # out, signer cert, signer key, signer digest (a fresh random nonce in every request)
  openssl ts -query -digest "$ANCHOR" -sha256 -cert -out "$K/q.tsq"
  DIG=$4 openssl ts -reply -config "$K/ts.cnf" -queryfile "$K/q.tsq" -signer "$2" -inkey "$3" \
    -chain "$2" -token_out -out "$1"
}
rsa() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 "$@" 2>/dev/null; }

rsa -out "$K/root.key"
root edge-root.pem "$K/root.key" "/CN=signafAIde Test TSA Edge Root" ca

rsa -out "$K/ok.key"
issue "$K/ok.pem" "$K/ok.key" "/CN=signafAIde Test TSA Edge" edge-root.pem "$K/root.key" tsa 2
token edge-ok.tsr "$K/ok.pem" "$K/ok.key" sha256

rsa -pkeyopt rsa_keygen_pubexp:8589934593 -out "$K/bigexp.key"
issue "$K/bigexp.pem" "$K/bigexp.key" "/CN=signafAIde Test TSA Big Exponent" edge-root.pem "$K/root.key" tsa 3
token edge-bigexp.tsr "$K/bigexp.pem" "$K/bigexp.key" sha256

rsa -out "$K/critical.key"
issue "$K/critical.pem" "$K/critical.key" "/CN=signafAIde Test TSA Critical Extension" edge-root.pem "$K/root.key" tsa_critical 4
token edge-critical.tsr "$K/critical.pem" "$K/critical.key" sha256

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out "$K/p521.key"
issue "$K/p521.pem" "$K/p521.key" "/CN=signafAIde Test TSA P-521" edge-root.pem "$K/root.key" tsa 5
token edge-p521.tsr "$K/p521.pem" "$K/p521.key" sha512

rsa -out "$K/nokcs-root.key"
root edge-nokcs-root.pem "$K/nokcs-root.key" "/CN=signafAIde Test TSA Root Without keyCertSign" ca_nokcs
rsa -out "$K/nokcs.key"
issue "$K/nokcs.pem" "$K/nokcs.key" "/CN=signafAIde Test TSA Under A Non-Issuer" edge-nokcs-root.pem "$K/nokcs-root.key" tsa 6
token edge-nokcs.tsr "$K/nokcs.pem" "$K/nokcs.key" sha256

# OpenSSL's own verifier: it takes the good token and the P-521 one, refuses the certificate
# with an unknown critical extension and the chain through a root without keyCertSign.
openssl ts -verify -digest "$ANCHOR" -token_in -in edge-ok.tsr -CAfile edge-root.pem
openssl ts -verify -digest "$ANCHOR" -token_in -in edge-p521.tsr -CAfile edge-root.pem
! openssl ts -verify -digest "$ANCHOR" -token_in -in edge-critical.tsr -CAfile edge-root.pem 2>/dev/null
! openssl ts -verify -digest "$ANCHOR" -token_in -in edge-nokcs.tsr -CAfile edge-nokcs-root.pem 2>/dev/null
