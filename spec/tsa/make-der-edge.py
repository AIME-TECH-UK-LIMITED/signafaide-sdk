"""Signed RFC 3161 fixtures of spec 1.4 (§4.1) that OpenSSL cannot make: tokens whose DER breaks a
rule of the token's form in a place no signature covers, or that a verifier must stop reading.
Each is over the vectors' anchor 1 and chains to der-edge-root.pem; fresh synthetic keys on each
run, none kept. Rerunning it changes only the der-edge-* files; the vectors must then be made
again (cargo run --bin gen-vectors in core/).

    der-edge-outer-alg.tsr        the intermediate's outer signatureAlgorithm is not DER
    der-edge-tstinfo-extra.tsr    the TSTInfo has a field after its last one
    der-edge-feb31.tsr            the signer certificate's notBefore is 31 February
    der-edge-ext-trailing.tsr     the signer certificate's extensions wrapper has bytes after them
    der-edge-cap.tsr              a chain whose walk needs more than 16 certificate signatures

Made with Python 3.12 and cryptography on 2026-12-16:  python3 spec/tsa/make-der-edge.py
"""

import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from der import (  # noqa: E402
    RsaKey, alg, b64, bc, ca_exts, ctx, ext, int_, make_cert, name, null, seq, token, tsa_exts, tstinfo, L,
)
from cryptography.hazmat.primitives.asymmetric import rsa as crsa  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def write(name_, der):
    with open(os.path.join(HERE, name_), "wb") as f:
        f.write(der)


def body(t):
    """The body of a DER element (its tag and length dropped)."""
    n = t[1]
    return t[2 + (n & 0x7F):] if n & 0x80 else t[2:]


rk, ik, tk = RsaKey.gen(2048), RsaKey.gen(2048), RsaKey.gen(2048)
root = make_cert("signafAIde Test DER Edge Root", rk, serial=1, exts=ca_exts(rk.spki()))
inter = make_cert("signafAIde Test DER Edge Intermediate", ik, issuer=root, serial=2, exts=ca_exts(ik.spki()))
tsa = make_cert("signafAIde Test DER Edge TSA", tk, issuer=inter, serial=3, exts=tsa_exts(tk.spki()))
with open(os.path.join(HERE, "der-edge-root.pem"), "w") as f:
    f.write("-----BEGIN CERTIFICATE-----\n" + b64(root.der) + "\n-----END CERTIFICATE-----\n")

# The intermediate's outer signatureAlgorithm (outside every signature): an OID whose length runs
# past its end. Same length, so nothing else moves.
good = alg("rsa256", "null")
i = inter.der.rfind(good)
bad = bytes([0x30, len(good) - 2, 0x06, 0x7F]) + good[4:]
write("der-edge-outer-alg.tsr", token(tsa, certs=[tsa, inter.der[:i] + bad + inter.der[i + len(good):]], signer_serial=3))

# An INTEGER after the nonce, where only tsa [0] and extensions [1] may follow.
write("der-edge-tstinfo-extra.tsr", token(tsa, certs=[tsa, inter], signer_serial=3, tst=tstinfo(extra=int_(1))))

# A signer certificate valid from 31 February.
feb = make_cert("signafAIde Test DER Edge TSA", tk, issuer=inter, serial=3, nb="20260231000000Z", exts=tsa_exts(tk.spki()))
write("der-edge-feb31.tsr", token(feb, certs=[feb, inter], signer_serial=3))

# A NULL after the extensions SEQUENCE, inside their [3] wrapper (signed: the TBS is rebuilt).
exts = tsa_exts(tk.spki())
old = ctx(3, seq(*exts))
new = ctx(3, seq(*exts) + null())


def hook(tbs):
    b = body(tbs)
    assert b.count(old) == 1
    return seq(b.replace(old, new))


trail = make_cert("signafAIde Test DER Edge TSA", tk, issuer=inter, serial=3, exts=exts, tbs_hook=hook)
write("der-edge-ext-trailing.tsr", token(trail, certs=[trail, inter], signer_serial=3))

# Many would-be issuers named X with 8192-bit keys and public exponent 2^33 - 1 (the dearest key a
# verifier takes), none of which signed anything, then a chain of 7 that leads nowhere: the walk
# needs more than 16 certificate signatures and stops.
E = (1 << 33) - 1
while True:
    pn = crsa.generate_private_key(65537, 8192).private_numbers()
    lam = math.lcm(pn.p - 1, pn.q - 1)
    if math.gcd(E, lam) == 1:
        break
K = RsaKey(pn.p * pn.q, E, pow(E, -1, lam))
X = name("X")


class Issuer:
    subject, key = X, K


cap_tsa = make_cert("signafAIde Test DER Edge TSA Cap", K, issuer=Issuer, serial=3, exts=tsa_exts(K.spki()))
chain = [make_cert("X", K, issuer=Issuer, subject=X, serial=100 + j, exts=[ext("bc", True, bc(True))]) for j in range(7)]
rng = random.Random(7)
decoys, size = [], len(cap_tsa.der) + sum(len(c.der) for c in chain) + 3000
while size < 65536 - 1300:
    n = rng.getrandbits(8192) | (1 << 8191) | 1
    d = make_cert("X", RsaKey(n, E), issuer=Issuer, subject=X, serial=1000 + len(decoys), exts=[ext("bc", True, bc(True))], sig_override=b"\x01")
    decoys.append(d)
    size += len(d.der)
write("der-edge-cap.tsr", token(cap_tsa, certs=[cap_tsa] + decoys + chain, signer_serial=3))
print("wrote der-edge-*.tsr and der-edge-root.pem;", len(decoys), "decoys")
_ = L
