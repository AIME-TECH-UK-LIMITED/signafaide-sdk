"""A minimal DER builder and test PKI for adversarial RFC 3161 tokens (spec 1.4 §4.1): used by make-der-edge.py.
Synthetic keys only, made fresh on each run; no private key is kept."""
import hashlib, base64, datetime, os, random
from cryptography.hazmat.primitives.asymmetric import rsa, ec, utils as ecutils
from cryptography.hazmat.primitives import hashes, serialization

def L(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def tlv(tag, body):
    return bytes([tag]) + L(len(body)) + body

def seq(*xs): return tlv(0x30, b"".join(xs))
def set_(*xs): return tlv(0x31, b"".join(xs))
def octets(b): return tlv(0x04, b)
def null(): return b"\x05\x00"
def boolean(v): return tlv(0x01, b"\xff" if v else b"\x00")
def ctx(n, body, constructed=True): return tlv((0xa0 if constructed else 0x80) | n, body)

def int_(n):
    if isinstance(n, bytes):
        return tlv(0x02, n)
    if n == 0:
        return tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return tlv(0x02, b)

def oid_body(d):
    a = [int(x) for x in d.split(".")]
    out = []
    for v in [a[0] * 40 + a[1]] + a[2:]:
        ch = [v & 0x7f]; v >>= 7
        while v:
            ch.append(0x80 | (v & 0x7f)); v >>= 7
        out += reversed(ch)
    return bytes(out)

def oid(d): return tlv(0x06, oid_body(d))
def bits(b, unused=0): return tlv(0x03, bytes([unused]) + b)
def gtime(s): return tlv(0x18, s.encode("latin1") if isinstance(s, str) else s)
def utime(s): return tlv(0x17, s.encode("latin1") if isinstance(s, str) else s)
def utf8(s): return tlv(0x0c, s.encode())

OID = dict(
    sha1="1.3.14.3.2.26", sha256="2.16.840.1.101.3.4.2.1", sha384="2.16.840.1.101.3.4.2.2",
    sha512="2.16.840.1.101.3.4.2.3", rsa="1.2.840.113549.1.1.1", rsa256="1.2.840.113549.1.1.11",
    rsa384="1.2.840.113549.1.1.12", rsa512="1.2.840.113549.1.1.13", ecdsa256="1.2.840.10045.4.3.2",
    ecdsa384="1.2.840.10045.4.3.3", ecdsa512="1.2.840.10045.4.3.4", ecpub="1.2.840.10045.2.1",
    p256="1.2.840.10045.3.1.7", p384="1.3.132.0.34", p521="1.3.132.0.35",
    signedData="1.2.840.113549.1.7.2", tstinfo="1.2.840.113549.1.9.16.1.4",
    contentType="1.2.840.113549.1.9.3", messageDigest="1.2.840.113549.1.9.4",
    signingCert="1.2.840.113549.1.9.16.2.12", signingCertV2="1.2.840.113549.1.9.16.2.47",
    eku="2.5.29.37", ts="1.3.6.1.5.5.7.3.8", bc="2.5.29.19", ku="2.5.29.15", ski="2.5.29.14",
    aki="2.5.29.35", cn="2.5.4.3", anyeku="2.5.29.37.0", codesign="1.3.6.1.5.5.7.3.3",
    policy="1.3.6.1.4.1.99999.1", nameconstraints="2.5.29.30",
)
H = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

def name(cn): return seq(set_(seq(oid(OID["cn"]), utf8(cn))))

def alg(o, params="absent"):
    if params == "absent":
        return seq(oid(OID.get(o, o)))
    if params == "null":
        return seq(oid(OID.get(o, o)), null())
    return seq(oid(OID.get(o, o)), params)

# ---- keys -------------------------------------------------------------------------------
class RsaKey:
    """Raw RSA, any odd e, any n (even included, via CRT)."""
    def __init__(self, n, e, d=None, signer=None):
        self.n, self.e, self.d, self.signer = n, e, d, signer
    @classmethod
    def gen(cls, bits=2048, e=65537):
        k = rsa.generate_private_key(65537, bits)
        pn = k.private_numbers()
        p, q = pn.p, pn.q
        lam = (p - 1) * (q - 1)
        d = pow(e, -1, lam)
        return cls(p * q, e, d)
    def spki(self, nbytes=None, ebytes=None, alg_params="null"):
        nb = nbytes if nbytes is not None else self.n.to_bytes((self.n.bit_length() + 8) // 8, "big")
        eb = ebytes if ebytes is not None else self.e.to_bytes((self.e.bit_length() + 8) // 8, "big")
        return seq(alg("rsa", alg_params), bits(seq(tlv(0x02, nb), tlv(0x02, eb))))
    def k(self): return (self.n.bit_length() + 7) // 8
    def sign_hash(self, h, hashed):
        k = self.k()
        t = PREFIX[h] + hashed
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        m = int.from_bytes(em, "big")
        s = self.signer(m) if self.signer else pow(m, self.d, self.n)
        return s.to_bytes(k, "big")

class EcKey:
    def __init__(self, curve="p256"):
        self.curve = curve
        self.k = ec.generate_private_key(ec.SECP256R1() if curve == "p256" else ec.SECP384R1())
    def point(self, compressed=False):
        return self.k.public_key().public_bytes(serialization.Encoding.X962,
            serialization.PublicFormat.CompressedPoint if compressed else serialization.PublicFormat.UncompressedPoint)
    def spki(self, compressed=False, point=None):
        return seq(seq(oid(OID["ecpub"]), oid(OID[self.curve])), bits(point if point is not None else self.point(compressed)))
    def sign_hash(self, h, hashed):
        return self.k.sign(hashed, ec.ECDSA(ecutils.Prehashed({"sha1": hashes.SHA1(), "sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[h])))

def sigalg_for(key, h, params=None):
    if isinstance(key, RsaKey):
        return alg("rsa" + h[3:], "null" if params is None else params)
    return alg("ecdsa" + h[3:], "absent" if params is None else params)

# ---- certificates ---------------------------------------------------------------------------
def ext(o, critical, value):
    parts = [oid(OID.get(o, o))]
    if critical is True:
        parts.append(boolean(True))
    elif critical not in (None, False):
        parts.append(critical)  # raw BOOLEAN bytes
    parts.append(octets(value))
    return seq(*parts)

def bc(ca=True, raw=None): return raw if raw is not None else (seq(boolean(True)) if ca else seq())
def ku_certsign(): return bits(bytes([0x06]), 1)  # keyCertSign + cRLSign
def ku_digsig(): return bits(bytes([0x80]), 7)
def eku(*ps): return seq(*[oid(OID.get(p, p)) for p in ps])

def ski_of(spki): return hashlib.sha1(spki).digest()

class Cert:
    def __init__(self, der, key, subject, spki, ski):
        self.der, self.key, self.subject, self.spki, self.ski = der, key, subject, spki, ski

def make_cert(subject_cn, key, issuer=None, issuer_key=None, serial=2, nb="20250101000000Z", na="20450101000000Z",
              exts=None, sig_hash="sha256", spki=None, subject=None, sig_alg=None, sig_override=None, tbs_hook=None,
              version=True, nb_tag=0x18, na_tag=0x18):
    subject = subject if subject is not None else name(subject_cn)
    spki = spki if spki is not None else key.spki()
    iname = issuer.subject if issuer is not None else subject
    ikey = issuer_key if issuer_key is not None else (issuer.key if issuer is not None else key)
    sa = sig_alg if sig_alg is not None else sigalg_for(ikey, sig_hash)
    ext_list = exts if exts is not None else []
    parts = []
    if version:
        parts.append(ctx(0, int_(2)))
    parts += [int_(serial), sa, iname, seq(tlv(nb_tag, nb.encode() if isinstance(nb, str) else nb), tlv(na_tag, na.encode() if isinstance(na, str) else na)), subject, spki]
    if ext_list:
        parts.append(ctx(3, seq(*ext_list)))
    tbs = seq(*parts)
    if tbs_hook:
        tbs = tbs_hook(tbs)
    sig = sig_override if sig_override is not None else ikey.sign_hash(sig_hash, H[sig_hash](tbs).digest())
    der = seq(tbs, sa, bits(sig))
    return Cert(der, key, subject, spki, ski_of(spki))

def ca_exts(spki, extra=()):
    return [ext("bc", True, bc(True)), ext("ku", True, ku_certsign()), ext("ski", False, octets(ski_of(spki)))] + list(extra)

def tsa_exts(spki, ekus=("ts",), eku_critical=True, extra=()):
    e = [ext("bc", True, bc(False)), ext("ku", True, ku_digsig()), ext("ski", False, octets(ski_of(spki)))]
    if ekus is not None:
        e.append(ext("eku", eku_critical, eku(*ekus)))
    return e + list(extra)

# ---- token ----------------------------------------------------------------------------------
ANCHOR = bytes.fromhex("4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b")
CREATED = "2026-11-13T11:00:00.000Z"
CREATED_MS = int(datetime.datetime(2026, 11, 13, 11, tzinfo=datetime.timezone.utc).timestamp() * 1000)

def tstinfo(imprint=ANCHOR, imprint_alg=None, gen="20261113110500Z", version=1, nonce=12345, extra=b"",
            gen_tag=0x18, policy=OID["policy"], version_raw=None):
    ia = imprint_alg if imprint_alg is not None else alg("sha256", "null")
    v = int_(version) if version_raw is None else tlv(0x02, version_raw)
    parts = [v, oid(policy), seq(ia, octets(imprint)), int_(77), tlv(gen_tag, gen.encode("latin1") if isinstance(gen, str) else gen)]
    if nonce is not None:
        parts.append(int_(nonce))
    return seq(*parts) + extra if False else seq(*(parts + ([extra] if extra else [])))

def token(signer_cert, signer_key=None, certs=None, tst=None, digest="sha256", sig_hash=None, sig_alg=None,
          ess="v2", ess_alg=None, ess_hash=None, sid="issuer_serial", attrs_extra=(), attrs_override=None,
          md_override=None, ctype_override=None, signature_override=None, n_signers=1, econtent_wrap=None,
          sd_hook=None, ci_hook=None, signer_serial=2, signer_issuer=None, digest_alg_der=None):
    key = signer_key if signer_key is not None else signer_cert.key
    tst = tst if tst is not None else tstinfo()
    sig_hash = sig_hash or digest
    md = md_override if md_override is not None else H[digest](tst).digest()
    cert_hash_alg = ess_alg or ("sha1" if ess == "v1" else "sha256")
    ch = ess_hash if ess_hash is not None else H[cert_hash_alg](signer_cert.der).digest()
    if ess == "v1":
        sc = seq(seq(seq(octets(ch))))
        sc_attr = seq(oid(OID["signingCert"]), set_(sc))
    elif ess == "v2":
        inner = [] if ess_alg in (None, "sha256") else [alg(ess_alg, "absent")]
        sc = seq(seq(seq(*(inner + [octets(ch)]))))
        sc_attr = seq(oid(OID["signingCertV2"]), set_(sc))
    else:
        sc_attr = None
    attrs = [seq(oid(OID["contentType"]), set_(ctype_override if ctype_override is not None else oid(OID["tstinfo"]))),
             seq(oid(OID["messageDigest"]), set_(octets(md)))]
    if sc_attr is not None:
        attrs.append(sc_attr)
    attrs += list(attrs_extra)
    if attrs_override is not None:
        attrs = attrs_override
    # DER SET OF: sort encodings
    attrs_body = b"".join(sorted(attrs))
    signed_set = tlv(0x31, attrs_body)
    sa = sig_alg if sig_alg is not None else (
        alg("rsa", "null") if isinstance(key, RsaKey) else alg("ecdsa" + sig_hash[3:], "absent"))
    if isinstance(key, RsaKey) and sig_alg is None:
        sa = alg("rsa" + sig_hash[3:], "null")
    sig = signature_override if signature_override is not None else key.sign_hash(sig_hash, H[sig_hash](signed_set).digest())
    if sid == "issuer_serial":
        sid_der = seq(signer_issuer if signer_issuer is not None else signer_cert_issuer(signer_cert), int_(signer_serial))
    elif sid == "ski":
        sid_der = tlv(0x80, signer_cert.ski)
    else:
        sid_der = sid
    dalg = digest_alg_der if digest_alg_der is not None else alg(digest, "null")
    si = seq(int_(1 if sid == "issuer_serial" else 3), sid_der, dalg, tlv(0xa0, attrs_body), sa, octets(sig))
    certs = certs if certs is not None else [signer_cert]
    econtent = octets(tst) if econtent_wrap is None else econtent_wrap(tst)
    sd_parts = [int_(3), set_(alg(digest, "null")), seq(oid(OID["tstinfo"]), ctx(0, econtent))]
    if certs:
        sd_parts.append(ctx(0, b"".join(c if isinstance(c, bytes) else c.der for c in certs)))
    sd_parts.append(set_(*([si] * n_signers)))
    sd = seq(*sd_parts)
    if sd_hook:
        sd = sd_hook(sd)
    ci = seq(oid(OID["signedData"]), ctx(0, sd))
    if ci_hook:
        ci = ci_hook(ci)
    return ci

def signer_cert_issuer(c):
    # parse issuer from cert DER: tbs -> [0] version, serial, sigalg, issuer
    from_der = c.der
    def rd(b):
        tag = b[0]; l = b[1]; off = 2
        if l & 0x80:
            n = l & 0x7f; l = int.from_bytes(b[2:2 + n], "big"); off = 2 + n
        return tag, b[off:off + l], b[:off + l], b[off + l:]
    _, body, _, _ = rd(from_der)
    _, tbs, _, _ = rd(body)
    rest = tbs
    t, _, raw, rest = rd(rest)
    if t == 0xa0:
        t, _, raw, rest = rd(rest)
    t, _, raw, rest = rd(rest)  # sigalg
    t, _, raw, rest = rd(rest)  # issuer
    return raw

def b64(b): return base64.b64encode(b).decode()
