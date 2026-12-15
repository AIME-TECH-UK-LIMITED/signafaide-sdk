"""RFC 3161 time-stamp tokens over an anchor (spec 1.4 §4.1): a DER reader for the token and the
certificates in it, and the checks of §4.1 in their order, as the Rust core and the TypeScript
verifier make them. The signature arithmetic is OpenSSL's, through ``cryptography``."""

from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import re
from typing import List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

#: The largest token (decoded) a verifier reads.
MAX_TOKEN_BYTES = 65_536
#: The longest certificate chain, the signer's certificate included.
MAX_CHAIN = 8
_SKEW_MS = 300_000

SEQ, SET, OID, INT, OCTETS, BITS, NULL, BOOL = 0x30, 0x31, 0x06, 0x02, 0x04, 0x03, 0x05, 0x01


def _o(*b: int) -> bytes:
    return bytes(b)


SIGNED_DATA = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02)
TST_INFO = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04)
CONTENT_TYPE = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03)
MESSAGE_DIGEST = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04)
SIGNING_CERT = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0C)
SIGNING_CERT_V2 = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F)
SHA1 = _o(0x2B, 0x0E, 0x03, 0x02, 0x1A)
SHA256 = _o(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)
SHA384 = _o(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02)
SHA512 = _o(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03)
RSA = _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01)
RSA_SHA = {
    _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B): "sha256",
    _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C): "sha384",
    _o(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D): "sha512",
}
ECDSA_SHA = {
    _o(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02): "sha256",
    _o(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03): "sha384",
    _o(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04): "sha512",
}
EC_PUBLIC_KEY = _o(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01)
P256 = _o(0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07)
P384 = _o(0x2B, 0x81, 0x04, 0x00, 0x22)
EXT_KEY_USAGE = _o(0x55, 0x1D, 0x25)
TIME_STAMPING = _o(0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08)
BASIC_CONSTRAINTS = _o(0x55, 0x1D, 0x13)
SUBJECT_KEY_ID = _o(0x55, 0x1D, 0x0E)
COMMON_NAME = _o(0x55, 0x04, 0x03)

_HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


class TsaError(Exception):
    """The token is broken or not for this anchor (check 11 fails)."""


class Tlv:
    __slots__ = ("tag", "body", "raw")

    def __init__(self, tag: int, body: bytes, raw: bytes) -> None:
        self.tag, self.body, self.raw = tag, body, raw


def _bad(what: str) -> TsaError:
    return TsaError(f"the token is not valid DER: {what}")


def _read(data: bytes) -> Tuple[Tlv, bytes]:
    if not data:
        raise _bad("an element ends early")
    tag = data[0]
    if tag & 0x1F == 0x1F:
        raise _bad("a multi-byte tag")
    if len(data) < 2:
        raise _bad("an element ends early")
    first, rest = data[1], data[2:]
    if first < 0x80:
        n = first
    else:
        k = first & 0x7F
        if k == 0:
            raise _bad("an indefinite length (BER)")
        if k > 4 or len(rest) < k:
            raise _bad("a length too long")
        if rest[0] == 0:
            raise _bad("a length not in its shortest form")
        n = int.from_bytes(rest[:k], "big")
        if n < 0x80:
            raise _bad("a length not in its shortest form")
        rest = rest[k:]
    if len(rest) < n:
        raise _bad("an element longer than its input")
    head = len(data) - len(rest)
    return Tlv(tag, rest[:n], data[: head + n]), rest[n:]


def _whole(data: bytes) -> Tlv:
    t, rest = _read(data)
    if rest:
        raise _bad("bytes after the end")
    return t


class _Items:
    def __init__(self, t: Tlv) -> None:
        self.rest = t.body

    def peek(self) -> Optional[int]:
        return self.rest[0] if self.rest else None

    def next(self) -> Optional[Tlv]:
        if not self.rest:
            return None
        t, self.rest = _read(self.rest)
        return t

    def take(self, tag: int, what: str) -> Tlv:
        t = self.next()
        if t is None or t.tag != tag:
            raise TsaError(f"the token is malformed: {what}")
        return t

    def optional(self, tag: int) -> Optional[Tlv]:
        return self.next() if self.peek() == tag else None

    def all(self) -> List[Tlv]:
        out = []
        while True:
            t = self.next()
            if t is None:
                return out
            out.append(t)

    def end(self, what: str) -> None:
        if self.rest:
            raise TsaError(f"the token is malformed: {what}")


def _alg_id(t: Tlv) -> Tuple[bytes, Optional[Tlv]]:
    if t.tag != SEQ:
        raise TsaError("the token is malformed: an algorithm identifier")
    it = _Items(t)
    o = it.take(OID, "an algorithm identifier").body
    params = it.next()
    it.end("an algorithm identifier")
    return o, params


def _no_params(p: Optional[Tlv]) -> bool:
    return p is None or (p.tag == NULL and not p.body)


def _digest_alg(t: Tlv, sha1: bool = False) -> Optional[str]:
    o, p = _alg_id(t)
    if not _no_params(p):
        return None
    return {SHA256: "sha256", SHA384: "sha384", SHA512: "sha512", **({SHA1: "sha1"} if sha1 else {})}.get(o)


def _sig_alg(t: Tlv, digest: Optional[str]) -> Optional[Tuple[str, str]]:
    o, p = _alg_id(t)
    if o == RSA:
        return ("rsa", digest) if digest and digest != "sha1" and _no_params(p) else None
    if o in RSA_SHA:
        return ("rsa", RSA_SHA[o]) if _no_params(p) else None
    if o in ECDSA_SHA:
        return ("ecdsa", ECDSA_SHA[o]) if p is None else None
    return None


def _h(alg: str, data: bytes) -> bytes:
    return hashlib.new(alg, data).digest()


def _asn1_time(t: Tlv) -> int:
    try:
        s = t.body.decode("ascii")
    except UnicodeDecodeError:
        raise TsaError("the token is malformed: a time that is not text") from None
    if t.tag == 0x17 and len(s) == 13 and s[:2].isdigit():
        yy = int(s[:2])
        y, rest = (1900 + yy if yy >= 50 else 2000 + yy), s[2:]
    elif t.tag == 0x18 and len(s) >= 15 and s[:4].isdigit():
        y, rest = int(s[:4]), s[4:]
    else:
        raise TsaError("the token is malformed: a malformed time")
    if len(rest) < 11 or not rest[:10].isdigit() or not rest.endswith("Z"):
        raise TsaError("the token is malformed: a malformed time")
    mo, d, h, mi, se = (int(rest[i : i + 2]) for i in range(0, 10, 2))
    ms = 0
    tail = rest[10:-1]
    if tail:
        if t.tag != 0x18 or not re.fullmatch(r"\.[0-9]+", tail):
            raise TsaError("the token is malformed: a malformed time")
        ms = int(tail[1:4].ljust(3, "0"))
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h <= 23 and mi <= 59 and se <= 59):
        raise TsaError("the token is malformed: a malformed time")
    return calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0)) * 1000 + ms


def _bit_string(t: Tlv) -> bytes:
    if t.tag != BITS or not t.body or t.body[0] != 0:
        raise TsaError("the token is malformed: a bit string")
    return t.body[1:]


def _unsigned(i: bytes) -> bytes:
    while len(i) > 1 and i[0] == 0:
        i = i[1:]
    return i


class Cert:
    __slots__ = (
        "raw",
        "tbs",
        "sig_alg",
        "sig",
        "serial",
        "issuer",
        "subject",
        "not_before",
        "not_after",
        "key",
        "ca",
        "eku",
        "ski",
    )


def _public_key(spki: Tlv) -> tuple:
    it = _Items(spki)
    o, params = _alg_id(it.take(SEQ, "a public key"))
    bits = _bit_string(it.take(BITS, "a public key"))
    it.end("a public key")
    if o == RSA:
        kt = _Items(_whole(bits))
        n = kt.take(INT, "an RSA key").body
        e = kt.take(INT, "an RSA key").body
        kt.end("an RSA key")
        return ("rsa", _unsigned(n), _unsigned(e))
    if o == EC_PUBLIC_KEY:
        if params is not None and params.tag == OID and params.body == P256:
            return ("p256", bits)
        if params is not None and params.tag == OID and params.body == P384:
            return ("p384", bits)
    return ("other",)


def _cert(raw: bytes) -> Cert:
    c = Cert()
    it = _Items(_whole(raw))
    tbs = it.take(SEQ, "a certificate")
    c.sig_alg = it.take(SEQ, "a certificate")
    c.sig = _bit_string(it.take(BITS, "a certificate"))
    it.end("a certificate")
    t = _Items(tbs)
    t.optional(0xA0)
    c.serial = _unsigned(t.take(INT, "a certificate serial number").body)
    t.take(SEQ, "a certificate")
    c.issuer = t.take(SEQ, "a certificate issuer").raw
    validity = _Items(t.take(SEQ, "a certificate validity"))
    nb, na = validity.next(), validity.next()
    if nb is None or na is None:
        raise TsaError("the token is malformed: a certificate validity")
    validity.end("a certificate validity")
    c.subject = t.take(SEQ, "a certificate subject").raw
    c.key = _public_key(t.take(SEQ, "a certificate key"))
    t.optional(0x81)
    t.optional(0x82)
    c.ca, c.eku, c.ski = False, None, None
    ext = t.optional(0xA3)
    if ext is not None:
        seen: List[bytes] = []
        for e in _Items(_Items(ext).take(SEQ, "certificate extensions")).all():
            x = _Items(e)
            o = x.take(OID, "a certificate extension").body
            b = x.optional(BOOL)
            critical = b is not None and b.body == b"\xff"
            v = x.take(OCTETS, "a certificate extension").body
            x.end("a certificate extension")
            if o in seen:
                raise TsaError("the token is malformed: a certificate extension twice")
            seen.append(o)
            if o == BASIC_CONSTRAINTS:
                bc = _Items(_whole(v)).optional(BOOL)
                c.ca = bc is not None and bc.body == b"\xff"
            elif o == EXT_KEY_USAGE:
                purposes = _Items(_whole(v)).all()
                if any(p.tag != OID for p in purposes):
                    raise TsaError("the token is malformed: an extended key usage")
                c.eku = (critical, [p.body for p in purposes])
            elif o == SUBJECT_KEY_ID:
                k = _whole(v)
                if k.tag == OCTETS:
                    c.ski = k.body
    t.end("a certificate")
    c.raw, c.tbs = raw, tbs.raw
    c.not_before, c.not_after = _asn1_time(nb), _asn1_time(na)
    return c


def _common_name(name: bytes) -> str:
    try:
        for rdn in _Items(_whole(name)).all():
            for atv in _Items(rdn).all():
                a = _Items(atv)
                if a.take(OID, "a name").body == COMMON_NAME:
                    v = a.next()
                    if v is not None and v.tag in (0x0C, 0x13, 0x16):
                        return v.body.decode("utf-8")
    except (TsaError, UnicodeDecodeError):
        pass
    return "(no readable common name)"


class Unsupported(Exception):
    pass


def _verify_sig(key: tuple, scheme: str, alg: str, hashed: bytes, sig: bytes) -> bool:
    """Whether *key* verifies *sig* over a message whose *alg* hash is *hashed*. Raises
    :class:`Unsupported` for a key or scheme this verifier lacks."""
    if key[0] == "other":
        raise Unsupported("unsupported algorithm: the certificate's key")
    if key[0] == "rsa" and scheme == "rsa":
        n = key[1]
        bits = len(n) * 8 - (8 - n[0].bit_length() if n else 8)
        if not 2048 <= bits <= 8192:
            raise Unsupported(f"unsupported algorithm: an RSA key of {bits} bits")
        try:
            pk = rsa.RSAPublicNumbers(int.from_bytes(key[2], "big"), int.from_bytes(n, "big")).public_key()
            pk.verify(sig, hashed, padding.PKCS1v15(), Prehashed(_HASHES[alg]()))
            return True
        except (InvalidSignature, ValueError):
            return False
    if key[0] in ("p256", "p384") and scheme == "ecdsa":
        curve = ec.SECP256R1() if key[0] == "p256" else ec.SECP384R1()
        try:
            pk = ec.EllipticCurvePublicKey.from_encoded_point(curve, key[1])
            pk.verify(sig, hashed, ec.ECDSA(Prehashed(_HASHES[alg]())))
            return True
        except (InvalidSignature, ValueError):
            return False
    return False


def _issued_by(c: Cert, issuer: Cert) -> bool:
    alg = _sig_alg(c.sig_alg, None)
    if alg is None:
        raise Unsupported("unsupported algorithm: a certificate signature")
    return _verify_sig(issuer.key, alg[0], alg[1], _h(alg[1], c.tbs), c.sig)


def _parse_token(der: bytes) -> dict:
    ci = _whole(der)
    if ci.tag != SEQ:
        raise TsaError("the token is malformed: not a ContentInfo")
    it = _Items(ci)
    if it.take(OID, "a ContentInfo").body != SIGNED_DATA:
        raise TsaError("the token is malformed: not signedData")
    sd = _whole(it.take(0xA0, "a ContentInfo").body)
    it.end("a ContentInfo")
    if sd.tag != SEQ:
        raise TsaError("the token is malformed: SignedData")
    s = _Items(sd)
    s.take(INT, "the SignedData version")
    s.take(SET, "the SignedData digest algorithms")
    eci = _Items(s.take(SEQ, "the encapsulated content"))
    if eci.take(OID, "the encapsulated content").body != TST_INFO:
        raise TsaError("the token is malformed: its content is not a TSTInfo")
    econtent = _whole(eci.take(0xA0, "the TSTInfo").body)
    eci.end("the encapsulated content")
    if econtent.tag != OCTETS:
        raise TsaError("the token is malformed: the TSTInfo")
    c = s.optional(0xA0)
    certs = [x.raw for x in _Items(c).all()] if c is not None else []
    s.optional(0xA1)
    signers = _Items(s.take(SET, "the signer infos")).all()
    s.end("SignedData")
    if len(signers) != 1:
        raise TsaError("the token is malformed: it has not exactly one signer")
    si = _Items(signers[0])
    si.take(INT, "the signer info version")
    sid_t = si.next()
    if sid_t is not None and sid_t.tag == SEQ:
        x = _Items(sid_t)
        issuer = x.take(SEQ, "the signer's issuer").raw
        serial = _unsigned(x.take(INT, "the signer's serial number").body)
        x.end("the signer identifier")
        sid: tuple = ("issuer_serial", issuer, serial)
    elif sid_t is not None and sid_t.tag == 0x80:
        sid = ("ski", sid_t.body)
    else:
        raise TsaError("the token is malformed: the signer identifier")
    digest_alg = si.take(SEQ, "the signer's digest algorithm")
    attrs = si.take(0xA0, "the signed attributes are missing")
    sig_alg = si.take(SEQ, "the signer's signature algorithm")
    signature = si.take(OCTETS, "the signature").body
    si.optional(0xA1)
    si.end("the signer info")
    ctype = md = ess = None
    seen: List[bytes] = []
    for a in _Items(attrs).all():
        x = _Items(a)
        o = x.take(OID, "a signed attribute").body
        vals = _Items(x.take(SET, "a signed attribute")).all()
        x.end("a signed attribute")
        if o in seen:
            raise TsaError("the token is malformed: a signed attribute twice")
        seen.append(o)
        if len(vals) != 1:
            raise TsaError("the token is malformed: a signed attribute with not exactly one value")
        v = vals[0]
        if o == CONTENT_TYPE:
            ctype = v
        elif o == MESSAGE_DIGEST:
            md = v
        elif o in (SIGNING_CERT, SIGNING_CERT_V2):
            if ess is not None:
                raise TsaError("the token is malformed: two signing certificate attributes")
            sc = _Items(v)
            ids = _Items(sc.take(SEQ, "the signing certificate"))
            one = _Items(ids.take(SEQ, "the signing certificate"))
            if o == SIGNING_CERT:
                alg = "sha1"
            elif one.peek() == SEQ:
                alg = _digest_alg(one.next())  # type: ignore[arg-type]
                if alg is None:
                    raise TsaError("the token is malformed: the signing certificate hash algorithm")
            else:
                alg = "sha256"
            ess = (alg, one.take(OCTETS, "the signing certificate hash").body)
    if ctype is None or ctype.tag != OID or ctype.body != TST_INFO:
        raise TsaError("the token is malformed: its content-type attribute")
    if md is None or md.tag != OCTETS:
        raise TsaError("the token is malformed: its message-digest attribute")
    if ess is None:
        raise TsaError("the token is malformed: no signing certificate attribute")
    tst = _whole(econtent.body)
    if tst.tag != SEQ:
        raise TsaError("the token is malformed: the TSTInfo")
    t = _Items(tst)
    if t.take(INT, "the TSTInfo version").body != b"\x01":
        raise TsaError("the token is malformed: TSTInfo version is not 1")
    t.take(OID, "the TSTInfo policy")
    mi = _Items(t.take(SEQ, "the message imprint"))
    imprint_alg = mi.take(SEQ, "the message imprint")
    imprint = mi.take(OCTETS, "the message imprint").body
    mi.end("the message imprint")
    t.take(INT, "the TSTInfo serial number")
    gen_time = _asn1_time(t.take(0x18, "the genTime"))
    return {
        "certs": certs,
        "econtent": econtent.body,
        "sid": sid,
        "digest_alg": digest_alg,
        "sig_alg": sig_alg,
        "signed_attrs": attrs.raw,
        "signature": signature,
        "message_digest": md.body,
        "ess": ess,
        "imprint_alg": imprint_alg,
        "imprint": imprint,
        "gen_time": gen_time,
    }


def read_certificates(data: bytes) -> List[bytes]:
    """A file of trust anchors: PEM certificates, or DER certificates one after another."""
    out: List[bytes] = []
    text = None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if text is not None and "-----BEGIN CERTIFICATE-----" in text:
        rest = text
        while "-----BEGIN CERTIFICATE-----" in rest:
            body = rest[rest.index("-----BEGIN CERTIFICATE-----") + 27 :]
            if "-----END CERTIFICATE-----" not in body:
                raise ValueError("a PEM certificate without its END line")
            j = body.index("-----END CERTIFICATE-----")
            try:
                out.append(base64.b64decode("".join(body[:j].split()), validate=True))
            except (binascii.Error, ValueError):
                raise ValueError("a PEM certificate that is not base64") from None
            rest = body[j + 25 :]
    else:
        rest_b = data
        while rest_b:
            try:
                t, rest_b = _read(rest_b)
            except TsaError:
                raise ValueError("neither PEM nor DER certificates") from None
            out.append(t.raw)
    for c in out:
        try:
            _cert(c)
        except TsaError as e:
            raise ValueError(f"a certificate that cannot be read ({e})") from None
    if not out:
        raise ValueError("no certificate in it")
    return out


def _time_text(ms: int) -> str:
    import time as _t

    return _t.strftime("%Y-%m-%dT%H:%M:%S", _t.gmtime(ms // 1000)) + f".{ms % 1000:03d}Z"


def verify_token(token_b64: str, anchor_hash: bytes, created_ms: int, roots: Optional[Sequence[bytes]]) -> tuple:
    """Verify an anchor's ``tsa`` (§4.1): ``("verified", time_ms, time, tsa)``,
    ``("not_checked", why)`` or ``("failed", why)``. *roots* are the auditor's trust anchors
    (``--tsa-roots``), None when none were given."""
    try:
        der = base64.b64decode(token_b64, validate=True) if isinstance(token_b64, str) else None
    except (binascii.Error, ValueError):
        der = None
    if der is None:
        return ("failed", "tsa is not standard base64")
    if len(der) > MAX_TOKEN_BYTES:
        return ("failed", f"the token is longer than {MAX_TOKEN_BYTES} bytes")
    try:
        return _check(der, anchor_hash, created_ms, roots)
    except TsaError as e:
        return ("failed", str(e))


def _check(der: bytes, anchor_hash: bytes, created_ms: int, roots: Optional[Sequence[bytes]]) -> tuple:
    tok = _parse_token(der)
    token_certs = [_cert(c) for c in tok["certs"]]
    root_certs = []
    for r in roots or []:
        try:
            root_certs.append(_cert(r))
        except TsaError:
            pass
    if _digest_alg(tok["imprint_alg"]) != "sha256" or tok["imprint"] != anchor_hash:
        raise TsaError("the token is over another digest: it is not for this anchor")
    digest = _digest_alg(tok["digest_alg"])
    if digest is None:
        return ("not_checked", "unsupported algorithm: the signer's digest")
    sa = _sig_alg(tok["sig_alg"], digest)
    if sa is None:
        return ("not_checked", "unsupported algorithm: the signer's signature")
    scheme, sig_hash = sa
    if _h(digest, tok["econtent"]) != tok["message_digest"]:
        raise TsaError("the message-digest attribute is not the hash of the TSTInfo")
    every = token_certs + root_certs
    ess_alg, ess_hash = tok["ess"]
    signer = None
    for c in every:
        sid = tok["sid"]
        ident = (c.issuer == sid[1] and c.serial == sid[2]) if sid[0] == "issuer_serial" else (c.ski == sid[1])
        if ident and _h(ess_alg, c.raw) == ess_hash:
            signer = c
            break
    if signer is None:
        raise TsaError("no certificate matches the token's signer and its signing certificate hash")
    signed = bytes([SET]) + tok["signed_attrs"][1:]
    try:
        ok = _verify_sig(signer.key, scheme, sig_hash, _h(sig_hash, signed), tok["signature"])
    except Unsupported as e:
        return ("not_checked", str(e))
    if not ok:
        raise TsaError("the TSA's signature does not verify")
    if not (signer.eku and signer.eku[0] and signer.eku[1] == [TIME_STAMPING]):
        raise TsaError("the signer's certificate is not a TSA's (extended key usage: critical, time stamping only)")
    gt = tok["gen_time"]
    if gt < created_ms - _SKEW_MS:
        raise TsaError(f"genTime {_time_text(gt)} is before the anchor was made ({_time_text(created_ms)})")
    if roots is None:
        return ("not_checked", "no TSA trust anchor given (--tsa-roots)")

    def valid(c: Cert) -> bool:
        return c.not_before <= gt <= c.not_after

    if not valid(signer):
        return ("not_checked", "the TSA's certificate was not valid at genTime")
    chain = [signer]
    unsupported = None
    while len(chain) <= MAX_CHAIN:
        cur = chain[-1]
        if any(r == cur.raw for r in roots):
            return ("verified", gt, _time_text(gt), _common_name(signer.subject))
        nxt = None
        for cand in every:
            if cand.subject != cur.issuer or not cand.ca or not valid(cand) or any(x.raw == cand.raw for x in chain):
                continue
            try:
                if _issued_by(cur, cand):
                    nxt = cand
                    break
            except Unsupported as e:
                unsupported = str(e)
        if nxt is None:
            break
        chain.append(nxt)
    return ("not_checked", unsupported or "the TSA's certificate does not chain to a TSA trust anchor given")
