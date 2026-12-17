"""Hashes, domain-separated Ed25519 (with ML-DSA-65 beside it for a hybrid key) and RFC 6962 Merkle
proofs (SPEC §1, §3.2).

Specification 1.2: a hybrid key signs the same message with Ed25519 and ML-DSA-65 (FIPS 204, empty
context) and writes ``<ed25519>.<ml-dsa-65>``. Which kind a key is comes from where its public key is
learned (its ``pq_public_key``), never from the signature: a hybrid key's signature without a valid
ML-DSA-65 half does not verify."""

from __future__ import annotations

import base64
import functools
import hashlib
import re
import secrets
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .jcs import canonicalize

DOMAINS = (
    "record",
    "batch",
    "head",
    "anchor",
    "register",
    "rotate",
    "agent_key",
    "export",
    "draft",
    "ruling",
    "rules",
    "fingerprints",
    "check_receipt",
    "approval",
    "stop",
    "identity",
)
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
SALT_RE = re.compile(r"\A[0-9a-f]{32}\Z")
_B64URL = re.compile(r"\A[A-Za-z0-9_-]*\Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_json(value: Any) -> str:
    """sha256(JCS(value)) as 64 lowercase hex."""
    return sha256_hex(canonicalize(value))


def new_salt() -> str:
    """A fresh content salt (SPEC §2.1): 16 random bytes as 32 lowercase hex."""
    return secrets.token_hex(16)


def content_hash(content: Any, salt: str) -> str:
    """sha256(salt || JCS(content)) as 64 lowercase hex (SPEC §2.1); content is a JSON object."""
    if not isinstance(content, dict):
        raise ValueError("content must be a JSON object")
    if not isinstance(salt, str) or not SALT_RE.match(salt):
        raise ValueError("salt must be 32 lowercase hex characters (16 bytes)")
    return sha256_hex(bytes.fromhex(salt) + canonicalize(content))


def check_content(content: Any, salt: Any, expected: str) -> "str | None":
    """The §2.3 content rule: ``content`` and ``salt`` together or not at all. Returns None when
    they match ``expected`` (or are both absent); raises ValueError when they cannot be checked;
    returns the actual hash on a mismatch."""
    if content is None and salt is None:
        return None
    if salt is None:
        raise ValueError("content is present without its salt")
    if content is None:
        raise ValueError("salt is present without content")
    h = content_hash(content, salt)
    return None if h == expected else h


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64_standard_decode(s: Any) -> bytes:
    """Standard base64 with padding, canonical only: bits past the end must be zero, so each byte
    string has exactly one spelling (as the Rust core reads ``ots`` and ``tsa``)."""
    if not isinstance(s, str):
        raise ValueError("not standard base64")
    out = base64.b64decode(s, validate=True)
    if base64.b64encode(out).decode("ascii") != s:
        raise ValueError("not standard base64")
    return out


def b64url_decode(s: str) -> bytes:
    """base64url without padding, canonical only: unused trailing bits must be zero, so each byte
    string has exactly one spelling (as the Rust core reads it)."""
    if not isinstance(s, str) or not _B64URL.match(s) or len(s) % 4 == 1:
        raise ValueError("not base64url without padding")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64url(out) != s:
        raise ValueError("not base64url without padding")
    return out


def key_id(public_key: bytes) -> str:
    """First 16 hex characters of SHA-256 of the raw 32-byte public key."""
    return sha256_hex(public_key)[:16]


def signed_message(domain: str, hash_hex: str) -> bytes:
    if domain not in DOMAINS:
        raise ValueError(f"unknown signature domain {domain!r}")
    if not HEX64.match(hash_hex or ""):
        raise ValueError("hash must be 64 lowercase hex characters")
    return f"signafaide/v1/{domain}\n".encode() + bytes.fromhex(hash_hex)


ML_DSA_65_PUBLIC_KEY_BYTES = 1952
ML_DSA_65_SIGNATURE_BYTES = 3309


class MlDsaUnavailable(RuntimeError):
    """This build of the ``cryptography`` library has no ML-DSA-65, so a hybrid key (1.2) cannot be
    made or used here. Raised where it matters (a new key, a hybrid key file, a pack with ML-DSA-65
    keys), never turned into a classical key instead; classical keys keep working."""

    def __init__(self) -> None:
        super().__init__(
            "this Python has a build of the cryptography library without ML-DSA-65 (one built against "
            "OpenSSL older than 3.5, as some Linux distributions package it), so it cannot make or use a hybrid "
            "(Ed25519 + ML-DSA-65) key or check a hybrid signature. Install the PyPI wheel, which includes "
            "OpenSSL 3.5: pip install --upgrade --only-binary cryptography 'cryptography>=48'. "
            "Keys made before signafaide 0.6.0 (Ed25519 only) keep working meanwhile"
        )


@functools.lru_cache(maxsize=None)
def mldsa_available() -> bool:
    """Whether this build of ``cryptography`` can do ML-DSA-65 (asked once per process)."""
    try:
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))
        return True
    except UnsupportedAlgorithm:
        return False


class SigningKey:
    """An Ed25519 private key and, for a hybrid key (1.2), an ML-DSA-65 key beside it, each from
    its own 32-byte seed. Only ``sign`` touches the private halves."""

    def __init__(self, seed: bytes, pq_seed: "bytes | None" = None):
        if len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        self._sk = Ed25519PrivateKey.from_private_bytes(seed)
        self.public_key = self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = key_id(self.public_key)
        self._pq = None
        self.pq_public_key: "bytes | None" = None
        if pq_seed is not None:
            if len(pq_seed) != 32:
                raise ValueError("an ML-DSA-65 seed is 32 bytes")
            try:
                self._pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed)
            except UnsupportedAlgorithm:
                raise MlDsaUnavailable() from None
            self.pq_public_key = self._pq.public_key().public_bytes_raw()

    @classmethod
    def generate(cls, hybrid: bool = True) -> "SigningKey":
        """A new key: hybrid (Ed25519 and ML-DSA-65) unless ``hybrid`` is False. Without ML-DSA-65 in
        this build of ``cryptography``, a hybrid key raises :class:`MlDsaUnavailable`: no classical
        key is made in its place."""
        if hybrid and not mldsa_available():
            raise MlDsaUnavailable()
        sk = Ed25519PrivateKey.generate()
        seed = sk.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        return cls(seed, secrets.token_bytes(32) if hybrid else None)

    @property
    def hybrid(self) -> bool:
        return self._pq is not None

    def seed(self) -> bytes:
        return self._sk.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )

    def pq_seed(self) -> "bytes | None":
        return self._pq.private_bytes_raw() if self._pq is not None else None

    def sign(self, domain: str, hash_hex: str) -> str:
        """base64url Ed25519 signature over ``signafaide/v1/<domain>\\n`` + raw hash; for a hybrid
        key ``<ed25519>.<ml-dsa-65>``, both over the same bytes."""
        m = signed_message(domain, hash_hex)
        ed = b64url(self._sk.sign(m))
        return ed if self._pq is None else f"{ed}.{b64url(self._pq.sign(m))}"


def sig_kind(
    public_key_b64: str, domain: str, hash_hex: str, sig_b64: str, pq_public_key_b64: "str | None" = None
) -> "str | None":
    """``classical_only`` or ``hybrid`` when the signature verifies with the key, else None (§1, 1.2).

    A classical key (no ``pq_public_key_b64``) takes an Ed25519 signature alone; a hybrid key takes
    only ``<ed25519>.<ml-dsa-65>`` with both halves valid, so stripping the ML-DSA-65 half fails."""
    try:
        if not isinstance(sig_b64, str):
            return None
        parts = sig_b64.split(".")
        if len(parts) > 2 or (len(parts) == 2) != (pq_public_key_b64 is not None):
            return None
        m = signed_message(domain, hash_hex)
        pk = b64url_decode(public_key_b64)
        sig = b64url_decode(parts[0])
        if len(pk) != 32 or len(sig) != 64:
            return None
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, m)
        if pq_public_key_b64 is None:
            return "classical_only"
        pq = b64url_decode(pq_public_key_b64)
        pq_sig = b64url_decode(parts[1])
        if len(pq) != ML_DSA_65_PUBLIC_KEY_BYTES or len(pq_sig) != ML_DSA_65_SIGNATURE_BYTES:
            return None
        mldsa.MLDSA65PublicKey.from_public_bytes(pq).verify(pq_sig, m)
        return "hybrid"
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        # A library without ML-DSA-65 verifies no hybrid signature: it fails closed, never downgrades.
        return None


def sig_shape_ok(sig: Any) -> bool:
    """A signature's form (§1, 1.2): a base64url Ed25519 signature, alone or followed by ``.`` and a
    base64url ML-DSA-65 signature."""
    try:
        parts = sig.split(".")
        return (
            len(parts) <= 2
            and len(b64url_decode(parts[0])) == 64
            and (len(parts) == 1 or len(b64url_decode(parts[1])) == ML_DSA_65_SIGNATURE_BYTES)
        )
    except (AttributeError, ValueError, TypeError):
        return False


def verify_sig(
    public_key_b64: str, domain: str, hash_hex: str, sig_b64: str, pq_public_key_b64: "str | None" = None
) -> bool:
    return sig_kind(public_key_b64, domain, hash_hex, sig_b64, pq_public_key_b64) is not None


def valid_pq_public_key(pq_public_key_b64: Any) -> bool:
    """A well-formed base64url ML-DSA-65 public key (1952 bytes)."""
    try:
        return (
            isinstance(pq_public_key_b64, str) and len(b64url_decode(pq_public_key_b64)) == ML_DSA_65_PUBLIC_KEY_BYTES
        )
    except ValueError:
        return False


def attach_pq_keys(doc: Any) -> "list[dict]":
    """The ``keys`` of a keys document (§5) with each hybrid key's ``pq_public_key`` from the
    document's ``pq_keys`` (1.2) set on a copy of its entry. Raises ValueError when a ``pq_keys``
    entry is malformed, names no key, or names one twice."""
    keys = [dict(k) for k in doc["keys"]]
    pq_keys = doc.get("pq_keys", [])
    if not isinstance(pq_keys, list):
        raise ValueError("pq_keys must be a list")
    for p in pq_keys:
        if (
            not isinstance(p, dict)
            or set(p) != {"key_id", "pq_public_key"}
            or not valid_pq_public_key(p["pq_public_key"])
        ):
            raise ValueError("a pq_keys entry is {key_id, pq_public_key} with an ML-DSA-65 public key")
        match = [k for k in keys if k.get("key_id") == p["key_id"]]
        if not match:
            raise ValueError(f"pq key {p['key_id']} names no service key")
        if "pq_public_key" in match[0]:
            raise ValueError(f"pq key {p['key_id']} is listed twice")
        match[0]["pq_public_key"] = p["pq_public_key"]
    return keys


def pq_keys_of(keys: "Sequence[dict]") -> "list[dict]":
    """The ``pq_keys`` of key entries that carry ``pq_public_key`` (for a keys document or a pack)."""
    return [{"key_id": k["key_id"], "pq_public_key": k["pq_public_key"]} for k in keys if k.get("pq_public_key")]


def strip_pq(keys: "Sequence[dict]") -> "list[dict]":
    """Key entries as a keys document lists them: without ``pq_public_key`` (§5: an entry never gains
    fields; the ML-DSA-65 halves are in ``pq_keys``)."""
    return [{k: v for k, v in e.items() if k != "pq_public_key"} for e in keys]


# --- RFC 6962 Merkle tree -------------------------------------------------------


def leaf_hash(hash_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(hash_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(hashes: Sequence[str]) -> str:
    """Root of the RFC 6962 tree over *hashes* (record or batch hashes, hex)."""
    if not hashes:
        raise ValueError("a Merkle tree needs at least one leaf")
    return _root([leaf_hash(h) for h in hashes]).hex()


def _root(leaves: list) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(_root(leaves[:k]), _root(leaves[k:]))


def _split(n: int) -> int:
    """Largest power of two strictly less than n."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def audit_path(hashes: Sequence[str], index: int) -> list:
    """The audit path for leaf *index*, from the leaf upward (hex)."""
    leaves = [leaf_hash(h) for h in hashes]
    path: list = []

    def walk(lo: int, hi: int, i: int) -> None:
        if hi - lo == 1:
            return
        k = _split(hi - lo)
        if i < lo + k:
            walk(lo, lo + k, i)
            path.append(_root(leaves[lo + k : hi]).hex())
        else:
            walk(lo + k, hi, i)
            path.append(_root(leaves[lo : lo + k]).hex())

    if not 0 <= index < len(leaves):
        raise ValueError("index out of range")
    walk(0, len(leaves), index)
    return path


def verify_inclusion(hash_hex: str, index: int, size: int, path: Sequence[str], root_hex: str) -> bool:
    """RFC 9162 §2.1.3.2 inclusion check of *hash_hex* at *index* in a tree of *size*."""
    try:
        if not (isinstance(index, int) and isinstance(size, int) and 0 <= index < size):
            return False
        fn, sn = index, size - 1
        r = leaf_hash(hash_hex)
        for p_hex in path:
            p = bytes.fromhex(p_hex)
            if len(p) != 32 or sn == 0:
                return False
            if fn & 1 or fn == sn:
                r = _node(p, r)
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = _node(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and r.hex() == root_hex
    except (ValueError, TypeError):
        return False
