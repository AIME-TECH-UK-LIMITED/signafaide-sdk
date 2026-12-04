//! Ed25519 with domain separation (§1): the signed message is `signafaide/v1/<domain>\n`
//! followed by the 32 raw bytes of the hash being signed.
//!
//! Specification 1.2 adds hybrid keys: an Ed25519 key with an ML-DSA-65 (FIPS 204) key beside it.
//! A hybrid key signs the same message bytes with both, and writes the signature as
//! `<Ed25519 signature>.<ML-DSA-65 signature>`, each base64url without padding. A classical key
//! (every key made before 1.2) signs with Ed25519 alone, exactly as before. Which kind a key is comes
//! from where the verifier learns the key (its `pq_public_key`), never from the signature, so a
//! hybrid signature with its ML-DSA half stripped does not verify.

use crate::{bail, sha256, Error, Hash, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use zeroize::{Zeroize, Zeroizing};

/// Size of a raw ML-DSA-65 public key (FIPS 204, security category 3).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// Size of a raw ML-DSA-65 signature.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// What a verified signature was: Ed25519 alone (a key made before specification 1.2), or both
/// halves of a hybrid key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SigKind {
    Classical,
    Hybrid,
}

impl SigKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SigKind::Classical => "classical_only",
            SigKind::Hybrid => "hybrid",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Record,
    Batch,
    Head,
    Anchor,
    /// Proof of possession: the new agent key signs its own registration (§2.4).
    Register,
    /// Rotation: an active agent key signs a new key's registration (§2.4).
    Rotate,
    /// Self-signature of an entry in an exported agent-key manifest (§2.5).
    AgentKey,
    /// The service's export statement over a verification pack (§7).
    Export,
    /// A client's local draft, before its project is known (§8); never sent to the service.
    Draft,
    /// The witness's ruling on a strict decision (§3.5).
    Ruling,
    /// A published rule set version (§10.2).
    Rules,
    /// An update or snapshot of the shared fingerprint list (§11.2).
    Fingerprints,
    /// Spec 1.3: the witness's permission for one call, which the tool side verifies (§12.1).
    CheckReceipt,
    /// Spec 1.3: a person's decision on a held call (§12.2).
    Approval,
    /// Spec 1.3: an emergency stop switched on or off (§12.3).
    Stop,
    /// Spec 1.3: who a person id names, for an export that asks for it (§12.5).
    Identity,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Record => "record",
            Domain::Batch => "batch",
            Domain::Head => "head",
            Domain::Anchor => "anchor",
            Domain::Register => "register",
            Domain::Rotate => "rotate",
            Domain::AgentKey => "agent_key",
            Domain::Export => "export",
            Domain::Draft => "draft",
            Domain::Ruling => "ruling",
            Domain::Rules => "rules",
            Domain::Fingerprints => "fingerprints",
            Domain::CheckReceipt => "check_receipt",
            Domain::Approval => "approval",
            Domain::Stop => "stop",
            Domain::Identity => "identity",
        }
    }
}

/// The exact bytes that are signed for `hash` under `domain`.
pub fn message(domain: Domain, hash: &Hash) -> Vec<u8> {
    let mut m = format!("signafaide/v1/{}\n", domain.as_str()).into_bytes();
    m.extend_from_slice(&hash.0);
    m
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::new("not base64url without padding"))
}

/// Key id: the first 16 hex characters of SHA-256(raw public key).
pub fn key_id(public_key: &[u8; 32]) -> String {
    sha256(public_key).hex()[..16].to_string()
}

/// A signing key: an Ed25519 key built from a 32-byte seed and, for a hybrid key (1.2), an
/// ML-DSA-65 key built from its own 32-byte seed (FIPS 204 `xi`). Both halves wipe their secret
/// material when dropped (`ZeroizeOnDrop`), so a clone is wiped when it is dropped too; the seed
/// copies made while building or exporting a key are wiped as well.
#[derive(Clone)]
pub struct Keypair {
    ed: SigningKey,
    pq: Option<Box<ml_dsa::SigningKey<MlDsa65>>>,
}

impl Keypair {
    /// A classical key (Ed25519 only), as every key before specification 1.2.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Keypair {
            ed: SigningKey::from_bytes(seed),
            pq: None,
        }
    }

    /// A hybrid key from its two independent seeds.
    pub fn from_seeds(ed_seed: &[u8; 32], pq_seed: &[u8; 32]) -> Self {
        let mut xi = ml_dsa::B32::from(*pq_seed);
        let k = Keypair {
            ed: SigningKey::from_bytes(ed_seed),
            pq: Some(Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&xi))),
        };
        xi.zeroize();
        k
    }

    /// From a base64url (no padding) secret, the `SIGNAFAIDE_SERVICE_KEY` format: 32 bytes (an
    /// Ed25519 seed, a classical key) or 64 bytes (the Ed25519 seed, then the ML-DSA-65 seed: a
    /// hybrid key).
    pub fn from_seed_b64(s: &str) -> Result<Self> {
        let bytes = Zeroizing::new(b64url_decode(s.trim())?);
        match bytes.len() {
            32 => Ok(Self::from_seed(&bytes[..].try_into().expect("32"))),
            64 => Ok(Self::from_seeds(
                &bytes[..32].try_into().expect("32"),
                &bytes[32..].try_into().expect("32"),
            )),
            _ => bail!("seed must be 32 bytes (Ed25519) or 64 bytes (Ed25519 and ML-DSA-65 seeds)"),
        }
    }

    /// The secret in the `from_seed_b64` format.
    pub fn secret_b64(&self) -> String {
        let mut bytes = Zeroizing::new(Vec::with_capacity(64));
        bytes.extend_from_slice(&*Zeroizing::new(self.seed()));
        if let Some(pq) = self.pq_seed().map(Zeroizing::new) {
            bytes.extend_from_slice(&*pq);
        }
        b64url(&bytes)
    }

    pub fn seed(&self) -> [u8; 32] {
        self.ed.to_bytes()
    }

    /// The ML-DSA-65 seed of a hybrid key.
    pub fn pq_seed(&self) -> Option<[u8; 32]> {
        self.pq.as_ref().map(|k| {
            let mut s = k.to_seed();
            let mut out = [0u8; 32];
            out.copy_from_slice(s.as_slice());
            s.zeroize();
            out
        })
    }

    pub fn is_hybrid(&self) -> bool {
        self.pq.is_some()
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.ed.verifying_key().to_bytes()
    }

    pub fn public_key_b64(&self) -> String {
        b64url(&self.public_key())
    }

    /// The raw ML-DSA-65 public key of a hybrid key.
    pub fn pq_public_key(&self) -> Option<Vec<u8>> {
        self.pq
            .as_ref()
            .map(|k| ml_dsa::signature::Keypair::verifying_key(&**k).encode().to_vec())
    }

    /// The base64url ML-DSA-65 public key of a hybrid key (`pq_public_key`).
    pub fn pq_public_key_b64(&self) -> Option<String> {
        self.pq_public_key().map(|b| b64url(&b))
    }

    /// The key id is always that of the Ed25519 half (§1), so a reader that knows only Ed25519
    /// still names the key the same way.
    pub fn key_id(&self) -> String {
        key_id(&self.public_key())
    }

    /// base64url signature over `domain` and `hash`; for a hybrid key `<ed25519>.<ml-dsa-65>`, both
    /// over the same message bytes. ML-DSA uses its deterministic variant with an empty context
    /// (FIPS 204 §3.4): the message is already domain-separated.
    pub fn sign(&self, domain: Domain, hash: &Hash) -> String {
        let m = message(domain, hash);
        let ed = b64url(&self.ed.sign(&m).to_bytes());
        match &self.pq {
            None => ed,
            Some(pq) => {
                let sig: ml_dsa::Signature<MlDsa65> = pq.sign(&m);
                format!("{ed}.{}", b64url(sig.encode().as_slice()))
            }
        }
    }
}

/// Decode a base64url public key, rejecting anything that is not a valid 32-byte point.
pub fn parse_public_key(public_key_b64: &str) -> Result<[u8; 32]> {
    let raw: [u8; 32] = b64url_decode(public_key_b64)?
        .try_into()
        .map_err(|_| Error::new("public key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&raw).map_err(|_| Error::new("public key is not a valid Ed25519 point"))?;
    if vk.is_weak() {
        bail!("public key is a weak (small-order) Ed25519 point");
    }
    Ok(raw)
}

/// Decode a base64url ML-DSA-65 public key (1952 bytes).
/// A signature's form (§1, 1.2): a canonical base64url Ed25519 signature, alone or followed by `.`
/// and a canonical base64url ML-DSA-65 signature. Check 1 of a pack, as in every SDK.
pub fn sig_shape_ok(sig: &str) -> bool {
    let mut parts = sig.split('.');
    let ed = parts.next().map(b64url_decode);
    let pq = parts.next().map(b64url_decode);
    parts.next().is_none()
        && matches!(ed, Some(Ok(e)) if e.len() == 64)
        && match pq {
            None => true,
            Some(Ok(p)) => p.len() == ML_DSA_65_SIGNATURE_BYTES,
            Some(Err(_)) => false,
        }
}

pub fn parse_pq_public_key(pq_public_key_b64: &str) -> Result<Vec<u8>> {
    let raw = b64url_decode(pq_public_key_b64)?;
    if raw.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
        bail!("an ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_BYTES} bytes");
    }
    Ok(raw)
}

fn verify_ed25519(public_key_b64: &str, m: &[u8], sig_b64: &str) -> Result<()> {
    let raw = parse_public_key(public_key_b64)?;
    let vk = VerifyingKey::from_bytes(&raw).expect("checked");
    let sig_bytes: [u8; 64] = b64url_decode(sig_b64)?
        .try_into()
        .map_err(|_| Error::new("signature must be 64 bytes"))?;
    vk.verify_strict(m, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| Error::new("signature does not verify"))
}

fn verify_ml_dsa_65(pq_public_key_b64: &str, m: &[u8], sig_b64: &str) -> Result<()> {
    use ml_dsa::signature::Verifier;
    let raw = parse_pq_public_key(pq_public_key_b64)?;
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).expect("checked length");
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let sig_raw = b64url_decode(sig_b64)?;
    if sig_raw.len() != ML_DSA_65_SIGNATURE_BYTES {
        bail!("an ML-DSA-65 signature must be {ML_DSA_65_SIGNATURE_BYTES} bytes");
    }
    let enc = EncodedSignature::<MlDsa65>::try_from(sig_raw.as_slice()).expect("checked length");
    let sig =
        ml_dsa::Signature::<MlDsa65>::decode(&enc).ok_or_else(|| Error::new("the ML-DSA-65 signature is malformed"))?;
    vk.verify(m, &sig)
        .map_err(|_| Error::new("the ML-DSA-65 half of the signature does not verify"))
}

/// Verify a signature with the key that made it (§1, 1.2). `pq_public_key_b64` is the key's
/// ML-DSA-65 public key when the key is hybrid, from the same source as `public_key_b64`.
///
/// - A classical key takes an Ed25519 signature alone (strict RFC 8032 verification); a signature
///   with an ML-DSA half is refused for it.
/// - A hybrid key takes only `<ed25519>.<ml-dsa-65>`, and both halves must verify over the same
///   message: a signature without its ML-DSA half, or with a bad one, fails (no downgrade).
pub fn verify(
    public_key_b64: &str,
    pq_public_key_b64: Option<&str>,
    domain: Domain,
    hash: &Hash,
    sig_b64: &str,
) -> Result<SigKind> {
    let m = message(domain, hash);
    let mut parts = sig_b64.split('.');
    let ed = parts.next().unwrap_or("");
    let pq = parts.next();
    if parts.next().is_some() {
        bail!("a signature has at most two parts");
    }
    match (pq_public_key_b64, pq) {
        (None, None) => {
            verify_ed25519(public_key_b64, &m, ed)?;
            Ok(SigKind::Classical)
        }
        (None, Some(_)) => bail!("a hybrid signature for a key that has no ML-DSA-65 half"),
        (Some(_), None) => bail!("the ML-DSA-65 half of the signature is missing (the key is hybrid)"),
        (Some(pk), Some(pq)) => {
            verify_ed25519(public_key_b64, &m, ed)?;
            verify_ml_dsa_65(pk, &m, pq)?;
            Ok(SigKind::Hybrid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_separated() {
        let k = Keypair::from_seed(&[7; 32]);
        let h = sha256(b"x");
        let sig = k.sign(Domain::Record, &h);
        verify(&k.public_key_b64(), None, Domain::Record, &h, &sig).unwrap();
        for d in [
            Domain::Batch,
            Domain::Head,
            Domain::Anchor,
            Domain::Register,
            Domain::Rotate,
            Domain::AgentKey,
            Domain::Export,
            Domain::Draft,
            Domain::Ruling,
            Domain::Rules,
            Domain::Fingerprints,
        ] {
            assert!(verify(&k.public_key_b64(), None, d, &h, &sig).is_err());
        }
        assert_eq!(k.key_id().len(), 16);
    }

    #[test]
    fn hybrid_round_trip_and_no_downgrade() {
        let k = Keypair::from_seeds(&[7; 32], &[9; 32]);
        let classical = Keypair::from_seed(&[7; 32]);
        assert_eq!(k.key_id(), classical.key_id());
        let pk = k.public_key_b64();
        let pq = k.pq_public_key_b64().unwrap();
        assert_eq!(parse_pq_public_key(&pq).unwrap().len(), ML_DSA_65_PUBLIC_KEY_BYTES);
        let h = sha256(b"x");
        let sig = k.sign(Domain::Record, &h);
        let (ed, pq_sig) = sig.split_once('.').unwrap();
        assert_eq!(b64url_decode(pq_sig).unwrap().len(), ML_DSA_65_SIGNATURE_BYTES);
        assert_eq!(
            verify(&pk, Some(&pq), Domain::Record, &h, &sig).unwrap(),
            SigKind::Hybrid
        );
        // Deterministic ML-DSA: the same message gives the same signature.
        assert_eq!(sig, k.sign(Domain::Record, &h));
        // Stripped: the Ed25519 half alone does not verify for a hybrid key.
        assert!(verify(&pk, Some(&pq), Domain::Record, &h, ed).is_err());
        // A bad ML-DSA half fails, and so does one from another domain.
        let mut bad = b64url_decode(pq_sig).unwrap();
        bad[10] ^= 1;
        assert!(verify(&pk, Some(&pq), Domain::Record, &h, &format!("{ed}.{}", b64url(&bad))).is_err());
        let other = k.sign(Domain::Batch, &h);
        let (_, other_pq) = other.split_once('.').unwrap();
        assert!(verify(&pk, Some(&pq), Domain::Record, &h, &format!("{ed}.{other_pq}")).is_err());
        // A hybrid signature is refused for a key the verifier knows as classical.
        assert!(verify(&pk, None, Domain::Record, &h, &sig).is_err());
        // Three parts, or an empty ML-DSA half, are malformed.
        assert!(verify(&pk, Some(&pq), Domain::Record, &h, &format!("{sig}.x")).is_err());
        assert!(verify(&pk, Some(&pq), Domain::Record, &h, &format!("{ed}.")).is_err());
        // The secret round-trips in the 64-byte form.
        let again = Keypair::from_seed_b64(&k.secret_b64()).unwrap();
        assert_eq!(again.pq_public_key_b64().unwrap(), pq);
        assert!(!Keypair::from_seed_b64(&classical.secret_b64()).unwrap().is_hybrid());
    }
}

#[cfg(test)]
mod zeroize_on_drop {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    fn wiped_on_drop<T: ZeroizeOnDrop>() {}

    /// Every private part of a `Keypair`, the copies `Clone` makes included, wipes itself on drop:
    /// the Ed25519 key and the ML-DSA-65 key (its seed and its expanded form). This fails to compile
    /// when `ml-dsa` is built without its `zeroize` feature.
    #[test]
    fn every_private_part_of_a_key_is_wiped_on_drop() {
        wiped_on_drop::<SigningKey>();
        wiped_on_drop::<ml_dsa::SigningKey<MlDsa65>>();
        wiped_on_drop::<ml_dsa::ExpandedSigningKey<MlDsa65>>();
        let k = Keypair::from_seeds(&[1; 32], &[2; 32]);
        let c = k.clone();
        assert_eq!(c.secret_b64(), k.secret_b64());
        assert_eq!(
            Keypair::from_seed_b64(&k.secret_b64()).unwrap().pq_public_key(),
            k.pq_public_key()
        );
    }
}
