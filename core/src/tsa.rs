//! RFC 3161 time-stamp tokens over an anchor (spec 1.4 §4.1): a DER reader for the token and the
//! certificates in it, and the checks of §4.1 in their order. The signature arithmetic is
//! RustCrypto's (`rsa`, `p256`, `p384`, feature `tsa`); everything else is here, so every verifier
//! reads a token the same way.

use base64::{engine::general_purpose::STANDARD, Engine};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The largest token (decoded) a verifier reads.
pub const MAX_TOKEN_BYTES: usize = 65_536;
/// The longest certificate chain, the signer's certificate included.
pub const MAX_CHAIN: usize = 8;
/// The most certificate signatures a verifier checks for one token's chain (§4.1): 2 × `MAX_CHAIN`.
pub const MAX_SIGNATURE_CHECKS: usize = 2 * MAX_CHAIN;
/// `MAX_CLOCK_SKEW` (§2.2): how far `genTime` may be before the anchor's `created`.
const SKEW_MS: i64 = 300_000;

/// What a token shows about its anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaResult {
    /// Verified against a trust anchor: the TSA saw `anchor_hash` at `time` (`genTime`).
    Verified { time_ms: i64, time: String, tsa: String },
    /// Could not be judged (no trust anchor given, an algorithm this verifier lacks, no chain to a
    /// trust anchor given): never counts as verified.
    NotChecked(String),
    /// The token is broken or is not for this anchor.
    Failed(String),
}

// --- DER ------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

type R<T> = std::result::Result<T, String>;

fn bad(what: &str) -> String {
    format!("the token is not valid DER: {what}")
}

/// One DER element at the start of `input`, and what follows it. Definite lengths in their
/// shortest form only, single-byte tags only.
fn read(input: &[u8]) -> R<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first().ok_or_else(|| bad("an element ends early"))?;
    if tag & 0x1f == 0x1f {
        return Err(bad("a multi-byte tag"));
    }
    let (&first, rest) = rest.split_first().ok_or_else(|| bad("an element ends early"))?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 {
            return Err(bad("an indefinite length (BER)"));
        }
        if n > 4 || rest.len() < n {
            return Err(bad("a length too long"));
        }
        if rest[0] == 0 {
            return Err(bad("a length not in its shortest form"));
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        if len < 0x80 {
            return Err(bad("a length not in its shortest form"));
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(bad("an element longer than its input"));
    }
    let head = input.len() - rest.len();
    Ok((
        Tlv {
            tag,
            body: &rest[..len],
            raw: &input[..head + len],
        },
        &rest[len..],
    ))
}

/// The one element `input` holds, with nothing after it.
fn whole(input: &[u8]) -> R<Tlv<'_>> {
    let (t, rest) = read(input)?;
    if !rest.is_empty() {
        return Err(bad("bytes after the end"));
    }
    Ok(t)
}

/// The elements of a constructed element, in order.
struct Items<'a>(&'a [u8]);

impl<'a> Items<'a> {
    fn of(t: Tlv<'a>) -> Self {
        Items(t.body)
    }
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }
    fn next(&mut self) -> R<Option<Tlv<'a>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (t, rest) = read(self.0)?;
        self.0 = rest;
        Ok(Some(t))
    }
    fn take(&mut self, tag: u8, what: &str) -> R<Tlv<'a>> {
        match self.next()? {
            Some(t) if t.tag == tag => Ok(t),
            _ => Err(format!("the token is malformed: {what}")),
        }
    }
    fn optional(&mut self, tag: u8) -> R<Option<Tlv<'a>>> {
        if self.peek() == Some(tag) {
            self.next()
        } else {
            Ok(None)
        }
    }
    fn all(mut self) -> R<Vec<Tlv<'a>>> {
        let mut v = Vec::new();
        while let Some(t) = self.next()? {
            v.push(t);
        }
        Ok(v)
    }
    fn end(&self, what: &str) -> R<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(format!("the token is malformed: {what}"))
        }
    }
}

const SEQ: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const INT: u8 = 0x02;
const OCTETS: u8 = 0x04;
const BITS: u8 = 0x03;
const NULL: u8 = 0x05;
const BOOL: u8 = 0x01;

mod oid {
    pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    pub const TST_INFO: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];
    pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    pub const SIGNING_CERT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c];
    pub const SIGNING_CERT_V2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f];
    pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    pub const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    pub const RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    pub const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    pub const ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => Sha1::digest(data).to_vec(),
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// An AlgorithmIdentifier: its OID, and whether its parameters are absent or NULL.
fn alg_id(t: Tlv<'_>) -> R<(&[u8], Option<Tlv<'_>>)> {
    if t.tag != SEQ {
        return Err("the token is malformed: an algorithm identifier".into());
    }
    let mut it = Items::of(t);
    let o = it.take(OID, "an algorithm identifier")?;
    let params = it.next()?;
    it.end("an algorithm identifier")?;
    Ok((o.body, params))
}

fn no_params(p: Option<Tlv<'_>>) -> bool {
    p.is_none_or(|p| p.tag == NULL && p.body.is_empty())
}

/// A digest algorithm (SHA-256, SHA-384, SHA-512; SHA-1 only where `sha1` allows it).
fn digest_alg(t: Tlv<'_>, sha1: bool) -> R<Option<HashAlg>> {
    let (o, p) = alg_id(t)?;
    if !no_params(p) {
        return Ok(None);
    }
    Ok(match o {
        x if x == oid::SHA256 => Some(HashAlg::Sha256),
        x if x == oid::SHA384 => Some(HashAlg::Sha384),
        x if x == oid::SHA512 => Some(HashAlg::Sha512),
        x if sha1 && x == oid::SHA1 => Some(HashAlg::Sha1),
        _ => None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scheme {
    Rsa,
    Ecdsa,
}

/// A signature algorithm: its scheme and hash. `rsaEncryption` takes the hash from `digest`.
fn sig_alg(t: Tlv<'_>, digest: Option<HashAlg>) -> R<Option<(Scheme, HashAlg)>> {
    let (o, p) = alg_id(t)?;
    let rsa = |h: HashAlg| if no_params(p) { Some((Scheme::Rsa, h)) } else { None };
    let ec = |h: HashAlg| if p.is_none() { Some((Scheme::Ecdsa, h)) } else { None };
    Ok(match o {
        x if x == oid::RSA => digest.filter(|h| *h != HashAlg::Sha1).and_then(rsa),
        x if x == oid::RSA_SHA256 => rsa(HashAlg::Sha256),
        x if x == oid::RSA_SHA384 => rsa(HashAlg::Sha384),
        x if x == oid::RSA_SHA512 => rsa(HashAlg::Sha512),
        x if x == oid::ECDSA_SHA256 => ec(HashAlg::Sha256),
        x if x == oid::ECDSA_SHA384 => ec(HashAlg::Sha384),
        x if x == oid::ECDSA_SHA512 => ec(HashAlg::Sha512),
        _ => None,
    })
}

// --- time -------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The days of month `m` of year `y` (proleptic Gregorian): a date past them (31 February) is no date.
fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

/// A UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSS[.fraction]Z`) as ms since
/// 1970, the fraction cut to milliseconds. Every character before `Z` or the fraction is an ASCII
/// digit (no sign, no space, no other script), read byte by byte, as every verifier reads it.
fn asn1_time(t: Tlv<'_>) -> R<i64> {
    let b = t.body;
    let malformed = || "a malformed time".to_string();
    let ylen = match t.tag {
        0x17 if b.len() == 13 => 2,
        0x18 if b.len() >= 15 => 4,
        _ => return Err(malformed()),
    };
    if !b[..ylen + 10].iter().all(u8::is_ascii_digit) || b.last() != Some(&b'Z') {
        return Err(malformed());
    }
    let num = |from: usize, len: usize| {
        b[from..from + len]
            .iter()
            .fold(0i64, |v, d| v * 10 + i64::from(d - b'0'))
    };
    let y = match ylen {
        2 if num(0, 2) >= 50 => 1900 + num(0, 2),
        2 => 2000 + num(0, 2),
        _ => num(0, 4),
    };
    let (mo, d, h, mi, se) = (
        num(ylen, 2),
        num(ylen + 2, 2),
        num(ylen + 4, 2),
        num(ylen + 6, 2),
        num(ylen + 8, 2),
    );
    let mut ms = 0i64;
    let tail = &b[ylen + 10..b.len() - 1];
    if !tail.is_empty() {
        if t.tag != 0x18 || tail[0] != b'.' || tail.len() < 2 || !tail[1..].iter().all(u8::is_ascii_digit) {
            return Err(malformed());
        }
        let f = &tail[1..tail.len().min(4)];
        ms = f.iter().fold(0i64, |v, d| v * 10 + i64::from(d - b'0')) * [100, 10, 1][f.len() - 1];
    }
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59 {
        return Err(malformed());
    }
    Ok(((days_from_civil(y, mo, d) * 24 + h) * 60 + mi) * 60_000 + se * 1000 + ms)
}

// --- certificates --------------------------------------------------------------------------

// Read only by the signature arithmetic, which needs feature `tsa`.
#[cfg_attr(not(feature = "tsa"), allow(dead_code))]
enum PubKey<'a> {
    Rsa { n: &'a [u8], e: &'a [u8] },
    P256(&'a [u8]),
    P384(&'a [u8]),
    Other,
}

struct Cert<'a> {
    raw: &'a [u8],
    tbs: &'a [u8],
    sig_alg: Tlv<'a>,
    sig: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: i64,
    not_after: i64,
    key: PubKey<'a>,
    /// `cA` of basicConstraints, false when the extension is absent.
    ca: bool,
    /// The extended key usage: whether it is critical, and its purposes.
    eku: Option<(bool, Vec<&'a [u8]>)>,
    ski: Option<&'a [u8]>,
    /// Whether keyUsage holds keyCertSign; `None` when the extension is absent.
    key_cert_sign: Option<bool>,
    /// The first critical extension that is not one of `KNOWN_EXTENSIONS`.
    unknown_critical: Option<&'a [u8]>,
}

/// The certificate extensions a verifier knows (§4.1): a certificate with any other one marked
/// critical is not used (RFC 5280 §4.2).
const KNOWN_EXTENSIONS: [&[u8]; 5] = [
    oid::BASIC_CONSTRAINTS,
    oid::KEY_USAGE,
    oid::EXT_KEY_USAGE,
    oid::SUBJECT_KEY_ID,
    oid::AUTHORITY_KEY_ID,
];

/// Why a certificate cannot be used by this verifier, or None.
fn unknown_critical(c: &Cert<'_>) -> Option<String> {
    c.unknown_critical.map(|o| {
        format!(
            "unsupported: a certificate with a critical extension this verifier does not know ({})",
            oid_text(o)
        )
    })
}

/// An OBJECT IDENTIFIER's body in dotted form, for people.
fn oid_text(o: &[u8]) -> String {
    let mut arcs: Vec<u128> = Vec::new();
    let mut cur: u128 = 0;
    for &b in o {
        cur = (cur << 7) | u128::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(cur);
            cur = 0;
        }
        if cur > u128::from(u64::MAX) {
            return hex::encode(o);
        }
    }
    let Some(&first) = arcs.first() else {
        return hex::encode(o);
    };
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    std::iter::once(a)
        .chain(std::iter::once(b))
        .chain(arcs[1..].iter().copied())
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn bit_string(t: Tlv<'_>) -> R<&[u8]> {
    match t.body.split_first() {
        Some((0, rest)) if t.tag == BITS => Ok(rest),
        _ => Err("the token is malformed: a bit string".into()),
    }
}

fn unsigned(i: &[u8]) -> &[u8] {
    let mut i = i;
    while i.len() > 1 && i[0] == 0 {
        i = &i[1..];
    }
    i
}

fn public_key(spki: Tlv<'_>) -> R<PubKey<'_>> {
    let mut it = Items::of(spki);
    let (o, params) = alg_id(it.take(SEQ, "a public key")?)?;
    let bits = bit_string(it.take(BITS, "a public key")?)?;
    it.end("a public key")?;
    if o == oid::RSA {
        let k = whole(bits)?;
        let mut kt = Items::of(k);
        let n = kt.take(INT, "an RSA key")?.body;
        let e = kt.take(INT, "an RSA key")?.body;
        kt.end("an RSA key")?;
        return Ok(PubKey::Rsa {
            n: unsigned(n),
            e: unsigned(e),
        });
    }
    if o == oid::EC_PUBLIC_KEY {
        return Ok(match params {
            Some(p) if p.tag == OID && p.body == oid::P256 => PubKey::P256(bits),
            Some(p) if p.tag == OID && p.body == oid::P384 => PubKey::P384(bits),
            _ => PubKey::Other,
        });
    }
    Ok(PubKey::Other)
}

fn cert(raw: &[u8]) -> R<Cert<'_>> {
    let c = whole(raw)?;
    let mut it = Items::of(c);
    let tbs = it.take(SEQ, "a certificate")?;
    let sig_alg = it.take(SEQ, "a certificate")?;
    let sig = bit_string(it.take(BITS, "a certificate")?)?;
    it.end("a certificate")?;
    let mut t = Items::of(tbs);
    t.optional(0xa0)?;
    let serial = t.take(INT, "a certificate serial number")?.body;
    // The signature algorithm outside the signed part is read here, as an algorithm identifier,
    // and must be the one inside it (RFC 5280 §4.1.1.2): a malformed one breaks the token at
    // step 1 in every verifier, never later as an algorithm it does not know.
    let inner_alg = t.take(SEQ, "a certificate signature algorithm")?;
    alg_id(sig_alg)?;
    if inner_alg.raw != sig_alg.raw {
        return Err("the token is malformed: a certificate's two signature algorithms differ".into());
    }
    let issuer = t.take(SEQ, "a certificate issuer")?.raw;
    let mut validity = Items::of(t.take(SEQ, "a certificate validity")?);
    let nb = validity
        .next()?
        .ok_or("the token is malformed: a certificate validity")?;
    let na = validity
        .next()?
        .ok_or("the token is malformed: a certificate validity")?;
    validity.end("a certificate validity")?;
    let subject = t.take(SEQ, "a certificate subject")?.raw;
    let key = public_key(t.take(SEQ, "a certificate key")?)?;
    t.optional(0x81)?;
    t.optional(0x82)?;
    let (mut ca, mut eku, mut ski, mut key_cert_sign, mut unknown) = (false, None, None, None, None);
    if let Some(ext) = t.optional(0xa3)? {
        let mut seen: Vec<&[u8]> = Vec::new();
        let exts = whole(ext.body)?;
        if exts.tag != SEQ {
            return Err("the token is malformed: certificate extensions".into());
        }
        for e in Items::of(exts).all()? {
            let mut x = Items::of(e);
            let o = x.take(OID, "a certificate extension")?.body;
            let critical = match x.optional(BOOL)? {
                Some(b) => b.body == [0xff],
                None => false,
            };
            let v = x.take(OCTETS, "a certificate extension")?.body;
            x.end("a certificate extension")?;
            if seen.contains(&o) {
                return Err("the token is malformed: a certificate extension twice".into());
            }
            seen.push(o);
            if critical && unknown.is_none() && !KNOWN_EXTENSIONS.contains(&o) {
                unknown = Some(o);
            }
            if o == oid::KEY_USAGE {
                // A BIT STRING: its unused-bits count, then the bits; keyCertSign is bit 5.
                let k = whole(v)?;
                match k.body.split_first() {
                    Some((&unused, rest)) if k.tag == BITS && unused <= 7 => {
                        key_cert_sign = Some(rest.first().is_some_and(|b| b & 0x04 != 0));
                    }
                    _ => return Err("the token is malformed: a key usage".into()),
                }
            } else if o == oid::BASIC_CONSTRAINTS {
                let mut b = Items::of(whole(v)?);
                ca = b.optional(BOOL)?.is_some_and(|x| x.body == [0xff]);
            } else if o == oid::EXT_KEY_USAGE {
                let purposes = Items::of(whole(v)?).all()?;
                if purposes.iter().any(|p| p.tag != OID) {
                    return Err("the token is malformed: an extended key usage".into());
                }
                eku = Some((critical, purposes.iter().map(|p| p.body).collect()));
            } else if o == oid::SUBJECT_KEY_ID {
                let k = whole(v)?;
                if k.tag == OCTETS {
                    ski = Some(k.body);
                }
            }
        }
    }
    t.end("a certificate")?;
    Ok(Cert {
        raw,
        tbs: tbs.raw,
        sig_alg,
        sig,
        serial: unsigned(serial),
        issuer,
        subject,
        not_before: asn1_time(nb)?,
        not_after: asn1_time(na)?,
        key,
        ca,
        eku,
        ski,
        key_cert_sign,
        unknown_critical: unknown,
    })
}

/// The first common name of a Name, for people.
fn common_name(name: &[u8]) -> String {
    let read_cn = || -> R<Option<String>> {
        for rdn in Items::of(whole(name)?).all()? {
            for atv in Items::of(rdn).all()? {
                let mut a = Items::of(atv);
                if a.take(OID, "a name")?.body == oid::COMMON_NAME {
                    if let Some(v) = a.next()? {
                        if matches!(v.tag, 0x0c | 0x13 | 0x16) {
                            return Ok(std::str::from_utf8(v.body).ok().map(str::to_string));
                        }
                    }
                }
            }
        }
        Ok(None)
    };
    read_cn()
        .ok()
        .flatten()
        .unwrap_or_else(|| "(no readable common name)".into())
}

/// Whether `key` verifies `sig` over a message whose hash (with `alg`) is `hashed`.
/// `Err` when the key or the scheme is one this verifier does not support.
fn verify_sig(key: &PubKey<'_>, scheme: Scheme, alg: HashAlg, hashed: &[u8], sig: &[u8]) -> R<bool> {
    #[cfg(feature = "tsa")]
    {
        match (key, scheme) {
            (PubKey::Rsa { n, e }, Scheme::Rsa) => {
                use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
                let prefix: &[u8] = match alg {
                    HashAlg::Sha256 => &hex_lit::SHA256_PREFIX,
                    HashAlg::Sha384 => &hex_lit::SHA384_PREFIX,
                    HashAlg::Sha512 => &hex_lit::SHA512_PREFIX,
                    HashAlg::Sha1 => return Err("unsupported algorithm: RSA with SHA-1".into()),
                };
                let bits = rsa_bits(n);
                if !(2048..=8192).contains(&bits) {
                    return Err(format!("unsupported algorithm: an RSA key of {bits} bits"));
                }
                if !rsa_exponent_ok(e) {
                    return Ok(false);
                }
                let Ok(k) = PublicKey::new_with_size_limits(
                    BoxedUint::from_be_slice_vartime(n),
                    BoxedUint::from_be_slice_vartime(e),
                    2048..=8192,
                ) else {
                    return Ok(false);
                };
                let pad = Pkcs1v15Sign {
                    hash_len: Some(hashed.len()),
                    prefix: prefix.into(),
                };
                Ok(k.verify(pad, hashed, sig).is_ok())
            }
            (PubKey::P256(point), Scheme::Ecdsa) => {
                use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
                let (Ok(k), Ok(s)) = (VerifyingKey::from_sec1_bytes(point), Signature::from_der(sig)) else {
                    return Ok(false);
                };
                Ok(k.verify_prehash(hashed, &s).is_ok())
            }
            (PubKey::P384(point), Scheme::Ecdsa) => {
                use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
                let (Ok(k), Ok(s)) = (VerifyingKey::from_sec1_bytes(point), Signature::from_der(sig)) else {
                    return Ok(false);
                };
                Ok(k.verify_prehash(hashed, &s).is_ok())
            }
            (PubKey::Other, _) => Err("unsupported algorithm: the certificate's key".into()),
            _ => Ok(false), // a key of one kind and a signature of the other
        }
    }
    #[cfg(not(feature = "tsa"))]
    {
        let _ = (key, scheme, alg, hashed, sig);
        Err("built without RFC 3161 support".into())
    }
}

#[cfg_attr(not(feature = "tsa"), allow(dead_code))]
/// The size of an RSA modulus (unsigned, big-endian) in bits: 0 for an empty or zero one.
fn rsa_bits(n: &[u8]) -> usize {
    match n.iter().position(|b| *b != 0) {
        Some(i) => (n.len() - i) * 8 - n[i].leading_zeros() as usize,
        None => 0,
    }
}

/// The largest RSA public exponent a verifier takes (§4.1), RustCrypto's bound: 2^33 - 1.
#[cfg_attr(not(feature = "tsa"), allow(dead_code))]
const MAX_RSA_EXPONENT: u64 = (1 << 33) - 1;

/// Whether an RSA public exponent (unsigned, big-endian) is one a verifier takes (§4.1): odd,
/// from 3 to 2^33 - 1. A key with any other is not used: a signature checked with it does not
/// verify. Judged before any arithmetic, so a huge exponent costs nothing.
#[cfg_attr(not(feature = "tsa"), allow(dead_code))]
fn rsa_exponent_ok(e: &[u8]) -> bool {
    let e = match e.iter().position(|b| *b != 0) {
        Some(i) => &e[i..],
        None => return false,
    };
    if e.len() > 8 {
        return false;
    }
    let v = e.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
    (3..=MAX_RSA_EXPONENT).contains(&v) && v % 2 == 1
}

#[cfg(feature = "tsa")]
mod hex_lit {
    // DigestInfo prefixes of RSASSA-PKCS1-v1_5 (RFC 8017 §9.2, note 1).
    pub const SHA256_PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
        0x20,
    ];
    pub const SHA384_PREFIX: [u8; 19] = [
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04,
        0x30,
    ];
    pub const SHA512_PREFIX: [u8; 19] = [
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04,
        0x40,
    ];
}

/// Whether `issuer`'s key verifies `c`'s signature. `Err` for an algorithm this verifier lacks.
fn issued_by(c: &Cert<'_>, issuer: &Cert<'_>) -> R<bool> {
    let Some((scheme, alg)) = sig_alg(c.sig_alg, None)? else {
        return Err("unsupported algorithm: a certificate signature".into());
    };
    verify_sig(&issuer.key, scheme, alg, &alg.digest(c.tbs), c.sig)
}

// --- the token ---------------------------------------------------------------------------

enum Sid<'a> {
    IssuerSerial(&'a [u8], &'a [u8]),
    Ski(&'a [u8]),
}

struct Token<'a> {
    certs: Vec<&'a [u8]>,
    econtent: &'a [u8],
    sid: Sid<'a>,
    digest_alg: Tlv<'a>,
    sig_alg: Tlv<'a>,
    signed_attrs: &'a [u8],
    signature: &'a [u8],
    message_digest: &'a [u8],
    /// The ESS hash algorithm and the hash of the signer certificate.
    ess: (HashAlg, &'a [u8]),
    imprint_alg: Tlv<'a>,
    imprint: &'a [u8],
    gen_time: i64,
    /// The TSTInfo's `nonce` (its INTEGER bytes), when the TSA echoed one.
    nonce: Option<&'a [u8]>,
}

fn parse_token(der: &[u8]) -> R<Token<'_>> {
    let ci = whole(der)?;
    if ci.tag != SEQ {
        return Err("the token is malformed: not a ContentInfo".into());
    }
    let mut it = Items::of(ci);
    if it.take(OID, "a ContentInfo")?.body != oid::SIGNED_DATA {
        return Err("the token is malformed: not signedData".into());
    }
    let sd = whole(it.take(0xa0, "a ContentInfo")?.body)?;
    it.end("a ContentInfo")?;
    if sd.tag != SEQ {
        return Err("the token is malformed: SignedData".into());
    }
    let mut s = Items::of(sd);
    s.take(INT, "the SignedData version")?;
    s.take(SET, "the SignedData digest algorithms")?;
    let mut eci = Items::of(s.take(SEQ, "the encapsulated content")?);
    if eci.take(OID, "the encapsulated content")?.body != oid::TST_INFO {
        return Err("the token is malformed: its content is not a TSTInfo".into());
    }
    let econtent = whole(eci.take(0xa0, "the TSTInfo")?.body)?;
    eci.end("the encapsulated content")?;
    if econtent.tag != OCTETS {
        return Err("the token is malformed: the TSTInfo".into());
    }
    let certs = match s.optional(0xa0)? {
        Some(c) => Items::of(c).all()?.into_iter().map(|c| c.raw).collect(),
        None => Vec::new(),
    };
    s.optional(0xa1)?;
    let signers = Items::of(s.take(SET, "the signer infos")?).all()?;
    s.end("SignedData")?;
    let [si] = signers.as_slice() else {
        return Err("the token is malformed: it has not exactly one signer".into());
    };
    let mut si = Items::of(*si);
    si.take(INT, "the signer info version")?;
    let sid = match si.next()? {
        Some(t) if t.tag == SEQ => {
            let mut x = Items::of(t);
            let issuer = x.take(SEQ, "the signer's issuer")?.raw;
            let serial = x.take(INT, "the signer's serial number")?.body;
            x.end("the signer identifier")?;
            Sid::IssuerSerial(issuer, unsigned(serial))
        }
        Some(t) if t.tag == 0x80 => Sid::Ski(t.body),
        _ => return Err("the token is malformed: the signer identifier".into()),
    };
    let digest_alg = si.take(SEQ, "the signer's digest algorithm")?;
    let attrs = si.take(0xa0, "the signed attributes are missing")?;
    let sig_alg = si.take(SEQ, "the signer's signature algorithm")?;
    let signature = si.take(OCTETS, "the signature")?.body;
    si.optional(0xa1)?;
    si.end("the signer info")?;

    let (mut ctype, mut md, mut ess) = (None, None, None);
    let mut seen: Vec<&[u8]> = Vec::new();
    for a in Items::of(attrs).all()? {
        let mut x = Items::of(a);
        let o = x.take(OID, "a signed attribute")?.body;
        let vals = Items::of(x.take(SET, "a signed attribute")?).all()?;
        x.end("a signed attribute")?;
        if seen.contains(&o) {
            return Err("the token is malformed: a signed attribute twice".into());
        }
        seen.push(o);
        let [v] = vals.as_slice() else {
            return Err("the token is malformed: a signed attribute with not exactly one value".into());
        };
        if o == oid::CONTENT_TYPE {
            ctype = Some(*v);
        } else if o == oid::MESSAGE_DIGEST {
            md = Some(*v);
        } else if o == oid::SIGNING_CERT || o == oid::SIGNING_CERT_V2 {
            if ess.is_some() {
                return Err("the token is malformed: two signing certificate attributes".into());
            }
            // SigningCertificate(V2): certs, then policies (optional), and nothing else; its first
            // ESSCertID(v2): [hashAlgorithm], certHash, then issuerSerial (optional).
            if v.tag != SEQ {
                return Err("the token is malformed: the signing certificate".into());
            }
            let mut sc = Items::of(*v);
            let mut ids = Items::of(sc.take(SEQ, "the signing certificate")?);
            sc.optional(SEQ)?;
            sc.end("the signing certificate")?;
            let mut id = Items::of(ids.take(SEQ, "the signing certificate")?);
            let alg = if o == oid::SIGNING_CERT {
                HashAlg::Sha1
            } else if id.peek() == Some(SEQ) {
                digest_alg_v2(id.next()?.unwrap())?
            } else {
                HashAlg::Sha256
            };
            let hash = id.take(OCTETS, "the signing certificate hash")?.body;
            id.optional(SEQ)?;
            id.end("the signing certificate")?;
            ess = Some((alg, hash));
        }
    }
    match ctype {
        Some(t) if t.tag == OID && t.body == oid::TST_INFO => {}
        _ => return Err("the token is malformed: its content-type attribute".into()),
    }
    let md = match md {
        Some(t) if t.tag == OCTETS => t.body,
        _ => return Err("the token is malformed: its message-digest attribute".into()),
    };
    let ess = ess.ok_or("the token is malformed: no signing certificate attribute")?;

    let tst = whole(econtent.body)?;
    if tst.tag != SEQ {
        return Err("the token is malformed: the TSTInfo".into());
    }
    let mut t = Items::of(tst);
    if t.take(INT, "the TSTInfo version")?.body != [1] {
        return Err("the token is malformed: TSTInfo version is not 1".into());
    }
    t.take(OID, "the TSTInfo policy")?;
    let mut mi = Items::of(t.take(SEQ, "the message imprint")?);
    let imprint_alg = mi.take(SEQ, "the message imprint")?;
    let imprint = mi.take(OCTETS, "the message imprint")?.body;
    mi.end("the message imprint")?;
    t.take(INT, "the TSTInfo serial number")?;
    let gt = t.take(0x18, "the genTime")?;
    let gen_time = asn1_time(gt).map_err(|e| format!("the token is malformed: {e}"))?;
    // Then accuracy, ordering, nonce, tsa ([0]) and extensions ([1]), each optional, in that order,
    // and nothing after them. The nonce is read for the witness (§4.1, getting it).
    t.optional(SEQ)?;
    t.optional(BOOL)?;
    let nonce = t.optional(INT)?.map(|n| n.body);
    t.optional(0xa0)?;
    t.optional(0xa1)?;
    t.end("the TSTInfo")?;
    Ok(Token {
        certs,
        econtent: econtent.body,
        sid,
        digest_alg,
        sig_alg,
        signed_attrs: attrs.raw,
        signature,
        message_digest: md,
        ess,
        imprint_alg,
        imprint,
        gen_time,
        nonce,
    })
}

/// The hash algorithm of an ESSCertIDv2 (any of the SHA-2 family; an unknown one is malformed).
fn digest_alg_v2(t: Tlv<'_>) -> R<HashAlg> {
    digest_alg(t, false)?.ok_or_else(|| "the token is malformed: the signing certificate hash algorithm".into())
}

/// Read a file of trust anchors: PEM certificates, or DER certificates one after another.
pub fn read_certificates(data: &[u8]) -> R<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(data)
        .ok()
        .filter(|t| t.contains("-----BEGIN CERTIFICATE-----"));
    let mut out = Vec::new();
    if let Some(text) = text {
        let mut rest = text;
        while let Some(i) = rest.find("-----BEGIN CERTIFICATE-----") {
            let body = &rest[i + 27..];
            let j = body
                .find("-----END CERTIFICATE-----")
                .ok_or("a PEM certificate without its END line")?;
            let b64: String = body[..j].chars().filter(|c| !c.is_whitespace()).collect();
            out.push(
                STANDARD
                    .decode(b64)
                    .map_err(|_| "a PEM certificate that is not base64".to_string())?,
            );
            rest = &body[j + 25..];
        }
    } else {
        let mut rest = data;
        while !rest.is_empty() {
            let (t, r) = read(rest).map_err(|_| "neither PEM nor DER certificates".to_string())?;
            out.push(t.raw.to_vec());
            rest = r;
        }
    }
    for c in &out {
        cert(c).map_err(|e| format!("a certificate that cannot be read ({e})"))?;
    }
    if out.is_empty() {
        return Err("no certificate in it".into());
    }
    Ok(out)
}

/// Verify an anchor's `tsa` (§4.1): `anchor_hash` and `created` (ms) are the anchor's, `roots`
/// the auditor's trust anchors (`--tsa-roots`), `None` when none were given.
/// The longest standard base64 of a token of `MAX_TOKEN_BYTES`: a longer `tsa` is refused before
/// it is decoded.
pub const MAX_TOKEN_BASE64: usize = MAX_TOKEN_BYTES.div_ceil(3) * 4;

pub fn verify_token(b64: &str, anchor_hash: &[u8; 32], created_ms: i64, roots: Option<&[Vec<u8>]>) -> TsaResult {
    if b64.len() > MAX_TOKEN_BASE64 {
        return TsaResult::Failed(format!("the token is longer than {MAX_TOKEN_BYTES} bytes"));
    }
    let Ok(der) = STANDARD.decode(b64) else {
        return TsaResult::Failed("tsa is not standard base64".into());
    };
    if der.len() > MAX_TOKEN_BYTES {
        return TsaResult::Failed(format!("the token is longer than {MAX_TOKEN_BYTES} bytes"));
    }
    match check(&der, anchor_hash, created_ms, roots, false) {
        Ok(r) => r,
        Err(e) => TsaResult::Failed(e),
    }
}

/// Step 7's answer (§4.1): everything but the chain was checked.
const NO_ROOTS: &str = "no TSA trust anchor given (--tsa-roots)";

/// §4.1 steps 1 to 8. `witness`: the witness accepting a token (`accept_response`), which with no
/// trust anchors also refuses a signer certificate step 8 would not use, so it never keeps a token
/// no verifier can verify.
fn check(
    der: &[u8],
    anchor_hash: &[u8; 32],
    created_ms: i64,
    roots: Option<&[Vec<u8>]>,
    witness: bool,
) -> R<TsaResult> {
    // 1. the form
    let tok = parse_token(der)?;
    let token_certs: Vec<Cert<'_>> = tok.certs.iter().map(|c| cert(c)).collect::<R<_>>()?;
    let root_certs: Vec<Cert<'_>> = roots.unwrap_or(&[]).iter().filter_map(|c| cert(c).ok()).collect();
    // 2. the imprint: SHA-256 of this anchor's anchor_hash
    if digest_alg(tok.imprint_alg, false)? != Some(HashAlg::Sha256) || tok.imprint != anchor_hash {
        return Err("the token is over another digest: it is not for this anchor".into());
    }
    // 3. the signer's algorithms
    let Some(digest) = digest_alg(tok.digest_alg, false)? else {
        return Ok(TsaResult::NotChecked(
            "unsupported algorithm: the signer's digest".into(),
        ));
    };
    let Some((scheme, sig_hash)) = sig_alg(tok.sig_alg, Some(digest))? else {
        return Ok(TsaResult::NotChecked(
            "unsupported algorithm: the signer's signature".into(),
        ));
    };
    // 4. the message digest, the signer certificate, the signature
    if digest.digest(tok.econtent) != tok.message_digest {
        return Err("the message-digest attribute is not the hash of the TSTInfo".into());
    }
    let all: Vec<&Cert<'_>> = token_certs.iter().chain(root_certs.iter()).collect();
    let signer = all.iter().copied().find(|c| {
        let id = match tok.sid {
            Sid::IssuerSerial(issuer, serial) => c.issuer == issuer && c.serial == serial,
            Sid::Ski(k) => c.ski == Some(k),
        };
        id && tok.ess.0.digest(c.raw) == tok.ess.1
    });
    let Some(signer) = signer else {
        return Err("no certificate matches the token's signer and its signing certificate hash".into());
    };
    let mut signed = tok.signed_attrs.to_vec();
    signed[0] = SET;
    match verify_sig(&signer.key, scheme, sig_hash, &sig_hash.digest(&signed), tok.signature) {
        Ok(true) => {}
        Ok(false) => return Err("the TSA's signature does not verify".into()),
        Err(e) => return Ok(TsaResult::NotChecked(e)),
    }
    // 5. a TSA's certificate
    match &signer.eku {
        Some((true, p)) if p.len() == 1 && p[0] == oid::TIME_STAMPING => {}
        _ => {
            return Err(
                "the signer's certificate is not a TSA's (extended key usage: critical, time stamping only)".into(),
            )
        }
    }
    // 6. made after the anchor
    if tok.gen_time < created_ms - SKEW_MS {
        return Err(format!(
            "genTime {} is before the anchor was made ({})",
            crate::time::format(tok.gen_time),
            crate::time::format(created_ms)
        ));
    }
    // 7. trust anchors given
    if roots.is_none() {
        if let Some(why) = unknown_critical(signer).filter(|_| witness) {
            return Ok(TsaResult::NotChecked(why));
        }
        return Ok(TsaResult::NotChecked(NO_ROOTS.into()));
    }
    // 8. the chain to a trust anchor
    let roots = roots.unwrap_or(&[]);
    let valid = |c: &Cert<'_>| c.not_before <= tok.gen_time && tok.gen_time <= c.not_after;
    if !valid(signer) {
        return Ok(TsaResult::NotChecked(
            "the TSA's certificate was not valid at genTime".into(),
        ));
    }
    if let Some(why) = unknown_critical(signer) {
        return Ok(TsaResult::NotChecked(why));
    }
    let mut chain: Vec<&Cert<'_>> = vec![signer];
    let mut unsupported = None;
    // A hostile token can hold many would-be issuers with costly keys: at most `MAX_SIGNATURE_CHECKS`
    // certificate signatures are checked, each (certificate, issuer) pair once.
    let mut checked: Vec<(&[u8], &[u8], R<bool>)> = Vec::new();
    'walk: while chain.len() <= MAX_CHAIN {
        let cur = *chain.last().unwrap();
        if roots.iter().any(|r| r.as_slice() == cur.raw) {
            return Ok(TsaResult::Verified {
                time_ms: tok.gen_time,
                time: crate::time::format(tok.gen_time),
                tsa: common_name(signer.subject),
            });
        }
        for cand in all.iter().copied() {
            // An issuer is a CA (basicConstraints cA) whose keyUsage, when present, holds
            // keyCertSign (RFC 5280 §6.1.4 (k), (n)).
            if cand.subject != cur.issuer
                || !cand.ca
                || cand.key_cert_sign == Some(false)
                || !valid(cand)
                || chain.iter().any(|c| c.raw == cand.raw)
            {
                continue;
            }
            if let Some(why) = unknown_critical(cand) {
                unsupported = Some(why);
                continue;
            }
            let got = match checked.iter().find(|c| c.0 == cur.raw && c.1 == cand.raw) {
                Some(c) => c.2.clone(),
                None => {
                    if checked.len() >= MAX_SIGNATURE_CHECKS {
                        return Ok(TsaResult::NotChecked(format!(
                            "the chain needs more than {MAX_SIGNATURE_CHECKS} certificate signatures checked"
                        )));
                    }
                    let r = issued_by(cur, cand);
                    checked.push((cur.raw, cand.raw, r.clone()));
                    r
                }
            };
            match got {
                Ok(true) => {
                    chain.push(cand);
                    continue 'walk;
                }
                Ok(false) => {}
                Err(e) => unsupported = Some(e),
            }
        }
        break;
    }
    Ok(TsaResult::NotChecked(unsupported.unwrap_or_else(|| {
        "the TSA's certificate does not chain to a TSA trust anchor given".into()
    })))
}

// --- the witness's side (§4.1, getting it) --------------------------------------------

/// One DER element: `tag`, its definite length in shortest form, `body`.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

/// The body of a DER INTEGER for an unsigned big-endian number: no leading zero bytes, and one
/// zero byte in front when the top bit is set (so it stays positive).
fn der_uint(b: &[u8]) -> Vec<u8> {
    let b = unsigned(b);
    let mut out = Vec::with_capacity(b.len() + 1);
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(b);
    out
}

/// The DER body of an OBJECT IDENTIFIER written with dots, such as `1.3.6.1.4.1.99999.1`.
pub fn oid_body(dotted: &str) -> R<Vec<u8>> {
    let arcs: Vec<u64> = dotted
        .trim()
        .split('.')
        .map(|a| {
            a.parse::<u64>()
                .map_err(|_| format!("'{dotted}' is not an object identifier like 1.2.3.4"))
        })
        .collect::<R<_>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return Err(format!("'{dotted}' is not an object identifier like 1.2.3.4"));
    }
    let first = arcs[0]
        .checked_mul(40)
        .and_then(|x| x.checked_add(arcs[1]))
        .ok_or_else(|| format!("'{dotted}' is not an object identifier like 1.2.3.4"))?;
    let mut out = Vec::new();
    for mut a in std::iter::once(first).chain(arcs[2..].iter().copied()) {
        let mut chunk = vec![(a & 0x7f) as u8];
        a >>= 7;
        while a > 0 {
            chunk.push(0x80 | (a & 0x7f) as u8);
            a >>= 7;
        }
        chunk.reverse();
        out.extend(chunk);
    }
    Ok(out)
}

/// The DER of the `TimeStampReq` a witness sends for an anchor (§4.1): version 1, a SHA-256
/// `messageImprint` over the 32 bytes of `anchor_hash` (parameters NULL), `reqPolicy` only when
/// `policy` (dotted) is given, the 64-bit `nonce`, and `certReq` true.
pub fn request(anchor_hash: &[u8; 32], nonce: u64, policy: Option<&str>) -> R<Vec<u8>> {
    let mut alg = tlv(OID, oid::SHA256);
    alg.extend(tlv(NULL, &[]));
    let mut imprint = tlv(SEQ, &alg);
    imprint.extend(tlv(OCTETS, anchor_hash));
    let mut body = tlv(INT, &[1]);
    body.extend(tlv(SEQ, &imprint));
    if let Some(p) = policy {
        body.extend(tlv(OID, &oid_body(p)?));
    }
    body.extend(tlv(INT, &der_uint(&nonce.to_be_bytes())));
    body.extend(tlv(BOOL, &[0xff]));
    Ok(tlv(SEQ, &body))
}

/// A token a witness accepted: the DER `timeStampToken` (the `ContentInfo`) and its `genTime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub token: Vec<u8>,
    pub gen_time_ms: i64,
}

/// Read a TSA's `TimeStampResp` to the `request` for an anchor, as the witness accepts it (§4.1):
/// `status` granted (0) or grantedWithMods (1), a token of at most `MAX_TOKEN_BYTES` over this
/// `anchor_hash` with SHA-256 and the `nonce` sent, its `genTime` within `MAX_CLOCK_SKEW` of
/// `now_ms`, nothing a verifier would fail (§4.1 steps 1 to 6, against `created_ms`), and nothing
/// a verifier could not check: algorithms and keys of §4.1 only, and a signer certificate with no
/// critical extension a verifier does not know. With `roots` (the witness's `TSA_ROOTS`), the
/// token must also verify against them (step 8). Err says why it was not accepted.
pub fn accept_response(
    resp: &[u8],
    anchor_hash: &[u8; 32],
    created_ms: i64,
    nonce: u64,
    now_ms: i64,
    roots: Option<&[Vec<u8>]>,
) -> R<Accepted> {
    let top = whole(resp).map_err(|e| e.replace("the token", "the TSA's answer"))?;
    let malformed = |what: &str| format!("the TSA's answer is not a TimeStampResp: {what}");
    if top.tag != SEQ {
        return Err(malformed("not a SEQUENCE"));
    }
    let mut it = Items::of(top);
    let mut si = Items::of(it.take(SEQ, "the status").map_err(|_| malformed("no status"))?);
    let status = si.take(INT, "the status").map_err(|_| malformed("no status"))?.body;
    if status != [0] && status != [1] {
        // PKIFreeText: a SEQUENCE of UTF8String, when the TSA says why.
        let text: Vec<String> = si
            .optional(SEQ)
            .ok()
            .flatten()
            .and_then(|t| Items::of(t).all().ok())
            .unwrap_or_default()
            .iter()
            .filter(|s| s.tag == 0x0c)
            .map(|s| String::from_utf8_lossy(s.body).into_owned())
            .collect();
        let n = status.iter().fold(0i64, |a, &b| (a << 8) | b as i64);
        return Err(if text.is_empty() {
            format!("the TSA refused the request (status {n})")
        } else {
            format!("the TSA refused the request (status {n}: {})", text.join("; "))
        });
    }
    let token = it
        .next()
        .map_err(|_| malformed("its token"))?
        .ok_or_else(|| "the TSA granted the request but sent no token".to_string())?;
    it.end("the time-stamp response")
        .map_err(|_| malformed("bytes after the token"))?;
    let der = token.raw;
    if der.len() > MAX_TOKEN_BYTES {
        return Err(format!("the token is longer than {MAX_TOKEN_BYTES} bytes"));
    }
    let tok = parse_token(der)?;
    if digest_alg(tok.imprint_alg, false)? != Some(HashAlg::Sha256) || tok.imprint != anchor_hash {
        return Err("the token is over another digest than the one sent".into());
    }
    if tok.nonce.map(unsigned) != Some(unsigned(&nonce.to_be_bytes())) {
        return Err("the token does not carry the nonce sent".into());
    }
    if (tok.gen_time - now_ms).abs() > SKEW_MS {
        return Err(format!(
            "the token's genTime {} is more than {} s from this witness's clock ({})",
            crate::time::format(tok.gen_time),
            SKEW_MS / 1000,
            crate::time::format(now_ms)
        ));
    }
    match check(der, anchor_hash, created_ms, roots, true)? {
        TsaResult::Failed(e) => Err(e),
        TsaResult::NotChecked(why) if roots.is_some() || why != NO_ROOTS => {
            Err(format!("a verifier could not verify this token: {why}"))
        }
        _ => Ok(Accepted {
            token: der.to_vec(),
            gen_time_ms: tok.gen_time,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANCHOR: &str = "4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b";
    const CREATED: &str = "2026-11-13T11:00:00.000Z";

    fn anchor() -> [u8; 32] {
        hex::decode(ANCHOR).unwrap().try_into().unwrap()
    }
    fn b64(f: &[u8]) -> String {
        STANDARD.encode(f)
    }
    fn roots(f: &[u8]) -> Vec<Vec<u8>> {
        read_certificates(f).unwrap()
    }
    fn created() -> i64 {
        crate::time::parse(CREATED).unwrap()
    }

    #[test]
    fn rsa_token_with_an_intermediate_verifies() {
        let r = roots(include_bytes!("../../spec/tsa/root-rsa.pem"));
        let got = verify_token(
            &b64(include_bytes!("../../spec/tsa/rsa.tsr")),
            &anchor(),
            created(),
            Some(&r),
        );
        assert!(
            matches!(&got, TsaResult::Verified { tsa, .. } if tsa == "signafAIde Test TSA RSA"),
            "{got:?}"
        );
    }

    #[test]
    fn ecdsa_token_verifies() {
        let r = roots(include_bytes!("../../spec/tsa/root-ec.pem"));
        let got = verify_token(
            &b64(include_bytes!("../../spec/tsa/ec.tsr")),
            &anchor(),
            created(),
            Some(&r),
        );
        assert!(
            matches!(&got, TsaResult::Verified { tsa, .. } if tsa == "signafAIde Test TSA EC"),
            "{got:?}"
        );
    }

    #[test]
    fn without_roots_or_with_others_it_is_not_checked() {
        let tok = b64(include_bytes!("../../spec/tsa/rsa.tsr"));
        assert_eq!(
            verify_token(&tok, &anchor(), created(), None),
            TsaResult::NotChecked("no TSA trust anchor given (--tsa-roots)".into())
        );
        let other = roots(include_bytes!("../../spec/tsa/other-root.pem"));
        assert!(matches!(
            verify_token(&tok, &anchor(), created(), Some(&other)),
            TsaResult::NotChecked(_)
        ));
    }

    #[test]
    fn a_token_for_another_digest_or_tampered_fails() {
        let r = roots(include_bytes!("../../spec/tsa/root-rsa.pem"));
        let other = b64(include_bytes!("../../spec/tsa/rsa-other-anchor.tsr"));
        assert!(matches!(
            verify_token(&other, &anchor(), created(), Some(&r)),
            TsaResult::Failed(_)
        ));
        let mut bytes = include_bytes!("../../spec/tsa/rsa.tsr").to_vec();
        let n = bytes.len();
        bytes[n - 10] ^= 1; // inside the signature
        assert!(matches!(
            verify_token(&b64(&bytes), &anchor(), created(), Some(&r)),
            TsaResult::Failed(_)
        ));
        assert!(matches!(
            verify_token("not base64!", &anchor(), created(), Some(&r)),
            TsaResult::Failed(_)
        ));
        // A token made before its anchor was made is not for it.
        let late = created() + 400 * 24 * 3_600_000;
        assert!(matches!(
            verify_token(
                &b64(include_bytes!("../../spec/tsa/rsa.tsr")),
                &anchor(),
                late,
                Some(&r)
            ),
            TsaResult::Failed(_)
        ));
    }

    /// A nonce for a test request: not a fixed value (a nonce is fresh for every request).
    fn nonce() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    /// A TimeStampResp around a fixture token, with `status`.
    fn response(status: u8, token: &[u8]) -> Vec<u8> {
        let mut body = tlv(SEQ, &tlv(INT, &[status]));
        body.extend_from_slice(token);
        tlv(SEQ, &body)
    }

    #[test]
    fn a_request_is_der_with_the_imprint_nonce_and_policy() {
        // A nonce with its top bit set: its INTEGER needs a zero byte in front to stay positive.
        let big = nonce() | 1 << 63;
        let req = request(&anchor(), big, Some("1.3.6.1.4.1.99999.1")).unwrap();
        let top = whole(&req).unwrap();
        let mut it = Items::of(top);
        assert_eq!(it.take(INT, "v").unwrap().body, [1]);
        let mut mi = Items::of(it.take(SEQ, "imprint").unwrap());
        let (alg, params) = alg_id(mi.take(SEQ, "alg").unwrap()).unwrap();
        assert!(alg == oid::SHA256 && params.is_some_and(|p| p.tag == NULL));
        assert_eq!(mi.take(OCTETS, "digest").unwrap().body, anchor());
        assert_eq!(
            it.take(OID, "policy").unwrap().body,
            [0x2b, 6, 1, 4, 1, 0x86, 0x8d, 0x1f, 1]
        );
        let n = it.take(INT, "nonce").unwrap().body;
        assert!(n.len() == 9 && n[0] == 0, "{n:?}");
        assert_eq!(u64::from_be_bytes(n[1..].try_into().unwrap()), big);
        assert_eq!(it.take(BOOL, "certReq").unwrap().body, [0xff]);
        it.end("request").unwrap();
        // No policy: none in the request; a small nonce in its shortest form.
        let small = nonce() % 100 + 1;
        let req = request(&anchor(), small, None).unwrap();
        let mut it = Items::of(whole(&req).unwrap());
        it.take(INT, "v").unwrap();
        it.take(SEQ, "imprint").unwrap();
        assert_eq!(it.take(INT, "nonce").unwrap().body, [small as u8]);
        assert!(oid_body("1").is_err() && oid_body("3.1").is_err() && oid_body("1.2.x").is_err());
        assert_eq!(oid_body("2.999.3").unwrap(), [0x88, 0x37, 0x03]);
    }

    #[test]
    fn a_response_is_accepted_only_as_section_4_1_says() {
        let tok = include_bytes!("../../spec/tsa/rsa.tsr");
        let gen = parse_token(tok).unwrap().gen_time;
        let n = nonce();
        // The fixture tokens carry no nonce (-no_nonce): refused, whatever else holds.
        let e = accept_response(&response(0, tok), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("nonce"), "{e}");
        let e = accept_response(&response(2, &[]), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("refused") && e.contains("status 2"), "{e}");
        let mut refused = tlv(INT, &[2]);
        refused.extend(tlv(SEQ, &tlv(0x0c, b"bad message digest")));
        let e = accept_response(&tlv(SEQ, &tlv(SEQ, &refused)), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("bad message digest"), "{e}");
        let e = accept_response(&response(0, &[]), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("no token"), "{e}");
        let other = include_bytes!("../../spec/tsa/rsa-other-anchor.tsr");
        let e = accept_response(&response(0, other), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("another digest"), "{e}");
        assert!(accept_response(b"\x30\x80", &anchor(), created(), n, gen, None).is_err());
    }

    #[test]
    fn der_rules() {
        assert!(read(&[0x30, 0x80, 0, 0]).is_err()); // indefinite length
        assert!(read(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err()); // not the shortest form
        assert!(whole(&[0x05, 0x00, 0x00]).is_err()); // trailing bytes
        assert_eq!(
            asn1_time(Tlv {
                tag: 0x18,
                body: b"20261215211256.5Z",
                raw: &[]
            })
            .unwrap()
                % 1000,
            500
        );
        assert_eq!(
            crate::time::format(
                asn1_time(Tlv {
                    tag: 0x17,
                    body: b"261215211256Z",
                    raw: &[]
                })
                .unwrap()
            ),
            "2026-12-15T21:12:56.000Z"
        );
    }

    /// An edge fixture of make-edge.sh: a token with a nonce, and the nonce and genTime in it.
    fn edge(token: &'static [u8]) -> (&'static [u8], u64, i64) {
        let t = parse_token(token).unwrap();
        let n = t.nonce.map(unsigned).unwrap();
        (token, n.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)), t.gen_time)
    }

    #[test]
    fn the_witness_takes_only_a_token_a_verifier_can_verify() {
        let root = roots(include_bytes!("../../spec/tsa/edge-root.pem"));
        let other = roots(include_bytes!("../../spec/tsa/other-root.pem"));
        let (ok, n, gen) = edge(include_bytes!("../../spec/tsa/edge-ok.tsr"));
        let got = accept_response(&response(0, ok), &anchor(), created(), n, gen, None).unwrap();
        assert_eq!((got.token.as_slice(), got.gen_time_ms), (ok, gen));
        // With TSA_ROOTS, the chain is checked too.
        assert!(accept_response(&response(0, ok), &anchor(), created(), n, gen, Some(&root)).is_ok());
        let e = accept_response(&response(0, ok), &anchor(), created(), n, gen, Some(&other)).unwrap_err();
        assert!(e.contains("could not verify") && e.contains("does not chain"), "{e}");
        // An algorithm of no verifier (P-521), a key no verifier uses, an unknown critical extension.
        let (p521, n, gen) = edge(include_bytes!("../../spec/tsa/edge-p521.tsr"));
        let e = accept_response(&response(0, p521), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(
            e.contains("could not verify") && e.contains("unsupported algorithm"),
            "{e}"
        );
        let (big, n, gen) = edge(include_bytes!("../../spec/tsa/edge-bigexp.tsr"));
        let e = accept_response(&response(0, big), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
        let (crit, n, gen) = edge(include_bytes!("../../spec/tsa/edge-critical.tsr"));
        let e = accept_response(&response(0, crit), &anchor(), created(), n, gen, None).unwrap_err();
        assert!(e.contains("1.3.6.1.4.1.99999.2"), "{e}");
    }

    #[test]
    fn issuers_need_key_cert_sign_and_no_unknown_critical_extension() {
        let edge_root = roots(include_bytes!("../../spec/tsa/edge-root.pem"));
        let v = |tok: &[u8], r: &[Vec<u8>]| verify_token(&b64(tok), &anchor(), created(), Some(r));
        assert!(matches!(
            v(include_bytes!("../../spec/tsa/edge-ok.tsr"), &edge_root),
            TsaResult::Verified { .. }
        ));
        let got = v(include_bytes!("../../spec/tsa/edge-critical.tsr"), &edge_root);
        assert!(
            matches!(&got, TsaResult::NotChecked(w) if w.contains("1.3.6.1.4.1.99999.2")),
            "{got:?}"
        );
        let nokcs = roots(include_bytes!("../../spec/tsa/edge-nokcs-root.pem"));
        let got = v(include_bytes!("../../spec/tsa/edge-nokcs.tsr"), &nokcs);
        assert!(
            matches!(&got, TsaResult::NotChecked(w) if w.contains("does not chain")),
            "{got:?}"
        );
        // A key no verifier uses: its signature does not verify; P-521: not checked.
        assert!(matches!(
            v(include_bytes!("../../spec/tsa/edge-bigexp.tsr"), &edge_root),
            TsaResult::Failed(_)
        ));
        assert!(matches!(
            v(include_bytes!("../../spec/tsa/edge-p521.tsr"), &edge_root),
            TsaResult::NotChecked(_)
        ));
        assert_eq!(
            oid_text(&[0x2b, 6, 1, 4, 1, 0x86, 0x8d, 0x1f, 2]),
            "1.3.6.1.4.1.99999.2"
        );
    }

    #[test]
    fn a_base64_too_long_for_a_token_is_refused_before_decoding() {
        let long = "A".repeat(MAX_TOKEN_BASE64 + 4);
        assert_eq!(MAX_TOKEN_BASE64, 87_384);
        assert_eq!(
            verify_token(&long, &anchor(), created(), None),
            TsaResult::Failed(format!("the token is longer than {MAX_TOKEN_BYTES} bytes"))
        );
    }

    #[test]
    fn rsa_key_limits() {
        assert_eq!(
            (rsa_bits(&[]), rsa_bits(&[0]), rsa_bits(&[0, 0]), rsa_bits(&[1, 0])),
            (0, 0, 0, 9)
        );
        for (e, ok) in [
            (&[][..], false),
            (&[0][..], false),
            (&[1][..], false),
            (&[2][..], false),
            (&[3][..], true),
            (&[4][..], false),
            (&[1, 0, 1][..], true),
            (&[0, 1, 0, 1][..], true),
            (&[1, 0xff, 0xff, 0xff, 0xff][..], true),  // 2^33 - 1
            (&[2, 0, 0, 0, 1][..], false),             // 2^33 + 1
            (&[1, 0, 0, 0, 0, 0, 0, 0, 1][..], false), // more than 64 bits
        ] {
            assert_eq!(rsa_exponent_ok(e), ok, "{e:?}");
        }
        // An empty or zero modulus: not an RSA key of 2,048 to 8,192 bits, never a panic.
        for n in [&[][..], &[0][..]] {
            let got = verify_sig(
                &PubKey::Rsa { n, e: &[1, 0, 1] },
                Scheme::Rsa,
                HashAlg::Sha256,
                &[0; 32],
                &[0; 256],
            );
            assert_eq!(got, Err("unsupported algorithm: an RSA key of 0 bits".into()));
        }
    }

    fn time(tag: u8, body: &[u8]) -> R<i64> {
        asn1_time(Tlv { tag, body, raw: &[] })
    }

    #[test]
    fn a_time_is_ascii_digits_only() {
        // A multi-byte character where a digit belongs: an error, never a panic (it once sliced
        // inside the character).
        assert!(time(0x18, b"12\xe2\x82\xac0101000000Z").is_err());
        assert!(time(0x17, b"1\xe2\x82\xac0101000000Z").is_err());
        assert!(time(0x17, b"\xe2\x82\xac10101000000Z").is_err());
        assert!(time(0x18, b"2026121521125\xe2\x82\xacZ").is_err());
        // A sign or a space in the year is not a digit (Python and TypeScript read it so too).
        assert!(time(0x18, b"+2020101000000Z").is_err());
        assert!(time(0x18, b"-2020101000000Z").is_err());
        assert!(time(0x17, b"+61213000000Z").is_err());
        assert!(time(0x17, b" 61213000000Z").is_err());
        // A day past the end of its month is no date; 29 February only in a leap year.
        assert!(time(0x18, b"20260231000000Z").is_err());
        assert!(time(0x18, b"20250229000000Z").is_err());
        assert!(time(0x18, b"21000229000000Z").is_err());
        assert!(time(0x18, b"20000229000000Z").is_ok());
        assert!(time(0x17, b"240229000000Z").is_ok());
        assert!(time(0x17, b"260431000000Z").is_err());
        // Year 0 of a GeneralizedTime is year 0 (proleptic Gregorian), in every verifier.
        assert_eq!(time(0x18, b"00000101000000Z"), Ok(-62_167_219_200_000));
        assert_eq!(time(0x18, b"00991231235959.9Z"), Ok(-59_011_459_200_100));
        // A token whose certificate holds such a time fails, as a broken token.
        // (The intermediate's notBefore: not the signer's certificate, so nothing else breaks.)
        let r = roots(include_bytes!("../../spec/tsa/root-rsa.pem"));
        for junk in [&b"\xe2\x82\xac"[..], b"+"] {
            let t = crate::vectors::tsa_inter_time_changed(junk);
            assert!(matches!(
                verify_token(&b64(&t), &anchor(), created(), Some(&r)),
                TsaResult::Failed(_)
            ));
        }
    }
}
