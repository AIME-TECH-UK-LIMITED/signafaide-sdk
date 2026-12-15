/** RFC 3161 time-stamp tokens over an anchor (spec 1.4 §4.1): a DER reader for the token and the
 * certificates in it, and the checks of §4.1 in their order, as the Rust core and the Python
 * verifier make them. RSA (PKCS#1 v1.5) is checked with BigInt arithmetic here, ECDSA with
 * @noble/curves (P-256, P-384); no runtime API is needed, so this runs wherever the verifier does. */

import { p256, p384 } from "@noble/curves/nist";
import { sha1 } from "@noble/hashes/legacy";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2";

/** The largest token (decoded) a verifier reads. */
export const MAX_TOKEN_BYTES = 65_536;
/** The longest certificate chain, the signer's certificate included. */
export const MAX_CHAIN = 8;
const SKEW_MS = 300_000;

export type TsaResult =
  | { kind: "verified"; timeMs: number; time: string; tsa: string }
  | { kind: "not_checked"; why: string }
  | { kind: "failed"; why: string };

class TsaError extends Error {}
class Unsupported extends Error {}

interface Tlv {
  tag: number;
  body: Uint8Array;
  raw: Uint8Array;
}

const bad = (what: string) => new TsaError(`the token is not valid DER: ${what}`);

function read(data: Uint8Array): [Tlv, Uint8Array] {
  if (data.length < 1) throw bad("an element ends early");
  const tag = data[0];
  if ((tag & 0x1f) === 0x1f) throw bad("a multi-byte tag");
  if (data.length < 2) throw bad("an element ends early");
  const first = data[1];
  let rest = data.subarray(2);
  let n: number;
  if (first < 0x80) n = first;
  else {
    const k = first & 0x7f;
    if (k === 0) throw bad("an indefinite length (BER)");
    if (k > 4 || rest.length < k) throw bad("a length too long");
    if (rest[0] === 0) throw bad("a length not in its shortest form");
    n = 0;
    for (let i = 0; i < k; i++) n = n * 256 + rest[i];
    if (n < 0x80) throw bad("a length not in its shortest form");
    rest = rest.subarray(k);
  }
  if (rest.length < n) throw bad("an element longer than its input");
  const head = data.length - rest.length;
  return [{ tag, body: rest.subarray(0, n), raw: data.subarray(0, head + n) }, rest.subarray(n)];
}

function whole(data: Uint8Array): Tlv {
  const [t, rest] = read(data);
  if (rest.length) throw bad("bytes after the end");
  return t;
}

class Items {
  private rest: Uint8Array;
  constructor(t: Tlv) {
    this.rest = t.body;
  }
  peek(): number | null {
    return this.rest.length ? this.rest[0] : null;
  }
  next(): Tlv | null {
    if (!this.rest.length) return null;
    const [t, r] = read(this.rest);
    this.rest = r;
    return t;
  }
  take(tag: number, what: string): Tlv {
    const t = this.next();
    if (!t || t.tag !== tag) throw new TsaError(`the token is malformed: ${what}`);
    return t;
  }
  optional(tag: number): Tlv | null {
    return this.peek() === tag ? this.next() : null;
  }
  all(): Tlv[] {
    const out: Tlv[] = [];
    for (let t = this.next(); t; t = this.next()) out.push(t);
    return out;
  }
  end(what: string): void {
    if (this.rest.length) throw new TsaError(`the token is malformed: ${what}`);
  }
}

const [SEQ, SET, OID, INT, OCTETS, BITS, NULL, BOOL] = [0x30, 0x31, 0x06, 0x02, 0x04, 0x03, 0x05, 0x01];
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const eq = (a: Uint8Array | null | undefined, b: Uint8Array | null | undefined): boolean =>
  !!a && !!b && a.length === b.length && a.every((x, i) => x === b[i]);

const O = {
  SIGNED_DATA: "2a864886f70d010702",
  TST_INFO: "2a864886f70d0109100104",
  CONTENT_TYPE: "2a864886f70d010903",
  MESSAGE_DIGEST: "2a864886f70d010904",
  SIGNING_CERT: "2a864886f70d010910020c",
  SIGNING_CERT_V2: "2a864886f70d010910022f",
  SHA1: "2b0e03021a",
  SHA256: "608648016503040201",
  SHA384: "608648016503040202",
  SHA512: "608648016503040203",
  RSA: "2a864886f70d010101",
  EC_PUBLIC_KEY: "2a8648ce3d0201",
  P256: "2a8648ce3d030107",
  P384: "2b81040022",
  EXT_KEY_USAGE: "551d25",
  TIME_STAMPING: "2b06010505070308",
  BASIC_CONSTRAINTS: "551d13",
  SUBJECT_KEY_ID: "551d0e",
  COMMON_NAME: "550403",
};
const RSA_SHA: Record<string, Hash> = {
  "2a864886f70d01010b": "sha256",
  "2a864886f70d01010c": "sha384",
  "2a864886f70d01010d": "sha512",
};
const ECDSA_SHA: Record<string, Hash> = {
  "2a8648ce3d040302": "sha256",
  "2a8648ce3d040303": "sha384",
  "2a8648ce3d040304": "sha512",
};

type Hash = "sha1" | "sha256" | "sha384" | "sha512";
const HASH = { sha1, sha256, sha384, sha512 };
const digest = (alg: Hash, data: Uint8Array): Uint8Array => HASH[alg](data);
// DigestInfo prefixes of RSASSA-PKCS1-v1_5 (RFC 8017 §9.2, note 1).
const PREFIX: Record<string, string> = {
  sha256: "3031300d060960864801650304020105000420",
  sha384: "3041300d060960864801650304020205000430",
  sha512: "3051300d060960864801650304020305000440",
};

function algId(t: Tlv): [string, Tlv | null] {
  if (t.tag !== SEQ) throw new TsaError("the token is malformed: an algorithm identifier");
  const it = new Items(t);
  const o = hex(it.take(OID, "an algorithm identifier").body);
  const params = it.next();
  it.end("an algorithm identifier");
  return [o, params];
}

const noParams = (p: Tlv | null): boolean => !p || (p.tag === NULL && p.body.length === 0);

function digestAlg(t: Tlv, withSha1 = false): Hash | null {
  const [o, p] = algId(t);
  if (!noParams(p)) return null;
  if (o === O.SHA256) return "sha256";
  if (o === O.SHA384) return "sha384";
  if (o === O.SHA512) return "sha512";
  if (withSha1 && o === O.SHA1) return "sha1";
  return null;
}

function sigAlg(t: Tlv, d: Hash | null): ["rsa" | "ecdsa", Hash] | null {
  const [o, p] = algId(t);
  if (o === O.RSA) return d && d !== "sha1" && noParams(p) ? ["rsa", d] : null;
  if (RSA_SHA[o]) return noParams(p) ? ["rsa", RSA_SHA[o]] : null;
  if (ECDSA_SHA[o]) return p === null ? ["ecdsa", ECDSA_SHA[o]] : null;
  return null;
}

function asn1Time(t: Tlv): number {
  const s = new TextDecoder("latin1").decode(t.body);
  let y: number;
  let rest: string;
  if (t.tag === 0x17 && s.length === 13 && /^[0-9]{2}/.test(s)) {
    const yy = Number(s.slice(0, 2));
    y = yy >= 50 ? 1900 + yy : 2000 + yy;
    rest = s.slice(2);
  } else if (t.tag === 0x18 && s.length >= 15 && /^[0-9]{4}/.test(s)) {
    y = Number(s.slice(0, 4));
    rest = s.slice(4);
  } else throw new TsaError("the token is malformed: a malformed time");
  if (rest.length < 11 || !/^[0-9]{10}/.test(rest) || !rest.endsWith("Z"))
    throw new TsaError("the token is malformed: a malformed time");
  const [mo, d, h, mi, se] = [0, 2, 4, 6, 8].map((i) => Number(rest.slice(i, i + 2)));
  let msec = 0;
  const tail = rest.slice(10, -1);
  if (tail) {
    if (t.tag !== 0x18 || !/^\.[0-9]+$/.test(tail)) throw new TsaError("the token is malformed: a malformed time");
    msec = Number(tail.slice(1, 4).padEnd(3, "0"));
  }
  if (!(mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h <= 23 && mi <= 59 && se <= 59))
    throw new TsaError("the token is malformed: a malformed time");
  return Date.UTC(y, mo - 1, d, h, mi, se) + msec;
}

function bitString(t: Tlv): Uint8Array {
  if (t.tag !== BITS || !t.body.length || t.body[0] !== 0) throw new TsaError("the token is malformed: a bit string");
  return t.body.subarray(1);
}

function unsigned(i: Uint8Array): Uint8Array {
  let j = 0;
  while (i.length - j > 1 && i[j] === 0) j++;
  return i.subarray(j);
}

type PubKey =
  | { kind: "rsa"; n: Uint8Array; e: Uint8Array }
  | { kind: "p256" | "p384"; point: Uint8Array }
  | { kind: "other" };

interface Cert {
  raw: Uint8Array;
  tbs: Uint8Array;
  sigAlg: Tlv;
  sig: Uint8Array;
  serial: Uint8Array;
  issuer: Uint8Array;
  subject: Uint8Array;
  notBefore: number;
  notAfter: number;
  key: PubKey;
  ca: boolean;
  eku: [boolean, string[]] | null;
  ski: Uint8Array | null;
}

function publicKey(spki: Tlv): PubKey {
  const it = new Items(spki);
  const [o, params] = algId(it.take(SEQ, "a public key"));
  const bits = bitString(it.take(BITS, "a public key"));
  it.end("a public key");
  if (o === O.RSA) {
    const kt = new Items(whole(bits));
    const n = kt.take(INT, "an RSA key").body;
    const e = kt.take(INT, "an RSA key").body;
    kt.end("an RSA key");
    return { kind: "rsa", n: unsigned(n), e: unsigned(e) };
  }
  if (o === O.EC_PUBLIC_KEY && params && params.tag === OID) {
    if (hex(params.body) === O.P256) return { kind: "p256", point: bits };
    if (hex(params.body) === O.P384) return { kind: "p384", point: bits };
  }
  return { kind: "other" };
}

function cert(raw: Uint8Array): Cert {
  const it = new Items(whole(raw));
  const tbs = it.take(SEQ, "a certificate");
  const sigAlgT = it.take(SEQ, "a certificate");
  const sig = bitString(it.take(BITS, "a certificate"));
  it.end("a certificate");
  const t = new Items(tbs);
  t.optional(0xa0);
  const serial = unsigned(t.take(INT, "a certificate serial number").body);
  t.take(SEQ, "a certificate");
  const issuer = t.take(SEQ, "a certificate issuer").raw;
  const validity = new Items(t.take(SEQ, "a certificate validity"));
  const nb = validity.next();
  const na = validity.next();
  if (!nb || !na) throw new TsaError("the token is malformed: a certificate validity");
  validity.end("a certificate validity");
  const subject = t.take(SEQ, "a certificate subject").raw;
  const key = publicKey(t.take(SEQ, "a certificate key"));
  t.optional(0x81);
  t.optional(0x82);
  let ca = false;
  let eku: [boolean, string[]] | null = null;
  let ski: Uint8Array | null = null;
  const ext = t.optional(0xa3);
  if (ext) {
    const seen: string[] = [];
    for (const e of new Items(new Items(ext).take(SEQ, "certificate extensions")).all()) {
      const x = new Items(e);
      const o = hex(x.take(OID, "a certificate extension").body);
      const b = x.optional(BOOL);
      const critical = !!b && b.body.length === 1 && b.body[0] === 0xff;
      const v = x.take(OCTETS, "a certificate extension").body;
      x.end("a certificate extension");
      if (seen.includes(o)) throw new TsaError("the token is malformed: a certificate extension twice");
      seen.push(o);
      if (o === O.BASIC_CONSTRAINTS) {
        const bc = new Items(whole(v)).optional(BOOL);
        ca = !!bc && bc.body.length === 1 && bc.body[0] === 0xff;
      } else if (o === O.EXT_KEY_USAGE) {
        const purposes = new Items(whole(v)).all();
        if (purposes.some((p) => p.tag !== OID)) throw new TsaError("the token is malformed: an extended key usage");
        eku = [critical, purposes.map((p) => hex(p.body))];
      } else if (o === O.SUBJECT_KEY_ID) {
        const k = whole(v);
        if (k.tag === OCTETS) ski = k.body;
      }
    }
  }
  t.end("a certificate");
  return {
    raw,
    tbs: tbs.raw,
    sigAlg: sigAlgT,
    sig,
    serial,
    issuer,
    subject,
    notBefore: asn1Time(nb),
    notAfter: asn1Time(na),
    key,
    ca,
    eku,
    ski,
  };
}

function commonName(name: Uint8Array): string {
  try {
    for (const rdn of new Items(whole(name)).all())
      for (const atv of new Items(rdn).all()) {
        const a = new Items(atv);
        if (hex(a.take(OID, "a name").body) === O.COMMON_NAME) {
          const v = a.next();
          if (v && [0x0c, 0x13, 0x16].includes(v.tag)) return new TextDecoder("utf-8", { fatal: true }).decode(v.body);
        }
      }
  } catch {
    /* no readable name */
  }
  return "(no readable common name)";
}

const big = (b: Uint8Array): bigint => (b.length ? BigInt("0x" + hex(b)) : 0n);

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return r;
}

/** RSASSA-PKCS1-v1_5 verification (RFC 8017 §8.2.2) of `sig` over a message whose hash is `hashed`. */
function rsaVerify(n: Uint8Array, e: Uint8Array, alg: Hash, hashed: Uint8Array, sig: Uint8Array): boolean {
  const k = n.length;
  const N = big(n);
  const E = big(e);
  if (sig.length !== k || N < 3n || E < 3n || E % 2n === 0n || N % 2n === 0n) return false;
  const s = big(sig);
  if (s >= N) return false;
  const m = modPow(s, E, N)
    .toString(16)
    .padStart(k * 2, "0");
  const t = PREFIX[alg] + hex(hashed);
  if (k * 2 < t.length + 22) return false;
  return m === "0001" + "ff".repeat(k - t.length / 2 - 3) + "00" + t;
}

function verifySig(key: PubKey, scheme: "rsa" | "ecdsa", alg: Hash, hashed: Uint8Array, sig: Uint8Array): boolean {
  if (key.kind === "other") throw new Unsupported("unsupported algorithm: the certificate's key");
  if (key.kind === "rsa" && scheme === "rsa") {
    const bits = key.n.length * 8 - (key.n.length ? 8 - key.n[0].toString(2).length : 8);
    if (bits < 2048 || bits > 8192) throw new Unsupported(`unsupported algorithm: an RSA key of ${bits} bits`);
    return rsaVerify(key.n, key.e, alg, hashed, sig);
  }
  if ((key.kind === "p256" || key.kind === "p384") && scheme === "ecdsa") {
    const curve = key.kind === "p256" ? p256 : p384;
    try {
      return curve.verify(sig, hashed, key.point, { prehash: false, lowS: false, format: "der" });
    } catch {
      return false;
    }
  }
  return false;
}

function issuedBy(c: Cert, issuer: Cert): boolean {
  const a = sigAlg(c.sigAlg, null);
  if (!a) throw new Unsupported("unsupported algorithm: a certificate signature");
  return verifySig(issuer.key, a[0], a[1], digest(a[1], c.tbs), c.sig);
}

interface Token {
  certs: Uint8Array[];
  econtent: Uint8Array;
  sid: ["issuer_serial", Uint8Array, Uint8Array] | ["ski", Uint8Array];
  digestAlg: Tlv;
  sigAlg: Tlv;
  signedAttrs: Uint8Array;
  signature: Uint8Array;
  messageDigest: Uint8Array;
  ess: [Hash, Uint8Array];
  imprintAlg: Tlv;
  imprint: Uint8Array;
  genTime: number;
}

function parseToken(der: Uint8Array): Token {
  const ci = whole(der);
  if (ci.tag !== SEQ) throw new TsaError("the token is malformed: not a ContentInfo");
  const it = new Items(ci);
  if (hex(it.take(OID, "a ContentInfo").body) !== O.SIGNED_DATA)
    throw new TsaError("the token is malformed: not signedData");
  const sd = whole(it.take(0xa0, "a ContentInfo").body);
  it.end("a ContentInfo");
  if (sd.tag !== SEQ) throw new TsaError("the token is malformed: SignedData");
  const s = new Items(sd);
  s.take(INT, "the SignedData version");
  s.take(SET, "the SignedData digest algorithms");
  const eci = new Items(s.take(SEQ, "the encapsulated content"));
  if (hex(eci.take(OID, "the encapsulated content").body) !== O.TST_INFO)
    throw new TsaError("the token is malformed: its content is not a TSTInfo");
  const econtent = whole(eci.take(0xa0, "the TSTInfo").body);
  eci.end("the encapsulated content");
  if (econtent.tag !== OCTETS) throw new TsaError("the token is malformed: the TSTInfo");
  const c = s.optional(0xa0);
  const certs = c ? new Items(c).all().map((x) => x.raw) : [];
  s.optional(0xa1);
  const signers = new Items(s.take(SET, "the signer infos")).all();
  s.end("SignedData");
  if (signers.length !== 1) throw new TsaError("the token is malformed: it has not exactly one signer");
  const si = new Items(signers[0]);
  si.take(INT, "the signer info version");
  const sidT = si.next();
  let sid: Token["sid"];
  if (sidT && sidT.tag === SEQ) {
    const x = new Items(sidT);
    const issuer = x.take(SEQ, "the signer's issuer").raw;
    const serial = unsigned(x.take(INT, "the signer's serial number").body);
    x.end("the signer identifier");
    sid = ["issuer_serial", issuer, serial];
  } else if (sidT && sidT.tag === 0x80) sid = ["ski", sidT.body];
  else throw new TsaError("the token is malformed: the signer identifier");
  const digestAlgT = si.take(SEQ, "the signer's digest algorithm");
  const attrs = si.take(0xa0, "the signed attributes are missing");
  const sigAlgT = si.take(SEQ, "the signer's signature algorithm");
  const signature = si.take(OCTETS, "the signature").body;
  si.optional(0xa1);
  si.end("the signer info");
  let ctype: Tlv | null = null;
  let md: Tlv | null = null;
  let ess: [Hash, Uint8Array] | null = null;
  const seen: string[] = [];
  for (const a of new Items(attrs).all()) {
    const x = new Items(a);
    const o = hex(x.take(OID, "a signed attribute").body);
    const vals = new Items(x.take(SET, "a signed attribute")).all();
    x.end("a signed attribute");
    if (seen.includes(o)) throw new TsaError("the token is malformed: a signed attribute twice");
    seen.push(o);
    if (vals.length !== 1) throw new TsaError("the token is malformed: a signed attribute with not exactly one value");
    const v = vals[0];
    if (o === O.CONTENT_TYPE) ctype = v;
    else if (o === O.MESSAGE_DIGEST) md = v;
    else if (o === O.SIGNING_CERT || o === O.SIGNING_CERT_V2) {
      if (ess) throw new TsaError("the token is malformed: two signing certificate attributes");
      const sc = new Items(v);
      const ids = new Items(sc.take(SEQ, "the signing certificate"));
      const one = new Items(ids.take(SEQ, "the signing certificate"));
      let alg: Hash;
      if (o === O.SIGNING_CERT) alg = "sha1";
      else if (one.peek() === SEQ) {
        const got = digestAlg(one.next()!);
        if (!got) throw new TsaError("the token is malformed: the signing certificate hash algorithm");
        alg = got;
      } else alg = "sha256";
      ess = [alg, one.take(OCTETS, "the signing certificate hash").body];
    }
  }
  if (!ctype || ctype.tag !== OID || hex(ctype.body) !== O.TST_INFO)
    throw new TsaError("the token is malformed: its content-type attribute");
  if (!md || md.tag !== OCTETS) throw new TsaError("the token is malformed: its message-digest attribute");
  if (!ess) throw new TsaError("the token is malformed: no signing certificate attribute");
  const tst = whole(econtent.body);
  if (tst.tag !== SEQ) throw new TsaError("the token is malformed: the TSTInfo");
  const t = new Items(tst);
  const ver = t.take(INT, "the TSTInfo version").body;
  if (!(ver.length === 1 && ver[0] === 1)) throw new TsaError("the token is malformed: TSTInfo version is not 1");
  t.take(OID, "the TSTInfo policy");
  const mi = new Items(t.take(SEQ, "the message imprint"));
  const imprintAlg = mi.take(SEQ, "the message imprint");
  const imprint = mi.take(OCTETS, "the message imprint").body;
  mi.end("the message imprint");
  t.take(INT, "the TSTInfo serial number");
  const genTime = asn1Time(t.take(0x18, "the genTime"));
  return {
    certs,
    econtent: econtent.body,
    sid,
    digestAlg: digestAlgT,
    sigAlg: sigAlgT,
    signedAttrs: attrs.raw,
    signature,
    messageDigest: md.body,
    ess,
    imprintAlg,
    imprint,
    genTime,
  };
}

function b64(s: string): Uint8Array | null {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) return null;
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** A file of trust anchors: PEM certificates, or DER certificates one after another. Throws when
 * it holds none, or one that cannot be read. */
export function readCertificates(data: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let text: string | null = null;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    text = null;
  }
  if (text !== null && text.includes("-----BEGIN CERTIFICATE-----")) {
    let rest = text;
    for (let i = rest.indexOf("-----BEGIN CERTIFICATE-----"); i >= 0; i = rest.indexOf("-----BEGIN CERTIFICATE-----")) {
      const body = rest.slice(i + 27);
      const j = body.indexOf("-----END CERTIFICATE-----");
      if (j < 0) throw new Error("a PEM certificate without its END line");
      const der = b64(body.slice(0, j).replace(/\s+/g, ""));
      if (!der) throw new Error("a PEM certificate that is not base64");
      out.push(der);
      rest = body.slice(j + 25);
    }
  } else {
    let rest = data;
    while (rest.length) {
      let t: Tlv;
      try {
        [t, rest] = read(rest);
      } catch {
        throw new Error("neither PEM nor DER certificates");
      }
      out.push(t.raw);
    }
  }
  for (const c of out) {
    try {
      cert(c);
    } catch (e) {
      throw new Error(`a certificate that cannot be read (${(e as Error).message})`);
    }
  }
  if (!out.length) throw new Error("no certificate in it");
  return out;
}

const timeText = (ms: number): string => new Date(ms).toISOString();

/** Verify an anchor's `tsa` (§4.1): `anchorHash` (hex) and `createdMs` are the anchor's, `roots`
 * the auditor's trust anchors (`--tsa-roots`), null when none were given. */
export function verifyToken(
  token: unknown,
  anchorHash: string,
  createdMs: number,
  roots: Uint8Array[] | null,
): TsaResult {
  const der = typeof token === "string" ? b64(token) : null;
  if (!der) return { kind: "failed", why: "tsa is not standard base64" };
  if (der.length > MAX_TOKEN_BYTES) return { kind: "failed", why: `the token is longer than ${MAX_TOKEN_BYTES} bytes` };
  try {
    return check(der, anchorHash, createdMs, roots);
  } catch (e) {
    if (e instanceof TsaError) return { kind: "failed", why: e.message };
    throw e;
  }
}

function check(der: Uint8Array, anchorHash: string, createdMs: number, roots: Uint8Array[] | null): TsaResult {
  const tok = parseToken(der);
  const tokenCerts = tok.certs.map(cert);
  const rootCerts: Cert[] = [];
  for (const r of roots ?? []) {
    try {
      rootCerts.push(cert(r));
    } catch {
      /* read at load time */
    }
  }
  if (digestAlg(tok.imprintAlg) !== "sha256" || hex(tok.imprint) !== anchorHash)
    throw new TsaError("the token is over another digest: it is not for this anchor");
  const d = digestAlg(tok.digestAlg);
  if (!d) return { kind: "not_checked", why: "unsupported algorithm: the signer's digest" };
  const sa = sigAlg(tok.sigAlg, d);
  if (!sa) return { kind: "not_checked", why: "unsupported algorithm: the signer's signature" };
  const [scheme, sigHash] = sa;
  if (!eq(digest(d, tok.econtent), tok.messageDigest))
    throw new TsaError("the message-digest attribute is not the hash of the TSTInfo");
  const every = [...tokenCerts, ...rootCerts];
  const signer = every.find((c) => {
    const id =
      tok.sid[0] === "issuer_serial" ? eq(c.issuer, tok.sid[1]) && eq(c.serial, tok.sid[2]) : eq(c.ski, tok.sid[1]);
    return id && eq(digest(tok.ess[0], c.raw), tok.ess[1]);
  });
  if (!signer) throw new TsaError("no certificate matches the token's signer and its signing certificate hash");
  const signed = new Uint8Array(tok.signedAttrs);
  signed[0] = SET;
  let ok: boolean;
  try {
    ok = verifySig(signer.key, scheme, sigHash, digest(sigHash, signed), tok.signature);
  } catch (e) {
    if (e instanceof Unsupported) return { kind: "not_checked", why: e.message };
    throw e;
  }
  if (!ok) throw new TsaError("the TSA's signature does not verify");
  if (!(signer.eku && signer.eku[0] && signer.eku[1].length === 1 && signer.eku[1][0] === O.TIME_STAMPING))
    throw new TsaError("the signer's certificate is not a TSA's (extended key usage: critical, time stamping only)");
  const gt = tok.genTime;
  if (gt < createdMs - SKEW_MS)
    throw new TsaError(`genTime ${timeText(gt)} is before the anchor was made (${timeText(createdMs)})`);
  if (roots === null) return { kind: "not_checked", why: "no TSA trust anchor given (--tsa-roots)" };
  const valid = (c: Cert) => c.notBefore <= gt && gt <= c.notAfter;
  if (!valid(signer)) return { kind: "not_checked", why: "the TSA's certificate was not valid at genTime" };
  const chain: Cert[] = [signer];
  let unsupported: string | null = null;
  while (chain.length <= MAX_CHAIN) {
    const cur = chain[chain.length - 1];
    if (roots.some((r) => eq(r, cur.raw)))
      return { kind: "verified", timeMs: gt, time: timeText(gt), tsa: commonName(signer.subject) };
    let next: Cert | null = null;
    for (const cand of every) {
      if (!eq(cand.subject, cur.issuer) || !cand.ca || !valid(cand) || chain.some((x) => eq(x.raw, cand.raw))) continue;
      try {
        if (issuedBy(cur, cand)) {
          next = cand;
          break;
        }
      } catch (e) {
        if (e instanceof Unsupported) unsupported = e.message;
        else throw e;
      }
    }
    if (!next) break;
    chain.push(next);
  }
  return {
    kind: "not_checked",
    why: unsupported ?? "the TSA's certificate does not chain to a TSA trust anchor given",
  };
}
