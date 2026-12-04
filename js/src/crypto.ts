/** Hashes, domain-separated Ed25519 (with ML-DSA-65 beside it for a hybrid key) and RFC 6962
 * Merkle proofs (SPEC §1, §3.2).
 *
 * Specification 1.2: a hybrid key signs the same message with Ed25519 and ML-DSA-65 (FIPS 204,
 * empty context) and writes `<ed25519>.<ml-dsa-65>`. Which kind a key is comes from where its
 * public key is learned (its `pq_public_key`), never from the signature: a hybrid key's signature
 * without a valid ML-DSA-65 half does not verify. */

import * as ed from "@noble/ed25519";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256, sha512 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils";
import { canonicalBytes } from "./jcs.js";

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(concatBytes(...m));

export const DOMAINS = [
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
] as const;
export type Domain = (typeof DOMAINS)[number];
export const HEX64 = /^[0-9a-f]{64}$/;
export const SALT_RE = /^[0-9a-f]{32}$/;
const encoder = new TextEncoder();

/** Native implementations the Node runtime plugs in (OpenSSL, as the Python SDK uses): the
 * pure-JS ones stay for browsers and edge runtimes. Same results, about 20 times faster. */
let nativeSha256: ((data: Uint8Array) => Uint8Array) | null = null;
let nativeVerify: ((publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array) => boolean) | null = null;

/** ML-DSA-65 (FIPS 204, empty context): a key from its 32-byte seed, signing and verifying. */
export interface MlDsa65 {
  readonly name: string;
  /** The public key and a private handle only this implementation's `sign` reads. */
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secret: unknown };
  sign(secret: unknown, message: Uint8Array): Uint8Array;
  verify(publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean;
}

/** Pure JS, for browsers, edge runtimes and Node releases without ML-DSA in node:crypto. */
export const NOBLE_ML_DSA_65: MlDsa65 = {
  name: "@noble/post-quantum",
  keygen: (seed) => {
    const kp = ml_dsa65.keygen(seed);
    return { publicKey: kp.publicKey, secret: kp.secretKey };
  },
  sign: (secret, message) => ml_dsa65.sign(message, secret as Uint8Array),
  verify: (publicKey, message, sig) => ml_dsa65.verify(sig, message, publicKey),
};

/** The runtime's own ML-DSA-65, asked for once at first use; null when it has none. */
let nativeMlDsa: (() => MlDsa65 | null) | null = null;
let mlDsaChosen: MlDsa65 | null = null;

export function useNativeCrypto(impl: {
  sha256?: (data: Uint8Array) => Uint8Array;
  verify?: (publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array) => boolean;
  mlDsa65?: () => MlDsa65 | null;
}): void {
  nativeSha256 = impl.sha256 ?? null;
  nativeVerify = impl.verify ?? null;
  nativeMlDsa = impl.mlDsa65 ?? null;
  mlDsaChosen = null;
}

/** The ML-DSA-65 in use: the runtime's (node:crypto on Node 24.7 and later) when it has one, else
 * @noble/post-quantum. Both make the same public key from a seed and verify each other's
 * signatures; only the speed differs. */
export function mlDsa65(): MlDsa65 {
  if (!mlDsaChosen) mlDsaChosen = nativeMlDsa?.() ?? NOBLE_ML_DSA_65;
  return mlDsaChosen;
}
const digest = (data: Uint8Array): Uint8Array => (nativeSha256 ? nativeSha256(data) : sha256(data));

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(digest(data));
}

/** sha256(JCS(value)) as 64 lowercase hex. */
export function hashJson(value: unknown): string {
  return sha256Hex(canonicalBytes(value));
}

/** A fresh content salt (SPEC §2.1): 16 random bytes as 32 lowercase hex. */
export function newSalt(): string {
  return bytesToHex(randomBytes(16));
}

/** sha256(salt || JCS(content)) as 64 lowercase hex (SPEC §2.1); content is a JSON object. */
export function contentHash(content: unknown, salt: string): string {
  if (!content || typeof content !== "object" || Array.isArray(content))
    throw new Error("content must be a JSON object");
  if (typeof salt !== "string" || !SALT_RE.test(salt))
    throw new Error("salt must be 32 lowercase hex characters (16 bytes)");
  return sha256Hex(concatBytes(hexToBytes(salt), canonicalBytes(content)));
}

/** The §2.3 content rule: `content` and `salt` together or not at all. Returns null when they
 * match `expected` (or are both absent); throws when they cannot be checked; returns the actual
 * hash on a mismatch. */
export function checkContent(content: unknown, salt: unknown, expected: string): string | null {
  if (content === undefined && salt === undefined) return null;
  if (salt === undefined) throw new Error("content is present without its salt");
  if (content === undefined) throw new Error("salt is present without content");
  const h = contentHash(content, salt as string);
  return h === expected ? null : h;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function b64url(data: Uint8Array): string {
  let out = "";
  for (let i = 0; i < data.length; i += 3) {
    const n = (data[i] << 16) | ((data[i + 1] ?? 0) << 8) | (data[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((data.length - i) * 8) / 6));
    for (let j = 0; j < chars; j++) out += B64[(n >> (18 - 6 * j)) & 63];
  }
  return out;
}

export function b64urlDecode(s: string): Uint8Array {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    throw new Error("not base64url without padding");
  }
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let bits = 0;
  let acc = 0;
  let o = 0;
  for (const c of s) {
    acc = (acc << 6) | B64.indexOf(c);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 255;
    }
  }
  // Canonical only: unused trailing bits must be zero, so each byte string has exactly one
  // spelling (as the Rust core reads it).
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error("not base64url without padding");
  return out;
}

/** First 16 hex characters of SHA-256 of the raw 32-byte public key. */
export function keyId(publicKey: Uint8Array): string {
  return sha256Hex(publicKey).slice(0, 16);
}

export function signedMessage(domain: Domain, hashHex: string): Uint8Array {
  if (!DOMAINS.includes(domain)) throw new Error(`unknown signature domain ${domain}`);
  if (!HEX64.test(hashHex ?? "")) throw new Error("hash must be 64 lowercase hex characters");
  return concatBytes(encoder.encode(`signafaide/v1/${domain}\n`), hexToBytes(hashHex));
}

export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/** An Ed25519 private key and, for a hybrid key (1.2), an ML-DSA-65 key beside it, each from its
 * own 32-byte seed. Only `sign` touches the private halves. */
export class SigningKey {
  readonly publicKey: Uint8Array;
  readonly keyId: string;
  /** The ML-DSA-65 public key of a hybrid key, else null. */
  readonly pqPublicKey: Uint8Array | null;
  readonly #seed: Uint8Array;
  readonly #pqSeed: Uint8Array | null;
  /** The ML-DSA-65 private half, with the implementation that made it (it alone can read it). */
  readonly #pq: { impl: MlDsa65; secret: unknown } | null;

  constructor(seed: Uint8Array, pqSeed: Uint8Array | null = null, impl: MlDsa65 = mlDsa65()) {
    if (seed.length !== 32) throw new Error("an Ed25519 seed is 32 bytes");
    if (pqSeed !== null && pqSeed.length !== 32) throw new Error("an ML-DSA-65 seed is 32 bytes");
    this.#seed = seed;
    this.publicKey = ed.getPublicKey(seed);
    this.keyId = keyId(this.publicKey);
    this.#pqSeed = pqSeed;
    if (pqSeed) {
      const kp = impl.keygen(pqSeed);
      this.pqPublicKey = kp.publicKey;
      this.#pq = { impl, secret: kp.secret };
    } else {
      this.pqPublicKey = null;
      this.#pq = null;
    }
  }

  /** A new key: hybrid (Ed25519 and ML-DSA-65) unless `hybrid` is false. */
  static generate(random: (n: number) => Uint8Array = randomBytes, hybrid = true): SigningKey {
    return new SigningKey(random(32), hybrid ? random(32) : null);
  }

  get hybrid(): boolean {
    return this.#pqSeed !== null;
  }

  seed(): Uint8Array {
    return this.#seed;
  }

  pqSeed(): Uint8Array | null {
    return this.#pqSeed;
  }

  /** base64url Ed25519 signature over `signafaide/v1/<domain>\n` + raw hash; for a hybrid key
   * `<ed25519>.<ml-dsa-65>`, both over the same bytes (ML-DSA hedged, the FIPS 204 default). */
  sign(domain: Domain, hashHex: string): string {
    const m = signedMessage(domain, hashHex);
    const edSig = b64url(ed.sign(m, this.#seed));
    return this.#pq ? `${edSig}.${b64url(this.#pq.impl.sign(this.#pq.secret, m))}` : edSig;
  }
}

export type SigKind = "classical_only" | "hybrid";

/** `classical_only` or `hybrid` when the signature verifies with the key, else null (§1, 1.2). A
 * classical key (no `pqPublicKeyB64`) takes an Ed25519 signature alone; a hybrid key takes only
 * `<ed25519>.<ml-dsa-65>` with both halves valid, so stripping the ML-DSA-65 half fails. */
export function sigKind(
  publicKeyB64: string,
  domain: Domain,
  hashHex: string,
  sigB64: string,
  pqPublicKeyB64: string | null = null,
): SigKind | null {
  try {
    if (typeof sigB64 !== "string") return null;
    const parts = sigB64.split(".");
    if (parts.length > 2 || (parts.length === 2) !== (pqPublicKeyB64 != null)) return null;
    const m = signedMessage(domain, hashHex);
    const pk = b64urlDecode(publicKeyB64);
    const sig = b64urlDecode(parts[0]!);
    if (pk.length !== 32 || sig.length !== 64) return null;
    const ok = nativeVerify ? nativeVerify(pk, m, sig) : ed.verify(sig, m, pk, { zip215: false });
    if (!ok) return null;
    if (pqPublicKeyB64 == null) return "classical_only";
    const pq = b64urlDecode(pqPublicKeyB64);
    const pqSig = b64urlDecode(parts[1]!);
    if (pq.length !== ML_DSA_65_PUBLIC_KEY_BYTES || pqSig.length !== ML_DSA_65_SIGNATURE_BYTES) return null;
    return mlDsa65().verify(pq, m, pqSig) ? "hybrid" : null;
  } catch {
    return null;
  }
}

export function verifySig(
  publicKeyB64: string,
  domain: Domain,
  hashHex: string,
  sigB64: string,
  pqPublicKeyB64: string | null = null,
): boolean {
  return sigKind(publicKeyB64, domain, hashHex, sigB64, pqPublicKeyB64) !== null;
}

/** A signature's form (§1, 1.2): a base64url Ed25519 signature, alone or followed by `.` and a
 * base64url ML-DSA-65 signature. */
export function sigShapeOk(sig: unknown): boolean {
  try {
    if (typeof sig !== "string") return false;
    const parts = sig.split(".");
    return (
      parts.length <= 2 &&
      b64urlDecode(parts[0]!).length === 64 &&
      (parts.length === 1 || b64urlDecode(parts[1]!).length === ML_DSA_65_SIGNATURE_BYTES)
    );
  } catch {
    return false;
  }
}

/** A well-formed base64url ML-DSA-65 public key (1952 bytes). */
export function validPqPublicKey(v: unknown): boolean {
  try {
    return typeof v === "string" && b64urlDecode(v).length === ML_DSA_65_PUBLIC_KEY_BYTES;
  } catch {
    return false;
  }
}

/** A key entry as this SDK holds it: a keys document's entry with its `pq_public_key` (1.2) when the
 * key is hybrid. */
export type HeldKey = { key_id: string; public_key: string; pq_public_key?: string; [k: string]: unknown };

/** The `keys` of a keys document (§5) with each hybrid key's `pq_public_key` from the document's
 * `pq_keys` (1.2) set on a copy of its entry. Throws when a `pq_keys` entry is malformed, names no
 * key, or names one twice. */
export function attachPqKeys<T extends { key_id: string }>(doc: { keys: T[]; pq_keys?: unknown }): T[] {
  const keys = doc.keys.map((k) => ({ ...k }));
  const pq = doc.pq_keys ?? [];
  if (!Array.isArray(pq)) throw new Error("pq_keys must be a list");
  for (const p of pq) {
    if (
      !p ||
      typeof p !== "object" ||
      Object.keys(p).sort().join() !== "key_id,pq_public_key" ||
      !validPqPublicKey((p as { pq_public_key: unknown }).pq_public_key)
    )
      throw new Error("a pq_keys entry is {key_id, pq_public_key} with an ML-DSA-65 public key");
    const { key_id, pq_public_key } = p as { key_id: string; pq_public_key: string };
    const k = keys.find((x) => x.key_id === key_id);
    if (!k) throw new Error(`pq key ${key_id} names no service key`);
    if ("pq_public_key" in k) throw new Error(`pq key ${key_id} is listed twice`);
    (k as unknown as Record<string, unknown>).pq_public_key = pq_public_key;
  }
  return keys;
}

function randomBytes(n: number): Uint8Array {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.getRandomValues) throw new Error("no secure random source: pass one to SigningKey.generate");
  return c.getRandomValues(new Uint8Array(n));
}

// --- RFC 6962 Merkle tree ----------------------------------------------------------

export function leafHash(hashHex: string): Uint8Array {
  return digest(concatBytes(new Uint8Array([0]), hexToBytes(hashHex)));
}

function node(left: Uint8Array, right: Uint8Array): Uint8Array {
  return digest(concatBytes(new Uint8Array([1]), left, right));
}

function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function root(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return node(root(leaves.slice(0, k)), root(leaves.slice(k)));
}

/** Root of the RFC 6962 tree over `hashes` (hex). */
export function merkleRoot(hashes: string[]): string {
  if (!hashes.length) throw new Error("a Merkle tree needs at least one leaf");
  return bytesToHex(root(hashes.map(leafHash)));
}

/** Audit path for leaf `index`, from the leaf upward (hex). */
export function auditPath(hashes: string[], index: number): string[] {
  if (index < 0 || index >= hashes.length) throw new Error("index out of range");
  const leaves = hashes.map(leafHash);
  const path: string[] = [];
  const walk = (lo: number, hi: number): void => {
    if (hi - lo === 1) return;
    const k = split(hi - lo);
    if (index < lo + k) {
      walk(lo, lo + k);
      path.push(bytesToHex(root(leaves.slice(lo + k, hi))));
    } else {
      walk(lo + k, hi);
      path.push(bytesToHex(root(leaves.slice(lo, lo + k))));
    }
  };
  walk(0, leaves.length);
  return path;
}

/** RFC 9162 §2.1.3.2 inclusion check of `hashHex` at `index` in a tree of `size`. */
export function verifyInclusion(
  hashHex: string,
  index: unknown,
  size: unknown,
  path: unknown,
  rootHex: unknown,
): boolean {
  try {
    if (!Number.isInteger(index) || !Number.isInteger(size) || !Array.isArray(path)) return false;
    let fn = index as number;
    let sn = (size as number) - 1;
    if (fn < 0 || fn > sn) return false;
    let r = leafHash(hashHex);
    for (const pHex of path) {
      if (typeof pHex !== "string" || !HEX64.test(pHex) || sn === 0) return false;
      const p = hexToBytes(pHex);
      if (fn % 2 === 1 || fn === sn) {
        r = node(p, r);
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      } else {
        r = node(r, p);
      }
      fn = Math.floor(fn / 2);
      sn = Math.floor(sn / 2);
    }
    return sn === 0 && bytesToHex(r) === rootHex;
  } catch {
    return false;
  }
}
