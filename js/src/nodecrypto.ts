/** Plugs OpenSSL (node:crypto) into the protocol's hashes, Ed25519 checks and, where the runtime
 * has it (Node 24.7 and later), ML-DSA-65. Node only; imported by the SDK's Node entry points,
 * never by `signafaide/core`. */

import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { NOBLE_ML_DSA_65, useNativeCrypto, type MlDsa65 } from "./crypto.js";

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const keys = new Map<string, KeyObject | null>();

function publicKey(raw: Uint8Array): KeyObject | null {
  const id = Buffer.from(raw).toString("hex");
  let k = keys.get(id);
  if (k === undefined) {
    try {
      k = createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: "der", type: "spki" });
    } catch {
      k = null; // not a point on the curve: no signature verifies with it
    }
    if (keys.size > 10_000) keys.clear();
    keys.set(id, k);
  }
  return k;
}

// ML-DSA-65 keys as DER: a private key from its 32-byte seed (PKCS#8, the seed-only form of
// RFC 9881) and a public key as SPKI. OID 2.16.840.1.101.3.4.3.18 is id-ml-dsa-65.
const PKCS8_ML_DSA_65_SEED = Buffer.from("3034020100300b0609608648016503040312042280" + "20", "hex");
const SPKI_ML_DSA_65 = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
const pqKeys = new Map<string, KeyObject>();

function pqPublicKey(raw: Uint8Array): KeyObject {
  const id = createHash("sha256").update(raw).digest("hex");
  let k = pqKeys.get(id);
  if (!k) {
    k = createPublicKey({ key: Buffer.concat([SPKI_ML_DSA_65, raw]), format: "der", type: "spki" });
    if (pqKeys.size > 10_000) pqKeys.clear();
    pqKeys.set(id, k);
  }
  return k;
}

/** ML-DSA-65 through OpenSSL (node:crypto). */
export const NODE_ML_DSA_65: MlDsa65 = {
  name: "node:crypto",
  keygen: (seed) => {
    if (seed.length !== 32) throw new Error("an ML-DSA-65 seed is 32 bytes");
    const secret = createPrivateKey({ key: Buffer.concat([PKCS8_ML_DSA_65_SEED, seed]), format: "der", type: "pkcs8" });
    const spki = createPublicKey(secret).export({ format: "der", type: "spki" });
    return { publicKey: new Uint8Array(spki.subarray(spki.length - ML_DSA_65_PUBLIC_KEY_BYTES)), secret };
  },
  sign: (secret, message) => new Uint8Array(sign(null, message, secret as KeyObject)),
  verify: (publicKey, message, sig) => {
    try {
      return verify(null, message, pqPublicKey(publicKey), sig);
    } catch {
      return false;
    }
  },
};

/** node:crypto's ML-DSA-65 when this runtime has it and it agrees with @noble/post-quantum on a
 * fixed key (the same public key from the seed; each verifies the other's signature, and not a
 * changed message), else null. Node 22 imports the key but cannot sign with it. */
export function nodeMlDsa65(): MlDsa65 | null {
  try {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
    const m = new TextEncoder().encode("signafaide/v1/record\nnode:crypto ML-DSA-65 self-check");
    const native = NODE_ML_DSA_65.keygen(seed);
    const noble = NOBLE_ML_DSA_65.keygen(seed);
    if (!Buffer.from(native.publicKey).equals(Buffer.from(noble.publicKey))) return null;
    const sig = NODE_ML_DSA_65.sign(native.secret, m);
    const other = Uint8Array.from(m, (b, i) => (i === m.length - 1 ? b ^ 1 : b));
    const ok =
      NOBLE_ML_DSA_65.verify(noble.publicKey, m, sig) &&
      NODE_ML_DSA_65.verify(native.publicKey, m, NOBLE_ML_DSA_65.sign(noble.secret, m)) &&
      !NODE_ML_DSA_65.verify(native.publicKey, other, sig);
    return ok ? NODE_ML_DSA_65 : null;
  } catch {
    return null;
  }
}

/** Install OpenSSL for hashes, Ed25519 checks and ML-DSA-65 where it has it (idempotent). */
export function installNodeCrypto(): void {
  useNativeCrypto({
    mlDsa65: nodeMlDsa65,
    sha256: (data) => new Uint8Array(createHash("sha256").update(data).digest()),
    verify: (pk, message, sig) => {
      const k = publicKey(pk);
      if (!k) return false;
      try {
        return verify(null, message, k, sig);
      } catch {
        return false;
      }
    },
  });
}
