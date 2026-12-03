// Spec 1.2: the TypeScript SDK signs ML-DSA-65 with node:crypto where the runtime has it (Node 24.7
// and later) and with @noble/post-quantum elsewhere. Both must make the same keys and verify each
// other's signatures, against the shared vectors too.
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { NOBLE_ML_DSA_65, SigningKey, b64url, b64urlDecode, mlDsa65, sigKind, signedMessage } from "../src/crypto.js";
import { hexToBytes } from "@noble/hashes/utils";
import { NODE_ML_DSA_65, installNodeCrypto, nodeMlDsa65 } from "../src/nodecrypto.js";
import { parseJson } from "../src/jcs.js";

const v: any = parseJson(fs.readFileSync(path.resolve(__dirname, "../../spec/vectors.json"), "utf8"));
const [major, minor] = process.versions.node.split(".").map(Number);
const nodeHasMlDsa = major > 24 || (major === 24 && minor >= 7);
const native = nodeMlDsa65();
installNodeCrypto(); // as the SDK's Node entry points do

describe("ML-DSA-65 on node:crypto and @noble/post-quantum", () => {
  it("uses node:crypto exactly when the runtime has it", () => {
    // A Node release with ML-DSA in node:crypto must not fall back silently.
    expect(native !== null).toBe(nodeHasMlDsa);
    expect(mlDsa65().name).toBe(nodeHasMlDsa ? "node:crypto" : "@noble/post-quantum");
  });

  it.runIf(nodeHasMlDsa)("makes the vectors' public keys from their seeds, both ways", () => {
    for (const k of v.hybrid.keys) {
      const seed = hexToBytes(k.pq_seed_hex);
      expect(b64url(NODE_ML_DSA_65.keygen(seed).publicKey)).toBe(k.pq_public_key);
      expect(b64url(NOBLE_ML_DSA_65.keygen(seed).publicKey)).toBe(k.pq_public_key);
      const edSeed = hexToBytes(k.seed_hex);
      const a = new SigningKey(edSeed, seed, NODE_ML_DSA_65);
      const b = new SigningKey(edSeed, seed, NOBLE_ML_DSA_65);
      expect(b64url(a.pqPublicKey!)).toBe(k.pq_public_key);
      expect(b64url(b.pqPublicKey!)).toBe(k.pq_public_key);
    }
  });

  it.runIf(nodeHasMlDsa)("verifies the vectors' hybrid signatures and refuses their invalid ones, both ways", () => {
    const keys = new Map<string, any>(v.hybrid.keys.map((k: any) => [k.name, k]));
    for (const s of v.hybrid.signatures) {
      const k = keys.get(s.key);
      const m = signedMessage(s.domain, s.hash);
      const pqSig = b64urlDecode(s.sig.split(".")[1]);
      const pk = b64urlDecode(k.pq_public_key);
      expect(NODE_ML_DSA_65.verify(pk, m, pqSig)).toBe(true);
      expect(NOBLE_ML_DSA_65.verify(pk, m, pqSig)).toBe(true);
    }
    const inv = v.hybrid.invalid_signatures;
    for (const c of inv.cases) {
      const k = keys.get(c.key);
      expect(sigKind(k.public_key, inv.domain, inv.hash, c.sig, c.pq_known ? k.pq_public_key : null)).toBeNull();
    }
  });

  it.runIf(nodeHasMlDsa)(
    "each verifies the other's signature on every domain, and the SDK reads both as hybrid",
    () => {
      const seed = Uint8Array.from({ length: 32 }, (_, i) => 0x30 + i);
      const pqSeed = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
      const viaNode = new SigningKey(seed, pqSeed, NODE_ML_DSA_65);
      const viaNoble = new SigningKey(seed, pqSeed, NOBLE_ML_DSA_65);
      const pk = b64url(viaNode.publicKey);
      const pq = b64url(viaNode.pqPublicKey!);
      for (const domain of ["record", "batch", "head", "export"] as const) {
        const hash = "ab".repeat(32);
        const m = signedMessage(domain, hash);
        for (const [signer, checker] of [
          [viaNode, NOBLE_ML_DSA_65],
          [viaNoble, NODE_ML_DSA_65],
        ] as const) {
          const sig = signer.sign(domain, hash);
          expect(checker.verify(b64urlDecode(pq), m, b64urlDecode(sig.split(".")[1]))).toBe(true);
          expect(sigKind(pk, domain, hash, sig, pq)).toBe("hybrid");
          // Another domain, or the ML-DSA-65 half stripped, fails.
          expect(sigKind(pk, domain === "record" ? "batch" : "record", hash, sig, pq)).toBeNull();
          expect(sigKind(pk, domain, hash, sig.split(".")[0], pq)).toBeNull();
        }
      }
    },
  );

  it("keeps a key on the implementation that made it", () => {
    const k = new SigningKey(new Uint8Array(32).fill(7), new Uint8Array(32).fill(9), NOBLE_ML_DSA_65);
    const sig = k.sign("record", "cd".repeat(32));
    expect(sigKind(b64url(k.publicKey), "record", "cd".repeat(32), sig, b64url(k.pqPublicKey!))).toBe("hybrid");
  });
});
