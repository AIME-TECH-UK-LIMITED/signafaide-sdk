// RFC 3161 time-stamp tokens (spec 1.4 §4.1): the fixtures of spec/tsa, made by spec/tsa/make.sh
// with OpenSSL; the vectors' variants and tampered packs run in vectors.test.ts.
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readCertificates, verifyToken } from "../src/tsa.js";

const TSA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../spec/tsa");
const ANCHOR = "4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b";
const CREATED = Date.parse("2026-11-13T11:00:00.000Z");
const bytes = (name: string) => new Uint8Array(fs.readFileSync(path.join(TSA, name)));
const token = (name: string) => Buffer.from(bytes(name)).toString("base64");
const roots = (name: string) => readCertificates(bytes(name));

describe("RFC 3161 tokens", () => {
  it("verifies an RSA token through its intermediate, and an ECDSA token", () => {
    const rsa = verifyToken(token("rsa.tsr"), ANCHOR, CREATED, roots("root-rsa.pem"));
    expect(rsa).toMatchObject({ kind: "verified", tsa: "signafAIde Test TSA RSA" });
    const ec = verifyToken(token("ec.tsr"), ANCHOR, CREATED, roots("root-ec.pem"));
    expect(ec).toMatchObject({ kind: "verified", tsa: "signafAIde Test TSA EC" });
  });

  it("is not checked without trust anchors, or with others", () => {
    expect(verifyToken(token("rsa.tsr"), ANCHOR, CREATED, null)).toEqual({
      kind: "not_checked",
      why: "no TSA trust anchor given (--tsa-roots)",
    });
    expect(verifyToken(token("rsa.tsr"), ANCHOR, CREATED, roots("other-root.pem"))).toEqual({
      kind: "not_checked",
      why: "the TSA's certificate does not chain to a TSA trust anchor given",
    });
  });

  it("fails for another digest, a changed signature, bad base64 and a token older than its anchor", () => {
    const r = roots("root-rsa.pem");
    expect(verifyToken(token("rsa-other-anchor.tsr"), ANCHOR, CREATED, r)).toEqual({
      kind: "failed",
      why: "the token is over another digest: it is not for this anchor",
    });
    const raw = bytes("rsa.tsr");
    raw[raw.length - 10] ^= 1;
    expect(verifyToken(Buffer.from(raw).toString("base64"), ANCHOR, CREATED, r)).toEqual({
      kind: "failed",
      why: "the TSA's signature does not verify",
    });
    expect(verifyToken("not base64!", ANCHOR, CREATED, r).kind).toBe("failed");
    const later = CREATED + 400 * 24 * 3_600_000;
    const old = verifyToken(token("rsa.tsr"), ANCHOR, later, r);
    expect(old.kind === "failed" && old.why.startsWith("genTime ")).toBe(true);
  });

  it("reads PEM and DER certificate files, and refuses others", () => {
    const pem = roots("root-rsa.pem");
    expect(readCertificates(pem[0])).toEqual(pem);
    expect(() => readCertificates(new TextEncoder().encode("{}"))).toThrow(/neither PEM nor DER|no certificate/);
  });
});
