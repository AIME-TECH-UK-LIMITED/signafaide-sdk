// RFC 3161 time-stamp tokens (spec 1.4 §4.1): the fixtures of spec/tsa, made by spec/tsa/make.sh
// with OpenSSL; the vectors' variants and tampered packs run in vectors.test.ts.
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { MAX_TOKEN_BASE64, readCertificates, tsaRules, verifyToken } from "../src/tsa.js";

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

  const time = (tag: number, body: Uint8Array | string) => {
    const b = typeof body === "string" ? new TextEncoder().encode(body) : body;
    return tsaRules.asn1Time({ tag, body: b, raw: b });
  };

  it("reads year 0 as year 0 (Date.UTC read it as 1900), and only ASCII digits", () => {
    expect(time(0x18, "00000101000000Z")).toBe(-62_167_219_200_000);
    expect(time(0x18, "00991231235959.9Z")).toBe(-59_011_459_200_100);
    expect(tsaRules.timeText(-62_167_219_200_000)).toBe("0000-01-01T00:00:00.000Z");
    for (const [tag, body] of [
      [0x18, new Uint8Array([0x31, 0x32, 0xe2, 0x82, 0xac, ...new TextEncoder().encode("0101000000Z")])],
      [0x18, "+2020101000000Z"],
      [0x17, "+61213000000Z"],
      [0x17, " 61213000000Z"],
    ] as const)
      expect(() => time(tag, body)).toThrow(/malformed time/);
    const der = bytes("rsa.tsr");
    const i = Buffer.from(der).indexOf(Buffer.from([0x18, 0x0f])) + 2;
    der.set(new TextEncoder().encode("0000"), i);
    expect(verifyToken(Buffer.from(der).toString("base64"), ANCHOR, CREATED, roots("root-rsa.pem")).kind).toBe(
      "failed",
    );
  });

  it("takes an RSA exponent only odd, from 3 to 2^33 - 1, and a modulus of 2,048 to 8,192 bits", () => {
    const u = (...b: number[]) => new Uint8Array(b);
    expect([u(), u(0), u(0, 0), u(1, 0)].map(tsaRules.rsaBits)).toEqual([0, 0, 0, 9]);
    const cases: [Uint8Array, boolean][] = [
      [u(), false],
      [u(0), false],
      [u(1), false],
      [u(2), false],
      [u(3), true],
      [u(4), false],
      [u(1, 0, 1), true],
      [u(0, 1, 0, 1), true],
      [u(1, 0xff, 0xff, 0xff, 0xff), true], // 2^33 - 1
      [u(2, 0, 0, 0, 1), false], // 2^33 + 1
      [u(1, 0, 0, 0, 0, 0, 0, 0, 1), false],
    ];
    for (const [e, ok] of cases) expect(tsaRules.rsaExponentOk(e), String(e)).toBe(ok);
    expect(verifyToken(token("edge-bigexp.tsr"), ANCHOR, CREATED, roots("edge-root.pem"))).toEqual({
      kind: "failed",
      why: "the TSA's signature does not verify",
    });
  });

  it("refuses base64 with bits set past its end", () => {
    const good = token("ec.tsr");
    expect(good.endsWith("==")).toBe(true);
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const i = good.replace(/=+$/, "").length - 1;
    const bad = good.slice(0, i) + A[A.indexOf(good[i]) | 1] + good.slice(i + 1);
    expect(Buffer.from(bad, "base64")).toEqual(Buffer.from(good, "base64"));
    expect(verifyToken(bad, ANCHOR, CREATED, roots("root-ec.pem"))).toEqual({
      kind: "failed",
      why: "tsa is not standard base64",
    });
  });

  it("uses an issuer only with keyCertSign, and no certificate with an unknown critical extension", () => {
    const edge = roots("edge-root.pem");
    expect(verifyToken(token("edge-ok.tsr"), ANCHOR, CREATED, edge).kind).toBe("verified");
    const crit = verifyToken(token("edge-critical.tsr"), ANCHOR, CREATED, edge);
    expect(crit.kind).toBe("not_checked");
    expect(crit.kind === "not_checked" && crit.why).toContain("1.3.6.1.4.1.99999.2");
    expect(verifyToken(token("edge-nokcs.tsr"), ANCHOR, CREATED, roots("edge-nokcs-root.pem"))).toEqual({
      kind: "not_checked",
      why: "the TSA's certificate does not chain to a TSA trust anchor given",
    });
    expect(verifyToken(token("edge-p521.tsr"), ANCHOR, CREATED, edge).kind).toBe("not_checked");
  });

  it("refuses a day past the end of its month, and a base64 too long for a token before decoding it", () => {
    for (const [body, ok] of [
      ["20260231000000Z", false],
      ["20250229000000Z", false],
      ["21000229000000Z", false],
      ["20000229000000Z", true],
    ] as const) {
      if (ok) time(0x18, body);
      else expect(() => time(0x18, body)).toThrow(/malformed time/);
    }
    expect(MAX_TOKEN_BASE64).toBe(87_384);
    expect(verifyToken("A".repeat(MAX_TOKEN_BASE64 + 4), ANCHOR, CREATED, null)).toEqual({
      kind: "failed",
      why: "the token is longer than 65536 bytes",
    });
  });
});
