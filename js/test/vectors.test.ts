/**
 * Every entry of spec/vectors.json, byte for byte. The drand BLS check runs through the
 * @noble/curves verifier (a dependency).
 *
 * The file is read with the SDK's literal-aware `parseJson`, so number literals are judged
 * as written, exactly as in Rust and Python.
 */
import { staleTransition } from "../src/checks-runtime.js";
import * as fs from "node:fs";
import * as C from "../src/checks.js";
import * as path from "node:path";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils";
import { beforeAll, describe, expect, it } from "vitest";
import {
  SigningKey,
  auditPath,
  b64url,
  contentHash,
  hashJson,
  leafHash,
  merkleRoot,
  sha256Hex,
  sigKind,
  sigShapeOk,
  signedMessage,
  verifyInclusion,
  verifySig,
} from "../src/crypto.js";
import { assertPortableNumbers, canonicalize, parseJson } from "../src/jcs.js";
import { MAX_NODES, MAX_PROOF_BYTES, base64Decode, blockAttestations, otsStatus, parseOts } from "../src/ots.js";
import {
  AGENT_RE,
  clampTime,
  envelopeErrors,
  manifestEntry,
  manifestErrors,
  registration,
  validProjectId,
  validTime,
} from "../src/records.js";
import { checkHeader, rootsFromVector } from "../src/timestamps.js";
import { coverage, declaredName, toolNote, toolNoteName } from "../src/coverage.js";
import {
  ANCHOR_WINDOW_MS,
  MAX_ROUND,
  NO_RECORDS,
  checkRoundTime,
  exportStatement,
  recordsHash,
  loadDrandVerifier,
  parseAgentKeys,
  parseHeadFile,
  parseServiceKeys,
  serviceKeySet,
  crossCheckKeys,
  serviceKeysHash,
  verifyPack,
  type DrandVerifier,
  type PackOptions,
} from "../src/verifier.js";

const file = path.resolve(__dirname, "../../spec/vectors.json");
const v = fs.existsSync(file) ? parseJson(fs.readFileSync(file, "utf8")) : null;

/** A cross-check's outcome as the vectors hold it (the Rust core's `keyset::cross_check_json`). */
function crossCheckJson(pinned: unknown, published: string): unknown {
  const r = crossCheckKeys(pinned, published);
  if ("unreadable" in r) return { unreadable: true };
  if ("differ" in r) return { differ: r.differ };
  const set = serviceKeySet(r.document);
  return { newer: r.newer, retired: r.retired, revoked: r.revoked, keys: set.keys, applied_revoked: set.revoked };
}

/** verifyPack inputs for a vector entry (keys, agent_keys, trust_embedded_agent_keys, head, bitcoin). */
function inputs(c: any, extra: PackOptions = {}): [any[] | null, PackOptions] {
  const keys = c.trust_embedded_keys ? null : parseServiceKeys(c.keys ?? v.keys_document);
  const agentKeys = c.agent_keys === null ? null : parseAgentKeys(c.agent_keys ?? v.agent_keys_document);
  return [
    keys,
    {
      agentKeys,
      trustEmbeddedAgentKeys: !!c.trust_embedded_agent_keys,
      heads: c.head ? parseHeadFile(c.head) : null,
      timestamps: c.bitcoin ? rootsFromVector(c.bitcoin) : null,
      byService: !!c.by_service,
      serviceKeysPlainHttp: !!c.service_keys_plain_http,
      trustEmbeddedKeys: !!c.trust_embedded_keys,
      tsaRoots: c.tsa_roots ? c.tsa_roots.map((r: string) => new Uint8Array(Buffer.from(r, "base64"))) : null,
      ...extra,
    },
  ];
}

describe.skipIf(!v)("spec/vectors.json", () => {
  const keys: Record<string, SigningKey> = {};
  let drand: DrandVerifier | null;
  beforeAll(async () => {
    for (const k of v.keys) keys[k.name] = new SigningKey(hexToBytes(k.seed_hex));
    drand = await loadDrandVerifier();
  });

  it("jcs", () => {
    for (const c of v.jcs) {
      if ("error" in c) expect(() => canonicalize(parseJson(c.input)), c.name).toThrow();
      else expect(canonicalize(parseJson(c.input)), c.name).toBe(c.output);
      // Values JavaScript builds itself have no literal: the own-value rule (SPEC §1) rejects them.
      if (c.exact_integer_only)
        expect(() => assertPortableNumbers(JSON.parse(c.input)), c.name).toThrow(/unsafe_integer/);
    }
  });

  it("sha256, keys, signatures", () => {
    for (const c of v.sha256) expect(bytesToHex(sha256(new TextEncoder().encode(c.utf8)))).toBe(c.hex);
    for (const k of v.keys) {
      expect(b64url(keys[k.name].publicKey)).toBe(k.public_key);
      expect(keys[k.name].keyId).toBe(k.key_id);
    }
    for (const c of v.signatures) {
      expect(bytesToHex(signedMessage(c.domain, c.hash))).toBe(c.message_hex);
      expect(keys[c.key].sign(c.domain, c.hash)).toBe(c.sig);
      expect(verifySig(b64url(keys[c.key].publicKey), c.domain, c.hash, c.sig)).toBe(true);
    }
    for (const c of v.cross_domain)
      expect(verifySig(b64url(keys[c.key].publicKey), c.verify_domain, c.hash, c.sig)).toBe(c.valid);
  });

  it("merkle", () => {
    for (const t of v.merkle.trees) {
      expect(t.items.map((h: string) => bytesToHex(leafHash(h)))).toEqual(t.leaf_hashes);
      expect(merkleRoot(t.items)).toBe(t.root);
      t.paths.forEach((p: string[], i: number) => {
        expect(auditPath(t.items, i)).toEqual(p);
        expect(verifyInclusion(t.items[i], i, t.items.length, p, t.root)).toBe(true);
      });
    }
  });

  it("records", () => {
    for (const r of v.records) {
      expect(canonicalize(r.content)).toBe(r.content_jcs);
      expect(contentHash(r.content, r.salt)).toBe(r.content_hash);
      expect(sha256Hex(concatBytes(hexToBytes(r.salt), new TextEncoder().encode(r.content_jcs)))).toBe(r.content_hash);
      expect(canonicalize(r.envelope)).toBe(r.envelope_jcs);
      expect(hashJson(r.envelope)).toBe(r.record_hash);
      expect(envelopeErrors(r.envelope)).toEqual([]);
      expect(keys.agent.sign("record", r.record_hash)).toBe(r.sig);
    }
  });

  it("batch, head, anchor, receipts", () => {
    const svc = b64url(keys.service.publicKey);
    const b = v.batch;
    expect(canonicalize(b.batch)).toBe(b.batch_jcs);
    expect(hashJson(b.batch)).toBe(b.batch_hash);
    expect(verifySig(svc, "batch", b.batch_hash, b.batch_sig)).toBe(true);
    expect(merkleRoot(b.record_hashes)).toBe(b.root);
    for (const p of b.proofs)
      expect(verifyInclusion(b.record_hashes[p.index], p.index, b.record_hashes.length, p.proof, b.root)).toBe(true);
    const h = v.head;
    expect(canonicalize(h.head)).toBe(h.head_jcs);
    expect(hashJson(h.head)).toBe(h.head_hash);
    expect(verifySig(svc, "head", h.head_hash, h.head_sig)).toBe(true);
    const a = v.anchor;
    const { ots: _o, status: _s, bitcoin_block: _b, ...core } = a.anchor;
    expect(canonicalize(core)).toBe(a.signed_part_jcs);
    expect(hashJson(core)).toBe(a.anchor_hash);
    expect(verifySig(svc, "anchor", a.anchor_hash, a.anchor_sig)).toBe(true);
    for (const [bh, p] of Object.entries<any>(a.paths))
      expect(verifyInclusion(bh, p.index, a.anchor.size, p.path, a.anchor.root)).toBe(true);
    for (const rc of v.receipts)
      expect(verifyInclusion(rc.record_hash, rc.index, rc.batch.size, rc.proof, rc.batch.root)).toBe(true);
  });

  it("schema, ids, time", () => {
    for (const c of v.invalid_envelopes) expect(envelopeErrors(c.envelope).length, c.name).toBeGreaterThan(0);
    for (const n of v.agent_names.valid) expect(AGENT_RE.test(n)).toBe(true);
    for (const n of v.agent_names.invalid) expect(AGENT_RE.test(n)).toBe(false);
    for (const p of v.project_ids.valid) expect(validProjectId(p)).toBe(true);
    for (const p of v.project_ids.invalid) expect(validProjectId(p)).toBe(false);
    for (const c of v.time) {
      if ("error" in c) expect(validTime(c.input), c.input).toBe(false);
      else expect(Date.parse(c.input)).toBe(c.unix_ms);
    }
  });

  it("ots", () => {
    for (const c of v.ots) {
      if (c.error) {
        expect(() => parseOts(base64Decode(c.base64)), c.name).toThrow(/ots:/);
        continue;
      }
      const { digest, height } = otsStatus(base64Decode(c.base64));
      expect(digest).toBe(c.digest);
      expect(height === null ? "pending" : `confirmed@${height}`).toBe(c.status);
      for (const b of c.bitcoin ?? [])
        expect(blockAttestations(base64Decode(c.base64))).toEqual([
          [b.height, b.merkle_root.match(/../g).reverse().join("")],
        ]);
    }
    expect([MAX_PROOF_BYTES, MAX_NODES]).toEqual([v.ots_limits.max_proof_bytes, v.ots_limits.max_nodes]);
  });

  it("registration, agent-key manifest, keys_hash, drand time", () => {
    const r = v.registration;
    expect(canonicalize(r.registration)).toBe(r.registration_jcs);
    expect(hashJson(r.registration)).toBe(r.registration_hash);
    expect(keys.agent.sign("register", r.registration_hash)).toBe(r.proof);
    expect(keys.other.sign("rotate", r.registration_hash)).toBe(r.rotation.sig);
    const entry = v.agent_keys_document.keys[0];
    expect(manifestEntry("agent-a", keys.agent, entry.valid_from)).toEqual(entry);
    expect(parseAgentKeys(v.agent_keys_document)[0].key_id).toBe(keys.agent.keyId);
    expect(() =>
      parseAgentKeys({ ...v.agent_keys_document, keys: [{ ...entry, valid_from: "2020-01-01T00:00:00.000Z" }] }),
    ).toThrow(/self-signature/);
    const k = v.keys_hash;
    expect(bytesToHex(sha256(new TextEncoder().encode(k.committed_jcs)))).toBe(k.keys_hash);
    expect(serviceKeysHash(k.keys, Date.parse(k.created))).toBe(k.keys_hash);
    for (const c of v.drand_time)
      expect(checkRoundTime(Date.parse(c.server_time), c.round) === null, JSON.stringify(c)).toBe(c.valid);
    expect([MAX_ROUND, ANCHOR_WINDOW_MS]).toEqual([v.drand_max_round, v.anchor_window_ms]);
    expect(() =>
      parseAgentKeys({ ...v.agent_keys_document, keys: [{ ...entry, valid_to: "2026-11-13T10:04:00.000Z" }] }),
    ).toThrow(/self-signature/);
  });

  it("export statement", () => {
    const e = v.export;
    const st = exportStatement(v.pack.pack);
    expect(st).toEqual(e.statement);
    expect(canonicalize(st)).toBe(e.statement_jcs);
    expect(recordsHash(v.pack.pack.records)).toBe(e.records_hash);
    expect(hashJson(st)).toBe(e.statement_hash);
    expect(keys.service.sign("export", e.statement_hash)).toBe(e.export_sig);
  });

  it("block headers", () => {
    for (const c of v.block_headers) {
      if (c.valid) expect(checkHeader(c.hash, c.header).match(/../g)!.reverse().join(""), c.name).toBe(c.merkle_root);
      else expect(() => checkHeader(c.hash, c.header), c.name).toThrow();
    }
  });

  it("drand (BLS via @noble/curves)", () => {
    expect(drand).not.toBeNull();
    for (const c of v.drand) expect(drand!(c.beacon)).toBe(c.valid);
  });

  it("pack", () => {
    const r = verifyPack(v.pack.pack, ...inputs({}, { drand }));
    expect(r.result).toBe(v.pack.expect.result);
    expect(r.resultLine).toBe(v.pack.expect.result_line);
    expect(Object.fromEntries(r.checks.map((c) => [c.id, c.value ?? c.status]))).toEqual(v.pack.expect.checks);
    const without = verifyPack(v.pack.pack, ...inputs({}));
    expect(without.check("drand").status).toBe("not_checked");
  });

  it("revoked service keys: one loader, key_id only, kept in keys_hash (§5)", () => {
    const kid = v.keys_document.keys[0].key_id;
    const set = serviceKeySet({ ...v.keys_document, revoked: [{ key_id: kid, scope: "later field" }] });
    expect(set.keys.map((k) => k.key_id)).toEqual(v.keys_document.keys.map((k: any) => k.key_id));
    expect(set.revoked).toEqual([kid]);
    const [, o] = inputs({});
    const r = verifyPack(v.pack.pack, set.keys, { ...o, revokedServiceKeys: set.revoked });
    expect(r.check("batch_sig").status).toBe("fail");
    expect(JSON.stringify(r.toJSON())).not.toContain("keys_hash does not match");
    expect(serviceKeySet(v.keys_document).revoked).toEqual([]);
    const nulls = { ...v.keys_document, revoked: [{ key_id: kid, revoked_at: null, reason: null }] };
    expect(serviceKeySet(nulls).revoked).toEqual([kid]);
    for (const bad of [{ key_id: kid }, null, [{ reason: "x" }], [{ key_id: kid, reason: 1 }]])
      expect(() => serviceKeySet({ ...v.keys_document, revoked: bad })).toThrow(/revoked must be a list/);
  });

  // Spec §5, §7: key revocation and rotation, with the same answers as every other implementation.
  describe("key_lifecycle", () => {
    const kl = () => v.key_lifecycle;
    it("stale_transitions: the one transition of a held rule set's or list's stale state (§8)", () => {
      expect(kl().stale_transitions.length).toBeGreaterThan(10);
      for (const c of kl().stale_transitions)
        expect(staleTransition(c.state, c.event, c.now, c.held), c.name).toEqual(c.expect);
    });
    it("packs: the SDK verify path (serviceKeySet, revoked ids, keys from the pack)", () => {
      for (const c of kl().packs) {
        const pack = c.base === "pack" ? v.pack.pack : v.variants.find((x: any) => x.name === c.base).pack;
        const set = serviceKeySet(c.keys ?? v.keys_document);
        const [, o] = inputs(c, { drand });
        const r = verifyPack(pack, c.trust_embedded_keys ? null : set.keys, {
          ...o,
          trustEmbeddedKeys: !!c.trust_embedded_keys,
          revokedServiceKeys: [...new Set([...set.revoked, ...(c.revoked ?? [])])],
        });
        expect(r.resultLine, c.name).toBe(c.expect.result_line);
        expect(Object.fromEntries(r.checks.map((x) => [x.id, x.value ?? x.status])), c.name).toEqual(c.expect.checks);
        const failed = Object.fromEntries(
          r.checks.filter((x) => x.failures.length).map((x) => [x.id, x.failures.map((f) => f.item)]),
        );
        expect(failed, c.name).toEqual(c.expect.failed_items);
      }
    });
    it("rule sets, rulings and the fingerprint list: the tool-call checks' acceptance", () => {
      for (const c of kl().rule_sets)
        expect(C.acceptRules(null, c.item, c.keys, c.project, c.env, c.revoked), c.name).toBe(c.expect);
      for (const c of kl().rulings) expect(C.rulingKeyProblem(c.receipt, c.keys, c.revoked), c.name).toBe(c.expect);
      for (const c of kl().fingerprint_lists) {
        let held = C.emptyList();
        let err: string | null = null;
        for (const it of c.apply) {
          [held, err] = C.applyList(held, it, c.keys, c.revoked);
          if (err) break;
        }
        expect({ error: err, seq: held.seq }, c.name).toEqual(c.expect);
      }
    });
    it("the cross-check of pinned keys against the published list (npm verifier, browser)", () => {
      for (const c of kl().cross_check)
        expect(crossCheckJson(c.pinned, JSON.stringify(c.published)), c.name).toEqual(c.expect);
    });
  });

  it("variants pass with their values", () => {
    for (const c of v.variants) {
      const r = verifyPack(c.pack, ...inputs(c, { drand }));
      expect(r.resultLine, c.name).toBe(c.expect.result_line);
      expect(Object.fromEntries(r.checks.map((x) => [x.id, x.value ?? x.status])), c.name).toEqual(c.expect.checks);
      if (c.expect.chain_note) expect(r.check("chain").detail, c.name).toContain(c.expect.chain_note);
      // Spec 1.2: the signature kinds and their line, as the Rust and Python verifiers give them.
      expect(JSON.parse(JSON.stringify(r.toJSON())).signatures, c.name).toEqual(c.expect.signatures);
      expect(String(r).split("\n"), c.name).toContain(`signatures: ${c.expect.signatures_line}`);
      // Tool coverage (§7): the same object and the same lines as the Rust and Python verifiers.
      expect(JSON.parse(JSON.stringify(r.toJSON())).coverage, c.name).toEqual(c.expect.coverage);
      expect(r.coverageLines(), c.name).toEqual(c.expect.coverage_lines);
      for (const line of c.expect.coverage_lines) expect(String(r).split("\n"), c.name).toContain(`coverage: ${line}`);
      // Telemetry notes (§2.7, §7): likewise.
      expect(JSON.parse(JSON.stringify(r.toJSON())).telemetry, c.name).toEqual(c.expect.telemetry);
      expect(r.telemetryLines(), c.name).toEqual(c.expect.telemetry_lines);
      for (const line of c.expect.telemetry_lines)
        expect(String(r).split("\n"), c.name).toContain(`telemetry: ${line}`);
      // Tool-call checks (§2.8, §3.5, §7): likewise.
      expect(JSON.parse(JSON.stringify(r.toJSON())).tool_call_checks, c.name).toEqual(c.expect.tool_call_checks);
      expect(r.toolChecksLines(), c.name).toEqual(c.expect.tool_call_checks_lines);
      for (const line of c.expect.tool_call_checks_lines)
        expect(String(r).split("\n"), c.name).toContain(`tool-call checks: ${line}`);
      // Rules in words (§7, §10.5, spec 1.1): likewise.
      expect(JSON.parse(JSON.stringify(r.toJSON())).rules, c.name).toEqual(c.expect.rules);
      expect(r.rulesLines(), c.name).toEqual(c.expect.rules_lines);
      for (const line of c.expect.rules_lines) expect(String(r).split("\n"), c.name).toContain(`rules: ${line}`);
      // Spec 1.3: what people decided (approvals of held calls, emergency stops).
      expect(r.people, c.name).toEqual(c.expect.people_lines ?? []);
      for (const line of r.people) expect(String(r).split("\n"), c.name).toContain(`people: ${line}`);
    }
    expect(v.variants.filter((c: any) => c.expect.rules_lines.length).length).toBeGreaterThanOrEqual(2);
    expect(
      v.variants.filter((c: any) => Object.values<any>(c.expect.coverage).some((x) => x.declared_at_seq !== null))
        .length,
    ).toBe(7);
    expect(v.variants.filter((c: any) => Object.keys(c.expect.telemetry).length).length).toBe(2);
    expect(v.variants.filter((c: any) => c.expect.chain_note).length).toBe(3); // an unclean start, a clean restart, a clean restart cut by the window
  });

  it("tool declarations: declared names, note names and coverage wording (spec §2.6, §7)", () => {
    expect(v.tool_names.length).toBe(10);
    for (const c of v.tool_names) {
      expect(declaredName(c.tool), c.name).toBe(c.declared_name);
      expect(declaredName(c.declared_name), c.name).toBe(c.declared_name);
      expect(toolNoteName(c.tool, true), c.name).toBe(c.recorded_note);
      expect(toolNoteName(c.tool, false), c.name).toBe(c.unrecorded_note);
      expect([...c.unrecorded_note].length).toBeLessThanOrEqual(128);
      expect(envelopeErrors({ ...v.records[2].envelope, name: c.unrecorded_note }), c.name).toEqual([]);
      expect(toolNote("note", c.recorded_note)).toEqual({ name: c.declared_name, recorded: true });
      expect(toolNote("note", c.unrecorded_note)).toEqual({ name: c.declared_name, recorded: false });
      expect(toolNote("decision", c.recorded_note)).toBeNull();
    }
    expect(toolNote("note", "signafaide.tools")).toBe("header");
    expect(toolNote("note", "signafaide.tool/")).toBeNull();
    const r = verifyPack(v.pack.pack, ...inputs({}, { drand }));
    expect(JSON.parse(JSON.stringify(r.toJSON())).coverage).toEqual(v.pack.expect.coverage);
    expect(r.coverageLines()).toEqual(v.pack.expect.coverage_lines);
    // Name order is by code point, as in Rust and Python, not by UTF-16 unit.
    const names = ["\u{1F600}", "\uFFFD", "b", "a"];
    expect(
      coverage([
        { seq: 1, kind: "note", name: "signafaide.tools" },
        ...names.map((n, i) => ({ seq: i + 2, kind: "note", name: `signafaide.tool/${n}` })),
      ]).declared.map((t) => t.name),
    ).toEqual(["a", "b", "\uFFFD", "\u{1F600}"]);
  });

  it("monotonic time: the client's time for a new record (spec §2.2)", () => {
    expect(v.time_clamp.length).toBe(5);
    for (const c of v.time_clamp) expect(clampTime(c.wall, c.prev, c.valid_from), c.name).toEqual([c.time, c.raised]);
  });

  it("tampered packs fail at the expected check", () => {
    expect(v.tampered.length).toBe(105);
    for (const c of v.tampered) {
      const r = verifyPack(c.pack, ...inputs(c, { drand }));
      expect(r.firstFailed(), c.tamper).toBe(c.first_failed);
      expect(r.ok).toBe(false);
    }
  });

  it("spec 1.2: hybrid keys, signatures and the downgrade cases", () => {
    const hy = v.hybrid;
    const pubs: Record<string, [string, string]> = {};
    for (const k of hy.keys) {
      const sk = new SigningKey(hexToBytes(k.seed_hex), hexToBytes(k.pq_seed_hex));
      expect(b64url(sk.publicKey)).toBe(k.public_key);
      expect(sk.keyId).toBe(k.key_id);
      // FIPS 204 key generation from the seed agrees with the Rust core's (and Python's).
      expect(b64url(sk.pqPublicKey!), k.name).toBe(k.pq_public_key);
      pubs[k.name] = [k.public_key, k.pq_public_key];
      const sig = sk.sign("record", "00".repeat(32));
      expect(sigKind(k.public_key, "record", "00".repeat(32), sig, k.pq_public_key)).toBe("hybrid");
    }
    for (const s of hy.signatures) {
      const [pk, pq] = pubs[s.key]!;
      expect(bytesToHex(signedMessage(s.domain, s.hash))).toBe(s.message_hex);
      expect(sigKind(pk, s.domain, s.hash, s.sig, pq), s.domain).toBe("hybrid");
      expect(sigShapeOk(s.sig)).toBe(true);
    }
    const inv = hy.invalid_signatures;
    for (const c of inv.cases) {
      const [pk, pq] = pubs[c.key]!;
      expect(sigKind(pk, inv.domain, inv.hash, c.sig, c.pq_known ? pq : null), c.name).toBeNull();
    }
    const cl = hy.classical;
    expect(sigKind(cl.public_key, cl.domain, cl.hash, cl.sig)).toBe("classical_only");
    const reg = hy.registration.registration;
    expect(registration(reg.project, reg.env, reg.agent, reg.public_key, reg.valid_from, reg.pq_public_key)).toEqual(
      reg,
    );
    expect(hashJson(reg)).toBe(hy.registration.registration_hash);
    expect(
      sigKind(reg.public_key, "register", hy.registration.registration_hash, hy.registration.proof, reg.pq_public_key),
    ).toBe("hybrid");
    for (const name of ["agent_keys_document", "rotated_agent_keys_document"])
      expect(manifestErrors(hy[name]), name).toEqual([]);
    expect(manifestErrors({ ...hy.agent_keys_document, format: "signafaide-agent-keys/1" }).length).toBe(1);
    const { pq_public_key: _drop, ...stripped } = hy.agent_keys_document.keys[0];
    expect(manifestErrors({ format: "signafaide-agent-keys/2", keys: [stripped] }).length).toBe(1);
    expect(parseServiceKeys(hy.keys_document)[0]!.pq_public_key).toBe(pubs.service![1]);
    expect(() =>
      parseServiceKeys({ ...hy.keys_document, pq_keys: [...hy.keys_document.pq_keys, ...hy.keys_document.pq_keys] }),
    ).toThrow();
    const kh = hy.keys_hash;
    expect(serviceKeysHash(parseServiceKeys(kh.keys_document), Date.parse(kh.created))).toBe(kh.keys_hash);
    // The pinned hybrid key whose published entry lost its ML-DSA-65 half: KEYS DIFFER.
    const { pq_keys: _gone, ...lost } = hy.keys_document;
    expect(crossCheckKeys(hy.keys_document, JSON.stringify(lost))).toHaveProperty("differ");
    expect(crossCheckKeys(hy.keys_document, JSON.stringify(hy.keys_document))).toHaveProperty("newer");
  });

  it("an empty pack fails with no records", () => {
    const c = v.tampered.find((t: any) => t.pack.records.length === 0);
    const r = verifyPack(c.pack, ...inputs(c));
    expect(r.ok).toBe(false);
    expect(r.firstFailed()).toBe("schema");
    expect(r.check("schema").failures).toEqual([{ item: "pack", message: NO_RECORDS }]);
    expect(String(r)).toContain("pack: no records");
  });
});

describe("the published service keys (SPEC §5, spec 1.1)", () => {
  it("the npm package ships spec/service-keys.json unchanged, and the SDK pins exactly those keys", async () => {
    const spec = fs.readFileSync(path.resolve(__dirname, "../../spec/service-keys.json"), "utf8");
    expect(fs.readFileSync(path.resolve(__dirname, "../service-keys.json"), "utf8")).toBe(spec);
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));
    expect(pkg.files).toContain("service-keys.json");
    expect(pkg.exports["./service-keys.json"]).toBe("./service-keys.json");
    const { DEFAULT_SERVICE_KEYS } = await import("../src/checks-runtime.js");
    // A hybrid key's ML-DSA-65 half is in the document's pq_keys; the SDK holds it on the key.
    const { attachPqKeys } = await import("../src/crypto.js");
    expect(attachPqKeys(JSON.parse(spec))).toEqual(DEFAULT_SERVICE_KEYS);
    const { DEFAULT_REVOKED } = await import("../src/checks-runtime.js");
    expect((JSON.parse(spec).revoked ?? []).map((r: { key_id: string }) => r.key_id)).toEqual(DEFAULT_REVOKED);
  });

  it("the retired Ed25519-only key verifies nothing signed from its end on; older signatures still do", async () => {
    const keys = [...(await import("../src/checks-runtime.js")).DEFAULT_SERVICE_KEYS];
    const old = keys.find((k) => k.key_id === "7eb0111937aeef44")!;
    expect(C.keyActive(old, "2026-12-30T02:14:35.853Z")).toBe(true);
    const problem = (at: string) => C.keyProblem(keys, [], old.key_id, at, "batch", "0".repeat(64), "x");
    expect(problem("2026-12-30T02:14:35.853Z")).toBe("signature"); // the window is open: only the signature is judged
    expect(problem("2026-12-30T02:14:35.854Z")).toBe("not_active");
    expect(keys.filter((k) => k.valid_to == null && !k.pq_public_key)).toEqual([]);
    // A pack that key signed in November (examples/review-demo) still passes with the pinned keys.
    const demo = (f: string) =>
      JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../examples/review-demo", f), "utf8"));
    const r = verifyPack(demo("pack.json"), keys, {
      agentKeys: parseAgentKeys(demo("agent-keys.json")),
    });
    expect(r.ok, String(r)).toBe(true);
  });
});
