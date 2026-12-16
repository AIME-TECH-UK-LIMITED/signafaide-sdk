#!/usr/bin/env node
// Seeds the fuzz corpus (core/fuzz) from the spec's own test data, so libFuzzer starts from real
// packs, keys documents, receipts, tool definitions and RFC 3161 tokens and mutates them:
//
//   node scripts/fuzz-seeds.mjs core/fuzz/corpus
//
// Writes <dir>/<target>/<n>.json for the targets pack, keys, receipt and tool_definition, and
// <dir>/tsa/<n>.der (the DER tokens, also after an 8-byte nonce, and certificates of spec/tsa) for tsa.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const out = process.argv[2];
if (!out) {
  console.error("usage: node scripts/fuzz-seeds.mjs <corpus directory>");
  process.exit(2);
}
const v = JSON.parse(fs.readFileSync(path.join(root, "spec/vectors.json"), "utf8"));
const cases = JSON.parse(fs.readFileSync(path.join(root, "spec/tool-rules-cases.json"), "utf8"));
const s13 = v.spec_1_3;
const list = (x) => (Array.isArray(x) ? x : x === undefined || x === null ? [] : [x]);
const values = (o) => (o && typeof o === "object" ? Object.values(o) : []);

const seeds = {
  pack: [v.pack.pack, ...v.variants.map((x) => x.pack), ...v.tampered.map((x) => x.pack)],
  keys: [
    v.keys_document,
    v.agent_keys_document,
    v.hybrid.keys_document,
    v.hybrid.agent_keys_document,
    v.hybrid.rotated_agent_keys_document,
    s13.check_receipts.keys,
    v.head,
  ],
  receipt: [
    s13.check_receipts.receipt,
    ...s13.check_receipts.cases.map((c) => c.receipt),
    ...list(s13.approvals.valid),
    ...list(s13.approvals.invalid).flatMap((x) => [x, x?.approval]),
    ...list(s13.stops?.valid),
    ...list(s13.stops?.invalid).flatMap((x) => [x, x?.stop]),
    ...list(s13.identities.valid),
    ...list(s13.identities.invalid).flatMap((x) => [x, x?.identity]),
    ...v.receipts,
  ],
  tool_definition: [
    ...cases.tools.map((t) => t.tool ?? t),
    ...cases.corpus.map((d) => ({
      name: "lookup",
      description: typeof d === "string" ? d : d.description,
      inputSchema: { type: "object" },
    })),
    ...cases.rules
      .flatMap((r) => [...list(r.flag), ...list(r.pass)])
      .map((d) => ({ name: "lookup", description: typeof d === "string" ? d : JSON.stringify(d) })),
    ...values(s13.rule_sets).flatMap(list),
    s13.reviewed.rule_set,
    ...values(s13.envelopes).flatMap(list),
    ...v.invalid_envelopes.map((x) => x.envelope),
  ],
};
// tsa: raw DER, the tokens and the certificates of spec/tsa.
const tsaDir = path.join(root, "spec/tsa");
const der = (pem) =>
  [...pem.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)].map((m) =>
    Buffer.from(m[1].replace(/\s+/g, ""), "base64"),
  );
seeds.tsa = fs
  .readdirSync(tsaDir)
  .sort()
  .flatMap((f) =>
    f.endsWith(".tsr")
      ? // As a token, and after an 8-byte nonce (the target reads the witness's nonce from there).
        [fs.readFileSync(path.join(tsaDir, f)), Buffer.concat([Buffer.alloc(8), fs.readFileSync(path.join(tsaDir, f))])]
      : f.endsWith(".pem")
        ? der(fs.readFileSync(path.join(tsaDir, f), "utf8"))
        : [],
  );
let total = 0;
for (const [target, items] of Object.entries(seeds)) {
  const dir = path.join(out, target);
  fs.mkdirSync(dir, { recursive: true });
  let n = 0;
  for (const item of items) {
    if (item === undefined || item === null) continue;
    const name = `seed-${String(n++).padStart(3, "0")}`;
    if (Buffer.isBuffer(item)) fs.writeFileSync(path.join(dir, `${name}.der`), item);
    else fs.writeFileSync(path.join(dir, `${name}.json`), JSON.stringify(item));
  }
  total += n;
  console.log(`${target}: ${n} seeds`);
}
console.log(`${total} seeds in ${out}`);
