/**
 * Property-based fuzzing (fast-check) of the TypeScript verifier's parsing and the tool rules:
 * hostile evidence packs, keys documents, receipts and tool definitions. Each property starts from
 * the spec's own test data and mutates it, or generates arbitrary input; whatever the input, the
 * code must answer (a report, a refusal reason, findings) or throw a deliberate error, never crash
 * on a property of `undefined`, and never take long. Bounded so the suite stays fast; the Rust core
 * has the coverage-guided fuzzing (core/fuzz, cargo-fuzz).
 */
import * as fs from "node:fs";
import * as path from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as C from "../src/checks.js";
import { parseJson } from "../src/jcs.js";
import * as R from "../src/receipts.js";
import * as T from "../src/tool-rules.js";
import { crossCheckKeys, parseAgentKeys, parseServiceKeys, serviceKeySet, verifyPack } from "../src/verifier.js";
import { manifestErrors } from "../src/records.js";

const spec = path.resolve(__dirname, "../../spec");
const V = parseJson(fs.readFileSync(path.join(spec, "vectors.json"), "utf8")) as any;
const CASES = parseJson(fs.readFileSync(path.join(spec, "tool-rules-cases.json"), "utf8")) as any;
const RUNS = 150;
/** A single answer that takes longer than this on a few KB of input is a performance bug. */
const SLOW_MS = 2000;

/** A crash, as opposed to a deliberate refusal: a JavaScript engine error. */
function crashed(e: unknown): boolean {
  return e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError;
}

/** Runs `f`, which may throw a deliberate error but must not crash or be slow. */
function survives(f: () => unknown): void {
  const t = performance.now();
  try {
    f();
  } catch (e) {
    if (crashed(e)) throw e;
  }
  expect(performance.now() - t).toBeLessThan(SLOW_MS);
}

/** Every JSON path of `v` (objects and arrays), at most `max`. */
function paths(v: unknown, max = 400): (string | number)[][] {
  const out: (string | number)[][] = [];
  const walk = (x: unknown, p: (string | number)[]) => {
    if (out.length >= max) return;
    out.push(p);
    if (Array.isArray(x)) x.forEach((y, i) => walk(y, [...p, i]));
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x)) walk(y, [...p, k]);
  };
  walk(v, []);
  return out;
}

/** A copy of `v` with the value at `p` replaced (or, when `drop`, removed). */
function mutate(v: unknown, p: (string | number)[], value: unknown, drop: boolean): unknown {
  if (p.length === 0) return value;
  const copy = structuredClone(v) as any;
  let at = copy;
  for (const k of p.slice(0, -1)) at = at[k];
  const last = p[p.length - 1];
  if (drop) {
    if (Array.isArray(at)) at.splice(last as number, 1);
    else delete at[last];
  } else at[last] = value;
  return copy;
}

/** Hostile JSON values: any shape, long and odd strings, big and non-integer numbers. */
const hostile = fc.oneof(
  fc.jsonValue({ maxDepth: 4 }),
  fc.string({ unit: "grapheme", maxLength: 300 }),
  fc.string({ unit: "binary", maxLength: 300 }),
  fc.constantFrom(-1, 0, 2 ** 53, -(2 ** 53), 1e308, 0.5, "", "__proto__", null, [], {}),
);

/** A mutation of one of `seeds`: one value at one path replaced by a hostile one, or removed. */
function mutated(seeds: unknown[]): fc.Arbitrary<unknown> {
  return fc.tuple(fc.nat({ max: seeds.length - 1 }), fc.nat(), hostile, fc.boolean()).map(([s, i, value, drop]) => {
    const seed = seeds[s];
    const ps = paths(seed);
    return mutate(seed, ps[i % ps.length], value, drop);
  });
}

const PACKS = [V.pack.pack, ...V.variants.slice(0, 8).map((x: any) => x.pack)];
const SERVICE_KEYS = parseServiceKeys(V.keys_document);
const AGENT_KEYS = parseAgentKeys(V.agent_keys_document);

describe("fuzz: the verifier's parsing", () => {
  it("a mutated evidence pack gives a report, never a crash", () => {
    fc.assert(
      fc.property(mutated(PACKS), (pack) => {
        survives(() => verifyPack(pack, SERVICE_KEYS, { agentKeys: AGENT_KEYS }));
        survives(() => verifyPack(pack, null, { trustEmbeddedAgentKeys: true }));
      }),
      { numRuns: RUNS },
    );
  });

  it("a format that is not a string is refused, never a crash (found by this fuzz test)", () => {
    const bad = { toString: "" };
    expect(manifestErrors({ format: [bad], keys: [] })[0]).toMatch(/^format is '\[\{"toString":""\}\]', expected/);
    survives(() => parseAgentKeys({ format: [bad], keys: [] }));
  });

  it("a mutated or arbitrary keys document is refused or read, never a crash", () => {
    const docs = [V.keys_document, V.agent_keys_document, V.hybrid.keys_document, V.hybrid.agent_keys_document];
    fc.assert(
      fc.property(fc.oneof(mutated(docs), fc.jsonValue({ maxDepth: 5 })), (doc) => {
        survives(() => parseServiceKeys(doc));
        survives(() => serviceKeySet(doc));
        survives(() => parseAgentKeys(doc));
        survives(() => crossCheckKeys(doc, JSON.stringify(doc)));
        survives(() => crossCheckKeys(V.keys_document, JSON.stringify(doc)));
      }),
      { numRuns: RUNS },
    );
  });

  it("a mutated receipt gets a verdict, never a crash", () => {
    const S = V.spec_1_3.check_receipts;
    const { keys } = serviceKeySet(S.keys);
    const c = S.cases[0];
    const seeds = [S.receipt, ...S.cases.map((x: any) => x.receipt).filter(Boolean)];
    fc.assert(
      fc.property(mutated(seeds), (receipt) => {
        let reason: unknown;
        survives(() => {
          reason = R.verifyReceipt(receipt, {
            project: c.project,
            env: c.env,
            tool: c.tool,
            arguments: c.arguments,
            agents: c.agents,
            nowMs: R.timeMs(c.now),
            keys: keys as any,
            revoked: c.revoked,
            seen: () => false,
          });
        });
        expect(reason === null || typeof reason === "string").toBe(true);
        survives(() => C.approvalErrors(receipt));
        survives(() => C.stopErrors(receipt));
        survives(() => C.identityErrors(receipt));
      }),
      { numRuns: RUNS },
    );
  });
});

describe("fuzz: tool definitions", () => {
  const tools = CASES.tools.map((t: any) => t.tool ?? t);
  const words = CASES.corpus.map((d: any) => (typeof d === "string" ? d : d.description));

  it("a mutated or arbitrary tool definition gets findings, never a crash, and the same ones twice", () => {
    fc.assert(
      fc.property(fc.oneof(mutated(tools), fc.jsonValue({ maxDepth: 6 })), (def) => {
        survives(() => {
          const a = T.toolVerdict(def);
          expect(T.toolVerdict(def)).toEqual(a);
        });
        survives(() => {
          const a = C.definitionFindings(def);
          expect(C.definitionFindings(def)).toEqual(a);
        });
      }),
      { numRuns: RUNS },
    );
  });

  it("long and hostile descriptions are read in time (no catastrophic backtracking)", () => {
    const repeated = fc
      .tuple(fc.string({ unit: "grapheme", minLength: 1, maxLength: 4 }), fc.integer({ min: 200, max: 3000 }))
      .map(([s, n]) => s.repeat(n));
    const spliced = fc
      .tuple(fc.constantFrom(...words), fc.string({ unit: "binary", maxLength: 200 }), fc.nat())
      .map(([w, s, i]) => w.slice(0, i % (w.length + 1)) + s + w.slice(i % (w.length + 1)));
    fc.assert(
      fc.property(fc.oneof(repeated, spliced, fc.string({ unit: "binary", maxLength: 4000 })), (text) => {
        survives(() => T.textRules(text, { description: true }));
        survives(() => T.toolVerdict({ name: "lookup", description: text, inputSchema: { type: "object" } }));
        survives(() => C.definitionFindings({ name: "lookup", description: text }));
      }),
      { numRuns: RUNS },
    );
  });
});
