/** Calls with uncertain outcomes and idempotency keys (spec 1.2 §2.9, §8 `calls/`, issue #92).
 *
 * A tool given `idempotency` records, for each call, the call's idempotency key in its decision
 * (`meta.call`: from a named argument, or generated from the tool and its arguments), and its
 * state in the outcome (`meta.call.state`): `confirmed` when the tool answered (with
 * `provider_ref`, the provider's receipt or transaction id, when the result holds one at the
 * `receipt` pointer), `unknown` when it did not (it threw, timed out, was cancelled, or its server
 * went away), `not_run` when it never ran. A call between the two is `forwarded`. A retry links to
 * the key's earlier call. Reserved notes say this in the envelope, so it shows for hash-only
 * records too: `signafaide.retry/<32 hex of the earlier decision>/<32 hex of this one>`,
 * `signafaide.call_unknown/<record_hash>` and `signafaide.retry_refused/<record_hash of the
 * earlier decision>`. The rule refuses a call that reuses a key whose earlier call is still
 * forwarded or unknown (or also confirmed); like every rule it starts Calibrating (`on: false`). */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { ABSENT, pointerOk, resolve } from "./checks.js";
import { canonicalize } from "./jcs.js";
import { atomicWrite, type State } from "./state.js";

export const STATES = ["forwarded", "confirmed", "unknown", "not_run"] as const;
export type CallState = (typeof STATES)[number];
export const REFUSE = {
  unknown: ["forwarded", "unknown"],
  unknown_or_confirmed: ["forwarded", "unknown", "confirmed"],
} as const;
export const RETRY_PREFIX = "signafaide.retry/";
export const UNKNOWN_PREFIX = "signafaide.call_unknown/";
export const REFUSED_PREFIX = "signafaide.retry_refused/";
/** At most this many keys are kept per agent; the oldest go first. */
const KEEP = 10_000;

/** How a tool's calls get their idempotency key and what the retry rule refuses (§2.9). */
export interface Idempotency {
  /** The JSON Pointer of the argument that holds the key (`/paymentId`); absent: generated. */
  field?: string | null;
  /** The JSON Pointer, in the tool's result, of the provider's receipt or transaction id. */
  receipt?: string | null;
  /** `unknown` (default) or `unknown_or_confirmed`. */
  refuse?: keyof typeof REFUSE;
  /** The rule refuses calls (true) or is Calibrating (false, the default). */
  on?: boolean;
}
export type IdempotencyOption = true | string | Idempotency;
export interface IdempotencyConfig {
  field: string | null;
  receipt: string | null;
  refuse: keyof typeof REFUSE;
  on: boolean;
}

/** The configuration from what a wrapper was given: true (a generated key), a pointer, or an object. */
export function idempotency(v: IdempotencyOption | undefined | null | false): IdempotencyConfig | null {
  if (v === undefined || v === null || v === false) return null;
  const o: Idempotency = v === true ? {} : typeof v === "string" ? { field: v } : v;
  if (typeof o !== "object") throw new TypeError("idempotency must be true, a JSON Pointer string or an object");
  const unknown = Object.keys(o).filter((k) => !["field", "receipt", "refuse", "on"].includes(k));
  if (unknown.length) throw new TypeError(`idempotency has unknown keys: ${unknown.sort().join(", ")}`);
  for (const [name, p] of [
    ["field", o.field],
    ["receipt", o.receipt],
  ] as const)
    if (p !== undefined && p !== null && !pointerOk(p))
      throw new TypeError(`idempotency ${name} must be a JSON Pointer such as /paymentId, not ${JSON.stringify(p)}`);
  const refuse = o.refuse ?? "unknown";
  if (!(refuse in REFUSE))
    throw new TypeError(
      `idempotency refuse must be one of ${Object.keys(REFUSE).join(", ")}, not ${JSON.stringify(refuse)}`,
    );
  if (o.on !== undefined && typeof o.on !== "boolean") throw new TypeError("idempotency on must be true or false");
  return { field: o.field ?? null, receipt: o.receipt ?? null, refuse, on: o.on ?? false };
}

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/** [key, where it came from]: the argument at `field` when it is a non-empty string or an
 * integer, else `g:` and the first 32 hex characters of `sha256(JCS({tool, input}))`
 * (`vectors.json` `calls.generated_keys`). */
export function callKey(tool: string, input: unknown, field: string | null): [string, "argument" | "generated"] {
  if (field !== null && input !== null && typeof input === "object") {
    const v = resolve(input, field);
    if (v !== ABSENT && ((typeof v === "string" && v !== "") || (typeof v === "number" && Number.isInteger(v))))
      return [String(v), "argument"];
  }
  return [`g:${sha256(canonicalize({ tool, input: input ?? null })).slice(0, 32)}`, "generated"];
}

/** The provider's receipt or transaction id at `cfg.receipt` in the result, at most 256 characters. */
export function providerRef(result: unknown, cfg: IdempotencyConfig): string | null {
  if (cfg.receipt === null || result === null || typeof result !== "object") return null;
  const v = resolve(result, cfg.receipt);
  if (typeof v === "string" && v !== "") return v.slice(0, 256);
  if (typeof v === "number" && Number.isInteger(v)) return String(v);
  return null;
}

interface Entry {
  decision: string;
  state: CallState;
  time: string;
  tool: string;
  attempt: number;
}

/** A tracked call between its decision and its outcome. */
export interface Begun {
  cfg: IdempotencyConfig;
  tool: string;
  agent: string;
  key: string;
  keyFrom: "argument" | "generated";
  slot: string;
  earlier: Entry | null;
  wouldRefuse: CallState | null;
  decision?: string;
}

/** `meta.call` of the decision of `b`. */
export function decisionMeta(b: Begun): Record<string, unknown> {
  const m: Record<string, unknown> = { idempotency_key: b.key, key_from: b.keyFrom };
  if (b.keyFrom === "argument") m.field = b.cfg.field;
  if (b.earlier) m.retry_of = b.earlier.decision;
  m.attempt = b.earlier ? (b.earlier.attempt ?? 1) + 1 : 1;
  if (b.wouldRefuse) m.would_refuse = b.wouldRefuse;
  return m;
}

/** The newest call of each (tool, key) of an agent, on disk (§8 `calls/<agent>.json`): hashes of
 * the tool and key, never the key itself. */
export class Calls {
  constructor(private readonly state: State) {}
  private file(agent: string) {
    return path.join(this.state.home, "calls", `${agent}.json`);
  }
  private read(agent: string): Record<string, Entry> {
    try {
      const doc = JSON.parse(fs.readFileSync(this.file(agent), "utf8"));
      return doc && typeof doc === "object" && !Array.isArray(doc) ? doc : {};
    } catch {
      return {};
    }
  }
  private write(agent: string, doc: Record<string, Entry>): void {
    const keys = Object.keys(doc);
    if (keys.length > KEEP)
      for (const k of keys.sort((a, b) => (doc[a].time < doc[b].time ? -1 : 1)).slice(0, keys.length - KEEP))
        delete doc[k];
    fs.mkdirSync(path.dirname(this.file(agent)), { recursive: true });
    atomicWrite(this.file(agent), canonicalize(doc));
  }
  private locked<T>(agent: string, fn: () => T): T {
    return this.state.lockAt(path.join(this.state.home, "calls", `${agent}.lock`), fn);
  }

  begin(tool: string, agent: string, input: unknown, cfg: IdempotencyConfig): Begun {
    const [key, keyFrom] = callKey(tool, input, cfg.field);
    const slot = sha256(canonicalize([tool, key]));
    const earlier = this.locked(agent, () => this.read(agent)[slot] ?? null);
    const wouldRefuse =
      earlier && (REFUSE[cfg.refuse] as readonly string[]).includes(earlier.state) ? earlier.state : null;
    return { cfg, tool, agent, key, keyFrom, slot, earlier, wouldRefuse };
  }

  /** The decision of `b` is written: it is now the key's newest call, `forwarded`. */
  written(b: Begun, decision: string, time: string): void {
    b.decision = decision;
    this.locked(b.agent, () => {
      const doc = this.read(b.agent);
      doc[b.slot] = {
        decision,
        state: "forwarded",
        time,
        tool: b.tool,
        attempt: b.earlier ? (b.earlier.attempt ?? 1) + 1 : 1,
      };
      this.write(b.agent, doc);
    });
  }

  /** The outcome of `b`: its state, or, for a call that never ran, the key's earlier call back. */
  ended(b: Begun, state: CallState): void {
    this.locked(b.agent, () => {
      const doc = this.read(b.agent);
      const cur = doc[b.slot];
      if (!cur || cur.decision !== b.decision) return; // a later call of the key took it over meanwhile
      if (state === "not_run") {
        if (b.earlier) doc[b.slot] = b.earlier;
        else delete doc[b.slot];
      } else cur.state = state;
      this.write(b.agent, doc);
    });
  }

  /** Per tool, how many keys' newest calls are in each state (`status`). */
  summary(agent: string): Record<string, Partial<Record<CallState, number>>> {
    const out: Record<string, Partial<Record<CallState, number>>> = {};
    for (const e of Object.values(this.read(agent))) {
      if (!e || !(STATES as readonly string[]).includes(e.state)) continue;
      const t = (out[String(e.tool)] ??= {});
      t[e.state] = (t[e.state] ?? 0) + 1;
    }
    return out;
  }

  agents(): string[] {
    const d = path.join(this.state.home, "calls");
    try {
      return fs
        .readdirSync(d)
        .filter((f) => f.endsWith(".json"))
        .map((f) => f.slice(0, -5))
        .sort();
    } catch {
      return [];
    }
  }
}

export function refusedMessage(tool: string, b: Begun): string {
  const st = b.earlier?.state ?? "unknown";
  const why = st === "confirmed" ? "it already ran and was confirmed" : "its outcome is not known (it may have run)";
  return `"${tool}" was not run: it reuses the idempotency key of an earlier call (${(b.earlier?.decision ?? "?").slice(0, 12)}), and ${why}, so a retry could repeat the action. Check with the provider what that call did, then call again with a new key; or set the tool's idempotency rule back to Calibrating (on: false).`;
}

/** One stderr line for a call the Calibrating rule would have refused. */
export function tellWouldRefuse(tool: string, b: Begun): void {
  console.error(
    `signafaide: "${tool}" reuses the idempotency key of an earlier call (${(b.earlier?.decision ?? "?").slice(0, 12)}) whose outcome is ${b.wouldRefuse}; the retry rule is Calibrating, so the call runs (on: true would refuse it).`,
  );
}

/** Per agent and tool with idempotency keys: the state of each key's newest call (`status`). */
export function callsLines(calls: Calls): string[] {
  const out: string[] = [];
  for (const agent of calls.agents()) {
    for (const [tool, n] of Object.entries(calls.summary(agent)).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const counts = STATES.filter((s) => n[s])
        .map((s) => `${n[s]} ${s}`)
        .join(", ");
      out.push(`calls: ${agent} ${tool}: ${counts} (the newest call of each idempotency key)`);
      const open = (n.unknown ?? 0) + (n.forwarded ?? 0);
      if (open)
        out.push(
          `note: ${agent} ${tool}: ${open} ${open === 1 ? "call" : "calls"} with no known outcome (unknown, or forwarded and not answered yet): a retry with the same idempotency key could repeat the action, so check with the provider first`,
        );
    }
  }
  return out;
}
