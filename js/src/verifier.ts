/**
 * The §7 verifier, in pure TypeScript (runs in Node, browsers and edge runtimes).
 * Same check ids, statuses, text and JSON as the reference verifier (`signafaide-verify`).
 *
 * The drand BLS12-381 signature (check 9) is verified only when a `drand` verifier is
 * passed; `loadDrandVerifier()` builds one from `@noble/curves` (a dependency).
 * Without it the check is "not checked", never "pass".
 */

import { hexToBytes } from "@noble/hashes/utils";
import {
  HEX64,
  attachPqKeys,
  b64urlDecode,
  checkContent,
  hashJson,
  keyId,
  sha256Hex,
  sigKind,
  verifyInclusion,
  verifySig,
  type SigKind,
} from "./crypto.js";
import { parseJson } from "./jcs.js";
import { base64Decode, blockAttestations, otsStatus } from "./ots.js";
import {
  AGENT_RE,
  CLEAN_RESTART_NOTE,
  INSTANCE_NOTE,
  INSTANCE_START,
  INSTANCE_STOP,
  isStopNote,
  MAX_CLOCK_SKEW_MS,
  draftErrors,
  keyEntryErrors,
  manifestErrors,
  receiptErrors,
  recordErrors,
  shown,
  validProjectId,
  validTime,
  type AgentKeyEntry,
} from "./records.js";
import { plural } from "./plural.js";
import { coverage, coverageLines, telemetry, telemetryLines, type Coverage, type Telemetry } from "./coverage.js";
import { checkHeader, type BlockRoots } from "./timestamps.js";
import { verifyToken } from "./tsa.js";
import {
  acceptRules,
  agentChecks,
  asksForRuling,
  checksLines,
  disclosedErrors,
  localRulesErrors,
  rulingErrors,
  approvalErrors,
  identityErrors,
  stopErrors,
  HOLD_MS,
  type AgentChecks,
} from "./checks.js";
import { ruleSetLines, ruleSetWords, type RuleSetWords } from "./words.js";

export const CHECKS = [
  ["schema", "Envelope schema"],
  ["record_hash", "Record hashes"],
  ["record_sig", "Client signatures"],
  ["chain", "Agent chains"],
  ["merkle", "Merkle proofs"],
  ["batch_sig", "Batch hashes and signatures"],
  ["batch_chain", "Batch chain"],
  ["head_sig", "Signed heads"],
  ["drand", "drand rounds"],
  ["anchor", "Anchors"],
  ["ots", "OpenTimestamps"],
  ["content", "Content hashes"],
] as const;
/** Why a pack without records fails (§7): an empty pack proves nothing. */
export const NO_RECORDS = "no records: an empty pack proves nothing";
/** Shown when drand rounds are present but no BLS library could be loaded. */
export const DRAND_NOT_CHECKED = "drand: not checked (BLS library not installed; npm install @noble/curves)";
const NO_LOCAL_RECORDS = "no records: nothing has been recorded here yet";
/** Check 3 without independent agent keys (§7). */
export const NOT_INDEPENDENT =
  "NOT INDEPENDENT: agent keys came from the pack; pass --agent-keys <file|url> (the customer's `signafaide keys export`), or --trust-embedded-agent-keys";
const QUICKNET_GENESIS = 1692803367;
const MAX_ROUND_AGE_MS = 120_000;
/** The highest drand round whose publication time is a protocol time (year 9999 at most). */
export const MAX_ROUND = Math.floor((253_402_300_799 - QUICKNET_GENESIS) / 3) + 1;
/** A batch is anchored within this time of its server_time (§4); an older batch no anchor covers is "not timestamped". */
export const ANCHOR_WINDOW_MS = 7_200_000;
/** Where keys came from, when not from an independent source (§7 result line). */
export type KeySource = "independent" | "taken from the pack" | "fetched over plain http";
export interface PackFilter {
  agents: string[] | null;
  from: string | null;
  to: string | null;
}
const UNITS: [string, string?][] = [
  ["record"],
  ["record"],
  ["record"],
  ["record"],
  ["record"],
  ["batch", "batches"],
  ["batch", "batches"],
  ["head"],
  ["round"],
  ["anchor"],
  ["proof"],
  ["record"],
];
export const QUICKNET_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
export const QUICKNET_PUBLIC_KEY =
  "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";

export type CheckId = (typeof CHECKS)[number][0];
/** `pending`: ran, found nothing wrong, and waits for an anchor or public timestamp not confirmed yet (§7); never counted as passed. */
export type Status = "pass" | "fail" | "not_checked" | "pending";
export interface Failure {
  item: string;
  message: string;
}
export interface Check {
  n: number;
  id: CheckId;
  title: string;
  status: Status;
  checked: number;
  detail: string;
  value?: string;
  failures: Failure[];
}
export interface KeyDoc {
  key_id: string;
  public_key: string;
  valid_from?: string | null;
  valid_to?: string | null;
  agent?: string;
  /** The ML-DSA-65 half of a hybrid key (spec 1.2): an agent key's own field; a service key's from
   * its keys document's `pq_keys` (a pack's `service_pq_keys`). */
  pq_public_key?: string;
}

/** Spec 1.2: the kinds of a pack's verified signatures. */
export interface Signatures {
  records_hybrid: number;
  records_classical_only: number;
  export: SigKind | null;
}

/** `records: 2 hybrid (Ed25519 + ML-DSA-65), 1 classical only (Ed25519); export statement: hybrid` (1.2). */
export function signaturesLine(s: Signatures): string {
  const exp = s.export === "hybrid" ? "hybrid" : s.export === "classical_only" ? "classical only" : "not verified";
  return `records: ${s.records_hybrid} hybrid (Ed25519 + ML-DSA-65), ${s.records_classical_only} classical only (Ed25519); export statement: ${exp}`;
}

export const PACK_FORMAT = "signafaide-pack/1";
/** The pack format when any key in it is hybrid (spec 1.2); a reader of 1.2 takes both. */
export const PACK_FORMAT_2 = "signafaide-pack/2";

const SHARED = [
  ["batches", "batch", "batch_sig", "batch_hash"],
  ["receipt_heads", "head", "head_sig", "head_hash"],
] as const;

/** 1.2: a `signafaide-pack/2`'s shared `batches` and `receipt_heads` by the hash of their batch and
 * head, and why they are malformed (§7): each entry is exactly `{batch, batch_sig}` or
 * `{head, head_sig}` and held once. An entry no receipt names is not used. */
export function sharedEntries(pack: any): { why: string | null; batches: Map<string, any>; heads: Map<string, any> } {
  const out: Map<string, any>[] = [];
  for (const [name, item, sig] of SHARED) {
    const entries = name in pack ? pack[name] : [];
    if (!Array.isArray(entries)) return { why: `\`${name}\` must be a list`, batches: new Map(), heads: new Map() };
    const idx = new Map<string, any>();
    for (const e of entries) {
      if (!exactKeys(e, [item, sig]) || typeof e[sig] !== "string")
        return { why: `a ${name} entry is {${item}, ${sig}}`, batches: new Map(), heads: new Map() };
      let h: string;
      try {
        h = hashJson(e[item]);
      } catch (err) {
        return {
          why: `a ${name} entry cannot be read: ${(err as Error).message}`,
          batches: new Map(),
          heads: new Map(),
        };
      }
      if (idx.has(h)) return { why: `${name} holds the same ${item} twice`, batches: new Map(), heads: new Map() };
      idx.set(h, e);
    }
    out.push(idx);
  }
  return { why: null, batches: out[0], heads: out[1] };
}

/** The pack's records with full receipts (§3.4), and why a record has none (check 1): a /1 pack's
 * as they are; in a /2 pack each receipt's `batch_hash` and `head_hash` replaced by the shared
 * entries they name (§7). */
export function fullRecords(pack: any): { records: any[]; errors: Map<number, string> } {
  const errors = new Map<number, string>();
  if (pack.format !== PACK_FORMAT_2) return { records: pack.records, errors };
  const { batches, heads } = sharedEntries(pack);
  const records = pack.records.map((r: any, i: number) => {
    const rc = r && typeof r === "object" ? r.receipt : undefined;
    if (!rc || typeof rc !== "object" || Array.isArray(rc)) return r;
    const held = ["batch", "batch_sig", "head", "head_sig"].find((k) => k in rc);
    const bh = rc.batch_hash;
    const hh = rc.head_hash;
    if (held) errors.set(i, `a ${PACK_FORMAT_2} receipt names its batch and head by hash and holds no ${held}`);
    else if (typeof bh !== "string" || !batches.has(bh))
      errors.set(i, `receipt.batch_hash '${typeof bh === "string" ? bh : ""}' names no entry of batches`);
    else if (typeof hh !== "string") errors.set(i, "receipt.head_hash is missing");
    else if (!heads.has(hh)) errors.set(i, `receipt.head_hash '${hh}' names no entry of receipt_heads`);
    if (errors.has(i)) return r;
    const { head_hash: _, ...rest } = rc;
    return { ...r, receipt: { ...rest, ...batches.get(bh), ...heads.get(hh) } };
  });
  return { records, errors };
}

/** 1.2 (§7): a `signafaide-pack/2` with its receipts in their shared form (each batch and receipt
 * head once, in order of the first record that names it); a /1 pack as it is. */
export function compactPack(pack: any): any {
  if (pack.format !== PACK_FORMAT_2) return pack;
  const lists: Record<string, any[]> = { batches: [], receipt_heads: [] };
  const seen = new Map<string, string>();
  const records = pack.records.map((r: any) => {
    const rc = { ...r.receipt };
    for (const [name, item, sig, ref] of SHARED) {
      const v = rc[item];
      const s = rc[sig];
      delete rc[item];
      delete rc[sig];
      const h = hashJson(v);
      const key = `${item}:${h}`;
      if (seen.has(key) && seen.get(key) !== s)
        throw new Error(`two receipts give the ${item} ${h} different signatures`);
      if (!seen.has(key)) {
        seen.set(key, s);
        lists[name].push({ [item]: v, [sig]: s });
      }
      if (ref === "head_hash") rc[ref] = h;
    }
    return { ...r, receipt: rc };
  });
  return { ...pack, ...lists, records };
}
export interface DrandBeacon {
  chain: string;
  round: number;
  randomness: string;
  signature: string;
}
/** Verifies a quicknet beacon's BLS signature over its round. */
export type DrandVerifier = (beacon: DrandBeacon) => boolean;

/** No independent service keys and `trustEmbeddedKeys` not set: an input error (exit 2). */
export class KeysRequired extends Error {
  override name = "KeysRequired";
}

function keyReasons(service: KeySource, agent: KeySource): string | null {
  const a = service === "independent" ? null : service;
  const b = agent === "independent" ? null : agent;
  if (a && b) return a === b ? `service keys and agent keys ${a}` : `service keys ${a} and agent keys ${b}`;
  if (a) return `service keys ${a}`;
  if (b) return `agent keys ${b}`;
  return null;
}

/** What a pack covers (§7 result line): `export of every agent, all records, generated <t>`. */
export function scopeText(filter: PackFilter, generated: string): string {
  const a = filter.agents;
  const who = a === null ? "every agent" : a.length === 1 ? `agent ${a[0]}` : `agents ${a.join(", ")}`;
  const { from: f, to: t } = filter;
  const window =
    f === null && t === null
      ? "all records"
      : t === null
        ? `records from ${f}`
        : f === null
          ? `records before ${t}`
          : `records from ${f} before ${t}`;
  return `export of ${who}, ${window}, generated ${generated}`;
}

/** The short name of each check in the result line (§7). */
export const SHORT_NAMES: Record<string, string> = {
  schema: "envelope schema",
  record_hash: "record hashes",
  record_sig: "client signatures",
  chain: "agent chains",
  merkle: "Merkle proofs",
  batch_sig: "batch signatures",
  batch_chain: "batch chain",
  head_sig: "signed heads",
  drand: "drand rounds",
  anchor: "anchors",
  ots: "public timestamp",
  content: "content hashes",
};
/** The checks of the witness's part: locally, while nothing is co-signed, they are named together (§7). */
const WITNESS_CHECKS = ["record_hash", "merkle", "batch_sig", "batch_chain", "head_sig", "drand", "anchor", "ots"];
export const NOTHING_COSIGNED = "nothing co-signed yet";
/** The scope a local PASS leads with while nothing is co-signed (§7). */
export const LOCAL_ONLY = "local checks only";

/** How many checks passed, failed, are pending and were not checked (§7 result line). */
export function countsText(checks: { id: string; status: Status }[], nothingCosigned = false): string {
  const total = checks.length;
  const failed = checks.filter((c) => c.status === "fail").map((c) => SHORT_NAMES[c.id]);
  const pending = checks.filter((c) => c.status === "pending").map((c) => SHORT_NAMES[c.id]);
  const unchecked = checks.filter((c) => c.status === "not_checked").map((c) => c.id);
  const passed = total - failed.length - pending.length - unchecked.length;
  if (failed.length) {
    let out = `${failed.length} of ${total} checks failed (${failed.join(", ")})`;
    if (passed) out += `, ${passed} passed`;
    if (pending.length) out += `, ${pending.length} pending`;
    if (unchecked.length) out += `, ${unchecked.length} not checked`;
    return out;
  }
  let out = `${passed} of ${total} checks passed`;
  if (pending.length) out += `, ${pending.length} pending (${pending.join(", ")})`;
  if (unchecked.length) {
    let names = unchecked.map((i) => SHORT_NAMES[i]);
    if (nothingCosigned && unchecked.some((i) => WITNESS_CHECKS.includes(i))) {
      names = [NOTHING_COSIGNED, ...unchecked.filter((i) => !WITNESS_CHECKS.includes(i)).map((i) => SHORT_NAMES[i])];
    }
    out += `, ${unchecked.length} not checked (${names.join(", ")})`;
  }
  return out;
}

/** `PASS` or `FAIL`; on PASS, why keys were not independent; then how many checks ran and what
 * the pack covers (§7). */
export function resultLine(
  result: string,
  service: KeySource = "independent",
  agent: KeySource = "independent",
  byService = false,
  scope: string | null = null,
  counts = "",
): string {
  let out = result;
  if (result === "PASS") {
    if (byService) out += " (checked by the service with its own key registry; not independent)";
    else {
      const r = keyReasons(service, agent);
      if (r) out += ` (${r}, not independent)`;
    }
  }
  if (counts) out += `: ${counts}`;
  if (scope) out += counts ? `; ${scope}` : `: ${scope}`;
  return out;
}

/** A record's content held locally (`--content`), with its salt when the file has one. */
export interface LocalContent {
  content: Record<string, unknown>;
  salt: string | undefined;
}

export interface ReportScope {
  generated: string;
  filter: PackFilter;
  sources: [KeySource, KeySource];
  byService: boolean;
}

/** The one definition of "pending" (§7), printed under the checks whenever one is pending. */
export const PENDING_MEANS =
  "pending: co-signed, waiting for the public timestamp (an anchor is made every hour and usually confirms within a few hours); never counted as passed";

/** One line of text output with every control character (and the Unicode line and paragraph
 * separators) written as `\uXXXX`, so a value from the pack can never break a line (§7). The
 * Rust core's `clean_line` writes the same. */
export function cleanLine(line: string): string {
  return line.replace(
    /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export class Report {
  /** Lines shown after the checks, before the result line: for local state, what still needs
   * the witness (co-signature, public timestamp). */
  readonly after: string[] = [];
  /** Local state with no record co-signed yet: the result line says so (§7). */
  nothingCosigned = false;
  /** Local state: chains that cannot ship (refused by the witness, or wedged here), as
   * `<chain>: <reason>`. Any makes the result BLOCKED, which always fails (§7). */
  readonly blocked: string[] = [];
  /** Local state with --fail-on-pending-send: records not co-signed yet, which then fail. */
  notSent = 0;
  /** The project's name from the signed export statement, when the pack has one. */
  projectName: string | null = null;
  /** Tool coverage per agent (§7; per chain for local state): the agent's current tool
   * declaration and the recorded tools it does not list. A note, never a failure. */
  coverage: Record<string, Coverage> = {};
  /** Telemetry notes per agent (§7; per chain for local state), for agents that have any: the
   * tools recorded from telemetry spans, when their decisions were written, and whether the
   * telemetry is sampled. A note, never a failure. */
  telemetry: Record<string, Telemetry> = {};
  /** Tool-call checks per agent (§7; per chain for local state), for agents with a line: what
   * the checks of the agent's records found and the rulings on their receipts. A report, never a failure. */
  toolChecks: Record<string, AgentChecks> = {};
  /** Rules in words (§7, §10.5, spec 1.1): each valid `rule_sets` entry, then each valid
   * `local_rules` entry, in pack order. A report, never a failure. */
  rules: RuleSetWords[] = [];
  /** Spec 1.2: the kinds of the pack's verified signatures; null for local state and an unreadable pack. */
  signatures: Signatures | null = null;
  /** Spec 1.3: what people decided, from the pack's signed approvals and stop records (§12.2,
   * §12.3), in pack order. A report, never a failure. */
  people: string[] = [];

  constructor(
    readonly checks: Check[],
    readonly project: string | null = null,
    readonly env: string | null = null,
    readonly records = 0,
    readonly warnings: string[] = [],
    readonly notes: string[] = [],
    readonly independent: { service_keys: boolean; agent_keys: boolean } = { service_keys: true, agent_keys: true },
    readonly scope: ReportScope | null = null,
  ) {}

  /** e.g. `PASS: export of every agent, all records, generated <t>`, or
   * `PASS (agent keys taken from the pack, not independent): export of ...` (§7). */
  get resultLine(): string {
    let line = this.unqualifiedResultLine();
    for (const note of this.qualifiers) {
      const i = line.indexOf(": ");
      const head = line.slice(0, i);
      line = head.endsWith(")")
        ? `${head.slice(0, -1)}; ${note})${line.slice(i)}`
        : `${head} (${note})${line.slice(i)}`;
    }
    return line;
  }

  private unqualifiedResultLine(): string {
    const s = this.scope;
    let counts = countsText(this.checks, this.nothingCosigned);
    if (this.blocked.length)
      counts = `${plural(this.blocked.length, "chain")} cannot ship (${this.blocked.map((b) => b.split(":")[0]).join(", ")}); ${counts}`;
    else if (this.notSent)
      counts = `${plural(this.notSent, "record")} not sent yet (--fail-on-pending-send); ${counts}`;
    // Local state: the only way keys are not independent there is plain http on this machine.
    if (!s) {
      const line = resultLine(
        this.result,
        this.independent.service_keys ? "independent" : "fetched over plain http",
        "independent",
        false,
        null,
        counts,
      );
      // Nothing co-signed yet: the scope leads, so a PASS pasted elsewhere never reads stronger than it is.
      return this.nothingCosigned && this.result === "PASS" ? line.replace(/^PASS/, `PASS (${LOCAL_ONLY})`) : line;
    }
    return resultLine(this.result, s.sources[0], s.sources[1], s.byService, scopeText(s.filter, s.generated), counts);
  }

  get ok(): boolean {
    return !this.blocked.length && !this.notSent && this.checks.every((c) => c.status !== "fail");
  }

  get result(): "PASS" | "FAIL" | "BLOCKED" {
    if (this.checks.some((c) => c.status === "fail") || (this.notSent && !this.blocked.length)) return "FAIL";
    return this.blocked.length ? "BLOCKED" : "PASS";
  }

  check(id: CheckId): Check {
    return this.checks.find((c) => c.id === id)!;
  }

  firstFailed(): CheckId | null {
    return this.checks.find((c) => c.status === "fail")?.id ?? null;
  }

  /** Tool coverage in words (§7), agent by agent: what each agent declared, then the recorded
   * tools its declaration does not list. */
  coverageLines(): string[] {
    return Object.entries(this.coverage).flatMap(([agent, c]) => coverageLines(agent, c));
  }

  /** The telemetry notes in words (§7), agent by agent. */
  telemetryLines(): string[] {
    return Object.entries(this.telemetry).flatMap(([agent, t]) => telemetryLines(agent, t));
  }

  /** The tool-call checks report in words (§7), agent by agent. */
  toolChecksLines(): string[] {
    return Object.entries(this.toolChecks).flatMap(([agent, j]) => checksLines(agent, j));
  }

  /** The rules in words (§7, §10.5), rule set by rule set. */
  rulesLines(): string[] {
    return this.rules.flatMap(ruleSetLines);
  }

  lines(): string[] {
    const out = [...this.notes];
    if (this.project && this.env) {
      out.push(
        this.projectName
          ? `signafAIde pack of project ${this.projectName} (${this.project}, ${this.env}), ${plural(this.records, "record")}`
          : `signafAIde pack ${this.project} (${this.env}), ${plural(this.records, "record")}`,
      );
    }
    out.push(...this.warnings.map((w) => `WARNING: ${w}`));
    for (const c of this.checks) {
      const label =
        c.status === "fail"
          ? "FAIL"
          : c.status === "not_checked"
            ? "NOT CHECKED"
            : c.status === "pending"
              ? "PENDING"
              : c.value?.startsWith("confirmed@")
                ? "CONFIRMED"
                : (c.value ?? "pass").toUpperCase();
      out.push(`${String(c.n).padStart(2)}. ${c.title.padEnd(28)} ${label.padEnd(12)} ${c.detail}`);
      out.push(...c.failures.slice(0, 20).map((f) => `      - ${f.item}: ${f.message}`));
      if (c.failures.length > 20) out.push(`      ... and ${c.failures.length - 20} more`);
    }
    if (this.checks.some((c) => c.status === "pending")) out.push(PENDING_MEANS);
    out.push(...this.coverageLines().map((l) => `coverage: ${l}`));
    out.push(...this.telemetryLines().map((l) => `telemetry: ${l}`));
    out.push(...this.toolChecksLines().map((l) => `tool-call checks: ${l}`));
    out.push(...this.rulesLines().map((l) => `rules: ${l}`));
    out.push(...this.people.map((l) => `people: ${l}`));
    if (this.signatures) out.push(`signatures: ${signaturesLine(this.signatures)}`);
    out.push(...this.after);
    out.push(...this.blocked.map((b) => `BLOCKED ${b}`));
    out.push(this.resultLine);
    return out;
  }

  /** The text output: `lines()`, each through `cleanLine`, so no value from the pack (a project
   * name, a field name in an error) can start a line of its own and pass for a result line (§7). */
  toString(): string {
    return this.lines().map(cleanLine).join("\n");
  }

  /** Notes a caller adds to the result line's bracket (`qualify`). */
  private readonly qualifiers: string[] = [];

  /** Add a note to the result line's bracket: `PASS: ...` becomes `PASS (<note>): ...`, and
   * `PASS (<reason>): ...` becomes `PASS (<reason>; <note>): ...`. For a caller's own fact about
   * its inputs (the standalone verifier: keys given with --keys that differ from its pinned set).
   * The part before the first `: ` is only ever the result and the reasons this verifier writes. */
  qualify(note: string): void {
    this.qualifiers.push(note);
  }

  toJSON(): object {
    return {
      result: this.result,
      result_line: this.resultLine,
      project: this.project,
      ...(this.projectName ? { project_name: this.projectName } : {}),
      env: this.env,
      records: this.records,
      generated: this.scope?.generated ?? null,
      filter: this.scope?.filter ?? null,
      warnings: this.warnings,
      independent: this.independent,
      notes: this.notes,
      checks: this.checks,
      coverage: this.coverage,
      telemetry: this.telemetry,
      tool_call_checks: this.toolChecks,
      rules: this.rules,
      signatures: this.signatures,
      ...(this.people.length ? { people: this.people } : {}),
      ...(this.after.length ? { not_yet: this.after } : {}),
      ...(this.blocked.length ? { blocked: this.blocked } : {}),
    };
  }
}

/** The one service-key loader (§5): the whole key list (every key, revoked ones too, as the
 * anchors' `keys_hash` covers them) and the ids of the revoked keys (no signature by one of them
 * verifies). A revoked entry needs only its `key_id`; other fields are ignored. A `revoked` that is
 * not a list of entries with a string `key_id` is a malformed document. */
export function serviceKeySet(doc: unknown): { keys: KeyDoc[]; revoked: string[] } {
  const keys = parseServiceKeys(doc);
  const r = Array.isArray(doc) ? undefined : (doc as { revoked?: unknown })?.revoked;
  if (r === undefined) return { keys, revoked: [] };
  // As the Rust core reads it: a key_id, and revoked_at and reason absent, null or strings.
  const entry = (x: any) =>
    x &&
    typeof x === "object" &&
    !Array.isArray(x) &&
    typeof x.key_id === "string" &&
    (x.revoked_at == null || typeof x.revoked_at === "string") &&
    (x.reason == null || typeof x.reason === "string");
  if (!Array.isArray(r) || !r.every(entry)) throw new Error("keys: revoked must be a list of entries with a key_id");
  return { keys, revoked: r.map((x: any) => x.key_id) };
}

/** What the cross-check (§7) found: the published list cannot be read (`unreadable`), the pinned
 * keys differ from it (`differ`, the problems: KEYS DIFFER), or it matched: the newer key ids, the
 * retirements applied, the revoked ids named (revoked there, not already in the pinned file), and
 * the keys document to verify with (the pinned keys, retirements applied, `revoked` the union of
 * the pinned and the published ids). The same as the Rust core's `keyset::cross_check`. */
export type CrossCheckResult =
  | { unreadable: string }
  | { differ: string[] }
  | {
      newer: string[];
      retired: [string, string][];
      revoked: string[];
      document: {
        keys: KeyDoc[];
        revoked: { key_id: string }[];
        pq_keys?: { key_id: string; pq_public_key: string }[];
      };
    };

/** A keys document (§5) from a key set as `serviceKeySet` reads it: each key's ML-DSA-65 half (1.2)
 * moved from the entry to `pq_keys`, since a key entry never holds it, and the revoked ids as
 * entries. `serviceKeySet` reads it back to the same keys and ids. */
export function keysDocument(
  keys: KeyDoc[],
  revoked: string[] = [],
): { keys: KeyDoc[]; revoked: { key_id: string }[]; pq_keys?: { key_id: string; pq_public_key: string }[] } {
  const pqKeys = keys
    .filter((k) => typeof k.pq_public_key === "string")
    .map((k) => ({ key_id: k.key_id, pq_public_key: k.pq_public_key as string }));
  return {
    keys: keys.map(({ pq_public_key: _pq, ...k }) => k),
    revoked: revoked.map((key_id) => ({ key_id })),
    ...(pqKeys.length ? { pq_keys: pqKeys } : {}),
  };
}

/** The published keys document (its text) against a release's pinned keys document (§5, §7). */
export function crossCheckKeys(pinnedDoc: unknown, published: string): CrossCheckResult {
  let doc: any;
  try {
    doc = JSON.parse(published);
  } catch (e) {
    return { unreadable: `not JSON: ${(e as Error).message.replace(/\s+/g, " ")}` };
  }
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.keys)) return { unreadable: 'not {"keys": [...]}' };
  const str = (k: any, f: string): string | null => (typeof k?.[f] === "string" ? k[f] : null);
  let revokedThere: string[];
  try {
    revokedThere = serviceKeySet({ keys: [], revoked: doc.revoked }).revoked;
  } catch {
    return { differ: ["its `revoked` is not a list of entries with a key_id"] };
  }
  const pinnedSet = serviceKeySet(pinnedDoc);
  const problems: string[] = [];
  const retired: [string, string][] = [];
  const keys = pinnedSet.keys.map((p) => ({ ...p }));
  for (const p of keys) {
    const k = doc.keys.find((x: any) => str(x, "key_id") === p.key_id);
    // 1.2: a hybrid key's ML-DSA-65 half is listed with it from its first listing and never changes.
    const pqThere = Array.isArray(doc.pq_keys)
      ? (str(
          doc.pq_keys.find((x: any) => str(x, "key_id") === p.key_id),
          "pq_public_key",
        ) ?? undefined)
      : undefined;
    if (!k) problems.push(`${p.key_id} is not in the published list`);
    else if (str(k, "public_key") !== p.public_key) problems.push(`${p.key_id} has another public key there`);
    else if (pqThere !== p.pq_public_key) problems.push(`${p.key_id} has another ML-DSA-65 public key there`);
    else if (str(k, "valid_from") !== p.valid_from) problems.push(`${p.key_id} has another valid_from there`);
    else if (k.valid_to != null) {
      // A valid_to that is not a protocol time string makes the document malformed (§7).
      const to = str(k, "valid_to");
      if (to === null || !validTime(to)) {
        problems.push(`${p.key_id} has an invalid valid_to there`);
        continue;
      }
      // The earlier of the two retirements applies (a later one there never widens the pin).
      if (p.valid_to != null && Date.parse(p.valid_to) <= Date.parse(to)) continue;
      p.valid_to = to;
      retired.push([p.key_id, to]);
    }
  }
  if (problems.length) return { differ: problems };
  const revoked = pinnedSet.keys
    .filter((p) => revokedThere.includes(p.key_id) && !pinnedSet.revoked.includes(p.key_id))
    .map((p) => p.key_id);
  const applied = [...new Set([...pinnedSet.revoked, ...revokedThere])];
  const newer = doc.keys
    .map((x: any) => str(x, "key_id"))
    .filter((id: string | null): id is string => id !== null && !pinnedSet.keys.some((p) => p.key_id === id));
  return { newer, retired, revoked, document: keysDocument(keys, applied) };
}

/** Service keys from `{"keys": [...]}` (the well-known document) or a bare list: the whole list. */
export function parseServiceKeys(doc: unknown): KeyDoc[] {
  const keys = Array.isArray(doc) ? doc : (doc as { keys?: unknown })?.keys;
  if (!Array.isArray(keys))
    throw new Error('service keys must be {"keys": [...]} as served at /.well-known/signafaide-keys.json');
  for (const k of keys) {
    const errs = keyEntryErrors(k, false, Array.isArray(doc));
    if (errs.length) throw new Error("keys: " + errs.join("; "));
  }
  if (Array.isArray(doc)) return keys;
  // Spec 1.2: the ML-DSA-65 halves of hybrid keys, a sibling of `keys` (§5).
  try {
    return attachPqKeys(doc as { keys: KeyDoc[]; pq_keys?: unknown });
  } catch (e) {
    throw new Error(`keys: ${(e as Error).message}`);
  }
}

/** The customer's agent-key manifest (§2.5); every entry's self-signature is checked. */
export function parseAgentKeys(doc: unknown): AgentKeyEntry[] {
  const errs = manifestErrors(doc);
  if (errs.length) throw new Error("agent keys: " + errs.join("; "));
  return (doc as { keys: AgentKeyEntry[] }).keys;
}

export interface SignedHeadDoc {
  head: { project: string; env: string; agent: string; seq: number; record_hash: string; server_time: string };
  head_sig: string;
}

/** The client's head file (§8 `head.json`) as a list of signed heads. */
export function parseHeadFile(doc: unknown): SignedHeadDoc[] {
  const obj = (v: unknown, what: string): Record<string, unknown> => {
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`head file: ${what} must be an object`);
    return v as Record<string, unknown>;
  };
  const out: SignedHeadDoc[] = [];
  for (const envs of Object.values(obj(doc, "the file")))
    for (const agents of Object.values(obj(envs, "each project")))
      for (const sh of Object.values(obj(agents, "each env"))) {
        const why = signedHeadError(sh);
        if (why) throw new Error(`head file: ${why}`);
        out.push(sh as SignedHeadDoc);
      }
  return out;
}

/** record_hash -> content from JSON lines, or a JSON array, of `{envelope, content}` (§7). */
export function contentFromText(text: string, into = new Map<string, LocalContent>()): Map<string, LocalContent> {
  let items: any[];
  try {
    const doc = parseJson(text);
    items = Array.isArray(doc) ? doc : [doc];
  } catch {
    items = text
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => parseJson(l));
  }
  for (const it of items) {
    if (
      it?.envelope &&
      typeof it.envelope === "object" &&
      it.content &&
      typeof it.content === "object" &&
      !Array.isArray(it.content) &&
      !it.draft
    ) {
      into.set(hashJson(it.envelope), { content: it.content, salt: typeof it.salt === "string" ? it.salt : undefined });
    }
  }
  return into;
}

/** The block heights the pack's public timestamps claim, to look up before verifying. */
export function timestampHeights(pack: any): number[] {
  const out = new Set<number>();
  for (const a of Array.isArray(pack?.anchors) ? pack.anchors : []) {
    try {
      for (const [h] of blockAttestations(base64Decode(a.anchor.ots))) out.add(h);
    } catch {
      /* reported by check 11 */
    }
  }
  return [...out].sort((x, y) => x - y);
}

export interface PackOptions {
  trustEmbeddedKeys?: boolean;
  /** The customer's agent-key manifest entries (`--agent-keys`, §2.5). */
  agentKeys?:
    | AgentKeyEntry[]
    | { agent: string; key_id: string; public_key: string; valid_from: string; pq_public_key?: string }[]
    | null;
  trustEmbeddedAgentKeys?: boolean;
  /** The client's head file (`--head`). */
  heads?: SignedHeadDoc[] | null;
  /** Block headers looked up for the public timestamps; null/undefined: offline. */
  timestamps?: BlockRoots | null;
  /** Spec 1.4: the RFC 3161 trust anchors (`--tsa-roots`), DER certificates; null/undefined: none
   * given (a token is then never verified). */
  tsaRoots?: Uint8Array[] | null;
  /** record_hash -> content, e.g. from the local chain. */
  contents?: Map<string, LocalContent>;
  drand?: DrandVerifier | null;
  /** The service keys came over plain http from this machine (warned; not independent). */
  serviceKeysPlainHttp?: boolean;
  /** The agent keys came over plain http from this machine (warned; not independent). */
  agentKeysPlainHttp?: boolean;
  /** The service checks its own pack with its own key registry (never independent). */
  byService?: boolean;
  /** Ids of revoked service keys (§5 `revoked`, from `serviceKeySet`): they stay in the key list
   * and in `keys_hash`, but no signature by one of them verifies. */
  revokedServiceKeys?: string[];
}

/** `records_hash` (§7): sha256(JCS(list)) of every record's `receipt.record_hash`, in pack order. */
export function recordsHash(records: any[]): string {
  return hashJson(
    records.map((r) => {
      const h = r?.receipt?.record_hash;
      if (typeof h !== "string") throw new Error("a record has no receipt.record_hash");
      return h;
    }),
  );
}

/** The export statement the service signs (§7, domain `export`). */
export function exportStatement(pack: any): object {
  const out: Record<string, unknown> = {
    project: pack.project,
    ...(pack.project_name !== undefined ? { project_name: pack.project_name } : {}),
    env: pack.env,
    generated: pack.generated,
    filter: pack.filter,
    heads: pack.heads.map((sh: any) => sh.head),
    records_hash: recordsHash(pack.records),
  };
  // The rules_hash of each rule set version the pack holds, in pack order (§7).
  if (pack.rule_sets !== undefined && pack.rule_sets !== null) {
    out.rule_sets = pack.rule_sets.map((e: any) => {
      if (!e || typeof e !== "object" || e.rules === undefined) throw new Error("a rule_sets entry has no rules");
      return hashJson(e.rules);
    });
  }
  // Spec 1.3 (§12.3): the stop records, so none can be dropped.
  if (pack.stops !== undefined && pack.stops !== null) {
    out.stops = pack.stops.map((e: any) => {
      if (!e || typeof e !== "object" || e.stop === undefined) throw new Error("a stops entry has no stop");
      return hashJson(e.stop);
    });
  }
  // Spec 1.3 (§12.2): every approval a record carries, so none can be taken out.
  const approvals = (Array.isArray(pack.records) ? pack.records : [])
    .filter(
      (r: any) => r && typeof r === "object" && r.receipt && typeof r.receipt === "object" && "approval" in r.receipt,
    )
    .map((r: any) => hashJson(r.receipt.approval));
  if (approvals.length) out.approvals = approvals;
  return out;
}

/** True for `http://localhost` and loopback addresses: the only hosts plain http is accepted from. */
export function isLoopbackUrl(url: string): boolean {
  if (!url.startsWith("http://")) return false;
  const authority = url.slice(7).split(/[/?#]/)[0];
  if (authority.includes("@")) return false;
  let host = authority.startsWith("[")
    ? authority.slice(1).split("]")[0]
    : authority.includes(":")
      ? authority.slice(0, authority.lastIndexOf(":"))
      : authority;
  host = host.toLowerCase();
  if (host === "localhost" || host === "::1" || /^0*:(0*:){0,6}0*1$/.test(host) || host === "0:0:0:0:0:0:0:1")
    return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return !!v4 && Number(v4[1]) === 127 && v4.slice(1).every((o) => Number(o) <= 255 && String(Number(o)) === o);
}

/** Verify a pack. Throws `KeysRequired` when `serviceKeys` is null and embedded keys are not
 * trusted. Parse pack text with `parseJson` (not JSON.parse) so number literals are judged as written. */
export function verifyPack(pack: any, serviceKeys: KeyDoc[] | null, opts: PackOptions = {}): Report {
  const byService = !!opts.byService;
  let serviceSrc: KeySource = !serviceKeys
    ? "taken from the pack"
    : opts.serviceKeysPlainHttp
      ? "fetched over plain http"
      : "independent";
  let agentSrc: KeySource = !opts.agentKeys
    ? "taken from the pack"
    : opts.agentKeysPlainHttp
      ? "fetched over plain http"
      : "independent";
  if (byService) serviceSrc = agentSrc = "taken from the pack";
  const independent = { service_keys: serviceSrc === "independent", agent_keys: agentSrc === "independent" };
  const why = packError(pack);
  if (why) return malformed(why, independent);
  const warnings: string[] = [];
  if (!serviceKeys) {
    if (!opts.trustEmbeddedKeys || byService)
      throw new KeysRequired(
        "service keys are required: pass --keys <file|url>, or --trust-embedded-keys to use the keys inside the pack",
      );
    warnings.push(
      "service keys were taken from the pack itself (--trust-embedded-keys); this does not prove the service signed it",
    );
    serviceKeys = attachPqKeys({ keys: pack.service_keys as KeyDoc[], pq_keys: pack.service_pq_keys ?? [] });
  }
  for (const [src, what] of [
    [serviceSrc, "service"],
    [agentSrc, "agent"],
  ] as const) {
    if (src === "fetched over plain http")
      warnings.push(
        `${what} keys were fetched over plain http, which anyone on the network path can alter: not independent`,
      );
  }
  let agentKeys: KeyDoc[];
  let notIndependent = false;
  const pqConflicts: string[] = [];
  if (opts.agentKeys && !byService) {
    // A retirement or revocation can only narrow the window: the earlier of the customer's signed
    // retirement (§2.5) and the service's record (§7) wins.
    agentKeys = [];
    for (const e of opts.agentKeys) {
      const held = (pack.agent_keys as KeyDoc[]).find(
        (k) => k.agent === e.agent && k.key_id === e.key_id && k.public_key === e.public_key,
      );
      // 1.2: a key is hybrid when either source gives its ML-DSA-65 half (a source can only make the
      // rule stricter); two different halves for one key fail its records (check 3).
      const mine = e.pq_public_key;
      const theirs = held?.pq_public_key;
      if (mine !== undefined && theirs !== undefined && mine !== theirs) {
        pqConflicts.push(e.key_id);
        continue;
      }
      const pq = mine ?? theirs;
      agentKeys.push({
        agent: e.agent,
        key_id: e.key_id,
        public_key: e.public_key,
        valid_from: e.valid_from,
        valid_to: earliest((e as AgentKeyEntry).valid_to ?? null, held?.valid_to ?? null),
        ...(pq !== undefined ? { pq_public_key: pq } : {}),
      });
    }
  } else {
    if (byService) {
      /* the service's own registry: said in the result line */
    } else if (opts.trustEmbeddedAgentKeys)
      warnings.push(
        "agent keys were taken from the pack itself (--trust-embedded-agent-keys); this does not prove the customer's agents signed it",
      );
    else notIndependent = true;
    agentKeys = pack.agent_keys;
  }
  const v = new Verifier(
    serviceKeys,
    agentKeys,
    opts.contents ?? new Map(),
    pack.project,
    pack.env,
    false,
    {},
    opts.drand ?? null,
    {
      filter: pack.filter,
      exportHeads: pack.heads,
      clientHeads: opts.heads ?? null,
      timestamps: opts.timestamps ?? null,
      tsaRoots: opts.tsaRoots ?? null,
      notIndependent,
      generated: pack.generated,
      exportSig: pack.export_sig,
      pack,
    },
  );
  v.revoked = opts.revokedServiceKeys ?? [];
  v.pqConflicts = pqConflicts;
  // 1.2: a /2 pack's receipts name their shared batch and head (§7); each record is checked with
  // its full receipt.
  const full = fullRecords(pack);
  v.unresolved = full.errors;
  const report = new Report(
    v.run(full.records, pack.anchors),
    pack.project,
    pack.env,
    pack.records.length,
    warnings,
    [],
    independent,
    {
      generated: pack.generated,
      filter: pack.filter,
      sources: [serviceSrc, agentSrc],
      byService,
    },
  );
  report.projectName = typeof pack.project_name === "string" ? pack.project_name : null;
  report.coverage = v.coverage;
  report.telemetry = v.telemetry;
  report.toolChecks = v.toolChecks;
  report.rules = v.rules;
  report.signatures = v.signatures();
  report.people = v.people;
  return report;
}

function earliest(a: string | null, b: string | null): string | null {
  if (a === null || b === null) return a ?? b;
  return (ms(b) as number) < (ms(a) as number) ? b : a;
}

export interface LocalInput {
  records: any[];
  /** The chain id (`<project>/<env>/<agent>`) of each record. */
  chainIds: string[];
  agentKeys: KeyDoc[];
  /** Newest signed head per chain id. */
  heads: Record<string, { head: any; head_sig: string }>;
  /** Drafts waiting for the project (§8): not a reason for "no records". */
  drafts?: number;
  /** Per chain id, the witness's signed head the chain continues after (§8: a chain this
   * machine started on an empty disk). */
  bases?: Record<string, { head: any; head_sig: string; stop?: any }>;
}

/** Verify local state chain by chain. Unshipped records are fine; a chain must be
 * complete from seq 1 and reach the newest signed head. */
export function verifyLocalState(
  local: LocalInput,
  serviceKeys: KeyDoc[],
  drand: DrandVerifier | null = null,
  serviceKeysPlainHttp = false,
  revokedServiceKeys: string[] = [],
): Report {
  const v = new Verifier(serviceKeys, local.agentKeys, new Map(), null, null, true, local.heads, drand);
  v.revoked = revokedServiceKeys;
  v.drafts = local.drafts ?? 0;
  v.localBases = local.bases ?? {};
  const checks = v.run(local.records, [], local.chainIds);
  const report = new Report(checks, null, null, local.records.length, [], [], {
    service_keys: !serviceKeysPlainHttp,
    agent_keys: true,
  });
  report.nothingCosigned = v.nothingCosigned;
  report.coverage = v.coverage;
  report.telemetry = v.telemetry;
  report.toolChecks = v.toolChecks;
  return report;
}

const isU64 = (x: unknown): boolean => typeof x === "number" && Number.isInteger(x) && x >= 0;
const isHex = (x: unknown): boolean => typeof x === "string" && HEX64.test(x);

function signedHeadError(sh: any): string {
  if (!exactKeys(sh, ["head", "head_sig"]) || typeof sh.head_sig !== "string")
    return "a signed head is {head, head_sig}";
  const h = sh.head;
  if (!exactKeys(h, ["project", "env", "agent", "seq", "record_hash", "server_time"]))
    return "head fields are agent, env, project, record_hash, seq, server_time";
  if (
    !(
      typeof h.project === "string" &&
      (h.env === "test" || h.env === "live") &&
      typeof h.agent === "string" &&
      AGENT_RE.test(h.agent) &&
      isU64(h.seq) &&
      isHex(h.record_hash) &&
      validTime(h.server_time)
    )
  ) {
    return "a head has an invalid value";
  }
  return "";
}

function packError(pack: any): string | null {
  if (!pack || typeof pack !== "object" || Array.isArray(pack)) return "the pack is not a JSON object";
  if (pack.format !== PACK_FORMAT && pack.format !== PACK_FORMAT_2)
    return `format is '${shown(pack.format)}', expected '${PACK_FORMAT}' or '${PACK_FORMAT_2}'`;
  const fields = [
    "format",
    "generated",
    "project",
    "env",
    "service_keys",
    "agent_keys",
    "filter",
    "heads",
    "records",
    "anchors",
    "export_sig",
  ];
  for (const k of fields) if (!(k in pack)) return `missing field \`${k}\``;
  const extra = Object.keys(pack)
    .filter(
      (k) =>
        !fields.includes(k) &&
        k !== "project_name" &&
        k !== "rule_sets" &&
        k !== "local_rules" &&
        k !== "service_pq_keys" &&
        k !== "batches" &&
        k !== "receipt_heads" &&
        k !== "stops" &&
        k !== "identities",
    )
    .sort();
  if (extra.length) return `unknown field \`${extra[0]}\``;
  for (const k of ["service_keys", "agent_keys", "heads", "records", "anchors"])
    if (!Array.isArray(pack[k])) return `\`${k}\` must be a list`;
  if (typeof pack.export_sig !== "string") return "`export_sig` must be a string";
  if ("rule_sets" in pack && !Array.isArray(pack.rule_sets)) return "`rule_sets` must be a list";
  if ("local_rules" in pack && !Array.isArray(pack.local_rules)) return "`local_rules` must be a list";
  if ("stops" in pack && !Array.isArray(pack.stops)) return "`stops` must be a list";
  if ("identities" in pack && !Array.isArray(pack.identities)) return "`identities` must be a list";
  if (pack.env !== "test" && pack.env !== "live") return "env must be test or live";
  if (!validProjectId(pack.project)) return "project is not a valid project id";
  if ("project_name" in pack) {
    const n = pack.project_name;
    if (typeof n !== "string" || !n.length || [...n].length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(n))
      return "project_name must be 1 to 200 characters, without control characters";
  }
  if (!validTime(pack.generated)) return "generated is not a time";
  for (const k of pack.service_keys) {
    const e = keyEntryErrors(k);
    if (e.length) return e[0];
  }
  for (const k of pack.agent_keys) {
    const e = keyEntryErrors(k, true);
    if (e.length) return e[0];
  }
  if ("service_pq_keys" in pack && (!Array.isArray(pack.service_pq_keys) || !pack.service_pq_keys.length))
    return "`service_pq_keys` must be a list of entries when present";
  const hybrid = "service_pq_keys" in pack || pack.agent_keys.some((k: any) => "pq_public_key" in k);
  if (hybrid && pack.format === PACK_FORMAT)
    return `a ${PACK_FORMAT} pack holds no ML-DSA-65 keys (${PACK_FORMAT_2} does)`;
  if (pack.format === PACK_FORMAT && ("batches" in pack || "receipt_heads" in pack))
    return `a ${PACK_FORMAT} pack has no batches or receipt_heads (its receipts hold them)`;
  const sharedWhy = sharedEntries(pack).why;
  if (sharedWhy) return sharedWhy;
  try {
    attachPqKeys({ keys: pack.service_keys, pq_keys: pack.service_pq_keys ?? [] });
  } catch (e) {
    return (e as Error).message;
  }
  const f = pack.filter;
  if (!exactKeys(f, ["agents", "from", "to"])) return "filter is {agents, from, to}";
  for (const n of ["from", "to"]) if (f[n] !== null && !validTime(f[n])) return `filter.${n} is not a time`;
  if (
    f.agents !== null &&
    !(Array.isArray(f.agents) && f.agents.every((a: unknown) => typeof a === "string" && AGENT_RE.test(a)))
  )
    return "filter.agents holds an invalid agent name";
  for (const sh of pack.heads) if (signedHeadError(sh)) return "heads holds an invalid head";
  return null;
}

function malformed(why: string, independent: { service_keys: boolean; agent_keys: boolean }): Report {
  return new Report(
    CHECKS.map(([id, title], i) => ({
      n: i + 1,
      id,
      title,
      status: i === 0 ? "fail" : "not_checked",
      checked: 0,
      detail: i === 0 ? "the pack itself is malformed" : "pack unreadable",
      failures: i === 0 ? [{ item: "pack", message: why }] : [],
    })),
    null,
    null,
    0,
    [],
    [],
    independent,
  );
}

const ms = (s: unknown): number | null => (validTime(s) ? Date.parse(s as string) : null);
const fmt = (t: number): string => new Date(t).toISOString();

/** valid_from <= at < valid_to; a null bound is open. */
function active(key: KeyDoc, at: number | null): boolean {
  const s = ms(key.valid_from);
  const e = ms(key.valid_to);
  if (at === null || (key.valid_from != null && s === null) || (key.valid_to != null && e === null)) return false;
  return (s === null || s <= at) && (e === null || at < e);
}

/** `keys_hash` (§4): service keys with `valid_from <= created`, as `{key_id, public_key, valid_from}`,
 * ordered by `valid_from` then `key_id`. */
export function serviceKeysHash(keys: KeyDoc[], createdMs: number): string {
  const list = keys
    .filter((k) => ms(k.valid_from) !== null && (ms(k.valid_from) as number) <= createdMs)
    .map((k) => ({
      key_id: k.key_id,
      public_key: k.public_key,
      valid_from: k.valid_from as string,
      // 1.2: only for a hybrid key, so a classical key history hashes exactly as before.
      ...(k.pq_public_key ? { pq_public_key: k.pq_public_key } : {}),
    }))
    .sort((a, b) =>
      a.valid_from < b.valid_from
        ? -1
        : a.valid_from > b.valid_from
          ? 1
          : a.key_id < b.key_id
            ? -1
            : a.key_id > b.key_id
              ? 1
              : 0,
    );
  return hashJson(list);
}

/** §3.1: why `serverMs` does not fit drand round `round`, or null. */
export function checkRoundTime(serverMs: number, round: number): string | null {
  if (!(round >= 1 && round <= MAX_ROUND)) return `drand round ${round} is out of range (1 to ${MAX_ROUND})`;
  const published = (QUICKNET_GENESIS + (round - 1) * 3) * 1000;
  if (serverMs < published)
    return `server_time ${fmt(serverMs)} is before drand round ${round} was published at ${fmt(published)}`;
  if (serverMs - published > MAX_ROUND_AGE_MS)
    return `drand round ${round} is ${Math.floor((serverMs - published) / 1000)} s older than server_time; at most ${MAX_ROUND_AGE_MS / 1000} s is allowed`;
  return null;
}

class Acc {
  checked = 0;
  failures: Failure[] = [];
  notes: string[] = [];
  notChecked = false;
  pending = false;
  value?: string;
  fail(item: string, message: string): void {
    this.failures.push({ item, message });
  }
}

type Rec = { label: string; r: any; h: string };
type Ots = ["pending"] | ["confirmed", number] | ["unchecked", number, string];
interface PackExtras {
  filter: PackFilter;
  exportHeads: SignedHeadDoc[];
  clientHeads: SignedHeadDoc[] | null;
  timestamps: BlockRoots | null;
  tsaRoots?: Uint8Array[] | null;
  notIndependent: boolean;
  generated?: string;
  exportSig?: string;
  pack?: any;
}

class Verifier {
  private acc = CHECKS.map(() => new Acc());
  private x: PackExtras;
  private recs: Rec[] = [];
  private generatedMs: number | null = null;
  private fromMs: number | null = null;
  private toMs: number | null = null;
  /** The earliest any key of each agent was valid: no record of that agent is older. */
  private firstKey = new Map<string, number>();
  drafts = 0;
  nothingCosigned = false;
  /** Tool coverage per chain (§7), filled by `run`. */
  coverage: Record<string, Coverage> = {};
  /** Telemetry notes per chain (§7), filled by `run`. */
  telemetry: Record<string, Telemetry> = {};
  /** Tool-call checks per chain (§7), filled by `run`. */
  toolChecks: Record<string, AgentChecks> = {};
  /** Rules in words (§7), filled by check 8. */
  rules: RuleSetWords[] = [];
  /** Local state: chain id -> the witness's signed head a chain continues after (§8). */
  localBases: Record<string, { head: any; head_sig: string; stop?: any }> = {};

  constructor(
    private serviceKeys: KeyDoc[],
    private agentKeys: KeyDoc[],
    private contents: Map<string, LocalContent>,
    private project: string | null,
    private env: string | null,
    private local: boolean,
    private localHeads: Record<string, { head: any; head_sig: string }>,
    private drandVerifier: DrandVerifier | null,
    extras?: PackExtras,
  ) {
    this.x = extras ?? {
      filter: { agents: null, from: null, to: null },
      exportHeads: [],
      clientHeads: null,
      timestamps: null,
      notIndependent: false,
    };
    this.generatedMs = this.x.generated ? ms(this.x.generated) : null;
    this.fromMs = this.x.filter.from !== null ? ms(this.x.filter.from) : null;
    this.toMs = this.x.filter.to !== null ? ms(this.x.filter.to) : null;
    for (const k of agentKeys) {
      const f = ms(k.valid_from);
      if (f !== null && typeof k.agent === "string")
        this.firstKey.set(k.agent, Math.min(this.firstKey.get(k.agent) ?? f, f));
    }
  }

  /** A chain may start after seq 1 only when the export's from is after the agent's first key. */
  private fromCuts(agent: string): boolean {
    const k = this.firstKey.get(agent);
    return this.fromMs !== null && k !== undefined && this.fromMs > k;
  }

  /** A head's record may be cut off by to only when it could be at or after to (its time is at
   * most 300 s after the head's server_time). */
  private toMayCut(h: any): boolean {
    const s = ms(h.server_time);
    return this.toMs !== null && (s === null || s + MAX_CLOCK_SKEW_MS >= this.toMs);
  }

  /** Revoked service keys (§5): in the key list and the hash, never used to verify. */
  revoked: string[] = [];

  private serviceKey(kid: unknown, at: unknown): KeyDoc {
    const k = this.serviceKeys.find((k) => k.key_id === kid);
    if (!k) throw new Error(`unknown service key ${kid}`);
    if (this.revoked.includes(k.key_id)) throw new Error(`service key ${kid} is revoked`);
    if (!active(k, ms(at))) throw new Error(`service key ${kid} was not active at ${at}`);
    return k;
  }

  private anyKey(
    domain: "head" | "anchor" | "export" | "approval" | "stop" | "identity",
    h: string,
    sig: string,
    at: unknown,
  ): boolean {
    return this.anyKeyKind(domain, h, sig, at) !== null;
  }

  /** The kind of the signature when a key active at `at` and not revoked verifies it, else null. */
  private anyKeyKind(
    domain: "head" | "anchor" | "export" | "approval" | "stop" | "identity",
    h: string,
    sig: string,
    at: unknown,
  ): SigKind | null {
    const t = ms(at);
    for (const k of this.serviceKeys) {
      if (this.revoked.includes(k.key_id) || !active(k, t)) continue;
      const kind = sigKind(k.public_key, domain, h, sig, k.pq_public_key ?? null);
      if (kind) return kind;
    }
    return null;
  }

  // Spec 1.2: the kinds of verified signatures, for the report's `signatures`.
  pqConflicts: string[] = [];
  /** 1.2: why a /2 pack's record could not be given its full receipt, by index (check 1). */
  unresolved = new Map<number, string>();
  private clientKinds = new Map<any, SigKind>();
  private batchKinds = new Map<string, SigKind>();
  private exportKind: SigKind | null = null;

  /** Per record, its client signature and its batch signature; and the export statement's. */
  signatures(): Signatures {
    const out: Signatures = { records_hybrid: 0, records_classical_only: 0, export: this.exportKind };
    for (const { r } of this.recs) {
      const client = this.clientKinds.get(r);
      const rc = r.receipt;
      const batch = rc && typeof rc === "object" ? this.batchKinds.get(`${rc.batch_hash}\n${rc.batch_sig}`) : undefined;
      if (!client || !batch) continue;
      if (client === "hybrid" && batch === "hybrid") out.records_hybrid++;
      else out.records_classical_only++;
    }
    return out;
  }

  private chainOf = new Map<any, string>();

  /** The chain a record belongs to: its agent in a pack, `<project>/<env>/<agent>` locally. */
  private chainId(r: any): string {
    return this.chainOf.get(r) ?? r.envelope.agent;
  }

  private headChain(head: any): string {
    return this.local ? `${head.project}/${head.env}/${head.agent}` : head.agent;
  }

  run(raw: any[], anchors: any[], chainIds?: string[]): Check[] {
    const a = this.acc;
    if (this.x.notIndependent) a[2].fail("agent keys", NOT_INDEPENDENT);
    if (!raw.length && !this.drafts)
      a[0].fail(this.local ? "local state" : "pack", this.local ? NO_LOCAL_RECORDS : NO_RECORDS);
    if (chainIds) raw.forEach((r, i) => this.chainOf.set(r, chainIds[i]));
    const recs = this.schema(raw);
    this.recs = recs;
    const shipped = recs.filter((x) => "receipt" in x.r);

    for (const { label, r, h } of shipped) {
      a[1].checked++;
      if (h !== r.receipt.record_hash)
        a[1].fail(label, `envelope hashes to ${h}, receipt says ${r.receipt.record_hash}`);
    }
    if (shipped.length < recs.length) a[1].notes.push(`${recs.length - shipped.length} not yet shipped (no receipt)`);

    for (const id of this.pqConflicts)
      a[2].fail(`agent key ${id}`, "the agent keys and the pack give different ML-DSA-65 keys for it");
    for (const x of recs) {
      a[2].checked++;
      const err = this.clientSig(x);
      if (err) a[2].fail(x.label, err);
    }

    const chains = this.chains(recs);
    this.merkle(shipped);
    const batches = this.batchSigs(shipped);
    this.batchChain(batches);
    this.heads(shipped, chains);
    this.drand(batches);
    this.anchors(anchors, batches);
    this.content(recs);
    this.toolChecks = this.reportChecks(chains);
    if (this.local && !shipped.length && recs.length) {
      this.nothingCosigned = true;
      // Local records no witness has co-signed yet: the checks of the witness's part are not passes.
      for (const i of [1, 4, 5, 6, 7]) {
        if (a[i].checked || a[i].failures.length) continue;
        a[i].notChecked = true;
        a[i].notes.push("nothing co-signed yet");
      }
    }

    return a.map((acc, i) => ({
      n: i + 1,
      id: CHECKS[i][0],
      title: CHECKS[i][1],
      status: acc.failures.length ? "fail" : acc.notChecked ? "not_checked" : acc.pending ? "pending" : "pass",
      checked: acc.checked,
      detail: plural(acc.checked, ...UNITS[i]) + acc.notes.map((n) => `; ${n}`).join(""),
      ...(acc.value !== undefined ? { value: acc.value } : {}),
      failures: acc.failures,
    }));
  }

  // 1
  private schema(raw: any[]): Rec[] {
    const out: Rec[] = [];
    raw.forEach((r, i) => {
      this.acc[0].checked++;
      const why = this.unresolved.get(i);
      if (why !== undefined) {
        this.acc[0].fail(`record[${i}]`, why);
        return;
      }
      // A local draft (§8): no project or env yet, signed over domain `draft`.
      const draft = this.local && !!r && typeof r === "object" && r.draft === true;
      let errs = draft ? draftErrors(r) : recordErrors(r);
      if (draft) {
        if (!errs.length && !this.chainId(r).startsWith("_pending/"))
          errs = [`a draft belongs in a pending chain, not ${this.chainId(r)}`];
      } else if (!errs.length && r && "receipt" in r)
        errs = receiptErrors(r.receipt).length ? receiptErrors(r.receipt) : this.consistent(r);
      else if (!errs.length && !this.local) errs = ["missing receipt"];
      else if (!errs.length) errs = this.envelopeBucket(r);
      if (errs.length) return this.acc[0].fail(`record[${i}]`, errs.join("; "));
      out.push({ label: `${this.chainId(r)}#${r.envelope.seq}`, r, h: hashJson(r.envelope) });
    });
    return out;
  }

  /** Locally, a record's envelope names the project and env of its chain. */
  private envelopeBucket(r: any): string[] {
    const e = r.envelope;
    const bucket = this.chainId(r).split("/").slice(0, 2).join("/");
    if (this.local && !bucket.startsWith("_pending/") && bucket !== `${e.project}/${e.env}`)
      return [`envelope is for ${e.project}/${e.env}, but the record is in chain ${this.chainId(r)}`];
    return [];
  }

  private consistent(r: any): string[] {
    const e = r.envelope;
    const { batch: b, head: h } = r.receipt;
    if (!this.local && (e.project !== this.project || e.env !== this.env))
      return ["envelope belongs to another project or env"];
    if (!this.local && (b.project !== this.project || b.env !== this.env))
      return ["receipt batch belongs to another project or env"];
    if (this.local && (e.project !== b.project || e.env !== b.env))
      return ["envelope and receipt batch name different projects or envs"];
    const errs = this.envelopeBucket(r);
    if (errs.length) return errs;
    if (h.project !== b.project || h.env !== b.env || h.agent !== e.agent)
      return ["receipt head belongs to another project, env or agent"];
    return [];
  }

  private clientSig({ r, h }: Rec): string | null {
    const env = r.envelope;
    const k = this.agentKeys.find((k) => k.agent === env.agent && k.key_id === r.key_id);
    if (!k) return `no key ${r.key_id} for agent ${env.agent} in the agent keys`;
    try {
      if (keyId(b64urlDecode(k.public_key)) !== k.key_id) return "agent key_id does not match its public key";
    } catch {
      return "agent public key is not base64url";
    }
    if (!active(k, ms(env.time))) return `key ${k.key_id} was not active at ${env.time}`;
    if (k.valid_to != null && "receipt" in r) {
      const server = r.receipt.batch.server_time;
      if ((ms(server) as number) >= (ms(k.valid_to) as number))
        return `key ${k.key_id} was revoked at ${k.valid_to}, before the service received this record at ${server}`;
    }
    const kind = sigKind(
      k.public_key,
      r.draft === true && this.local ? "draft" : "record",
      h,
      r.sig,
      k.pq_public_key ?? null,
    );
    if (!kind) return "signature does not verify";
    this.clientKinds.set(r, kind);
    return null;
  }

  // 4
  private chains(recs: Rec[]): Map<string, Map<number, Rec>> {
    const acc = this.acc[3];
    const chains = new Map<string, Map<number, Rec>>();
    for (const x of recs) {
      const id = this.chainId(x.r);
      const chain = chains.get(id) ?? new Map<number, Rec>();
      chains.set(id, chain);
      const seq = x.r.envelope.seq;
      const held = chain.get(seq);
      if (held && held.h !== x.h) {
        acc.fail(x.label, "two different records with the same seq (fork)");
        continue;
      }
      if (!held) chain.set(seq, x);
    }
    let edge = 0;
    const based: string[] = [];
    const starts: string[] = [];
    const clean: string[] = [];
    for (const agent of [...chains.keys()].sort()) {
      const chain = chains.get(agent)!;
      acc.checked += chain.size;
      let prev: Rec | null = null;
      for (const seq of [...chain.keys()].sort((x, y) => x - y)) {
        const x = chain.get(seq)!;
        const e = x.r.envelope;
        if (prev && prev.r.envelope.seq + 1 === seq) {
          if (e.prev !== prev.h) acc.fail(x.label, `prev does not equal the record_hash of seq ${seq - 1}`);
          if ((ms(e.time) as number) < (ms(prev.r.envelope.time) as number))
            acc.fail(x.label, `time ${e.time} is earlier than the time of seq ${seq - 1} (${prev.r.envelope.time})`);
        } else if (prev) {
          const a = prev.r.envelope.seq + 1;
          acc.fail(
            x.label,
            this.local
              ? `the local chain is missing seq ${a}..${seq - 1}`
              : `the pack is missing seq ${a}..${seq - 1} of agent ${agent} (a gap inside the chain)`,
          );
        } else if (seq > 1) {
          const base = this.local ? (this.localBases[agent]?.head ?? {}) : {};
          if (this.local && base.seq === seq - 1 && base.record_hash === e.prev)
            based.push(`${agent} after seq ${seq - 1}`);
          else if (this.local) acc.fail(x.label, `the local chain is missing seq 1..${seq - 1}`);
          else if (this.fromCuts(agent)) edge++;
          else if (this.x.filter.from !== null)
            acc.fail(
              x.label,
              `the pack is missing seq 1..${seq - 1} of agent ${agent}; its export's from filter is not after the agent's first key, so they belong in it`,
            );
          else
            acc.fail(
              x.label,
              `the pack is missing seq 1..${seq - 1} of agent ${agent} and its export declares no from filter`,
            );
        }
        if (e.kind === "note" && e.name === INSTANCE_START) {
          // Clean only when the record right before it is a stop note: in the pack, or (local
          // state) kept with the witness's head this chain continues after.
          const p = prev && prev.r.envelope.seq + 1 === seq ? prev.r.envelope : null;
          const base = this.local && !prev ? this.localBases[agent] : undefined;
          const afterStop = p
            ? p.kind === "note" && p.name === INSTANCE_STOP
            : !!base?.stop &&
              base.head?.seq === seq - 1 &&
              e.prev === base.head?.record_hash &&
              isStopNote(base.stop, e.agent, base.head.record_hash);
          (afterStop ? clean : starts).push(`${agent} after seq ${seq - 1}`);
        }
        if ("receipt" in x.r) {
          const server = x.r.receipt.batch.server_time;
          if ((ms(e.time) as number) > (ms(server) as number) + MAX_CLOCK_SKEW_MS)
            acc.fail(x.label, `time ${e.time} is more than 300 s after its batch's server_time ${server}`);
        }
        prev = x;
      }
    }
    if (edge) acc.notes.push(`${plural(edge, "chain")} start after seq 1, as the export's from filter allows`);
    if (starts.length) acc.notes.push(`${INSTANCE_NOTE}: ${starts.join(", ")}`);
    if (clean.length) acc.notes.push(`${CLEAN_RESTART_NOTE}: ${clean.join(", ")}`);
    if (based.length)
      acc.notes.push(
        `continues after a co-signed record this machine does not hold: ${based.join(", ")} (the witness's signed head, see signed heads)`,
      );
    // Tool coverage (§7): a note per agent, read from the envelopes of its chain in seq order.
    for (const agent of [...chains.keys()].sort()) {
      const chain = chains.get(agent)!;
      const seqs = [...chain.keys()].sort((x, y) => x - y);
      this.coverage[agent] = coverage(
        seqs.map((seq) => ({ seq, kind: chain.get(seq)!.r.envelope.kind, name: chain.get(seq)!.r.envelope.name })),
      );
      const t = telemetry(seqs.map((seq) => chain.get(seq)!.r.envelope));
      if (t) this.telemetry[agent] = t;
    }
    return chains;
  }

  /** The tool-call checks report (§7), per agent (per chain locally), in chain order. */
  private reportChecks(chains: Map<string, Map<number, Rec>>): Record<string, AgentChecks> {
    const out: Record<string, AgentChecks> = {};
    for (const agent of [...chains.keys()].sort()) {
      const chain = chains.get(agent)!;
      const seqOf = new Map<string, number>();
      for (const [seq, x] of chain) seqOf.set(x.h, seq);
      const items = [...chain.keys()]
        .sort((a, b) => a - b)
        .map((seq) => {
          const r = chain.get(seq)!.r;
          const e = r.envelope;
          return {
            seq,
            kind: e.kind,
            checks: e.checks,
            decision_seq: e.ref ? (seqOf.get(e.ref) ?? null) : null,
            ruling: r.receipt?.ruling,
            approval: r.receipt?.approval,
          };
        });
      const j = agentChecks(items);
      if (j) out[agent] = j;
    }
    return out;
  }

  // 5
  private merkle(shipped: Rec[]): void {
    for (const { label, r, h } of shipped) {
      this.acc[4].checked++;
      const rc = r.receipt;
      if (!verifyInclusion(h, rc.index, rc.batch.size, rc.proof, rc.batch.root))
        this.acc[4].fail(label, `proof does not lead to the root of batch ${rc.batch.seq}`);
    }
  }

  // 6
  private batchSigs(shipped: Rec[]): Map<string, any> {
    const acc = this.acc[5];
    const batches = new Map<string, any>(); // "<seq>\n<hash>" -> receipt
    const seen = new Set<string>();
    for (const { r } of shipped) {
      const rc = r.receipt;
      const computed = hashJson(rc.batch);
      const key = [computed, rc.batch_hash, rc.batch_sig, rc.service_key_id].join("\n");
      if (seen.has(key)) continue;
      seen.add(key);
      acc.checked++;
      const item = `batch ${rc.batch.seq}`;
      if (computed !== rc.batch_hash) acc.fail(item, `batch hashes to ${computed}, receipt says ${rc.batch_hash}`);
      try {
        const k = this.serviceKey(rc.service_key_id, rc.batch.server_time);
        const kind = sigKind(k.public_key, "batch", computed, rc.batch_sig, k.pq_public_key ?? null);
        if (!kind) throw new Error("signature does not verify");
        this.batchKinds.set(`${rc.batch_hash}\n${rc.batch_sig}`, kind);
      } catch (e) {
        acc.fail(item, `batch_sig: ${(e as Error).message}`);
      }
      batches.set(`${String(rc.batch.seq).padStart(16, "0")}\n${computed}`, rc);
    }
    // Rulings on receipts (§3.5): signed over domain `ruling` by a service key active at its
    // server_time, naming this receipt's record, batch and time, and only on a decision that asked.
    const rulings = new Map<string, string>();
    for (const { label, r, h } of shipped) {
      const rc = r.receipt;
      const item = `ruling on ${label}`;
      const asked = r.envelope.kind === "decision" && asksForRuling(r.envelope.checks);
      const g = rc.ruling;
      const sig = rc.ruling_sig;
      if (g === undefined && sig === undefined) {
        if ("ruling_error" in rc && (rc.ruling_error !== "rules_unavailable" || !asked))
          acc.fail(
            item,
            "ruling_error is only rules_unavailable, on the receipt of a decision that asked for a ruling",
          );
        continue;
      }
      if (g === undefined || sig === undefined) {
        acc.fail(item, "ruling and ruling_sig come together");
        continue;
      }
      acc.checked++;
      if ("ruling_error" in rc) acc.fail(item, "a receipt with a ruling has no ruling_error");
      const err = rulingErrors(g);
      if (err) {
        acc.fail(item, err);
        continue;
      }
      const gh = hashJson(g);
      try {
        const k = this.serviceKey(rc.service_key_id, g.server_time);
        if (typeof sig !== "string" || !verifySig(k.public_key, "ruling", gh, sig, k.pq_public_key ?? null))
          throw new Error("signature does not verify");
      } catch (e) {
        acc.fail(item, `ruling_sig: ${(e as Error).message}`);
      }
      if (g.record_hash !== rc.record_hash || g.batch_hash !== rc.batch_hash || g.server_time !== rc.batch.server_time)
        acc.fail(item, "the ruling names another record, batch or time than its receipt");
      if (!asked)
        acc.fail(
          item,
          "a ruling on a record that did not ask for one (only a strict decision not blocked on the client asks)",
        );
      if (rulings.has(h) && rulings.get(h) !== gh) acc.fail(item, "two different rulings for one record");
      if (!rulings.has(h)) rulings.set(h, gh);
    }
    this.checkPeople(shipped, acc);
    return batches;
  }

  /** Spec 1.3: what people decided, from the pack's signed approvals and stop records. */
  people: string[] = [];

  /** Spec 1.3: a person's decision on a held call (§12.2), on the receipt of its decision, and the
   * emergency stop records (§12.3); each signed, and each said in the report. */
  private checkPeople(shipped: { label: string; r: any; h: string }[], acc: any): void {
    // Spec 1.3 (§12.5): identity statements put a person's email beside the id; one that fails to
    // verify is a failure, never shown.
    const names = new Map<string, string>();
    const ids: any[] = Array.isArray(this.x.pack?.identities) ? this.x.pack.identities : [];
    ids.forEach((st, i) => {
      const item = `identities[${i}]`;
      acc.checked += 1;
      if (
        !st ||
        typeof st !== "object" ||
        Object.keys(st).length !== 2 ||
        !("identity" in st) ||
        typeof st.identity_sig !== "string"
      )
        return acc.fail(item, "an identities entry is {identity, identity_sig}");
      const s = st.identity;
      const err = identityErrors(s);
      if (err) return acc.fail(item, err);
      if (s.project !== this.x.pack.project)
        return acc.fail(item, "the identity statement names another project than the pack");
      if (!this.anyKey("identity", hashJson(s), st.identity_sig, s.issued_at))
        return acc.fail(item, `identity_sig does not verify with a service key active at ${s.issued_at}`);
      if (names.has(s.user_id) && names.get(s.user_id) !== s.email)
        acc.fail(item, `two identity statements name ${s.user_id} with different emails`);
      else names.set(s.user_id, s.email);
    });
    const named = new Set<string>();
    const who = (by: any): string => {
      named.add(by.person);
      return names.has(by.person) ? `${by.person} ${names.get(by.person)} (${by.role})` : `${by.person} (${by.role})`;
    };
    for (const { label, r } of shipped) {
      const rc = r.receipt;
      const item = `approval on ${label}`;
      // As the Rust core reads it: `approval` is present when its key is (null included, which
      // then fails); `approval_sig: null` is an absent signature.
      const a = rc.approval;
      const sig = rc.approval_sig === null ? undefined : rc.approval_sig;
      if (!("approval" in rc) && sig === undefined) continue;
      if (!("approval" in rc) || sig === undefined) {
        acc.fail(item, "approval and approval_sig come together");
        continue;
      }
      acc.checked += 1;
      const err = approvalErrors(a);
      if (err) {
        acc.fail(item, err);
        continue;
      }
      if (!this.anyKey("approval", hashJson(a), sig, a.time))
        acc.fail(item, `approval_sig does not verify with a service key active at ${a.time}`);
      const e = r.envelope;
      if (
        a.record_hash !== rc.record_hash ||
        a.batch_hash !== rc.batch_hash ||
        a.project !== e.project ||
        a.env !== e.env ||
        a.agent !== e.agent ||
        a.tool !== e.name
      )
        acc.fail(item, "the approval names another record, batch, project, env, agent or tool than its receipt");
      const g = rc.ruling;
      const held = g && typeof g === "object" && g.basis === "hold" ? ms(g.server_time) : null;
      const t = ms(a.time);
      if (held === null || held === undefined || Number.isNaN(held))
        acc.fail(item, "an approval is only on the receipt of a decision ruled with basis hold");
      else if (t === null || t === undefined || Number.isNaN(t) || t < held || t > held + HOLD_MS)
        acc.fail(item, "the approval's time is not within HOLD_MS (15 minutes) of the held ruling");
      else
        this.people.push(
          `held call ${a.decision === "approve" ? "approved" : "rejected"} by ${who(a.by)} at ${a.time}: ${label}`,
        );
    }
    const stops: any[] = Array.isArray(this.x.pack?.stops) ? this.x.pack.stops : [];
    stops.forEach((st, i) => {
      const item = `stops[${i}]`;
      acc.checked += 1;
      if (
        !st ||
        typeof st !== "object" ||
        Object.keys(st).length !== 2 ||
        !("stop" in st) ||
        typeof st.stop_sig !== "string"
      )
        return acc.fail(item, "a stops entry is {stop, stop_sig}");
      const s = st.stop;
      const err = stopErrors(s);
      if (err) return acc.fail(item, err);
      if (s.project !== this.x.pack.project || s.env !== this.x.pack.env)
        acc.fail(item, "the stop record names another project or env than the pack");
      if (!this.anyKey("stop", hashJson(s), st.stop_sig, s.time))
        return acc.fail(item, `stop_sig does not verify with a service key active at ${s.time}`);
      const whom = s.agent !== null ? `agent ${s.agent}` : "the project";
      this.people.push(`emergency stop ${s.stop ? "on" : "lifted"} for ${whom} by ${who(s.by)} at ${s.time}`);
    });
    // A statement for a person no approval or stop record of the pack names is not used: it fails.
    for (const uid of [...names.keys()].filter((u) => !named.has(u)).sort())
      acc.fail("identities", `an identity statement names ${uid}, whom no approval or stop record of the pack names`);
  }

  // 7
  private batchChain(batches: Map<string, any>): void {
    const acc = this.acc[6];
    const bySeq = new Map<string, { h: string; b: any }>();
    for (const key of [...batches.keys()].sort()) {
      acc.checked++;
      const rc = batches.get(key);
      const b = rc.batch;
      const h = key.split("\n")[1];
      const id = `${b.project}\n${b.env}\n${String(b.seq).padStart(16, "0")}`;
      const held = bySeq.get(id);
      if (held) {
        if (held.h !== h) acc.fail(`batch ${b.seq}`, "two different batches with the same seq (fork)");
        continue;
      }
      bySeq.set(id, { h, b });
    }
    let gaps = 0;
    let prev: { chain: string; seq: number; h: string; b: any } | null = null;
    for (const id of [...bySeq.keys()].sort()) {
      const { h, b } = bySeq.get(id)!;
      const chain = `${b.project}\n${b.env}`;
      if ((b.seq === 1) !== (b.prev === null)) acc.fail(`batch ${b.seq}`, "prev must be null exactly when seq is 1");
      if (prev && prev.chain === chain) {
        if (prev.seq + 1 === b.seq && b.prev !== prev.h)
          acc.fail(`batch ${b.seq}`, `prev does not equal the batch_hash of batch ${prev.seq}`);
        else if (prev.seq + 1 !== b.seq) gaps++;
        if ((ms(b.server_time) as number) < (ms(prev.b.server_time) as number)) {
          acc.fail(
            `batch ${b.seq}`,
            `server_time ${b.server_time} is earlier than the server_time of batch ${prev.seq} (${prev.b.server_time})`,
          );
        }
      }
      prev = { chain, seq: b.seq, h, b };
    }
    if (gaps) acc.notes.push(`${plural(gaps, "gap")} between batches held in the pack`);
  }

  // 8
  private heads(shipped: Rec[], chains: Map<string, Map<number, Rec>>): void {
    const acc = this.acc[7];
    const seen = new Set<string>();
    const held = (chain: string, seq: number): string | undefined => chains.get(chain)?.get(seq)?.h;
    const lastHeld = (chain: string): number => Math.max(0, ...(chains.get(chain)?.keys() ?? []));
    for (const { r } of shipped) {
      const rc = r.receipt;
      const item = `head ${rc.head.agent}#${rc.head.seq}`;
      const hh = hashJson(rc.head);
      if (!seen.has(`${hh}\n${rc.head_sig}`)) {
        seen.add(`${hh}\n${rc.head_sig}`);
        try {
          const k = this.serviceKey(rc.service_key_id, rc.head.server_time);
          if (!verifySig(k.public_key, "head", hh, rc.head_sig, k.pq_public_key ?? null))
            throw new Error("signature does not verify");
        } catch (e) {
          acc.fail(item, `head_sig: ${(e as Error).message}`);
        }
        const x = held(this.headChain(rc.head), rc.head.seq);
        if (x && x !== rc.head.record_hash)
          acc.fail(item, "head names a different record than the pack holds at that seq");
      }
      if (rc.head.seq < r.envelope.seq)
        acc.fail(item, `head is older than record seq ${r.envelope.seq} it was issued with`);
    }
    let inFilter = (_a: string): boolean => true;
    if (!this.local) {
      try {
        const sh = hashJson(exportStatement(this.x.pack));
        this.exportKind = this.anyKeyKind("export", sh, this.x.exportSig ?? "", this.x.generated);
        if (!this.exportKind) {
          acc.fail(
            "export statement",
            "export_sig does not verify with any service key active at generated: the pack's filter, heads, generated time or records were changed after the service signed it",
          );
        }
      } catch (e) {
        acc.fail("export statement", (e as Error).message);
      }
      this.checkRuleSets();
      const agents = this.x.filter.agents;
      inFilter = (a: string): boolean => agents === null || agents.includes(a);
      for (const { label, r } of this.recs) {
        const e = r.envelope;
        const t = ms(e.time) as number;
        if (!inFilter(e.agent)) acc.fail(label, "the record's agent is not in the export's filter");
        else if (this.fromMs !== null && t < this.fromMs)
          acc.fail(label, `time ${e.time} is before the export's from filter`);
        else if (this.toMs !== null && t >= this.toMs)
          acc.fail(label, `time ${e.time} is not before the export's to filter`);
      }
    }
    const exp = new Map<string, any>();
    for (const sh of this.x.exportHeads) {
      const h = sh.head;
      const item = `export head ${h.agent}#${h.seq}`;
      if (h.project !== this.project || h.env !== this.env) {
        acc.fail(item, "the export head belongs to another project or env");
        continue;
      }
      const hh = hashJson(h);
      if (!seen.has(`${hh}\n${sh.head_sig}`)) {
        seen.add(`${hh}\n${sh.head_sig}`);
        if (!this.anyKey("head", hh, sh.head_sig, h.server_time))
          acc.fail(item, "head_sig does not verify with any service key active at its server_time");
      }
      const sMs = ms(h.server_time);
      if (sMs === null || this.generatedMs === null || sMs > this.generatedMs)
        acc.fail(
          item,
          `the export head's server_time ${h.server_time} is after the pack was generated (${this.x.generated})`,
        );
      if (!inFilter(h.agent)) acc.fail(item, "the export head is for an agent outside the export's filter");
      const x = held(h.agent, h.seq);
      if (x && x !== h.record_hash)
        acc.fail(item, "the export head names a different record than the pack holds at that seq");
      if (exp.has(h.agent)) acc.fail(item, "two export heads for the same agent");
      else exp.set(h.agent, h);
    }
    if (!this.local) {
      for (const agent of [...chains.keys()].sort()) {
        const have = lastHeld(agent);
        const h = exp.get(agent);
        if (!h)
          acc.fail(
            `agent ${agent}`,
            "the pack has no export head for this agent, so records cut off at the end cannot be detected",
          );
        else if (have > h.seq)
          acc.fail(`export head ${agent}#${h.seq}`, `the pack holds seq ${have}, beyond the export head seq ${h.seq}`);
        else if (have < h.seq && !this.toMayCut(h))
          acc.fail(
            `export head ${agent}#${h.seq}`,
            `the pack ends at seq ${have} but the service's head at export was seq ${h.seq} (records missing at the end)`,
          );
      }
      for (const agent of [...exp.keys()].sort())
        if (!chains.has(agent))
          acc.fail(
            `export head ${agent}#${exp.get(agent).seq}`,
            "the pack holds none of this agent's records, but the export names its head",
          );
    }
    let newer = 0;
    for (const sh of this.x.clientHeads ?? []) {
      const h = sh.head;
      if (h.project !== this.project || h.env !== this.env) continue;
      if (!inFilter(h.agent)) continue;
      const item = `head file ${h.agent}#${h.seq}`;
      const hh = hashJson(h);
      if (!seen.has(`${hh}\n${sh.head_sig}`)) {
        seen.add(`${hh}\n${sh.head_sig}`);
        if (!this.anyKey("head", hh, sh.head_sig, h.server_time))
          acc.fail(item, "head_sig does not verify with any service key active at its server_time");
      }
      const x = held(h.agent, h.seq);
      if (x && x !== h.record_hash)
        acc.fail(item, "the client's head names a different record than the pack holds at that seq");
      const sMs = ms(h.server_time);
      if (sMs === null || this.generatedMs === null || sMs > this.generatedMs) {
        newer++;
        continue;
      }
      const have = lastHeld(h.agent);
      // Records must reach the client's head when the agent has records in the pack (time never goes
      // back along a chain), or when the window holds all its records.
      const applies = (have > 0 || !this.fromCuts(h.agent)) && !this.toMayCut(h);
      if (applies && have < h.seq)
        acc.fail(
          item,
          `the client's head is seq ${h.seq} but the pack ends at seq ${have} (records missing at the end)`,
        );
    }
    if (newer) acc.notes.push(`${plural(newer, "client head")} newer than the export, not applied`);
    for (const id of Object.keys(this.localBases).sort()) {
      const sh = this.localBases[id] ?? ({} as any);
      const head = sh.head ?? {};
      const hh = hashJson(head);
      const sig = sh.head_sig ?? "";
      if (this.serviceKeys.length && !seen.has(`${hh}\n${sig}`)) {
        seen.add(`${hh}\n${sig}`);
        if (!this.anyKey("head", hh, sig, head.server_time))
          acc.fail(`base ${id}#${head.seq}`, "head_sig: signature does not verify");
      }
    }
    for (const id of Object.keys(this.localHeads).sort()) {
      const sh = this.localHeads[id] ?? ({} as any);
      const head = sh.head ?? {};
      const item = `head.json ${id}#${head.seq}`;
      const hh = hashJson(head);
      const sig = sh.head_sig ?? "";
      if (!seen.has(`${hh}\n${sig}`)) {
        seen.add(`${hh}\n${sig}`);
        if (!this.anyKey("head", hh, sig, head.server_time)) acc.fail(item, "head_sig: signature does not verify");
        const x = held(id, head.seq);
        if (x && x !== head.record_hash)
          acc.fail(item, "head names a different record than the pack holds at that seq");
      }
      const have = lastHeld(id);
      if (have < (head.seq ?? 0))
        acc.fail(item, `the service holds seq ${head.seq} but the local chain ends at seq ${have} (truncated)`);
    }
    acc.checked = seen.size;
  }

  // 9
  private drand(batches: Map<string, any>): void {
    const acc = this.acc[8];
    let nulls = 0;
    const rounds = new Set<string>();
    for (const rc of batches.values()) {
      const d = rc.batch.drand as DrandBeacon | null;
      if (d === null) {
        nulls++;
        continue;
      }
      const item = `batch ${rc.batch.seq} round ${d.round}`;
      const why = checkRoundTime(ms(rc.batch.server_time) ?? 0, d.round);
      if (why) acc.fail(item, why);
      if (rounds.has(`${d.round}\n${d.signature}`)) continue;
      rounds.add(`${d.round}\n${d.signature}`);
      if (d.chain !== QUICKNET_CHAIN) acc.fail(item, `unknown drand chain ${d.chain}`);
      else if (!/^([0-9a-f]{2})+$/.test(d.signature)) acc.fail(item, "signature is not hex");
      else if (this.drandVerifier && !this.drandVerifier(d))
        acc.fail(item, `BLS signature does not verify for round ${d.round}`);
      else if (sha256Hex(hexToBytes(d.signature)) !== d.randomness)
        acc.fail(item, "randomness is not sha256(signature)");
    }
    acc.checked = rounds.size;
    if (nulls)
      acc.notes.push(`${plural(nulls, "batch", "batches")} without a drand round (beacon unreachable when written)`);
    if (!rounds.size || !this.drandVerifier) {
      acc.notChecked = true;
      if (rounds.size) acc.notes.push(DRAND_NOT_CHECKED.split(": ")[1]);
    }
  }

  // 10, 11
  private anchors(anchors: any[], batches: Map<string, any>): void {
    const [a10, a11] = [this.acc[9], this.acc[10]];
    const batchTimes = new Map<string, [number, string]>();
    for (const [k, rc] of batches) batchTimes.set(k.split("\n")[1], [rc.batch.seq, rc.batch.server_time]);
    const anchored = new Set<string>();
    const bySeq = new Map<number, { ah: string; a: any }>();
    // The proofs of the anchors no verified RFC 3161 token fixes, and of those one does.
    let proofs: Ots[] = [];
    let fixed: Ots[] = [];
    let onlyByToken = 0;
    let latestToken: { timeMs: number; time: string; tsa: string } | null = null;
    const tsaNotes: string[] = [];
    anchors.forEach((entry, i) => {
      a10.checked++;
      const errs = anchorError(entry);
      if (errs) return a10.fail(`anchors[${i}]`, errs);
      const a = entry.anchor;
      const item = `anchor ${a.seq}`;
      const { ots: _o, status: _s, bitcoin_block: _b, tsa: _t, ...core } = a;
      const ah = hashJson(core);
      const created = ms(a.created) as number;
      if (!this.anyKey("anchor", ah, entry.anchor_sig, a.created))
        a10.fail(item, "anchor_sig does not verify with any service key active at its creation");
      if (serviceKeysHash(this.serviceKeys, created) !== a.keys_hash)
        a10.fail(
          item,
          "keys_hash does not match the service keys supplied: this anchor counts a key they do not have (a newer verifier release is needed) or the key list was changed after it was signed",
        );
      for (const [bh, p] of Object.entries<any>(entry.paths)) {
        if (verifyInclusion(bh, p.index, a.size, p.path, a.root)) {
          anchored.add(bh);
          const bt = batchTimes.get(bh);
          if (bt && created < (ms(bt[1]) as number))
            a10.fail(item, `created ${a.created} is before the server_time of batch ${bt[0]} (${bt[1]}) it covers`);
        } else a10.fail(item, `path for batch ${bh} does not lead to the anchor root`);
      }
      const held = bySeq.get(a.seq);
      if (held) {
        if (held.ah !== ah) a10.fail(item, "two different signed anchors with the same seq");
      } else bySeq.set(a.seq, { ah, a });
      a11.checked++;
      // Spec 1.4 (§4.1): an RFC 3161 token beside the proof. A verified one fixes the anchor.
      const token = "tsa" in a ? verifyToken(a.tsa, ah, created, this.x.tsaRoots ?? null) : null;
      if (token?.kind === "failed") a11.fail(item, `RFC 3161 token: ${token.why}`);
      else if (token?.kind === "not_checked")
        tsaNotes.push(`RFC 3161 token of anchor ${a.seq} not checked: ${token.why}`);
      else if (token?.kind === "verified" && (!latestToken || token.timeMs > latestToken.timeMs)) latestToken = token;
      const byToken = token?.kind === "verified";
      let o: Ots;
      try {
        o = otsCheck(a, ah, this.x.timestamps);
      } catch (e) {
        a11.fail(item, (e as Error).message);
        return;
      }
      if (!byToken) proofs.push(o);
      else {
        if (o[0] !== "confirmed") onlyByToken++;
        fixed.push(o);
      }
    });
    let prev: { seq: number; ah: string } | null = null;
    for (const seq of [...bySeq.keys()].sort((x, y) => x - y)) {
      const { ah, a } = bySeq.get(seq)!;
      if (prev && prev.seq + 1 === seq && a.prev !== prev.ah)
        a10.fail(`anchor ${seq}`, `prev does not equal the anchor_hash of anchor ${prev.seq}`);
      prev = { seq, ah };
    }
    let stale = 0;
    let young = 0;
    // Local state holds no anchors: a batch younger than the anchor window is pending (the same
    // rule as a pack, judged at the time of the check); an older one is not checked here.
    const refMs = this.local ? Date.now() : this.generatedMs;
    for (const [k, rc] of batches) {
      if (anchored.has(k.split("\n")[1])) continue;
      const t = ms(rc.batch.server_time);
      if (t === null || refMs === null || t + ANCHOR_WINDOW_MS < refMs) stale++;
      else young++;
    }
    if (stale) {
      a10.notChecked = true;
      a10.notes.push(
        this.local
          ? `${plural(stale, "batch", "batches")} older than the 2-hour anchor window: local state holds no anchors, so verify an export (\`signafaide export\`) to check them`
          : `${plural(stale, "batch", "batches")} not timestamped: older than the 2-hour anchor window, and no anchor in the pack covers them`,
      );
    }
    if (!anchors.length && !stale && !(this.local && young)) {
      if (this.local) a10.notChecked = true;
      else a10.pending = true;
      a10.notes.push(
        this.local ? "local state holds no anchors" : "no anchors in the pack yet (an anchor is made every hour)",
      );
    } else if (young) {
      a10.pending = true;
      a10.notes.push(`${plural(young, "batch", "batches")} not yet anchored`);
    }
    const tok = latestToken as { time: string; tsa: string } | null;
    if (onlyByToken && proofs.every((p) => p[0] === "confirmed")) {
      // Spec 1.4: every anchor fixed, at least one only by its RFC 3161 token.
      a11.value = `rfc3161@${tok?.time ?? ""}`;
      a11.notes.push(
        `${onlyByToken} of ${proofs.length + fixed.length} anchors fixed by an RFC 3161 token (TSA ${tok?.tsa ?? ""})`,
      );
      a11.notes.push(...tsaNotes);
      return;
    }
    if (!proofs.length && fixed.length) {
      // Every anchor has a token and a confirmed proof: reported as before 1.4.
      proofs = fixed;
      fixed = [];
    }
    this.reportOts(proofs);
    a11.notes.push(...tsaNotes);
  }

  /** Check 11 from the OpenTimestamps proofs of the anchors no RFC 3161 token fixes (§7). */
  private reportOts(proofs: Ots[]): void {
    const [a10, a11] = [this.acc[9], this.acc[10]];
    const unchecked = proofs.filter((p): p is ["unchecked", number, string] => p[0] === "unchecked");
    if (!proofs.length) {
      // No proof yet because the batches wait for their anchor: pending, not unchecked.
      if (a10.pending && !a10.notChecked) {
        a11.pending = true;
        a11.notes.push("waiting for the anchor");
      } else a11.notChecked = true;
    } else if (unchecked.length) {
      a11.notChecked = true;
      a11.notes.push(
        `public timestamp not checked (${unchecked[0][2]}); claims block ${unchecked.map((p) => p[1]).join(", ")}`,
      );
    } else if (proofs.every((p) => p[0] === "confirmed")) {
      const h = Math.max(...proofs.map((p) => p[1] as number));
      a11.value = `confirmed@${h}`;
      a11.notes.push(`each public timestamp checked against its public record (block ${h})`);
    } else {
      a11.value = "pending";
      a11.pending = true;
      a11.notes.push(
        `waiting for the public timestamp to confirm (usually within a few hours): ${proofs.filter((p) => p[0] === "pending").length} of ${proofs.length}`,
      );
    }
  }

  /** Check 8 (§7): each `rule_sets` entry is a valid document of the pack's project and env,
   * signed over domain `rules` by a service key active at its `issued` (§10.2 steps 1 to 3); no
   * two share a version; no record or ruling names a held version with another hash. */
  private checkRuleSets(): void {
    const acc = this.acc[7];
    const held = new Map<string, string>(); // "<set>\n<version>" -> rules_hash
    const versions = new Set<number>();
    const ruleSets: any[] = Array.isArray(this.x.pack?.rule_sets) ? this.x.pack.rule_sets : [];
    ruleSets.forEach((e, i) => {
      const item = `rule_sets[${i}]`;
      acc.checked++;
      if (!exactKeys(e, ["rules", "sig", "service_key_id"]))
        return acc.fail(item, "a rule_sets entry is {rules, sig, service_key_id}");
      const step = acceptRules(null, e, this.serviceKeys, this.project ?? "", this.env ?? "", this.revoked);
      if (step !== null) {
        const why: Record<string, string> = {
          schema: "not a valid rule set",
          project: "the rule set belongs to another project or env",
          signature: "the rule set's sig does not verify with a service key active at its issued",
        };
        return acc.fail(item, why[step] ?? step);
      }
      const doc = e.rules;
      if (versions.has(doc.version)) acc.fail(item, `two rule_sets entries hold version ${doc.version}`);
      versions.add(doc.version);
      const h = hashJson(doc);
      held.set(`${doc.set}\n${doc.version}`, h);
      this.rules.push(ruleSetWords(doc, h, false));
    });
    // The local rules a client added (spec 1.1): each the rules object of a hash that a record of
    // the pack names in its checks.rules.
    const namedLocal = new Set<string>();
    for (const { r } of this.recs) {
      for (const x of Array.isArray(r.envelope.checks?.rules) ? r.envelope.checks.rules : [])
        if (x && x.set === "local" && typeof x.hash === "string") namedLocal.add(x.hash);
    }
    const seenLocal = new Set<string>();
    const locals: any[] = Array.isArray(this.x.pack?.local_rules) ? this.x.pack.local_rules : [];
    locals.forEach((e, i) => {
      const item = `local_rules[${i}]`;
      acc.checked++;
      if (!exactKeys(e, ["hash", "rules"]) || typeof e.hash !== "string")
        return acc.fail(item, "a local_rules entry is {hash, rules}");
      const bad = e.rules === null ? "rules must be {default, rules}" : localRulesErrors(e.rules);
      if (bad) return acc.fail(item, `not valid local rules: ${bad}`);
      let h: string;
      try {
        h = hashJson(e.rules);
      } catch (err) {
        return acc.fail(item, `not valid local rules: ${(err as Error).message}`);
      }
      if (h !== e.hash) return acc.fail(item, "the local rules do not hash to the entry's hash");
      if (!namedLocal.has(h))
        return acc.fail(item, "no record of the pack names these local rules in its checks.rules");
      if (seenLocal.has(h)) return acc.fail(item, "two local_rules entries hold the same rules");
      seenLocal.add(h);
      this.rules.push(ruleSetWords(e.rules, h, true));
    });
    for (const { label, r } of this.recs) {
      const named: any[] = [...(Array.isArray(r.envelope.checks?.rules) ? r.envelope.checks.rules : [])];
      const g = r.receipt?.ruling;
      if (g && typeof g === "object" && g.rules && typeof g.rules === "object") named.push(g.rules);
      for (const x of named) {
        if (!x || typeof x !== "object") continue;
        const k = `${x.set}\n${x.version}`;
        if (held.has(k) && held.get(k) !== x.hash)
          acc.fail(
            label,
            `names rule set ${x.set} version ${x.version} with a rules_hash other than the version the pack holds`,
          );
      }
    }
  }

  // 12
  private content(recs: Rec[]): void {
    const acc = this.acc[11];
    for (const { label, r, h } of recs) {
      let c: unknown = r.content;
      let salt: unknown = r.salt;
      const local = this.contents.get(h);
      if (c === undefined && salt === undefined && local) ({ content: c, salt } = local);
      const hasDisclosed = "disclosed" in r || "disclosed_salt" in r;
      if (c === undefined && salt === undefined && !hasDisclosed) continue;
      acc.checked++;
      let matched: unknown = undefined;
      if (c !== undefined || salt !== undefined) {
        try {
          const ch = checkContent(c, salt, r.envelope.content_hash);
          if (ch !== null) acc.fail(label, `content hashes to ${ch}, envelope says ${r.envelope.content_hash}`);
          else matched = c;
        } catch (e) {
          acc.fail(label, (e as Error).message);
        }
      }
      if (hasDisclosed) {
        const err = disclosedErrors(r, matched);
        if (err) acc.fail(label, err);
      }
    }
    if (!acc.checked) {
      acc.notChecked = true;
      acc.notes.push("no content supplied (hash-only records)");
    }
  }
}

const exactKeys = (o: unknown, keys: string[]): o is Record<string, any> =>
  !!o &&
  typeof o === "object" &&
  !Array.isArray(o) &&
  Object.keys(o).length === keys.length &&
  keys.every((k) => k in (o as object));

function anchorError(entry: any): string {
  if (!exactKeys(entry, ["anchor", "anchor_sig", "paths"]))
    return "an anchor entry has exactly anchor, anchor_sig and paths";
  const a = entry.anchor;
  const fields = ["v", "seq", "prev", "root", "size", "created", "keys_hash", "ots", "status", "bitcoin_block"];
  const withTsa = !!a && typeof a === "object" && !Array.isArray(a) && "tsa" in a;
  if (!exactKeys(a, withTsa ? [...fields, "tsa"] : fields)) {
    return "anchor fields are v, seq, prev, root, size, created, keys_hash, ots, status, bitcoin_block, and (spec 1.4) tsa";
  }
  if ("tsa" in a && typeof a.tsa !== "string") return "anchor tsa is not a string";
  if (a.v !== 1 || !isU64(a.seq) || !isU64(a.size) || !validTime(a.created))
    return "anchor v, seq, size or created is invalid";
  if (!(isHex(a.root) && isHex(a.keys_hash) && (a.prev === null || isHex(a.prev))))
    return "anchor root, keys_hash or prev is not a hash";
  if (
    typeof a.ots !== "string" ||
    typeof entry.anchor_sig !== "string" ||
    !(a.bitcoin_block === null || isU64(a.bitcoin_block))
  )
    return "anchor ots, anchor_sig or bitcoin_block is invalid";
  if (
    (a.status !== "pending" && a.status !== "confirmed") ||
    !entry.paths ||
    typeof entry.paths !== "object" ||
    Array.isArray(entry.paths)
  )
    return "anchor status or paths is invalid";
  if (
    !Object.entries(entry.paths).every(
      ([k, p]: [string, any]) =>
        isHex(k) && exactKeys(p, ["index", "path"]) && isU64(p.index) && Array.isArray(p.path) && p.path.every(isHex),
    )
  ) {
    return 'each anchor path is {"index": n, "path": [...]}';
  }
  return "";
}

function otsCheck(a: any, anchorHash: string, headers: BlockRoots | null): Ots {
  const data = base64Decode(a.ots);
  const { digest, height } = otsStatus(data);
  if (digest !== anchorHash) throw new Error("OTS proof is for a different digest than the anchor hash");
  if (a.status === "confirmed" && height === null)
    throw new Error("anchor says confirmed but the proof is still pending");
  if (a.status === "confirmed" && a.bitcoin_block !== null && height !== a.bitcoin_block)
    throw new Error(`anchor says block ${a.bitcoin_block} but the proof attests block ${height}`);
  if (height === null) return ["pending"];
  const attested = blockAttestations(data);
  if (!headers) return ["unchecked", height, "offline"];
  // A header is trusted only when it hashes to its block and meets its own proof of work.
  const roots = new Map<number, [boolean, string]>();
  for (const [h, got] of headers) {
    if (!got[0]) roots.set(h, [false, got[1]]);
    else
      try {
        roots.set(h, [true, checkHeader(got[1].hash, got[1].header)]);
      } catch (e) {
        roots.set(h, [false, (e as Error).message]);
      }
  }
  for (const [h, msg] of attested) {
    const r = roots.get(h);
    if (r && r[0] && r[1] !== msg)
      throw new Error(`the timestamp claims block ${h}, but its Merkle root does not match that block's header`);
  }
  for (const [h] of attested) {
    const r = roots.get(h);
    if (!r) return ["unchecked", height, `block ${h} was not looked up`];
    if (!r[0]) return ["unchecked", height, r[1]];
  }
  return ["confirmed", height];
}

/** A drand quicknet verifier from `@noble/curves`, or null when that dependency is missing
 * (a pruned install); the drand check then says `DRAND_NOT_CHECKED`. */
export async function loadDrandVerifier(): Promise<DrandVerifier | null> {
  let bls: any;
  try {
    bls = (await import("@noble/curves/bls12-381")).bls12_381;
  } catch {
    return null;
  }
  const { sha256 } = await import("@noble/hashes/sha2");
  const DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
  return (d) => {
    try {
      const msg = new Uint8Array(8);
      new DataView(msg.buffer).setBigUint64(0, BigInt(d.round));
      return bls.shortSignatures.verify(d.signature, bls.shortSignatures.hash(sha256(msg), DST), QUICKNET_PUBLIC_KEY);
    } catch {
      return false;
    }
  };
}
