/**
 * Check receipts (spec 1.3, §12.1): the witness's signed permission for one call, which the
 * program that runs the tool verifies before the tool runs.
 *
 * On the agent's side the SDK hands each allowed strict call its receipt; on the tool's side
 * `requireReceipt` (a wrapper for the tool function), `checkReceipt` (one call) and
 * `receiptGuard` (an MCP server's tool handler) refuse a call that comes without a valid receipt.
 * A receipt exists only for a strict call the witness allowed (or a person approved, §12.2), so it
 * needs strict mode with the witness reachable. Node only.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import * as C from "./checks.js";
import { declaredName } from "./coverage.js";
import { hashJson } from "./crypto.js";
import { SignafaideError } from "./http.js";
import { serviceKeySet } from "./verifier.js";
import PINNED from "../service-keys.json";
import { namedInput, toJsonable } from "./record.js";
import { argsHash, currentReceipt, type CheckReceiptPass } from "./receipt-context.js";
import { currentRecorder } from "./runtime.js";
import { PENDING, State, readEnvFile } from "./state.js";

export { argsHash, currentReceipt, type CheckReceiptPass };

/** How long a check receipt lets its call run (§9 `CHECK_RECEIPT_MS`). */
export const CHECK_RECEIPT_MS = 300_000;
/** How far the tool side's clock may be behind the witness's (§2.2 `MAX_CLOCK_SKEW`). */
export const MAX_CLOCK_SKEW_MS = 300_000;
/** Where an MCP `tools/call` request carries the receipt: `params._meta[MCP_META_KEY]`. */
export const MCP_META_KEY = "uk.co.signafaide/receipt";
/** The reasons a tool side refuses a call, in the order it checks them. */
export const REASONS = [
  "missing",
  "malformed",
  "not_signed",
  "other_project",
  "other_tool",
  "other_agent",
  "other_arguments",
  "expired",
  "reused",
] as const;
export type RefusalReason = (typeof REASONS)[number];

const RECEIPT_KEYS = [
  "v",
  "record_hash",
  "batch_hash",
  "project",
  "env",
  "agent",
  "key_id",
  "tool",
  "args_hash",
  "disclosed",
  "disclosed_hash",
  "issued",
  "expires",
  "approval",
];
const PASS_KEYS = ["check_receipt", "check_receipt_sig", "service_key_id", "args_salt", "disclosed_salt"];

/** The tool side refused a call (§12.1): `code` is `receipt_refused`, `reason` one of `REASONS`. */
export class ReceiptRefused extends SignafaideError {
  override name = "ReceiptRefused";
  constructor(
    message: string,
    readonly reason: RefusalReason,
    readonly tool: string,
  ) {
    super(message, { code: "receipt_refused", status: 0 });
  }
}

const hex = (v: unknown, n: number): boolean => typeof v === "string" && v.length === n && /^[0-9a-f]+$/.test(v);
const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
const sameKeys = (o: Record<string, unknown>, keys: string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => k in o);

/** A protocol time (§1) in ms since the epoch; NaN when it is not one. */
export function timeMs(t: unknown): number {
  return typeof t === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(t) ? Date.parse(t) : NaN;
}

function receiptOk(r: unknown): r is Record<string, any> {
  if (!isObj(r) || !sameKeys(r, RECEIPT_KEYS) || r.v !== 1) return false;
  if (!["record_hash", "batch_hash", "args_hash"].every((k) => hex(r[k], 64))) return false;
  if (!["project", "env", "agent", "tool", "issued", "expires"].every((k) => typeof r[k] === "string")) return false;
  if ((r.env !== "test" && r.env !== "live") || !hex(r.key_id, 16)) return false;
  const d = r.disclosed;
  if (!Array.isArray(d) || d.length > 64 || !d.every((p) => C.pointerOk(p))) return false;
  if ((d.length === 0) !== (r.disclosed_hash === null) || !(r.disclosed_hash === null || hex(r.disclosed_hash, 64)))
    return false;
  if (!(r.approval === null || hex(r.approval, 64))) return false;
  return timeMs(r.expires) - timeMs(r.issued) === CHECK_RECEIPT_MS;
}

const PINNED_SET = serviceKeySet(PINNED as any);

export interface VerifyOptions {
  /** The tool side's own project and env: a receipt for another one is refused (`other_project`). */
  project: string;
  env: string;
  /** The declared name (§2.6) of the tool being called. */
  tool: string;
  /** The arguments the tool is about to run with, as the SDK records them. */
  arguments: unknown;
  /** The agents that may call the tool, when the tool side names them. */
  agents?: readonly string[] | null;
  /** The tool side's clock, in ms since the epoch (now by default). */
  nowMs?: number;
  /** The service keys to verify with: the SDK's pinned keys by default (with their revoked ids). */
  keys?: C.ServiceKey[];
  revoked?: readonly string[];
  /** Whether a receipt for this record was accepted already. */
  seen?: (recordHash: string) => boolean;
}

/** null when the call may run, else the reason it is refused (§12.1, in that order). */
export function verifyReceipt(receipt: unknown, o: VerifyOptions): RefusalReason | null {
  if (receipt === null || receipt === undefined) return "missing";
  if (!isObj(receipt) || !sameKeys(receipt, PASS_KEYS)) return "malformed";
  const r = receipt.check_receipt;
  if (
    !receiptOk(r) ||
    typeof receipt.check_receipt_sig !== "string" ||
    typeof receipt.service_key_id !== "string" ||
    !hex(receipt.args_salt, 32) ||
    !(r.disclosed_hash === null ? receipt.disclosed_salt === null : hex(receipt.disclosed_salt, 32))
  )
    return "malformed";
  const keys = o.keys ?? PINNED_SET.keys;
  const revoked = [...(o.revoked ?? []), ...(o.keys ? [] : PINNED_SET.revoked)];
  if (
    C.keyProblem(
      keys,
      revoked,
      receipt.service_key_id,
      r.issued,
      "check_receipt",
      hashJson(r),
      receipt.check_receipt_sig,
    )
  )
    return "not_signed";
  if (r.project !== o.project || r.env !== o.env) return "other_project";
  if (r.tool !== o.tool) return "other_tool";
  if (o.agents && !o.agents.includes(r.agent)) return "other_agent";
  let same: boolean;
  try {
    same = argsHash(receipt.args_salt, o.arguments) === r.args_hash;
    if (same && r.disclosed_hash !== null) {
      const values: Record<string, unknown> = {};
      for (const p of r.disclosed as string[]) {
        const v = C.resolve(o.arguments, p);
        if (v !== C.ABSENT) values[p] = v;
      }
      same = C.disclosedHash(values, receipt.disclosed_salt as string) === r.disclosed_hash;
    }
  } catch {
    same = false;
  }
  if (!same) return "other_arguments";
  const now = o.nowMs ?? Date.now();
  if (now >= timeMs(r.expires) || now < timeMs(r.issued) - MAX_CLOCK_SKEW_MS) return "expired";
  if (o.seen?.(r.record_hash)) return "reused";
  return null;
}

/** The receipts a tool side accepted, each kept until it expires, so it is used once. With
 * `directory`, every process that serves the tool on this machine shares it: each accepted
 * receipt is a file created exclusively there. */
export class UsedReceipts {
  private mem = new Map<string, number>();
  constructor(readonly directory?: string) {}

  seen = (recordHash: string): boolean =>
    this.mem.has(recordHash) || (!!this.directory && fs.existsSync(path.join(this.directory, recordHash)));

  /** Mark a receipt used; false when another call (or process) took it first. */
  take(recordHash: string, expiresMs: number): boolean {
    const now = Date.now();
    for (const [h, e] of this.mem) if (e <= now) this.mem.delete(h);
    if (this.mem.has(recordHash)) return false;
    if (this.directory) {
      fs.mkdirSync(this.directory, { recursive: true });
      try {
        fs.writeFileSync(path.join(this.directory, recordHash), String(expiresMs), { flag: "wx", mode: 0o600 });
      } catch {
        return false;
      }
      this.sweep(now);
    }
    this.mem.set(recordHash, expiresMs);
    return true;
  }

  private sweep(now: number): void {
    for (const f of fs.readdirSync(this.directory!)) {
      try {
        const p = path.join(this.directory!, f);
        if (Number(fs.readFileSync(p, "utf8") || "0") <= now) fs.unlinkSync(p);
      } catch {
        /* another process swept it */
      }
    }
  }
}

const DEFAULT_USED = new UsedReceipts();

function testMode(): boolean {
  const v = process.env.SIGNAFAIDE_TEST;
  if (v !== undefined) return v !== "" && v !== "0";
  return process.env.VITEST !== undefined || process.env.JEST_WORKER_ID !== undefined;
}

/** The sentence a tool side gives with a refusal (§12.1). */
export function refusalMessage(tool: string, reason: string): string {
  const why: Record<string, string> = {
    missing:
      "the call came without a check receipt (a call with no ruling has none: a strict tool under fail: open whose witness did not answer in time, test mode, or no API key)",
    malformed: "its check receipt is malformed",
    not_signed: "its check receipt is not signed by a service key of the witness",
    other_project: "its check receipt is for another project or env than this tool serves",
    other_tool: "its check receipt is for another tool",
    other_agent: "its check receipt is for an agent this tool does not accept",
    other_arguments: "its check receipt is for other arguments than the call has",
    expired: "its check receipt has expired (a receipt lets its call run for 5 minutes)",
    reused: "its check receipt was already used (a receipt lets one call run)",
  };
  return (
    `${tool} did not run: ${why[reason] ?? "its check receipt was refused"}. This tool runs only when it is called ` +
    "through signafAIde in strict mode, with the witness reachable, which hands it a receipt for each allowed call."
  );
}

/** The project and env this machine's SDK learned for its API key (`SIGNAFAIDE_API_KEY`, from the
 * environment or `.env`), or null while it has not learned them (§12.1: the tool side refuses a
 * receipt for another project or env, so it must know its own). */
export function ownProject(): { project: string; env: string } | null {
  try {
    const rec = currentRecorder(); // the recorder this process already uses, if any (never made here)
    const st = rec ? rec.state : State.discover();
    const key = (
      (rec
        ? rec.rawApiKey
        : process.env.SIGNAFAIDE_API_KEY || readEnvFile(path.join(st.root, ".env")).SIGNAFAIDE_API_KEY) ?? ""
    ).trim();
    const bucket = key ? st.bucket(key) : "";
    if (!bucket || bucket.startsWith(PENDING + "/")) return null;
    const [project, env] = bucket.split("/");
    return { project, env };
  } catch {
    return null;
  }
}

const unknownProject = (tool: string): string =>
  `${tool} did not run: this tool side does not know its own project and env, so it cannot tell a receipt ` +
  "for it from one for another project. Pass project and env (requireReceipt(fn, { project, env })), or run it " +
  "where the SDK has learned the project of SIGNAFAIDE_API_KEY.";

export interface CheckOptions {
  tool: string;
  arguments: unknown;
  agents?: readonly string[] | null;
  /** The tool side's own project and env (default: `ownProject()`). */
  project?: string;
  env?: string;
  keys?: C.ServiceKey[];
  used?: UsedReceipts;
}

/** Verify a receipt for one call and mark it used; throw `ReceiptRefused` otherwise. In test mode
 * (`SIGNAFAIDE_TEST=1`, or under Vitest or Jest) a call with no receipt runs, as strict calls run
 * without a ruling there; a receipt that is present is still verified. */
export function checkReceipt(receipt: unknown, o: CheckOptions): Record<string, any> | null {
  const used = o.used ?? DEFAULT_USED;
  if ((receipt === null || receipt === undefined) && testMode()) return null;
  let { project, env } = o;
  const own = receipt !== null && receipt !== undefined && (!project || !env) ? ownProject() : null;
  if (own) [project, env] = [project || own.project, env || own.env];
  let why = verifyReceipt(receipt, { ...o, project: project ?? "", env: env ?? "", seen: used.seen });
  // The earlier reasons stand; past them, a tool side that does not know its own project refuses
  // every receipt, and says how to name it.
  if (why === "other_project" && (!project || !env)) throw new ReceiptRefused(unknownProject(o.tool), why, o.tool);
  const r = why === null ? (receipt as CheckReceiptPass).check_receipt : null;
  if (r && !used.take(r.record_hash, timeMs(r.expires))) why = "reused";
  if (why !== null) throw new ReceiptRefused(refusalMessage(o.tool, why), why, o.tool);
  return r;
}

/** The receipt an MCP `tools/call` request carries in `params._meta` (§12.1), or null. */
export function receiptFromMcp(params: unknown): CheckReceiptPass | null {
  const meta = isObj(params) ? params._meta : null;
  const r = isObj(meta) ? meta[MCP_META_KEY] : null;
  return isObj(r) ? (r as CheckReceiptPass) : null;
}

export interface RequireReceiptOptions {
  /** The declared name; the function's name by default. */
  tool?: string;
  /** The agents that may call the tool. */
  agents?: readonly string[];
  keys?: C.ServiceKey[];
  /** A directory shared by every process that serves the tool, so a receipt is used once on this
   * machine (several machines behind a load balancer can each accept it once within its 5 minutes). */
  usedDir?: string;
  /** The tool side's own project and env (default: what this machine's SDK learned for its API key). */
  project?: string;
  env?: string;
  /** The names of the positional arguments, as given to `protect` or `record` (`args`). */
  args?: readonly string[];
}

/** Wrap the tool function itself: it runs only with a valid check receipt. The receipt comes from
 * the SDK's own wrapper in the same process (`protect`, `record` in strict mode, `wrapTools`), so
 * put `protect` outside: `protect(requireReceipt(fn))`. The arguments are read as the SDK records
 * them: the first argument of a function of one parameter, else the list of arguments. */
export function requireReceipt<A extends unknown[], R>(
  fn: (...args: A) => R,
  opts: RequireReceiptOptions = {},
): (...args: A) => R {
  const tool = declaredName(opts.tool ?? (fn.name || "tool"));
  const used = opts.usedDir ? new UsedReceipts(opts.usedDir) : DEFAULT_USED;
  const gate = (args: unknown[]): void => {
    checkReceipt(currentReceipt.getStore() ?? null, {
      tool,
      arguments: toJsonable(namedInput(args, opts.args)) ?? null,
      agents: opts.agents ?? null,
      keys: opts.keys,
      used,
      project: opts.project,
      env: opts.env,
    });
  };
  // An async function stays async, so the SDK's wrapper around it can wait for the ruling.
  const wrapped =
    fn.constructor?.name === "AsyncFunction"
      ? async function (this: unknown, ...args: A): Promise<unknown> {
          gate(args);
          return await (fn as any).apply(this, args);
        }
      : function (this: unknown, ...args: A): R {
          gate(args);
          return fn.apply(this, args);
        };
  Object.defineProperty(wrapped, "name", { value: fn.name });
  Object.defineProperty(wrapped, "length", { value: fn.length });
  return wrapped as (...args: A) => R;
}

/** Guard an MCP server's tool handler `(args, extra)`: the call runs only with the receipt its
 * request carries in `_meta` (§12.1). `extra._meta` is where the MCP TypeScript SDK hands a
 * handler the request's `_meta`. */
export function receiptGuard<E extends { _meta?: Record<string, unknown> } | undefined, R>(
  tool: string,
  handler: (args: Record<string, unknown>, extra: E) => R,
  opts: Omit<RequireReceiptOptions, "tool"> = {},
): (args: Record<string, unknown>, extra: E) => R {
  const used = opts.usedDir ? new UsedReceipts(opts.usedDir) : DEFAULT_USED;
  return (args, extra) => {
    checkReceipt(receiptFromMcp({ _meta: extra?._meta }), {
      tool: declaredName(tool),
      arguments: args ?? null,
      agents: opts.agents ?? null,
      keys: opts.keys,
      used,
      project: opts.project,
      env: opts.env,
    });
    return handler(args, extra);
  };
}
