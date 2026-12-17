/**
 * signafAIde: signed, chained records of what your AI agents decided.
 *
 *   import { record } from "signafaide";
 *   const approvePayout = record(async (claimId: string, amount: number) => { ... }, { name: "approve_payout" });
 *
 * Every call writes a `decision` record before the function runs and an `outcome`
 * record after it, signed with the agent's own key and chained in `.signafaide/`.
 * Nothing is sent until a human opts in (`npx signafaide init`, or SIGNAFAIDE_API_KEY);
 * then the records ship in the background. Only hashes leave the machine unless `storeContent`.
 */

import { installNodeCrypto } from "./nodecrypto.js";
import { pinned } from "./pinned.js";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  configure,
  getRecorder,
  type FlushResult,
  type Recorder,
  type RecorderOptions,
  type StopResult,
} from "./runtime.js";
import { parseJson } from "./jcs.js";
import { checkContent, verifySig } from "./crypto.js";
import { plural } from "./plural.js";
import { recordHash, type SignedRecord } from "./records.js";
import type { State } from "./state.js";
import { DEFAULT_TIMESTAMP_URL, lookupTimestamps } from "./timestamps.js";
import { readCertificates } from "./tsa.js";
import { loadContent, plainHttp, readInput } from "./pack-inputs.js";
import {
  DRAND_NOT_CHECKED,
  KeysRequired,
  isLoopbackUrl,
  loadDrandVerifier,
  parseAgentKeys,
  parseHeadFile,
  serviceKeySet,
  timestampHeights,
  verifyLocalState,
  verifyPack,
  type KeyDoc,
  type Report,
} from "./verifier.js";

export * from "./core.js";
export { loadContent } from "./pack-inputs.js";

installNodeCrypto();
export {
  NotRecorded,
  autoDeclareTools,
  declareTools,
  note,
  protect,
  record,
  toJsonable,
  wrapTool,
  wrapTools,
  type DeclareOptions,
  type ProtectOptions,
  type RecordOptions,
  type WrapOptions,
} from "./record.js";
export { notes, onNote, type CallNote, type NoteHandler } from "./notes.js";
export {
  NOTIFY_TOOL_NAMES,
  recipientOrigin,
  wrapNotify,
  type NotifyOptions,
  type RecipientOrigin,
} from "./govuk-notify.js";
export {
  Recorder,
  configure,
  getRecorder,
  recordingDisabled,
  testMode,
  type Blocked,
  type FlushResult,
  type RecorderOptions,
  type StopResult,
} from "./runtime.js";
export { State, StateError, TOOL_SOURCE_MAX_AGE_MS, TOOL_SOURCE_REFRESH_MS } from "./state.js";
export { CheckError, ChecksState, SignafaideBlocked, type ToolInfo } from "./checks-runtime.js";
export {
  MCP_META_KEY,
  ReceiptRefused,
  UsedReceipts,
  argsHash,
  checkReceipt,
  receiptFromMcp,
  receiptGuard,
  requireReceipt,
  verifyReceipt,
  type CheckReceiptPass,
  type RefusalReason,
} from "./receipts.js";
export { textRules, toolVerdict, type MatchedRule } from "./tool-rules.js";
export { callKey, type Idempotency, type IdempotencyOption } from "./calls.js";
export { conditionWords, defaultWords, ruleSetLines, ruleSetWords, ruleWords, type RuleSetWords } from "./words.js";
export { Entry, Replay, loadServiceKeys, replay, type ReplayOptions } from "./replay.js";
export {
  ExperimentReport,
  VerificationFailed,
  compare,
  recordedValue,
  type CompareOptions,
  type ExperimentRow,
} from "./experiments.js";
export {
  DEFAULT_TIMESTAMP_URL,
  blockHeader,
  checkHeader,
  lookupTimestamps,
  rootsFromVector,
  type BlockHeader,
  type BlockRoots,
} from "./timestamps.js";

/**
 * Configure signafAIde (optional). Finds SIGNAFAIDE_API_KEY (env or .env). Without one,
 * records stay local (signed, chained, verifiable in `.signafaide/`) and nothing is sent: it
 * never creates a sandbox. A human opts in with `npx signafaide init` or by setting the key.
 * Never throws when the service is offline: records wait in the outbox.
 */
export async function init(opts: RecorderOptions = {}): Promise<Recorder> {
  const rec = configure(opts);
  const key = rec.apiKey;
  if (!key) return rec;
  try {
    await rec.resolveProject(key);
  } catch (e) {
    // A wrong key or an unreachable witness is a warning, never an exception in the caller's
    // program (records are kept locally until it is fixed).
    if (!(e instanceof Error)) throw e;
    if (!opts.quiet) console.error(`signafaide: ${e.message} Records are kept locally until then.`);
  }
  return rec;
}

/** Ship the outbox now. */
export function flush(timeoutMs?: number): Promise<FlushResult> {
  return getRecorder().flush(timeoutMs);
}

/** A clean stop of this instance (§8): ship everything, then write and ship a signed stop note
 * per agent, so the next instance's start is a clean restart. Call it in the shutdown handler of
 * an ephemeral container. */
export function stop(timeoutMs?: number): Promise<StopResult> {
  return getRecorder().stop(timeoutMs);
}

/** Key, env, agents, last receipts and outbox size. */
export function status() {
  return getRecorder().status();
}

export interface VerifyOptions {
  /** Service keys: a file path, an http(s) URL or the parsed document. Default: fetched from the service. */
  keys?: string | object;
  trustEmbeddedKeys?: boolean;
  /** The customer's agent keys (`signafaide keys export`): a file, URL or the parsed manifest.
   * Default for a pack: this project's own keys in `.signafaide/agents`. */
  agentKeys?: string | object;
  trustEmbeddedAgentKeys?: boolean;
  /** A client's `head.json` (file or parsed). */
  head?: string | object;
  /** Explorer API that confirms public timestamps (default https://mempool.space/api). */
  timestampCheck?: string;
  /** Do not look up public timestamps (they show NOT CHECKED). */
  offline?: boolean;
  /** Content to check: a chain .jsonl file or a folder of them. Default: the local `.signafaide/chain`. */
  content?: string;
  /** Local state: fail (exit 1) when any record has not been co-signed yet, for CI. A BLOCKED
   * chain always fails. */
  failOnPendingSend?: boolean;
  /** Spec 1.4: a file (or its bytes) of PEM or DER certificates, the trust anchors of the RFC 3161
   * tokens on a pack's anchors. No default: without it a token is not checked, never verified. */
  tsaRoots?: string | Uint8Array;
}

/** The signed heads local chains continue after (§8, chains started on an empty disk). */
function chainBases(st: State, chainIds: string[]): Record<string, { head: any; head_sig: string; stop?: any }> {
  const out: Record<string, { head: any; head_sig: string; stop?: any }> = {};
  for (const c of new Set(chainIds)) {
    const b = st.chainBase(c);
    if (b) out[c] = b;
  }
  return out;
}

/** Records `signafaide repair` set aside: their signatures (with the key that signed them),
 * chain links and content hashes still check; they are not co-signed. Failures name the check. */
export function checkHeld(rec: Recorder): {
  records: number;
  segments: number;
  failures: { check: "record_sig" | "chain" | "content"; item: string; message: string }[];
} {
  const keys = new Map(rec.state.agentPublicKeys().map((k) => [k.key_id, k]));
  const failures: { check: "record_sig" | "chain" | "content"; item: string; message: string }[] = [];
  let records = 0;
  const segs = rec.state.heldSegments();
  for (const [chain, file, recs] of segs) {
    let prev: SignedRecord | null = null;
    for (const r of recs) {
      records++;
      const item = `${chain}#${r.envelope.seq} (held, ${path.basename(file)})`;
      const k = keys.get(r.key_id);
      if (!k)
        failures.push({
          check: "record_sig",
          item,
          message: `no key ${r.key_id} for agent ${r.envelope.agent} on this machine`,
        });
      else if (!verifySig(k.public_key, r.draft ? "draft" : "record", recordHash(r), r.sig, k.pq_public_key ?? null))
        failures.push({ check: "record_sig", item, message: "signature does not verify" });
      if (prev && (r.envelope.seq !== prev.envelope.seq + 1 || r.envelope.prev !== recordHash(prev)))
        failures.push({ check: "chain", item, message: "does not follow the held record before it" });
      try {
        const h = checkContent(r.content, r.salt, r.envelope.content_hash);
        if (h)
          failures.push({
            check: "content",
            item,
            message: `content hashes to ${h}, envelope says ${r.envelope.content_hash}`,
          });
      } catch (e) {
        failures.push({ check: "content", item, message: (e as Error).message });
      }
      prev = r;
    }
  }
  return { records, segments: segs.length, failures };
}

/** What the local verify could not check because the records have not reached a witness yet. */
export function notYet(unsent: number, total: number, hasKey: boolean): string[] {
  if (!unsent) return [];
  const what = unsent === total ? `all ${total}` : `${unsent} of ${total}`;
  return [
    `checked here: signatures, chain links and content hashes of ${what} record${total === 1 ? "" : "s"}, using this machine's keys`,
    hasKey
      ? `co-signature, public timestamp: not yet for ${what} (\`signafaide flush\` sends them now, or says why it cannot)`
      : "co-signature, public timestamp: not yet. Run `signafaide init` to send hashes, or self-host (SIGNAFAIDE_URL)",
  ];
}

/**
 * Run the §7 verifier on a pack (path or object) or, with no pack, on the local
 * `.signafaide` state. `String(report)` is one line per check and PASS or FAIL;
 * `report.ok` is the result. Throws `KeysRequired` when no service keys can be had,
 * and a file or JSON error when the pack cannot be read.
 */
export async function verify(pack?: string | object | null, opts: VerifyOptions = {}): Promise<Report> {
  const rec = getRecorder();
  const notes: string[] = [];
  let keys: KeyDoc[] | null = null;
  let revoked: string[] = [];
  let keysPlain = false;
  if (opts.keys !== undefined) {
    ({ keys, revoked } = serviceKeySet(await readInput(opts.keys, "--keys")));
    keysPlain = plainHttp(opts.keys);
    notes.push(`service keys: ${typeof opts.keys === "string" ? opts.keys : "given"}`);
  } else if (pack == null && !Object.keys(rec.state.chainHeads()).length) {
    keys = []; // nothing has been shipped, so nothing needs a service key: no request is made
  } else if (pack == null || !opts.trustEmbeddedKeys) {
    const url = `${rec.url}/.well-known/signafaide-keys.json`;
    if (url.startsWith("http://") && !isLoopbackUrl(url)) {
      throw new KeysRequired(
        `will not fetch service keys over plain http from ${url}: anyone on the network path can alter them; pass --keys <file|https url>`,
      );
    }
    keysPlain = url.startsWith("http://");
    try {
      ({ keys, revoked } = serviceKeySet(
        await rec.client().request("GET", "/.well-known/signafaide-keys.json", { auth: false }),
      ));
      notes.push(`service keys: ${url}${keysPlain ? " (plain http on this machine: not independent)" : ""}`);
    } catch (e) {
      if (pack != null || Object.keys(rec.state.chainHeads()).length) {
        throw new KeysRequired(
          `could not load service keys from ${url} (${(e as Error).message}); pass --keys <file|url>`,
        );
      }
      keys = []; // nothing has been shipped, so nothing needs a service key
    }
  }
  const drand = await loadDrandVerifier();
  let report: Report;
  if (pack == null) {
    const st = rec.state;
    const agentKeys: KeyDoc[] = st.agentPublicKeys().map((k) => ({
      agent: k.agent,
      key_id: k.key_id,
      public_key: k.public_key,
      valid_from: null,
      valid_to: k.retired,
      ...(k.pq_public_key ? { pq_public_key: k.pq_public_key } : {}),
    }));
    const records: any[] = [];
    const chainIds: string[] = [];
    for (const chain of st.chains()) {
      // Drafts (§8) are signed locally too: they are verified like every other record.
      for (const r of st.readAll(chain)) {
        records.push(r);
        chainIds.push(chain);
      }
    }
    report = verifyLocalState(
      { records, chainIds, agentKeys, heads: st.chainHeads(), bases: chainBases(st, chainIds) },
      keys ?? [],
      drand,
      keysPlain,
      [...new Set([...revoked, ...serviceKeySet(pinned.doc).revoked])],
    );
    notes.unshift(`local state: ${st.home}`);
    const unsent = records.filter((r) => !r.receipt).length;
    report.after.push(...notYet(unsent, records.length, !!rec.apiKey));
    const held = checkHeld(rec);
    if (held.segments) {
      for (const f of held.failures) {
        const c = report.check(f.check);
        c.failures.push({ item: f.item, message: f.message });
        c.status = "fail";
      }
      report.after.push(
        `held aside by \`signafaide repair\`: ${plural(held.records, "record")} in ${plural(held.segments, "segment")} (signatures, links and content hashes checked here; not co-signed)`,
      );
    }
    for (const b of rec.diagnose())
      report.blocked.push(`${b.chain}: ${b.reason}; ${plural(b.records, "record")} cannot ship. Next: ${b.next}`);
    if (opts.failOnPendingSend) report.notSent = unsent;
  } else {
    const p = typeof pack === "string" ? parseJson(fs.readFileSync(pack, "utf8")) : pack;
    const chainDir = path.join(rec.state.home, "chain");
    const content = opts.content ?? (fs.existsSync(chainDir) ? chainDir : undefined);
    let agentKeys:
      | { agent: string; key_id: string; public_key: string; valid_from: string; valid_to: string | null }[]
      | null = null;
    if (opts.agentKeys !== undefined) {
      agentKeys = parseAgentKeys(await readInput(opts.agentKeys, "--agent-keys"));
      notes.push(`agent keys: ${typeof opts.agentKeys === "string" ? opts.agentKeys : "given"}`);
    } else if (!opts.trustEmbeddedAgentKeys) {
      const own = rec.state.agentPublicKeys().map((k) => ({
        agent: k.agent,
        key_id: k.key_id,
        public_key: k.public_key,
        valid_from: k.created,
        valid_to: k.retired,
        ...(k.pq_public_key ? { pq_public_key: k.pq_public_key } : {}),
      }));
      if (own.length) {
        agentKeys = own;
        notes.push(`agent keys: this project's own (${path.join(rec.state.home, "agents")})`);
      }
    }
    let heads = opts.head !== undefined ? parseHeadFile(await readInput(opts.head, "--head")) : null;
    if (opts.head === undefined) {
      // This project's own newest signed heads: a pack cut off before them fails.
      const own = parseHeadFile(rec.state.heads());
      if (own.length) {
        heads = own;
        notes.push(`head: this project's own (${path.join(rec.state.home, "head.json")})`);
      }
    }
    const heights = timestampHeights(p);
    const timestamps =
      opts.offline || !heights.length
        ? null
        : await lookupTimestamps(opts.timestampCheck ?? DEFAULT_TIMESTAMP_URL, heights);
    let tsaRoots: Uint8Array[] | null = null;
    if (opts.tsaRoots !== undefined) {
      const data = typeof opts.tsaRoots === "string" ? new Uint8Array(fs.readFileSync(opts.tsaRoots)) : opts.tsaRoots;
      try {
        tsaRoots = readCertificates(data);
      } catch (e) {
        throw new Error(
          `--tsa-roots ${typeof opts.tsaRoots === "string" ? opts.tsaRoots : ""}: ${(e as Error).message}`,
        );
      }
    }
    report = verifyPack(p, keys, {
      tsaRoots,
      trustEmbeddedKeys: opts.trustEmbeddedKeys,
      agentKeys,
      trustEmbeddedAgentKeys: opts.trustEmbeddedAgentKeys,
      heads,
      timestamps,
      contents: content ? loadContent(content) : undefined,
      drand,
      serviceKeysPlainHttp: keysPlain,
      agentKeysPlainHttp: plainHttp(opts.agentKeys),
      // The release's pinned revocations always apply, whatever the keys' source (spec §7):
      // `--trust-embedded-keys` too.
      revokedServiceKeys: [...new Set([...revoked, ...serviceKeySet(pinned.doc).revoked])],
    });
    if (!agentKeys && !opts.trustEmbeddedAgentKeys)
      notes.push(
        "no agent keys: ask the customer for `signafaide keys export -o agent-keys.json` and pass --agent-keys agent-keys.json",
      );
  }
  if (!drand && report.check("drand").checked) notes.push(DRAND_NOT_CHECKED);
  report.notes.unshift(...notes);
  return report;
}
