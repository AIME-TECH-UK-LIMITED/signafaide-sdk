/**
 * Local state in `.signafaide/` (SPEC §8). Node only. Same layout and formats as the Python SDK.
 *
 * A chain is identified by `<project>/<env>/<agent>` (the service chains per project, env
 * and agent). Records written before the project of the API key is known go to
 * `_pending/<key fingerprint>/<agent>` (or `_pending/nokey/<agent>` without a key) and the
 * whole chain moves under its project once a sandbox response or a receipt names it.
 *
 * - `agents/<agent>.key`         private key (JSON with its `created` time, mode 0600); live
 *                                chains use their own key, `agents/live/<agent>.key`
 * - `chain/<chain>.jsonl`        one JCS line per record `{envelope, key_id, sig, content, receipt?}`;
 *                                a shipped chain over SIGNAFAIDE_SEGMENT_BYTES rolls into `<chain>.segments/`
 * - `held/<chain>/<from>-<to>.jsonl` records `signafaide repair` set aside (kept, verifiable)
 * - `blocked.json`               chains the witness refused, with why (status, verify, replay)
 * - `outbox/<chain>/<seq>.json`  signed records not yet accepted by the service
 * - `head.json`                  newest signed head, `{project: {env: {agent: {head, head_sig}}}}`
 * - `tools/<agent>.json`         the tools each source last declared for the agent (§2.6)
 * - `config.json`                coding agent; API key fingerprint -> {project, env}
 * - `sandbox.json`               the sandbox project, its claim link and when it expires unclaimed
 *
 * Writers take a per-chain lock file, so several processes can record for the same agent
 * without forking its chain. Receipts are filled into the trailing chain lines through a
 * journal (`<agent>.jsonl.tail`), so a crash never loses a line.
 */

import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { SigningKey, b64url, b64urlDecode } from "./crypto.js";
import { canonicalize } from "./jcs.js";
import {
  manifestFormat,
  AGENT_RE,
  INSTANCE_START,
  instanceStartContent,
  makeRecord,
  manifestEntry,
  now,
  recordHash,
  signDraft,
  validProjectId,
  validTime,
  wireRecord,
  type AgentKeyEntry,
  type Receipt,
  type SignedRecord,
} from "./records.js";
import { trimSlashes } from "./slashes.js";

const MARKERS = [".git", "pyproject.toml", "package.json"];
/** A shipped chain file larger than this rolls into a sealed segment (SIGNAFAIDE_SEGMENT_BYTES). */
const SEGMENT_BYTES = (): number => Number(process.env.SIGNAFAIDE_SEGMENT_BYTES) || 64 * 1024 * 1024;
/** Which agent key a chain uses: live chains have their own key (§8), everything else the default. */
export type KeyScope = "" | "live";
export const scopeOf = (bucket: string): KeyScope => (bucket.endsWith("/live") ? "live" : "");
/** `SIGNAFAIDE_AGENT_KEY_<NAME>`: an agent's key file content from the environment or a secret store. */
export const agentKeyEnvName = (agent: string, scope: KeyScope = ""): string =>
  `SIGNAFAIDE_AGENT_KEY_${scope ? "LIVE_" : ""}${agent.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
/** A key handed to the SDK (environment, secret store): the key file's JSON fields. */
export interface ProvidedKey {
  private_key: string;
  created: string;
  /** The ML-DSA-65 seed of a hybrid key (spec 1.2). */
  pq_private_key?: string;
}

/** An agent key file (§8): `{agent, key_id, public_key, private_key, created}`, and for a hybrid key
 * (1.2, every key made from then on) also `pq_public_key` and `pq_private_key` (the ML-DSA-65 public
 * key and its 32-byte seed, base64url). */
export type KeyFile = {
  agent: string;
  key_id: string;
  public_key: string;
  private_key: string;
  created: string;
  pq_public_key?: string;
  pq_private_key?: string;
};

export function keyFile(agent: string, key: SigningKey, created: string): KeyFile {
  const pqSeed = key.pqSeed();
  return {
    agent,
    key_id: key.keyId,
    public_key: b64url(key.publicKey),
    private_key: b64url(key.seed()),
    created,
    ...(pqSeed && key.pqPublicKey ? { pq_public_key: b64url(key.pqPublicKey), pq_private_key: b64url(pqSeed) } : {}),
  };
}

/** The signing key of a key file: classical (Ed25519 only, a key made before 1.2) or hybrid. */
export function keyFromFile(doc: { private_key: string; pq_private_key?: unknown }): SigningKey {
  return new SigningKey(
    b64urlDecode(doc.private_key),
    typeof doc.pq_private_key === "string" ? b64urlDecode(doc.pq_private_key) : null,
  );
}
/** Returns an agent's key from a secret store, or undefined to use the key file. */
export type KeyProvider = (agent: string, scope: KeyScope) => ProvidedKey | string | undefined;

/** A file-system error, said plainly: what could not be written, and how to fix it. */
export function fsError(e: unknown, home: string): Error {
  const code = (e as NodeJS.ErrnoException)?.code;
  if (code === "EACCES" || code === "EROFS" || code === "EPERM") {
    return new StateError(
      `cannot write signafAIde's local state in ${home} (${code === "EROFS" ? "read-only file system" : "permission denied"}). ` +
        "Set SIGNAFAIDE_HOME to a writable folder (for example a mounted volume, or /tmp/signafaide on serverless) or SIGNAFAIDE_DISABLED=1 to turn recording off; see https://signafaide.co.uk/docs/production",
    );
  }
  return e as Error;
}
/** A source refreshes its entry in `tools/<agent>.json` at least this often while it runs (§8). */
export const TOOL_SOURCE_REFRESH_MS = 3_600_000;
/** An entry another source has not refreshed for this long is dropped: that source has stopped (§8). */
export const TOOL_SOURCE_MAX_AGE_MS = 86_400_000;
const LOCK_STALE_MS = 10_000;
const LOCK_WAIT_MS = 15_000;
export const PENDING = "_pending";

/** Milliseconds of the machine's monotonic clock (CLOCK_MONOTONIC on Linux, shared by every
 * process since boot; Python's time.monotonic reads the same clock). */
export const monotonicMs = (): number => Number(process.hrtime.bigint() / 1_000_000n);

function bootId(): string {
  try {
    return fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
  } catch {
    return "";
  }
}

/** A lock file's content: `<pid> <boot id> <monotonic seconds>`, so a step of the wall clock
 * never makes a held lock look stale or a stale one look fresh (§8). */
export function lockStamp(): string {
  return `${process.pid} ${bootId() || "-"} ${(monotonicMs() / 1000).toFixed(3)}`;
}

/** How long ago the lock at `p` was taken: by the monotonic clock when it was written on this
 * machine since its last boot, else by the file's modification time. */
export function lockAgeMs(p: string): number {
  let parts: string[] = [];
  try {
    parts = fs.readFileSync(p, "utf8").split(/\s+/).filter(Boolean);
  } catch {
    parts = [];
  }
  const boot = bootId();
  if (parts.length === 3 && boot && parts[1] === boot && Number.isFinite(Number(parts[2])))
    return monotonicMs() - Number(parts[2]) * 1000;
  return Date.now() - fs.statSync(p).mtimeMs;
}

/** Names an API key in config.json without storing it: sha256, first 16 hex. */
export const keyFingerprint = (apiKey: string): string =>
  createHash("sha256").update(apiKey).digest("hex").slice(0, 16);

/** Local state is unusable; the message says how to fix it. */
export class StateError extends Error {
  override name = "StateError";
}

export interface SignedHead {
  head: { project?: string; env?: string; agent: string; seq: number; record_hash: string; server_time: string };
  head_sig: string;
}

/** The witness's head a chain continues after (§8, an empty disk): its seq and record_hash, and
 * the signed head itself, kept in `<chain>.base.json` for the local verify. */
export interface Base {
  seq: number;
  record_hash: string;
  signed?: SignedHead;
  /** The record the head names, when it is the earlier instance's stop note (a clean restart). */
  stop?: { envelope: unknown; key_id: string; sig: string };
}

/** Project root: nearest folder with `.signafaide`, else with .git / pyproject.toml /
 * package.json (below the home folder), else the cwd. */
export function findRoot(start = process.cwd()): string {
  start = path.resolve(start);
  const home = path.resolve(os.homedir());
  const chain: string[] = [];
  for (let d = start; ; d = path.dirname(d)) {
    chain.push(d);
    if (path.dirname(d) === d) break;
  }
  for (const d of chain) if (isDir(path.join(d, ".signafaide"))) return d;
  for (const d of chain) {
    if (d === home || path.dirname(d) === d) break;
    if (MARKERS.some((m) => fs.existsSync(path.join(d, m)))) return d;
  }
  return start;
}

const isDir = (p: string): boolean => {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
};

const sleepSync = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

const pad = (seq: number): string => String(seq).padStart(12, "0");

export class State {
  constructor(
    readonly home: string,
    readonly root: string,
  ) {}

  /** Agent keys from a secret store, before the key files (`RecorderOptions.keyProvider`). */
  keyProvider?: KeyProvider;
  /** Spec 1.2: called when a classical-only key (Ed25519, made before 1.2) is loaded; `given`
   * when it came from a secret store. The recorder sets it. */
  onClassicalKey?: (agent: string, scope: KeyScope, key: SigningKey, given: boolean) => void;

  private loaded(agent: string, scope: KeyScope, key: SigningKey, given: boolean, notify: boolean): SigningKey {
    if (notify && !key.hybrid && this.onClassicalKey) {
      try {
        this.onClassicalKey(agent, scope, key, given);
      } catch {
        // a notice never stops recording
      }
    }
    return key;
  }

  /** `root`: the project folder (default: found from the cwd). */
  static discover(home?: string, root?: string): State {
    root = root ? path.resolve(root) : findRoot();
    home = home || process.env.SIGNAFAIDE_HOME;
    return new State(home ? path.resolve(home) : path.join(root, ".signafaide"), root);
  }

  // --- layout -----------------------------------------------------------------

  /** Create the folders. `.gitignore` is never edited here: only `signafaide init` and
   * `agent setup` do that, so a CI checkout stays clean (§8). */
  ensure(): void {
    try {
      for (const sub of ["agents", "chain", "outbox"]) fs.mkdirSync(path.join(this.home, sub), { recursive: true });
      // Inside the folder itself: nothing in it (agent keys above all) is ever committed, even
      // before `signafaide init` adds the folder to the project's .gitignore (§8).
      const gi = path.join(this.home, ".gitignore");
      if (!fs.existsSync(gi)) atomicWrite(gi, "*\n");
    } catch (e) {
      throw fsError(e, this.home);
    }
  }

  /** Add `.signafaide/` (and `.env` when asked) to the project's .gitignore (init and agent setup only). */
  ignoreInGit(...extra: string[]): void {
    const gi = path.join(this.root, ".gitignore");
    if (this.home === path.join(this.root, ".signafaide")) ensureGitignore(gi, ".signafaide/");
    for (const e of extra) ensureGitignore(gi, e);
  }

  keyDir(scope: KeyScope = ""): string {
    return scope ? path.join(this.home, "agents", scope) : path.join(this.home, "agents");
  }

  keyPath(agent: string, scope: KeyScope = ""): string {
    return path.join(this.keyDir(scope), `${agent}.key`);
  }

  /** The key handed in for this agent (provider, then SIGNAFAIDE_AGENT_KEY_<NAME>), or null. */
  providedKey(agent: string, scope: KeyScope = ""): ProvidedKey | null {
    let v: ProvidedKey | string | undefined = this.keyProvider?.(agent, scope);
    // A live chain looks for SIGNAFAIDE_AGENT_KEY_LIVE_<NAME> first, then the plain name (a
    // deployment usually holds one key, for the env of its one API key).
    if (v === undefined)
      v = process.env[agentKeyEnvName(agent, scope)] || (scope ? process.env[agentKeyEnvName(agent)] : undefined);
    if (v === undefined || v === "") return null;
    let doc: any = v;
    if (typeof v === "string") {
      try {
        doc = JSON.parse(v);
      } catch {
        throw new StateError(
          `${agentKeyEnvName(agent, scope)} must hold the agent's key file (JSON with private_key and created), as \`cat .signafaide/agents/${agent}.key\` shows it`,
        );
      }
    }
    if (
      !doc ||
      typeof doc.private_key !== "string" ||
      !validTime(doc.created) ||
      (doc.agent !== undefined && doc.agent !== agent)
    ) {
      throw new StateError(
        `the key given for agent ${agent} must be the agent's key file: {"agent", "private_key", "created", ...}`,
      );
    }
    return {
      private_key: doc.private_key,
      created: doc.created,
      ...(typeof doc.pq_private_key === "string" ? { pq_private_key: doc.pq_private_key } : {}),
    };
  }

  chainPath(chain: string): string {
    return path.join(this.home, "chain", `${chain}.jsonl`);
  }

  outboxDir(chain: string): string {
    return path.join(this.home, "outbox", chain);
  }

  /** Every local chain id (`<project>/<env>/<agent>` or `_pending/<fp>/<agent>`). */
  chains(): string[] {
    return depth3(path.join(this.home, "chain"))
      .filter((c) => c.endsWith(".jsonl"))
      .map((c) => c.slice(0, -6))
      .sort();
  }

  agents(): string[] {
    const names = new Set<string>(this.chains().map((c) => c.split("/")[2]));
    for (const scope of ["", "live"] as KeyScope[]) {
      for (const f of readdir(this.keyDir(scope))) if (f.endsWith(".key")) names.add(f.slice(0, -4));
      for (const f of readdir(this.retiredDir(scope))) if (f.endsWith(".key")) names.add(f.split(".")[0]);
    }
    for (const k of Object.keys(process.env)) {
      const m = k.match(/^SIGNAFAIDE_AGENT_KEY_(?:LIVE_)?([A-Z0-9_]+)$/);
      if (m && process.env[k]) {
        try {
          const a = JSON.parse(process.env[k]!).agent;
          if (typeof a === "string") names.add(a);
        } catch {
          /* reported when the key is used */
        }
      }
    }
    return [...names].filter((n) => AGENT_RE.test(n)).sort();
  }

  // --- projects -----------------------------------------------------------------

  /** `<project>/<env>` for this API key, or `_pending/<fp>` while its project is unknown. */
  bucket(apiKey: string | undefined | null): string {
    if (!apiKey) return `${PENDING}/nokey`;
    const fp = keyFingerprint(apiKey);
    const p = this.config().projects?.[fp];
    return p && validProjectId(p.project) && (p.env === "test" || p.env === "live")
      ? `${p.project}/${p.env}`
      : `${PENDING}/${fp}`;
  }

  /** Remember an API key's project. The values come from the service, so they are checked
   * before they can name a folder (§8). */
  learnProject(apiKey: string, project: unknown, env: unknown): void {
    if (!validProjectId(project) || (env !== "test" && env !== "live")) {
      throw new StateError(
        `the service named project ${JSON.stringify(project)} env ${JSON.stringify(env)}, which is not a valid project id and env; check SIGNAFAIDE_URL`,
      );
    }
    this.saveConfig({ projects: { ...(this.config().projects ?? {}), [keyFingerprint(apiKey)]: { project, env } } });
  }

  /** Sign every draft chain of bucket `src` into `dst` (`<project>/<env>`) with its outbox
   * (§8), keeping each record's time. Returns the chains left pending, with why: `exists` (that
   * agent already has a chain under `dst`) or the first draft's time when it is before
   * `notBefore` (the service would refuse it, §2.4). */
  adopt(
    src: string,
    dst: string,
    key: (agent: string, firstTime?: string) => SigningKey,
    wire: (r: SignedRecord) => SignedRecord,
    notBefore?: string,
    bases: Record<string, Base> = {},
  ): [string, string][] {
    const [project, env] = dst.split("/") as [string, "test" | "live"];
    const conflicts: [string, string][] = [];
    for (const f of readdir(path.join(this.home, "chain", src))
      .filter((f) => f.endsWith(".jsonl"))
      .sort()) {
      const agent = f.slice(0, -6);
      this.lock(`${src}/${agent}`, () =>
        this.lock(`${dst}/${agent}`, () => {
          const lines = this.lines(`${src}/${agent}`);
          const target = this.chainPath(`${dst}/${agent}`);
          const mapping = this.draftMap(`${dst}/${agent}`);
          const first = lines[0]?.envelope.time;
          const tooOld = !!notBefore && !!first && Date.parse(first) < Date.parse(notBefore);
          if (fs.existsSync(target)) {
            if (lines.length && lines.every((d) => recordHash(d) in mapping))
              fs.unlinkSync(this.chainPath(`${src}/${agent}`));
            else conflicts.push([`${src}/${agent}`, tooOld ? first : "exists"]);
            return;
          }
          if (tooOld) {
            conflicts.push([`${src}/${agent}`, first]);
            return;
          }
          // The service already holds a chain for this agent that is not on this disk (an ephemeral
          // disk lost it): the drafts continue after the service's head instead of conflicting (§8).
          const base = bases[agent];
          let prev: string | null = base ? base.record_hash : null;
          let offset = base ? base.seq : 0;
          const out: [SignedRecord, boolean | undefined][] = [];
          if (base && lines.length) {
            // A new instance continues a chain this disk does not hold: its first record says so,
            // signed, since an earlier instance may have written records it never sent (§8).
            const note = makeRecord(key(agent, first), {
              kind: "note",
              project,
              env,
              agent,
              seq: base.seq + 1,
              prev,
              name: INSTANCE_START,
              content: instanceStartContent(base.seq, base.record_hash, !!base.stop),
              ref: null,
              time: first,
            });
            prev = recordHash(note);
            offset += 1;
            out.push([note, lines[0].store_content]);
          }
          for (const d of lines) {
            if (!d.draft)
              throw new StateError(
                `${this.chainPath(`${src}/${agent}`)} holds a signed record; pending chains hold drafts only. Move it aside and run \`signafaide verify\``,
              );
            const ref = d.envelope.ref;
            const rec: SignedRecord = signDraft(
              key(agent, first),
              d,
              project,
              env,
              prev,
              ref ? (mapping[ref] ?? ref) : null,
              d.envelope.seq + offset,
            );
            mapping[recordHash(d)] = prev = recordHash(rec);
            out.push([rec, d.store_content]);
          }
          fs.mkdirSync(path.dirname(target), { recursive: true });
          writeJson(this.mapPath(`${dst}/${agent}`), mapping);
          // The witness's signed head this chain continues after: the local verify reports the
          // chain as continuing after it instead of missing seq 1..N.
          // With the earlier instance's stop note, when the head names one (a clean restart).
          if (base?.signed)
            writeJson(this.basePath(`${dst}/${agent}`), base.stop ? { ...base.signed, stop: base.stop } : base.signed);
          for (const [rec, store] of out)
            this.writeOutbox(`${dst}/${agent}`, store === undefined ? wire(rec) : wireOf(rec, store));
          atomicWrite(target, out.map(([r]) => canonicalize(r) + "\n").join(""), { sync: true });
          fs.unlinkSync(this.chainPath(`${src}/${agent}`));
        }),
      );
    }
    return conflicts;
  }

  private basePath(chain: string): string {
    return path.join(this.home, "chain", `${chain}.base.json`);
  }

  /** The witness's signed head `chain` continues after, when this machine started it on an
   * empty disk (§8). */
  chainBase(chain: string): (SignedHead & { stop?: Base["stop"] }) | undefined {
    return readJson<SignedHead & { stop?: Base["stop"] }>(this.basePath(chain)) ?? undefined;
  }

  /** The last record of a local chain, or undefined when it is empty. */
  lastRecord(chain: string): SignedRecord | undefined {
    const all = this.readChain(chain);
    return all[all.length - 1];
  }

  private mapPath(chain: string): string {
    return path.join(this.home, "chain", `${chain}.drafts.json`);
  }

  private draftMap(chain: string): Record<string, string> {
    return readJson<Record<string, string>>(this.mapPath(chain)) ?? {};
  }

  /** A ref to a draft that has since been signed points at the signed record. */
  translateRef(chain: string, ref: string | null | undefined): string | null {
    if (!ref) return ref ?? null;
    return this.draftMap(chain)[ref] ?? ref;
  }

  // --- blocked chains, held segments ---------------------------------------------

  /** Chains the witness refused, with why: `{chain: {code, message, at, seq}}` (blocked.json). */
  blocked(): Record<string, { code: string; message: string; at: string; seq: number | null }> {
    return readJson(path.join(this.home, "blocked.json")) ?? {};
  }

  /** Record (or, with null, clear) why the witness refuses a chain. Never throws (read-only disks). */
  setBlocked(chain: string, info: { code: string; message: string; seq: number | null } | null): void {
    try {
      const all = this.blocked();
      if (info === null) {
        if (!(chain in all)) return;
        delete all[chain];
      } else {
        const old = all[chain];
        if (old && old.code === info.code && old.message === info.message && old.seq === info.seq) return;
        all[chain] = { ...info, at: now() };
      }
      writeJson(path.join(this.home, "blocked.json"), all);
    } catch {
      /* status shows it from the next refusal */
    }
  }

  heldDir(chain: string): string {
    return path.join(this.home, "held", chain);
  }

  /** Every held segment: [chain, file, records]. */
  heldSegments(): [string, string, SignedRecord[]][] {
    const out: [string, string, SignedRecord[]][] = [];
    for (const chain of depth3(path.join(this.home, "held"))) {
      for (const f of readdir(this.heldDir(chain))
        .filter((x) => x.endsWith(".jsonl"))
        .sort()) {
        const p = path.join(this.heldDir(chain), f);
        out.push([
          chain,
          p,
          fs
            .readFileSync(p, "utf8")
            .split("\n")
            .filter((l) => l.trim())
            .map((l) => parseLine(p, l)),
        ]);
      }
    }
    return out;
  }

  /** `signafaide repair`: move the chain's records from `fromSeq` to the end (none of them
   * co-signed) into `held/<chain>/<from>-<to>.jsonl`, and drop them from the outbox. The held
   * file is written and flushed before the chain file is cut, so a crash never loses a line. */
  holdTail(chain: string, fromSeq: number): { file: string; records: SignedRecord[] } {
    return this.lock(chain, () => {
      const p = this.chainPath(chain);
      const cut: [number, SignedRecord][] = [];
      for (const item of this.reverse(chain)) {
        if (item[1].envelope.seq < fromSeq) break;
        if (item[1].receipt)
          throw new StateError(
            `${chain} seq ${item[1].envelope.seq} has a receipt: co-signed records are never set aside`,
          );
        cut.push(item);
      }
      cut.reverse();
      if (!cut.length) throw new StateError(`${chain} has no records from seq ${fromSeq}`);
      const recs = cut.map((c) => c[1]);
      const dir = this.heldDir(chain);
      fs.mkdirSync(dir, { recursive: true });
      const file = path.join(dir, `${pad(recs[0].envelope.seq)}-${pad(recs[recs.length - 1].envelope.seq)}.jsonl`);
      atomicWrite(file, recs.map((r) => canonicalize(r) + "\n").join(""), { mode: 0o600, sync: true });
      const cfd = fs.openSync(p, "r+");
      try {
        fs.ftruncateSync(cfd, cut[0][0]);
        fs.fsyncSync(cfd);
      } finally {
        fs.closeSync(cfd);
      }
      this.dropOutbox(
        chain,
        recs.map((r) => r.envelope.seq),
      );
      return { file, records: recs };
    });
  }

  hasDrafts(): boolean {
    return this.chains().some((c) => c.startsWith(PENDING + "/"));
  }

  draftCount(chain: string): number {
    return this.lines(chain).filter((r) => r.draft).length;
  }

  // --- keys -------------------------------------------------------------------

  /** When the key was generated: the `valid_from` sent at registration, so records
   * signed offline before registering still verify (§2.4). */
  keyCreated(agent: string, scope: KeyScope = ""): string | undefined {
    const given = this.providedKey(agent, scope);
    if (given) return given.created;
    try {
      return JSON.parse(fs.readFileSync(this.keyPath(agent, scope), "utf8")).created;
    } catch {
      return undefined;
    }
  }

  retiredDir(scope: KeyScope = ""): string {
    return path.join(this.keyDir(scope), "retired");
  }

  /** [key, created] of the agent's retired keys, newest first. */
  retiredKeys(agent: string, scope: KeyScope = ""): [SigningKey, string][] {
    const out: [SigningKey, string][] = [];
    for (const f of readdir(this.retiredDir(scope))) {
      if (!f.startsWith(agent + ".") || !f.endsWith(".key") || f.split(".").length !== 3) continue;
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(this.retiredDir(scope), f), "utf8"));
        if (doc.agent === agent) out.push([keyFromFile(doc), doc.created]);
      } catch {
        throw new StateError(
          `${path.join(this.retiredDir(scope), f)} is not a valid signafaide key file; restore it from backup`,
        );
      }
    }
    return out.sort((a, b) => (a[1] < b[1] ? 1 : a[1] > b[1] ? -1 : 0));
  }

  /** When the service retired this key (§2.4 rotation), once it said so; null before. */
  retiredAt(agent: string, keyId: string, scope: KeyScope = ""): string | null {
    try {
      const v = JSON.parse(fs.readFileSync(path.join(this.retiredDir(scope), `${agent}.${keyId}.key`), "utf8")).retired;
      return typeof v === "string" && validTime(v) ? v : null;
    } catch {
      return null;
    }
  }

  /** Record the service's retirement time in a retired key's file (kept for keys export). */
  markRetired(agent: string, keyId: string, validTo: string, scope: KeyScope = ""): boolean {
    const p = path.join(this.retiredDir(scope), `${agent}.${keyId}.key`);
    if (!AGENT_RE.test(agent) || !validTime(validTo) || !/^[0-9a-f]{16}$/.test(keyId) || !fs.existsSync(p))
      return false;
    const doc = JSON.parse(fs.readFileSync(p, "utf8"));
    if (doc.retired === validTo) return false;
    doc.retired = validTo;
    atomicWrite(p, canonicalize(doc) + "\n", { mode: 0o600 });
    return true;
  }

  /** Retire the agent's key and make a new one: [old, new]. The next registration is
   * signed by the old key (§2.4 rotation). */
  rotateKey(agent: string, scope: KeyScope = ""): [SigningKey, SigningKey] {
    if (!AGENT_RE.test(agent)) throw new StateError(`agent "${agent}" is invalid`);
    if (this.providedKey(agent, scope)) {
      throw new StateError(
        `agent ${agent}'s key comes from ${agentKeyEnvName(agent, scope)} (or a key provider): make a new key with \`signafaide keys rotate\` on a machine with the key file, store the new file in your secret store, and keep the old one as ${agent}.<key id>.key in .signafaide/agents/${scope ? scope + "/" : ""}retired/`,
      );
    }
    const old = this.loadKey(agent, false, scope, undefined, false);
    if (!old)
      throw new StateError(
        `agent ${agent} has no key to rotate; it gets one with its first record, or make one for a secret store with \`signafaide keys create --agent ${agent} --env ${scope === "live" ? "live" : "test"} --print\``,
      );
    fs.mkdirSync(this.retiredDir(scope), { recursive: true });
    fs.renameSync(this.keyPath(agent, scope), path.join(this.retiredDir(scope), `${agent}.${old.keyId}.key`));
    return [old, this.loadKey(agent, true, scope)];
  }

  /** A new agent key file `{agent, key_id, public_key, private_key, created}` (§8), not
   * written anywhere: `keys create` registers it and prints it for a secret store, or saves it
   * as the agent's key file with `saveKeyFile`. */
  newKeyFile(agent: string): { key: SigningKey; doc: KeyFile } {
    if (!AGENT_RE.test(agent)) throw new StateError(`agent "${agent}" is invalid`);
    const key = SigningKey.generate((n) => new Uint8Array(randomBytes(n)));
    return { key, doc: keyFile(agent, key, now()) };
  }

  /** Write a key file made by `newKeyFile` as the agent's key (mode 0600); never replaces one. */
  saveKeyFile(doc: { agent: string }, scope: KeyScope = ""): string {
    this.ensure();
    const p = this.keyPath(doc.agent, scope);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let made: boolean;
    try {
      made = createOnce(p, canonicalize(doc) + "\n");
    } catch (e) {
      throw fsError(e, this.home);
    }
    if (!made)
      throw new StateError(
        `agent ${doc.agent} already has a key file (${p}); use \`signafaide keys rotate\` to replace it`,
      );
    return p;
  }

  /** Every current and retired agent key: `{agent, key_id, public_key, created, retired}`
   * (`retired`: when the service retired it, or null). */
  agentPublicKeys(): {
    agent: string;
    key_id: string;
    public_key: string;
    created: string;
    retired: string | null;
    pq_public_key?: string;
  }[] {
    const out: {
      agent: string;
      key_id: string;
      public_key: string;
      created: string;
      retired: string | null;
      pq_public_key?: string;
    }[] = [];
    const seen = new Set<string>();
    for (const agent of this.agents()) {
      for (const scope of ["", "live"] as KeyScope[]) {
        const k = this.loadKey(agent, false, scope);
        if (k && !seen.has(k.keyId)) {
          seen.add(k.keyId);
          out.push({
            agent,
            key_id: k.keyId,
            public_key: b64url(k.publicKey),
            created: this.keyCreated(agent, scope) ?? now(),
            retired: null,
            ...(k.pqPublicKey ? { pq_public_key: b64url(k.pqPublicKey) } : {}),
          });
        }
        for (const [rk, created] of this.retiredKeys(agent, scope)) {
          if (seen.has(rk.keyId)) continue;
          seen.add(rk.keyId);
          out.push({
            agent,
            key_id: rk.keyId,
            public_key: b64url(rk.publicKey),
            created,
            retired: this.retiredAt(agent, rk.keyId, scope),
            ...(rk.pqPublicKey ? { pq_public_key: b64url(rk.pqPublicKey) } : {}),
          });
        }
      }
    }
    return out;
  }

  /** The §2.5 manifest of every current and retired key, each entry self-signed. */
  exportAgentKeys(): { format: string; keys: AgentKeyEntry[] } {
    const keys: AgentKeyEntry[] = [];
    const seen = new Set<string>();
    for (const agent of this.agents()) {
      for (const scope of ["", "live"] as KeyScope[]) {
        const k = this.loadKey(agent, false, scope);
        if (k && !seen.has(k.keyId)) {
          seen.add(k.keyId);
          keys.push(manifestEntry(agent, k, this.keyCreated(agent, scope) ?? now()));
        }
        // A retired key carries the time the service retired it, signed by that key (§2.5).
        for (const [rk, created] of this.retiredKeys(agent, scope)) {
          if (seen.has(rk.keyId)) continue;
          seen.add(rk.keyId);
          keys.push(manifestEntry(agent, rk, created, this.retiredAt(agent, rk.keyId, scope)));
        }
      }
    }
    return { format: manifestFormat(keys), keys };
  }

  loadKey(agent: string, create?: true, scope?: KeyScope, createdAt?: string, notify?: boolean): SigningKey;
  loadKey(agent: string, create: boolean, scope?: KeyScope, createdAt?: string, notify?: boolean): SigningKey | null;
  /** `createdAt`: for a key made now to sign records written earlier (drafts signed into a live
   * chain), its creation time, so it is valid from the first of them (§2.4). `notify`: tell
   * `onClassicalKey` about a classical-only key (not while rotating it). */
  loadKey(agent: string, create = true, scope: KeyScope = "", createdAt?: string, notify = true): SigningKey | null {
    const given = this.providedKey(agent, scope);
    if (given) {
      let key: SigningKey;
      try {
        key = keyFromFile(given);
      } catch (e) {
        throw new StateError(
          `the key given for agent ${agent} (${agentKeyEnvName(agent, scope)}) is not a valid key (${(e as Error).message})`,
        );
      }
      return this.loaded(agent, scope, key, true, notify);
    }
    const p = this.keyPath(agent, scope);
    if (!fs.existsSync(p)) {
      if (!create) return null;
      this.ensure();
      const key = SigningKey.generate((n) => new Uint8Array(randomBytes(n)));
      const t = now();
      const doc = keyFile(agent, key, createdAt && validTime(createdAt) && createdAt < t ? createdAt : t);
      let made: boolean;
      try {
        fs.mkdirSync(path.dirname(p), { recursive: true });
        made = createOnce(p, canonicalize(doc) + "\n");
      } catch (e) {
        throw fsError(e, this.home);
      }
      // Another process won the race: use its key, which is whole once it is there.
      return made ? key : this.loadKey(agent, false, scope);
    }
    let key: SigningKey;
    try {
      key = keyFromFile(JSON.parse(fs.readFileSync(p, "utf8")));
    } catch (e) {
      throw new StateError(`${p} is not a valid signafaide key file (${(e as Error).message}); restore it from backup`);
    }
    return this.loaded(agent, scope, key, false, notify);
  }

  // --- locking ----------------------------------------------------------------

  lock<T>(chain: string, fn: () => T): T {
    return this.lockAt(path.join(this.home, "chain", `${chain}.lock`), () => {
      this.recover(chain);
      return fn();
    });
  }

  /** Hold the lock file `p` (§8 chain locks) while `fn` runs. @internal */
  lockAt<T>(p: string, fn: () => T): T {
    try {
      fs.mkdirSync(path.dirname(p), { recursive: true });
    } catch (e) {
      throw fsError(e, this.home);
    }
    const deadline = monotonicMs() + LOCK_WAIT_MS;
    for (;;) {
      try {
        const fd = fs.openSync(p, "wx", 0o600);
        fs.writeSync(fd, lockStamp());
        fs.closeSync(fd);
        break;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw fsError(e, this.home);
        try {
          if (lockAgeMs(p) > LOCK_STALE_MS) {
            fs.unlinkSync(p);
            continue;
          }
        } catch {
          continue;
        }
        if (monotonicMs() > deadline)
          throw new StateError(`${p} is held by another process; delete it if no signafaide process is running`);
        sleepSync(2);
      }
    }
    try {
      return fn();
    } finally {
      try {
        fs.unlinkSync(p);
      } catch {
        /* already gone */
      }
    }
  }

  /** Finish an interrupted receipt rewrite (journal `.tail`). */
  private recover(chain: string): void {
    const file = this.chainPath(chain);
    const journal = file + ".tail";
    if (!fs.existsSync(journal)) return;
    const buf = fs.readFileSync(journal);
    const nl = buf.indexOf(10);
    const offset = Number(buf.subarray(0, nl).toString());
    const fd = fs.openSync(file, "r+");
    try {
      fs.ftruncateSync(fd, offset);
      fs.writeSync(fd, buf.subarray(nl + 1), 0, buf.length - nl - 1, offset);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.unlinkSync(journal);
  }

  // --- chain ------------------------------------------------------------------

  /** [seq, record_hash, time] of the last record in the local chain (the last sealed segment's
   * when the chain file was just rolled), [0, null, null] if empty. */
  tail(chain: string): [number, string | null, string | null] {
    for (const [, rec] of this.reverse(chain)) return [rec.envelope.seq, recordHash(rec), rec.envelope.time];
    const segs = this.segments(chain);
    if (segs.length) {
      const lines = fs
        .readFileSync(segs[segs.length - 1], "utf8")
        .split("\n")
        .filter((l) => l.trim());
      if (lines.length) {
        const rec = parseLine(segs[segs.length - 1], lines[lines.length - 1]);
        return [rec.envelope.seq, recordHash(rec), rec.envelope.time];
      }
    }
    return [0, null, null];
  }

  segmentDir(chain: string): string {
    return path.join(this.home, "chain", `${chain}.segments`);
  }

  /** Sealed segments of a chain, oldest first. */
  segments(chain: string): string[] {
    const d = this.segmentDir(chain);
    return readdir(d)
      .filter((f) => f.endsWith(".jsonl"))
      .sort()
      .map((f) => path.join(d, f));
  }

  /** Roll a large chain file into a sealed segment, under the chain lock. Only a fully shipped
   * file rolls (its last line has a receipt), so receipts are never written into a segment. */
  private maybeRoll(chain: string): void {
    const p = this.chainPath(chain);
    let size = 0;
    try {
      size = fs.statSync(p).size;
    } catch {
      return;
    }
    if (size < SEGMENT_BYTES()) return;
    let last: SignedRecord | undefined;
    for (const [, rec] of this.reverse(chain)) {
      last = rec;
      break;
    }
    if (!last?.receipt) return;
    const firstLine = fs.readFileSync(p, "utf8").split("\n", 1)[0];
    const first = parseLine(p, firstLine);
    fs.mkdirSync(this.segmentDir(chain), { recursive: true });
    fs.renameSync(p, path.join(this.segmentDir(chain), `${pad(first.envelope.seq)}-${pad(last.envelope.seq)}.jsonl`));
    fs.writeFileSync(p, "");
  }

  /** Under the chain lock: build the next record from (seq, prev), append it to the chain
   * and put `wire(record)` in the outbox. Returns null when `stillValid()` is false once
   * the lock is held (the chain was just moved under its project; resolve it again). */
  append(
    chain: string,
    build: (seq: number, prev: string | null, prevTime: string | null) => SignedRecord,
    wire: (r: SignedRecord) => SignedRecord,
    stillValid: () => boolean = () => true,
  ): SignedRecord | null {
    return this.appendRun(chain, [build], wire, stillValid)?.[0] ?? null;
  }

  /** `append` for several records that must follow each other with nothing between them (a tool
   * declaration, §2.6): all of them are built and written under one hold of the chain lock, in
   * one write, so no other writer's record lands inside the run. */
  appendRun(
    chain: string,
    builds: ((seq: number, prev: string | null, prevTime: string | null) => SignedRecord)[],
    wire: (r: SignedRecord) => SignedRecord,
    stillValid: () => boolean = () => true,
  ): SignedRecord[] | null {
    this.ensure();
    return this.lock(chain, () => {
      if (!stillValid()) return null;
      let [seq, prev, prevTime] = this.tail(chain);
      const recs: SignedRecord[] = [];
      for (const build of builds) {
        const rec = build(seq + 1, prev, prevTime);
        recs.push(rec);
        [seq, prev, prevTime] = [rec.envelope.seq, recordHash(rec), rec.envelope.time];
      }
      try {
        fs.appendFileSync(this.chainPath(chain), recs.map((r) => canonicalize(r) + "\n").join(""));
      } catch (e) {
        throw fsError(e, this.home);
      }
      for (const rec of recs) if (!rec.draft) this.writeOutbox(chain, wire(rec)); // a draft ships once it is signed (adopt)
      return recs;
    });
  }

  // --- tool declarations --------------------------------------------------------

  /** `tools/<agent>.json` (§8): the tools each source (the SDK in an application, each gateway)
   * last declared for the agent. */
  toolsPath(agent: string): string {
    return path.join(this.home, "tools", `${agent}.json`);
  }

  /** The tools every source last declared for `agent`: source -> {tool name: recorded}. */
  toolSources(agent: string): Record<string, Record<string, boolean>> {
    return Object.fromEntries(Object.entries(this.toolEntries(agent)).map(([src, e]) => [src, e.tools]));
  }

  /** The entries of `tools/<agent>.json`: source -> when it last declared or refreshed, and its tools. */
  toolEntries(agent: string): Record<string, { at: string; tools: Record<string, boolean> }> {
    const doc = readJson<{ sources?: unknown }>(this.toolsPath(agent));
    const out: Record<string, { at: string; tools: Record<string, boolean> }> = {};
    const sources = doc?.sources;
    if (!sources || typeof sources !== "object" || Array.isArray(sources)) return out;
    for (const [src, entry] of Object.entries(sources as Record<string, any>)) {
      const tools = entry?.tools;
      if (!tools || typeof tools !== "object" || Array.isArray(tools)) continue;
      out[src] = {
        at: typeof entry.at === "string" ? entry.at : "",
        tools: Object.fromEntries(Object.entries(tools).filter(([, v]) => typeof v === "boolean")) as Record<
          string,
          boolean
        >,
      };
    }
    return out;
  }

  /** A source that ends cleanly takes its own entry out of `tools/<agent>.json`, so the next
   * declaration by any source no longer counts its tools (§8). Nothing is written to the chain. */
  releaseToolSource(agent: string, source: string): void {
    const file = this.toolsPath(agent);
    if (!fs.existsSync(file)) return;
    this.lockAt(path.join(this.home, "tools", `${agent}.lock`), () => {
      const entries = this.toolEntries(agent);
      if (!(source in entries)) return;
      delete entries[source];
      writeJson(file, { sources: entries });
    });
  }

  /** Set the tools `source` declares for `agent` and call `write` with the agent's whole tool
   * list: the union over every source, a tool recorded when any source records it (§8). Held
   * under `tools/<agent>.lock`, so two sources never write declarations that miss each other's
   * tools. The source's own entry gets the time `nowMs`; another source's entry not refreshed for
   * `TOOL_SOURCE_MAX_AGE_MS` is dropped (that source has stopped), and `expired` tells `write`
   * whether dropping changed the agent's tool list. The file is updated only when `write` returns. */
  declareTools<T>(
    agent: string,
    source: string,
    tools: Record<string, boolean>,
    write: (all: Record<string, boolean>, expired: boolean) => T,
    nowMs = Date.now(),
  ): T {
    this.ensure();
    const file = this.toolsPath(agent);
    return this.lockAt(path.join(this.home, "tools", `${agent}.lock`), () => {
      const union = (entries: Record<string, { tools: Record<string, boolean> }>): Record<string, boolean> => {
        const all: Record<string, boolean> = {};
        for (const src of Object.keys(entries).sort())
          for (const [name, recorded] of Object.entries(entries[src].tools)) all[name] = all[name] === true || recorded;
        return all;
      };
      const sorted = (all: Record<string, boolean>): string =>
        JSON.stringify(
          Object.keys(all)
            .sort()
            .map((n) => [n, all[n]]),
        );
      const held = { ...this.toolEntries(agent), [source]: { at: new Date(nowMs).toISOString(), tools } };
      const live = Object.fromEntries(
        Object.entries(held).filter(([src, e]) => {
          const at = Date.parse(e.at);
          return src === source || (Number.isFinite(at) && nowMs - at <= TOOL_SOURCE_MAX_AGE_MS);
        }),
      );
      const all = union(live);
      const out = write(all, sorted(all) !== sorted(union(held)));
      try {
        writeJson(file, { sources: live });
      } catch (e) {
        throw fsError(e, this.home);
      }
      return out;
    });
  }

  private writeOutbox(chain: string, rec: SignedRecord): void {
    const d = this.outboxDir(chain);
    fs.mkdirSync(d, { recursive: true });
    atomicWrite(path.join(d, `${pad(rec.envelope.seq)}.json`), canonicalize(rec));
  }

  private lines(chain: string): SignedRecord[] {
    const out: SignedRecord[] = [];
    for (const p of [...this.segments(chain), this.chainPath(chain)]) {
      if (!fs.existsSync(p)) continue;
      for (const l of fs.readFileSync(p, "utf8").split("\n")) if (l.trim()) out.push(parseLine(p, l));
    }
    return out;
  }

  /** Every line of a chain, drafts included (§8). */
  readAll(chain: string): SignedRecord[] {
    return this.lines(chain);
  }

  /** The signed records of a chain (drafts are skipped: they are not signed yet). */
  readChain(chain: string): SignedRecord[] {
    return this.lines(chain).filter((r) => !r.draft);
  }

  /** Lines from the end of the chain file: [offset, record]. */
  *reverse(chain: string): Generator<[number, SignedRecord]> {
    const p = this.chainPath(chain);
    let fd: number;
    try {
      fd = fs.openSync(p, "r");
    } catch {
      return;
    }
    try {
      let pos = fs.fstatSync(fd).size;
      let buf = Buffer.alloc(0);
      while (pos > 0) {
        const n = Math.min(65536, pos);
        pos -= n;
        const chunk = Buffer.alloc(n);
        fs.readSync(fd, chunk, 0, n, pos);
        buf = Buffer.concat([chunk, buf]);
        const parts: Buffer[] = [];
        let start = 0;
        for (let i = buf.indexOf(10); i !== -1; i = buf.indexOf(10, start)) {
          parts.push(buf.subarray(start, i));
          start = i + 1;
        }
        parts.push(buf.subarray(start));
        const head = parts.shift()!;
        let off = pos + head.length + 1;
        const complete: [number, Buffer][] = parts.map((ln) => {
          const item: [number, Buffer] = [off, ln];
          off += ln.length + 1;
          return item;
        });
        buf = Buffer.from(head);
        for (const [o, ln] of complete.reverse()) if (ln.toString().trim()) yield [o, parseLine(p, ln.toString())];
      }
      if (buf.toString().trim()) yield [0, parseLine(p, buf.toString())];
    } finally {
      fs.closeSync(fd);
    }
  }

  /** Fill receipts into the trailing chain lines that lack one. Returns how many were filled. */
  applyReceipts(chain: string, receipts: Map<string, Receipt>): number {
    const p = this.chainPath(chain);
    if (!fs.existsSync(p)) return 0;
    return this.lock(chain, () => {
      const suffix: [number, SignedRecord][] = [];
      for (const item of this.reverse(chain)) {
        if (item[1].receipt) break;
        suffix.push(item);
      }
      suffix.reverse();
      let filled = 0;
      const out = suffix.map(([, rec]) => {
        const r = receipts.get(recordHash(rec));
        if (r) {
          // Spec 1.3 (§12.1): the check receipt and the arguments hash served the call; they are
          // never kept in the chain, so a pack made from it holds neither.
          const { check_receipt: _c, check_receipt_sig: _s, ...kept } = r as Receipt & Record<string, unknown>;
          rec.receipt = kept as Receipt;
          delete rec.args_hash;
          filled++;
        }
        return canonicalize(rec) + "\n";
      });
      if (filled) {
        const journal = p + ".tail";
        atomicWrite(journal, `${suffix[0][0]}\n` + out.join(""), { sync: true });
        this.recover(chain);
        this.maybeRoll(chain);
      }
      return filled;
    });
  }

  /** Re-queue chain records that have neither a receipt nor an outbox file
   * (a crash between the chain write and the outbox write). */
  reconcileOutbox(chain: string, wire: (r: SignedRecord) => SignedRecord): number {
    if (!fs.existsSync(this.chainPath(chain))) return 0;
    return this.lock(chain, () => {
      let n = 0;
      for (const [, rec] of this.reverse(chain)) {
        if (rec.receipt || rec.draft) break;
        if (!fs.existsSync(path.join(this.outboxDir(chain), `${pad(rec.envelope.seq)}.json`))) {
          this.writeOutbox(chain, wire(rec));
          n++;
        }
      }
      return n;
    });
  }

  // --- outbox -----------------------------------------------------------------

  outbox(chain: string, limit = 1000): SignedRecord[] {
    const d = this.outboxDir(chain);
    const out: SignedRecord[] = [];
    for (const f of readdir(d)
      .filter((f) => f.endsWith(".json"))
      .sort()
      .slice(0, limit)) {
      try {
        out.push(JSON.parse(fs.readFileSync(path.join(d, f), "utf8")));
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
    return out;
  }

  dropOutbox(chain: string, seqs: number[]): void {
    for (const s of seqs) fs.rmSync(path.join(this.outboxDir(chain), `${pad(s)}.json`), { force: true });
  }

  /** Chains with records waiting, optionally only those under `prefix` (a bucket). */
  outboxChains(prefix?: string): string[] {
    const d = path.join(this.home, "outbox");
    return depth3(d)
      .filter(
        (c) => readdir(path.join(d, c)).some((f) => f.endsWith(".json")) && (!prefix || c.startsWith(prefix + "/")),
      )
      .sort();
  }

  /** Records waiting: everything, a bucket (`<project>/<env>`) or one chain. */
  outboxSize(prefix?: string): number {
    const d = path.join(this.home, "outbox");
    return depth3(d)
      .filter((c) => !prefix || `${c}/`.startsWith(prefix + "/"))
      .reduce((n, c) => n + readdir(path.join(d, c)).filter((f) => f.endsWith(".json")).length, 0);
  }

  // --- heads, sandbox ---------------------------------------------------------

  /** `{project: {env: {agent: {head, head_sig}}}}`. */
  heads(): Record<string, Record<string, Record<string, SignedHead>>> {
    return readJson(path.join(this.home, "head.json")) ?? {};
  }

  /** The newest signed head per chain id `<project>/<env>/<agent>`. */
  chainHeads(): Record<string, SignedHead> {
    const out: Record<string, SignedHead> = {};
    for (const [p, envs] of Object.entries(this.heads()))
      for (const [e, agents] of Object.entries(envs))
        for (const [a, sh] of Object.entries(agents)) out[`${p}/${e}/${a}`] = sh;
    return out;
  }

  /** Keep the newest head per (project, env, agent). Returns warnings for heads that go
   * backwards (the service showing a shorter chain = truncation). */
  updateHeads(signed: SignedHead[]): string[] {
    const warnings: string[] = [];
    const heads = this.heads();
    for (const sh of signed) {
      const { project = "", env = "", agent } = sh.head ?? ({} as SignedHead["head"]);
      // Names come from the witness or a shared file: never let one name an object's prototype.
      if (project === "__proto__" || env === "__proto__" || agent === "__proto__") continue;
      if (project === "constructor" || env === "constructor" || agent === "constructor") continue;
      if (project === "prototype" || env === "prototype" || agent === "prototype") continue;
      const slot = ((heads[project] ??= {})[env] ??= {});
      const old = slot[agent]?.head;
      if (old && (sh.head.seq ?? 0) < (old.seq ?? 0)) {
        warnings.push(
          `service head for ${agent} went back from seq ${old.seq} to ${sh.head.seq}: keep .signafaide/head.json, it proves truncation`,
        );
        continue;
      }
      slot[agent] = sh;
    }
    writeJson(path.join(this.home, "head.json"), heads);
    if (this.headFile) warnings.push(...this.persistHeads(signed));
    return warnings;
  }

  /** `SIGNAFAIDE_HEAD_FILE` (or `RecorderOptions.headFile`): a copy of the newest signed heads
   * kept outside this folder (a persistent volume, a mounted bucket), in the `head.json` format,
   * so an ephemeral container's heads outlive it. Several processes may share one file: each
   * merges its heads in under `<file>.lock`, keeping the higher seq per chain. */
  headFile?: string;

  private persistHeads(signed: SignedHead[]): string[] {
    const file = this.headFile as string;
    try {
      fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
      return this.lockAt(file + ".lock", () => {
        const doc = readJson<Record<string, Record<string, Record<string, SignedHead>>>>(file) ?? {};
        for (const sh of signed) {
          const { project = "", env = "", agent } = sh.head ?? ({} as SignedHead["head"]);
          // Names come from the witness or a shared file: never let one name an object's prototype.
          if (project === "__proto__" || env === "__proto__" || agent === "__proto__") continue;
          if (project === "constructor" || env === "constructor" || agent === "constructor") continue;
          if (project === "prototype" || env === "prototype" || agent === "prototype") continue;
          const slot = ((doc[project] ??= {})[env] ??= {});
          if ((slot[agent]?.head?.seq ?? 0) <= (sh.head.seq ?? 0)) slot[agent] = sh;
        }
        writeJson(file, doc);
        return [];
      });
    } catch (e) {
      return [`could not write the head file ${file} (SIGNAFAIDE_HEAD_FILE): ${(e as Error).message}`];
    }
  }

  /** `config.json`: settings kept with the project (the coding agent that set it up). */
  config(): { agent?: string; projects?: Record<string, { project: string; env: string }>; upgrade_hint?: string } {
    return readJson(path.join(this.home, "config.json")) ?? {};
  }

  saveConfig(values: Record<string, unknown>): void {
    this.ensure();
    try {
      writeJson(path.join(this.home, "config.json"), { ...this.config(), ...values });
    } catch (e) {
      throw fsError(e, this.home);
    }
  }

  sandbox(): {
    project?: string;
    claim_url?: string;
    free_quota?: number;
    url?: string;
    created?: string;
    terms_url?: string;
    privacy_url?: string;
    claimed?: boolean;
    expires_at?: string;
  } | null {
    return readJson(path.join(this.home, "sandbox.json"));
  }

  saveSandbox(info: object): void {
    this.ensure();
    writeJson(path.join(this.home, "sandbox.json"), info);
  }
}

function parseLine(p: string, line: string): SignedRecord {
  try {
    const rec = JSON.parse(line);
    if (typeof rec.envelope.seq !== "number") throw new Error();
    return rec;
  } catch {
    throw new StateError(`${p} has a damaged line; move that line aside and run \`signafaide verify\``);
  }
}

/** Relative paths three levels below `d` (`a/b/c`); sealed segment folders are not chains. */
function depth3(d: string): string[] {
  return readdir(d).flatMap((a) =>
    readdir(path.join(d, a)).flatMap((b) =>
      readdir(path.join(d, a, b))
        .filter((c) => !c.endsWith(".segments"))
        .map((c) => `${a}/${b}/${c}`),
    ),
  );
}

function readdir(d: string): string[] {
  try {
    return fs.readdirSync(d);
  } catch {
    return [];
  }
}

function readJson<T>(p: string): T | null {
  let text: string;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new StateError(`${p} is not valid JSON; fix or delete it`);
  }
}

/** Write `data` to `p` all at once: into a temp file of a unique name in the same folder (created
 * exclusively; `mode` before the umask), then a rename over `p`. Two writers of the same file
 * (processes, or worker threads) never share a temp file, and a reader sees the old file or the
 * new one, never part of one. `sync`: flush it to disk before the rename. */
export function atomicWrite(p: string, data: string | Uint8Array, opts: { mode?: number; sync?: boolean } = {}): void {
  let tmp = "";
  let fd = -1;
  for (let i = 0; fd < 0; i++) {
    tmp = path.join(path.dirname(p), `.${path.basename(p)}.${randomBytes(8).toString("hex")}.tmp`);
    try {
      fd = fs.openSync(tmp, "wx", opts.mode ?? 0o666);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST" || i >= 100) throw e;
    }
  }
  try {
    try {
      fs.writeSync(fd, typeof data === "string" ? Buffer.from(data) : data);
      if (opts.sync) fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, p);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* already gone */
    }
    throw e;
  }
}

/** Create `p` with `data` unless it exists; false when it does. The file appears whole: it is
 * written under a unique temp name in the same folder, then hard-linked into place, which fails
 * when the name is taken. A reader never sees it empty or half written (a key file another process
 * is still writing). Where hard links are not supported, an exclusive create instead. */
export function createOnce(p: string, data: string, mode = 0o600): boolean {
  const tmp = path.join(path.dirname(p), `.${path.basename(p)}.${randomBytes(8).toString("hex")}.tmp`);
  const fd = fs.openSync(tmp, "wx", mode);
  try {
    try {
      fs.writeSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.linkSync(tmp, p);
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
      let fd2: number;
      try {
        fd2 = fs.openSync(p, "wx", mode);
      } catch (e2) {
        if ((e2 as NodeJS.ErrnoException).code === "EEXIST") return false;
        throw e2;
      }
      try {
        fs.writeSync(fd2, data);
      } finally {
        fs.closeSync(fd2);
      }
      return true;
    }
  } finally {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* already gone */
    }
  }
}

function writeJson(p: string, value: unknown): void {
  const sorted = (v: any): any =>
    Array.isArray(v)
      ? v.map(sorted)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, sorted(v[k])]),
          )
        : v;
  atomicWrite(p, JSON.stringify(sorted(value), null, 2) + "\n");
}

export function ensureGitignore(p: string, entry: string): void {
  const text = fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
  const bare = trimSlashes(entry);
  if (text.split(/\r?\n/).some((l) => trimSlashes(l.trim()) === bare)) return;
  fs.writeFileSync(p, text + (text && !text.endsWith("\n") ? "\n" : "") + entry + "\n");
}

export function readEnvFile(p: string): Record<string, string> {
  const out: Record<string, string> = {};
  let text: string;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch {
    return out;
  }
  for (let line of text.split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    let k = line.slice(0, line.indexOf("=")).trim();
    let v = line.slice(line.indexOf("=") + 1).trim();
    if (k.startsWith("export ")) k = k.slice(7).trim();
    if (v.length >= 2 && v[0] === v[v.length - 1] && (v[0] === '"' || v[0] === "'")) v = v.slice(1, -1);
    out[k] = v;
  }
  return out;
}

/** Append `key=value`; never touches other lines. The file holds a secret, so it is created
 * (and kept) with mode 0600, and a value can never add a line of its own. */
export function appendEnvFile(p: string, key: string, value: string): void {
  if (/[\r\n\0]/.test(value) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key))
    throw new StateError(`refusing to write ${key} to ${p}: the value is not a single line`);
  let link = false;
  try {
    link = fs.lstatSync(p).isSymbolicLink();
  } catch {
    /* does not exist yet */
  }
  if (link) throw new StateError(`refusing to write ${p}: it is a symbolic link`);
  const text = fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
  fs.appendFileSync(p, (text && !text.endsWith("\n") ? "\n" : "") + `${key}=${value}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(p, 0o600);
  } catch {
    /* not ours to change */
  }
}

function wireOf(rec: SignedRecord, store: boolean): SignedRecord {
  return wireRecord(rec, store);
}
