/** Envelopes and signed records (SPEC §2). */

import {
  HEX64,
  SALT_RE,
  b64url,
  b64urlDecode,
  contentHash,
  hashJson,
  keyId,
  newSalt,
  sigShapeOk,
  validPqPublicKey,
  verifySig,
  type SigningKey,
} from "./crypto.js";
import { checksErrors } from "./checks.js";
import { assertPortableNumbers } from "./jcs.js";

export type Kind = "decision" | "outcome" | "note";
export const KINDS: readonly Kind[] = ["decision", "outcome", "note"];
export const ENVELOPE_FIELDS = [
  "v",
  "kind",
  "project",
  "env",
  "agent",
  "seq",
  "prev",
  "time",
  "name",
  "content_hash",
  "ref",
] as const;
/** A draft (§8) is an envelope without project and env, written before the project is known. */
export const DRAFT_FIELDS = ["v", "kind", "agent", "seq", "prev", "time", "name", "content_hash", "ref"] as const;
export const API_KEY_RE = /^sfa_(test|live)_[0-9A-Za-z]{32}$/;
export const AGENT_KEYS_FORMAT = "signafaide-agent-keys/1";
/** The manifest format when any key in it is hybrid (spec 1.2); readers take both. */
export const AGENT_KEYS_FORMAT_2 = "signafaide-agent-keys/2";
/** A record's time may be at most this far after its batch's server_time (§2.2). */
export const MAX_CLOCK_SKEW_MS = 300_000;
/** Spec §9 MAX_RECORD_AGE: the witness refuses a record whose time is more than this before it
 * receives it (`too_old`, §3.1). */
export const MAX_RECORD_AGE_MS = 7 * 86_400_000;
export const AGENT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const KEY_ID_RE = /^[0-9a-f]{16}$/;
const PROJECT_RE = /^prj_[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const sameKeys = (o: unknown, keys: string[]): o is Record<string, any> =>
  !!o &&
  typeof o === "object" &&
  !Array.isArray(o) &&
  Object.keys(o).length === keys.length &&
  keys.every((k) => k in (o as object));
const RECEIPT_FIELDS = [
  "record_hash",
  "index",
  "proof",
  "batch",
  "batch_hash",
  "batch_sig",
  "service_key_id",
  "head",
  "head_sig",
];
/** A receipt's optional fields: the witness's ruling on a strict decision (§3.4, §3.5). */
const RECEIPT_OPTIONAL = ["ruling", "ruling_sig", "ruling_error", "approval", "approval_sig"];
/** A signed record's optional fields besides `receipt`: the content (§2.3) and the values a strict call disclosed (§2.3, §10.4). */
const RECORD_OPTIONAL = ["content", "salt", "disclosed", "disclosed_salt", "args_hash"];
const BATCH_FIELDS = ["v", "project", "env", "seq", "prev", "root", "size", "server_time", "drand"];
const HEAD_FIELDS = ["project", "env", "agent", "seq", "record_hash", "server_time"];
const DRAND_FIELDS = ["chain", "round", "randomness", "signature"];

export interface Envelope {
  v: 1;
  kind: Kind;
  project: string;
  env: "test" | "live";
  agent: string;
  seq: number;
  prev: string | null;
  time: string;
  name: string;
  content_hash: string;
  ref: string | null;
  /** What the tool-call checks of this call found (§2.8); absent when no checks ran. */
  checks?: Record<string, any>;
}

export interface SignedRecord {
  envelope: Envelope;
  key_id: string;
  sig: string;
  /** A draft (§8): the envelope has no project and env yet; `sig` is over domain `draft`. */
  draft?: true;
  store_content?: boolean;
  content?: Record<string, unknown>;
  /** The content's salt (§2.1): kept with the content, sent only with stored content. */
  salt?: string;
  /** The values a strict call disclosed to the witness, by JSON Pointer, and their own salt (§2.3, §10.4). */
  disclosed?: Record<string, unknown>;
  disclosed_salt?: string;
  /** Spec 1.3 (§12.1): the salted hash of a strict call's arguments, sent beside the record. */
  args_hash?: string;
  receipt?: Receipt;
}

export interface Receipt {
  record_hash: string;
  index: number;
  proof: string[];
  batch: Record<string, any>;
  batch_hash: string;
  batch_sig: string;
  service_key_id: string;
  head: Record<string, any>;
  head_sig: string;
  /** The witness's ruling on a strict decision (§3.5), signed over domain `ruling`. */
  ruling?: Record<string, any>;
  ruling_sig?: string;
  /** Why a strict decision has no ruling (`rules_unavailable`); not signed (§3.4). */
  ruling_error?: string;
}

/** Current time as RFC 3339 UTC with milliseconds. */
export function now(): string {
  return new Date().toISOString();
}

/** §2.2 monotonic time: the machine's clock (`wall`), raised to the previous record's time in
 * the chain and to the signing key's valid_from when it reads earlier (an NTP step back, a VM
 * resumed). Returns [time, raised]. When raised, the SDK keeps `wall` in the content's
 * `meta.wall_time`. A chain written this way never goes back in time. */
export function clampTime(wall: string, prev?: string | null, validFrom?: string | null): [string, boolean] {
  let t = Date.parse(wall);
  for (const f of [prev, validFrom]) if (f && validTime(f)) t = Math.max(t, Date.parse(f));
  const out = new Date(t).toISOString();
  return [out, out !== wall];
}

/** `content` with the clock's own reading kept in `meta.wall_time` (when the record's time was raised). */
export function withWallTime(content: Record<string, unknown>, wall: string): Record<string, unknown> {
  const meta = content.meta;
  if (meta === undefined || meta === null) return { ...content, meta: { wall_time: wall } };
  if (typeof meta === "object" && !Array.isArray(meta))
    return { ...content, meta: { ...(meta as object), wall_time: wall } };
  return { ...content, wall_time: wall };
}

export function validTime(s: unknown): boolean {
  // Years 0001 to 9999 (§1): Date accepts year 0000, the protocol does not.
  return (
    typeof s === "string" &&
    TIME_RE.test(s) &&
    !s.startsWith("0000") &&
    !Number.isNaN(Date.parse(s)) &&
    new Date(s).toISOString() === s
  );
}

/** Turn a folder or free-form name into a valid agent id. */
export function agentName(raw: string): string {
  const s = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 64)
    .replace(/-+$/, "");
  return s || "agent";
}

const isInt = (x: unknown): x is number => typeof x === "number" && Number.isInteger(x);
const isHex = (x: unknown): boolean => typeof x === "string" && HEX64.test(x);

/** `prj_` + a 26-character ULID in Crockford base32. */
export function validProjectId(s: unknown): boolean {
  return typeof s === "string" && PROJECT_RE.test(s);
}

/** Schema problems with a receipt (§3.4): exact fields and types; signatures are only
 * checked to be strings (their validity is checks 6 and 8). */
export function receiptErrors(rc: any): string[] {
  if (
    !rc ||
    typeof rc !== "object" ||
    Array.isArray(rc) ||
    !RECEIPT_FIELDS.every((k) => k in rc) ||
    Object.keys(rc).some((k) => !RECEIPT_FIELDS.includes(k) && !RECEIPT_OPTIONAL.includes(k))
  ) {
    return [
      "receipt fields are " +
        [...RECEIPT_FIELDS].sort().join(", ") +
        ", and ruling, ruling_sig and ruling_error when the witness ruled (or could not)",
    ];
  }
  rc = rc as Record<string, any>;
  const errs: string[] = [];
  const { batch: b, head: h } = rc;
  if (!(isHex(rc.record_hash) && isHex(rc.batch_hash) && isInt(rc.index) && rc.index >= 0))
    errs.push("receipt record_hash, batch_hash or index is invalid");
  if (!(Array.isArray(rc.proof) && rc.proof.every(isHex))) errs.push("receipt proof must be a list of hashes");
  if (!["batch_sig", "head_sig", "service_key_id"].every((k) => typeof rc[k] === "string"))
    errs.push("receipt batch_sig, head_sig and service_key_id are strings");
  if (!sameKeys(b, BATCH_FIELDS)) errs.push("batch fields are " + [...BATCH_FIELDS].sort().join(", "));
  else if (
    !(
      b.v === 1 &&
      validProjectId(b.project) &&
      (b.env === "test" || b.env === "live") &&
      isInt(b.seq) &&
      b.seq >= 1 &&
      (b.prev === null || isHex(b.prev)) &&
      isHex(b.root) &&
      isInt(b.size) &&
      b.size >= 1 &&
      validTime(b.server_time)
    )
  )
    errs.push("batch has an invalid value");
  else if (
    b.drand !== null &&
    !(
      sameKeys(b.drand, DRAND_FIELDS) &&
      isInt(b.drand.round) &&
      ["chain", "randomness", "signature"].every((k) => typeof b.drand[k] === "string")
    )
  )
    errs.push("batch drand must be null or {chain, round, randomness, signature}");
  if (!sameKeys(h, HEAD_FIELDS)) errs.push("head fields are " + [...HEAD_FIELDS].sort().join(", "));
  else if (
    !(
      validProjectId(h.project) &&
      (h.env === "test" || h.env === "live") &&
      typeof h.agent === "string" &&
      AGENT_RE.test(h.agent) &&
      isInt(h.seq) &&
      isHex(h.record_hash) &&
      validTime(h.server_time)
    )
  )
    errs.push("head has an invalid value");
  return errs;
}

/** Schema problems with an envelope; empty when valid (§2.2). */
export function envelopeErrors(env: unknown, fields: readonly string[] = ENVELOPE_FIELDS): string[] {
  if (!env || typeof env !== "object" || Array.isArray(env)) return ["envelope is not an object"];
  const e = env as Record<string, unknown>;
  const errs: string[] = [];
  const missing = fields.filter((f) => !(f in e));
  const extra = Object.keys(e)
    .filter((k) => !fields.includes(k) && k !== "checks")
    .sort();
  if (missing.length) errs.push("missing " + missing.join(", "));
  if (extra.length) errs.push("unknown field " + extra.join(", "));
  if (missing.length) return errs;
  if (e.v !== 1) errs.push("v must be 1");
  if (!KINDS.includes(e.kind as Kind)) errs.push("kind must be decision, outcome or note");
  if (fields.includes("project") && !validProjectId(e.project))
    errs.push("project must be prj_ followed by a 26-character ULID");
  if (fields.includes("env") && e.env !== "test" && e.env !== "live") errs.push("env must be test or live");
  if (typeof e.agent !== "string" || !AGENT_RE.test(e.agent))
    errs.push("agent does not match ^[a-z0-9][a-z0-9._-]{0,63}$");
  if (!isInt(e.seq) || e.seq < 1 || e.seq > Number.MAX_SAFE_INTEGER)
    errs.push("seq must be an integer from 1 to 2^53-1");
  else if (e.seq === 1 && e.prev !== null) errs.push("prev must be null when seq = 1");
  else if (e.seq > 1 && !(typeof e.prev === "string" && HEX64.test(e.prev)))
    errs.push("prev must be a record hash when seq > 1");
  if (!validTime(e.time)) errs.push(`time ${JSON.stringify(e.time)} is not RFC 3339 UTC with milliseconds`);
  const nameLen = typeof e.name === "string" ? [...e.name].length : 0;
  if (nameLen < 1 || nameLen > 128) errs.push("name must be 1 to 128 characters");
  if (typeof e.content_hash !== "string" || !HEX64.test(e.content_hash))
    errs.push("content_hash must be 64 lowercase hex");
  if (e.kind === "outcome") {
    if (!(typeof e.ref === "string" && HEX64.test(e.ref)))
      errs.push("ref must be the decision's record hash for an outcome");
  } else if (e.ref !== null) errs.push("ref must be null unless kind is outcome");
  if ("checks" in e) {
    const err = checksErrors(e);
    if (err) errs.push(err + " (spec §2.8)");
  }
  return errs;
}

/** Schema problems with a signed record (§2.3); `receipt` is allowed. */
export function recordErrors(rec: unknown): string[] {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return ["record is not an object"];
  const r = rec as Record<string, unknown>;
  const errs = envelopeErrors(r.envelope);
  const extra = Object.keys(r)
    .filter((k) => !["envelope", "key_id", "sig", "receipt", ...RECORD_OPTIONAL].includes(k))
    .sort();
  if (extra.length) errs.push("unknown record field " + extra.join(", "));
  if ("disclosed_salt" in r && (typeof r.disclosed_salt !== "string" || !SALT_RE.test(r.disclosed_salt)))
    errs.push("disclosed_salt must be 32 lowercase hex");
  if ("args_hash" in r && (typeof r.args_hash !== "string" || !/^[0-9a-f]{64}$/.test(r.args_hash)))
    errs.push("args_hash must be 64 lowercase hex");
  if (typeof r.key_id !== "string" || !KEY_ID_RE.test(r.key_id)) errs.push("key_id must be 16 lowercase hex");
  if (!sigShapeOk(r.sig))
    errs.push("sig must be a base64url Ed25519 signature, or one and a base64url ML-DSA-65 signature joined by '.'");
  if ("content" in r && (!r.content || typeof r.content !== "object" || Array.isArray(r.content)))
    errs.push("content must be a JSON object");
  if ("salt" in r && (typeof r.salt !== "string" || !SALT_RE.test(r.salt))) errs.push("salt must be 32 lowercase hex");
  return errs;
}

export interface RecordFields {
  kind: Kind;
  project: string;
  env: "test" | "live";
  agent: string;
  seq: number;
  prev: string | null;
  name: string;
  content: Record<string, unknown>;
  ref?: string | null;
  time?: string;
  /** The content salt (§2.1); a fresh random one when not given. */
  salt?: string;
  /** What the tool-call checks found (§2.8), signed in the envelope. */
  checks?: Record<string, any>;
  /** The values a strict call discloses to the witness and their own salt (§2.3). */
  disclosed?: Record<string, unknown>;
  disclosedSalt?: string;
  /** Spec 1.3 (§12.1): the salted hash of a strict call's arguments, sent beside the record. */
  argsHash?: string;
}

/** Build and sign `{envelope, key_id, sig, content, salt}`: the content hash is salted (SPEC
 * §2.1). Throws on a bad envelope or on content numbers other implementations could not re-read
 * (SPEC §1). */
export function makeRecord(key: SigningKey, f: RecordFields): SignedRecord {
  assertPortableNumbers(f.content);
  const salt = f.salt ?? newSalt();
  const envelope: Envelope = {
    v: 1,
    kind: f.kind,
    project: f.project,
    env: f.env,
    agent: f.agent,
    seq: f.seq,
    prev: f.prev,
    time: f.time ?? now(),
    name: f.name,
    content_hash: contentHash(f.content, salt),
    ref: f.ref ?? null,
  };
  if (f.checks) envelope.checks = f.checks;
  const errs = envelopeErrors(envelope);
  if (errs.length) throw new Error("invalid record: " + errs.join("; "));
  return withDisclosed(
    { envelope, key_id: key.keyId, sig: key.sign("record", hashJson(envelope)), content: f.content, salt },
    f.disclosed,
    f.disclosedSalt,
    f.argsHash,
  );
}

/** `rec` with the values its strict call disclosed and their own salt (§2.3), when any. */
export function withDisclosed(
  rec: SignedRecord,
  disclosed?: Record<string, unknown>,
  salt?: string,
  argsHash?: string,
): SignedRecord {
  if (disclosed !== undefined && salt !== undefined) {
    rec.disclosed = disclosed;
    rec.disclosed_salt = salt;
  }
  // Spec 1.3 (§12.1): asks the witness for a check receipt.
  if (argsHash !== undefined) rec.args_hash = argsHash;
  return rec;
}

/** The name of the note a new instance writes first when it continues a chain it does not hold
 * (§8, an empty disk): records an earlier instance wrote but had not sent are not in the chain. */
export const INSTANCE_START = "signafaide.instance_start";

/** The name of the note an instance writes last on a clean stop (§8): its outbox was empty, so it
 * had sent every record it wrote. An instance start right after it is a clean restart. */
export const INSTANCE_STOP = "signafaide.instance_stop";

/** The check 4 note (§7) naming the instance starts with no stop note right before them. */
export const INSTANCE_NOTE =
  "a new instance continued the chain, so records an earlier instance wrote but had not sent are not known";

/** The check 4 note (§7) naming the instance starts right after a stop note (clean restarts). */
export const CLEAN_RESTART_NOTE =
  "a new instance continued the chain right after the earlier instance's signed stop note (a clean restart, nothing to warn about)";

/** The content of an instance-start note continuing after the witness's head `seq`/`recordHash`.
 * `afterStop`: the client saw that the head's record is a stop note. */
export function instanceStartContent(seq: number, recordHash: string, afterStop = false): Record<string, unknown> {
  return { continues_after_seq: seq, continues_after: recordHash, earlier_unsent: afterStop ? "none" : "unknown" };
}

/** The content of an instance-stop note written after the record `seq`/`recordHash`. */
export function instanceStopContent(seq: number, recordHash: string): Record<string, unknown> {
  return { stopped_after_seq: seq, stopped_after: recordHash, outbox: "empty" };
}

/** Whether `rec` is a stop note of `agent` whose hash is `hash` (the record a head names). */
export function isStopNote(rec: any, agent: string, hash: string): boolean {
  const e = rec?.envelope;
  if (!e || e.kind !== "note" || e.name !== INSTANCE_STOP || e.agent !== agent) return false;
  try {
    return hashJson(e) === hash;
  } catch {
    return false;
  }
}

export function recordHash(rec: { envelope: unknown }): string {
  return hashJson(rec.envelope);
}

/** The record as sent to the service: content and its salt only when stored there (§2.3). */
export function wireRecord(rec: SignedRecord, storeContent: boolean): SignedRecord {
  const out: SignedRecord = { envelope: rec.envelope, key_id: rec.key_id, sig: rec.sig };
  if (storeContent && rec.content !== undefined) {
    out.content = rec.content;
    if (rec.salt !== undefined) out.salt = rec.salt;
  }
  // The values a strict call disclosed to the witness go with it, whatever the content mode (§2.3, §10.4).
  return withDisclosed(out, rec.disclosed, rec.disclosed_salt, rec.args_hash);
}

/** A draft (§8) for a chain whose project is not known yet (no API key, or the key's project
 * not learned): the envelope without project and env, signed by the agent's key over domain
 * `draft`, so a local chain verifies before anything is sent. `recordHash` of a draft is its
 * draft hash. */
export function makeDraft(
  key: SigningKey,
  f: Omit<RecordFields, "project" | "env">,
  storeContent: boolean,
): SignedRecord {
  assertPortableNumbers(f.content);
  const salt = f.salt ?? newSalt();
  const d: Record<string, unknown> = {
    v: 1,
    kind: f.kind,
    agent: f.agent,
    seq: f.seq,
    prev: f.prev,
    time: f.time ?? now(),
    name: f.name,
    content_hash: contentHash(f.content, salt),
    ref: f.ref ?? null,
  };
  if (f.checks) d.checks = f.checks; // signed with the draft and carried into the record (§2.8)
  const errs = envelopeErrors(d, DRAFT_FIELDS);
  if (errs.length) throw new Error("invalid record: " + errs.join("; "));
  const draft: SignedRecord = {
    draft: true,
    envelope: d as unknown as Envelope,
    key_id: key.keyId,
    sig: key.sign("draft", hashJson(d)),
    content: f.content,
    salt,
    store_content: storeContent,
  };
  return withDisclosed(draft, f.disclosed, f.disclosedSalt, f.argsHash);
}

/** Schema problems with a draft line (§8); empty when valid. */
export function draftErrors(rec: unknown): string[] {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return ["draft is not an object"];
  const r = rec as Record<string, unknown>;
  const errs = envelopeErrors(r.envelope, DRAFT_FIELDS);
  const extra = Object.keys(r)
    .filter(
      (k) =>
        ![
          "draft",
          "envelope",
          "key_id",
          "sig",
          "content",
          "salt",
          "store_content",
          "disclosed",
          "disclosed_salt",
        ].includes(k),
    )
    .sort();
  if (extra.length) errs.push("unknown draft field " + extra.join(", "));
  if (r.draft !== true) errs.push("draft must be true");
  if (typeof r.key_id !== "string" || !KEY_ID_RE.test(r.key_id))
    errs.push("key_id must be 16 lowercase hex (an unsigned draft from an older SDK cannot be verified)");
  if (!sigShapeOk(r.sig))
    errs.push("sig must be a base64url Ed25519 signature, or one and a base64url ML-DSA-65 signature joined by '.'");
  if ("content" in r && (!r.content || typeof r.content !== "object" || Array.isArray(r.content)))
    errs.push("content must be a JSON object");
  if ("salt" in r && (typeof r.salt !== "string" || !SALT_RE.test(r.salt))) errs.push("salt must be 32 lowercase hex");
  if ("store_content" in r && typeof r.store_content !== "boolean") errs.push("store_content must be true or false");
  return errs;
}

/** The signed record for a draft once its project is known (§8). */
export function signDraft(
  key: SigningKey,
  draft: SignedRecord,
  project: string,
  env: "test" | "live",
  prev: string | null,
  ref: string | null,
  seq?: number,
): SignedRecord {
  const d = draft.envelope;
  return makeRecord(key, {
    kind: d.kind,
    project,
    env,
    agent: d.agent,
    seq: seq ?? d.seq,
    prev,
    name: d.name,
    content: draft.content ?? {},
    ref,
    time: d.time,
    salt: draft.salt,
    checks: d.checks,
    disclosed: draft.disclosed,
    disclosedSalt: draft.disclosed_salt,
    argsHash: draft.args_hash,
  });
}

/** A service key (§5) or, with `agent`, a pack's agent key: exact fields, valid times. A pack's agent
 * key may hold `pq_public_key` (1.2, a hybrid key); a service key entry in a keys document never does
 * (its ML-DSA-65 half is in `pq_keys`), except in a key list this SDK already read (`pqOk`). */
export function keyEntryErrors(k: unknown, agent = false, pqOk = false): string[] {
  const fields = ["key_id", "public_key", "valid_from", "valid_to", ...(agent ? ["agent"] : [])];
  if ((agent || pqOk) && k && typeof k === "object" && "pq_public_key" in k) {
    const { pq_public_key, ...rest } = k as Record<string, unknown>;
    if (!validPqPublicKey(pq_public_key))
      return [`key ${String(rest.key_id)}: pq_public_key is not an ML-DSA-65 public key`];
    k = rest;
  }
  if (!sameKeys(k, fields)) return ["key fields are " + [...fields].sort().join(", ")];
  if (!fields.filter((f) => f !== "valid_to").every((f) => typeof k[f] === "string"))
    return ["key fields must be strings"];
  if (!validTime(k.valid_from)) return [`key ${k.key_id}: valid_from is not a time`];
  if (k.valid_to !== null && !validTime(k.valid_to)) return [`key ${k.key_id}: valid_to is not null or a time`];
  return [];
}

/** A §2.4 registration; `pq_public_key` (1.2) only for a hybrid key, so a classical key's
 * registration hashes exactly as before. */
export function registration(
  project: string,
  env: string,
  agent: string,
  publicKey: string,
  validFrom: string,
  pqPublicKey: string | null = null,
): { project: string; env: string; agent: string; public_key: string; valid_from: string; pq_public_key?: string } {
  return {
    project,
    env,
    agent,
    public_key: publicKey,
    valid_from: validFrom,
    ...(pqPublicKey !== null ? { pq_public_key: pqPublicKey } : {}),
  };
}

export interface AgentKeyEntry {
  agent: string;
  key_id: string;
  public_key: string;
  valid_from: string;
  /** When a retired key was retired (the service's time, §2.4); null for a current key. */
  valid_to: string | null;
  sig: string;
  /** The ML-DSA-65 public key of a hybrid key (1.2), covered by the self-signature. */
  pq_public_key?: string;
}

/** A self-signed agent-key manifest entry (§2.5). */
export function manifestEntry(
  agent: string,
  key: SigningKey,
  validFrom: string,
  validTo: string | null = null,
): AgentKeyEntry {
  const e = {
    agent,
    key_id: key.keyId,
    public_key: b64url(key.publicKey),
    valid_from: validFrom,
    valid_to: validTo,
    ...(key.pqPublicKey ? { pq_public_key: b64url(key.pqPublicKey) } : {}),
  };
  return { ...e, sig: key.sign("agent_key", hashJson(e)) };
}

/** `signafaide-agent-keys/2` when any entry is hybrid, else `/1` (written as before 1.2). */
export function manifestFormat(entries: { pq_public_key?: string }[]): string {
  return entries.some((e) => "pq_public_key" in e) ? AGENT_KEYS_FORMAT_2 : AGENT_KEYS_FORMAT;
}

/** An untrusted value in a message: a string as it is, anything else as JSON (never its own toString). */
export function shown(v: unknown): string {
  if (typeof v === "string") return v;
  try {
    return JSON.stringify(v) ?? String(typeof v);
  } catch {
    return typeof v;
  }
}

/** Problems with an agent-key manifest (§2.5), self-signatures included. */
export function manifestErrors(doc: any): string[] {
  if (!sameKeys(doc, ["format", "keys"]) || !Array.isArray(doc.keys))
    return ['agent keys must be {"format": "signafaide-agent-keys/1", "keys": [...]}'];
  if (doc.format !== AGENT_KEYS_FORMAT && doc.format !== AGENT_KEYS_FORMAT_2)
    return [`format is '${shown(doc.format)}', expected '${AGENT_KEYS_FORMAT}' or '${AGENT_KEYS_FORMAT_2}'`];
  const base = ["agent", "key_id", "public_key", "valid_from", "valid_to", "sig"];
  for (const e of doc.keys) {
    if (
      !(sameKeys(e, base) || sameKeys(e, [...base, "pq_public_key"])) ||
      !Object.entries(e).every(([k, v]) => typeof v === "string" || (k === "valid_to" && v === null))
    ) {
      return ["each agent key is {agent, key_id, public_key, valid_from, valid_to, sig, pq_public_key?}"];
    }
    if ("pq_public_key" in e && doc.format === AGENT_KEYS_FORMAT)
      return [`a '${AGENT_KEYS_FORMAT}' manifest holds no ML-DSA-65 keys ('${AGENT_KEYS_FORMAT_2}' does)`];
    if ("pq_public_key" in e && !validPqPublicKey(e.pq_public_key))
      return [`key ${e.key_id}: pq_public_key is not an ML-DSA-65 public key`];
    if (!AGENT_RE.test(e.agent)) return [`agent ${e.agent} is not a valid agent name`];
    try {
      const pk = b64urlDecode(e.public_key);
      if (pk.length !== 32 || keyId(pk) !== e.key_id) return [`key_id ${e.key_id} does not match its public key`];
    } catch {
      return [`key ${e.key_id}: public key is not base64url`];
    }
    if (!validTime(e.valid_from)) return [`key ${e.key_id}: valid_from is not a time`];
    if (e.valid_to !== null && !validTime(e.valid_to)) return [`key ${e.key_id}: valid_to is not null or a time`];
    const signed = {
      agent: e.agent,
      key_id: e.key_id,
      public_key: e.public_key,
      valid_from: e.valid_from,
      valid_to: e.valid_to,
      ...("pq_public_key" in e ? { pq_public_key: e.pq_public_key } : {}),
    };
    if (!verifySig(e.public_key, "agent_key", hashJson(signed), e.sig, e.pq_public_key ?? null))
      return [`the self-signature of key ${e.key_id} for ${e.agent} does not verify`];
  }
  return [];
}
