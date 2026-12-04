/**
 * `signafaide gateway -- <command> [args...]`: an MCP stdio proxy that records every tool call
 * that passes through it. The agent's MCP client starts the gateway instead of the MCP server;
 * the gateway starts the server as a child and relays newline-delimited JSON-RPC both ways,
 * unchanged. It understands two methods and nothing else:
 *
 * - a `tools/list` result: the server's tools are declared as the agent's recorded tools
 *   (SPEC §2.6), page by page as the client is shown them, and again when the list changes;
 * - a `tools/call` request: a `decision` is written before the call is forwarded and an
 *   `outcome` when the answer arrives. A call that cannot be recorded is not forwarded.
 *
 * With tool-call checks on (a `signafaide.checks.json`, SPEC §8) it also reads the `initialize`
 * result's `serverInfo` and each tool's description and input schema, for the tool fingerprints,
 * and checks every `tools/call` before forwarding it: a call that may not run is answered with a
 * JSON-RPC error and the server never sees it.
 *
 * It records every call that goes through it. A call the application makes around it is still
 * not recorded, so the deployment has to make the gateway the only route to those tools.
 *
 * Nothing but relayed protocol lines is ever written to stdout; diagnostics go to stderr.
 * No MCP library is used: a line that is not JSON, or any other method, is passed on as it is.
 * With tool-call checks or strict mode on, the server sees only what was checked: a client line
 * that is not a JSON object or array is answered with a JSON-RPC error and never forwarded, and
 * every message forwarded is the gateway's own serialisation of what it parsed, never the
 * client's bytes (another parser could read those bytes as another message).
 */

import { spawn, type ChildProcess } from "node:child_process";
import * as os from "node:os";
import type { Readable, Writable } from "node:stream";
import { CheckError, SignafaideBlocked, callLink, outcomeChecks, refusedContent, type Plan } from "./checks-runtime.js";
import { declaredName } from "./coverage.js";
import { newSalt, sha256Hex } from "./crypto.js";
import { SignafaideError } from "./http.js";
import { toJsonable } from "./record.js";
import { recordHash, type SignedRecord } from "./records.js";
import { configure, recordingDisabled, type Recorder } from "./runtime.js";
import { VERSION } from "./version.js";
import { MCP_META_KEY, argsHash, refusalMessage, verifyReceipt } from "./receipts.js";
import { PENDING } from "./state.js";
import type { CallNote } from "./checks.js";
import { noteLine } from "./notes.js";
import {
  REFUSED_PREFIX,
  RETRY_PREFIX,
  UNKNOWN_PREFIX,
  decisionMeta,
  idempotency as idempotencyConfig,
  providerRef,
  refusedMessage,
  tellWouldRefuse,
  type Begun,
  type CallState,
  type IdempotencyConfig,
  type IdempotencyOption,
} from "./calls.js";

export interface GatewayOptions {
  /** The MCP server to run, and its arguments. */
  command: string;
  args?: string[];
  /** Agent chain name (default: the project folder's name, as everywhere in the SDK). */
  agent?: string;
  /** Put before every recorded tool name, for an agent with several servers (`github.`). */
  namePrefix?: string;
  /** Wait for the witness's receipt before forwarding any call (strict mode). */
  strict?: boolean;
  /** Strict mode for these tools only (the server's own tool names). */
  strictTools?: string[];
  /** Send content to the witness too (default: hash-only). */
  storeContent?: boolean;
  /** Where the client's messages come from, and where the server's go (default: this process's
   * stdin and stdout). Diagnostics go to `stderr`. */
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  /** The server's environment (default: this process's). */
  env?: NodeJS.ProcessEnv;
  /** The recorder to write with (default: a new one for the project in the working directory). */
  recorder?: Recorder;
  /** Pass SIGINT, SIGTERM and SIGHUP on to the server (default true; off when embedded). */
  forwardSignals?: boolean;
  /** How long the server gets to exit after a signal before it is killed (default 5000 ms). */
  killAfterMs?: number;
  /** Spec 1.2: per tool (the server's own name), how its calls' idempotency keys and states are
   * tracked (§2.9; see `RecordOptions.idempotency`). */
  idempotency?: Record<string, IdempotencyOption>;
}

/** The value a receipt pointer reads in an MCP tool result: its `structuredContent` when it has
 * one, else the JSON of its first text item, else the result itself. */
function mcpResult(output: unknown): unknown {
  if (!output || typeof output !== "object") return output;
  const o = output as { structuredContent?: unknown; content?: unknown };
  if (o.structuredContent && typeof o.structuredContent === "object") return o.structuredContent;
  const first = Array.isArray(o.content) ? (o.content[0] as { type?: unknown; text?: unknown }) : undefined;
  if (first?.type === "text" && typeof first.text === "string") {
    try {
      return JSON.parse(first.text);
    } catch {
      return output;
    }
  }
  return output;
}

export interface GatewayResult {
  /** The server's exit code (127 when it could not be started, 126 when not allowed to). */
  code: number;
  /** The signal that ended the server, when one did. */
  signal: NodeJS.Signals | null;
}

/** JSON-RPC error code of the gateway's own answers (the implementation-defined server range). */
export const GATEWAY_ERROR = -32000;
/** JSON-RPC's own codes: the line is not JSON, and the message is not a valid request. */
export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;

type Json = Record<string, any>;
type Route = { forward: true } | { reply: Json } | { drop: true };
const FORWARD: Route = { forward: true };

interface Call {
  key: string;
  /** The tool's name as recorded: prefix, then cut as a declaration holds it (§2.6). */
  name: string;
  decision: SignedRecord;
  /** `waiting`: strict, not forwarded yet. */
  state: "waiting" | "forwarded" | "cancelled";
  /** With tool-call checks: the outcome carries `checks` (§2.8), with the ruling held when the
   * call was forwarded. */
  checked?: boolean;
  ruling?: string;
  /** Notes on the call's arguments (§8 notes), returned with its answer. */
  notes?: CallNote[];
}

interface Listing {
  names: Set<string>;
  complete: boolean;
}

const isObject = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);

/** A JSON-RPC id as a map key: strings and numbers never collide (`"1"` is not `1`). */
function idKey(id: unknown): string | undefined {
  return typeof id === "string" ? `s:${id}` : typeof id === "number" ? `n:${id}` : undefined;
}

function parse(line: Buffer): unknown {
  const text = line.toString("utf8").trim();
  if (!text || (text[0] !== "{" && text[0] !== "[")) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** The text of an MCP tool result (its `text` content blocks), for an error's message. */
function resultText(result: Json): string {
  const parts = Array.isArray(result.content)
    ? result.content
        .filter((c: any) => isObject(c) && c.type === "text" && typeof c.text === "string")
        .map((c: any) => c.text)
    : [];
  return parts.join("\n").slice(0, 2000) || "the tool reported an error";
}

/** The outcome of a call, from the server's answer: the result, or the error in the shape the
 * SDK records a tool that threw (`{error: {type, message}}`). */
export function outcomeContent(answer: Json): Record<string, unknown> {
  if (isObject(answer.error)) {
    return {
      error: toJsonable({
        type: "JsonRpcError",
        message: String(answer.error.message ?? "the server answered with an error"),
        code: answer.error.code ?? null,
      }),
    };
  }
  const result = answer.result;
  if (isObject(result) && result.isError === true)
    return { error: { type: "ToolError", message: resultText(result) }, output: toJsonable(result) };
  return { output: toJsonable(result) ?? null };
}

/** Run the gateway until the server exits. Resolves with the server's exit code or signal. */
export function runGateway(opts: GatewayOptions): Promise<GatewayResult> {
  return new Gateway(opts).run();
}

class Gateway {
  private readonly rec: Recorder;
  private readonly input: Readable;
  private readonly out: Writable;
  private readonly err: Writable;
  private readonly prefix: string;
  private readonly source: string;
  private readonly strictTools: Set<string>;
  private readonly off = recordingDisabled();
  private child!: ChildProcess;
  /** Client-to-server `tools/call` requests waiting for their answer, by id. Server-to-client
   * requests have ids of their own and are never looked up here. */
  private calls = new Map<string, Call>();
  /** Client-to-server `tools/list` requests waiting for their answer, by id. */
  private lists = new Map<string, Listing>();
  /** Client-to-server `initialize` requests waiting for their answer, by id. */
  private inits = new Set<string>();
  /** The server's `serverInfo` and what the client was shown of each tool (§11.1). */
  private serverInfo: { name?: unknown; version?: unknown } | null = null;
  private toolInfo = new Map<string, { description: string; inputSchema: unknown; definition: unknown }>();
  /** Why the session was refused (the server's instructions hold hidden instructions, §8). */
  private refused: string | null = null;
  /** The listing the client is paging through, and the tools of the last one it finished. */
  private listing: Listing | null = null;
  private shown: Set<string> | null = null;
  /** Answers held for a client batch whose other entries went on to the server, by their ids. */
  private held = new Map<string, { replies: Json[] }>();
  /** Strict calls waiting for the witness. */
  private waiting = new Set<Promise<void>>();
  /** The shown tools changed since they were last declared. */
  private undeclared = false;
  private toldDeclare = false;
  private done = false;

  /** Idempotency keys and call states per tool (§2.9), and tracked calls by decision hash. */
  private readonly idem = new Map<string, IdempotencyConfig>();
  private readonly begun = new Map<string, Begun>();

  constructor(private readonly opts: GatewayOptions) {
    this.input = opts.stdin ?? process.stdin;
    this.out = opts.stdout ?? process.stdout;
    this.err = opts.stderr ?? process.stderr;
    this.prefix = opts.namePrefix ?? "";
    this.strictTools = new Set(opts.strictTools ?? []);
    for (const [t, o] of Object.entries(opts.idempotency ?? {})) {
      const cfg = idempotencyConfig(o);
      if (cfg) this.idem.set(t, cfg);
    }
    // One entry per gateway in the agent's tool list (§8 tools/<agent>.json): its prefix, or
    // else its command line, so two servers of one agent never replace each other's tools.
    this.source = `gateway:${this.prefix || sha256Hex(new TextEncoder().encode([opts.command, ...(opts.args ?? [])].join("\0"))).slice(0, 8)}`;
    this.rec = opts.recorder ?? configure({ via: "gateway", storeContent: opts.storeContent });
  }

  /** Which server this is, for the tools' local approvals: its `serverInfo.name`, or else the
   * upstream command with a short hash of its arguments (never the arguments themselves). */
  private serverId(): string {
    const n = this.serverInfo?.name;
    if (typeof n === "string" && n) return n;
    return `${this.opts.command}#${sha256Hex(new TextEncoder().encode([this.opts.command, ...(this.opts.args ?? [])].join("\0"))).slice(0, 8)}`;
  }

  private diag(msg: string): void {
    this.err.write(`signafaide gateway: ${msg}\n`);
  }

  // --- relay --------------------------------------------------------------------------

  private toServer(data: Buffer | string): void {
    const stdin = this.child.stdin;
    if (!stdin || stdin.destroyed || stdin.writableEnded) return;
    if (!stdin.write(data)) {
      this.input.pause();
      stdin.once("drain", () => this.input.resume());
    }
  }

  private toClient(data: Buffer | string): void {
    if (!this.out.write(data)) {
      this.child.stdout?.pause();
      this.out.once("drain", () => this.child.stdout?.resume());
    }
  }

  private send(v: Route, original: Buffer): void {
    if ("forward" in v) this.toServer(Buffer.concat([original, NL]));
    else if ("reply" in v) this.toClient(JSON.stringify(v.reply) + "\n");
  }

  /** Tool-call checks or strict mode are on: the server must see exactly what was checked. */
  private guarded(): boolean {
    return (
      !!this.opts.strict ||
      this.strictTools.size > 0 ||
      this.rec.checks.enabled() ||
      this.rec.checks.consoleProtectsAny()
    );
  }

  private error(id: unknown, message: string, code: string, extra: Json = {}): Json {
    return {
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code: GATEWAY_ERROR, message, data: { signafaide: code, ...extra } },
    };
  }

  /** The answer to a call the tool-call checks did not let run (§8 gateway): the check, the rule,
   * the rule set version and the fields to disclose, never a value. */
  private checkError(id: unknown, err: CheckError): Json {
    const data: Json = {};
    if (err.check) data.check = err.check;
    if (err.rule) data.rule = err.rule;
    if (err.rulesVersion !== undefined) data.rules_version = err.rulesVersion;
    if (err.missing.length) data.missing = err.missing;
    return this.error(id, `signafaide gateway: ${err.message}`, err.code, data);
  }

  // --- client to server -----------------------------------------------------------------

  private fromClient(line: Buffer): void {
    if (this.off) return this.toServer(Buffer.concat([line, NL]));
    const msg = parse(line);
    const guarded = this.guarded();
    if (msg === undefined) {
      // A line that is not a JSON object or array: passed on as it is, unless what reaches the
      // server must be checked first. Then it is answered, since the server's parser might read
      // a call in it that this one did not (`NaN`, a comment, another line break).
      if (!guarded || !line.toString("utf8").trim()) return this.toServer(Buffer.concat([line, NL]));
      return this.unreadable(line);
    }
    // What the server is sent: with checks or strict mode on, the message as parsed here.
    const wire = guarded ? Buffer.from(JSON.stringify(msg), "utf8") : line;
    if (Array.isArray(msg)) return this.clientBatch(msg, wire, guarded);
    const v = this.clientMessage(msg);
    if (v instanceof Promise) this.later(v.then((got) => this.send(got, wire)));
    else this.send(v, wire);
  }

  /** A client line that is not a JSON object or array, with checks or strict mode on: a JSON-RPC
   * parse error (or invalid request, for JSON that is not a message), never forwarded. */
  private unreadable(line: Buffer): void {
    let json = true;
    try {
      JSON.parse(line.toString("utf8"));
    } catch {
      json = false;
    }
    const why = json ? "the message is not a JSON-RPC request object or batch" : "the line is not valid JSON";
    this.diag(`a client line was not forwarded: ${why}`);
    this.toClient(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: json ? INVALID_REQUEST : PARSE_ERROR,
          message: `signafaide gateway: ${why}; it was not forwarded`,
          data: { signafaide: json ? "invalid_request" : "parse_error" },
        },
      }) + "\n",
    );
  }

  /** Keep a strict call's wait, so the server's stdin is not closed under it. */
  private later(p: Promise<void>): void {
    const tracked = p.catch((e) => this.diag(`${(e as Error).message}`)).finally(() => this.waiting.delete(tracked));
    this.waiting.add(tracked);
  }

  /** A batch: each entry is judged like a single message. Entries that may not run are taken
   * out and answered here; their answers travel with the server's answer to the rest. */
  private clientBatch(msgs: unknown[], line: Buffer, guarded = false): void {
    const routes = msgs.map((m) => this.clientMessage(m));
    const finish = (vs: Route[]): void => {
      const forward = msgs.filter((_, i) => "forward" in vs[i]);
      const replies = vs.flatMap((v) => ("reply" in v ? [v.reply] : []));
      if (forward.length === msgs.length && !guarded) return this.toServer(Buffer.concat([line, NL]));
      if (forward.length === msgs.length) return this.toServer(JSON.stringify(forward) + "\n");
      if (forward.length) this.toServer(JSON.stringify(forward) + "\n");
      if (!replies.length) return;
      const answered = forward.flatMap((m) =>
        isObject(m) && typeof m.method === "string" && idKey(m.id) !== undefined ? [idKey(m.id)!] : [],
      );
      if (!answered.length) return this.toClient(JSON.stringify(replies) + "\n");
      const group = { replies };
      for (const k of answered) this.held.set(k, group);
    };
    if (routes.some((v) => v instanceof Promise)) this.later(Promise.all(routes).then(finish));
    else finish(routes as Route[]);
  }

  private clientMessage(msg: unknown): Route | Promise<Route> {
    // No method: an answer to a request the server made (sampling, roots). Not ours to read.
    if (!isObject(msg) || typeof msg.method !== "string") return FORWARD;
    const key = idKey(msg.id);
    // The session was refused: nothing more reaches the server.
    if (this.refused) return "id" in msg ? { reply: this.refusal(msg.id) } : { drop: true };
    if (msg.method === "tools/list" && key !== undefined) {
      // No cursor: the client starts a new listing. A cursor continues the one it is paging through.
      const cursor = isObject(msg.params) ? msg.params.cursor : undefined;
      if (typeof cursor !== "string" || !cursor || !this.listing) this.listing = { names: new Set(), complete: false };
      this.lists.set(key, this.listing);
    } else if (msg.method === "initialize" && key !== undefined) {
      this.inits.add(key);
    } else if (msg.method === "notifications/cancelled") {
      this.cancelled(isObject(msg.params) ? msg.params : {});
    } else if (msg.method === "tools/call") {
      return this.call(msg, key);
    }
    return FORWARD;
  }

  private call(msg: Json, key: string | undefined): Route | Promise<Route> {
    const params = isObject(msg.params) ? msg.params : {};
    const tool = params.name;
    // Nothing to name a record with: the server refuses such a call itself.
    if (typeof tool !== "string" || !tool) return FORWARD;
    const full = this.prefix + tool;
    const name = declaredName(full);
    // §8 (SDK 0.5.2): while no rule set version is held, the first call waits for the first fetch
    // (at most RULES_START_WAIT_MS), so a tool protected from the console is protected from it.
    const wait = this.rec.checks.startWait();
    if (wait) return wait.then(() => this.call(msg, key));
    // The declaration covers every tool the client has been shown before its first call.
    this.declareShown();
    const meta: Record<string, unknown> = { sdk: `signafaide-js/${VERSION}`, gateway: true };
    if (name !== tool) meta.tool = tool; // the server's own name, when a prefix or a cut changed it
    const strictCode = !!this.opts.strict || this.strictTools.has(tool);
    const checksOn = this.rec.checks.enabled(false, name);
    if (!checksOn)
      this.rec.checks.observeConsole(
        name,
        false,
        this.rec.checks.heldRules()?.version ?? null,
        strictCode ? ["code"] : [],
      );
    // A strict call needs an id to be answered by: one that is not a string or a number cannot
    // be tracked while it waits for its receipt, so it is refused as an invalid request.
    if (strictCode && !checksOn && key === undefined && "id" in msg) {
      this.diag(`${tool} was not run: the id of a protected call must be a string or a number`);
      return {
        reply: {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: INVALID_REQUEST,
            message: `signafaide gateway: ${tool} was not run: the id of a protected call must be a string or a number`,
            data: { signafaide: "invalid_request" },
          },
        },
      };
    }
    let plan: Plan | null = null;
    if (checksOn) {
      try {
        const info = this.toolInfo.get(tool);
        plan = this.rec.checks.plan(
          {
            name: tool,
            description: info?.description ?? "",
            inputSchema: info?.inputSchema ?? null,
            serverInfo: this.serverInfo,
            server: this.serverId(),
            definition: info?.definition,
            others: [...this.toolInfo.keys()].filter((n) => n !== tool),
          },
          this.opts.agent || this.rec.defaultAgent,
          toJsonable(params.arguments) ?? null,
          { strictCode, callId: msg.id, declared: name },
        );
      } catch (e) {
        // An invalid checks file with no good version in force: every checked call fails (`state`).
        const err = e instanceof CheckError ? e : new CheckError((e as Error).message, "state");
        this.diag(`${tool} was not run: ${err.message}`);
        return key === undefined ? { drop: true } : { reply: this.checkError(msg.id, err) };
      }
    }
    // Where a strict call's protection comes from (§8, SDK 0.5.2).
    if (plan?.strict && plan.protectedBy.length) meta.protected_by = plan.protectedBy;
    else if (!plan && strictCode) meta.protected_by = ["code"];
    // Spec 1.2 §2.9: the call's idempotency key; the On retry rule refuses a retry here, unforwarded.
    let b: Begun | null = null;
    const cfg = this.idem.get(tool);
    if (cfg) {
      b = this.rec.calls.begin(
        name,
        this.opts.agent || this.rec.defaultAgent,
        toJsonable(params.arguments) ?? null,
        cfg,
      );
      if (b.wouldRefuse && cfg.on && b.earlier) {
        const message = refusedMessage(tool, b);
        try {
          this.rec.write(
            "note",
            REFUSED_PREFIX + b.earlier.decision,
            { tool: name, idempotency_key: b.key, earlier: b.earlier.decision, earlier_state: b.earlier.state },
            { agent: this.opts.agent, storeContent: this.opts.storeContent },
          );
        } catch (e) {
          this.diag(`could not write the refused-retry note of ${tool}: ${(e as Error).message}`);
        }
        this.diag(message);
        return key === undefined
          ? { drop: true }
          : {
              reply: this.checkError(
                msg.id,
                new SignafaideBlocked(message, "blocked", { tool: name, ruledBy: "client", check: "retry" }),
              ),
            };
      }
      meta.call = decisionMeta(b);
    }
    let decision: SignedRecord;
    try {
      const content = { input: toJsonable(params.arguments) ?? null, meta } as Record<string, unknown>;
      const extra: Record<string, unknown> = plan
        ? { checks: plan.checks, disclosed: plan.disclosed, disclosedSalt: plan.disclosedSalt }
        : {};
      if (plan?.strict && plan.checks.result !== "block") {
        // Spec 1.3 (§12.1): the salted hash of the arguments asks the witness for a check receipt.
        plan.argsSalt = newSalt();
        plan.argsHash = argsHash(plan.argsSalt, content.input);
        extra.argsHash = plan.argsHash;
      }
      decision = this.rec.write("decision", name, content, {
        agent: this.opts.agent,
        storeContent: this.opts.storeContent,
        ...extra,
      });
    } catch (e) {
      // Fail closed: a call that cannot be recorded is not run.
      const why = (e as Error).message;
      this.diag(`${tool} was not run because the call could not be recorded: ${why}`);
      return key === undefined
        ? { drop: true }
        : {
            reply: this.error(
              msg.id,
              `signafaide gateway: ${tool} was not run because the call could not be recorded: ${why}`,
              "not_written",
            ),
          };
    }
    if (b) this.tracked(decision, b, tool);
    if (plan) return this.checked(msg, key, name, decision, plan);
    if (key === undefined) {
      // A notification: no answer will come, so no outcome. A strict one still waits for its receipt.
      if (!strictCode || this.rec.test) return FORWARD;
      return this.rec.ensureReceipt(decision).then(
        () => FORWARD,
        (e) => {
          this.rec.noteStrictRefused(
            name,
            e instanceof SignafaideError ? e : new SignafaideError((e as Error).message),
          );
          return { drop: true } as Route;
        },
      );
    }
    const old = this.calls.get(key);
    if (old && old.state !== "cancelled")
      this.outcome(old, {
        error: { type: "NoAnswer", message: "the client used this request id again before the server answered" },
      });
    const call: Call = { key, name, decision, state: "forwarded" };
    this.calls.set(key, call);
    if (!strictCode || this.rec.test) return FORWARD; // test mode never sends: no receipt to wait for
    call.state = "waiting";
    const gone = (): Route => {
      // Cancelled while it waited: never forwarded, and the client expects no answer.
      if (this.calls.get(key) === call) this.calls.delete(key);
      return { drop: true };
    };
    return this.rec.ensureReceipt(decision).then(
      () => {
        if (call.state === "cancelled") return gone();
        call.state = "forwarded";
        return FORWARD;
      },
      (e) => {
        const err = e instanceof SignafaideError ? e : new SignafaideError((e as Error).message);
        this.rec.noteStrictRefused(name, err);
        this.callEnded(decision, "not_run");
        if (call.state === "cancelled") return gone();
        this.calls.delete(key);
        return { reply: this.error(msg.id, `${err.message} (${name} is protected and did not run)`, err.code) };
      },
    );
  }

  /** A call the tool-call checks looked at (§8 gateway): answered here when a check blocks it,
   * forwarded once the witness rules `allow` when it is strict, else forwarded at once. */
  private checked(
    msg: Json,
    key: string | undefined,
    name: string,
    decision: SignedRecord,
    plan: Plan,
  ): Route | Promise<Route> {
    const refuse = (err: CheckError, ruling: string, call?: Call): Route => {
      if (err instanceof SignafaideBlocked) {
        const h = recordHash(decision);
        err.attach(h, callLink(this.rec, h));
      }
      this.write(name, decision, refusedContent(err), outcomeChecks(false, ruling));
      if (call && this.calls.get(call.key) === call) this.calls.delete(call.key);
      return key === undefined ? { drop: true } : { reply: this.checkError(msg.id, err) };
    };
    for (const n of plan.notes) this.diag(noteLine(n).replace(/^signafaide: /, ""));
    if (plan.blocked) return refuse(plan.blocked, "not_asked");
    let call: Call | undefined;
    if (key !== undefined) {
      const old = this.calls.get(key);
      if (old && old.state !== "cancelled")
        this.outcome(old, {
          error: { type: "NoAnswer", message: "the client used this request id again before the server answered" },
        });
      call = { key, name, decision, state: "forwarded", checked: true, ruling: "not_asked", notes: plan.notes };
      this.calls.set(key, call);
    }
    if (!plan.strict) return FORWARD;
    if (call) call.state = "waiting";
    return this.rec.checks.ruling(decision, plan, name).then(([ruling, err]) => {
      if (call) call.ruling = ruling;
      if (err) this.rec.noteStrictRefused(name, err);
      if (call?.state === "cancelled") {
        // Cancelled while it waited: its outcome is written, it was never forwarded, and the client expects no answer.
        if (this.calls.get(call.key) === call) this.calls.delete(call.key);
        return { drop: true };
      }
      if (err) return refuse(err, ruling, call);
      // Spec 1.3 (§12.1): the gateway hands the server the check receipt in `_meta`, and forwards
      // the call only when it verifies for this tool and these arguments (test mode has no ruling).
      if (!this.rec.test) {
        // A strict call under fail: open that got no ruling in time has no receipt: the gateway
        // does not forward it, and says why (§12.1), rather than let the server refuse it unexplained.
        if (ruling === "none" && !plan.receipt)
          return refuse(
            new CheckError(
              `${name} was not forwarded: it is strict with fail: open and had no ruling in time, so it has no check receipt. ` +
                "The gateway forwards a strict call only with a receipt; make the witness reachable, or make the tool not strict.",
              "receipt_refused",
            ),
            ruling,
            call,
          );
        const own = this.rec.state.bucket(this.rec.apiKey);
        const [project, env] = own.startsWith(PENDING + "/") ? ["", ""] : own.split("/");
        const why = verifyReceipt(plan.receipt ?? null, {
          project,
          env,
          tool: name,
          arguments: toJsonable(msg.params?.arguments) ?? null,
          keys: this.rec.checks.allServiceKeys(),
          revoked: this.rec.checks.revokedKeys(),
        });
        if (why) return refuse(new CheckError(refusalMessage(name, why), "receipt_refused"), ruling, call);
        const params = isObject(msg.params) ? msg.params : (msg.params = {});
        params._meta = { ...(isObject(params._meta) ? params._meta : {}), [MCP_META_KEY]: plan.receipt };
      }
      if (call) call.state = "forwarded";
      return FORWARD;
    });
  }

  private cancelled(params: Json): void {
    const key = idKey(params.requestId);
    const call = key === undefined ? undefined : this.calls.get(key);
    if (!call || call.state === "cancelled") return;
    const reason = typeof params.reason === "string" && params.reason ? `: ${params.reason.slice(0, 500)}` : "";
    const when =
      call.state === "waiting" ? "before the call was forwarded to the server" : "before the server answered";
    // A checked call cancelled while it waited for its ruling never ran, and had no ruling then.
    this.outcome(
      call,
      { error: { type: "Cancelled", message: `the client cancelled the call ${when}${reason}` } },
      call.state === "waiting" ? { ran: false, ruling: "none" } : undefined,
    );
    if (call.state === "waiting")
      call.state = "cancelled"; // dropped when its receipt wait ends
    else this.calls.delete(call.key); // a late answer is relayed and changes nothing
  }

  // --- server to client -----------------------------------------------------------------

  private fromServer(line: Buffer): void {
    const msg = this.off ? undefined : parse(line);
    if (msg === undefined) return this.toClient(Buffer.concat([line, NL]));
    const batch = Array.isArray(msg);
    const isAnswer = (m: unknown): m is Json =>
      isObject(m) && typeof m.method !== "string" && idKey(m.id) !== undefined;
    const items: unknown[] = batch ? msg : [msg];
    const answers = items.filter(isAnswer);
    // An answer the checks change (a tool withheld from a list, a result withheld, a refused
    // session) is sent as the gateway's own serialisation; every other line as it came.
    let changed = false;
    const sent = items.map((m) => {
      if (!isAnswer(m)) return m;
      const r = this.answer(m);
      if (r !== m) changed = true;
      return r;
    });
    // Answers held for a client batch join the server's answer to the rest of that batch.
    const groups = new Set(answers.flatMap((m) => (this.held.has(idKey(m.id)!) ? [this.held.get(idKey(m.id)!)!] : [])));
    for (const m of answers) this.held.delete(idKey(m.id)!);
    const extra = [...groups].flatMap((g) => g.replies.splice(0));
    const own = (): Buffer | string =>
      changed ? JSON.stringify(batch ? sent : sent[0]) + "\n" : Buffer.concat([line, NL]);
    if (!extra.length) return this.toClient(own());
    if (batch) return this.toClient(JSON.stringify([...sent, ...extra]) + "\n");
    this.toClient(own());
    this.toClient(JSON.stringify(extra) + "\n");
  }

  /** The refusal of a session whose server instructions hold hidden instructions (§8 gateway). */
  private refusal(id: unknown): Json {
    return this.error(id, `signafaide gateway: ${this.refused}`, "blocked", { check: "hidden_instruction" });
  }

  /** An answer from the server to a request of the client's: what the client is sent. */
  private answer(m: Json): Json {
    const key = idKey(m.id)!;
    let out = m;
    if (this.inits.delete(key) && isObject(m.result)) {
      if (isObject(m.result.serverInfo))
        this.serverInfo = { name: m.result.serverInfo.name, version: m.result.serverInfo.version };
      if (typeof m.result.instructions === "string" && this.rec.checks.enabled()) {
        const r = this.rec.checks.reviewInstructions(m.result.instructions);
        if (r.line) this.diag(r.line);
        if (r.withhold) this.refused = r.line;
      }
    }
    const listing = this.lists.get(key);
    if (listing) {
      this.lists.delete(key);
      out = this.listed(listing, m) ?? m;
    }
    const call = this.calls.get(key);
    if (call && call.state === "forwarded") {
      this.calls.delete(key);
      // The result checks run on what the tool returned (§8 step 5); an error answer has none.
      const results =
        call.checked && !isObject(m.error)
          ? this.rec.checks.resultEntries(toJsonable(m.result) ?? null, false, call.name)
          : [];
      const withheld = call.checked ? this.rec.checks.withheld(call.name, results) : null;
      if (withheld) {
        // The result holds a secret: the client gets an error instead, and the outcome keeps
        // the finding, never the result.
        const h = recordHash(call.decision);
        withheld.attach(h, callLink(this.rec, h));
        this.diag(withheld.message);
        this.outcome(
          call,
          { error: { type: "Withheld", message: withheld.message, check: withheld.check } },
          { ran: true, results },
        );
        out = this.checkError(m.id, withheld);
      } else {
        this.outcome(call, outcomeContent(m), { ran: true, results });
        const resultNotes = call.checked ? this.rec.checks.resultNotes(call.name, results) : [];
        for (const n of resultNotes) this.diag(noteLine(n).replace(/^signafaide: /, ""));
        out = withNotes(m, [...(call.notes ?? []), ...resultNotes]);
      }
    }
    return this.refused ? this.refusal(m.id) : out;
  }

  /** A `tools/list` answer: the tools the client is shown, for the declaration and the tool
   * fingerprints. With checks on, each tool is approved the first time it is shown and checked
   * every time (§8): in enforce mode one a check blocks is withheld. Returns the answer without
   * the withheld tools, or null when it is sent as it came. */
  private listed(listing: Listing, m: Json): Json | null {
    const result = m.result;
    if (!isObject(result) || !Array.isArray(result.tools)) return null;
    const review = this.rec.checks.enabled();
    const agent = this.opts.agent || this.rec.defaultAgent;
    const kept: unknown[] = [];
    // The names of every tool of this page and those shown before: a description that names one
    // of them in an instruction about it is an instruction about another tool (§8 tool_shadowing).
    const listedNames = [
      ...new Set([
        ...this.toolInfo.keys(),
        ...result.tools.flatMap((t: unknown) => (isObject(t) && typeof t.name === "string" && t.name ? [t.name] : [])),
      ]),
    ];
    for (const t of result.tools) {
      const name = isObject(t) && typeof t.name === "string" && t.name ? t.name : null;
      if (isObject(t)) {
        // What the client is shown of the tool: its fingerprints are taken from these (§11.1).
        const info = {
          description: typeof t.description === "string" ? t.description : "",
          inputSchema: isObject(t.inputSchema) ? toJsonable(t.inputSchema) : null,
          definition: toJsonable(t),
        };
        if (name) this.toolInfo.set(name, info);
        // While the held rule set's protected tools are unknown (broken, no record) every call is
        // refused, but the tools are still listed: only the checks file's review can withhold one.
        const fromConsole =
          name !== null &&
          !this.rec.checks.protectionUnknown() &&
          this.rec.checks.consoleProtects(declaredName(this.prefix + name));
        if (review || fromConsole) {
          const r = this.rec.checks.reviewTool(
            {
              name: name ?? "",
              ...info,
              serverInfo: this.serverInfo,
              server: this.serverId(),
              others: listedNames.filter((n) => n !== name),
            },
            agent,
            name ? declaredName(this.prefix + name) : "",
          );
          if (r.line) this.diag(r.line);
          if (r.withhold) continue;
        }
      }
      kept.push(t);
      if (name) listing.names.add(name);
    }
    this.undeclared = true;
    const out = kept.length === result.tools.length ? null : { ...m, result: { ...result, tools: kept } };
    if (typeof result.nextCursor === "string" && result.nextCursor) return out; // more pages to come
    listing.complete = true;
    this.shown = listing.names;
    this.declareShown();
    return out;
  }

  /** Declare the tools the client has been shown: the last finished listing, with the pages of
   * the one it is still paging through. Written once per distinct list (the recorder sees to
   * that). A failure is reported once and never stops the relay. */
  private declareShown(): void {
    const paging = this.listing && !this.listing.complete ? this.listing.names : null;
    if (!this.undeclared || (!this.shown && !paging?.size)) return;
    const tools: Record<string, boolean> = {};
    for (const n of [...(this.shown ?? []), ...(paging ?? [])]) tools[this.prefix + n] = true;
    try {
      this.rec.declareTools(tools, {
        agent: this.opts.agent,
        source: this.source,
        origin: "gateway",
        storeContent: this.opts.storeContent,
      });
      this.undeclared = false;
    } catch (e) {
      if (!this.toldDeclare) this.diag(`could not write the tool declaration: ${(e as Error).message}`);
      this.toldDeclare = true;
    }
  }

  /** The outcome of `call`; with tool-call checks, its `checks` (§2.8): by default the call was
   * forwarded (ran) with the ruling held then, and no result checks. */
  private outcome(
    call: Call,
    content: Record<string, unknown>,
    how: { ran?: boolean; ruling?: string; results?: Json[] } = {},
  ): void {
    const checks = call.checked
      ? outcomeChecks(how.ran ?? true, how.ruling ?? call.ruling ?? "not_asked", how.results ?? [])
      : undefined;
    // A call cancelled while it waited for its receipt or ruling was never forwarded.
    this.write(call.name, call.decision, content, checks, how.ran === false || call.state === "waiting");
  }

  /** Spec 1.2 §2.9: a tracked call's decision is written. */
  private tracked(decision: SignedRecord, b: Begun, tool: string): void {
    const h = recordHash(decision);
    this.rec.calls.written(b, h, decision.envelope.time);
    this.begun.set(h, b);
    if (b.earlier) {
      try {
        this.rec.write(
          "note",
          `${RETRY_PREFIX}${b.earlier.decision.slice(0, 32)}/${h.slice(0, 32)}`,
          { tool: b.tool, retry_of: b.earlier.decision, decision: h },
          { agent: decision.envelope.agent, storeContent: this.opts.storeContent },
        );
      } catch (e) {
        this.diag(`could not write the retry note of ${tool}: ${(e as Error).message}`);
      }
    }
    if (b.wouldRefuse) tellWouldRefuse(tool, b);
  }

  /** Spec 1.2 §2.9: a tracked call ended with `state`; an unknown one gets its note. */
  private callEnded(decision: SignedRecord, state: CallState): void {
    const h = recordHash(decision);
    const b = this.begun.get(h);
    if (!b) return;
    this.begun.delete(h);
    this.rec.calls.ended(b, state);
    if (state === "unknown") {
      try {
        this.rec.write(
          "note",
          UNKNOWN_PREFIX + h,
          { tool: b.tool, decision: h },
          { agent: decision.envelope.agent, storeContent: this.opts.storeContent },
        );
      } catch (e) {
        this.diag(`could not write the unknown-outcome note of ${b.tool}: ${(e as Error).message}`);
      }
    }
  }

  private write(
    name: string,
    decision: SignedRecord,
    content: Record<string, unknown>,
    checks?: Json,
    notForwarded = false,
  ): void {
    // Spec 1.2 §2.9: the call's state. The server answered (a result, a tool error or a JSON-RPC
    // error): confirmed. No answer (cancelled, the server exited, the id reused): unknown.
    const b = this.begun.get(recordHash(decision));
    let state: CallState | null = null;
    if (b) {
      const ran = !(notForwarded || (checks as { ran?: unknown } | undefined)?.ran === false);
      const type = (content.error as { type?: unknown } | undefined)?.type;
      state = !ran
        ? "not_run"
        : type === "Cancelled" || type === "UpstreamExited" || type === "NoAnswer"
          ? "unknown"
          : "confirmed";
      const m: Record<string, unknown> = { state };
      const ref = state === "confirmed" ? providerRef(mcpResult(content.output), b.cfg) : null;
      if (ref !== null) m.provider_ref = ref;
      content = { ...content, meta: { ...((content.meta as Record<string, unknown>) ?? {}), call: m } };
    }
    try {
      this.rec.write("outcome", name, content, {
        agent: decision.envelope.agent,
        ref: recordHash(decision),
        storeContent: this.opts.storeContent,
        checks,
      });
    } catch (e) {
      // The call already ran (or was answered here): report, and never hold back its answer.
      this.diag(`could not write the outcome of ${name}: ${(e as Error).message}`);
    }
    if (state) this.callEnded(decision, state);
  }

  // --- life cycle -----------------------------------------------------------------------

  run(): Promise<GatewayResult> {
    return new Promise<GatewayResult>((resolve) => {
      const { command, args = [] } = this.opts;
      if (this.off) this.diag("SIGNAFAIDE_DISABLED is set: relaying only, nothing is recorded");
      const child = (this.child = spawn(command, args, {
        stdio: ["pipe", "pipe", this.opts.stderr ? "pipe" : "inherit"],
        windowsHide: true,
        env: this.opts.env ?? process.env,
      }));
      const signals: NodeJS.Signals[] = this.opts.forwardSignals === false ? [] : ["SIGINT", "SIGTERM", "SIGHUP"];
      let killer: ReturnType<typeof setTimeout> | undefined;
      const onSignal = (sig: NodeJS.Signals): void => {
        child.kill(sig);
        killer ??= setTimeout(() => child.kill("SIGKILL"), this.opts.killAfterMs ?? 5000);
        killer.unref?.();
      };
      for (const s of signals) process.on(s, onSignal);

      const finish = async (result: GatewayResult, upstream: string): Promise<void> => {
        if (this.done) return;
        this.done = true;
        clearTimeout(killer);
        for (const s of signals) process.off(s, onSignal);
        this.input.off("data", onInput);
        this.input.off("end", onEnd);
        this.input.pause();
        await Promise.allSettled([...this.waiting]);
        // Calls the server never answered: say so, so no decision is left without an outcome.
        for (const call of [...this.calls.values()]) {
          if (call.state !== "cancelled")
            this.outcome(call, { error: { type: "UpstreamExited", message: `${upstream} before it answered` } });
        }
        this.calls.clear();
        if (!this.off) this.declareShown();
        try {
          // A clean end: this gateway's tools leave the agent's tool list (§8), so no later
          // declaration counts a server that is no longer behind a gateway.
          this.rec.releaseToolSources(this.source);
          if (!this.opts.recorder) await this.rec.shutdown(); // ships what is left; the stop note as the runtime writes it
        } catch (e) {
          this.diag((e as Error).message);
        }
        // Everything relayed is out before the caller ends the process.
        if (this.out.writableLength && !this.out.destroyed)
          await new Promise<void>((r) => this.out.write("", () => r()));
        resolve(result);
      };

      child.once("error", (e: NodeJS.ErrnoException) => {
        this.diag(`could not start ${command}: ${e.message}`);
        void finish(
          { code: e.code === "ENOENT" ? 127 : e.code === "EACCES" ? 126 : 1, signal: null },
          "the MCP server could not be started",
        );
      });

      // A line that cannot be handled is reported and dropped, never passed on unrecorded, and
      // never takes the relay down. The last line, with no newline after it, takes the same path.
      const guard = (what: string, fn: () => void): void => {
        try {
          fn();
        } catch (e) {
          this.diag(`${what} dropped: ${(e as Error).message}`);
        }
      };
      const clientLines = new Lines((l) => guard("a client message was", () => this.fromClient(l)));
      const serverLines = new Lines((l) => guard("a server message was", () => this.fromServer(l)));
      const onInput = (chunk: Buffer): void => clientLines.push(chunk);
      const onEnd = (): void => {
        // The client closed its side: pass what is left, then close the server's stdin, once no
        // strict call still waits to be forwarded.
        guard("a client message was", () => clientLines.end((rest) => this.fromClient(rest)));
        void Promise.allSettled([...this.waiting]).then(() => child.stdin?.end());
      };
      this.input.on("data", onInput);
      this.input.once("end", onEnd);
      child.stderr?.on("data", (chunk: Buffer) => this.err.write(chunk)); // only when stderr is not this process's own
      child.stdin?.on("error", () => undefined); // the server went away; its exit is handled below
      this.out.on("error", () => child.kill("SIGTERM")); // the client went away
      child.stdout?.on("data", (chunk: Buffer) => serverLines.push(chunk));
      child.once("close", (code, signal) => {
        guard("a server message was", () => serverLines.end((rest) => this.toClient(rest)));
        const how = signal ? `the MCP server was ended by ${signal}` : `the MCP server exited (code ${code ?? 0})`;
        void finish({ code: code ?? 128 + (os.constants.signals[signal as NodeJS.Signals] ?? 0), signal }, how);
      });
    });
  }
}

const NL = Buffer.from("\n");

/** A tool call's answer with its notes (§8 notes) in the result's `_meta.signafaide.notes`, the
 * result's content unchanged; the answer as it came when there are none or it has no result. */
export function withNotes(m: Json, list: CallNote[]): Json {
  if (!list.length || !isObject(m.result)) return m;
  const meta = isObject(m.result._meta) ? m.result._meta : {};
  const own = isObject(meta.signafaide) ? meta.signafaide : {};
  return { ...m, result: { ...m.result, _meta: { ...meta, signafaide: { ...own, notes: list } } } };
}

/** Splits a byte stream into lines at `\n`, whole bytes kept (a UTF-8 character may span chunks). */
class Lines {
  private buf: Buffer = Buffer.alloc(0);
  constructor(private readonly onLine: (line: Buffer) => void) {}

  push(chunk: Buffer | string): void {
    this.buf = this.buf.length ? Buffer.concat([this.buf, Buffer.from(chunk)]) : Buffer.from(chunk);
    let start = 0;
    for (let i = this.buf.indexOf(10, start); i !== -1; i = this.buf.indexOf(10, start)) {
      const line = this.buf.subarray(start, i);
      start = i + 1;
      this.onLine(line);
    }
    this.buf = this.buf.subarray(start);
  }

  /** What is left when the stream ends: a last line without a newline. */
  end(onRest: (rest: Buffer) => void): void {
    if (this.buf.length) onRest(this.buf);
    this.buf = Buffer.alloc(0);
  }
}
