/** With a witness: the background sender, BLOCKED chains and repair, clocks ahead,
 * ephemeral disks, segments, claim links and errors about the API key. */
import { SignafaideError } from "../src/http.js";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main, statusLines } from "../src/cli.js";
import { flush, note, verify } from "../src/index.js";
import { Recorder, configure, getRecorder } from "../src/runtime.js";
import { State } from "../src/state.js";
import { useProject } from "./helpers.js";

const ctx = useProject({ optIn: true });
const rec = (): Recorder => getRecorder();
const tick = (r: Recorder): Promise<void> => (r as any).tick();

/** Wait for `cond`, a state the sender reaches (polled, never a fixed sleep); fails after 15 s. */
async function until(cond: () => boolean): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("the sender never reached the state waited for");
    await new Promise((res) => setTimeout(res, 5));
  }
}
const recordCalls = () => ctx.service.calls.filter((c) => c === "POST /v1/records").length;
const chain = () =>
  rec()
    .state.chains()
    .find((c) => c.endsWith("/claims-project"))!;

async function cli(...args: string[]): Promise<[number, string]> {
  const out: string[] = [];
  const log = console.log;
  const err = console.error;
  console.log = (s: string) => out.push(s);
  console.error = (s: string) => out.push(s);
  try {
    return [await main(args), out.join("\n")];
  } finally {
    console.log = log;
    console.error = err;
  }
}

afterEach(() => {
  delete process.env.SIGNAFAIDE_SEGMENT_BYTES;
  for (const k of Object.keys(process.env)) if (k.startsWith("SIGNAFAIDE_AGENT_KEY_")) delete process.env[k];
});

describe("background sender", () => {
  it("quota_exceeded stops sending until the configuration changes; `flush` still tries", async () => {
    ctx.service.quota = 0;
    const r = rec();
    for (let i = 0; i < 5; i++) note(`n${i}`, {});
    await tick(r);
    const after = ctx.service.calls.length;
    expect(recordCalls()).toBe(1);
    for (let i = 0; i < 20; i++) await tick(r); // a storm would send 20 more
    expect(ctx.service.calls.length).toBe(after);
    expect((await r.flush()).errors).not.toEqual({}); // explicit: tries once
    expect(recordCalls()).toBe(2);
    ctx.service.quota = null;
    fs.utimesSync(r.state.keyDir(""), new Date(), new Date(Date.now() + 5000)); // the configuration changed
    await tick(r);
    expect(r.state.outboxSize()).toBe(0);
  });

  it("an explicit flush keeps the halt while it runs: the background sender never sends alongside it", async () => {
    ctx.service.quota = 0;
    const r = rec();
    for (let i = 0; i < 3; i++) note(`n${i}`, {});
    await tick(r); // refused: halted
    expect(recordCalls()).toBe(1);
    const real = (r as any).shipChain.bind(r);
    let release!: () => void;
    const held = new Promise<void>((res) => (release = res));
    let entered!: () => void;
    const inside = new Promise<void>((res) => (entered = res));
    (r as any).shipChain = async (...a: unknown[]) => {
      entered();
      await held; // the explicit flush is in the middle of its shipment
      return real(...a);
    };
    const explicit = r.flush();
    await inside;
    const ticks = [0, 1, 2, 3, 4].map(() => tick(r)); // the sender's ticks while it runs
    release();
    expect((await explicit).errors).not.toEqual({});
    await Promise.all(ticks);
    for (let i = 0; i < 5; i++) await tick(r);
    expect(recordCalls()).toBe(2); // the explicit one only
    (r as any).shipChain = real;
  });

  for (const where of ["resolving the project", "shipping"] as const)
    it(`an explicit flush that fails while ${where} (a network error) keeps the halt`, async () => {
      ctx.service.quota = 0;
      const r = rec();
      for (let i = 0; i < 3; i++) note(`n${i}`, {});
      await tick(r); // refused: halted
      expect(recordCalls()).toBe(1);
      const net = new SignafaideError("Cannot reach the service.", { code: "network" });
      const name = where === "shipping" ? "shipChain" : "resolveProject";
      const real = (r as any)[name];
      (r as any)[name] = async () => {
        throw net;
      };
      expect(Object.values((await r.flush()).errors)[0].code).toBe("network");
      (r as any)[name] = real;
      expect((r as any).halted).toBeDefined();
      for (let i = 0; i < 5; i++) await tick(r);
      expect(recordCalls()).toBe(1); // the halt held: the background sender sent nothing
    });

  it("an explicit flush with nothing to ship (another process drained the outbox) asks the witness once and ends the halt", async () => {
    ctx.service.quota = 0;
    const r = rec();
    for (let i = 0; i < 3; i++) note(`n${i}`, {});
    await tick(r); // refused: halted
    expect((r as any).halted).toBeDefined();
    ctx.service.quota = null;
    const cli = new Recorder({ url: ctx.service.url, quiet: true }); // `signafaide flush` in another process
    try {
      expect((await cli.flush()).left).toBe(0);
    } finally {
      cli.close();
    }
    const before = ctx.service.calls.length;
    const r2 = await r.flush();
    expect([r2.shipped, r2.left, r2.errors]).toEqual([0, 0, {}]);
    expect(ctx.service.calls.slice(before)).toEqual(["GET /v1/project"]);
    expect((r as any).halted).toBeUndefined();
  });

  it("the halt probe honours the caller's flush timeout: none left, no request, the halt stays", async () => {
    ctx.service.quota = 0;
    const r = rec();
    for (let i = 0; i < 3; i++) note(`n${i}`, {});
    await tick(r); // refused: halted
    ctx.service.quota = null;
    const cli = new Recorder({ url: ctx.service.url, quiet: true });
    try {
      await cli.flush();
    } finally {
      cli.close();
    }
    const before = ctx.service.calls.length;
    await r.flush(0); // no time left for the probe
    expect(ctx.service.calls.slice(before)).toEqual([]);
    expect((r as any).halted).toBeDefined();
  });

  it("one flush in flight, and forced flushes honour the backoff", async () => {
    ctx.service.failAlways = [503, { error: { code: "unavailable", message: "Down for maintenance.", docs: "d" } }];
    const r = configure({ quiet: true, flushSize: 5, flushIntervalMs: 60_000 });
    for (let i = 0; i < 60; i++) r.write("note", `n${i}`, {}); // 12 forced flushes in a storm
    // The one attempt has ended (refused) and set its backoff: the other 11 found it in flight.
    await until(() => !(r as any).inFlight && (r as any).nextAttempt > 0);
    expect(recordCalls()).toBe(1);
    for (let i = 0; i < 40; i++) r.write("note", `m${i}`, {}); // each forced flush meets the backoff at once
    expect((r as any).inFlight).toBe(false);
    expect(recordCalls()).toBe(1); // inside the backoff
    ctx.service.failAlways = null;
  });

  it("a witness that never answers: one request at a time, and registration is not retried every tick", async () => {
    const conns: net.Socket[] = [];
    const hole = net.createServer((s) => conns.push(s));
    await new Promise<void>((res) => hole.listen(0, "127.0.0.1", res));
    const url = `http://127.0.0.1:${(hole.address() as net.AddressInfo).port}`;
    try {
      const r = configure({ quiet: true, url, flushIntervalMs: 20 });
      const realTick = (r as any).tick.bind(r);
      let ticks = 0;
      (r as any).tick = () => (ticks++, realTick());
      r.write("note", "n", {});
      await until(() => ticks >= 60); // 60 ticks of the sender, counted
      expect(conns.length).toBe(1);
      r.close();
    } finally {
      for (const c of conns) c.destroy();
      hole.close();
    }
  });
});

describe("BLOCKED chains", () => {
  it("a revoked key: said plainly with the next step, status and verify fail, repair recovers", async () => {
    note("a", {});
    await flush();
    const prj = ctx.service.project();
    const key: any = [...prj.agents.get("claims-project").values()][0];
    key.valid_to = new Date().toISOString(); // revoked in the console
    note("b", {});
    note("c", {});
    const e = Object.values((await flush()).errors)[0];
    expect(e.message).toMatch(
      /agent key [0-9a-f]{16} was revoked.*Run `signafaide repair --agent claims-project`.*gives the agent a new key/,
    );
    expect((await statusLines(rec())).join("\n")).toMatch(
      /BLOCKED .*claims-project: refused by the witness: .*revoked/,
    );
    expect((await cli("status"))[0]).toBe(1);
    const [vcode, vout] = await cli("verify");
    expect(vcode).toBe(1);
    expect(vout).toMatch(/^FAIL: 1 chain cannot ship|^BLOCKED/m);
    expect(vout).toMatch(/BLOCKED: 1 chain cannot ship|FAIL: 1 chain cannot ship/);
    expect((await cli("keys", "rotate"))[0]).toBe(0);
    note("d", {}); // signed by the new key, behind the revoked key's records
    const e2 = Object.values((await flush()).errors)[0];
    expect(e2.message).toMatch(
      /after it was revoked or retired cannot be co-signed.*signafaide repair --agent claims-project/,
    );
    const [rcode, rout] = await cli("repair");
    expect(rcode, rout).toBe(0);
    expect(rout).toMatch(/set aside 3 records in .*held/);
    const f = await flush();
    expect(f.errors).toEqual({});
    expect(f.left).toBe(0);
    const v = await verify();
    expect(v.ok, String(v)).toBe(true);
    expect(v.after.join("\n")).toMatch(/held aside by `signafaide repair`: 3 records in 1 segment/);
    expect(rec().state.blocked()).toEqual({});
    const held = rec().state.heldSegments()[0][2];
    const noteRec = rec().state.readAll(chain()).at(-1)!;
    expect(noteRec.envelope.name).toBe("signafaide.repair");
    expect((noteRec.content as any).records).toBe(3);
    expect(held.map((x) => x.envelope.seq)).toEqual([2, 3, 4]);
  });

  it("a clock ahead on the first run: registration still works, the refusal says so, repair recovers", async () => {
    const st = rec().state;
    st.loadKey("claims-project");
    const doc = JSON.parse(fs.readFileSync(st.keyPath("claims-project"), "utf8"));
    doc.created = new Date(Date.now() + 3_600_000).toISOString(); // the key was made an hour ahead
    fs.writeFileSync(st.keyPath("claims-project"), JSON.stringify(doc));
    note("a", {});
    const e = Object.values((await flush()).errors)[0];
    expect(
      ctx.service.registrations.length + ctx.service.calls.filter((c) => c === "POST /v1/agents").length,
    ).toBeGreaterThan(0);
    expect(ctx.service.calls).toContain("POST /v1/agents");
    expect(e.message).toMatch(
      /ahead of the service clock.*This machine's clock is ahead.*signafaide repair --agent claims-project/s,
    );
    const d = rec().diagnose();
    expect(d.map((b) => b.code)).toEqual(["clock_ahead"]);
    expect((await cli("repair"))[0]).toBe(0);
    const f = await flush();
    expect(f.errors).toEqual({});
    expect((await verify()).ok).toBe(true);
  });
});

describe("records more than 7 days old (spec §3.1, §9 MAX_RECORD_AGE, issue #82)", () => {
  afterEach(() => vi.useRealTimers());

  it("are set aside once with a signed note that marks the gap, and newer records ship", async () => {
    note("a", {});
    note("b", {});
    // Signed into the project's chain, then the witness could not be reached.
    ctx.service.failAlways = [503, { error: { code: "unavailable", message: "unreachable" } }];
    await flush();
    ctx.service.failAlways = null;
    expect(rec().state.outboxSize()).toBe(2);
    // The machine was suspended or offline for 8 days: its clock and the witness's both read 8 days later.
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 8 * 86_400_000);
    const warned: string[] = [];
    const warn = console.warn;
    console.warn = (s: string) => warned.push(s);
    let f;
    try {
      f = await flush();
    } finally {
      console.warn = warn;
    }
    expect(f.errors).toEqual({});
    expect(f.left).toBe(0);
    expect(recordCalls()).toBe(3); // unreachable once, the refused batch once, then the note: no retry loop
    const [[, , held]] = rec().state.heldSegments();
    expect(held.map((x) => x.envelope.name)).toEqual(["a", "b"]);
    const last = rec().state.readAll(chain()).at(-1)!;
    expect(last.envelope.name).toBe("signafaide.repair");
    expect((last as any).receipt).toBeDefined();
    expect(last.content).toMatchObject({ code: "too_old", records: 2, from_seq: 1 });
    expect(last.key_id).toBe(held[0].key_id); // being late is no key problem: the key stays
    const lines = warned.filter((w) => w.includes("too_old"));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/2 records from seq 1 .* more than 7 days old .* kept on this machine/);
    note("c", {});
    expect((await flush()).shipped).toBe(1);
    const v = await verify();
    expect(v.ok, String(v)).toBe(true);
    expect(v.after.join("\n")).toMatch(/held aside by `signafaide repair`: 2 records in 1 segment/);
    expect(rec().state.blocked()).toEqual({});
  });

  it("while this machine's clock disagrees: blocked, nothing sent again by itself, repair keeps the key", async () => {
    note("a", {});
    ctx.service.clockAheadMs = 8 * 86_400_000; // the witness's clock is 8 days ahead of this machine's
    const e = Object.values((await flush()).errors)[0];
    expect(e.code).toBe("too_old");
    expect(e.message).toMatch(/one of the two clocks.*signafaide repair --agent claims-project/s);
    expect(rec().state.heldSegments()).toEqual([]);
    const calls = recordCalls();
    await rec().flush(10_000, "bg");
    expect(recordCalls()).toBe(calls);
    expect(
      rec()
        .diagnose()
        .map((b) => b.code),
    ).toEqual(["too_old"]);
    expect((await cli("status"))[0]).toBe(1);
    const before = rec().state.loadKey("claims-project").keyId;
    ctx.service.clockAheadMs = 0;
    expect((await cli("repair"))[0]).toBe(0);
    expect(rec().state.loadKey("claims-project").keyId).toBe(before);
    expect((await flush()).errors).toEqual({});
    expect((await verify()).ok).toBe(true);
  });
});

describe("ephemeral disk", () => {
  it("a new instance with its key from the environment continues the witness's chain", async () => {
    const st = rec().state;
    st.loadKey("worker-0");
    process.env.SIGNAFAIDE_AGENT_KEY_WORKER_0 = fs.readFileSync(st.keyPath("worker-0"), "utf8");
    note("a", {}, { agent: "worker-0" });
    note("b", {}, { agent: "worker-0" });
    await flush();
    // The disk is gone: no chain, no config. The API key is still in the environment.
    const env = fs.readFileSync(path.join(ctx.root, ".env"), "utf8");
    fs.rmSync(st.home, { recursive: true, force: true });
    const r = configure({ quiet: true, flushIntervalMs: 3_600_000 });
    expect(r.state.bucket(r.apiKey).startsWith("_pending/")).toBe(true);
    note("c", {}, { agent: "worker-0" });
    const f = await flush();
    expect(f.errors).toEqual({});
    expect(ctx.service.project().heads.get("worker-0").head.seq).toBe(4); // seq 3 is the instance-start note
    expect(env).toContain("SIGNAFAIDE_API_KEY");
  });
});

describe("segments", () => {
  it("a shipped chain rolls into sealed segments and keeps chaining", async () => {
    process.env.SIGNAFAIDE_SEGMENT_BYTES = "4000";
    for (let i = 0; i < 12; i++) note(`n${i}`, { i });
    await flush();
    const segs = rec().state.segments(chain());
    expect(segs.length).toBeGreaterThan(0);
    expect(rec().state.tail(chain())[0]).toBe(12);
    for (let i = 0; i < 12; i++) note(`m${i}`, { i });
    expect((await flush()).errors).toEqual({});
    expect(
      rec()
        .state.readAll(chain())
        .map((r) => r.envelope.seq),
    ).toEqual(Array.from({ length: 24 }, (_, i) => i + 1));
    expect((await verify()).ok).toBe(true);
  });
});

describe("status and errors", () => {
  it("a claim link already used is not shown", async () => {
    expect((await statusLines(rec())).join("\n")).toMatch(/claim: http/);
    ctx.service.project().claimed = true;
    const out = (await statusLines(rec())).join("\n");
    expect(out).toContain("claim: done");
    expect(out).not.toMatch(/claim: http/);
    expect(rec().state.sandbox()!.claimed).toBe(true);
  });

  it("a wrong API key: the error names the key, not another project's chain", async () => {
    note("a", {});
    await flush();
    const r = configure({ quiet: true, apiKey: "sfa_test_" + "9".repeat(32) });
    r.write("note", "b", {});
    const errs = (await r.flush()).errors;
    expect(Object.keys(errs)).toEqual(["API key sfa_test_9999..."]);
  });

  it("agent setup edits .gitignore and remembers the coding agent; recording does not", async () => {
    process.env.CLAUDECODE = "1";
    try {
      const gi = path.join(ctx.root, ".gitignore");
      fs.writeFileSync(gi, "node_modules\n");
      note("a", {});
      await flush();
      expect(fs.readFileSync(gi, "utf8")).toBe("node_modules\n"); // recording and sending never touch it
      expect((await cli("agent", "setup", "--agent", "claude-code"))[0]).toBe(0);
      expect(fs.readFileSync(path.join(ctx.root, ".gitignore"), "utf8")).toContain(".signafaide/");
      expect(new State(path.join(ctx.root, ".signafaide"), ctx.root).config().agent).toBe("claude-code");
    } finally {
      delete process.env.CLAUDECODE;
    }
  });
});
