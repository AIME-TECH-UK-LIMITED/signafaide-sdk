/** Calls with uncertain outcomes and idempotency keys (spec 1.2 §2.9, issue #92): the key in the
 * decision, the state in the outcome, retries linked to the earlier call, the reserved notes, the
 * retry rule (Calibrating by default), status and prove. */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { callKey } from "../src/calls.js";
import { main } from "../src/cli.js";
import { SignafaideBlocked, protect, record, verify } from "../src/index.js";
import { recordHash, type SignedRecord } from "../src/records.js";
import { getRecorder } from "../src/runtime.js";
import { useProject } from "./helpers.js";

useProject();
const VECTORS = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../spec/vectors.json"), "utf8"));
const all = (): SignedRecord[] => {
  const rec = getRecorder();
  const chain = rec.state.chains().find((c) => c.endsWith("/claims-project"))!;
  return rec.state.readAll(chain);
};
const meta = (r: SignedRecord) => ((r.content as any).meta ?? {}).call;

async function cli(...args: string[]): Promise<string> {
  const out: string[] = [];
  const [log, err] = [console.log, console.error];
  console.log = (s: string) => out.push(s);
  console.error = (s: string) => out.push(s);
  try {
    await main(args);
    return out.join("\n");
  } finally {
    console.log = log;
    console.error = err;
  }
}

describe("idempotency keys and call states (spec 1.2 §2.9)", () => {
  it("takes the key from the argument and records a confirmed state with the provider's reference", async () => {
    const sendPayment = record((_a: { paymentId: string; amount: number }) => ({ transaction: "tx-0001", ok: true }), {
      name: "send_payment",
      idempotency: { field: "/paymentId", receipt: "/transaction" },
    });
    sendPayment({ paymentId: "pay-1", amount: 10 });
    const [d, o] = all();
    expect(meta(d)).toEqual({ idempotency_key: "pay-1", key_from: "argument", field: "/paymentId", attempt: 1 });
    expect(meta(o)).toEqual({ state: "confirmed", provider_ref: "tx-0001" });
    expect(getRecorder().calls.summary("claims-project")).toEqual({ send_payment: { confirmed: 1 } });
  });

  it("links a retry to the earlier call and notes an unknown outcome; Calibrating by default", async () => {
    let fail = true;
    const sendPayment = record(
      async (_a: { paymentId: string }) => {
        if (fail) throw new Error("timed out");
        return { ok: true };
      },
      { name: "send_payment", idempotency: "/paymentId" },
    );
    await expect(sendPayment({ paymentId: "pay-2" })).rejects.toThrow("timed out");
    const first = recordHash(all()[0]);
    expect(all().map((r) => r.envelope.name)).toEqual([
      "send_payment",
      "send_payment",
      `signafaide.call_unknown/${first}`,
    ]);
    expect(meta(all()[1])).toEqual({ state: "unknown" });
    fail = false;
    const said: string[] = [];
    const err = console.error;
    console.error = (s: string) => said.push(s);
    try {
      await sendPayment({ paymentId: "pay-2" });
    } finally {
      console.error = err;
    }
    const rs = all();
    const retry = recordHash(rs[3]);
    expect(meta(rs[3])).toEqual({
      idempotency_key: "pay-2",
      key_from: "argument",
      field: "/paymentId",
      retry_of: first,
      attempt: 2,
      would_refuse: "unknown",
    });
    expect(rs[4].envelope.name).toBe(`signafaide.retry/${first.slice(0, 32)}/${retry.slice(0, 32)}`);
    expect(meta(rs[5])).toEqual({ state: "confirmed" });
    expect(said.join("\n")).toMatch(/reuses the idempotency key of an earlier call.*Calibrating/);
    expect((await verify()).ok).toBe(true);
  });

  it("with the rule On, refuses a retry before anything runs, and a new key runs", async () => {
    const ran: string[] = [];
    const sendPayment = record(
      async (a: { paymentId: string }) => {
        ran.push(a.paymentId);
        throw new Error("upstream went away");
      },
      { name: "send_payment", idempotency: { field: "/paymentId", on: true } },
    );
    await expect(sendPayment({ paymentId: "pay-3" })).rejects.toThrow("upstream went away");
    const first = recordHash(all()[0]);
    const e = await sendPayment({ paymentId: "pay-3" }).catch((x) => x);
    expect(e).toBeInstanceOf(SignafaideBlocked);
    expect(e.message).toMatch(/reuses the idempotency key of an earlier call/);
    expect(e.check).toBe("retry");
    expect(ran).toEqual(["pay-3"]);
    const last = all().at(-1)!;
    expect(last.envelope.name).toBe(`signafaide.retry_refused/${first}`);
    expect((last.content as any).earlier_state).toBe("unknown");
    await expect(sendPayment({ paymentId: "pay-4" })).rejects.toThrow("upstream went away");
    expect(ran).toEqual(["pay-3", "pay-4"]);
  });

  it("refuse unknown_or_confirmed refuses a confirmed key; the default lets it be reused", async () => {
    const charge = record((_a: { id: string }) => "ok", {
      name: "charge",
      idempotency: { field: "/id", refuse: "unknown_or_confirmed", on: true },
    });
    const refund = record((_a: { id: string }) => "ok", { name: "refund", idempotency: "/id" });
    charge({ id: "c-1" });
    expect(() => charge({ id: "c-1" })).toThrow(/already ran and was confirmed/);
    refund({ id: "r-1" });
    refund({ id: "r-1" });
    const ds = all().filter((r) => r.envelope.name === "refund" && r.envelope.kind === "decision");
    expect(meta(ds[1]).would_refuse).toBeUndefined();
  });

  it("generates a key from the tool and its arguments, as the vectors say", () => {
    const sendEmail = record((_a: { to: string; subject: string }) => null, { name: "send_email", idempotency: true });
    sendEmail({ to: "a@example.com", subject: "Invoice" });
    sendEmail({ to: "a@example.com", subject: "Invoice" });
    sendEmail({ to: "b@example.com", subject: "Invoice" });
    const keys = all()
      .filter((r) => r.envelope.kind === "decision")
      .map((r) => meta(r).idempotency_key);
    expect(keys[0]).toBe(keys[1]);
    expect(keys[2]).not.toBe(keys[0]);
    for (const c of VECTORS.calls.generated_keys)
      expect(callKey(c.tool, c.input, c.field ?? null), c.name).toEqual([c.key, c.key_from]);
  });

  it("a call that never ran gives the key back", async () => {
    const pay = protect(async (_a: { paymentId: string }) => "paid", {
      name: "pay",
      idempotency: { field: "/paymentId", on: true },
    });
    await expect(pay({ paymentId: "pay-5" })).rejects.toBeInstanceOf(SignafaideBlocked);
    const o = all()
      .filter((r) => r.envelope.kind === "outcome")
      .at(-1)!;
    expect(meta(o)).toEqual({ state: "not_run" });
    expect(getRecorder().calls.summary("claims-project")).toEqual({});
    const e = await pay({ paymentId: "pay-5" }).catch((x) => x);
    expect(e.message).not.toMatch(/idempotency/);
  });

  it("status and prove show the states and the retries", async () => {
    const sendPayment = record(
      async (_a: { paymentId: string }) => {
        throw new Error("no answer");
      },
      { name: "send_payment", idempotency: "/paymentId" },
    );
    for (let i = 0; i < 2; i++) await expect(sendPayment({ paymentId: "pay-9" })).rejects.toThrow();
    const status = await cli("status");
    expect(status).toContain("calls: claims-project send_payment: 1 unknown (the newest call of each idempotency key)");
    expect(status).toContain("a retry with the same idempotency key could repeat the action");
    expect(await cli("prove")).toContain(
      "Uncertain  2 calls with an unknown outcome, 1 retry linked to an earlier call",
    );
  });

  it("refuses a bad configuration", () => {
    expect(() => record(() => 1, { name: "t", idempotency: "paymentId" })).toThrow(/JSON Pointer/);
    expect(() => record(() => 1, { name: "t", idempotency: { field: "/id", refuse: "always" as any } })).toThrow(
      /refuse/,
    );
    expect(() => record(() => 1, { name: "t", idempotency: { key: "/id" } as any })).toThrow(/unknown keys/);
  });
});
