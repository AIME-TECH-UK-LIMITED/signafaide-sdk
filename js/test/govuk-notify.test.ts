// GOV.UK Notify (wrapNotify): the real notifications-node-client, its HTTP answered by a stand-in
// for axios with the JSON shapes of Notify's API documentation. Synthetic data only.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { describe, expect, it } from "vitest";
import { NOTIFY_TOOL_NAMES, SignafaideBlocked, recipientOrigin, wrapNotify } from "../src/index.js";
import { toolNote } from "../src/coverage.js";
import { records, useProject } from "./helpers.js";
import { getRecorder } from "../src/runtime.js";

const require = createRequire(import.meta.url);
const { NotifyClient } = require("notifications-node-client");

const ctx = useProject();
const TEMPLATES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../templates/govuk-notify");
// The shape of a Notify API key: <key name>-<service id>-<secret>, both ids UUIDs (synthetic).
const API_KEY = "test_key-11111111-2222-4333-8444-555555555555-66666666-7777-4888-9999-aaaaaaaaaaaa";
const TEMPLATE_ID = "f33517ff-2a88-4f6e-b855-c550268ce08a";
const sends = (agent: string) => records(agent).filter((r) => !toolNote(r.envelope.kind, r.envelope.name));

function client() {
  const sent: { url: string; data: any; auth: string }[] = [];
  const c = new NotifyClient(API_KEY);
  // axios as the client calls it: one request object in, a response with `data` (and the request
  // config, holding the signed token) out.
  c.setClient(async (req: any) => {
    sent.push({ url: req.url, data: req.data, auth: req.headers.Authorization });
    const id = `740e5834-3a29-46b4-9a6f-${String(sent.length).padStart(12, "0")}`;
    if (req.data.template_id === "bad") {
      const err: any = new Error("Request failed with status code 400");
      err.response = {
        status: 400,
        data: { status_code: 400, errors: [{ error: "BadRequestError", message: "Template not found" }] },
      };
      throw err;
    }
    const kind = req.url.split("/").pop();
    const data =
      "content" in req.data
        ? { id, reference: req.data.reference, postage: req.data.postage ?? "second" }
        : {
            id,
            reference: req.data.reference,
            uri: `https://api.notifications.service.gov.uk/v2/notifications/${id}`,
            template: {
              id: req.data.template_id,
              version: 1,
              uri: "https://api.notifications.service.gov.uk/v2/template/x",
            },
            content:
              kind === "email"
                ? { subject: "Your appointment", body: "See you soon", from_email: "service@example.org" }
                : { body: "See you soon" },
          };
    return { status: 201, statusText: "Created", data, headers: {}, config: req };
  });
  return { c, sent };
}

describe("wrapNotify", () => {
  it("records a send: its input, the recipient's origin and Notify's notification id", async () => {
    const { c, sent } = client();
    const notify = wrapNotify(c, {
      agent: "benefits-bot",
      instruction: "Please email applicant@example.org their slot.",
    });
    const res = await notify.sendEmail(TEMPLATE_ID, "Applicant@Example.org", {
      personalisation: { slot: "10:00" },
      reference: "r1",
    });
    expect(res.data.id).toMatch(/^740e5834/);
    expect(sent[0].url).toMatch(/\/v2\/notifications\/email$/);
    const [d, o] = sends("benefits-bot");
    expect([d.envelope.kind, d.envelope.name]).toEqual(["decision", "notify_send_email"]);
    expect(d.content!.input).toEqual({
      email_address: "Applicant@Example.org",
      template_id: TEMPLATE_ID,
      personalisation: { slot: "10:00" },
      reference: "r1",
      recipient_origin: "instruction",
    });
    expect((o.content!.output as any).notification_id).toBe(res.data.id);
    expect((o.content!.output as any).response).toEqual(res.data);
    // The signed request token and the API key never reach a record.
    const text = JSON.stringify(records("benefits-bot"));
    expect(text).not.toContain("Bearer");
    expect(text).not.toContain("aaaaaaaaaaaa");
  });

  it("records every send kind under the same tool names as the Python SDK", async () => {
    const { c, sent } = client();
    const notify = wrapNotify(c, {
      agent: "benefits-bot",
      instruction: () => "Text 07700 900123, and write to A. Applicant, 1 Example Street, SW1A 2AA.",
    });
    await notify.sendSms(TEMPLATE_ID, "+44 7700 900123");
    await notify.sendLetter(TEMPLATE_ID, {
      personalisation: {
        address_line_1: "A. Applicant",
        address_line_2: "1 Example Street",
        address_line_3: "sw1a2aa",
      },
    });
    const pdf = Buffer.from("%PDF-1.7 synthetic letter");
    await notify.sendPrecompiledLetter("letter-1", pdf, "first");
    expect(sent[2].data.content).toBe("JVBERi0xLjcgc3ludGhldGljIGxldHRlcg==");
    const recs = sends("benefits-bot");
    expect(recs.filter((_, i) => i % 2 === 0).map((r) => r.envelope.name)).toEqual([
      "notify_send_sms",
      "notify_send_letter",
      "notify_send_precompiled_letter",
    ]);
    expect(recs.filter((_, i) => i % 2 === 0).map((r) => (r.content!.input as any).recipient_origin)).toEqual([
      "instruction",
      "instruction",
      "unknown",
    ]);
    expect((recs[4].content!.input as any).pdf_file).toEqual({ sha256: bytesToHex(sha256(pdf)), bytes: 25 });
    expect(Object.values(NOTIFY_TOOL_NAMES)).toContain("notify_send_precompiled_letter");
    // Everything else on the client is the client's own.
    expect(typeof notify.getNotificationById).toBe("function");
  });

  it("records a refused send as an error and passes the error on", async () => {
    const { c } = client();
    const notify = wrapNotify(c, { agent: "benefits-bot" });
    await expect(notify.sendEmail("bad", "someone@example.org")).rejects.toThrow(/status code 400/);
    const [d, o] = sends("benefits-bot");
    expect((d.content!.input as any).recipient_origin).toBe("unknown");
    expect((o.content as any).error.message).toMatch(/status code 400/);
  });

  it("matches recipients as the Python SDK does", () => {
    const i = "Email jo.bloggs@example.org (not jo@example.org) or call +44 (0)20 7946 0000; letter to SW1A 2AA.";
    expect(recipientOrigin("email", "JO.BLOGGS@example.org", i)).toBe("instruction");
    expect(recipientOrigin("email", "bloggs@example.org", i)).toBe("not_in_instruction");
    expect(recipientOrigin("email", "attacker@example.net", i)).toBe("not_in_instruction");
    expect(recipientOrigin("sms", "02079460000", "call 020 7946 0000 please")).toBe("instruction");
    expect(recipientOrigin("sms", "+442079460000", "call 020 7946 0000 please")).toBe("instruction");
    expect(recipientOrigin("sms", "07700900999", "call 020 7946 0000 please")).toBe("not_in_instruction");
    // A letter: every non-empty address line, the street included; a postcode alone is not enough.
    const uk = { address_line_1: "Jo Bloggs", address_line_2: "1 High Street", address_line_3: "SW1A 2AA" };
    expect(recipientOrigin("letter", uk, "Write to jo bloggs, 1 high street, sw1a2aa.")).toBe("instruction");
    expect(recipientOrigin("letter", uk, "Write to Jo Bloggs at SW1A 2AA")).toBe("not_in_instruction");
    expect(recipientOrigin("letter", uk, i)).toBe("not_in_instruction");
    // A postcode inside a longer run of letters and digits is not that postcode.
    const w1 = { address_line_1: "Jo Bloggs", address_line_3: "W1 1AA" };
    expect(recipientOrigin("letter", w1, "Jo Bloggs ref XW11AAB")).toBe("not_in_instruction");
    // A first line that is the postcode, or one character, names nobody: never a match.
    const pc = { address_line_1: "SW1A 2AA", address_line_2: "SW1A 2AA" };
    expect(recipientOrigin("letter", pc, "SW1A 2AA")).toBe("not_in_instruction");
    const one = { address_line_1: "A", address_line_2: "SW1A 2AA" };
    expect(recipientOrigin("letter", one, "A SW1A 2AA")).toBe("not_in_instruction");
    // SMS: the UK trunk prefix "(0)" after +44 is read; a recipient with letters is no number.
    expect(recipientOrigin("sms", "07700900123", "Text +44 (0)7700 900123 please")).toBe("instruction");
    expect(recipientOrigin("sms", "07700900123abc", "Text 07700900123")).toBe("not_in_instruction");
    expect(recipientOrigin("email", "a@example.org", null)).toBe("unknown");
    expect(recipientOrigin("email", "a@example.org", "   ")).toBe("unknown");
    expect(recipientOrigin("letter", { address_line_1: "" }, i)).toBe("unknown");
  });

  it("the template checks file blocks a recipient the agent read elsewhere", async () => {
    fs.copyFileSync(path.join(TEMPLATES, "signafaide.checks.json"), path.join(ctx.root, "signafaide.checks.json"));
    const { c, sent } = client();
    const notify = wrapNotify(c, { agent: "benefits-bot", instruction: "Remind applicant@example.org of the slot." });
    await notify.sendEmail(TEMPLATE_ID, "applicant@example.org");
    const err = await notify.sendEmail(TEMPLATE_ID, "collector@example.net").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignafaideBlocked);
    expect((err as SignafaideBlocked).rule).toBe("notify-recipient-origin");
    expect(sent.length).toBe(1);
  });

  it("the template checks file blocks a send with no instruction too", async () => {
    fs.copyFileSync(path.join(TEMPLATES, "signafaide.checks.json"), path.join(ctx.root, "signafaide.checks.json"));
    const { c, sent } = client();
    const notify = wrapNotify(c, { agent: "benefits-bot" });
    const letter = {
      personalisation: { address_line_1: "Jo Bloggs", address_line_2: "1 High Street", address_line_3: "SW1A 2AA" },
    };
    for (const send of [
      () => notify.sendEmail(TEMPLATE_ID, "applicant@example.org"),
      () => notify.sendSms(TEMPLATE_ID, "07700900123"),
      () => notify.sendLetter(TEMPLATE_ID, letter),
    ]) {
      const err = await send().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(SignafaideBlocked);
      expect((err as SignafaideBlocked).rule).toBe("notify-recipient-origin");
    }
    expect(sent.length).toBe(0);
  });

  it("refuses a send with more arguments than the client takes, before anything is sent or recorded", async () => {
    const { c, sent } = client();
    const notify = wrapNotify(c, { agent: "benefits-bot", instruction: "Remind applicant@example.org." });
    const extra = notify.sendEmail as unknown as (...a: unknown[]) => Promise<unknown>;
    await expect(extra(TEMPLATE_ID, "applicant@example.org", {}, "one too many")).rejects.toThrow(/did not send it/);
    expect(sent.length).toBe(0);
    expect(
      getRecorder()
        .state.chains()
        .filter((ch) => ch.split("/")[2] === "benefits-bot"),
    ).toEqual([]);
  });

  it("matches spec/notify-recipient-cases.json, as the Python SDK does (ASCII only)", () => {
    const doc = JSON.parse(fs.readFileSync(path.resolve(TEMPLATES, "../../spec/notify-recipient-cases.json"), "utf8"));
    expect(doc.cases.length).toBeGreaterThanOrEqual(50);
    for (const [kind, recipient, instruction, want] of doc.cases)
      expect(recipientOrigin(kind, recipient, instruction), JSON.stringify([kind, recipient, instruction])).toBe(want);
  });

  it("reads a long instruction in linear time (no backtracking)", () => {
    for (const c of ["!", ".", "1", "a@"]) {
      const start = Date.now();
      recipientOrigin("email", "a@example.org", c.repeat(200_000));
      recipientOrigin("sms", "07700900123", c.repeat(200_000));
      expect(Date.now() - start).toBeLessThan(2000);
    }
  });

  it("refuses an object that is not a Notify client", () => {
    expect(() => wrapNotify({})).toThrow(/GOV.UK Notify client/);
  });
});
