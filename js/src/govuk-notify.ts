/** signafAIde for GOV.UK Notify: a signed record of every email, text message and letter an agent
 * sends through the Notify client (`notifications-node-client`), with where the recipient came
 * from. The Python SDK's `signafaide.govuk_notify` records the same calls under the same tool
 * names and fields, so one rule names them in both. Node only. */

import { sha256Hex } from "./crypto.js";
import { Spec, type WrapOptions } from "./record.js";
import { ADAPTERS } from "./telemetry.js";
import type { IdempotencyOption } from "./calls.js";

/** The Notify client's send methods, and the tool name each is recorded under. */
export const NOTIFY_TOOL_NAMES = {
  sendEmail: "notify_send_email",
  sendSms: "notify_send_sms",
  sendLetter: "notify_send_letter",
  sendPrecompiledLetter: "notify_send_precompiled_letter",
} as const;

type Method = keyof typeof NOTIFY_TOOL_NAMES;

/** How many arguments each send of notifications-node-client takes. */
const ARITY: Record<Method, number> = { sendEmail: 3, sendSms: 3, sendLetter: 2, sendPrecompiledLetter: 3 };

/** Where a recipient came from (recorded as `recipient_origin` in the decision's input). */
export type RecipientOrigin = "instruction" | "not_in_instruction" | "unknown";

export interface NotifyOptions extends Omit<WrapOptions, "idempotency"> {
  /** The user's instruction the agent is acting on, or a function that returns the current one
   * (called at each send): it decides `recipient_origin`. */
  instruction?: string | (() => string | null | undefined);
  /** Per tool name (`notify_send_email`), how its calls are tracked (spec 1.2, see `record`). */
  idempotency?: Record<string, IdempotencyOption>;
}

// Both scans are linear (no backtracking regular expression over the instruction).
const EMAIL_STOP = new Set([..."<>()[],;:\"'"]);
const PHONE_CHARS = new Set([..."0123456789+().-"]);

/** The email addresses an instruction holds: each run of characters between whitespace and
 * `<>()[],;:"'` with an `@` that is neither its first nor its last character, trailing dots dropped. */
function emailsIn(text: string): string[] {
  const out: string[] = [];
  let token = "";
  for (const c of text + " ") {
    if (/\s/.test(c) || EMAIL_STOP.has(c)) {
      if (token.slice(1, -1).includes("@")) {
        let end = token.length;
        while (end > 0 && token[end - 1] === ".") end--;
        out.push(token.slice(0, end));
      }
      token = "";
    } else token += c;
  }
  return out;
}

/** The phone numbers an instruction holds: each run of digits, whitespace and `+().-`, from its
 * first digit to its last, when that span is at least 7 characters long. */
function phonesIn(text: string): string[] {
  const out: string[] = [];
  let run = "";
  for (const c of text + "x") {
    if (PHONE_CHARS.has(c) || /\s/.test(c)) {
      run += c;
      continue;
    }
    const first = run.search(/\d/);
    if (first >= 0) {
      let last = run.length - 1;
      while (!/\d/.test(run[last])) last--;
      if (last - first + 1 >= 7) out.push(run.slice(first, last + 1));
    }
    run = "";
  }
  return out;
}
const ADDRESS_LINES = [1, 2, 3, 4, 5, 6, 7].map((i) => `address_line_${i}`);
/** A UK postcode, spaces removed and in capitals (the outward code, then the inward code). */
const UK_POSTCODE = /^(?:GIR0AA|[A-Z]{1,2}[0-9][A-Z0-9]?[0-9][A-Z]{2})$/;

/** Whether `instruction` holds `line`, spaces and letter case ignored, not as part of a longer word
 * or number. */
function addressLineIn(line: string, instruction: string): boolean {
  const chars = [...line].filter((c) => !/\s/.test(c));
  const esc = (c: string) => c.replace(/[.*+?^${}()|[\]\\/-]/g, (m) => "\\" + m);
  return new RegExp(`(?<![0-9A-Za-z])${chars.map(esc).join("\\s*")}(?![0-9A-Za-z])`, "i").test(instruction);
}

/** The address lines a letter's instruction must hold: the first line and the postcode for an
 * address in the UK (its last line a UK postcode), every line for any other (abroad, BFPO). */
function letterLinesNeeded(personalisation: Record<string, unknown>): string[] {
  const lines = ADDRESS_LINES.map((k) => personalisation[k])
    .filter((x): x is string => typeof x === "string" && x.trim() !== "")
    .map((x) => x.trim());
  if (!lines.length) return [];
  const last = lines[lines.length - 1];
  if (UK_POSTCODE.test(last.replace(/\s+/g, "").toUpperCase())) return [...new Set([lines[0], last])];
  return lines;
}

/** A phone number as digits, in the national form for a UK number. */
function digits(phone: string): string {
  let d = phone.replace(/\D/g, "");
  if (d.startsWith("00")) d = d.slice(2);
  if (d.startsWith("44") && d.length >= 12) d = "0" + d.slice(2);
  return d;
}

const fold = (s: string): string => s.toLowerCase();

/** Whether `recipient` (an email address, a phone number, or a letter's `personalisation`)
 * appears in `instruction`. `kind` is `email`, `sms`, `letter` or `precompiled_letter`. The same
 * matching as the Python SDK's `recipient_origin`. */
export function recipientOrigin(
  kind: string,
  recipient: unknown,
  instruction: string | null | undefined,
): RecipientOrigin {
  if (typeof instruction !== "string" || !instruction.trim()) return "unknown";
  if (kind === "email" && typeof recipient === "string" && recipient.trim()) {
    const want = fold(recipient.trim());
    const found = new Set(emailsIn(instruction).map(fold));
    return found.has(want) ? "instruction" : "not_in_instruction";
  }
  if (kind === "sms" && typeof recipient === "string" && digits(recipient)) {
    const found = new Set(phonesIn(instruction).map(digits));
    return found.has(digits(recipient)) ? "instruction" : "not_in_instruction";
  }
  if (kind === "letter" && recipient && typeof recipient === "object" && !Array.isArray(recipient)) {
    const needed = letterLinesNeeded(recipient as Record<string, unknown>);
    if (!needed.length) return "unknown";
    return needed.every((line) => addressLineIn(line, instruction)) ? "instruction" : "not_in_instruction";
  }
  return "unknown";
}

function instructionText(i: NotifyOptions["instruction"]): string | null {
  const v = typeof i === "function" ? i() : i;
  return typeof v === "string" ? v : null;
}

/** The outcome of a send: Notify's notification id first, then Notify's answer (the response's
 * `data`, never the HTTP request with its signed token). */
function response(out: unknown): unknown {
  const data = out && typeof out === "object" && "data" in out ? (out as { data: unknown }).data : out;
  const id = data && typeof data === "object" ? (data as { id?: unknown }).id : undefined;
  return { notification_id: typeof id === "string" ? id : null, response: data ?? null };
}

/** The decision's input of a send: the Notify API's own field names, as the Python SDK records
 * them, without the fields left out. */
function inputOf(method: Method, args: unknown[]): Record<string, unknown> {
  const opts = (args[method === "sendLetter" ? 1 : 2] ?? {}) as Record<string, unknown>;
  const o = opts && typeof opts === "object" ? opts : {};
  let named: Record<string, unknown>;
  if (method === "sendEmail")
    named = {
      email_address: args[1],
      template_id: args[0],
      personalisation: o.personalisation,
      reference: o.reference,
      email_reply_to_id: o.emailReplyToId,
      one_click_unsubscribe_url: o.oneClickUnsubscribeURL,
      sanitise_content_for: o.sanitiseContentFor,
    };
  else if (method === "sendSms")
    named = {
      phone_number: args[1],
      template_id: args[0],
      personalisation: o.personalisation,
      reference: o.reference,
      sms_sender_id: o.smsSenderId,
    };
  else if (method === "sendLetter")
    named = { template_id: args[0], personalisation: o.personalisation, reference: o.reference };
  else {
    const pdf = args[1];
    const bytes =
      typeof pdf === "string" ? new TextEncoder().encode(pdf) : pdf instanceof Uint8Array ? new Uint8Array(pdf) : null;
    named = {
      reference: args[0],
      // Its size and SHA-256, never its bytes.
      pdf_file: bytes ? { sha256: sha256Hex(bytes), bytes: bytes.length } : { type: typeof pdf },
      postage: args[2],
    };
  }
  return Object.fromEntries(Object.entries(named).filter(([, v]) => v !== undefined && v !== null));
}

/**
 * Record the send calls of a GOV.UK Notify client (`new NotifyClient(apiKey)` from
 * `notifications-node-client`): `sendEmail`, `sendSms`, `sendLetter` and `sendPrecompiledLetter`,
 * each a decision before the call and an outcome after it, with the tool-call checks, rules and
 * (`strict: true`) the witness's ruling in between. Every other method is the client's own. The
 * decision's input holds `recipient_origin`: `instruction` when the recipient appears in the user's
 * instruction, `not_in_instruction` when it does not, `unknown` without an instruction or for a
 * precompiled letter. The outcome holds `notification_id`, Notify's id of the message.
 */
export function wrapNotify<T extends object>(client: T, opts: NotifyOptions = {}): T {
  const c = client as Record<string, unknown>;
  const methods = (Object.keys(NOTIFY_TOOL_NAMES) as Method[]).filter((m) => typeof c[m] === "function");
  if (!methods.length)
    throw new TypeError(
      `wrapNotify needs a GOV.UK Notify client (NotifyClient), not ${client === null ? "null" : typeof client}`,
    );
  ADAPTERS.add("govuk-notify");
  const { instruction, idempotency = {}, declareTools = true, ...rest } = opts;
  const specs = new Map<Method, Spec>(
    methods.map((m) => {
      const name = NOTIFY_TOOL_NAMES[m];
      return [m, new Spec(name, { ...rest, name, idempotency: idempotency[name] }, declareTools)];
    }),
  );
  const senders = new Map<Method, (...args: unknown[]) => unknown>();
  for (const m of methods) {
    const spec = specs.get(m)!;
    const inner = c[m] as (...args: unknown[]) => unknown;
    senders.set(m, (...args: unknown[]) => {
      // Fail closed: a call with arguments the wrapper does not read is neither sent nor recorded.
      if (args.length > ARITY[m])
        return Promise.reject(
          new TypeError(
            `${m}() takes at most ${ARITY[m]} arguments (${args.length} given); signafAIde did not send it`,
          ),
        );
      const input = inputOf(m, args);
      const kind =
        m === "sendEmail" ? "email" : m === "sendSms" ? "sms" : m === "sendLetter" ? "letter" : "precompiled";
      const to = m === "sendEmail" || m === "sendSms" ? args[1] : m === "sendLetter" ? input.personalisation : null;
      input.recipient_origin =
        kind === "precompiled" ? "unknown" : recipientOrigin(kind, to, instructionText(instruction));
      try {
        return Promise.resolve(spec.call(input, () => inner.apply(client, args), undefined, response));
      } catch (e) {
        return Promise.reject(e);
      }
    });
  }
  return new Proxy(client, {
    get(target, prop, receiver) {
      const s = typeof prop === "string" ? senders.get(prop as Method) : undefined;
      return s ?? Reflect.get(target, prop, receiver);
    },
  });
}
