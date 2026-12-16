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

// Matching is on ASCII only, the same in the Python and TypeScript SDKs: letters are lowercased
// A-Z only, whitespace is these six characters only, and digits are 0-9 only. A lookalike from
// another script (ſ, the Kelvin sign, a fullwidth or Arabic-Indic digit, a ligature) never matches
// its ASCII twin, and a zero-width or control character is part of the text, never a space.
const WS = new Set([" ", "\t", "\n", "\v", "\f", "\r"]);
const WS_CLASS = "[ \\t\\n\\v\\f\\r]";
const EMAIL_STOP = new Set([..."<>()[],;:\"'"]);
const PHONE_CHARS = new Set([..."0123456789+().-"]);

/** `text` with A-Z lowercased and nothing else changed. */
const lower = (text: string): string => text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

/** `text` without the ASCII whitespace at its ends. */
function strip(text: string): string {
  let a = 0;
  let b = text.length;
  while (a < b && WS.has(text[a])) a++;
  while (b > a && WS.has(text[b - 1])) b--;
  return text.slice(a, b);
}

// Both scans are linear (no backtracking regular expression over the instruction).
/** The email addresses an instruction holds: each run of characters between ASCII whitespace and
 * `<>()[],;:"'` with an `@` that is neither its first nor its last character, trailing dots dropped. */
function emailsIn(text: string): string[] {
  const out: string[] = [];
  let token = "";
  for (const c of text + " ") {
    if (WS.has(c) || EMAIL_STOP.has(c)) {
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

/** The phone numbers an instruction holds: each run of digits, ASCII whitespace and `+().-`, from
 * its first digit to its last, when that span is at least 7 characters long. */
function phonesIn(text: string): string[] {
  const out: string[] = [];
  let run = "";
  for (const c of text + "x") {
    if (PHONE_CHARS.has(c) || WS.has(c)) {
      run += c;
      continue;
    }
    const first = run.search(/[0-9]/);
    if (first >= 0) {
      let last = run.length - 1;
      while (!/[0-9]/.test(run[last])) last--;
      if (last - first + 1 >= 7) out.push(run.slice(first, last + 1));
    }
    run = "";
  }
  return out;
}
const ADDRESS_LINES = [1, 2, 3, 4, 5, 6, 7].map((i) => `address_line_${i}`);
/** A UK postcode, spaces removed and in capitals (the outward code, then the inward code). */
const UK_POSTCODE = /^(?:GIR0AA|[A-Z]{1,2}[0-9][A-Z0-9]?[0-9][A-Z]{2})$/;

/** Whether `instruction` holds `line`, ASCII whitespace and A-Z letter case ignored, not as part of
 * a longer ASCII word or number. */
function addressLineIn(line: string, instruction: string): boolean {
  const chars = [...lower(line)].filter((c) => !WS.has(c));
  const esc = (c: string) => c.replace(/[.*+?^${}()|[\]\\/-]/g, (m) => "\\" + m);
  return new RegExp(`(?<![0-9A-Za-z])${chars.map(esc).join(`${WS_CLASS}*`)}(?![0-9A-Za-z])`).test(lower(instruction));
}

/** A letter's origin: every non-empty address line must be in the instruction, the street
 * included. A first line that is only a postcode or one character names nobody, so it never counts
 * as a match; a line that is not text cannot be shown to be in it. */
function letterOrigin(personalisation: Record<string, unknown>, instruction: string): RecipientOrigin {
  const lines: string[] = [];
  for (const k of ADDRESS_LINES) {
    const v = personalisation[k];
    if (v === undefined || v === null) continue;
    if (typeof v !== "string") return "not_in_instruction";
    if (strip(v)) lines.push(strip(v));
  }
  if (!lines.length) return "unknown";
  const first = [...lines[0]].filter((c) => !WS.has(c)).join("");
  if ([...first].length <= 1 || UK_POSTCODE.test(first.toUpperCase())) return "not_in_instruction";
  return lines.every((l) => addressLineIn(l, instruction)) ? "instruction" : "not_in_instruction";
}

/** A phone number as digits 0-9, in the national form for a UK number: `+44 7700 900123`,
 * `+44 (0)7700 900123`, `0044 7700 900123` and `07700 900123` are all `07700900123`. */
function digits(phone: string): string {
  let d = phone
    .split("(0)")
    .join("")
    .replace(/[^0-9]/g, "");
  if (d.startsWith("00")) d = d.slice(2);
  if (d.startsWith("44") && d.length >= 12) d = "0" + d.slice(2);
  return d;
}

/** Whether `recipient` (an email address, a phone number, or a letter's `personalisation`)
 * appears in `instruction`. `kind` is `email`, `sms`, `letter` or `precompiled_letter`. ASCII only,
 * as the Python SDK's `recipient_origin`. */
export function recipientOrigin(
  kind: string,
  recipient: unknown,
  instruction: string | null | undefined,
): RecipientOrigin {
  if (typeof instruction !== "string" || !strip(instruction)) return "unknown";
  if (kind === "email" && typeof recipient === "string" && strip(recipient)) {
    const want = lower(strip(recipient));
    const found = new Set(emailsIn(instruction).map(lower));
    return found.has(want) ? "instruction" : "not_in_instruction";
  }
  if (kind === "sms" && typeof recipient === "string" && digits(recipient)) {
    // A recipient with anything but phone characters is not a phone number the text can hold.
    if ([...recipient].some((c) => !PHONE_CHARS.has(c) && !WS.has(c))) return "not_in_instruction";
    const found = new Set(phonesIn(instruction).map(digits));
    return found.has(digits(recipient)) ? "instruction" : "not_in_instruction";
  }
  if (kind === "letter" && recipient && typeof recipient === "object" && !Array.isArray(recipient))
    return letterOrigin(recipient as Record<string, unknown>, instruction);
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
