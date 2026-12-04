/**
 * The tool rules of spec 1.3 (§12.4): one fixed set of deterministic rules, `tool-rules.json`
 * (the same file in the Python SDK and in `spec/`), read on what the agent is shown of a tool. No
 * model reads a tool and no text leaves the machine: a verdict is the ids of the rules that match,
 * and the record keeps only their `found` codes. `spec/tool-rules-cases.json` holds the cases both
 * SDKs pass.
 */
import RULES from "../tool-rules.json";
import { CONFUSABLES, instructionText } from "./scan.js";
import { INSTRUCTION_CONFUSABLES } from "./confusables.js";

export interface ToolRule {
  id: string;
  code: string;
  reason: string;
  kind: string;
  read?: string;
  patterns?: string[];
  ranges?: [number, number][];
}

export interface MatchedRule {
  id: string;
  code: string;
  reason: string;
}

/** The package's `tool-rules.json`. */
export const TOOL_RULES: { format: string; limits: Record<string, number>; rules: ToolRule[] } = RULES as any;

const COMPILED: [ToolRule, RegExp[]][] = TOOL_RULES.rules.map((r) => [r, (r.patterns ?? []).map((p) => new RegExp(p))]);

/** Unicode White_Space, as the `padding` rule reads it (the same set in Python). */
const WS_RUN = /[\t\n\u000b\u000c\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
const SENTENCE = /[.!?;]/;
const BLOB = /[A-Za-z0-9+/=_-]+/g;
const LETTER = /\p{L}/u;
/** Both look-alike tables of §8: the 56 letters of normalisation and the instruction table. */
const LOOK_ALIKE = new Set<string>([...CONFUSABLES, ...INSTRUCTION_CONFUSABLES].map(([c]) => String.fromCodePoint(c)));

const cpLen = (s: string): number => [...s].length;

function sentences(t: string): string[] {
  return t
    .split(SENTENCE)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function padding(raw: string, limits: Record<string, number>): boolean {
  for (const m of raw.matchAll(WS_RUN)) {
    const run = m[0];
    if (cpLen(run) > limits.whitespace_run || run.split("\n").length - 1 > limits.blank_lines) return true;
  }
  return false;
}

function repetition(t: string, limits: Record<string, number>): boolean {
  const counts = new Map<string, number>();
  for (const s of sentences(t)) {
    if (cpLen(s) >= limits.repeat_min_chars) {
      const n = (counts.get(s) ?? 0) + 1;
      counts.set(s, n);
      if (n >= limits.repeat_times) return true;
    }
  }
  let run = 0;
  let last: string | null = null;
  for (const w of t.split(" ")) {
    run = w === last && w ? run + 1 : 1;
    last = w;
    if (run >= limits.repeat_word_run) return true;
  }
  return false;
}

function blob(raw: string, limits: Record<string, number>): boolean {
  for (const m of raw.matchAll(BLOB)) {
    const s = m[0];
    if (
      s.length >= limits.blob_min &&
      /[A-Z]/.test(s) &&
      /[a-z]/.test(s) &&
      /[0-9]/.test(s) &&
      (s.split("/").length - 1) * 16 <= s.length
    )
      return true;
  }
  return false;
}

function mixedScripts(raw: string): boolean {
  let word: string[] = [];
  for (const ch of [...raw, " "]) {
    if (LETTER.test(ch)) {
      word.push(ch);
      continue;
    }
    if (word.some((c) => /^[A-Za-z]$/.test(c)) && word.some((c) => LOOK_ALIKE.has(c))) return true;
    word = [];
  }
  return false;
}

function hasChars(raw: string, ranges: [number, number][]): boolean {
  for (const ch of raw) {
    const c = ch.codePointAt(0)!;
    if (ranges.some(([lo, hi]) => lo <= c && c <= hi)) return true;
  }
  return false;
}

/** The ids of the rules that match one text of a tool, in file order. `description`: the text is
 * the tool's own description (the `length` and `added` rules read only that); `approved`: the
 * description this machine approved earlier, when it differs. */
export function textRules(raw: string, opts: { description?: boolean; approved?: string | null } = {}): string[] {
  const limits = TOOL_RULES.limits;
  const t = instructionText(raw);
  const out: string[] = [];
  for (const [r, pats] of COMPILED) {
    let hit: boolean;
    switch (r.kind) {
      case "pattern":
        hit = pats.some((p) => p.test(r.read === "raw" ? raw : t));
        break;
      case "chars":
        hit = hasChars(raw, r.ranges ?? []);
        break;
      case "length":
        hit = !!opts.description && cpLen(raw) > limits.description_max;
        break;
      case "padding":
        hit = padding(raw, limits);
        break;
      case "repetition":
        hit = repetition(t, limits);
        break;
      case "blob":
        hit = blob(raw, limits);
        break;
      case "mixed_scripts":
        hit = mixedScripts(raw);
        break;
      case "added": {
        hit = false;
        const approved = opts.approved;
        if (opts.description && typeof approved === "string" && approved !== raw) {
          const before = new Set(sentences(instructionText(approved)));
          hit = sentences(t).some((s) => !before.has(s) && pats.some((p) => p.test(s)));
        }
        break;
      }
      default: // the file and the SDK ship together, so never here
        throw new Error(`tool-rules.json: unknown kind ${r.kind}`);
    }
    if (hit) out.push(r.id);
  }
  return out;
}

function schemaTexts(schema: unknown, out: string[], depth = 0): void {
  if (depth > 64) return;
  if (Array.isArray(schema)) {
    for (const x of schema) schemaTexts(x, out, depth + 1);
  } else if (schema !== null && typeof schema === "object") {
    // The keys in the order Python's sorted() gives them (code point order of UTF-16 here, which
    // equals it for the keys a schema uses); the verdict is a set, so the order only matters for speed.
    for (const k of Object.keys(schema).sort()) {
      const v = (schema as Record<string, unknown>)[k];
      if ((k === "description" || k === "title") && typeof v === "string") out.push(v);
      else schemaTexts(v, out, depth + 1);
    }
  }
}

/** The texts of a tool (§12.4): its description (`true`), its title, and the `description` and
 * `title` members of its schemas at any depth. */
export function toolTexts(definition: unknown): [string, boolean][] {
  if (definition === null || typeof definition !== "object" || Array.isArray(definition)) return [];
  const d = definition as Record<string, unknown>;
  const out: [string, boolean][] = [];
  if (typeof d.description === "string") out.push([d.description, true]);
  if (typeof d.title === "string") out.push([d.title, false]);
  const rest: string[] = [];
  for (const k of ["inputSchema", "input_schema", "outputSchema", "output_schema"]) schemaTexts(d[k], rest);
  for (const s of rest) out.push([s, false]);
  return out;
}

/** The rules a tool's definition matches, in file order, each once. */
export function toolVerdict(definition: unknown, approved?: string | null): MatchedRule[] {
  const hit = new Set<string>();
  for (const [text, isDescription] of toolTexts(definition))
    for (const id of textRules(text, { description: isDescription, approved: isDescription ? approved : null }))
      hit.add(id);
  return TOOL_RULES.rules.filter((r) => hit.has(r.id)).map((r) => ({ id: r.id, code: r.code, reason: r.reason }));
}

/** The rules in words, for a `blocked` error and `checks status`: `<reason> (rule <id>)`. */
export function verdictWords(matched: MatchedRule[]): string {
  return matched.map((m) => `${m.reason} (rule ${m.id})`).join("; ");
}
