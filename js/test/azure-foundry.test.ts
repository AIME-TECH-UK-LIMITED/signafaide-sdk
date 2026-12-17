/** The TypeScript span processor and the spans of an Azure AI Foundry Agent Service run: the spans
 * azure-ai-agents writes for a run with a local function tool, recorded by
 * python/tests/test_azure_foundry.py from the real instrumentation, are replayed into a real
 * tracer provider. No span is a tool call by any convention the processor reads, so nothing is
 * recorded; the same replay of an `execute_tool` span is recorded (the control). */

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { BasicTracerProvider } from "@opentelemetry/sdk-trace-base";
import { describe, expect, it } from "vitest";
import { SignafaideSpanProcessor, toolCall } from "../src/otel.js";
import { getRecorder } from "../src/runtime.js";
import { useProject } from "./helpers.js";

useProject();

interface FixtureSpan {
  name: string;
  attributes: Record<string, string | number | boolean>;
  events: { name: string; attributes: Record<string, string> }[];
}
const FIXTURE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../python/tests/fixtures/azure-ai-agents-spans.json",
);
const spans: FixtureSpan[] = JSON.parse(fs.readFileSync(FIXTURE, "utf8")).spans;

function replay(list: FixtureSpan[]): string[] {
  const provider = new BasicTracerProvider({
    spanProcessors: [new SignafaideSpanProcessor({ agent: "casework-bot" })],
  });
  const tracer = provider.getTracer("replay");
  for (const s of list) {
    const span = tracer.startSpan(s.name, { attributes: s.attributes });
    for (const e of s.events) span.addEvent(e.name, e.attributes);
    span.end();
  }
  const rec = getRecorder();
  return rec.state
    .chains()
    .filter((c) => c.endsWith("/casework-bot"))
    .flatMap((c) => rec.state.readAll(c))
    .filter((r) => r.envelope.kind !== "note")
    .map((r) => `${r.envelope.kind} ${r.envelope.name}`);
}

describe("Azure AI Foundry Agent Service spans", () => {
  it("holds the run's spans, with the tool call only as an event of submit_tool_outputs", () => {
    const ops = spans.map((s) => s.attributes["gen_ai.operation.name"]);
    expect(ops).toContain("submit_tool_outputs");
    expect(ops).not.toContain("execute_tool");
    const submit = spans.find((s) => s.attributes["gen_ai.operation.name"] === "submit_tool_outputs")!;
    expect(submit.events[0].name).toBe("gen_ai.tool.message");
    for (const s of spans) expect(toolCall(s.name, s.attributes)).toBeNull();
  });

  it("records nothing from them", () => {
    expect(replay(spans)).toEqual([]);
  });

  it("records an execute_tool span replayed the same way (the control)", () => {
    const control: FixtureSpan = {
      name: "execute_tool lookup_case",
      attributes: {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": "lookup_case",
        "gen_ai.tool.call.id": "call_1",
        "gen_ai.tool.call.arguments": '{"case_id": "C-1"}',
      },
      events: [],
    };
    expect(replay([control])).toEqual(["decision lookup_case", "outcome lookup_case"]);
  });
});
