"""Azure AI Foundry Agent Service (azure-ai-agents) and its own OpenTelemetry tracing: does the
span processor record a Foundry agent's function tool calls?

A real ``AgentsClient`` runs ``runs.create_and_process`` with a local function tool; its HTTP is
answered by a local adapter with the run objects of the Agent Service REST API (queued, then
requires_action with one function call, then completed). The real ``AIAgentsInstrumentor`` traces
it into a real tracer provider. Answer, in the first test: no. azure-ai-agents opens no
``execute_tool`` span for a function it runs; the call shows only as a ``gen_ai.tool.message``
event on the ``submit_tool_outputs`` span, after the function ran, so the span processor writes
nothing. Microsoft's ``trace_function`` decorator does not mark its span as a tool call either.
The function itself is a plain Python function, and ``wrap_tools`` records it (second test)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("azure.ai.agents")
pytest.importorskip("azure.core.tracing.ext.opentelemetry_span")
pytest.importorskip("opentelemetry.sdk.trace")

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "azure-ai-agents-spans.json"

RUN = r"""
import json, sys, time, types
import requests
from azure.core.credentials import AccessToken
from azure.core.pipeline.transport import RequestsTransport
from azure.core.settings import settings
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

settings.tracing_implementation = "opentelemetry"
from azure.ai.agents import AgentsClient
from azure.ai.agents.models import FunctionTool, ToolSet
from azure.ai.agents.telemetry import AIAgentsInstrumentor, trace_function
import signafaide
from signafaide import runtime
from signafaide.otel import SignafaideSpanProcessor

MODE = sys.argv[1]
spans = InMemorySpanExporter()
provider = TracerProvider()
provider.add_span_processor(SignafaideSpanProcessor(agent="casework-bot"))
provider.add_span_processor(SimpleSpanProcessor(spans))
trace.set_tracer_provider(provider)
AIAgentsInstrumentor().instrument(enable_content_recording=True)


class Credential:
    def get_token(self, *scopes, **kwargs):
        return AccessToken("synthetic-token", int(time.time()) + 3600)


class AgentService(requests.adapters.BaseAdapter):
    # The run objects of the Agent Service REST API: queued, requires_action, completed.
    def __init__(self):
        super().__init__()
        self.gets = 0
        self.submitted = []

    def send(self, request, **kwargs):
        path = request.path_url.split("?")[0]
        run = {"id": "run_1", "object": "thread.run", "created_at": 1765800000, "thread_id": "thread_1",
               "assistant_id": "asst_1", "status": "queued", "model": "gpt-4o", "instructions": "", "tools": [],
               "metadata": {}, "last_error": None, "incomplete_details": None, "usage": None,
               "parallel_tool_calls": True, "tool_resources": {}}
        if request.method == "POST" and path.endswith("/submit_tool_outputs"):
            self.submitted.append(json.loads(request.body))
        if request.method == "GET" and path.endswith("/runs/run_1"):
            self.gets += 1
            if self.gets == 1:
                run["status"] = "requires_action"
                run["required_action"] = {"type": "submit_tool_outputs", "submit_tool_outputs": {"tool_calls": [
                    {"id": "call_1", "type": "function",
                     "function": {"name": "lookup_case", "arguments": json.dumps({"case_id": "C-1"})}}]}}
            else:
                run["status"] = "completed"
        r = requests.Response()
        r.status_code = 200
        r._content = json.dumps(run).encode()
        r.headers["Content-Type"] = "application/json"
        r.request, r.url = request, request.url
        r.raw = types.SimpleNamespace(enforce_content_length=True)
        return r

    def close(self):
        pass


def lookup_case(case_id: str) -> str:
    '''Look up a case by its id.

    :param case_id: The case id.
    :return: The case and its status.
    '''
    return json.dumps({"case": case_id, "status": "open"})


fn = lookup_case
if MODE == "trace_function":
    fn = trace_function()(lookup_case)
elif MODE == "wrapped":
    fn = signafaide.wrap_tools([lookup_case], agent="casework-bot")[0]

service = AgentService()
session = requests.Session()
session.mount("https://", service)
client = AgentsClient("https://example.services.ai.azure.com/api/projects/casework", Credential(),
                      transport=RequestsTransport(session=session))
toolset = ToolSet()
toolset.add(FunctionTool(functions={fn}))
client.enable_auto_function_calls(toolset)
run = client.runs.create_and_process(thread_id="thread_1", agent_id="asst_1", polling_interval=0)

rec = runtime.get()
records = [r for c in rec.state.chains() for r in rec.state.read_all(c)]
keep = ("gen_ai.", "code.function.")
print(json.dumps({
    "status": str(run.status),
    "submitted": service.submitted,
    "records": [{"kind": r["envelope"]["kind"], "name": r["envelope"]["name"], "content": r["content"]} for r in records],
    "spans": [
        {"name": s.name,
         "attributes": {k: v for k, v in sorted(s.attributes.items()) if k.startswith(keep) and k != "server.address"},
         "events": [{"name": e.name, "attributes": dict(e.attributes)} for e in s.events]}
        for s in spans.get_finished_spans()
        if any(k.startswith(keep) for k in s.attributes)
    ],
}))
"""


def run_foundry(tmp_path, mode):
    """One Foundry agent run in a process of its own (one global tracer provider per process)."""
    (tmp_path / ".git").mkdir()
    env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("SIGNAFAIDE_")}
    out = subprocess.run(
        [sys.executable, "-c", RUN, mode],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        env={**env, "SIGNAFAIDE_TEST": "0"},
    )
    assert out.returncode == 0, out.stderr[-3000:]
    got = json.loads(out.stdout.strip().splitlines()[-1])
    got["calls"] = [(r["kind"], r["name"]) for r in got["records"] if r["kind"] != "note"]
    return got


def test_foundry_agent_spans_do_not_record_function_tool_calls(tmp_path):
    got = run_foundry(tmp_path, "spans")
    assert got["status"] == "RunStatus.COMPLETED"
    # The function ran: its output went back to the service.
    assert got["submitted"][0]["tool_outputs"][0]["tool_call_id"] == "call_1"
    ops = [s["attributes"].get("gen_ai.operation.name") for s in got["spans"]]
    assert "execute_tool" not in ops and "submit_tool_outputs" in ops
    # The tool call is only an event of the submit span, written after the function ran.
    submit = next(s for s in got["spans"] if s["attributes"].get("gen_ai.operation.name") == "submit_tool_outputs")
    assert submit["events"][0]["name"] == "gen_ai.tool.message"
    assert json.loads(submit["events"][0]["attributes"]["gen_ai.event.content"])["id"] == "call_1"
    assert got["calls"] == []
    # The committed fixture (read by the TypeScript span processor test) is these spans.
    assert json.loads(FIXTURE.read_text())["spans"] == got["spans"]


def test_trace_function_span_is_not_a_tool_call_either(tmp_path):
    got = run_foundry(tmp_path, "trace_function")
    fn = next(s for s in got["spans"] if s["name"] == "lookup_case")
    assert fn["attributes"]["code.function.parameter.case_id"] == "C-1"
    assert "gen_ai.operation.name" not in fn["attributes"]
    assert got["calls"] == []


def test_wrap_tools_records_a_foundry_function_tool(tmp_path):
    """The function tool is a plain function: wrapped, the Agent Service still reads its
    signature and docstring, and each call is a decision before it runs and an outcome after."""
    got = run_foundry(tmp_path, "wrapped")
    assert got["status"] == "RunStatus.COMPLETED"
    assert got["calls"] == [("decision", "lookup_case"), ("outcome", "lookup_case")]
    d, o = [r for r in got["records"] if r["kind"] != "note"]
    assert d["content"]["input"] == {"case_id": "C-1"}
    assert json.loads(o["content"]["output"]) == {"case": "C-1", "status": "open"}
    assert got["submitted"][0]["tool_outputs"][0]["output"] == o["content"]["output"]
