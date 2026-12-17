"""Microsoft Agent Framework (SignafaideMiddleware): a real Agent and its function-calling loop,
with a scripted chat client in place of a model (no network, no key). Python 3.11 and later,
as Agent Framework itself."""

import asyncio
import json
import subprocess
import sys

import pytest

af = pytest.importorskip("agent_framework")

from agent_framework import Agent, BaseChatClient, ChatResponse, Content, Message, tool  # noqa: E402
from agent_framework._tools import FunctionInvocationLayer  # noqa: E402

import signafaide  # noqa: E402
from helpers import records as all_records  # noqa: E402
from signafaide.agent_framework import SignafaideMiddleware  # noqa: E402
from signafaide.coverage import tool_note  # noqa: E402


class ScriptedClient(FunctionInvocationLayer, BaseChatClient):
    """Asks for the given function calls, one per turn, then answers "done"."""

    def __init__(self, calls, **kw):
        super().__init__(**kw)
        self.calls = list(calls)
        self.turns = []

    async def _inner_get_response(self, *, messages, stream, options, **kwargs):
        self.turns.append(list(messages))
        if self.calls:
            name, args = self.calls.pop(0)
            fc = Content.from_function_call(call_id=f"call_{len(self.turns)}", name=name, arguments=args)
            return ChatResponse(messages=[Message(role="assistant", contents=[fc])])
        return ChatResponse(messages=[Message(role="assistant", contents=["done"])])


ran = []


@tool
def lookup_case(case_id: str) -> str:
    """Look up a case by its id."""
    ran.append(("lookup_case", case_id))
    return f"case {case_id}: open"


@tool
def issue_payment(case_id: str, amount: float) -> str:
    """Pay an award on a case."""
    ran.append(("issue_payment", amount))
    return f"paid {amount} on {case_id}"


def run(calls, middleware, tools=(lookup_case, issue_payment)):
    ran.clear()
    client = ScriptedClient(calls)
    agent = Agent(client=client, tools=list(tools), middleware=[middleware])
    out = asyncio.run(agent.run("handle case C-1"))
    return out, client


def sends(rec, agent):
    return [r for r in all_records(rec, agent) if not tool_note(r["envelope"]["kind"], r["envelope"]["name"])]


def tool_result(client):
    """The function result the model was shown on its last turn."""
    last = client.turns[-1][-1]
    return next(c for c in last.contents if c.type == "function_result")


def test_middleware_records_each_function_call(local_recorder):
    out, client = run(
        [("lookup_case", {"case_id": "C-1"}), ("issue_payment", {"case_id": "C-1", "amount": 40})],
        SignafaideMiddleware(agent="casework-bot"),
    )
    assert out.text == "done" and ran == [("lookup_case", "C-1"), ("issue_payment", 40)]
    recs = sends(local_recorder, "casework-bot")
    assert [(r["envelope"]["kind"], r["envelope"]["name"]) for r in recs] == [
        ("decision", "lookup_case"),
        ("outcome", "lookup_case"),
        ("decision", "issue_payment"),
        ("outcome", "issue_payment"),
    ]
    assert recs[0]["content"]["input"] == {"case_id": "C-1"}
    assert recs[2]["content"]["input"] == {"case_id": "C-1", "amount": 40.0}
    assert "case C-1: open" in json.dumps(recs[1]["content"]["output"])
    names = [r["envelope"]["name"] for r in all_records(local_recorder, "casework-bot")]
    assert "signafaide.tool/lookup_case" in names and "signafaide.tool/issue_payment" in names


def test_a_local_rule_blocks_before_the_function_runs(local_recorder, project):
    (project / "signafaide.checks.json").write_text(
        json.dumps(
            {
                "format": "signafaide-checks/2",
                "checks": {
                    "secret": True,
                    "address": True,
                    "changed_tool": True,
                    "fingerprint": True,
                    "hidden_instruction": True,
                },
                "tools": {"issue_payment": {"protect": False, "mode": "enforce"}},
                "addresses": {"hosts": [], "cidrs": [], "resolve": False},
                "rules": {
                    "default": "allow",
                    "rules": [
                        {
                            "id": "payment-limit",
                            "about": "Payments over 500 need a person.",
                            "action": "block",
                            "tools": ["issue_payment"],
                            "agents": None,
                            "when": [{"field": "/amount", "op": "gt", "value": 500}],
                        }
                    ],
                },
            }
        )
    )
    out, client = run(
        [("issue_payment", {"case_id": "C-1", "amount": 900})], SignafaideMiddleware(agent="casework-bot")
    )
    assert ran == [] and out.text == "done"
    # Agent Framework hands the model the refusal as the function's error (its words only with
    # include_detailed_errors=True in the function invocation configuration).
    assert tool_result(client).exception
    d, o = sends(local_recorder, "casework-bot")
    assert d["envelope"]["checks"]["result"] == "block" and o["envelope"]["checks"]["ran"] is False


def test_protected_tool_does_not_run_without_a_ruling(recorder, dead_url):
    recorder._api_key = "sfa_test_" + "x" * 32
    recorder._url = dead_url
    run(
        [("issue_payment", {"case_id": "C-1", "amount": 40}), ("lookup_case", {"case_id": "C-1"})],
        SignafaideMiddleware(agent="casework-bot", protect=["issue_payment"]),
    )
    # The protected function did not run; the one that is only recorded did.
    assert ran == [("lookup_case", "C-1")]
    d = next(r for r in sends(recorder, "casework-bot") if r["envelope"]["name"] == "issue_payment")
    assert d["envelope"]["checks"]["strict"] is True


OTEL = r"""
import asyncio, json, sys
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from agent_framework import Agent, BaseChatClient, ChatResponse, Content, Message, tool
from agent_framework._tools import FunctionInvocationLayer
from agent_framework.observability import enable_instrumentation
from signafaide import runtime
from signafaide.otel import SignafaideSpanProcessor
from signafaide.agent_framework import SignafaideMiddleware

provider = TracerProvider()
provider.add_span_processor(SignafaideSpanProcessor(agent="casework-bot"))
trace.set_tracer_provider(provider)
enable_instrumentation(enable_sensitive_data=True)

class ScriptedClient(FunctionInvocationLayer, BaseChatClient):
    def __init__(self, **kw):
        super().__init__(**kw); self.n = 0
    async def _inner_get_response(self, *, messages, stream, options, **kwargs):
        self.n += 1
        if self.n == 1:
            fc = Content.from_function_call(call_id="call_1", name="lookup_case", arguments={"case_id": "C-1"})
            return ChatResponse(messages=[Message(role="assistant", contents=[fc])])
        return ChatResponse(messages=[Message(role="assistant", contents=["done"])])

def chain():
    rec = runtime.get()
    return [r for c in rec.state.chains() for r in rec.state.read_all(c)]

seen = {}

@tool
def lookup_case(case_id: str) -> str:
    "Look up a case by its id."
    seen["inside"] = len([r for r in chain() if r["envelope"]["kind"] == "decision"])
    return f"case {case_id}: open"

middleware = [SignafaideMiddleware(agent="casework-bot")] if sys.argv[1] == "middleware" else []
asyncio.run(Agent(client=ScriptedClient(), tools=[lookup_case], middleware=middleware).run("case C-1?"))
print(json.dumps({"inside": seen["inside"], "records": [
    {"kind": r["envelope"]["kind"], "name": r["envelope"]["name"], "content": r["content"]} for r in chain()]}))
"""


def run_traced(tmp_path, mode):
    """Agent Framework's own OpenTelemetry spans read by the span processor, in a process of its own
    (one global tracer provider per process)."""
    (tmp_path / ".git").mkdir()
    env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("SIGNAFAIDE_")}
    out = subprocess.run(
        [sys.executable, "-c", OTEL, mode],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        env={**env, "SIGNAFAIDE_TEST": "0"},
    )
    assert out.returncode == 0, out.stderr[-2000:]
    got = json.loads(out.stdout.strip().splitlines()[-1])
    got["calls"] = [(r["kind"], r["name"]) for r in got["records"] if r["kind"] != "note"]
    return got


def test_agent_framework_spans_alone_record_the_call_before_it_runs(tmp_path):
    """Agent Framework opens an ``execute_tool`` span (OpenTelemetry GenAI) before the function
    runs: the span processor alone writes the decision first, with the arguments and the call id."""
    got = run_traced(tmp_path, "spans")
    assert got["calls"] == [("decision", "lookup_case"), ("outcome", "lookup_case")]
    assert got["inside"] == 1
    d = next(r for r in got["records"] if r["kind"] == "decision")
    assert d["content"]["input"] == {"case_id": "C-1"}
    assert d["content"]["meta"]["telemetry"]["tool_call_id"] == "call_1"
    assert d["content"]["meta"]["telemetry"]["decision_written"] == "before"


def test_middleware_and_spans_record_each_call_once(tmp_path):
    got = run_traced(tmp_path, "middleware")
    assert got["calls"] == [("decision", "lookup_case"), ("outcome", "lookup_case")]


def test_refuses_without_agent_framework():
    code = (
        "import sys; sys.modules['agent_framework'] = None\n"
        "try:\n    import signafaide.agent_framework\nexcept ImportError as e:\n    print(e)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert "install" in out.stdout and "agent-framework" in out.stdout


def test_protect_under_tool_keeps_the_schema(local_recorder):
    """``signafaide protect`` writes ``@signafaide.protect`` under ``@tool``: Agent Framework still
    reads the name, docstring and signature through it."""

    @af.tool
    @signafaide.protect(agent="casework-bot")
    def pay_award(case_id: str, amount: float) -> str:
        """Pay an award on a case."""
        return case_id

    assert pay_award.name == "pay_award" and pay_award.description == "Pay an award on a case."
    assert set(pay_award.parameters()["properties"]) == {"case_id", "amount"}
