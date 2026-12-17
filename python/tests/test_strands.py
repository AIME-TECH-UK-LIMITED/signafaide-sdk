"""Strands Agents (SignafaideHooks): a real Strands Agent and its tool executor, with a scripted
model in place of Bedrock (no network, no AWS credentials)."""

import json
import subprocess
import sys

import pytest

pytest.importorskip("strands")

from strands import Agent, tool  # noqa: E402
from strands.models.model import Model  # noqa: E402

from helpers import records as all_records  # noqa: E402
from signafaide.coverage import tool_note  # noqa: E402
from signafaide.strands import SignafaideHooks  # noqa: E402


class ScriptedModel(Model):
    """Asks for the given tool calls, one per turn, then answers "done" (Bedrock's stream events)."""

    def __init__(self, calls):
        self.calls = list(calls)
        self.turns = []

    def update_config(self, **kw):
        pass

    def get_config(self):
        return {}

    async def structured_output(self, *a, **k):
        raise NotImplementedError
        yield  # pragma: no cover

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        self.turns.append(list(messages))
        yield {"messageStart": {"role": "assistant"}}
        if self.calls:
            name, args = self.calls.pop(0)
            use = {"name": name, "toolUseId": f"tooluse_{len(self.turns)}"}
            yield {"contentBlockStart": {"start": {"toolUse": use}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "done"}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}


ran = []


@tool
def lookup_case(case_id: str) -> str:
    """Look up a case by its id."""
    ran.append(("lookup_case", case_id))
    return f"case {case_id}: open"


@tool
def close_case(case_id: str, reason: str) -> str:
    """Close a case."""
    ran.append(("close_case", case_id))
    return f"closed {case_id}"


@tool
async def stream_report(case_id: str):
    """Stream a report on a case."""
    yield "part 1"
    yield "part 2"
    yield f"report on {case_id}"


def run(calls, hooks, tools=(lookup_case, close_case)):
    ran.clear()
    model = ScriptedModel(calls)
    agent = Agent(model=model, tools=list(tools), hooks=[hooks], callback_handler=None)
    out = agent("handle case C-1")
    return out, model


def sends(rec, agent):
    return [r for r in all_records(rec, agent) if not tool_note(r["envelope"]["kind"], r["envelope"]["name"])]


def last_tool_result(model):
    return next(b["toolResult"] for b in model.turns[-1][-1]["content"] if isinstance(b, dict) and "toolResult" in b)


def test_hooks_record_each_tool_call(local_recorder):
    out, model = run(
        [("lookup_case", {"case_id": "C-1"}), ("close_case", {"case_id": "C-1", "reason": "resolved"})],
        SignafaideHooks(agent="casework-bot"),
    )
    assert str(out).strip() == "done" and ran == [("lookup_case", "C-1"), ("close_case", "C-1")]
    recs = sends(local_recorder, "casework-bot")
    assert [(r["envelope"]["kind"], r["envelope"]["name"]) for r in recs] == [
        ("decision", "lookup_case"),
        ("outcome", "lookup_case"),
        ("decision", "close_case"),
        ("outcome", "close_case"),
    ]
    assert recs[0]["content"]["input"] == {"case_id": "C-1"}
    assert recs[1]["content"]["output"] == {
        "toolUseId": "tooluse_1",
        "status": "success",
        "content": [{"text": "case C-1: open"}],
    }
    names = [r["envelope"]["name"] for r in all_records(local_recorder, "casework-bot")]
    assert "signafaide.tool/lookup_case" in names and "signafaide.tool/close_case" in names


def test_streaming_tool_is_recorded_with_its_final_result(local_recorder):
    out, model = run([("stream_report", {"case_id": "C-1"})], SignafaideHooks(agent="casework-bot"), (stream_report,))
    assert last_tool_result(model)["content"] == [{"text": "report on C-1"}]
    d, o = sends(local_recorder, "casework-bot")
    assert o["content"]["output"]["content"] == [{"text": "report on C-1"}]


def test_a_local_rule_blocks_before_the_tool_runs(local_recorder, project):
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
                "tools": {"close_case": {"protect": False, "mode": "enforce"}},
                "addresses": {"hosts": [], "cidrs": [], "resolve": False},
                "rules": {
                    "default": "allow",
                    "rules": [
                        {
                            "id": "no-closing-appeals",
                            "about": "Cases under appeal are closed by a person.",
                            "action": "block",
                            "tools": ["close_case"],
                            "agents": None,
                            "when": [{"field": "/reason", "op": "eq", "value": "appeal"}],
                        }
                    ],
                },
            }
        )
    )
    out, model = run([("close_case", {"case_id": "C-1", "reason": "appeal"})], SignafaideHooks(agent="casework-bot"))
    assert ran == []
    result = last_tool_result(model)
    assert result["status"] == "error" and "did not run" in result["content"][0]["text"]
    d, o = sends(local_recorder, "casework-bot")
    assert d["envelope"]["checks"]["result"] == "block" and o["envelope"]["checks"]["ran"] is False


def test_protected_tool_does_not_run_without_a_ruling(recorder, dead_url):
    recorder._api_key = "sfa_test_" + "x" * 32
    recorder._url = dead_url
    run(
        [("close_case", {"case_id": "C-1", "reason": "resolved"}), ("lookup_case", {"case_id": "C-1"})],
        SignafaideHooks(agent="casework-bot", protect=["close_case"]),
    )
    assert ran == [("lookup_case", "C-1")]
    d = next(r for r in sends(recorder, "casework-bot") if r["envelope"]["name"] == "close_case")
    assert d["envelope"]["checks"]["strict"] is True


def test_refuses_without_strands():
    code = (
        "import sys; sys.modules['strands'] = None; sys.modules['strands.hooks'] = None\n"
        "try:\n    import signafaide.strands\nexcept ImportError as e:\n    print(e)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert "strands-agents" in out.stdout


def test_protect_under_tool_keeps_the_spec(local_recorder):
    """``signafaide protect`` writes ``@signafaide.protect`` under ``@tool``: Strands still reads the
    name, docstring and signature through it."""
    import signafaide

    @tool
    @signafaide.protect(agent="casework-bot")
    def reopen_case(case_id: str, reason: str) -> str:
        """Reopen a case."""
        return case_id

    spec = reopen_case.tool_spec
    assert spec["name"] == "reopen_case" and spec["description"] == "Reopen a case."
    assert set(spec["inputSchema"]["json"]["properties"]) == {"case_id", "reason"}
