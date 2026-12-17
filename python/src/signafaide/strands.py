"""signafAIde for Strands Agents: record, check and protect every tool call an agent makes, with
one hook provider.

    from strands import Agent
    from signafaide.strands import SignafaideHooks

    agent = Agent(tools=[lookup_case, close_case],
                  hooks=[SignafaideHooks(agent="casework-bot", protect=["close_case"])])

Before each tool call Strands lets a hook replace the tool it is about to run
(``BeforeToolCallEvent.selected_tool``). The hooks put a recording copy of that tool in its place:
``@tool`` functions, class-based tools and the tools of MCP servers (``MCPClient``) alike. The copy
writes a ``decision`` before the tool runs and an ``outcome`` after it, runs the tool-call checks,
and for a protected tool asks the witness for a ruling first, exactly as ``wrap_tools`` does. A
blocked call raises :class:`signafaide.SignafaideBlocked`; Strands turns it into an error result
the model sees (``Error: <tool> did not run: ...``), and the tool does not run.

A tool that streams events (an async generator) hands them on once the tool has finished: the
outcome is written from its final result first.

Needs ``strands-agents``.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Iterable, Optional

try:
    from strands.hooks import BeforeToolCallEvent, HookProvider, HookRegistry
    from strands.types.tools import AgentTool
except ImportError as e:  # pragma: no cover - exercised by test_strands.py in a subprocess
    raise ImportError('signafaide.strands needs Strands Agents: install "strands-agents"') from e

from . import calls as calls_lib
from . import telemetry
from .checks_runtime import ToolInfo
from .decorator import _Spec, to_jsonable

__all__ = ["SignafaideHooks"]


def _tool_info(t: Any) -> ToolInfo:
    """What the model is shown of the tool: its name, description and input schema (§11.1)."""
    spec = getattr(t, "tool_spec", None) or {}
    schema = (spec.get("inputSchema") or {}).get("json") if isinstance(spec, dict) else None
    try:
        schema = json.loads(json.dumps(schema)) if isinstance(schema, dict) else None
    except (TypeError, ValueError):
        schema = None
    return ToolInfo(t.tool_name, (spec.get("description") if isinstance(spec, dict) else "") or "", schema)


def _final(events: Any) -> Any:
    """The tool result a tool's events end with: Strands' ``ToolResultEvent`` (its ``tool_result``),
    or the plain ``ToolResult`` dict older versions yield."""
    for e in reversed(events or []):
        result = getattr(e, "tool_result", None)
        if isinstance(result, dict):
            return to_jsonable(result)
        if isinstance(e, dict) and "toolUseId" in e and "status" in e:
            return to_jsonable(e)
    return None


class _RecordedTool(AgentTool):
    """A Strands tool whose every call is recorded; everything else is the tool's own."""

    def __init__(self, inner: AgentTool, spec: _Spec) -> None:
        super().__init__()
        self._inner = inner
        self._spec = spec

    @property
    def tool_name(self) -> str:
        return self._inner.tool_name

    @property
    def tool_spec(self) -> Any:
        return self._inner.tool_spec

    @property
    def tool_type(self) -> str:
        return self._inner.tool_type

    def __getattr__(self, name: str) -> Any:
        if name in ("_inner", "_spec"):
            raise AttributeError(name)
        return getattr(self._inner, name)

    async def stream(self, tool_use: Any, invocation_state: Dict[str, Any], **kwargs: Any) -> Any:
        inner = self._inner

        async def run() -> list:
            return [e async for e in inner.stream(tool_use, invocation_state, **kwargs)]

        call_id = tool_use.get("toolUseId") if isinstance(tool_use, dict) else None
        events = await self._spec.acall(
            to_jsonable(tool_use.get("input") if isinstance(tool_use, dict) else None),
            run,
            _final,
            call_id=call_id if isinstance(call_id, str) and call_id else None,
        )
        for e in events:
            yield e


class SignafaideHooks(HookProvider):
    """Strands hooks that record every tool call of an agent.

    Args:
        agent: The name of the record chain (one per running agent instance).
        strict: Protect every tool: each call runs only once signafAIde allows it.
        protect: The names of the tools to protect, when not every tool.
        store_content: Send inputs and outputs to the witness, encrypted, as well as their hashes.
        declare_tools: Declare the tools seen as the agent's recorded tools (SPEC §2.6). Default True.
        on_note: Called with each note of the calls (a possible hidden instruction).
        idempotency: Per tool name, how its calls are tracked (spec 1.2, see ``signafaide.record``).
    """

    def __init__(
        self,
        *,
        agent: Optional[str] = None,
        strict: bool = False,
        protect: Iterable[str] = (),
        store_content: Optional[bool] = None,
        declare_tools: bool = True,
        on_note: Optional[Callable[[dict], None]] = None,
        idempotency: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._agent = agent
        self._strict = strict
        self._protect = frozenset(protect)
        self._store_content = store_content
        self._declare = declare_tools
        self._on_note = on_note
        self._idempotency = dict(idempotency or {})
        self._specs: Dict[str, _Spec] = {}
        telemetry.ADAPTERS.add("strands")

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._before_tool_call)

    def _spec(self, t: AgentTool) -> _Spec:
        name = t.tool_name
        spec = self._specs.get(name)
        if spec is None:
            spec = self._specs[name] = _Spec(
                name,
                self._agent,
                self._strict or name in self._protect,
                self._store_content,
                listed=self._declare,
                tool=_tool_info(t),
                on_note=self._on_note,
                idempotency=calls_lib.idempotency(self._idempotency.get(name)),
            )
        return spec

    def _before_tool_call(self, event: BeforeToolCallEvent) -> None:
        t = event.selected_tool
        if t is None or isinstance(t, _RecordedTool):
            return  # an unknown tool: Strands answers the model with its own error
        event.selected_tool = _RecordedTool(t, self._spec(t))
