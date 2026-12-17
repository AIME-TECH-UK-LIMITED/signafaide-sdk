"""signafAIde for Microsoft Agent Framework: record, check and protect every function call an agent
makes, with one function middleware.

    from agent_framework import Agent
    from signafaide.agent_framework import SignafaideMiddleware

    agent = Agent(client=client, tools=[lookup_case, issue_payment],
                  middleware=[SignafaideMiddleware(agent="casework-bot", protect=["issue_payment"])])

Agent Framework runs every function the model calls through its function middleware: ``@tool``
functions, plain functions given as tools, and the tools of MCP servers (``MCPStdioTool``,
``MCPStreamableHTTPTool``) alike. The middleware writes a ``decision`` before the call and an
``outcome`` after it, runs the tool-call checks, and for a protected tool asks the witness for a
ruling first, exactly as ``wrap_tools`` does for a tool it wraps. Each tool is recorded under its
name in Agent Framework (``FunctionTool.name``).

A call that is blocked raises :class:`signafaide.SignafaideBlocked` inside the middleware; Agent
Framework turns an exception from function middleware into a tool error the model sees, and the
function does not run.

Agent Framework's own OpenTelemetry spans (``execute_tool``) are also read by
``signafaide.otel.SignafaideSpanProcessor``; with both in place each call is recorded once.

Needs ``agent-framework-core`` (Python 3.10 is not supported by Agent Framework itself):
install ``agent-framework``.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Dict, Iterable, Optional

try:
    from agent_framework import FunctionInvocationContext, FunctionMiddleware
except ImportError as e:  # pragma: no cover - exercised by test_agent_framework.py in a subprocess
    raise ImportError(
        'signafaide.agent_framework needs Microsoft Agent Framework: install "agent-framework" '
        '(or "agent-framework-core")'
    ) from e

from . import calls as calls_lib
from . import telemetry
from .checks_runtime import ToolInfo
from .decorator import _Spec, to_jsonable

__all__ = ["SignafaideMiddleware"]


def _tool_info(function: Any) -> ToolInfo:
    """What the model is shown of the tool (its name, description and input schema, §11.1)."""
    schema: Any = None
    params = getattr(function, "parameters", None)
    try:
        schema = params() if callable(params) else params
        schema = json.loads(json.dumps(schema)) if isinstance(schema, dict) else None
    except Exception:  # noqa: BLE001 - a tool without a readable schema is fingerprinted by name
        schema = None
    return ToolInfo(getattr(function, "name", ""), getattr(function, "description", "") or "", schema)


def _arguments(arguments: Any) -> Any:
    dump = getattr(arguments, "model_dump", None)
    if callable(dump):
        return to_jsonable(dump(mode="json"))
    return to_jsonable(dict(arguments) if isinstance(arguments, dict) or hasattr(arguments, "items") else arguments)


def _result(value: Any) -> Any:
    """The tool's result as Agent Framework hands it on: a list of ``Content`` (each as its own
    dict), or the function's raw value."""
    if isinstance(value, (list, tuple)):
        return [_result(v) for v in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict) and type(value).__module__.startswith("agent_framework"):
        try:
            return to_jsonable(to_dict())
        except Exception:  # noqa: BLE001
            pass
    return to_jsonable(value)


class SignafaideMiddleware(FunctionMiddleware):
    """Function middleware that records every function call of an Agent Framework agent.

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
        telemetry.ADAPTERS.add("agent-framework")

    def _spec(self, function: Any) -> _Spec:
        name = getattr(function, "name", None) or getattr(function, "__name__", "") or "tool"
        spec = self._specs.get(name)
        if spec is None:
            spec = self._specs[name] = _Spec(
                name,
                self._agent,
                self._strict or name in self._protect,
                self._store_content,
                listed=self._declare,
                tool=_tool_info(function),
                on_note=self._on_note,
                idempotency=calls_lib.idempotency(self._idempotency.get(name)),
            )
        return spec

    async def process(self, context: FunctionInvocationContext, call_next: Callable[[], Awaitable[None]]) -> None:
        spec = self._spec(context.function)

        async def run() -> Any:
            await call_next()
            return context.result

        await spec.acall(_arguments(context.arguments), run, _result)
