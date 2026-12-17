"""signafAIde for Amazon Bedrock Agents: record, check and protect the calls an action group's
Lambda function handles.

    from signafaide.bedrock import action_group

    @action_group(agent="claims-agent", protect=["approve_claim"])
    def lambda_handler(event, context):
        ...  # your handler, unchanged

A Bedrock agent calls an action group by invoking its Lambda function with an event that names
the function (an action group defined with function details) or the API operation (one defined
with an OpenAPI schema) and its parameters. The decorator writes a ``decision`` for each event
before the handler runs and an ``outcome`` with the handler's response after it, with the
tool-call checks and, for a protected call, the witness's ruling in between, exactly as
``wrap_tools`` does for a tool.

- **Tool name:** the event's ``function`` (function details), or ``<httpMethod> <apiPath>``
  (OpenAPI, for example ``POST /claims/{claimId}/approve``).
- **Input:** each parameter by its name, its value read by the parameter's ``type`` (``number``,
  ``integer``, ``boolean``, ``array``; anything else stays text), so a rule reads ``/amount`` as a
  number. An OpenAPI request body's properties are under ``body`` (``/body/amount``).
- **A call that does not run** (blocked by a rule or a check, or a protected call with no ruling)
  never reaches the handler: the agent gets a failed action group response saying why
  (``responseState: FAILURE``, or HTTP 403 for an OpenAPI action), never an error from the Lambda
  function, which would end the agent's whole turn.
- **Sending:** the records are sent before the handler returns (``flush``), since a Lambda
  environment can be frozen or ended right after. Set ``SIGNAFAIDE_HOME=/tmp/signafaide`` and give
  the agent key through the environment (``SIGNAFAIDE_AGENT_KEY_<NAME>``); one agent name is one
  chain with one writer (see the production guide).

Nothing here imports the AWS SDK: the event and the response are plain dicts.
"""

from __future__ import annotations

import functools
import json
from typing import Any, Callable, Dict, Iterable, Optional

from . import calls as calls_lib
from . import runtime, telemetry
from .decorator import _Spec, to_jsonable
from .http import SignafaideError

__all__ = ["action_group", "tool_name", "tool_input"]


def tool_name(event: Dict[str, Any]) -> str:
    """The tool name a Bedrock action group event is recorded under."""
    fn = event.get("function")
    if isinstance(fn, str) and fn:
        return fn
    return f"{event.get('httpMethod') or 'CALL'} {event.get('apiPath') or '/'}"


def _value(p: Dict[str, Any]) -> Any:
    v, t = p.get("value"), str(p.get("type") or "string").lower()
    if not isinstance(v, str):
        return to_jsonable(v)
    try:
        if t == "number":
            f = float(v)
            return int(f) if f.is_integer() and "." not in v and "e" not in v.lower() else f
        if t == "integer":
            return int(v)
        if t == "boolean":
            return {"true": True, "false": False}.get(v.strip().lower(), v)
        if t == "array":
            return to_jsonable(json.loads(v))
    except ValueError:
        return v
    return v


def _named(params: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for p in params if isinstance(params, list) else []:
        if isinstance(p, dict) and isinstance(p.get("name"), str):
            out[p["name"]] = _value(p)
    return out


def tool_input(event: Dict[str, Any]) -> Dict[str, Any]:
    """The decision's input of a Bedrock action group event: the parameters by name, an OpenAPI
    request body's properties under ``body``."""
    out = _named(event.get("parameters"))
    content = (
        ((event.get("requestBody") or {}).get("content") or {}) if isinstance(event.get("requestBody"), dict) else {}
    )
    for media in content.values() if isinstance(content, dict) else []:
        if isinstance(media, dict) and isinstance(media.get("properties"), list):
            out["body"] = _named(media["properties"])
            break
    return out


def _refused(event: Dict[str, Any], message: str) -> Dict[str, Any]:
    """An action group response that tells the agent the call did not run, in the event's form."""
    base = {"actionGroup": event.get("actionGroup")}
    if event.get("function"):
        response = {
            **base,
            "function": event.get("function"),
            "functionResponse": {"responseState": "FAILURE", "responseBody": {"TEXT": {"body": message}}},
        }
    else:
        response = {
            **base,
            "apiPath": event.get("apiPath"),
            "httpMethod": event.get("httpMethod"),
            "httpStatusCode": 403,
            "responseBody": {"application/json": {"body": json.dumps({"error": message})}},
        }
    return {
        "messageVersion": event.get("messageVersion") or "1.0",
        "response": response,
        "sessionAttributes": event.get("sessionAttributes") or {},
        "promptSessionAttributes": event.get("promptSessionAttributes") or {},
    }


def action_group(
    handler: Optional[Callable[..., Any]] = None,
    *,
    agent: Optional[str] = None,
    strict: bool = False,
    protect: Iterable[str] = (),
    store_content: Optional[bool] = None,
    declare_tools: bool = True,
    on_note: Optional[Callable[[dict], None]] = None,
    idempotency: Optional[Dict[str, Any]] = None,
    flush: bool = True,
    flush_timeout: float = 5.0,
) -> Any:
    """Record every call a Bedrock Agents action group Lambda handler handles (see the module).

    *strict* protects every function of the action group, *protect* the named ones (tool names as
    above). *flush* sends the records before the handler returns, waiting at most *flush_timeout*
    seconds. The other options are those of :func:`signafaide.wrap_tools`."""
    if handler is None:
        return lambda h: action_group(
            h,
            agent=agent,
            strict=strict,
            protect=protect,
            store_content=store_content,
            declare_tools=declare_tools,
            on_note=on_note,
            idempotency=idempotency,
            flush=flush,
            flush_timeout=flush_timeout,
        )
    protected = frozenset(protect)
    per = dict(idempotency or {})
    specs: Dict[str, _Spec] = {}
    telemetry.ADAPTERS.add("bedrock-agents")

    def spec_for(name: str) -> _Spec:
        s = specs.get(name)
        if s is None:
            s = specs[name] = _Spec(
                name,
                agent,
                strict or name in protected,
                store_content,
                listed=declare_tools,
                on_note=on_note,
                idempotency=calls_lib.idempotency(per.get(name)),
            )
        return s

    @functools.wraps(handler)
    def wrapper(event: Any, context: Any = None, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(event, dict) or not ("function" in event or "apiPath" in event):
            return handler(event, context, *args, **kwargs)  # not an action group event
        started = []

        def run() -> Any:
            started.append(True)
            return handler(event, context, *args, **kwargs)

        try:
            return spec_for(tool_name(event)).call(tool_input(event), run)
        except SignafaideError as e:
            if started:
                raise  # the handler's own error, recorded as its outcome
            # Blocked, or protected without a ruling: the handler did not run, and the agent is told.
            return _refused(event, str(e))
        finally:
            if flush and not runtime.recording_disabled():
                try:
                    runtime.get().flush(flush_timeout)
                except Exception:  # noqa: BLE001 - the records stay queued; never fail the call for it
                    pass

    return wrapper
