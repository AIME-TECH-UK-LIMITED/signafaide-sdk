"""Check receipts (spec 1.3, §12.1): the witness's signed permission for one call, which the
program that runs the tool verifies before the tool runs.

On the agent's side the SDK hands each allowed strict call its receipt; on the tool's side
:func:`requires_receipt` (a decorator), :func:`check_receipt` (one call) and
:func:`receipt_from_mcp` (an MCP ``tools/call`` request) refuse a call that comes without a valid
receipt. A receipt exists only for a strict call the witness allowed (or a person approved, §12.2),
so it needs strict mode with the witness reachable."""

from __future__ import annotations

import contextvars
import functools
import hashlib
import inspect
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import checks as C
from .coverage import declared_name
from .crypto import hash_json
from .http import SignafaideError
from .jcs import canonicalize
from .verifier import _epoch_ms


def parse_time(t: str) -> int:
    """A protocol time (§1) in ms since the epoch."""
    return _epoch_ms(t)


#: How long a check receipt lets its call run (§9 ``CHECK_RECEIPT_MS``).
CHECK_RECEIPT_MS = 300_000
#: How far the tool side's clock may be behind the witness's (§2.2 ``MAX_CLOCK_SKEW``).
MAX_CLOCK_SKEW_MS = 300_000
#: Where an MCP ``tools/call`` request carries the receipt: ``params._meta[MCP_META_KEY]``.
MCP_META_KEY = "uk.co.signafaide/receipt"
#: The reasons a tool side refuses a call, in the order it checks them.
REASONS = (
    "missing",
    "malformed",
    "not_signed",
    "other_project",
    "other_tool",
    "other_agent",
    "other_arguments",
    "expired",
    "reused",
)

_RECEIPT_KEYS = {
    "v",
    "record_hash",
    "batch_hash",
    "project",
    "env",
    "agent",
    "key_id",
    "tool",
    "args_hash",
    "disclosed",
    "disclosed_hash",
    "issued",
    "expires",
    "approval",
}
_PASS_KEYS = {"check_receipt", "check_receipt_sig", "service_key_id", "args_salt", "disclosed_salt"}

#: The receipt of the call that runs now, set by the SDK's wrapper around the tool function (the
#: same process): what :func:`requires_receipt` reads when no receipt is passed to it.
CURRENT: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar("signafaide_receipt", default=None)


class ReceiptRefused(SignafaideError):
    """The tool side refused a call (§12.1): ``code`` is ``receipt_refused`` and ``reason`` one of
    :data:`REASONS`."""

    def __init__(self, message: str, reason: str, tool: str) -> None:
        super().__init__(message, code="receipt_refused", status=0)
        self.reason = reason
        self.tool = tool


def _hex(v: Any, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and all(c in "0123456789abcdef" for c in v)


def args_hash(args_salt: str, arguments: Any) -> str:
    """``sha256(args_salt || JCS(arguments))`` (§12.1)."""
    if not _hex(args_salt, 32):
        raise ValueError("args_salt must be 32 lowercase hex characters")
    return hashlib.sha256(bytes.fromhex(args_salt) + canonicalize(arguments)).hexdigest()


def _receipt_ok(r: Any) -> bool:
    if not isinstance(r, dict) or set(r) != _RECEIPT_KEYS or r["v"] != 1 or r["v"] is True:
        return False
    if not all(_hex(r[k], 64) for k in ("record_hash", "batch_hash", "args_hash")):
        return False
    if not all(isinstance(r[k], str) for k in ("project", "env", "agent", "tool", "issued", "expires")):
        return False
    if r["env"] not in ("test", "live") or not _hex(r["key_id"], 16):
        return False
    d = r["disclosed"]
    if not isinstance(d, list) or len(d) > 64 or not all(isinstance(p, str) and C.pointer_ok(p) for p in d):
        return False
    if (not d) != (r["disclosed_hash"] is None) or not (r["disclosed_hash"] is None or _hex(r["disclosed_hash"], 64)):
        return False
    if not (r["approval"] is None or _hex(r["approval"], 64)):
        return False
    try:
        return parse_time(r["expires"]) - parse_time(r["issued"]) == CHECK_RECEIPT_MS
    except (ValueError, TypeError):
        return False


def _pinned() -> Tuple[List[dict], List[str]]:
    from .checks_runtime import DEFAULT_REVOKED, DEFAULT_SERVICE_KEYS

    return list(DEFAULT_SERVICE_KEYS), list(DEFAULT_REVOKED)


def own_project() -> Optional[Tuple[str, str]]:
    """The project and env this machine's SDK learned for its API key (``SIGNAFAIDE_API_KEY``, from
    the environment or ``.env``), or None while it has not learned them (§12.1: the tool side
    refuses a receipt for another project or env, so it must know its own)."""
    from . import runtime
    from .state import PENDING, State, read_env_file

    try:
        rec = runtime._default  # the recorder this process already uses, if any (never made here)
        if rec is not None:
            st, key = rec.state, rec.raw_api_key or ""
        else:
            st = State.discover()
            key = (
                os.environ.get("SIGNAFAIDE_API_KEY") or read_env_file(st.root / ".env").get("SIGNAFAIDE_API_KEY") or ""
            )
        key = key.strip()
        bucket = st.bucket(key) if key else ""
    except Exception:
        return None
    if not bucket or bucket.startswith(PENDING + "/"):
        return None
    project, env = bucket.split("/")
    return project, env


def verify_receipt(
    receipt: Any,
    *,
    project: str,
    env: str,
    tool: str,
    arguments: Any,
    agents: Optional[Sequence[str]] = None,
    now_ms: Optional[int] = None,
    keys: Optional[Sequence[dict]] = None,
    revoked: Sequence[str] = (),
    seen: Callable[[str], bool] = lambda _h: False,
) -> Optional[str]:
    """None when the call may run, else the reason it is refused (§12.1, in that order). *project*
    and *env* are the tool side's own; *tool* is the declared name of the tool being called; *arguments* what it runs with; *keys* the service
    keys to verify with (the SDK's pinned keys by default, with their revoked ids)."""
    if receipt is None:
        return "missing"
    if not isinstance(receipt, dict) or set(receipt) != _PASS_KEYS:
        return "malformed"
    r = receipt["check_receipt"]
    if (
        not _receipt_ok(r)
        or not isinstance(receipt["check_receipt_sig"], str)
        or not isinstance(receipt["service_key_id"], str)
        or not _hex(receipt["args_salt"], 32)
        or not (
            receipt["disclosed_salt"] is None if r["disclosed_hash"] is None else _hex(receipt["disclosed_salt"], 32)
        )
    ):
        return "malformed"
    if keys is None:
        pk, pr = _pinned()
        keys, revoked = pk, list(revoked) + pr
    h = hash_json(r)
    if C.key_problem(
        list(keys),
        list(revoked),
        receipt["service_key_id"],
        r["issued"],
        "check_receipt",
        h,
        receipt["check_receipt_sig"],
    ):
        return "not_signed"
    if r["project"] != project or r["env"] != env:
        return "other_project"
    if r["tool"] != tool:
        return "other_tool"
    if agents is not None and r["agent"] not in agents:
        return "other_agent"
    try:
        same = args_hash(receipt["args_salt"], arguments) == r["args_hash"]
        if same and r["disclosed_hash"] is not None:
            values = {p: v for p in r["disclosed"] for v in [C.resolve(arguments, p)] if v is not C.ABSENT}
            same = C.disclosed_hash(values, receipt["disclosed_salt"]) == r["disclosed_hash"]
    except (ValueError, TypeError):
        same = False
    if not same:
        return "other_arguments"
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if now >= parse_time(r["expires"]) or now < parse_time(r["issued"]) - MAX_CLOCK_SKEW_MS:
        return "expired"
    if seen(r["record_hash"]):
        return "reused"
    return None


class UsedReceipts:
    """The receipts a tool side accepted, each kept until it expires, so it is used once. With
    *directory*, every process that serves the tool on this machine shares it: each accepted
    receipt is a file created exclusively there."""

    def __init__(self, directory: Optional[os.PathLike] = None) -> None:
        self.directory = Path(directory) if directory is not None else None
        self._mem: Dict[str, int] = {}
        self._lock = threading.Lock()

    def seen(self, record_hash: str) -> bool:
        with self._lock:
            if record_hash in self._mem:
                return True
        return self.directory is not None and (self.directory / record_hash).exists()

    def take(self, record_hash: str, expires_ms: int) -> bool:
        """Mark a receipt used; False when another call (or process) took it first."""
        now = int(time.time() * 1000)
        with self._lock:
            for h in [h for h, e in self._mem.items() if e <= now]:
                del self._mem[h]
            if record_hash in self._mem:
                return False
            if self.directory is not None:
                self.directory.mkdir(parents=True, exist_ok=True)
                try:
                    fd = os.open(self.directory / record_hash, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    return False
                with os.fdopen(fd, "w") as f:
                    f.write(str(expires_ms))
                self._sweep(now)
            self._mem[record_hash] = expires_ms
            return True

    def _sweep(self, now: int) -> None:
        for p in self.directory.iterdir() if self.directory is not None else ():
            try:
                if int(p.read_text() or "0") <= now:
                    p.unlink()
            except (OSError, ValueError):
                continue


_DEFAULT_USED = UsedReceipts()


def check_receipt(
    receipt: Any,
    *,
    tool: str,
    arguments: Any,
    agents: Optional[Sequence[str]] = None,
    keys: Optional[Sequence[dict]] = None,
    used: Optional[UsedReceipts] = None,
    project: Optional[str] = None,
    env: Optional[str] = None,
) -> dict:
    """Verify a receipt for one call and mark it used; raise :class:`ReceiptRefused` otherwise.
    *project* and *env* are the tool side's own (default: what this machine's SDK learned for its
    API key, :func:`own_project`); a receipt for another project or env is refused. In test mode
    (``SIGNAFAIDE_TEST=1``, or under pytest) a call with no receipt runs, as strict calls run
    without a ruling there; a receipt that is present is still verified."""
    used = used or _DEFAULT_USED
    if receipt is None and _test_mode():
        return {}
    own = own_project() if receipt is not None and (project is None or env is None) else None
    if own is not None:
        project, env = project or own[0], env or own[1]
    why = verify_receipt(
        receipt,
        project=project or "",
        env=env or "",
        tool=tool,
        arguments=arguments,
        agents=agents,
        keys=keys,
        seen=used.seen,
    )
    if why == "other_project" and (not project or not env):
        # The earlier reasons stand; past them, a tool side that does not know its own project
        # refuses every receipt, and says how to name it.
        raise ReceiptRefused(_UNKNOWN_PROJECT.format(tool=tool), why, tool)
    if why is None and not used.take(
        receipt["check_receipt"]["record_hash"], parse_time(receipt["check_receipt"]["expires"])
    ):
        why = "reused"
    if why is not None:
        raise ReceiptRefused(_message(tool, why), why, tool)
    return receipt["check_receipt"]


def _test_mode() -> bool:
    v = os.environ.get("SIGNAFAIDE_TEST")
    if v is not None:
        return v not in ("", "0")
    return "PYTEST_CURRENT_TEST" in os.environ


_UNKNOWN_PROJECT = (
    "{tool} did not run: this tool side does not know its own project and env, so it cannot tell a "
    "receipt for it from one for another project. Pass project and env (requires_receipt(project=..., "
    "env=...)), or run it where the SDK has learned the project of SIGNAFAIDE_API_KEY."
)


def _message(tool: str, reason: str) -> str:
    why = {
        "missing": "the call came without a check receipt (a call with no ruling has none: a strict tool under fail: open whose witness did not answer in time, test mode, or no API key)",
        "malformed": "its check receipt is malformed",
        "not_signed": "its check receipt is not signed by a service key of the witness",
        "other_project": "its check receipt is for another project or env than this tool serves",
        "other_tool": "its check receipt is for another tool",
        "other_agent": "its check receipt is for an agent this tool does not accept",
        "other_arguments": "its check receipt is for other arguments than the call has",
        "expired": "its check receipt has expired (a receipt lets its call run for 5 minutes)",
        "reused": "its check receipt was already used (a receipt lets one call run)",
    }.get(reason, "its check receipt was refused")
    return (
        f"{tool} did not run: {why}. This tool runs only when it is called through signafAIde in strict mode, "
        "with the witness reachable, which hands it a receipt for each allowed call."
    )


def receipt_from_mcp(params: Any) -> Optional[dict]:
    """The receipt an MCP ``tools/call`` request carries in ``params._meta`` (§12.1), or None."""
    meta = params.get("_meta") if isinstance(params, dict) else None
    r = meta.get(MCP_META_KEY) if isinstance(meta, dict) else None
    return r if isinstance(r, dict) else None


def requires_receipt(
    fn: Optional[Callable] = None,
    *,
    tool: Optional[str] = None,
    agents: Optional[Iterable[str]] = None,
    keys: Optional[Sequence[dict]] = None,
    used_dir: Optional[os.PathLike] = None,
    project: Optional[str] = None,
    env: Optional[str] = None,
) -> Any:
    """A decorator for the tool function itself: the call runs only with a valid check receipt.

    The receipt comes from the SDK's own wrapper in the same process (``protect``, ``record`` in
    strict mode, ``wrap_tools``), or as the keyword argument ``signafaide_receipt`` (taken out
    before the function is called). The arguments are bound as the SDK records them, so put
    ``protect`` outside this decorator: ``protect(requires_receipt(fn))``. *tool* is the declared
    name (the function's name by default); *agents* the agents that may call it; *used_dir* a
    directory shared by every process that serves the tool, so a receipt is used once (once per
    machine: several machines behind a load balancer can each accept it once within its 5
    minutes); *project* and *env* the tool side's own (default: :func:`own_project`)."""

    def wrap(f: Callable) -> Callable:
        name = declared_name(tool or getattr(f, "__name__", "tool"))
        allowed = list(agents) if agents is not None else None
        used = UsedReceipts(used_dir) if used_dir is not None else _DEFAULT_USED
        try:
            sig: Optional[inspect.Signature] = inspect.signature(f)
        except (TypeError, ValueError):
            sig = None

        def gate(args: tuple, kwargs: dict) -> dict:
            from .decorator import _bind, to_jsonable

            given = kwargs.pop("signafaide_receipt", None)
            receipt = given if given is not None else CURRENT.get()
            return check_receipt(
                receipt,
                tool=name,
                arguments=to_jsonable(_bind(sig, args, kwargs)),
                agents=allowed,
                keys=keys,
                used=used,
                project=project,
                env=env,
            )

        if inspect.iscoroutinefunction(f):

            @functools.wraps(f)
            async def async_inner(*args: Any, **kwargs: Any) -> Any:
                gate(args, kwargs)
                return await f(*args, **kwargs)

            return async_inner

        @functools.wraps(f)
        def inner(*args: Any, **kwargs: Any) -> Any:
            gate(args, kwargs)
            return f(*args, **kwargs)

        return inner

    return wrap(fn) if fn is not None else wrap
