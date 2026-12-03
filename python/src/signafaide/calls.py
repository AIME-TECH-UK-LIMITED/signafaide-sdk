"""Calls with uncertain outcomes and idempotency keys (spec 1.2 §2.9, §8 ``calls/``, issue #92).

A tool given ``idempotency=`` records, for each call, the call's idempotency key in its decision
(``meta.call``: taken from a named argument, or generated from the tool and its arguments), and
its state in the outcome (``meta.call.state``): ``confirmed`` when the tool answered (with
``provider_ref``, the provider's receipt or transaction id, when the result holds one at the
``receipt`` pointer), ``unknown`` when it did not (it raised, timed out, was cancelled, or its
server went away), ``not_run`` when it never ran. A call between the two is ``forwarded``. A
retry (a call with a key an earlier call of the tool used) links to that call. Three reserved
notes say this in the envelope, so it shows for hash-only records too:

- ``signafaide.retry/<32 hex of the earlier decision>/<32 hex of this decision>``, after the
  retry's decision;
- ``signafaide.call_unknown/<the decision's record_hash>``, after an outcome whose state is
  ``unknown``;
- ``signafaide.retry_refused/<the earlier decision's record_hash>``, for a retry the rule
  refused (no decision is written: the call was never attempted).

The rule: refuse a call that reuses a key whose earlier call is still ``forwarded`` or
``unknown`` (``refuse="unknown"``, the default), or also ``confirmed``
(``refuse="unknown_or_confirmed"``). Like every rule it starts Calibrating (``on=False``): the call
runs, its decision says ``would_refuse``, and one line is printed. With ``on=True`` the call does
not run and :class:`SignafaideBlocked` says why. The SDK keeps each key's newest call in
``.signafaide/calls/<agent>.json`` (hashes of the tool and key, never the key itself)."""

from __future__ import annotations

import hashlib
import json
import logging
import sys
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from . import jcs
from .checks import ABSENT, pointer_ok as valid_pointer, resolve

log = logging.getLogger("signafaide")

#: The states a call of a tracked tool can be in (§2.9).
STATES = ("forwarded", "confirmed", "unknown", "not_run")
#: What ``refuse`` may be, and the earlier states each refuses.
REFUSE = {"unknown": ("forwarded", "unknown"), "unknown_or_confirmed": ("forwarded", "unknown", "confirmed")}
RETRY_PREFIX = "signafaide.retry/"
UNKNOWN_PREFIX = "signafaide.call_unknown/"
REFUSED_PREFIX = "signafaide.retry_refused/"
#: At most this many keys are kept per agent; the oldest go first.
KEEP = 10_000


@dataclass(frozen=True)
class Idempotency:
    """How a tool's calls get their idempotency key and what the rule refuses (§2.9).

    *field*: the JSON Pointer of the argument that holds the key (``/payment_id``), or None to
    generate one from the tool and its arguments. *receipt*: the JSON Pointer, in the tool's
    result, of the provider's receipt or transaction id. *refuse*: ``unknown`` or
    ``unknown_or_confirmed``. *on*: the rule refuses calls (True) or is Calibrating (False, the
    default: it only says when it would have)."""

    field: Optional[str] = None
    receipt: Optional[str] = None
    refuse: str = "unknown"
    on: bool = False

    def __post_init__(self) -> None:
        for name, p in (("field", self.field), ("receipt", self.receipt)):
            if p is not None and not valid_pointer(p):
                raise ValueError(f"idempotency {name} must be a JSON Pointer such as /payment_id, not {p!r}")
        if self.refuse not in REFUSE:
            raise ValueError(f"idempotency refuse must be one of {', '.join(REFUSE)}, not {self.refuse!r}")
        if not isinstance(self.on, bool):
            raise ValueError("idempotency on must be true or false")


def idempotency(value: Any) -> Optional[Idempotency]:
    """An :class:`Idempotency` from what a wrapper was given: None, an Idempotency, True (a
    generated key), a pointer string, or a dict with the same names. Anything else is an error."""
    if value is None or value is False:
        return None
    if isinstance(value, Idempotency):
        return value
    if value is True:
        return Idempotency()
    if isinstance(value, str):
        return Idempotency(field=value)
    if isinstance(value, dict):
        unknown = set(value) - {"field", "receipt", "refuse", "on"}
        if unknown:
            raise ValueError(f"idempotency has unknown keys: {', '.join(sorted(unknown))}")
        return Idempotency(**value)
    raise ValueError("idempotency must be True, a JSON Pointer string, a dict or an Idempotency")


def call_key(tool: str, args: Any, cfg: Idempotency) -> Tuple[str, str]:
    """(key, where it came from): the argument at ``cfg.field`` when it is a string or an
    integer, else a key generated from the tool's declared name and its arguments:
    ``g:`` and the first 32 hex characters of ``sha256(JCS({"tool", "input"}))`` (§2.9; the
    vectors' ``calls.generated_keys``)."""
    if cfg.field is not None and isinstance(args, (dict, list)):
        v = resolve(args, cfg.field)
        if v is not ABSENT and (isinstance(v, str) or (isinstance(v, int) and not isinstance(v, bool))) and v != "":
            return str(v), "argument"
    h = hashlib.sha256(jcs.dumps({"tool": tool, "input": args}).encode()).hexdigest()
    return "g:" + h[:32], "generated"


def provider_ref(result: Any, cfg: Idempotency) -> Optional[str]:
    """The provider's receipt or transaction id at ``cfg.receipt`` in the result, as a string
    of at most 256 characters; None when it is not there."""
    if cfg.receipt is None or not isinstance(result, (dict, list)):
        return None
    v = resolve(result, cfg.receipt)
    if v is ABSENT or isinstance(v, bool) or not isinstance(v, (str, int)) or v == "":
        return None
    return str(v)[:256]


def _slot(tool: str, key: str) -> str:
    return hashlib.sha256(jcs.dumps([tool, key]).encode()).hexdigest()


@dataclass
class Begun:
    """A tracked call between its decision and its outcome."""

    cfg: Idempotency
    tool: str
    agent: str
    key: str
    key_from: str
    slot: str
    earlier: Optional[dict]
    would_refuse: Optional[str]
    decision: Optional[str] = None

    def meta(self) -> dict:
        m: Dict[str, Any] = {"idempotency_key": self.key, "key_from": self.key_from}
        if self.key_from == "argument":
            m["field"] = self.cfg.field
        if self.earlier:
            m["retry_of"] = self.earlier["decision"]
            m["attempt"] = int(self.earlier.get("attempt", 1)) + 1
        else:
            m["attempt"] = 1
        if self.would_refuse:
            m["would_refuse"] = self.would_refuse
        return m


class Calls:
    """The newest call of each (tool, key) of an agent, on disk (§8 ``calls/<agent>.json``)."""

    def __init__(self, state: Any):
        self.state = state

    def _path(self, agent: str):
        return self.state.home / "calls" / f"{agent}.json"

    def _read(self, agent: str) -> Dict[str, dict]:
        try:
            doc = json.loads(self._path(agent).read_text())
            return doc if isinstance(doc, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write(self, agent: str, doc: Dict[str, dict]) -> None:
        from .state import atomic_write

        if len(doc) > KEEP:
            for k in sorted(doc, key=lambda k: doc[k].get("time", ""))[: len(doc) - KEEP]:
                del doc[k]
        p = self._path(agent)
        p.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(p, jcs.dumps(doc))

    def _locked(self, agent: str):
        return self.state._lock_at(self.state.home / "calls" / f"{agent}.lock")

    def begin(self, tool: str, agent: str, args: Any, cfg: Idempotency) -> Begun:
        key, src = call_key(tool, args, cfg)
        slot = _slot(tool, key)
        with self._locked(agent):
            earlier = self._read(agent).get(slot)
        would = earlier["state"] if earlier and earlier.get("state") in REFUSE[cfg.refuse] else None
        return Begun(cfg, tool, agent, key, src, slot, earlier, would)

    def written(self, b: Begun, decision: str, time: str) -> None:
        """The decision of *b* is written: it is now the key's newest call, ``forwarded``."""
        b.decision = decision
        attempt = int(b.earlier.get("attempt", 1)) + 1 if b.earlier else 1
        with self._locked(b.agent):
            doc = self._read(b.agent)
            doc[b.slot] = {"decision": decision, "state": "forwarded", "time": time, "tool": b.tool, "attempt": attempt}
            self._write(b.agent, doc)

    def ended(self, b: Begun, state: str) -> None:
        """The outcome of *b*: its state, or, for a call that never ran, the key's earlier call back."""
        with self._locked(b.agent):
            doc = self._read(b.agent)
            cur = doc.get(b.slot)
            if cur is None or cur.get("decision") != b.decision:
                return  # a later call of the key took it over meanwhile
            if state == "not_run":
                if b.earlier:
                    doc[b.slot] = b.earlier
                else:
                    del doc[b.slot]
            else:
                cur["state"] = state
            self._write(b.agent, doc)

    def summary(self, agent: str) -> Dict[str, Dict[str, int]]:
        """Per tool, how many keys' newest calls are in each state (``status``)."""
        out: Dict[str, Dict[str, int]] = {}
        for e in self._read(agent).values():
            if isinstance(e, dict) and e.get("state") in STATES:
                t = out.setdefault(str(e.get("tool")), {})
                t[e["state"]] = t.get(e["state"], 0) + 1
        return out

    def agents(self):
        d = self.state.home / "calls"
        return sorted(p.stem for p in d.glob("*.json")) if d.is_dir() else []


def refused_message(tool: str, b: Begun) -> str:
    st = b.earlier["state"] if b.earlier else "unknown"
    why = (
        "its outcome is not known (it may have run)"
        if st in ("forwarded", "unknown")
        else "it already ran and was confirmed"
    )
    return (
        f'"{tool}" was not run: it reuses the idempotency key of an earlier call ({b.earlier["decision"][:12] if b.earlier else "?"}), and {why}, '
        "so a retry could repeat the action. Check with the provider what that call did, then call again with a new key; "
        "or set the tool's idempotency rule back to Calibrating (on=False)."
    )


def tell_would_refuse(tool: str, b: Begun) -> None:
    """One stderr line for a call the Calibrating rule would have refused (§2.9)."""
    print(
        f'signafaide: "{tool}" reuses the idempotency key of an earlier call ({b.earlier["decision"][:12] if b.earlier else "?"}) whose outcome is '
        f"{b.would_refuse}; the retry rule is Calibrating, so the call runs (on=True would refuse it).",
        file=sys.stderr,
    )
