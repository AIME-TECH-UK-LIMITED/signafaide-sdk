"""signafAIde for GOV.UK Notify: a signed record of every email, text message and letter an agent
sends through the Notify client, with where the recipient came from.

    from notifications_python_client.notifications import NotificationsAPIClient
    from signafaide.govuk_notify import wrap_notify

    notify = wrap_notify(NotificationsAPIClient(api_key), agent="benefits-bot",
                         instruction=lambda: request.user_message)
    notify.send_email_notification(email_address="...", template_id="...")

The wrapper records the four send calls of the client the way ``wrap_tools`` records a tool: a
``decision`` before the call and an ``outcome`` after it, with the tool-call checks, rules and
(``strict=True``) the witness's ruling in between. Everything else on the client passes through
unrecorded. A send called with more positional arguments than the client's method takes is refused
with a TypeError before anything is sent or recorded, so no send gets past the record. The Notify
client is not a dependency of signafAIde: any object with these methods is wrapped.

Each call is recorded under a fixed tool name, the same in the Python and TypeScript SDKs, so one
rule names it in both:

========================================  =================================
Notify client method                      tool name in the record and rules
========================================  =================================
``send_email_notification``               ``notify_send_email``
``send_sms_notification``                 ``notify_send_sms``
``send_letter_notification``              ``notify_send_letter``
``send_precompiled_letter_notification``  ``notify_send_precompiled_letter``
========================================  =================================

**Where the recipient came from.** signafAIde has no data-origin tracking of its own, so the
wrapper records the origin as a field of the decision's input, ``recipient_origin``:

- ``instruction``: the recipient appears in the user's instruction (``instruction=``);
- ``not_in_instruction``: an instruction was given and the recipient is not in it, so the agent
  took it from somewhere else (a document, a web page, a tool result);
- ``unknown``: no instruction was given, or the recipient cannot be read (a precompiled letter
  carries its address inside the PDF).

An email address matches when the instruction holds the same address; a phone number when the
instruction holds the same digits (``+44``, ``+44 (0)`` and ``0044`` read as ``0``; a recipient with
anything but digits, spaces and ``+().-`` never matches); a letter when the instruction holds every
non-empty address line, the street included, spaces and letter case ignored. A letter whose first
line is only a postcode or one character names nobody, so it never matches. Matching is ASCII only,
as in the TypeScript SDK: A-Z letter case, whitespace that is a space, tab or line break, and digits
0-9, so a lookalike from another script (ſ, the Kelvin sign, a ligature, a fullwidth digit) never
matches its ASCII twin. The rows of ``spec/notify-recipient-cases.json`` hold for both. Because the origin is a field, a rule decides what to do with it, On
or Calibrating like any other rule, for example ``Block notify_send_email when recipient_origin is
not "instruction"`` in ``signafaide.checks.json`` (``templates/govuk-notify`` has it: it blocks
``not_in_instruction`` and ``unknown`` alike).

**The notification id.** The outcome holds ``notification_id``, the id Notify gave the message,
beside Notify's whole answer, so an auditor can match what signafAIde recorded against Notify's
own list of notifications.
"""

from __future__ import annotations

import hashlib
import io
import re
from typing import Any, Callable, Dict, Optional, Union

from . import telemetry
from . import calls as calls_lib
from .decorator import _Spec

__all__ = ["wrap_notify", "TOOL_NAMES", "recipient_origin"]

#: The Notify client's send methods, and the tool name each is recorded under.
TOOL_NAMES: Dict[str, str] = {
    "send_email_notification": "notify_send_email",
    "send_sms_notification": "notify_send_sms",
    "send_letter_notification": "notify_send_letter",
    "send_precompiled_letter_notification": "notify_send_precompiled_letter",
}

#: The parameters of each send method, in the client's order (notifications-python-client).
_PARAMS: Dict[str, tuple] = {
    "send_email_notification": (
        "email_address",
        "template_id",
        "personalisation",
        "reference",
        "email_reply_to_id",
        "one_click_unsubscribe_url",
        "sanitise_content_for",
    ),
    "send_sms_notification": ("phone_number", "template_id", "personalisation", "reference", "sms_sender_id"),
    "send_letter_notification": ("template_id", "personalisation", "reference"),
    "send_precompiled_letter_notification": ("reference", "pdf_file", "postage"),
}

Instruction = Union[str, Callable[[], Optional[str]], None]

# Matching is on ASCII only, the same in the Python and TypeScript SDKs: letters are lowercased
# A-Z only, whitespace is these six characters only, and digits are 0-9 only. A lookalike from
# another script (ſ, the Kelvin sign, a fullwidth or Arabic-Indic digit, a ligature) never matches
# its ASCII twin, and a zero-width or control character is part of the text, never a space.
_WS = frozenset(" \t\n\v\f\r")
_WS_CLASS = "[ \t\n\v\f\r]"
_EMAIL_STOP = set("<>()[],;:\"'")
_PHONE_CHARS = set("0123456789+().-")


def _lower(text: str) -> str:
    """*text* with A-Z lowercased and nothing else changed."""
    return text.translate(_LOWER)


_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _strip(text: str) -> str:
    """*text* without the ASCII whitespace at its ends."""
    return text.strip("".join(_WS))


# Both scans are linear (no backtracking regular expression over the instruction).
def _emails_in(text: str) -> list:
    """The email addresses *text* holds: each run of characters between ASCII whitespace and
    ``<>()[],;:"'`` with an ``@`` that is neither its first nor its last character, trailing dots dropped."""
    out, token = [], []
    for c in text + " ":
        if c in _WS or c in _EMAIL_STOP:
            t = "".join(token)
            if "@" in t[1:-1]:
                out.append(t.rstrip("."))
            token = []
        else:
            token.append(c)
    return out


def _phones_in(text: str) -> list:
    """The phone numbers *text* holds: each run of digits, ASCII whitespace and ``+().-``, from its
    first digit to its last, when that span is at least 7 characters long."""
    out, run = [], []
    for c in text + "x":
        if c in _PHONE_CHARS or c in _WS:
            run.append(c)
            continue
        r = "".join(run)
        idx = [i for i, ch in enumerate(r) if ch in "0123456789"]
        if idx and idx[-1] - idx[0] + 1 >= 7:
            out.append(r[idx[0] : idx[-1] + 1])
        run = []
    return out


_ADDRESS_LINES = tuple(f"address_line_{i}" for i in range(1, 8))
# A UK postcode, spaces removed and in capitals (the outward code, then the inward code).
_UK_POSTCODE = re.compile(r"(GIR0AA|[A-Z]{1,2}[0-9][A-Z0-9]?[0-9][A-Z]{2})", re.ASCII)


def _address_line_in(line: str, instruction: str) -> bool:
    """Whether *instruction* holds *line*, ASCII whitespace and A-Z letter case ignored, not as part
    of a longer ASCII word or number."""
    chars = [c for c in _lower(line) if c not in _WS]
    pattern = r"(?<![0-9A-Za-z])" + (_WS_CLASS + "*").join(re.escape(c) for c in chars) + r"(?![0-9A-Za-z])"
    return re.search(pattern, _lower(instruction), re.ASCII) is not None


def _letter_origin(personalisation: dict, instruction: str) -> str:
    """A letter's origin: every non-empty address line must be in the instruction, the street
    included. A first line that is only a postcode or one character names nobody, so it never
    counts as a match; a line that is not text cannot be shown to be in it."""
    lines = []
    for k in _ADDRESS_LINES:
        v = personalisation.get(k)
        if v is None:
            continue
        if not isinstance(v, str):
            return "not_in_instruction"
        if _strip(v):
            lines.append(_strip(v))
    if not lines:
        return "unknown"
    first = "".join(c for c in lines[0] if c not in _WS)
    if len(first) <= 1 or _UK_POSTCODE.fullmatch(first.upper()):
        return "not_in_instruction"
    return "instruction" if all(_address_line_in(x, instruction) for x in lines) else "not_in_instruction"


def _digits(phone: str) -> str:
    """A phone number as digits 0-9, in the national form for a UK number: ``+44 7700 900123``,
    ``+44 (0)7700 900123``, ``0044 7700 900123`` and ``07700 900123`` are all ``07700900123``."""
    d = re.sub(r"[^0-9]", "", phone.replace("(0)", ""))
    if d.startswith("00"):
        d = d[2:]
    if d.startswith("44") and len(d) >= 12:
        d = "0" + d[2:]
    return d


def recipient_origin(kind: str, recipient: Any, instruction: Optional[str]) -> str:
    """``instruction``, ``not_in_instruction`` or ``unknown``: whether *recipient* (an email address,
    a phone number, or a letter's ``personalisation``) appears in *instruction*. *kind* is
    ``email``, ``sms``, ``letter`` or ``precompiled_letter``. ASCII only, as the TypeScript SDK's
    ``recipientOrigin``."""
    if not isinstance(instruction, str) or not _strip(instruction):
        return "unknown"
    if kind == "email" and isinstance(recipient, str) and _strip(recipient):
        want = _lower(_strip(recipient))
        found = {_lower(e) for e in _emails_in(instruction)}
        return "instruction" if want in found else "not_in_instruction"
    if kind == "sms" and isinstance(recipient, str) and _digits(recipient):
        # A recipient with anything but phone characters is not a phone number the text can hold.
        if any(c not in _PHONE_CHARS and c not in _WS for c in recipient):
            return "not_in_instruction"
        want = _digits(recipient)
        found = {_digits(p) for p in _phones_in(instruction)}
        return "instruction" if want in found else "not_in_instruction"
    if kind == "letter" and isinstance(recipient, dict):
        return _letter_origin(recipient, instruction)
    return "unknown"


def _instruction_text(instruction: Instruction) -> Optional[str]:
    if callable(instruction):
        v = instruction()
        return v if isinstance(v, str) else None
    return instruction if isinstance(instruction, str) else None


def _pdf(pdf_file: Any) -> tuple:
    """What a precompiled letter's PDF is recorded as (its size and SHA-256, never its bytes), and
    the file to hand the client: the same one rewound, or the bytes read from it."""
    read = getattr(pdf_file, "read", None)
    if not callable(read):
        return {"type": type(pdf_file).__name__}, pdf_file
    seek = getattr(pdf_file, "seek", None)
    tell = getattr(pdf_file, "tell", None)
    start = None
    if callable(seek) and callable(tell):
        try:
            start = tell()
        except (OSError, ValueError):
            start = None
    data = read()
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data or b"")
    summary = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    if start is not None:
        try:
            seek(start)
            return summary, pdf_file
        except (OSError, ValueError):
            pass
    return summary, io.BytesIO(raw)


def _response(out: Any) -> Any:
    """The outcome of a send: Notify's notification id first, then Notify's whole answer."""
    nid = out.get("id") if isinstance(out, dict) else None
    return {"notification_id": nid if isinstance(nid, str) else None, "response": out}


class _NotifyWrapper:
    """The Notify client with its send methods recorded; every other attribute is the client's."""

    def __init__(self, client: Any, specs: Dict[str, _Spec], instruction: Instruction) -> None:
        object.__setattr__(self, "_client", client)
        object.__setattr__(self, "_specs", specs)
        object.__setattr__(self, "_instruction", instruction)

    def __getattr__(self, name: str) -> Any:
        # Read through __dict__: a lookup before __init__ ran (copy, pickle) is an AttributeError,
        # never a recursion; a send the client lacks is the client's AttributeError, never a KeyError.
        state = self.__dict__
        if "_client" not in state:
            raise AttributeError(name)
        if name in state["_specs"]:
            return self._sender(name)
        return getattr(state["_client"], name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._client, name, value)

    def __repr__(self) -> str:
        return f"<signafaide wrap_notify of {self._client!r}>"

    def _sender(self, method: str) -> Callable[..., Any]:
        spec = self._specs[method]
        inner = getattr(self._client, method)
        params = _PARAMS[method]

        def send(*args: Any, **kwargs: Any) -> Any:
            if len(args) > len(params):
                # Fail closed: a call the wrapper cannot read is neither sent nor left unrecorded.
                raise TypeError(
                    f"{method}() takes at most {len(params)} positional arguments ({len(args)} given);"
                    " signafAIde did not send it"
                )
            named = dict(zip(params, args))
            named.update(kwargs)
            call_args, call_kwargs = args, kwargs
            if method == "send_email_notification":
                origin = recipient_origin("email", named.get("email_address"), _instruction_text(self._instruction))
            elif method == "send_sms_notification":
                origin = recipient_origin("sms", named.get("phone_number"), _instruction_text(self._instruction))
            elif method == "send_letter_notification":
                origin = recipient_origin("letter", named.get("personalisation"), _instruction_text(self._instruction))
            else:
                origin = "unknown"
                if "pdf_file" in named:
                    summary, pdf = _pdf(named["pdf_file"])
                    named["pdf_file"] = summary
                    call_args, call_kwargs = (
                        (),
                        {
                            **{k: v for k, v in zip(params, args)},
                            **kwargs,
                            "pdf_file": pdf,
                        },
                    )
            recorded = {k: v for k, v in named.items() if v is not None}
            recorded["recipient_origin"] = origin
            return spec.call(recorded, lambda: inner(*call_args, **call_kwargs), _response)

        send.__name__ = method
        send.__doc__ = getattr(inner, "__doc__", None)
        return send


def wrap_notify(
    client: Any,
    *,
    agent: Optional[str] = None,
    instruction: Instruction = None,
    strict: bool = False,
    store_content: Optional[bool] = None,
    declare_tools: bool = True,
    on_note: Optional[Callable[[dict], None]] = None,
    idempotency: Optional[Dict[str, Any]] = None,
) -> Any:
    """Record the send calls of a GOV.UK Notify client (``NotificationsAPIClient``).

    *instruction* is the user's instruction the agent is acting on, or a function that returns the
    current one (called at each send): it decides ``recipient_origin`` (see the module). *strict*
    protects the four sends: each runs only once signafAIde allows it, as ``wrap_tools(strict=True)`` does.
    *idempotency* maps a tool name (``notify_send_email``) to how its calls are tracked (spec 1.2,
    see :func:`signafaide.record`). The other options are those of :func:`signafaide.wrap_tools`.
    """
    missing = [m for m in TOOL_NAMES if not callable(getattr(client, m, None))]
    if len(missing) == len(TOOL_NAMES):
        raise TypeError(
            f"wrap_notify needs a GOV.UK Notify client (NotificationsAPIClient), not {type(client).__name__}"
        )
    telemetry.ADAPTERS.add("govuk-notify")
    per = dict(idempotency or {})
    specs = {
        method: _Spec(
            tool,
            agent,
            strict,
            store_content,
            listed=declare_tools,
            on_note=on_note,
            idempotency=calls_lib.idempotency(per.get(tool)),
        )
        for method, tool in TOOL_NAMES.items()
        if method not in missing
    }
    return _NotifyWrapper(client, specs, instruction)
