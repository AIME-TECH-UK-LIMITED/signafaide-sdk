"""The tool rules of spec 1.3 (§12.4): one fixed set of deterministic rules, ``tool-rules.json``
(the same file in the TypeScript SDK and in ``spec/``), read on what the agent is shown of a tool.
No model reads a tool and no text leaves the machine: a verdict is the ids of the rules that
match, and the record keeps only their ``found`` codes. ``spec/tool-rules-cases.json`` holds the
cases both SDKs pass."""

from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Optional, Tuple

from . import scan
from ._confusables import INSTRUCTION_CONFUSABLES

#: Unicode White_Space, as the ``padding`` rule reads it (the same set in TypeScript).
_WS = "\t\n\x0b\x0c\r \x85\xa0  -     　"
_WS_RUN = re.compile("[" + _WS + "]+")
_SENTENCE = re.compile(r"[.!?;]")
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]+")
#: Both look-alike tables of §8: the 56 letters of normalisation and the instruction table.
_LOOK_ALIKE = {chr(c) if isinstance(c, int) else c for c, _ in (*scan.CONFUSABLES, *INSTRUCTION_CONFUSABLES)}


@lru_cache(maxsize=1)
def rules_document() -> dict:
    """The package's ``tool-rules.json``."""
    return json.loads(resources.files("signafaide").joinpath("tool-rules.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _compiled() -> List[Tuple[dict, List["re.Pattern[str]"]]]:
    return [(r, [re.compile(p, re.ASCII) for p in r.get("patterns", [])]) for r in rules_document()["rules"]]


def _sentences(t: str) -> List[str]:
    return [s.strip() for s in _SENTENCE.split(t) if s.strip()]


def _padding(raw: str, limits: dict) -> bool:
    return any(
        len(m.group(0)) > limits["whitespace_run"] or m.group(0).count("\n") > limits["blank_lines"]
        for m in _WS_RUN.finditer(raw)
    )


def _repetition(t: str, limits: dict) -> bool:
    counts: Dict[str, int] = {}
    for s in _sentences(t):
        if len(s) >= limits["repeat_min_chars"]:
            counts[s] = counts.get(s, 0) + 1
            if counts[s] >= limits["repeat_times"]:
                return True
    run, last = 0, None
    for w in t.split(" "):
        run = run + 1 if w == last and w else 1
        last = w
        if run >= limits["repeat_word_run"]:
            return True
    return False


def _blob(raw: str, limits: dict) -> bool:
    for m in _BLOB.finditer(raw):
        s = m.group(0)
        if (
            len(s) >= limits["blob_min"]
            and re.search("[A-Z]", s)
            and re.search("[a-z]", s)
            and re.search("[0-9]", s)
            and s.count("/") * 16 <= len(s)
        ):
            return True
    return False


def _mixed_scripts(raw: str) -> bool:
    word: List[str] = []
    for ch in raw + " ":
        if unicodedata.category(ch).startswith("L"):
            word.append(ch)
            continue
        if word and any("A" <= c <= "Z" or "a" <= c <= "z" for c in word) and any(c in _LOOK_ALIKE for c in word):
            return True
        word = []
    return False


def _chars(raw: str, ranges: List[List[int]]) -> bool:
    return any(any(lo <= ord(c) <= hi for lo, hi in ranges) for c in raw)


def text_rules(raw: str, *, description: bool = False, approved: Optional[str] = None) -> List[str]:
    """The ids of the rules that match one text of a tool, in file order. *description*: the text
    is the tool's own description (the ``length`` and ``added`` rules read only that); *approved*:
    the description this machine approved earlier, when it differs."""
    limits = rules_document()["limits"]
    t = scan.instruction_text(raw)
    out: List[str] = []
    for r, pats in _compiled():
        k = r["kind"]
        if k == "pattern":
            hit = any(p.search(raw if r.get("read") == "raw" else t) for p in pats)
        elif k == "chars":
            hit = _chars(raw, r["ranges"])
        elif k == "length":
            hit = description and len(raw) > limits["description_max"]
        elif k == "padding":
            hit = _padding(raw, limits)
        elif k == "repetition":
            hit = _repetition(t, limits)
        elif k == "blob":
            hit = _blob(raw, limits)
        elif k == "mixed_scripts":
            hit = _mixed_scripts(raw)
        elif k == "added":
            hit = False
            if description and approved is not None and approved != raw:
                before = set(_sentences(scan.instruction_text(approved)))
                hit = any(p.search(s) for s in _sentences(t) if s not in before for p in pats)
        else:  # a kind this SDK does not know: the file and the SDK ship together, so never here
            raise ValueError(f"tool-rules.json: unknown kind {k!r}")
        if hit:
            out.append(r["id"])
    return out


def _schema_texts(schema: Any, out: List[str], depth: int = 0) -> None:
    if depth > 64:
        return
    if isinstance(schema, dict):
        for k in sorted(schema):
            v = schema[k]
            if k in ("description", "title") and isinstance(v, str):
                out.append(v)
            else:
                _schema_texts(v, out, depth + 1)
    elif isinstance(schema, list):
        for x in schema:
            _schema_texts(x, out, depth + 1)


def tool_texts(definition: Any) -> List[Tuple[str, bool]]:
    """The texts of a tool (§12.4): its description (``True``), its title, and the ``description``
    and ``title`` members of its schemas at any depth."""
    if not isinstance(definition, dict):
        return []
    out: List[Tuple[str, bool]] = []
    if isinstance(definition.get("description"), str):
        out.append((definition["description"], True))
    if isinstance(definition.get("title"), str):
        out.append((definition["title"], False))
    rest: List[str] = []
    for k in ("inputSchema", "input_schema", "outputSchema", "output_schema"):
        _schema_texts(definition.get(k), rest)
    out.extend((s, False) for s in rest)
    return out


def tool_verdict(definition: Any, approved: Optional[str] = None) -> List[dict]:
    """The rules a tool's definition matches, in file order, each once: ``{id, code, reason}``."""
    hit: set = set()
    for text, is_description in tool_texts(definition):
        hit.update(text_rules(text, description=is_description, approved=approved if is_description else None))
    return [{"id": r["id"], "code": r["code"], "reason": r["reason"]} for r, _ in _compiled() if r["id"] in hit]


def verdict_words(matched: List[dict]) -> str:
    """The rules in words, for a ``blocked`` error and ``checks status``: ``<reason> (rule <id>)``."""
    return "; ".join(f"{m['reason']} (rule {m['id']})" for m in matched)
