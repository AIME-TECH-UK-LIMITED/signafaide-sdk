"""Calls with uncertain outcomes and idempotency keys (spec 1.2 §2.9, issue #92): the key in the
decision, the state in the outcome, retries linked to the earlier call, the reserved notes that
show both for hash-only records, and the retry rule (Calibrating by default)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

import signafaide
from signafaide.calls import call_key, Idempotency

from helpers import records

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "spec" / "vectors.json").read_text())


def names(rec):
    return [r["envelope"]["name"] for r in records(rec)]


def test_key_from_the_argument_and_a_confirmed_state_with_the_provider_reference(local_recorder):
    @signafaide.record(idempotency={"field": "/payment_id", "receipt": "/transaction"})
    def send_payment(payment_id: str, amount: int):
        return {"transaction": "tx-0001", "ok": True}

    send_payment("pay-1", 10)
    d, o = records(local_recorder)
    assert d["content"]["meta"]["call"] == {
        "idempotency_key": "pay-1",
        "key_from": "argument",
        "field": "/payment_id",
        "attempt": 1,
    }
    assert o["content"]["meta"]["call"] == {"state": "confirmed", "provider_ref": "tx-0001"}
    assert local_recorder.calls.summary("claims-project") == {"send_payment": {"confirmed": 1}}


def test_a_retry_links_to_the_earlier_call_and_an_unknown_outcome_is_noted(local_recorder, capsys):
    fail = [True]

    @signafaide.record(idempotency="/payment_id")
    def send_payment(payment_id: str):
        if fail[0]:
            raise TimeoutError("the provider did not answer")
        return {"ok": True}

    with pytest.raises(TimeoutError):
        send_payment("pay-2")
    first = records(local_recorder)[0]
    first_hash = signafaide.records.record_hash(first)
    assert names(local_recorder) == ["send_payment", "send_payment", f"signafaide.call_unknown/{first_hash}"]
    assert records(local_recorder)[1]["content"]["meta"]["call"] == {"state": "unknown"}

    # The retry: Calibrating by default, so it runs; it links to the first call and says it would be refused.
    fail[0] = False
    send_payment("pay-2")
    rs = records(local_recorder)
    retry = rs[3]
    retry_hash = signafaide.records.record_hash(retry)
    assert retry["content"]["meta"]["call"] == {
        "idempotency_key": "pay-2",
        "key_from": "argument",
        "field": "/payment_id",
        "retry_of": first_hash,
        "attempt": 2,
        "would_refuse": "unknown",
    }
    assert rs[4]["envelope"]["name"] == f"signafaide.retry/{first_hash[:32]}/{retry_hash[:32]}"
    assert rs[5]["content"]["meta"]["call"] == {"state": "confirmed"}
    err = capsys.readouterr().err
    assert "reuses the idempotency key of an earlier call" in err and "Calibrating" in err
    assert signafaide.verify().ok


def test_the_retry_rule_on_refuses_before_anything_runs(local_recorder):
    ran = []

    @signafaide.record(idempotency={"field": "/payment_id", "on": True})
    def send_payment(payment_id: str):
        ran.append(payment_id)
        raise ConnectionError("upstream went away")

    with pytest.raises(ConnectionError):
        send_payment("pay-3")
    first = signafaide.records.record_hash(records(local_recorder)[0])
    with pytest.raises(signafaide.SignafaideBlocked, match="reuses the idempotency key of an earlier call") as e:
        send_payment("pay-3")
    assert ran == ["pay-3"]
    assert e.value.check == "retry" and e.value.ruled_by == "client"
    last = records(local_recorder)[-1]
    assert last["envelope"]["kind"] == "note" and last["envelope"]["name"] == f"signafaide.retry_refused/{first}"
    assert last["content"]["earlier_state"] == "unknown"
    # A new key is a new call.
    with pytest.raises(ConnectionError):
        send_payment("pay-4")
    assert ran == ["pay-3", "pay-4"]


def test_refuse_confirmed_too_and_the_default_lets_a_confirmed_key_be_reused(local_recorder):
    @signafaide.record(idempotency={"field": "/id", "refuse": "unknown_or_confirmed", "on": True})
    def charge(id: str):
        return "ok"

    @signafaide.record(idempotency="/id")
    def refund(id: str):
        return "ok"

    charge("c-1")
    with pytest.raises(signafaide.SignafaideBlocked, match="already ran and was confirmed"):
        charge("c-1")
    refund("r-1")
    refund("r-1")
    refund_decisions = [
        r for r in records(local_recorder) if r["envelope"]["name"] == "refund" and r["envelope"]["kind"] == "decision"
    ]
    assert "would_refuse" not in refund_decisions[1]["content"]["meta"]["call"]


def test_a_generated_key_links_identical_calls_and_matches_the_vectors(local_recorder):
    @signafaide.record(idempotency=True)
    def send_email(to: str, subject: str):
        return None

    send_email("a@example.com", "Invoice")
    send_email("a@example.com", "Invoice")
    send_email("b@example.com", "Invoice")
    ds = [r for r in records(local_recorder) if r["envelope"]["kind"] == "decision"]
    keys = [d["content"]["meta"]["call"]["idempotency_key"] for d in ds]
    assert keys[0] == keys[1] != keys[2] and keys[0].startswith("g:")
    assert ds[1]["content"]["meta"]["call"]["attempt"] == 2 and "retry_of" not in ds[2]["content"]["meta"]["call"]
    for case in VECTORS["calls"]["generated_keys"]:
        cfg = Idempotency(field=case.get("field"))
        assert call_key(case["tool"], case["input"], cfg) == (case["key"], case["key_from"]), case["name"]


def test_a_call_that_never_ran_gives_the_key_back(local_recorder):
    @signafaide.protect(idempotency={"field": "/payment_id", "on": True})
    def pay(payment_id: str):
        return "paid"

    # No key: the protected call is refused (no_key) and never runs; the key is not taken by it.
    with pytest.raises(signafaide.SignafaideBlocked):
        pay("pay-5")
    outcome = [r for r in records(local_recorder) if r["envelope"]["kind"] == "outcome"][-1]
    assert outcome["content"]["meta"]["call"] == {"state": "not_run"}
    assert local_recorder.calls.summary("claims-project") == {}
    with pytest.raises(signafaide.SignafaideBlocked) as e:
        pay("pay-5")
    assert "idempotency" not in str(e.value)  # refused for no_key again, not as a retry


def test_async_tools_are_tracked_too(local_recorder):
    @signafaide.record(idempotency="/k")
    async def book(k: str):
        raise asyncio.CancelledError()

    async def go():
        with pytest.raises(asyncio.CancelledError):
            await book("b-1")

    asyncio.run(go())
    assert records(local_recorder)[1]["content"]["meta"]["call"] == {"state": "unknown"}
    assert names(local_recorder)[-1].startswith("signafaide.call_unknown/")


def test_bad_configuration_is_an_error():
    with pytest.raises(ValueError, match="JSON Pointer"):
        signafaide.record(idempotency="payment_id")
    with pytest.raises(ValueError, match="refuse"):
        signafaide.record(idempotency={"field": "/id", "refuse": "always"})
    with pytest.raises(ValueError, match="unknown keys"):
        signafaide.record(idempotency={"key": "/id"})


def test_status_and_prove_show_states_and_retries(local_recorder, capsys):
    from signafaide.cli import main

    @signafaide.record(idempotency="/payment_id")
    def send_payment(payment_id: str):
        raise TimeoutError("no answer")

    for _ in range(2):
        with pytest.raises(TimeoutError):
            send_payment("pay-9")
    capsys.readouterr()
    main(["status"])
    out = capsys.readouterr().out
    assert "calls: claims-project send_payment: 1 unknown (the newest call of each idempotency key)" in out
    assert "a retry with the same idempotency key could repeat the action" in out
    main(["prove"])
    out = capsys.readouterr().out
    assert "Uncertain  2 calls with an unknown outcome, 1 retry linked to an earlier call" in out
