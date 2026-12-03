"""Spec 1.2: a classical-only agent key (Ed25519, made before SDK 0.6.0) is never rotated by itself.
When the SDK or the CLI loads one, it says so in one line, once per process, and how to make it
hybrid; a quiet recorder says nothing, and the notice never stops recording."""

import json

import pytest

from signafaide import jcs, runtime
from signafaide.cli import main
from signafaide.crypto import SigningKey
from signafaide.records import now
from signafaide.state import key_file

AGENT = "claims-bot"


@pytest.fixture(autouse=True)
def fresh_process(monkeypatch):
    """Each test is a new process as far as the once-per-process line goes."""
    monkeypatch.setattr(runtime, "_told_classical", False)
    yield
    runtime._default = None


def classical_key_file(project, agent=AGENT):
    """An agent key file as an SDK before 0.6.0 wrote it: Ed25519 only."""
    key = SigningKey.generate(hybrid=False)
    path = project / ".signafaide" / "agents" / f"{agent}.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(jcs.dumps(key_file(agent, key, now())) + "\n")
    return key


def lines(err):
    return [x for x in err.splitlines() if "is classical" in x]


def test_one_line_once_per_process(project, capsys):
    key = classical_key_file(project)
    classical_key_file(project, "other-bot")
    rec = runtime.Recorder()
    assert rec.state.load_key(AGENT, create=False).key_id == key.key_id
    rec.state.load_key(AGENT, create=False)
    rec.state.load_key("other-bot", create=False)
    runtime.Recorder().state.load_key(AGENT, create=False)  # another recorder, same process
    assert lines(capsys.readouterr().err) == [
        f"signafaide: agent {AGENT}'s key {key.key_id} is classical (Ed25519 only); "
        f"run `signafaide keys rotate --agent {AGENT} --env test` to make it hybrid (Ed25519 + ML-DSA-65)"
    ]


def test_records_with_a_classical_key_say_it_and_still_record(project, capsys):
    key = classical_key_file(project)
    rec = runtime.Recorder()
    rec.write("note", "first", {"a": 1}, agent=AGENT)
    rec.write("note", "second", {"a": 2}, agent=AGENT)
    assert len(lines(capsys.readouterr().err)) == 1
    # Never rotated by itself: the key stays the classical one until a person rotates it.
    assert rec.state.load_key(AGENT, create=False).key_id == key.key_id


def test_quiet_recorder_and_hybrid_keys_say_nothing(project, capsys):
    classical_key_file(project)
    runtime.Recorder(quiet=True).state.load_key(AGENT, create=False)
    runtime.Recorder().state.load_key("new-bot")  # made now: hybrid
    assert lines(capsys.readouterr().err) == []


def test_a_key_from_a_secret_store_names_its_variable(project, capsys, monkeypatch):
    key = SigningKey.generate(hybrid=False)
    monkeypatch.setenv("SIGNAFAIDE_AGENT_KEY_LIVE_CLAIMS_BOT", json.dumps(key_file(AGENT, key, now())))
    runtime.Recorder().state.load_key(AGENT, create=False, scope="live")
    (line,) = lines(capsys.readouterr().err)
    assert "(SIGNAFAIDE_AGENT_KEY_LIVE_CLAIMS_BOT) is classical" in line
    assert "`signafaide keys rotate --agent claims-bot --env live` where its key file is" in line


def test_the_cli_says_it_and_rotating_does_not(project, capsys):
    classical_key_file(project)
    assert main(["keys", "export", "-o", str(project / "agent-keys.json")]) == 0
    assert len(lines(capsys.readouterr().err)) == 1
    runtime._default = None
    runtime._told_classical = False
    assert main(["keys", "rotate", "--agent", AGENT]) == 0
    assert lines(capsys.readouterr().err) == []
    # The new key is hybrid.
    assert runtime.Recorder().state.load_key(AGENT, create=False).hybrid


def test_the_notice_never_fails(project, monkeypatch):
    classical_key_file(project)

    def broken(*a, **k):
        raise OSError("stderr is gone")

    monkeypatch.setattr("builtins.print", broken)
    assert runtime.Recorder().state.load_key(AGENT, create=False) is not None
