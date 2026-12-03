"""A cryptography build without ML-DSA-65 (a distribution package against OpenSSL older than 3.5).
No silent fallback to a classical key: making or using a hybrid key, or verifying a pack with
ML-DSA-65 keys, stops with one clear error naming the cause and the fix, and the CLI prints it
cleanly. Keys made before 1.2 (classical) keep loading and recording, with the classical-key line."""

import json
from pathlib import Path

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from signafaide import crypto, jcs, runtime
from signafaide.cli import main
from signafaide.crypto import MlDsaUnavailable, SigningKey
from signafaide.records import now
from signafaide.state import key_file
from signafaide.verifier import verify_pack

AGENT = "claims-bot"
VECTORS = json.loads((Path(__file__).resolve().parents[2] / "spec" / "vectors.json").read_text())


@pytest.fixture
def no_mldsa(monkeypatch):
    def unsupported(*a, **k):
        raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend")

    monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "from_seed_bytes", staticmethod(unsupported))
    monkeypatch.setattr(mldsa.MLDSA65PublicKey, "from_public_bytes", staticmethod(unsupported))
    crypto.mldsa_available.cache_clear()
    monkeypatch.setattr(runtime, "_told_classical", False)
    yield
    crypto.mldsa_available.cache_clear()
    runtime._default = None


def says_the_fix(e):
    s = str(e)
    return "ML-DSA-65" in s and "OpenSSL" in s and "cryptography>=48" in s and "pip install" in s


def test_a_new_key_is_refused_with_the_cause_and_the_fix(no_mldsa):
    with pytest.raises(MlDsaUnavailable) as e:
        SigningKey.generate()
    assert says_the_fix(e.value)
    assert not SigningKey.generate(hybrid=False).hybrid  # a classical key can still be made explicitly


def test_a_classical_key_keeps_recording_and_a_new_agent_gets_no_classical_key(project, no_mldsa, capsys):
    key = SigningKey.generate(hybrid=False)
    path = project / ".signafaide" / "agents" / f"{AGENT}.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(jcs.dumps(key_file(AGENT, key, now())) + "\n")
    rec = runtime.Recorder()
    rec.write("note", "first", {"a": 1}, agent=AGENT)
    rec.write("note", "second", {"a": 2}, agent=AGENT)
    assert sum("is classical" in x for x in capsys.readouterr().err.splitlines()) == 1
    # A new agent needs a new key, which is hybrid: refused, and no classical key is made instead.
    with pytest.raises(MlDsaUnavailable) as e:
        rec.write("note", "first", {"a": 1}, agent="new-bot")
    assert says_the_fix(e.value)
    assert not (project / ".signafaide" / "agents" / "new-bot.key").exists()


def test_the_cli_prints_it_cleanly(project, no_mldsa, capsys):
    key = SigningKey.generate(hybrid=False)
    path = project / ".signafaide" / "agents" / f"{AGENT}.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(jcs.dumps(key_file(AGENT, key, now())) + "\n")
    assert main(["keys", "rotate", "--agent", AGENT]) == 1
    err = capsys.readouterr().err
    assert err.startswith("signafaide: ") and "Traceback" not in err and says_the_fix(err), err
    assert path.exists(), "the classical key is not retired when its replacement cannot be made"


def test_a_hybrid_pack_is_not_failed_for_want_of_the_library(project, no_mldsa, capsys, tmp_path):
    case = next(c for c in VECTORS["variants"] if c["name"].startswith("spec 1.2: every signature is hybrid"))
    with pytest.raises(MlDsaUnavailable):
        verify_pack(case["pack"], None, trust_embedded_keys=True, trust_embedded_agent_keys=True)
    p = tmp_path / "pack.json"
    p.write_text(json.dumps(case["pack"]))
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(case["keys"]))
    assert main(["verify", str(p), "--keys", str(keys), "--trust-embedded-agent-keys", "--offline"]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and says_the_fix(err), err
