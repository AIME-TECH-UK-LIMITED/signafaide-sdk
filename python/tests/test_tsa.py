"""RFC 3161 time-stamp tokens (spec 1.4 §4.1): the fixtures of spec/tsa, made by spec/tsa/make.sh
with OpenSSL; the vectors' variants and tampered packs run in test_vectors.py."""

import base64
import json
from pathlib import Path

import pytest

from signafaide import tsa

TSA = Path(__file__).resolve().parents[2] / "spec" / "tsa"
ANCHOR = bytes.fromhex("4d13691174245d94af5643e0a5e225a8ee65590241f8cef84e676a2fc008846b")
CREATED = 1794567600000  # 2026-11-13T11:00:00.000Z


def token(name):
    return base64.b64encode((TSA / name).read_bytes()).decode()


def roots(name):
    return tsa.read_certificates((TSA / name).read_bytes())


def test_rsa_token_with_an_intermediate_verifies():
    got = tsa.verify_token(token("rsa.tsr"), ANCHOR, CREATED, roots("root-rsa.pem"))
    assert got[0] == "verified" and got[3] == "signafAIde Test TSA RSA"
    assert got[2].startswith("20") and got[2].endswith("Z")


def test_ecdsa_token_verifies():
    got = tsa.verify_token(token("ec.tsr"), ANCHOR, CREATED, roots("root-ec.pem"))
    assert got[0] == "verified" and got[3] == "signafAIde Test TSA EC"


def test_without_roots_or_with_others_it_is_not_checked():
    assert tsa.verify_token(token("rsa.tsr"), ANCHOR, CREATED, None) == (
        "not_checked",
        "no TSA trust anchor given (--tsa-roots)",
    )
    assert tsa.verify_token(token("rsa.tsr"), ANCHOR, CREATED, roots("other-root.pem")) == (
        "not_checked",
        "the TSA's certificate does not chain to a TSA trust anchor given",
    )


def test_a_token_for_another_digest_or_tampered_fails():
    r = roots("root-rsa.pem")
    assert tsa.verify_token(token("rsa-other-anchor.tsr"), ANCHOR, CREATED, r) == (
        "failed",
        "the token is over another digest: it is not for this anchor",
    )
    raw = bytearray((TSA / "rsa.tsr").read_bytes())
    raw[-10] ^= 1
    assert tsa.verify_token(base64.b64encode(bytes(raw)).decode(), ANCHOR, CREATED, r) == (
        "failed",
        "the TSA's signature does not verify",
    )
    assert tsa.verify_token("not base64!", ANCHOR, CREATED, r)[0] == "failed"
    later = CREATED + 400 * 24 * 3_600_000
    assert tsa.verify_token(token("rsa.tsr"), ANCHOR, later, r)[1].startswith("genTime ")


def test_der_rules():
    with pytest.raises(tsa.TsaError):
        tsa._read(bytes([0x30, 0x80, 0, 0]))
    with pytest.raises(tsa.TsaError):
        tsa._read(bytes([0x30, 0x81, 0x05, 1, 2, 3, 4, 5]))
    with pytest.raises(tsa.TsaError):
        tsa._whole(bytes([0x05, 0x00, 0x00]))
    assert tsa._asn1_time(tsa.Tlv(0x18, b"20261215211256.5Z", b"")) % 1000 == 500
    assert tsa._time_text(tsa._asn1_time(tsa.Tlv(0x17, b"261215211256Z", b""))) == "2026-12-15T21:12:56.000Z"
    with pytest.raises(ValueError, match="no certificate|neither"):
        tsa.read_certificates(b"{}")


def test_cli_tsa_roots(project, capsys):
    v = json.loads((TSA.parent / "vectors.json").read_text())
    t = next(x for x in v["variants"] if x["name"].startswith("spec 1.4: an RFC 3161 token on the anchor, verified"))
    (project / "pack.json").write_text(json.dumps(t["pack"]))
    (project / "keys.json").write_text(json.dumps(v["keys_document"]))
    (project / "agents.json").write_text(json.dumps(v["agent_keys_document"]))
    from signafaide.cli import main

    args = ["verify", "pack.json", "--keys", "keys.json", "--agent-keys", "agents.json", "--offline"]
    assert main([*args, "--tsa-roots", str(TSA / "root-rsa.pem")]) == 0
    out = capsys.readouterr().out
    assert "RFC3161@" in out and t["expect"]["result_line"] in out
    assert main(args) == 0
    assert "RFC 3161 token of anchor 1 not checked: no TSA trust anchor given (--tsa-roots)" in capsys.readouterr().out
    assert main([*args, "--tsa-roots", "keys.json"]) == 2
