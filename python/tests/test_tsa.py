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


def _time(tag, body):
    return tsa._asn1_time(tsa.Tlv(tag, body, b""))


def test_a_time_is_ascii_digits_and_year_0_is_a_year():
    # calendar.timegm refused year 0 with a ValueError that escaped verify_token; the Rust core
    # and the TypeScript verifier read it as year 0 (proleptic Gregorian), and so does this.
    assert _time(0x18, b"00000101000000Z") == -62_167_219_200_000
    assert _time(0x18, b"00991231235959.9Z") == -59_011_459_200_100
    assert tsa._time_text(-62_167_219_200_000) == "0000-01-01T00:00:00.000Z"
    assert tsa._time_text(1_794_567_600_000) == "2026-11-13T11:00:00.000Z"
    for tag, body in [
        (0x18, b"12\xe2\x82\xac0101000000Z"),
        (0x18, b"+2020101000000Z"),
        (0x17, b"+61213000000Z"),
        (0x17, b" 61213000000Z"),
    ]:
        with pytest.raises(tsa.TsaError):
            _time(tag, body)
    # A token whose genTime is in year 0 fails (its message digest no longer matches), never raises.
    der = bytearray((TSA / "rsa.tsr").read_bytes())
    i = der.index(b"\x18\x0f") + 2
    der[i : i + 4] = b"0000"
    got = tsa.verify_token(base64.b64encode(bytes(der)).decode(), ANCHOR, CREATED, roots("root-rsa.pem"))
    assert got[0] == "failed", got


def test_rsa_key_limits():
    assert [tsa._rsa_bits(n) for n in (b"", b"\x00", b"\x00\x00", b"\x01\x00")] == [0, 0, 0, 9]
    cases = {
        b"": False,
        b"\x00": False,
        b"\x01": False,
        b"\x02": False,
        b"\x03": True,
        b"\x04": False,
        b"\x01\x00\x01": True,
        b"\x00\x01\x00\x01": True,
        b"\x01\xff\xff\xff\xff": True,  # 2^33 - 1
        b"\x02\x00\x00\x00\x01": False,  # 2^33 + 1
        b"\x01" + b"\x00" * 7 + b"\x01": False,
    }
    for e, ok in cases.items():
        assert tsa._rsa_exponent_ok(e) is ok, e
    for n in (b"", b"\x00"):
        with pytest.raises(tsa.Unsupported, match="an RSA key of 0 bits"):
            tsa._verify_sig(("rsa", n, b"\x01\x00\x01"), "rsa", "sha256", b"\x00" * 32, b"\x00" * 256)
    # A key with public exponent 2^33 + 1: its signature does not verify, as in the Rust core.
    got = tsa.verify_token(token("edge-bigexp.tsr"), ANCHOR, CREATED, roots("edge-root.pem"))
    assert got == ("failed", "the TSA's signature does not verify")


def test_base64_with_bits_past_its_end_is_not_a_token():
    good = token("ec.tsr")
    assert good.endswith("==")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    i = len(good.rstrip("=")) - 1
    bad = good[:i] + alphabet[alphabet.index(good[i]) | 1] + good[i + 1 :]
    assert base64.b64decode(bad) == base64.b64decode(good)  # the same bytes to a lenient decoder
    assert tsa.verify_token(bad, ANCHOR, CREATED, roots("root-ec.pem")) == ("failed", "tsa is not standard base64")
    assert tsa.verify_token(good, ANCHOR, CREATED, roots("root-ec.pem"))[0] == "verified"


def test_issuers_need_key_cert_sign_and_no_unknown_critical_extension():
    edge = roots("edge-root.pem")
    assert tsa.verify_token(token("edge-ok.tsr"), ANCHOR, CREATED, edge)[0] == "verified"
    got = tsa.verify_token(token("edge-critical.tsr"), ANCHOR, CREATED, edge)
    assert got[0] == "not_checked" and "1.3.6.1.4.1.99999.2" in got[1], got
    got = tsa.verify_token(token("edge-nokcs.tsr"), ANCHOR, CREATED, roots("edge-nokcs-root.pem"))
    assert got == ("not_checked", "the TSA's certificate does not chain to a TSA trust anchor given")
    assert tsa.verify_token(token("edge-p521.tsr"), ANCHOR, CREATED, edge)[0] == "not_checked"


def test_dates_past_the_end_of_their_month_and_a_base64_too_long():
    for body, ok in [
        (b"20260231000000Z", False),
        (b"20250229000000Z", False),
        (b"21000229000000Z", False),
        (b"20000229000000Z", True),
    ]:
        if ok:
            _time(0x18, body)
        else:
            with pytest.raises(tsa.TsaError):
                _time(0x18, body)
    assert tsa.MAX_TOKEN_BASE64 == 87_384
    long = "A" * (tsa.MAX_TOKEN_BASE64 + 4)
    assert tsa.verify_token(long, ANCHOR, CREATED, None) == ("failed", "the token is longer than 65536 bytes")
