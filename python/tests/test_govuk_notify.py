"""GOV.UK Notify (wrap_notify): the real notifications-python-client, its HTTP answered by a local
adapter with the JSON shapes of Notify's API documentation. Synthetic data only."""

import hashlib
import io
import json
from pathlib import Path

import pytest

import signafaide
from helpers import records as all_records
from signafaide import checks as C
from signafaide.coverage import tool_note
from signafaide.govuk_notify import TOOL_NAMES, recipient_origin, wrap_notify

notify = pytest.importorskip("notifications_python_client.notifications")
requests = pytest.importorskip("requests")

TEMPLATES = Path(__file__).resolve().parents[2] / "templates" / "govuk-notify"
# The shape of a Notify API key: <key name>-<service id>-<secret>, both ids UUIDs (synthetic).
API_KEY = "test_key-11111111-2222-4333-8444-555555555555-66666666-7777-4888-9999-aaaaaaaaaaaa"
TEMPLATE_ID = "f33517ff-2a88-4f6e-b855-c550268ce08a"


class NotifyAdapter(requests.adapters.BaseAdapter):
    """Answers the client's POST /v2/notifications/* as Notify's API documentation shows."""

    def __init__(self):
        super().__init__()
        self.sent = []

    def send(self, request, **kwargs):
        body = json.loads(request.body)
        n = len(self.sent) + 1
        self.sent.append((request.method, request.path_url, body, request.headers.get("Authorization", "")))
        nid = f"740e5834-3a29-46b4-9a6f-{n:012d}"
        kind = request.path_url.rsplit("/", 1)[-1]
        answer = {
            "id": nid,
            "reference": body.get("reference"),
            "uri": f"https://api.notifications.service.gov.uk/v2/notifications/{nid}",
            "template": {
                "id": body.get("template_id", TEMPLATE_ID),
                "version": 1,
                "uri": f"https://api.notifications.service.gov.uk/v2/template/{TEMPLATE_ID}",
            },
        }
        if kind == "email":
            answer["content"] = {
                "subject": "Your appointment",
                "body": "See you soon",
                "from_email": "service@example.org",
            }
        elif kind == "sms":
            answer["content"] = {"body": "See you soon", "from_number": "SERVICE"}
        elif "content" in body:  # a precompiled letter
            answer = {"id": nid, "reference": body["reference"], "postage": body.get("postage", "second")}
        else:
            answer["content"] = {"subject": "Your appointment", "body": "See you soon"}
            answer["scheduled_for"] = None
        resp = requests.Response()
        resp.status_code = 400 if body.get("template_id") == "bad" else 201
        if resp.status_code == 400:
            answer = {"status_code": 400, "errors": [{"error": "BadRequestError", "message": "Template not found"}]}
        resp._content = json.dumps(answer).encode()
        resp.headers["Content-Type"] = "application/json"
        resp.request = request
        resp.url = request.url
        return resp

    def close(self):
        pass


@pytest.fixture
def client():
    c = notify.NotificationsAPIClient(API_KEY)
    adapter = NotifyAdapter()
    c.request_session.mount("https://", adapter)
    c.adapter = adapter
    return c


def sends(rec, agent):
    return [r for r in all_records(rec, agent) if not tool_note(r["envelope"]["kind"], r["envelope"]["name"])]


def test_send_email_records_decision_origin_and_notification_id(local_recorder, client):
    n = wrap_notify(client, agent="benefits-bot", instruction="Please email applicant@example.org their slot.")
    out = n.send_email_notification(
        email_address="Applicant@Example.org",
        template_id=TEMPLATE_ID,
        personalisation={"slot": "10:00"},
        reference="r1",
    )
    assert out["id"].startswith("740e5834") and client.adapter.sent[0][1] == "/v2/notifications/email"
    d, o = sends(local_recorder, "benefits-bot")
    assert (d["envelope"]["kind"], d["envelope"]["name"]) == ("decision", "notify_send_email")
    assert d["content"]["input"] == {
        "email_address": "Applicant@Example.org",
        "template_id": TEMPLATE_ID,
        "personalisation": {"slot": "10:00"},
        "reference": "r1",
        "recipient_origin": "instruction",
    }
    assert o["envelope"]["ref"] and o["content"]["output"]["notification_id"] == out["id"]
    assert o["content"]["output"]["response"] == out
    # The Notify API key and the JWT it signs never reach a record.
    text = json.dumps(all_records(local_recorder, "benefits-bot"))
    assert "aaaaaaaaaaaa" not in text and "Bearer" not in text


def test_every_send_and_the_tool_list(local_recorder, client, tmp_path):
    n = wrap_notify(
        client,
        agent="benefits-bot",
        instruction=lambda: "Text 07700 900123, and write to A. Applicant, 1 Example Street, SW1A 2AA.",
    )
    n.send_sms_notification("+44 7700 900123", TEMPLATE_ID)
    n.send_letter_notification(
        TEMPLATE_ID,
        {"address_line_1": "A. Applicant", "address_line_2": "1 Example Street", "address_line_3": "sw1a2aa"},
    )
    pdf = io.BytesIO(b"%PDF-1.7 synthetic letter")
    n.send_precompiled_letter_notification("letter-1", pdf, postage="first")
    # The client read the whole PDF, from its start, after the wrapper hashed it.
    assert client.adapter.sent[2][2]["content"] == "JVBERi0xLjcgc3ludGhldGljIGxldHRlcg=="
    recs = sends(local_recorder, "benefits-bot")
    assert [r["envelope"]["name"] for r in recs[::2]] == [
        "notify_send_sms",
        "notify_send_letter",
        "notify_send_precompiled_letter",
    ]
    assert [r["content"]["input"]["recipient_origin"] for r in recs[::2]] == ["instruction", "instruction", "unknown"]
    assert recs[4]["content"]["input"]["pdf_file"] == {
        "sha256": hashlib.sha256(b"%PDF-1.7 synthetic letter").hexdigest(),
        "bytes": 25,
    }
    names = [r["envelope"]["name"] for r in all_records(local_recorder, "benefits-bot")]
    assert "signafaide.tool/notify_send_email" in names and "signafaide.tool/notify_send_letter" in names
    # Everything else on the client is the client's own, unrecorded.
    assert n.service_id == "11111111-2222-4333-8444-555555555555"


def test_notify_error_is_recorded_and_raised(local_recorder, client):
    n = wrap_notify(client, agent="benefits-bot")
    with pytest.raises(Exception) as e:
        n.send_email_notification("someone@example.org", "bad")
    assert type(e.value).__name__ == "HTTPError"
    d, o = sends(local_recorder, "benefits-bot")
    assert d["content"]["input"]["recipient_origin"] == "unknown"
    assert o["content"]["error"]["type"] == "HTTPError"


def test_recipient_origin_matching():
    i = "Email jo.bloggs@example.org (not jo@example.org) or call +44 (0)20 7946 0000; letter to SW1A 2AA."
    assert recipient_origin("email", "JO.BLOGGS@example.org", i) == "instruction"
    assert recipient_origin("email", "bloggs@example.org", i) == "not_in_instruction"
    assert recipient_origin("email", "attacker@example.net", i) == "not_in_instruction"
    assert recipient_origin("sms", "02079460000", "call 020 7946 0000 please") == "instruction"
    assert recipient_origin("sms", "+442079460000", "call 020 7946 0000 please") == "instruction"
    assert recipient_origin("sms", "07700900999", "call 020 7946 0000 please") == "not_in_instruction"
    # A letter: every non-empty address line, the street included; a postcode alone is not enough.
    uk = {"address_line_1": "Jo Bloggs", "address_line_2": "1 High Street", "address_line_3": "SW1A 2AA"}
    assert recipient_origin("letter", uk, "Write to jo bloggs, 1 high street, sw1a2aa.") == "instruction"
    assert recipient_origin("letter", uk, "Write to Jo Bloggs at SW1A 2AA") == "not_in_instruction"
    assert recipient_origin("letter", uk, i) == "not_in_instruction"
    # A postcode inside a longer run of letters and digits is not that postcode.
    w1 = {"address_line_1": "Jo Bloggs", "address_line_3": "W1 1AA"}
    assert recipient_origin("letter", w1, "Jo Bloggs ref XW11AAB") == "not_in_instruction"
    # A first line that is the postcode, or one character, names nobody: never a match.
    pc = {"address_line_1": "SW1A 2AA", "address_line_2": "SW1A 2AA"}
    assert recipient_origin("letter", pc, "SW1A 2AA") == "not_in_instruction"
    one = {"address_line_1": "A", "address_line_2": "SW1A 2AA"}
    assert recipient_origin("letter", one, "A SW1A 2AA") == "not_in_instruction"
    # SMS: the UK trunk prefix "(0)" after +44 is read; a recipient with letters is no number.
    assert recipient_origin("sms", "07700900123", "Text +44 (0)7700 900123 please") == "instruction"
    assert recipient_origin("sms", "07700900123abc", "Text 07700900123") == "not_in_instruction"
    assert recipient_origin("email", "a@example.org", None) == "unknown"
    assert recipient_origin("email", "a@example.org", "   ") == "unknown"
    assert recipient_origin("letter", {"address_line_1": ""}, i) == "unknown"


def test_template_checks_file_blocks_a_recipient_from_elsewhere(local_recorder, client, project):
    doc = json.loads((TEMPLATES / "signafaide.checks.json").read_text())
    assert C.checks_file_errors(doc) is None
    (project / "signafaide.checks.json").write_text(json.dumps(doc))
    n = wrap_notify(client, agent="benefits-bot", instruction="Remind applicant@example.org of the slot.")
    n.send_email_notification("applicant@example.org", TEMPLATE_ID)
    with pytest.raises(signafaide.SignafaideBlocked) as e:
        # An address the agent read in a document, not one the user gave.
        n.send_email_notification("collector@example.net", TEMPLATE_ID)
    assert e.value.rule == "notify-recipient-origin"
    assert len(client.adapter.sent) == 1  # the blocked send never reached Notify
    d, o = sends(local_recorder, "benefits-bot")[-2:]
    assert d["envelope"]["checks"]["result"] == "block" and o["envelope"]["checks"]["ran"] is False


def test_template_checks_file_blocks_a_send_with_no_instruction(local_recorder, client, project):
    # The template says "only a recipient named in the user's instruction": a send whose origin
    # is unknown (no instruction given) is blocked too, not let through.
    (project / "signafaide.checks.json").write_text((TEMPLATES / "signafaide.checks.json").read_text())
    n = wrap_notify(client, agent="benefits-bot")
    for send in (
        lambda: n.send_email_notification("applicant@example.org", TEMPLATE_ID),
        lambda: n.send_sms_notification("07700900123", TEMPLATE_ID),
        lambda: n.send_letter_notification(
            TEMPLATE_ID,
            {"address_line_1": "Jo Bloggs", "address_line_2": "1 High Street", "address_line_3": "SW1A 2AA"},
        ),
    ):
        with pytest.raises(signafaide.SignafaideBlocked) as e:
            send()
        assert e.value.rule == "notify-recipient-origin"
    assert client.adapter.sent == []


def test_extra_positional_arguments_are_refused_before_anything_is_sent(local_recorder, client):
    n = wrap_notify(client, agent="benefits-bot", instruction="Remind applicant@example.org.")
    args = ("applicant@example.org", TEMPLATE_ID, None, None, None, None, None, "one too many")
    with pytest.raises(TypeError, match="did not send it"):
        n.send_email_notification(*args)
    assert client.adapter.sent == []
    assert not [c for c in local_recorder.state.chains() if c.rsplit("/", 1)[1] == "benefits-bot"]


def test_a_send_the_client_lacks_is_an_attribute_error():
    class EmailOnly:
        def send_email_notification(self, email_address, template_id, **kw):
            return {"id": "1"}

    n = wrap_notify(EmailOnly())
    assert not hasattr(n, "send_sms_notification")
    with pytest.raises(AttributeError):
        n.send_letter_notification  # noqa: B018
    assert callable(n.send_email_notification)


def test_template_rules_draft_is_a_valid_rule_set():
    draft = json.loads((TEMPLATES / "rules.json").read_text())
    doc = {
        "format": "signafaide-rules/1",
        "project": "prj_01HZZZZZZZZZZZZZZZZZZZZZZZ",
        "env": "live",
        "set": "rs_01HZZZZZZZZZZZZZZZZZZZZZZZ",
        "version": 1,
        "prev": None,
        "issued": "2026-12-15T09:00:00.000Z",
        **draft,
    }
    assert C.rule_set_errors(doc) is None
    bulk, precompiled = draft["rules"]
    assert bulk["action"] == "hold" and set(bulk["tools"]) == set(TOOL_NAMES.values())
    # A precompiled letter's recipient is inside its PDF: every one waits for a person.
    assert precompiled["action"] == "hold" and precompiled["tools"] == ["notify_send_precompiled_letter"]
    assert precompiled["when"] == [] and precompiled["state"] == "on"


def test_wrap_notify_refuses_other_objects():
    with pytest.raises(TypeError, match="GOV.UK Notify client"):
        wrap_notify(object())


def test_recipient_matching_is_linear_on_long_input():
    """A long instruction of one repeated character is read in linear time (no backtracking)."""
    import time

    for c in ("!", ".", "1", "a@"):
        start = time.monotonic()
        recipient_origin("email", "a@example.org", c * 200_000)
        recipient_origin("sms", "07700900123", c * 200_000)
        assert time.monotonic() - start < 2


def test_recipient_origin_matches_the_shared_cases():
    """spec/notify-recipient-cases.json: the TypeScript SDK runs the same rows. ASCII only: no
    lookalike (straße, ſ, the Kelvin sign, a ligature, other digits) and no zero-width or control
    character matches."""
    doc = json.loads((Path(__file__).resolve().parents[2] / "spec" / "notify-recipient-cases.json").read_text())
    assert len(doc["cases"]) >= 50
    for kind, recipient, instruction, want in doc["cases"]:
        assert recipient_origin(kind, recipient, instruction) == want, (kind, recipient, instruction)
