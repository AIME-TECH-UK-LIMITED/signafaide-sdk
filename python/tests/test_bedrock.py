"""Amazon Bedrock Agents action groups (signafaide.bedrock.action_group): the Lambda event and
response shapes of the Bedrock Agents developer guide ("Configure Lambda functions to send
information that an Amazon Bedrock agent elicits from the user"), with synthetic values."""

import json

from helpers import records as all_records
from signafaide.bedrock import action_group, tool_input, tool_name
from signafaide.coverage import tool_note


def function_event(function="approve_claim", parameters=None):
    return {
        "messageVersion": "1.0",
        "agent": {"name": "claims-agent", "id": "AGENT01234", "alias": "TSTALIASID", "version": "DRAFT"},
        "inputText": "Approve claim CL-7 for 120 pounds",
        "sessionId": "111122223333",
        "actionGroup": "claims",
        "function": function,
        "parameters": parameters
        if parameters is not None
        else [
            {"name": "claim_id", "type": "string", "value": "CL-7"},
            {"name": "amount", "type": "number", "value": "120"},
            {"name": "urgent", "type": "boolean", "value": "false"},
        ],
        "sessionAttributes": {"team": "north"},
        "promptSessionAttributes": {},
    }


def api_event():
    return {
        "messageVersion": "1.0",
        "agent": {"name": "claims-agent", "id": "AGENT01234", "alias": "TSTALIASID", "version": "DRAFT"},
        "inputText": "Pay claim CL-7",
        "sessionId": "111122223333",
        "actionGroup": "payments",
        "apiPath": "/claims/{claimId}/pay",
        "httpMethod": "POST",
        "parameters": [{"name": "claimId", "type": "string", "value": "CL-7"}],
        "requestBody": {
            "content": {
                "application/json": {
                    "properties": [
                        {"name": "amount", "type": "number", "value": "120.5"},
                        {"name": "payees", "type": "array", "value": '["a", "b"]'},
                        {"name": "count", "type": "integer", "value": "2"},
                    ]
                }
            }
        },
        "sessionAttributes": {},
        "promptSessionAttributes": {},
    }


handled = []


def handler(event, context):
    handled.append(event.get("function") or event.get("apiPath"))
    if event.get("function"):
        return {
            "messageVersion": "1.0",
            "response": {
                "actionGroup": event["actionGroup"],
                "function": event["function"],
                "functionResponse": {"responseBody": {"TEXT": {"body": "approved"}}},
            },
        }
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event["actionGroup"],
            "apiPath": event["apiPath"],
            "httpMethod": event["httpMethod"],
            "httpStatusCode": 200,
            "responseBody": {"application/json": {"body": json.dumps({"paid": True})}},
        },
    }


def sends(rec, agent):
    return [r for r in all_records(rec, agent) if not tool_note(r["envelope"]["kind"], r["envelope"]["name"])]


def test_names_and_inputs():
    assert tool_name(function_event()) == "approve_claim"
    assert tool_name(api_event()) == "POST /claims/{claimId}/pay"
    assert tool_input(function_event()) == {"claim_id": "CL-7", "amount": 120, "urgent": False}
    assert tool_input(api_event()) == {"claimId": "CL-7", "body": {"amount": 120.5, "payees": ["a", "b"], "count": 2}}
    # A value that does not read as its type stays text.
    bad = function_event(parameters=[{"name": "amount", "type": "number", "value": "a lot"}])
    assert tool_input(bad) == {"amount": "a lot"}


def test_records_function_and_openapi_calls(local_recorder):
    handled.clear()
    h = action_group(handler, agent="claims-agent")
    out = h(function_event(), None)
    assert out["response"]["functionResponse"]["responseBody"]["TEXT"]["body"] == "approved"
    out = h(api_event(), None)
    assert out["response"]["httpStatusCode"] == 200
    recs = sends(local_recorder, "claims-agent")
    assert [(r["envelope"]["kind"], r["envelope"]["name"]) for r in recs] == [
        ("decision", "approve_claim"),
        ("outcome", "approve_claim"),
        ("decision", "POST /claims/{claimId}/pay"),
        ("outcome", "POST /claims/{claimId}/pay"),
    ]
    assert recs[0]["content"]["input"] == {"claim_id": "CL-7", "amount": 120, "urgent": False}
    assert recs[1]["content"]["output"]["response"]["function"] == "approve_claim"


def test_other_events_pass_through(local_recorder):
    h = action_group(agent="claims-agent")(lambda e, c: {"ok": e})
    assert h({"Records": []}, None) == {"ok": {"Records": []}}
    assert not [c for c in local_recorder.state.chains() if c.endswith("/claims-agent")]


def test_handler_error_is_recorded_and_raised(local_recorder):
    def broken(event, context):
        raise RuntimeError("claims system down")

    h = action_group(broken, agent="claims-agent")
    try:
        h(function_event(), None)
    except RuntimeError as e:
        assert "down" in str(e)
    else:
        raise AssertionError("the handler's error must reach Lambda")
    d, o = sends(local_recorder, "claims-agent")
    assert o["content"]["error"] == {"type": "RuntimeError", "message": "claims system down"}


def write_rule(project, tool):
    (project / "signafaide.checks.json").write_text(
        json.dumps(
            {
                "format": "signafaide-checks/2",
                "checks": {
                    "secret": True,
                    "address": True,
                    "changed_tool": True,
                    "fingerprint": True,
                    "hidden_instruction": True,
                },
                "tools": {tool: {"protect": False, "mode": "enforce"}},
                "addresses": {"hosts": [], "cidrs": [], "resolve": False},
                "rules": {
                    "default": "allow",
                    "rules": [
                        {
                            "id": "claim-limit",
                            "about": "Claims over 100 need a person.",
                            "action": "block",
                            "tools": [tool],
                            "agents": None,
                            "when": [{"field": "/amount", "op": "gt", "value": 100}],
                        }
                    ],
                },
            }
        )
    )


def test_blocked_call_is_a_failed_response_not_a_lambda_error(local_recorder, project):
    handled.clear()
    write_rule(project, "approve_claim")
    out = action_group(handler, agent="claims-agent")(function_event(), None)
    assert handled == []
    fr = out["response"]["functionResponse"]
    assert fr["responseState"] == "FAILURE" and "did not run" in fr["responseBody"]["TEXT"]["body"]
    assert out["response"]["function"] == "approve_claim" and out["sessionAttributes"] == {"team": "north"}
    d, o = sends(local_recorder, "claims-agent")
    assert d["envelope"]["checks"]["result"] == "block" and o["envelope"]["checks"]["ran"] is False


def test_blocked_openapi_call_is_http_403(local_recorder, project):
    handled.clear()
    write_rule(project, "POST /claims/{claimId}/pay")
    (project / "signafaide.checks.json").write_text(
        (project / "signafaide.checks.json").read_text().replace('"/amount"', '"/body/amount"')
    )
    out = action_group(handler, agent="claims-agent")(api_event(), None)
    assert handled == [] and out["response"]["httpStatusCode"] == 403
    assert "did not run" in json.loads(out["response"]["responseBody"]["application/json"]["body"])["error"]


def test_protected_call_without_a_ruling_does_not_run(recorder, dead_url):
    handled.clear()
    recorder._api_key = "sfa_test_" + "x" * 32
    recorder._url = dead_url
    out = action_group(handler, agent="claims-agent", protect=["approve_claim"], flush_timeout=0.1)(
        function_event(), None
    )
    assert handled == [] and out["response"]["functionResponse"]["responseState"] == "FAILURE"


def test_records_are_sent_before_the_handler_returns(recorder, service):
    action_group(handler, agent="claims-agent")(function_event(), None)
    chain = next(c for c in recorder.state.chains() if c.endswith("/claims-agent"))
    assert recorder.state.outbox_size(chain) == 0
