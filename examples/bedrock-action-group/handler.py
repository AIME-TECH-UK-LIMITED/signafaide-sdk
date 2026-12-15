"""The Lambda function of an Amazon Bedrock Agents action group (function details) with one
function, refund_order. refund_order moves money, so it is protected ("protect": true in
signafaide.checks.json): every call the agent makes runs the checks, the rule kept there blocks a
refund above 500, and a call the rule lets through runs only when signafAIde allows it. A call that
does not run answers the agent with a failed action group response saying why.

In Lambda, set SIGNAFAIDE_HOME=/tmp/signafaide, SIGNAFAIDE_API_KEY from your secret store and the
agent key as SIGNAFAIDE_AGENT_KEY_LIVE_REFUNDS_ACTION_GROUP (signafaide keys create --print)."""

from signafaide.bedrock import action_group


def refund_order(order_id: str, amount: float) -> str:
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


@action_group(agent="refunds-action-group")
def lambda_handler(event, context):
    params = {p["name"]: p["value"] for p in event.get("parameters", [])}
    if event["function"] == "refund_order":
        body = refund_order(params["order_id"], float(params["amount"]))
    else:
        body = f"unknown function {event['function']}"
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event["actionGroup"],
            "function": event["function"],
            "functionResponse": {"responseBody": {"TEXT": {"body": body}}},
        },
        "sessionAttributes": event.get("sessionAttributes", {}),
        "promptSessionAttributes": event.get("promptSessionAttributes", {}),
    }
