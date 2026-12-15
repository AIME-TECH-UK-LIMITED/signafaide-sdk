"""The test, with no account, no key and no AWS: the event a Bedrock agent sends for a refund of
80.00 runs, and 900.00 is answered with a failed response before refund_order runs. Exit 1 when
either is not so.

Test mode (SIGNAFAIDE_TEST=1, set before the handler is imported): records go to a temporary folder
and nothing is sent, so the protected function runs without a ruling, and the rule here still
blocks. Never set it with a live key."""

import os
import sys

os.environ.setdefault("SIGNAFAIDE_TEST", "1")

from handler import lambda_handler


def event(order_id: str, amount: str) -> dict:
    """The input event of an action group defined with function details (Bedrock Agents user guide)."""
    return {
        "messageVersion": "1.0",
        "agent": {"name": "refunds-agent", "id": "AGENT01234", "alias": "TSTALIASID", "version": "DRAFT"},
        "inputText": f"Refund order {order_id}, {amount}",
        "sessionId": "111122223333",
        "actionGroup": "refunds",
        "function": "refund_order",
        "parameters": [
            {"name": "order_id", "type": "string", "value": order_id},
            {"name": "amount", "type": "number", "value": amount},
        ],
        "sessionAttributes": {},
        "promptSessionAttributes": {},
    }


failed = 0
for (order, amount), state, want in [
    (("A-1001", "80.00"), None, "refunded 80.00 on order A-1001"),
    (("A-1002", "900.00"), "FAILURE", 'refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500")'),
]:
    out = lambda_handler(event(order, amount), None)["response"]["functionResponse"]
    text = out["responseBody"]["TEXT"]["body"]
    ok = want in text and out.get("responseState") == state
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} refund_order {order} {amount}\n     {out.get('responseState', 'ran')}: {text}")
sys.exit(1 if failed else 0)
