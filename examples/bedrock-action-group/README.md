# Amazon Bedrock Agents action group

The Lambda function of a Bedrock Agents action group with one function, `refund_order`, protected by signafAIde. The `@action_group` decorator records each call the agent makes through the action group; the rule in `signafaide.checks.json` blocks a refund above 500 before the handler runs.

```sh
uv sync
uv run python smoke.py   # no account, no key, no AWS, nothing sent
```

`smoke.py` runs in test mode (`SIGNAFAIDE_TEST=1`) with the input event the Bedrock Agents user guide gives for an action group defined with function details. It prints:

```text
ok   refund_order A-1001 80.00
     ran: refunded 80.00 on order A-1001
ok   refund_order A-1002 900.00
     FAILURE: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## How it is wired

- `@action_group(agent="refunds-action-group")` on `lambda_handler`: each event is a `decision` (the tool name is the event's `function`, the input its `parameters` read by type) and the handler's response is the `outcome`.
- A call that does not run (blocked, or protected with no ruling) never reaches the handler: the agent gets `responseState: FAILURE` with the reason, never a Lambda error that would end its turn.
- The records are sent before the handler returns, since Lambda can freeze the environment right after.

## In AWS

Package `handler.py` with `signafaide` (no other dependency), and set on the function: `SIGNAFAIDE_HOME=/tmp/signafaide`, `SIGNAFAIDE_API_KEY` and `SIGNAFAIDE_AGENT_KEY_LIVE_REFUNDS_ACTION_GROUP` from AWS Secrets Manager (`signafaide keys create --agent refunds-action-group --print` makes the key), and outbound HTTPS to `api.signafaide.co.uk` and `signafaide.co.uk`. One agent name is one chain with one writer: give the function a reserved concurrency of 1, or give each execution environment its own agent name (see the production guide on replicas). Details: [Amazon Bedrock Agents](../../docs/frameworks/bedrock-agents.md).

Tested with Python 3.10 and 3.12: `smoke.py` passes. Not deployed to AWS.
