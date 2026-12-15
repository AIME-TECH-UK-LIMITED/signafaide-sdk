---
title: Audit trail for Amazon Bedrock Agents action groups
description: Record and protect the calls an Amazon Bedrock Agents action group Lambda handles, with one decorator. A refused call answers the agent.
---
# Audit trail for Amazon Bedrock Agents action groups

A Bedrock agent calls an action group by invoking its Lambda function. Decorate the handler and each call is written as a signed, chained record: a `decision` before the handler runs and an `outcome` with its response. Python; nothing of the AWS SDK is needed.

Runnable example: [`examples/bedrock-action-group`](https://github.com/AIME-TECH-UK-LIMITED/signafaide-sdk/tree/main/examples/bedrock-action-group).

## The change

```python
from signafaide.bedrock import action_group

@action_group(agent="claims-action-group", protect=["approve_claim"])
def lambda_handler(event, context):
    ...  # your handler, unchanged
```

- **Tool name:** the event's `function` (an action group defined with function details), or `<httpMethod> <apiPath>` (one defined with an OpenAPI schema), for example `POST /claims/{claimId}/approve`.
- **Input:** each parameter by its name, read by its `type` (`number`, `integer`, `boolean`, `array`; anything else stays text), so a rule reads `/amount` as a number. An OpenAPI request body's properties are under `body` (`/body/amount`).
- **Outcome:** the handler's response, or its error (raised on to Lambda as before).

## A blocked call

A call that does not run (blocked by a rule or a check, or a protected call with no ruling) never reaches the handler. The agent gets a failed action group response that says why, `responseState: FAILURE` (or HTTP 403 for an OpenAPI action), never a Lambda error, which would end the agent's whole turn:

```text
refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## In Lambda

- The records are sent before the handler returns (`flush`, at most 5 seconds by default), since Lambda can freeze the environment right after.
- `SIGNAFAIDE_HOME=/tmp/signafaide`; the API key and the agent key (`SIGNAFAIDE_AGENT_KEY_LIVE_<NAME>`, from `signafaide keys create --print`) from AWS Secrets Manager.
- One agent name is one chain with one writer: a reserved concurrency of 1 for the function, or an agent name (and key) per execution environment.
- Outbound HTTPS to `api.signafaide.co.uk` and `signafaide.co.uk` (a function in a VPC needs a NAT gateway or a proxy for it).

## What is recorded and what is not

- **Recorded.** Every action group call that reaches the decorated handler.
- **Not recorded.** Return of control to the application (`RETURN_CONTROL`) skips the Lambda function: record those calls where your application runs them. Knowledge base lookups and code interpretation by the agent itself never reach a handler.
- **Evidence, not certification.** The records support evidence for what the agent asked the action group to do and when; they do not show that a call was right.

Next: agents built with Strands. [Strands Agents](/docs/frameworks/strands-agents)
