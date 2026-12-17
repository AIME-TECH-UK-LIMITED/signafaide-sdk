# Strands Agents

A support agent with one tool, `refund_order`, protected by signafAIde. One hook provider, `SignafaideHooks`, records every tool call the agent makes; the rule in `signafaide.checks.json` blocks a refund above 500 before the tool runs.

```sh
uv sync
uv run python smoke.py                               # no account, no key, nothing sent
uv run python agent.py "Refund order A-1001, 80.00"  # scripted model; stops with no_key until you run signafaide init
```

`smoke.py` runs in test mode (`SIGNAFAIDE_TEST=1`): records go to a temporary folder, nothing is sent, and the protected tool runs without a ruling while the rule on this machine still blocks. It prints (Strands also logs the blocked call's exception on stderr):

```text
ok   Refund order A-1001, 80.00
     refunded 80.00 on order A-1001
ok   Refund order A-1002, 900.00
     Error: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## How it is wired

- `hooks=[SignafaideHooks(agent="support-agent")]` on the `Agent`: before each tool call, the hooks swap in a recording copy of the tool Strands is about to run, `@tool` functions, class-based tools and MCP tools alike. `refund_order` is protected by the checks file (`"protect": true`); `SignafaideHooks(protect=["refund_order"])` protects it in code instead.
- A blocked call raises `SignafaideBlocked`; Strands turns it into the tool's error result, so the model reads why.
- `ScriptedModel` stands in for a model: it calls `refund_order` with the order and amount in the prompt, then repeats the tool's answer. The run goes through Strands' own event loop and tool executor.

## A real model

Set `AGENT_MODEL` (an Amazon Bedrock model id) with AWS credentials, run `uv run signafaide init` once (a free sandbox: no account, email or card), then `uv run python agent.py "Refund order A-1001, 80.00"`. To run the agent on Amazon Bedrock AgentCore Runtime, see [Amazon Bedrock AgentCore](../../docs/frameworks/bedrock-agentcore.md).

Tested with strands-agents 1.69.0 and Python 3.12: `smoke.py` passes. Not tested with a real model.
