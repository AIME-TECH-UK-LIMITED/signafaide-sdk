---
title: Audit trail for Strands Agents
description: Record and protect every tool call of a Strands Agents agent with one hook provider: decorated tools, class-based tools and MCP tools. Local until you opt in.
---
# Audit trail for Strands Agents

Add one hook provider and each tool call the agent makes is written as a signed, chained record: a `decision` before the tool runs and an `outcome` after it. Python.

Runnable example: [`examples/strands-agents`](https://github.com/AIME-TECH-UK-LIMITED/signafaide-sdk/tree/main/examples/strands-agents). What recording covers and where it stops: [Tool coverage](/docs/coverage).

## The change

```python
from strands import Agent
from signafaide.strands import SignafaideHooks

agent = Agent(
    tools=[lookup_case, close_case],
    hooks=[SignafaideHooks(agent="casework-bot", protect=["close_case"])],
)
```

Before each tool call Strands lets a hook replace the tool it is about to run. The hooks put a recording copy of that tool in its place: `@tool` functions, class-based tools and the tools of MCP servers (`MCPClient`, including Amazon Bedrock AgentCore Gateway) alike. Each is recorded under its Strands name. `protect` names the tools that run only once signafAIde allows them; `strict=True` protects every tool; `"protect": true` in `signafaide.checks.json` does the same without a code change.

A blocked call raises `SignafaideBlocked`; Strands turns it into the tool's error result, so the model reads why:

```text
Error: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

A tool that streams (an async generator) hands on its events once it has finished, since its outcome is written from its final result first.

## Find the tools

`uv run signafaide protect` finds `@tool` functions imported from `strands`, shows the diff, asks before it writes, and puts `@signafaide.protect` under `@tool`, so Strands still reads the signature and docstring.

## What is recorded and what is not

- **Recorded.** Every tool call the agent's tool executor makes: the tool's input, then its result (`status` and `content`).
- **Not recorded.** A tool function your code calls itself, outside the agent, leaves no record.
- **Evidence, not certification.** The records support evidence for what the agent called and when; they do not show that a call was right.

Next: running the agent on AWS. [Amazon Bedrock AgentCore](/docs/frameworks/bedrock-agentcore)
