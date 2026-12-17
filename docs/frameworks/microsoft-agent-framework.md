---
title: Audit trail for Microsoft Agent Framework
description: Record and protect every function call of a Microsoft Agent Framework agent in Python with one function middleware, MCP tools included. Local until you opt in.
---
# Audit trail for Microsoft Agent Framework

Add one function middleware and each function call the agent makes is written as a signed, chained record: a `decision` before the function runs and an `outcome` after it. Python, for Agent Framework 1.0 and later (Python 3.11 and later, as Agent Framework). The successor to Semantic Kernel and AutoGen; there is no .NET SDK of signafAIde.

Runnable example: [`examples/microsoft-agent-framework`](https://github.com/AIME-TECH-UK-LIMITED/signafaide-sdk/tree/main/examples/microsoft-agent-framework). What recording covers and where it stops: [Tool coverage](/docs/coverage).

## The change

```python
from agent_framework import Agent
from signafaide.agent_framework import SignafaideMiddleware

agent = Agent(
    client=client,
    tools=[lookup_case, issue_payment],
    middleware=[SignafaideMiddleware(agent="casework-bot", protect=["issue_payment"])],
)
```

Agent Framework runs every function the model calls through its function middleware: `@tool` functions, plain functions given as tools, and the tools of MCP servers (`MCPStdioTool`, `MCPStreamableHTTPTool`) alike. Each is recorded under its Agent Framework name. `protect` names the tools that run only once signafAIde allows them; `strict=True` protects every tool; `"protect": true` in `signafaide.checks.json` does the same without a code change. Put it after any middleware that repairs arguments, so it records the call that runs.

## A blocked call

A blocked call raises `SignafaideBlocked` in the middleware, and the function does not run. Agent Framework hands the model a tool error; with `include_detailed_errors=True` in the chat client's `function_invocation_configuration` the model reads why:

```text
Error: Function failed. Exception: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## Find the tools

`uv run signafaide protect` finds `@tool` functions imported from `agent_framework`, shows the diff, asks before it writes, and puts `@signafaide.protect` under `@tool`, so Agent Framework still reads the signature and docstring.

## Its own traces

Agent Framework opens an `execute_tool` span (OpenTelemetry GenAI) before each function runs. With its instrumentation on and the span processor added ([OpenTelemetry](/docs/frameworks/opentelemetry)), the processor alone records each call, its decision written before the function runs. With the middleware too, each call is recorded once. Only the middleware can protect a tool.

## What is recorded and what is not

- **Recorded.** Every function call that goes through the function-calling loop: its arguments, then its result or error.
- **Not recorded.** Tools that run at the model provider (hosted code interpreter, web search) never reach the middleware, and a function your code calls directly, outside the agent, is not recorded.
- **Evidence, not certification.** The records support evidence for what the agent called and when; they do not show that a call was right.

Next: Azure-hosted agents. [Azure AI Foundry and Azure OpenAI](/docs/frameworks/azure-ai-foundry)
