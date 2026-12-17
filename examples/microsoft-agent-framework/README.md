# Microsoft Agent Framework

A support agent with one tool, `refund_order`, protected by signafAIde. One function middleware, `SignafaideMiddleware`, records every function call the agent makes; the rule in `signafaide.checks.json` blocks a refund above 500 before the function runs.

```sh
uv sync
uv run python smoke.py                               # no account, no key, nothing sent
uv run python agent.py "Refund order A-1001, 80.00"  # scripted chat client; stops with no_key until you run signafaide init
```

`smoke.py` runs in test mode (`SIGNAFAIDE_TEST=1`): records go to a temporary folder, nothing is sent, and the protected tool runs without a ruling while the rule on this machine still blocks. It prints:

```text
ok   Refund order A-1001, 80.00
     refunded 80.00 on order A-1001
ok   Refund order A-1002, 900.00
     Error: Function failed. Exception: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## How it is wired

- `middleware=[SignafaideMiddleware(agent="support-agent")]` on the `Agent`: Agent Framework runs every function call through it, `@tool` functions and MCP tools alike. `refund_order` is protected by the checks file (`"protect": true`); `SignafaideMiddleware(protect=["refund_order"])` protects it in code instead.
- `include_detailed_errors=True` in the chat client's function invocation configuration hands the model the reason of a blocked call; without it Agent Framework tells the model only that the function failed.
- `ScriptedChatClient` stands in for a model: it calls `refund_order` with the order and amount in the prompt, then repeats the function's answer. The run goes through Agent Framework's own function-calling loop.

## A real model

Put your chat client in `client()` (for example `FoundryChatClient` from `agent-framework-foundry`, or `OpenAIChatClient` from `agent-framework-openai`), run `uv run signafaide init` once (a free sandbox: no account, email or card), then `uv run python agent.py "Refund order A-1001, 80.00"`.

Tested with agent-framework-core 1.27.0 and Python 3.12: `smoke.py` passes. Not tested with a real model.
