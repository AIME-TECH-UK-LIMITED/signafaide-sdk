# Google ADK

A support agent with one tool, `refund_order`, protected by signafAIde. The rule in `signafaide.checks.json` blocks a refund above 500 before the tool runs; every call is signed and recorded.

```sh
uv sync
uv run python smoke.py                               # no account, no key, nothing sent
uv run python agent.py "Refund order A-1001, 80.00"  # scripted model; stops with no_key until you run signafaide init
```

`smoke.py` runs in test mode (`SIGNAFAIDE_TEST=1`): records go to a temporary folder, nothing is sent, and the protected tool runs without a ruling while the rule on this machine still blocks. It prints:

```text
ok   Refund order A-1001, 80.00
     refunded 80.00 on order A-1001
ok   Refund order A-1002, 900.00
     refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## How it is wired

- `@signafaide.protect(agent="support-agent")` on the function, and the function in `Agent(tools=[...])`: ADK reads the name, docstring and signature through the wrapper.
- `on_tool_error_callback=say_why` hands the model the reason of a blocked call as the tool's result, so the agent can tell the person.
- `ScriptedModel` (a `BaseLlm`) stands in for a model: it calls `refund_order` with the order and amount in the prompt, then repeats the tool's answer. The run goes through ADK's own `InMemoryRunner`.

## A real model

Set `AGENT_MODEL` (a Gemini model name) and `GOOGLE_API_KEY`, run `uv run signafaide init` once (a free sandbox: no account, email or card), then `uv run python agent.py "Refund order A-1001, 80.00"`.

Tested with google-adk 2.15.1 and Python 3.12: `smoke.py` passes. Not tested with a real model.
