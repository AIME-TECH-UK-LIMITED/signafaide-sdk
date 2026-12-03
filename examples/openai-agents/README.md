# OpenAI Agents SDK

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

- `@function_tool` above `@signafaide.protect(agent="support-agent")`: the Agents SDK reads the name, docstring and signature through the wrapper.
- `failure_error_function=say_why` hands the model the reason of a blocked call, in signafAIde's words, so the agent can tell the person. Without it the Agents SDK says only that an error occurred.
- `scripted_model.py` stands in for a model: it calls `refund_order` with the order and amount in the prompt, then repeats the tool's answer.

## A real model

Set `OPENAI_API_KEY` and `AGENT_MODEL` (a model name), run `uv run signafaide init` once (a free sandbox: no account, email or card), then `uv run python agent.py "Refund order A-1001, 80.00"`.

Tested with openai-agents 0.26.2 and Python 3.12: `smoke.py` passes, and `agent.py` with no key stops the call with `no_key`. Not tested with a real model.
