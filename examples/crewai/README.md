# CrewAI

A support crew with one tool, `refund_order`, protected by signafAIde. The rule in `signafaide.checks.json` blocks a refund above 500 before the tool runs; every call is signed and recorded.

```sh
uv sync
uv run python smoke.py                               # no account, no key, nothing sent
uv run python agent.py "Refund order A-1001, 80.00"  # scripted model; stops with no_key until you run signafaide init
```

`smoke.py` runs in test mode (`SIGNAFAIDE_TEST=1`): records go to a temporary folder, nothing is sent, and the protected tool runs without a ruling while the rule on this machine still blocks. It also turns off CrewAI's own usage telemetry. It prints:

```text
ok   Refund order A-1001, 80.00
     refunded 80.00 on order A-1001
ok   Refund order A-1002, 900.00
     I encountered an error while trying to use the tool. This was the error: refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500"); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json..
```

## How it is wired

- `@tool("refund_order")` above `@signafaide.protect(agent="support-agent")`: CrewAI reads the docstring and signature through the wrapper.
- CrewAI hands a tool's error to the model as the tool's observation, so the agent sees why the call was blocked; nothing else is needed.
- `ScriptedLLM` (a CrewAI `BaseLLM`) stands in for a model: it answers in CrewAI's Thought / Action / Final Answer format, calls `refund_order` with the order and amount in the request, then repeats the tool's answer. The run goes through `Crew.kickoff`.

## A real model

Set `AGENT_MODEL` (a CrewAI model name) and that provider's key, run `uv run signafaide init` once (a free sandbox: no account, email or card), then `uv run python agent.py "Refund order A-1001, 80.00"`.

Tested with crewai 1.15.48 and Python 3.12: `smoke.py` passes, and `agent.py` with no key stops the call with `no_key`. Not tested with a real model.
