"""A support agent built with Strands Agents. refund_order moves money, so it is protected
("protect": true in signafaide.checks.json): every call runs the checks on this machine, the rule
kept there blocks a refund above 500, and a call the rule lets through runs only when signafAIde
allows it. One hook provider records every tool call in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

With AGENT_MODEL set (an Amazon Bedrock model id, with AWS credentials), a real model decides;
without it a scripted model does, so this runs with no account."""

import json
import os
import re
import sys

import signafaide
from signafaide.strands import SignafaideHooks
from strands import Agent, tool
from strands.models.model import Model

AGENT = "support-agent"


@tool
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


class ScriptedModel(Model):
    """A stand-in for a model, so the agent runs with no account and no key: it calls refund_order
    with the order id and amount in the prompt, then repeats what the tool answered."""

    def update_config(self, **model_config):
        pass

    def get_config(self):
        return {}

    async def structured_output(self, output_model, prompt, system_prompt=None, **kwargs):
        """The scripted answer as `output_model`: each text field holds the conversation's last
        text, each number the last amount in it, each flag False (Agent.structured_output)."""
        words = " ".join(str(b.get("text", "")) for m in prompt for b in m.get("content", []))
        amount = re.findall(r"\d+(?:\.\d+)?", words)
        values = {}
        for name, field in output_model.model_fields.items():
            kind = field.annotation
            if kind in (int, float):
                values[name] = kind(float(amount[-1])) if amount else kind(0)
            elif kind is bool:
                values[name] = False
            else:
                values[name] = words.strip()
        yield {"output": output_model.model_validate(values)}

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        yield {"messageStart": {"role": "assistant"}}
        results = [b["toolResult"] for b in messages[-1]["content"] if "toolResult" in b]
        if results:
            text = " ".join(c.get("text", "") for c in results[0]["content"])
            yield {"contentBlockDelta": {"delta": {"text": text}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}
            return
        words = " ".join(b.get("text", "") for m in messages for b in m["content"])
        order = re.search(r"\b([A-Z]-\d+)\b", words)
        amount = re.search(r"(\d+(?:\.\d+)?)\s*$", words.strip())
        args = {"order_id": order.group(1) if order else "A-0000", "amount": float(amount.group(1)) if amount else 0.0}
        yield {"contentBlockStart": {"start": {"toolUse": {"name": "refund_order", "toolUseId": "tooluse_1"}}}}
        yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "tool_use"}}


def run(prompt: str) -> str:
    agent = Agent(
        model=os.environ.get("AGENT_MODEL") or ScriptedModel(),
        system_prompt="You refund orders with refund_order. Say what happened in one sentence.",
        tools=[refund_order],
        hooks=[SignafaideHooks(agent=AGENT)],
        callback_handler=None,
    )
    return str(agent(prompt)).strip()


signafaide.declare_tools(["refund_order"], agent=AGENT)

if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
