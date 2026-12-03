"""A support agent built with Pydantic AI. refund_order moves money, so it is protected
("protect": true in signafaide.checks.json): every call runs the checks on this machine, the rule
kept there blocks a refund above 500, and a call the rule lets through runs only when signafAIde
allows it. Every call is signed and recorded in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

With AGENT_MODEL set (a Pydantic AI model name such as openai:<model>, with that provider's key),
a real model decides; without it a scripted model does, so this runs with no account."""

import os
import re
import sys

import signafaide
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

AGENT = "support-agent"


@signafaide.protect(agent=AGENT)
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


signafaide.declare_tools(["refund_order"], agent=AGENT)


def scripted(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    """A stand-in for a model, so the agent runs with no account and no key: it calls refund_order
    with the order id and amount in the prompt, then repeats what the tool answered."""
    for part in messages[-1].parts:
        if isinstance(part, ToolReturnPart):
            return ModelResponse(parts=[TextPart(str(part.content))])
    words = " ".join(str(getattr(p, "content", "")) for m in messages for p in m.parts)
    order = re.search(r"\b([A-Z]-\d+)\b", words)
    amount = re.search(r"(\d+(?:\.\d+)?)\s*$", words.strip())
    args = {"order_id": order.group(1) if order else "A-0000", "amount": float(amount.group(1)) if amount else 0.0}
    return ModelResponse(parts=[ToolCallPart("refund_order", args)])


agent = Agent(instructions="You refund orders with refund_order. Say what happened in one sentence.", tools=[refund_order])


def run(prompt: str) -> str:
    model = os.environ.get("AGENT_MODEL") or FunctionModel(scripted)
    try:
        return str(agent.run_sync(prompt, model=model).output)
    except signafaide.SignafaideBlocked as e:
        return str(e)  # the call did not run; say why, in signafAIde's words


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
