"""A support crew built with CrewAI. refund_order moves money, so it is protected
("protect": true in signafaide.checks.json): every call runs the checks on this machine, the rule
kept there blocks a refund above 500, and a call the rule lets through runs only when signafAIde
allows it. Every call is signed and recorded in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

With AGENT_MODEL set (a CrewAI model name, with that provider's key), a real model decides;
without it a scripted model does, so this runs with no account."""

import os
import re
import sys

import signafaide
from crewai import Agent, Crew, Task
from crewai.llms.base_llm import BaseLLM
from crewai.tools import tool

AGENT = "support-agent"


@tool("refund_order")
@signafaide.protect(agent=AGENT)
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


signafaide.declare_tools(["refund_order"], agent=AGENT)


class ScriptedLLM(BaseLLM):
    """A stand-in for a model, so the crew runs with no account and no key: it calls refund_order
    with the order id and amount in the request, then repeats what the tool answered."""

    def __init__(self):
        super().__init__(model="scripted")

    def get_input_tokens_count(self, messages, tools=None, response_model=None) -> int:
        return 0  # no tokens: nothing is sent to a model

    def call(self, messages, tools=None, callbacks=None, available_functions=None, from_task=None, from_agent=None, response_model=None):
        text = messages if isinstance(messages, str) else "\n".join(str(m.get("content", "")) for m in messages if m.get("role") != "system")
        seen = re.findall(r"Observation:\s*(.+)", text)
        if seen:
            return f"Thought: I now know the final answer\nFinal Answer: {seen[-1].strip()}"
        order = re.search(r"\b([A-Z]-\d+)\b", text)
        amount = re.search(r"Request: .*?(\d+(?:\.\d+)?)\s*$", text, re.M)
        args = {"order_id": order.group(1) if order else "A-0000", "amount": float(amount.group(1)) if amount else 0.0}
        return f'Thought: I refund the order.\nAction: refund_order\nAction Input: {{"order_id": "{args["order_id"]}", "amount": {args["amount"]}}}'


def run(prompt: str) -> str:
    agent = Agent(
        role="Support agent",
        goal="Refund orders with refund_order",
        backstory="You handle refunds for an online shop.",
        tools=[refund_order],
        llm=os.environ.get("AGENT_MODEL") or ScriptedLLM(),
        max_iter=3,
    )
    task = Task(description="Request: {request}", expected_output="What happened, in one sentence.", agent=agent)
    return str(Crew(agents=[agent], tasks=[task]).kickoff(inputs={"request": prompt}))


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
