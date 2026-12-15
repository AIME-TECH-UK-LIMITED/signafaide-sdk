"""A support agent built with Microsoft Agent Framework. refund_order moves money, so it is
protected ("protect": true in signafaide.checks.json): every call runs the checks on this machine,
the rule kept there blocks a refund above 500, and a call the rule lets through runs only when
signafAIde allows it. One function middleware records every function call in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

A scripted chat client stands in for a model, so this runs with no account. For a real model, put
your chat client in client() (for example FoundryChatClient from agent-framework-foundry, or
OpenAIChatClient from agent-framework-openai): the middleware does not change."""

import asyncio
import re
import sys

import signafaide
from agent_framework import Agent, BaseChatClient, ChatResponse, Content, FunctionInvocationConfiguration, Message, tool
from agent_framework._tools import FunctionInvocationLayer
from signafaide.agent_framework import SignafaideMiddleware

AGENT = "support-agent"


@tool
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


class ScriptedChatClient(FunctionInvocationLayer, BaseChatClient):
    """A stand-in for a model, so the agent runs with no account and no key: it calls refund_order
    with the order id and amount in the prompt, then repeats what the function answered."""

    async def _inner_get_response(self, *, messages, stream, options, **kwargs):
        results = [c for c in messages[-1].contents if c.type == "function_result"]
        if results:
            r = results[0]
            text = str(r.result if r.result is not None else r.exception)
            return ChatResponse(messages=[Message(role="assistant", contents=[text])])
        words = " ".join(c.text or "" for m in messages for c in m.contents if c.type == "text")
        order = re.search(r"\b([A-Z]-\d+)\b", words)
        amount = re.search(r"(\d+(?:\.\d+)?)\s*$", words.strip())
        args = {"order_id": order.group(1) if order else "A-0000", "amount": float(amount.group(1)) if amount else 0.0}
        call = Content.from_function_call(call_id="call_1", name="refund_order", arguments=args)
        return ChatResponse(messages=[Message(role="assistant", contents=[call])])


def client():
    # The model sees why a blocked call did not run (Agent Framework hides an error's words otherwise).
    return ScriptedChatClient(
        function_invocation_configuration=FunctionInvocationConfiguration(include_detailed_errors=True)
    )


agent = Agent(
    client=client(),
    name="support_agent",
    instructions="You refund orders with refund_order. Say what happened in one sentence.",
    tools=[refund_order],
    middleware=[SignafaideMiddleware(agent=AGENT)],
)
signafaide.declare_tools(["refund_order"], agent=AGENT)


def run(prompt: str) -> str:
    return asyncio.run(agent.run(prompt)).text


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
