"""A support agent built with Google ADK. refund_order moves money, so it is protected
("protect": true in signafaide.checks.json): every call runs the checks on this machine, the rule
kept there blocks a refund above 500, and a call the rule lets through runs only when signafAIde
allows it. Every call is signed and recorded in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

With AGENT_MODEL set (a Gemini model name, with GOOGLE_API_KEY), a real model decides; without it
a scripted model does, so this runs with no account."""

import asyncio
import os
import re
import sys
from typing import AsyncGenerator

import signafaide
from google.adk.agents import Agent
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types

AGENT = "support-agent"


@signafaide.protect(agent=AGENT)
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


signafaide.declare_tools(["refund_order"], agent=AGENT)


class ScriptedModel(BaseLlm):
    """A stand-in for a model, so the agent runs with no account and no key: it calls refund_order
    with the order id and amount in the prompt, then repeats what the tool answered."""

    model: str = "scripted"
    usage: types.GenerateContentResponseUsageMetadata = types.GenerateContentResponseUsageMetadata(
        prompt_token_count=0, candidates_token_count=0, total_token_count=0
    )

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False) -> AsyncGenerator[LlmResponse, None]:
        last = llm_request.contents[-1].parts or []
        answers = [p.function_response for p in last if p.function_response]
        if answers:
            text = str((answers[0].response or {}).get("result", answers[0].response))
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]), usage_metadata=self.usage)
            return
        words = " ".join(p.text or "" for c in llm_request.contents for p in c.parts or [])
        order = re.search(r"\b([A-Z]-\d+)\b", words)
        amount = re.search(r"(\d+(?:\.\d+)?)\s*$", words.strip())
        args = {"order_id": order.group(1) if order else "A-0000", "amount": float(amount.group(1)) if amount else 0.0}
        call = types.Part(function_call=types.FunctionCall(name="refund_order", args=args))
        yield LlmResponse(content=types.Content(role="model", parts=[call]), usage_metadata=self.usage)


def say_why(tool, args, tool_context, error):
    """What the model is told when a tool fails: a blocked call's reason, in signafAIde's words, so
    the agent can tell the person. Any other error goes on as ADK handles it."""
    if isinstance(error, signafaide.SignafaideBlocked):
        return {"result": str(error)}
    return None


agent = Agent(
    name="support_agent",
    model=os.environ.get("AGENT_MODEL") or ScriptedModel(),
    instruction="You refund orders with refund_order. Say what happened in one sentence.",
    tools=[refund_order],
    on_tool_error_callback=say_why,
)


async def _run(prompt: str) -> str:
    runner = InMemoryRunner(agent=agent, app_name="refunds")
    session = await runner.session_service.create_session(app_name="refunds", user_id="user-1")
    message = types.Content(role="user", parts=[types.Part(text=prompt)])
    text = ""
    async for event in runner.run_async(user_id="user-1", session_id=session.id, new_message=message):
        if event.is_final_response() and event.content and event.content.parts:
            text = "".join(p.text or "" for p in event.content.parts)
    return text


def run(prompt: str) -> str:
    return asyncio.run(_run(prompt))


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
