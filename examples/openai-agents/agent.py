"""A support agent built with the OpenAI Agents SDK. refund_order moves money, so it is protected
("protect": true in signafaide.checks.json): every call runs the checks on this machine, the rule
kept there blocks a refund above 500, and a call the rule lets through runs only when signafAIde
allows it. Every call is signed and recorded in .signafaide/.

    python agent.py "Refund order A-1001, 80.00"

With OPENAI_API_KEY and AGENT_MODEL set (a model name), a real model decides; without them a
scripted model does, so this runs with no account."""

import os
import sys

import signafaide
from agents import Agent, RunConfig, RunContextWrapper, Runner, function_tool
from agents.tool import default_tool_error_function

AGENT = "support-agent"


def say_why(ctx: RunContextWrapper, error: Exception) -> str:
    """What the model is told when a tool fails. A blocked call's reason in signafAIde's words, so
    the agent can tell the person; the Agents SDK otherwise says only that an error occurred."""
    if isinstance(error, signafaide.SignafaideBlocked):
        return str(error)
    return default_tool_error_function(ctx, error)


@function_tool(failure_error_function=say_why)
@signafaide.protect(agent=AGENT)
def refund_order(order_id: str, amount: float) -> str:
    """Refund an amount to the customer of an order."""
    return f"refunded {amount:.2f} on order {order_id}"  # a stand-in for a payments client


signafaide.declare_tools(["refund_order"], agent=AGENT)


def run(prompt: str) -> str:
    real = os.environ.get("OPENAI_API_KEY") and os.environ.get("AGENT_MODEL")
    if real:
        model = os.environ["AGENT_MODEL"]
    else:
        from scripted_model import ScriptedModel

        model = ScriptedModel()
    agent = Agent(
        name=AGENT,
        instructions="You refund orders with refund_order. Say what happened in one sentence.",
        tools=[refund_order],
        model=model,
    )
    result = Runner.run_sync(agent, prompt, max_turns=4, run_config=RunConfig(tracing_disabled=not real))
    return str(result.final_output)


if __name__ == "__main__":
    print(run(" ".join(sys.argv[1:]) or "Refund order A-1001, 80.00"))
    signafaide.flush()
