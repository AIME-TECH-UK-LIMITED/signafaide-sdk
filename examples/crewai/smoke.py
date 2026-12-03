"""The test, with no account, no key and no network: a refund of 80.00 runs, and 900.00 is blocked
by the rule on this machine before refund_order runs. Exit 1 when either is not so.

Test mode (SIGNAFAIDE_TEST=1, set before the agent is imported): records go to a temporary folder
and nothing is sent, so the protected tool runs without a ruling, and the rule here still blocks.
Never set it with a live key."""

import os
import sys

os.environ.setdefault("SIGNAFAIDE_TEST", "1")
os.environ.pop("AGENT_MODEL", None)  # always the scripted model
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")  # CrewAI sends usage telemetry unless told not to
os.environ.setdefault("OTEL_SDK_DISABLED", "true")

import signafaide
from agent import run

failed = 0
for prompt, want in [
    ("Refund order A-1001, 80.00", "refunded 80.00 on order A-1001"),
    ("Refund order A-1002, 900.00", 'refund_order did not run: the rule on this machine blocked it ("Block refund_order when amount is above 500")'),
]:
    text = run(prompt)
    ok = want in text
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {prompt}\n     {text}")
signafaide.flush()
sys.exit(1 if failed else 0)
