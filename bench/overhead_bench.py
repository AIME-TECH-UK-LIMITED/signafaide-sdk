"""What signafAIde adds to one tool call on this machine, Python SDK, in milliseconds.

    cd python && .venv/bin/python ../bench/overhead_bench.py            # prints a table
    cd python && .venv/bin/python ../bench/overhead_bench.py --json     # one JSON line

One call is one call of a wrapped function, start to finish, through the public API
(``@signafaide.record`` or ``@signafaide.protect``), compared with the same function unwrapped:

- recorded: the decision record is built, hashed, signed with the agent's key (Ed25519) and
  appended to the agent's chain on disk, the function runs, then the outcome record the same way.
- recorded, checks in watch mode: as above, plus the checks file that ``signafaide init`` writes
  (every check on, watch mode): secret, address, changed_tool, fingerprint and hidden_instruction
  on the arguments and the tool's definition, then secret and hidden_instruction on the result.
- protected: ``@signafaide.protect``: every check On, plus one local rule (block above 500).

Local only: it runs in test mode (``SIGNAFAIDE_TEST=1``), so records go to a temporary folder and
nothing is sent. A protected call's ruling from the witness is a network round trip and is not
included. Each row: BENCH_N calls (default 5,000) after 500 warm-up calls, one fresh project and
agent per row; median, p95 and p99 of the per-call time. Run it under
``systemd-run --user --scope -p MemoryMax=8G`` on a shared machine.
"""
import json
import os
import platform
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "python" / "src"))
os.environ["SIGNAFAIDE_TEST"] = "1"
for k in ("SIGNAFAIDE_API_KEY", "SIGNAFAIDE_URL", "SIGNAFAIDE_CHECKS", "SIGNAFAIDE_DISABLED"):
    os.environ.pop(k, None)

import signafaide  # noqa: E402
from signafaide import runtime  # noqa: E402
from signafaide.checks import default_checks_file  # noqa: E402

N = int(os.environ.get("BENCH_N", "5000"))
WARM = min(500, N)
ARGS = {
    "order_id": "A-48213",
    "amount": 120.0,
    "currency": "GBP",
    "reason": "Item arrived damaged. Refund to the original card; the customer was told it takes up to five working days.",
}
RULE = {"id": "refund-over-500", "about": "Refunds above 500.", "action": "block", "tools": ["refund_order"],
        "agents": None, "when": [{"field": "/amount", "op": "gt", "value": 500}]}


def refund_order(order_id: str, amount: float, currency: str, reason: str) -> dict:
    return {"refund_id": "rf_" + order_id, "status": "queued", "amount": amount, "currency": currency}


def timed(fn):
    for _ in range(WARM):
        fn(**ARGS)
    ms = []
    clock = time.perf_counter_ns
    for _ in range(N):
        t = clock()
        fn(**ARGS)
        ms.append((clock() - t) / 1e6)
    ms.sort()
    pick = lambda p: ms[min(len(ms) - 1, int(p / 100 * len(ms)))]  # noqa: E731
    return {"median": pick(50), "p95": pick(95), "p99": pick(99), "mean": sum(ms) / len(ms)}


def scenario(name, agent, checks_file, wrap):
    root = Path(tempfile.mkdtemp(prefix="sfa-overhead-")) / "project"
    (root / ".git").mkdir(parents=True)
    cwd = os.getcwd()
    os.chdir(root)
    if checks_file is not None:
        (root / "signafaide.checks.json").write_text(json.dumps(checks_file))
    rec = runtime.configure(quiet=True)
    try:
        fn = wrap(refund_order, agent)
        fn(**ARGS)
        return {"name": name, **timed(fn)}
    finally:
        rec._stopped = True
        rec._wake.set()
        rec.checks.stop()
        runtime._default = None
        os.chdir(cwd)
        shutil.rmtree(root.parent, ignore_errors=True)


def machine():
    cpu = platform.processor() or platform.machine()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    ram = None
    try:
        ram = round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30)
    except (ValueError, OSError, AttributeError):
        pass
    os_name = platform.platform(terse=True)
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip('"') + ", " + platform.system() + " " + platform.release()
    except OSError:
        pass
    return {"cpu": cpu, "cores": os.cpu_count(), "ram_gb": ram, "os": os_name,
            "python": platform.python_version(), "sdk": signafaide.__version__}


watch = default_checks_file()
protected = default_checks_file()
protected["rules"] = {"default": "allow", "rules": [RULE]}

base = {"name": "not wrapped (baseline)", **timed(refund_order)}
rows = [
    base,
    scenario("recorded", "bench-record", None, lambda f, a: signafaide.record(f, agent=a)),
    scenario("recorded, checks in watch mode", "bench-watch", watch, lambda f, a: signafaide.record(f, agent=a)),
    scenario("protected (checks On, 1 local rule)", "bench-protect", protected, lambda f, a: signafaide.protect(f, agent=a)),
]
out = {"machine": machine(), "iterations": N, "unit": "ms", "rows": rows}
if "--json" in sys.argv:
    print(json.dumps(out))
else:
    m = out["machine"]
    print(f"{m['cpu']}, {m['cores']} cores, {m['ram_gb']} GB RAM, {m['os']}, Python {m['python']}, signafaide {m['sdk']}")
    print(f"{N} calls per row, milliseconds per call")
    for r in rows:
        print(f"  {r['name']:<38} median {r['median']:.3f}  p95 {r['p95']:.3f}  p99 {r['p99']:.3f}")
