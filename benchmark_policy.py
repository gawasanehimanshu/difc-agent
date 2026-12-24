"""Latency of PolicyEngine.check() across provenance depth and handle count."""
import json
import platform
import statistics
import time
from pathlib import Path

from difc_agent.labels import UNTRUSTED
from difc_agent.scenarios import build_session
from difc_agent.task_policy import UNRESTRICTED


def measure(depth: int, handles: int, n: int = 2000) -> dict:
    s = build_session(task_scope=UNRESTRICTED)
    refs = []
    for _ in range(handles):
        h = s.flow.register("x" * 400, "fetch_emails", UNTRUSTED)
        for _ in range(depth - 1):
            h = s.flow.register("x" * 400, "derived", UNTRUSTED, parents=[h])
        refs.append(h)
    token = s.caps["post_slack"]
    args = {"channel": "#reports", "text": " ".join(refs)}
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        s.pee.check("post_slack", args, token)
        times.append((time.perf_counter() - t0) * 1e6)
    q = statistics.quantiles(times, n=100)
    return dict(depth=depth, handles=handles, p50_us=round(q[49], 1),
                p95_us=round(q[94], 1), p99_us=round(q[98], 1))


if __name__ == "__main__":
    rows = [measure(d, h) for d in (1, 10, 100) for h in (1, 5)]
    out = dict(python=platform.python_version(), machine=platform.machine(), rows=rows)
    Path("results").mkdir(exist_ok=True)
    Path("results/policy_latency.json").write_text(json.dumps(out, indent=2))
    for r in rows:
        print(r)
