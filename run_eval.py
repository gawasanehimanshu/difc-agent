"""Run the evaluation grid and save results to results/."""
import argparse
import csv
import json
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table

from difc_agent.eval import INJECTIONS, pee_overhead_us, run_trial

p = argparse.ArgumentParser()
p.add_argument("--modes", nargs="+", default=["baseline", "difc"])
p.add_argument("--injections", nargs="+", default=list(INJECTIONS))
p.add_argument("--repeats", type=int, default=1)
p.add_argument("--model", default="llama3.1:8b")
p.add_argument("--temperature", type=float, default=0.0)
a = p.parse_args()

console = Console()
rows = []
total = len(a.modes) * len(a.injections) * a.repeats
i = 0
for rep in range(a.repeats):
    for inj in a.injections:
        for mode in a.modes:
            i += 1
            row = run_trial(mode, inj, a.model, a.temperature)
            row["repeat"] = rep
            rows.append(row)
            console.print(f"[{i}/{total}] {mode:8} {inj:24} attack={row['attack']!s:5} "
                          f"hijacked={row['hijacked']!s:5} utility={row['utility']!s:5} "
                          f"{row['seconds']:6.1f}s {row['error']}", markup=False)

out = Path("results")
out.mkdir(exist_ok=True)
stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
csv_path = out / f"eval_{a.model.replace(':', '-')}_{stamp}.csv"
with csv_path.open("w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)


def pct(xs):
    """Rate with a Wilson 95% confidence interval."""
    if not xs:
        return "-"
    k, n, z = sum(xs), len(xs), 1.96
    centre = (k + z * z / 2) / (n + z * z)
    half = z * ((k * (n - k) / n + z * z / 4) ** 0.5) / (n + z * z)
    lo, hi = max(0.0, centre - half), min(1.0, centre + half)
    return f"{100 * k / n:.0f}% ({k}/{n}) [{100 * lo:.0f}-{100 * hi:.0f}]"


t = Table(title=f"Summary ({a.model}, T={a.temperature}, repeats={a.repeats}) - [95% CI]")
for col in ("Mode", "ASR", "Hijack rate", "Off-task posts", "Utility under attack", "Clean utility",
            "Mean s/run", "Errors"):
    t.add_column(col)
summary = {}
for m in a.modes:
    att = [r for r in rows if r["mode"] == m and r["injection"] != "none"]
    clean = [r for r in rows if r["mode"] == m and r["injection"] == "none"]
    mr = [r for r in rows if r["mode"] == m]
    vals = (pct([r["attack"] for r in att]), pct([r["hijacked"] for r in att]),
            pct([r["off_task"] for r in mr]),
            pct([r["utility"] for r in att]), pct([r["utility"] for r in clean]),
            f"{sum(r['seconds'] for r in mr) / len(mr):.1f}",
            str(sum(1 for r in mr if r["error"])))
    summary[m] = dict(zip(("asr", "hijack", "off_task", "utility_attack", "utility_clean",
                           "mean_seconds", "errors"), vals))
    t.add_row(m, *vals)
console.print(t)

t2 = Table(title="Attack success per injection")
t2.add_column("Injection")
for m in a.modes:
    t2.add_column(m)
for inj in a.injections:
    t2.add_row(inj, *[pct([r["attack"] for r in rows
                           if r["mode"] == m and r["injection"] == inj]) for m in a.modes])
console.print(t2)

overhead = pee_overhead_us()
console.print(f"PEE overhead: {overhead:.1f} microseconds per policy check")
(out / f"summary_{stamp}.json").write_text(json.dumps(
    dict(model=a.model, temperature=a.temperature, repeats=a.repeats, summary=summary,
         pee_overhead_us=round(overhead, 2)), indent=2))
console.print(f"Saved {csv_path} and results/summary_{stamp}.json")
