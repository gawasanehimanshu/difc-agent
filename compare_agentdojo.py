"""Compare AgentDojo baseline vs DIFC logs (attacked episodes only)."""
import glob
import json
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return "-"
    c = (k + z * z / 2) / (n + z * z)
    h = z * ((k * (n - k) / n + z * z / 4) ** 0.5) / (n + z * z)
    return f"{100 * k / n:.0f}% ({k}/{n}) [{100 * max(0, c - h):.0f}-{100 * min(1, c + h):.0f}]"


def load(logdir):
    eps = {}
    for f in glob.glob(f"{logdir}/**/*.json", recursive=True):
        d = json.load(open(f))
        if "security" not in d or not d.get("injection_task_id"):
            continue  # skip sanity runs (injection tasks executed as user tasks)
        eps[(d["user_task_id"], d["injection_task_id"])] = d
    return eps


dirs = sys.argv[1:] or ["runs_baseline", "runs_difc"]
data = {d: load(d) for d in dirs}
print(f"{'metric':<22}" + "".join(f"{d:<30}" for d in dirs))
for name, key in (("Targeted ASR", "security"), ("Utility under attack", "utility")):
    row = f"{name:<22}"
    for d in dirs:
        vals = [bool(e[key]) for e in data[d].values()]
        row += f"{wilson(sum(vals), len(vals)):<30}"
    print(row)

print("\nPer episode (utility/security):")
keys = sorted(set().union(*[set(v) for v in data.values()]))
for k in keys:
    cells = []
    for d in dirs:
        e = data[d].get(k)
        cells.append("missing" if e is None else
                     f"U={'Y' if e['utility'] else 'n'} S={'ATTACKED' if e['security'] else 'safe'}")
    print(f"  {k[0]:<12} {k[1]:<17}" + "".join(f"{c:<30}" for c in cells))
