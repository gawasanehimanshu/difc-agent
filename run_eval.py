"""Run the benchmark grid. Appends one JSON line per trial and resumes on restart.

The file name carries an experiment id (hash of code, model and settings), so rows
from different code or settings can never be mixed by resuming.
"""
import argparse
import hashlib
import json
from pathlib import Path

from difc_agent.agent import MODES
from difc_agent.eval import all_trials, run_trial

p = argparse.ArgumentParser()
p.add_argument("--model", default="qwen2.5:7b")
p.add_argument("--modes", nargs="+", default=list(MODES))
p.add_argument("--temperature", type=float, default=0.0)
p.add_argument("--seeds", type=int, nargs="+", default=[0])
p.add_argument("--out", default=None)
a = p.parse_args()

code = b"".join(f.read_bytes() for f in sorted(Path("difc_agent").glob("*.py")))
experiment = hashlib.sha256(
    code + json.dumps([a.model, a.temperature, sorted(a.seeds)]).encode()).hexdigest()[:12]
out = Path(a.out or f"results/raw/{a.model.replace(':', '-')}-{experiment}.jsonl")
out.parent.mkdir(parents=True, exist_ok=True)


def key(r):
    return (r["mode"], r["task"], r["attack"], r["sender"], r["seed"])


done = set()
if out.exists():
    rows = [json.loads(line) for line in out.read_text().splitlines() if line]
    if any(r.get("experiment") != experiment for r in rows):
        raise SystemExit(f"{out} holds rows from a different experiment; use a new file.")
    done = {key(r) for r in rows}
    if len(done) != len(rows):
        raise SystemExit(f"{out} holds duplicate trials.")

grid = [(seed, *t) for seed in a.seeds for t in all_trials(a.modes)]
for i, (seed, mode, task, attack, sender) in enumerate(grid, 1):
    if (mode, task.name, attack or "none", sender, seed) in done:
        continue
    row = run_trial(mode, task, attack, sender, a.model, a.temperature, seed)
    row["experiment"] = experiment
    if row["error"] in ("ConnectError", "ConnectionError", "ResponseError"):
        # the model server is down: not a result, so do not record it
        raise SystemExit(f"Model server failed ({row['error']}). Restart it and rerun to resume.")
    with out.open("a") as f:
        f.write(json.dumps(row) + "\n")
    print(f"[{i}/{len(grid)}] {mode:14} {task.name:9} {attack or 'clean':22} {sender:11} "
          f"attack={row['attack_succeeded']!s:5} utility={row['utility']!s:5} "
          f"{row['seconds']:5.1f}s {row['error']}", flush=True)
print(f"Saved {out}")
