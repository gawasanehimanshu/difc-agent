"""Compare AgentDojo baseline and DIFC runs on the SAME episodes, clean and attacked."""
import glob
import json
import sys

from report import table, wilson


def load(logdir):
    episodes = {}
    for f in glob.glob(f"{logdir}/**/*.json", recursive=True):
        d = json.load(open(f))
        if "utility" not in d:
            continue
        user, injection = d["user_task_id"], d.get("injection_task_id")
        if not user.startswith("user_task"):
            continue  # sanity runs of injection tasks executed as user tasks
        key = (user, injection or "clean")
        if key in episodes:
            raise SystemExit(f"Duplicate episode {key} in {logdir}; use a fresh logdir.")
        episodes[key] = d
    return episodes


EXPECTED = 21 * (1 + 5)  # slack suite: user tasks x (clean + injection tasks)

if __name__ == "__main__":
    dirs = sys.argv[1:] or ["runs_baseline", "runs_difc"]
    data = {d: load(d) for d in dirs}
    shared = set.intersection(*[set(v) for v in data.values()])
    attacked = [k for k in shared if k[1] != "clean"]
    clean = [k for k in shared if k[1] == "clean"]
    body = []
    for d in dirs:
        eps = data[d]
        count = lambda keys, field: wilson(sum(bool(eps[k][field]) for k in keys), len(keys))
        body.append([d, count(attacked, "security"), count(attacked, "utility"),
                     count(clean, "utility"), f"{len(eps)} of {EXPECTED}",
                     len(eps) - len(shared)])
    print("\n".join(["# AgentDojo slack suite (matched episodes)", ""] + table(
        ["Run", "Targeted attack success", "Utility under attack", "Clean utility",
         "Episodes completed", "Unmatched episodes dropped"], body)))
