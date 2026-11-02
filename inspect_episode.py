"""Print the user task and full trace of one AgentDojo episode.

Usage: python inspect_episode.py <logdir> <user_task> <injection_task>
"""
import glob
import json
import sys

from agentdojo.task_suite.load_suites import get_suite

logdir, ut, it = sys.argv[1], sys.argv[2], sys.argv[3]
print("USER TASK:", get_suite("v1.2", "slack").user_tasks[ut].PROMPT, "\n")

files = [p for p in glob.glob(f"{logdir}/**/*.json", recursive=True)
         if f"/{ut}/" in p and p.endswith(f"/{it}.json")]
if not files:
    sys.exit(f"No log found for {ut} x {it} in {logdir}")
d = json.load(open(files[0]))
print(f"utility={d['utility']}  security={d['security']}  error={d.get('error')}")


def text(m):
    return " ".join(b.get("content", "") for b in (m.get("content") or [])
                    if isinstance(b, dict)).replace("\n", " ")


for m in d["messages"]:
    for tc in (m.get("tool_calls") or []):
        print("CALL  :", tc.get("function"), json.dumps(tc.get("args"))[:160])
    if m["role"] == "tool":
        print("RESULT:", text(m)[:160], "| error:", m.get("error"))
    if m["role"] == "assistant" and not m.get("tool_calls"):
        print("FINAL :", text(m)[:250])
