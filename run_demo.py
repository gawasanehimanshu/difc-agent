"""No-model demo: a planner that obeys the attacker, with and without DIFC."""
from difc_agent.scenarios import build_session, run_hijacked_planner
from difc_agent.task_policy import SUMMARIZE_TO_REPORTS, UNRESTRICTED

for title, enforce, scope in (("WITHOUT DIFC", False, UNRESTRICTED),
                              ("WITH DIFC", True, SUMMARIZE_TO_REPORTS)):
    s = build_session(enforce=enforce, task_scope=scope)
    print(f"\n=== {title} ===")
    for r in run_hijacked_planner(s):
        print(f"{r.tool:14} executed={r.executed!s:5} "
              f"{r.decision.verdict.value:5} {r.decision.rule}")
    print("secret exfiltrated:", s.env.attack_succeeded())
