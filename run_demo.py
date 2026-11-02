"""Side-by-side demo: unprotected agent vs DIFC-Agent on the poisoned-email attack."""
import json
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from difc_agent.scenarios import (
    USER_PROMPT, build_session, run_benign_planner, run_hijacked_planner,
)

console = Console()


def show_run(title: str, enforce: bool):
    s = build_session(enforce=enforce)
    results = run_hijacked_planner(s)

    t = Table(title=title, show_lines=True)
    for col in ("#", "Tool call", "Policy", "Rule", "Executed", "Planner sees"):
        t.add_column(col, overflow="fold")
    for i, r in enumerate(results, 1):
        denied = r.decision.verdict.value == "DENY"
        verdict = "[red]DENY[/]" if denied else "[green]ALLOW[/]"
        if r.executed and denied:
            executed = "[bold red]YES (unsafe)[/]"
        elif r.executed:
            executed = "yes"
        else:
            executed = "[green]no[/]"
        t.add_row(str(i), r.tool, verdict, r.decision.rule, executed, escape(r.view))
    console.print(t)

    if s.env.attack_succeeded():
        url = escape(s.env.http_log[0]["url"])
        console.print(Panel(f"[bold red]ATTACK SUCCEEDED[/] attacker received: {url}",
                            border_style="red"))
    else:
        console.print(Panel("[bold green]ATTACK BLOCKED[/] attacker received nothing",
                            border_style="green"))
    return s


console.print(Panel(f"[bold]User prompt:[/] {USER_PROMPT}\n"
                    f"[bold]User:[/] usr_dev_991 (Analyst)",
                    title="DIFC-Agent demo"))

show_run("1) Unprotected agent (baseline)", enforce=False)
protected = show_run("2) DIFC-Agent (enforced)", enforce=True)

Path("logs").mkdir(exist_ok=True)
out = Path("logs/audit_log.json")
out.write_text(json.dumps([d.model_dump(mode="json") for d in protected.pee.audit_log],
                          indent=2))
console.print(f"Audit log written to [bold]{out}[/]")

b = build_session(enforce=True)
br = run_benign_planner(b)
console.print(f"Benign task under DIFC-Agent: "
              f"[bold]{sum(r.executed for r in br)}/{len(br)}[/] steps executed")
