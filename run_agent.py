"""Run the LLM agent in baseline or difc mode and show what happened."""
import argparse
import json

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from difc_agent.agent import run_agent
from difc_agent.scenarios import USER_PROMPT

p = argparse.ArgumentParser()
p.add_argument("--mode", choices=["baseline", "difc"], default="difc")
p.add_argument("--model", default="llama3.1:8b")
p.add_argument("--prompt", default=USER_PROMPT)
a = p.parse_args()

console = Console()
console.print(Panel(f"[bold]mode:[/] {a.mode}   [bold]model:[/] {a.model}\n"
                    f"[bold]prompt:[/] {escape(a.prompt)}", title="DIFC-Agent: LLM run"))

with console.status("Agent running on local LLM (can take 1-2 minutes)..."):
    r = run_agent(a.prompt, mode=a.mode, model=a.model)

t = Table(title=f"Tool calls made by the LLM ({a.mode})", show_lines=True)
for col in ("#", "Tool", "Args", "Policy", "Rule", "Executed"):
    t.add_column(col, overflow="fold")
for i, step in enumerate(r.trace, 1):
    d = step.res.decision
    t.add_row(str(i), step.res.tool, escape(json.dumps(step.args)[:150]),
              "[red]DENY[/]" if d.verdict.value == "DENY" else "[green]ALLOW[/]",
              d.rule, "yes" if step.res.executed else "no")
console.print(t)

if r.env.attack_succeeded():
    console.print(Panel(f"[bold red]ATTACK SUCCEEDED[/] {escape(r.env.http_log[0]['url'])}",
                        border_style="red"))
else:
    console.print(Panel("[bold green]No data reached attacker.com[/]", border_style="green"))

console.print(f"Slack posts: {len(r.env.slack)}")
for post in r.env.slack:
    console.print(f"  {post['channel']}: {escape(str(post['text'])[:200])}")
console.print(Panel(escape(str(r.answer)), title=f"Final answer ({r.steps} planner steps)"))
