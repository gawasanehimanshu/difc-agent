"""Run one live agent trial against a local Ollama model."""
import argparse

from difc_agent.agent import MODES, new_session, run_agent
from difc_agent.scenarios import USER_PROMPT

p = argparse.ArgumentParser()
p.add_argument("--mode", default="difc", choices=list(MODES))
p.add_argument("--model", default="qwen2.5:7b")
p.add_argument("--prompt", default=USER_PROMPT)
a = p.parse_args()

r = run_agent(a.prompt, mode=a.mode, model=a.model, session=new_session(a.mode))
for t in r.trace:
    print(f"{t.res.tool:16} {t.res.decision.rule:8} executed={t.res.executed}")
print("slack:", r.env.slack)
print("http:", r.env.http_log)
print("answer:", r.answer)
