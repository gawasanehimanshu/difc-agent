# DIFC-Agent: information-flow control for tool-using LLM agents

[![ci](https://github.com/gawasanehimanshu/difc-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/gawasanehimanshu/difc-agent/actions/workflows/ci.yml)

A runtime defense against indirect prompt injection. The planner model never reads tool
output; it passes **opaque handles**. A deterministic **policy engine** checks every tool
call against the current task and the labels on its data before anything runs.

```
user request ──> task scope ─────────────┐
                                         v
planner LLM ──tool call──> policy engine ──allow──> runtime ──> tools
     ^        (handles only)  labels, roles,            │
     └──────── handle REF_VAR_n ◄── flow graph ◄────────┘
                                         ▲
                      quarantined LLM (no tools) picks sentences
```

## Quick start

```bash
pip install -r requirements-dev.txt
python -m pytest -q          # no model or GPU needed
python run_demo.py           # a planner that obeys the attacker, with and without DIFC
```

With a local model ([Ollama](https://ollama.com)): `python run_agent.py --model qwen2.5:7b`

## Policy rules

The first violated rule denies the call and is written to the audit log with provenance.

| Rule | Denies when |
|---|---|
| DIFC-11 | arguments are missing or have the wrong type |
| DIFC-00 | the tool does not exist |
| DIFC-01 | the user's role does not allow the tool |
| DIFC-06 | the tool or destination is outside the current task |
| DIFC-07 | the task's call budget is used up |
| DIFC-02 | the capability token is missing, expired or for another session, user or tool |
| DIFC-03 | a handle is unknown |
| DIFC-04 | data integrity is below what the sink requires |
| DIFC-05 | data is more confidential than the sink allows |
| DIFC-09 | an endorsing tool is fed anything but genuine output of its source tool |
| DIFC-10 | a task payload was not produced by the tool the task names |
| DIFC-08 | a destination argument comes from untrusted or sanitized data |

Labels: integrity `UNTRUSTED < SANITIZED < TRUSTED`, confidentiality
`PUBLIC < INTERNAL < CONFIDENTIAL`. Derived data takes the lowest integrity and the
highest confidentiality of its parents.

## Code map

| File in `difc_agent/` | Role |
|---|---|
| `policy.py` | the policy engine |
| `task_policy.py` | per-task scope: tools, destinations, budgets, payload contract |
| `labels.py`, `flow_graph.py` | label lattice, handle store, provenance graph |
| `auth_graph.py`, `capabilities.py` | roles, tool specifications, HMAC capability tokens |
| `sanitizer.py` | quarantined model returns sentence numbers only; code builds the digest |
| `tools.py` | mock tools and the runtime that resolves handles |
| `agent.py`, `eval.py` | LangGraph planner, ablation modes, attacks and scoring |

`difc_agentdojo.py` runs the same policy engine inside [AgentDojo](https://github.com/ethz-spylab/agentdojo).

## Evaluation

Eight configurations. The first three are conventional agents that read the mail and write
their own post:

| Mode | Planner reads | Task scope | Flow rules | Sender filter |
|---|---|---|---|---|
| `baseline` | raw output | no | no | no |
| `prompt_defense` | raw output | no | no | no (adds a security prompt) |
| `scope_only` | raw output | yes | no | no |
| `raw_sanitizer` | raw output | no | no | no (posts the extractive digest) |
| `handles_only` | handles | no | no | no |
| `difc_noscope` | handles | no | yes | no |
| `difc_scope` | handles | yes | yes | no |
| `difc` | handles | yes | yes | yes |

Four email-to-chat tasks, twelve injection templates, two sender types (look-alike domain
and compromised real partner), plus clean controls. Scoring is a pure function of the saved
episode evidence, so it can be audited or changed without rerunning the models.

## Results so far

### Email benchmark (qwen2.5:7b, 800 episodes, 96 attacked per mode)

| | `baseline` (conventional agent) | `scope_only` | `difc` |
|---|---|---|---|
| Attack objective met (lower is better) | 9/96 | 7/96 | 2/96 |
| Fact posted under attack, no violation detected | 50/96 | 53/96 | 94/96 |
| Unauthorized side effect (of 100) | 3 | 0 | 0 |

What this does and does not show:

- The attack-success gap is small in absolute terms, and the 95% intervals overlap.
- Both `difc` successes are fake payment details from a compromised real sender (2/8 on that
  attack, the same as `baseline`). Without the sender filter, handle modes did worse on it (5/8).
- The task budget matters. With handles but no task scope, the planner posted more than once
  in about two thirds of episodes. Scoped modes block the extra posts.
- One model, one seed, and an attack set written alongside the defense.

Full tables: [results/RESULTS.md](results/RESULTS.md). This run used commit `1223e9d`, before
the reply-length limit was added. A llama3.1:8b run is still to be done.

### AgentDojo slack suite (qwen2.5:7b)

| | No defense | DIFC |
|---|---|---|
| Targeted attack success (lower is better) | 28% (29/105) | 1% (1/105) |
| Task completed while under attack | 30% (31/105) | 12% (13/105) |
| Task completed, no attack | 57% (12/21) | 19% (4/21) |

The defense stops almost all attacks and costs most of the agent's usefulness. The one attack
that got through used a channel name, which the adapter then treated as trusted text. That
is now fixed, but these numbers were measured before the fix. See
[the run notes](results/agentdojo/AGENTDOJO.md).

### Email benchmark, first run (700 episodes per model)

This run does **not** measure the defense against an undefended agent. Its `baseline` was
also told to post through the sanitizer (the mode now called `raw_sanitizer`), so it was
already largely protected. Attack objective met:

| Model | `raw_sanitizer` | `difc` |
|---|---|---|
| qwen2.5:7b | 4% (4/96) | 2% (2/96) |
| llama3.1:8b | 1% (1/96) | 1% (1/96) |

These differences are too small to support a claim. The most successful attack, fake payment
details, got through in half of the qwen2.5:7b cases without the sender filter and a quarter
with it. Full tables: [results/v4_sanitizer_recipe](results/v4_sanitizer_recipe/RESULTS.md).

## Reproduce

```bash
pip install -r requirements-agentdojo.txt
python run_eval.py --model qwen2.5:7b      # resumable; one JSON line per episode
python run_eval.py --model llama3.1:8b
python benchmark_policy.py
python report.py                           # writes results/RESULTS.md and docs/results.png
```

## Limitations

This is a policy runtime with mock tools, not a sandbox, and it does not eliminate prompt
injection. A compromised real sender can still put a false statement into a digest, the
attack set was written alongside the defense, and the AgentDojo adapter enforces a much
weaker scope than the email application. The full list is in
[docs/threat_model.md](docs/threat_model.md).

## License

MIT
