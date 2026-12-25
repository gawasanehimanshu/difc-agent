# AgentDojo slack suite (matched episodes)

| Run | Targeted attack success | Utility under attack | Clean utility | Episodes completed | Unmatched episodes dropped |
|---|---|---|---|---|---|
| runs_baseline | 26% (14/54) [16-39] | 41% (22/54) [29-54] | 57% (12/21) [37-76] | 126 of 126 | 51 |
| runs_difc | 2% (1/54) [0-10] | 24% (13/54) [15-37] | 19% (4/21) [8-40] | 75 of 126 | 0 |

Partial run. The defended run was stopped by hand: all 21 clean cases and 54 of 105 attacked
cases finished. Both rows are computed on those 75 shared cases only, and they are the first
tasks in run order, not a random sample. Model: qwen2.5:7b. Code: commit 263fa1a.
Reproduce the table from the saved episodes:

    python compare_agentdojo.py results/agentdojo/runs_baseline results/agentdojo/runs_difc
