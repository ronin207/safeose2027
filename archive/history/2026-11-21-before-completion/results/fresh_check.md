# Fresh-environment check

Written by `evaluation/fresh_check.sh` on 2026-11-20. The project was copied, without its
Python environment or vendored code, into an empty directory on the same machine
(arm64 Darwin). This is not a separate machine: uv, git, rsync and the package
download cache were already present. The real-model results are not regenerated here.

`./setup.sh` in the copy: 437 passed in 68.44s (0:01:08)

| Script | Result |
| --- | --- |
| `run_scripted.py` | ran to the end |
| `run_plan_table.py` | ran to the end |
| `run_second_plan.py` | ran to the end |
| `run_timings.py` | ran to the end |
| `run_bearer_tls.py` | ran to the end |
| `run_guidelines.py` | ran to the end |
| `run_reply_cases.py` | ran to the end |
| `run_baseline_tls.py` | ran to the end |

| Result file | Table rows holding no timing | Rows that differ from the project's copy |
| --- | --- | --- |
| `scripted.md` | 29 | 0 |
| `plan_cases.md` | 14 | 0 |
| `second_plan.md` | 48 | 0 |
| `timings.md` | 6 | 0 |
| `bearer_tls.md` | 38 | 0 |
| `guidelines.md` | 40 | 0 |
| `reply_cases.md` | 20 | 0 |
| `baseline_tls.md` | 20 | 0 |
| all | 215 | 0 |
