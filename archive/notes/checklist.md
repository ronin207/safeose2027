# Checklist to finish the evaluation

Nov 20, 2026. This list is followed in order. `memo.md` and `plan.md` are the specification;
neither is edited. An item is done only when its "done when" line is met and the evidence is a
file in the repository.

## Rules that hold for every item

1. Each item names the line of `plan.md` it serves. Work that serves no line is not started.
2. No new mechanism, baseline, misuse case or claim is added. If an item seems to need one,
   it stops and is put to Takumi.
3. A prediction is written before any run. A result that differs from it is kept and reported.
4. Every number comes from a script in `evaluation/` and a file in `results/`.
5. Each result states its setting: one process or TLS, scripted or real model, run or derived.
6. Nothing is called done, complete or passing without the output that shows it.
7. No report prose, no commit, no licence file, no edit to `memo.md` or `plan.md`.
8. Outcomes are reported case by case: refused, credited, caught afterwards, missed, cannot be
   posed. No single headline count.

## Required by the plan

| # | Item | Plan line | Done when |
| --- | --- | --- | --- |
| 1 | Fresh-environment check | Task 1.1; "steps to reproduce every reported result" | A copy of the project in an empty directory, with no environment and no vendored code, runs `setup.sh` to a pass, and every scripted result file regenerates with the same table cells. Stated as same machine, not a separate one |
| 2 | Time added per agent with real models | Measured: "time added per agent, measured end to end with real models" | The real-model cast is run with one, two and three forwarding agents, our design and as shipped, and the added time per agent is reported with its spread |
| 3 | Repeat the real-model run | Measured: "repeated runs" | A second 60-request run exists beside the first and both are reported |
| 4 | Trade-offs as findings | "Trade-offs (required by Area 02)" | One document covers privacy, usability, deployment and accountability from what the code does and what was measured, including where that differs from the plan's wording |
| 5 | Accurate status | "State the limits plainly"; "say which results come from real agents and which from simulation" | `docs/status-against-plan.md` says "implemented, with these acceptance gaps" where a done-when line is not met, and the README carries no figure the results contradict |

## Recommended checks that support a claim we make

| # | Item | Claim it supports | Done when |
| --- | --- | --- | --- |
| 6 | Reply substitution against our own design | The comparison with the guidelines baseline, which already has this case | The case is run against our configurations with a prediction written first |
| 7 | The guidelines baseline's refusals over TLS | That the main comparison holds outside one process | A small set of refusal cases is run against the baseline as separate processes over TLS |

## Not done, by decision

| Item | Why |
| --- | --- |
| Collusion cases against the guidelines baseline | Outside the plan. The comparative collusion claim is dropped instead |
| The unexplained timing in the cancellation run (about 36 ms for an uncancelled request there) | Looked at only if it enters a reported number |
| Third plan as code | The plan allows design only |
| More misuse cases or baselines | Outside the plan |

## Waiting on Takumi

| Decision | Until decided |
| --- | --- |
| TLS-only comparison: the plan says "Run"; cases that need an attacker on the wire are derived | They stay labelled as derived analysis; nothing further is built |
| Agents not based on NLIP's sample agents (task 1.2) | Kept as they are, recorded as an acceptance gap |
| The memo's "under 1 ms" figure | The measured figures are reported; the memo is not edited |
