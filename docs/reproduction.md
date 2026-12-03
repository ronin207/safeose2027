# Reproducing the results

Run every command from the repository root. The full record of all runs, including historical ones, is in [reproduction-full.md](reproduction-full.md).

## 1. Set up

```bash
./setup.sh
```

This creates `.venv/` with Python 3.12 and runs the test suite. No AI model is needed for anything below unless a row says so.

## 2. Run the demo

```bash
.venv/bin/python -m nlip_trail.demo
```

One command starts two login servers, two forwarding agents and the service over TLS, runs four steps as the user Alice, and stops everything. It takes about 30 seconds and exits with 0 only if every step did what it says.

1. An honest request: what Alice signed, each agent's note, and the receipt her app verified.
2. A client with no credential: refused, with 0 service actions.
3. A forwarding agent that adds an order of its own: the service acts, and the signed notes name the agents that changed the text.
4. That agent's key is revoked: the service refuses its next request once the remembered key status runs out.

To have a local model write each agent's request, install Ollama, pull `qwen3.5:9b`, and add `--model qwen3.5:9b`. A saved run is in [results/demo_model.md](../results/demo_model.md).

## 3. Reproduce the numbers in the report

Each command rewrites the file named beside it. Run them one at a time; timing runs must not overlap.

RQ1, checks and evidence:

| Result | Command | Output |
| --- | --- | --- |
| Ten misuse cases | `.venv/bin/python src/evaluation/run_plan_table.py` | `results/plan_cases.md` |
| Which agent each configuration names for an added sentence | `.venv/bin/python src/evaluation/run_audit_comparison.py` | `results/audit_comparison.md` |
| Audit from the client's records alone | `.venv/bin/python src/evaluation/run_client_only_audit.py` | `results/client_only_audit.md` |
| Reply lost after the service acted | `.venv/bin/python src/evaluation/run_lost_reply.py` | `results/lost_reply.md` |
| Session takeover in UIUC's unmodified framework | `.venv/bin/python -m pytest src/tests/test_upstream_issues.py` | test output |

RQ2, operation and cost:

| Result | Command | Output |
| --- | --- | --- |
| Message bytes, audit bytes and request time | `.venv/bin/python src/evaluation/run_audit_comparison.py` and `.venv/bin/python src/evaluation/run_guidelines.py` | `results/audit_comparison.md` and `results/guidelines.md` |
| 87 lifecycle steps (enrollment, rotation, revocation, recovery) | `.venv/bin/python src/evaluation/run_third_plan.py NEW_LABEL` | `results/third_plan.md`, copy under `results/verification/NEW_LABEL/` |
| 38 fault checks | `PYTHONPATH=src .venv/bin/python src/evaluation/run_fault_checks.py` | JSON on standard output |
| How long a revoked key stays usable | `.venv/bin/python src/evaluation/run_enforcement.py` | `results/enforcement.md` |
| Old key refused on a session after rotation | `.venv/bin/python -m pytest src/tests/test_lifecycle.py -k old_key_is_dropped` | test output |
| Cancellation | `.venv/bin/python src/evaluation/run_timings.py` | `results/timings.md` |
| Request time with a model (needs Ollama and `qwen3.5:9b`) | `.venv/bin/python src/evaluation/run_models.py --plan 2 --rounds 2` | `results/models_repeated.md` |
| Time per forwarding agent with a model (same needs) | `.venv/bin/python src/evaluation/run_per_agent.py --rounds 2` | `results/per_agent.md` |

Implementation checks:

| Result | Command | Output |
| --- | --- | --- |
| 348 test vectors, two independent checkers (the second needs Node 22) | `.venv/bin/python src/conformance/v1/check_static.py` and `node src/conformance/independent-node/check.mjs` | verdicts on standard output |
| Live run with NLIP's reference implementation | `./src/interop/setup_reference.sh` then `.venv/bin/python src/interop/run_interop.py` | `results/interop.md` |

`NEW_LABEL` is any name not used before; an existing label is refused so that earlier evidence is not overwritten. Timings vary between runs and machines. The host and virtual-machine runs the report cites are kept unchanged under `archive/verification/`.
