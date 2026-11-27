# nlip-trail

nlip-trail is a proposed extension to NLIP (ECMA-430) for chains of agents that rewrite and forward a user's request. It carries the user's signed original, each forwarding agent's signed note of what it received and sent, and the service's signed receipt; the service checks the declared history before it acts, and the user's app checks it when the reply returns.

It is built on UIUC's [NLIP security framework](https://github.com/systemsecurity-uiuc/NLIP-security-extensions) for the SafeOSE '27 hackathon, Area 02. NLIP has not adopted it. The [report](acmart-primary/report.pdf) gives the design and its evaluation.

## Review in three steps

1. Set up. Install Git, curl, tar, rsync and Node 22 or newer on macOS or Linux, then run:

   ```sh
   ./setup.sh
   ```

   Setup installs Python 3.12 and the recorded dependencies and runs 813 tests in about 10 minutes.

2. Run the demo:

   ```sh
   .venv/bin/python -m nlip_trail.demo
   ```

   One request goes from Alice through two agents in two organisations. The output shows what she signed, each agent's note, 1 service action and the receipt her app verified. Three more steps follow: a request with no credential is refused with 0 service actions, an agent adds an order, and a key is revoked. The agents are scripted, no AI model is needed, and the run takes about 30 seconds.

3. Reproduce a result. A row that names a file under `results/` rewrites that file. Run the rows one at a time.

   | Result in the report | Command | Output |
   | --- | --- | --- |
   | Table 1, misuse cases | `.venv/bin/python src/evaluation/run_plan_table.py` | `results/plan_cases.md` |
   | Matched audit | `.venv/bin/python src/evaluation/run_audit_comparison.py` | `results/audit_comparison.md` |
   | Message bytes, audit bytes and request time | `.venv/bin/python src/evaluation/run_audit_comparison.py` and `.venv/bin/python src/evaluation/run_guidelines.py` | `results/audit_comparison.md` and `results/guidelines.md` |
   | Lifecycle steps | `.venv/bin/python src/evaluation/run_third_plan.py NEW_LABEL` | `results/third_plan.*`, with a copy under `results/verification/NEW_LABEL/`. The reproduction guide shows how to run it in a disposable copy. |
   | 38 fault checks | `PYTHONPATH=src .venv/bin/python src/evaluation/run_fault_checks.py` | 38 results as JSON on standard output |
   | Revocation window | `.venv/bin/python src/evaluation/run_enforcement.py` | `results/enforcement.md` |
   | Cancellation | `.venv/bin/python src/evaluation/run_timings.py` | `results/timings.md` |
   | Reference-stack run | `./src/interop/setup_reference.sh` then `.venv/bin/python src/interop/run_interop.py` | `results/interop.md` |
   | 348 conformance vectors | `.venv/bin/python src/conformance/v1/check_static.py` and `node src/conformance/independent-node/check.mjs` | verdicts on standard output |
   | RQ1 observations | `.venv/bin/python -m pytest src/tests/test_upstream_issues.py` | test output |

Two results need a local model and are outside the three steps. Both need Ollama and qwen3.5:9b.

| Result in the report | Command | Output |
| --- | --- | --- |
| Request time with a model | `.venv/bin/python src/evaluation/run_models.py --plan 2 --rounds 2` | `results/models_repeated.md` |
| Time per forwarding agent with a model | `.venv/bin/python src/evaluation/run_per_agent.py --rounds 2` | `results/per_agent.md` |

The [reproduction guide](docs/reproduction.md) lists the individual server commands and every other recorded run.

## For NLIP implementers

- [Acceptance rules](docs/acceptance-rules.md): which organisations and keys a party accepts.
- [348 conformance vectors](src/conformance/v1/): the steps for checking a whole message, and how to run the vectors.
- [A second checker](src/conformance/independent-node/): written for Node, with only Node built-ins.
- [Relays on NLIP's reference implementation](src/interop/): 7 live scenarios with NLIP's reference server and client.

## Limits

The extension adds no new cryptography. It records only agents that sign, and a signed rewrite can still change what the user meant. It supports a single forwarding chain, and every run used one machine.

## Files

- `src/nlip_trail/`: the implementation, demo and comparison designs.
- `src/tests/`: Python tests.
- `src/evaluation/`: scripts that produce the results.
- `src/conformance/`: shared vectors and the independent Node checker.
- `docs/`: designs, comparisons and verification records.
- `results/`: reported measurements.
- `acmart-primary/`: the report.
- `archive/`: earlier runs, reviews and source snapshots.

## Status and limits

This is an engineering demonstration. It does not establish research novelty or
extra attribution security over signed HTTP with retained logs. Signatures do not
prove that a rewrite is correct or reveal an agent that left no record. The
implementation supports a single forwarding chain.

## Licence

The code is released under the [Apache License 2.0](LICENSE); `acmart-primary/LICENSE` covers the report template and `src/nlip_trail/third_party/LICENSE-nlip_soln` covers the adapted sample-agent file.
