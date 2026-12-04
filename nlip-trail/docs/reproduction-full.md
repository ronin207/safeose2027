# Running and reproducing the results (full record)

The short guide is [reproduction.md](reproduction.md). This file keeps every recorded run, the disposable-copy procedure for the lifecycle run, and the historical records.

Run these commands from the repository root, after `./setup.sh`.
The short introduction is in [README.md](../README.md).
The reported numbers reproduce on the current repository snapshot (the submission commit); the host and fresh-VM lifecycle, fault and audit runs cited in the report are retained under `archive/verification/` and labelled as frozen, not re-executed by these commands.

## Setup files

Keep `pyproject.toml` and `uv.lock`: the first defines the package and dependencies;
the second records the resolved dependency versions used by `setup.sh`.
`.python-version` selects Python 3.12. The same minor-version requirement is in
`pyproject.toml`, but the source-inventory and fresh-VM scripts also read this file.
It is optional for selecting Python once the project requirement is known; removing
it from this repository also requires updating those readers and their evidence.

The local `.venv/`, caches and generated package metadata are disposable and ignored
by Git. They are not substitutes for the setup files.

## Run individual processes

```bash
.venv/bin/python -m nlip_trail.deploy provision demo-state
```

```bash
.venv/bin/python -m nlip_trail.deploy serve demo-state service
```

```bash
.venv/bin/python -m nlip_trail.deploy serve demo-state gobetween
```

```bash
.venv/bin/python -m nlip_trail.deploy serve demo-state assistant
```

```bash
.venv/bin/python -m nlip_trail.deploy ask demo-state "Order 2 boxes of A4 paper for the Tokyo office."
```

For the second plan, provision with `--plan 2` and also start the two login servers, each in
its own terminal, before the agents:

```bash
.venv/bin/python -m nlip_trail.deploy provision demo-state --plan 2
```

```bash
.venv/bin/python -m nlip_trail.deploy serve-login demo-state orga
```

```bash
.venv/bin/python -m nlip_trail.deploy serve-login demo-state orgb
```

```bash
.venv/bin/python -m nlip_trail.deploy revoke demo-state gobetween
```

After `revoke`, the service stops acting on the go-between's requests within the remembered
time. The same revocation can be made in nlip-iam's admin page under "Agent keys".

Each `serve` runs in its own terminal. Add `--rewriter ollama --model qwen3.5:9b` to the assistant
and the go-between to have a local model write each agent's request (needs Ollama). Add
`--fault swap-after-signing` to the go-between to see the service refuse a request whose bytes
changed after the note was signed. Add `--mode shipped` to every command to run the same cast
with no extension.

## Results in the report

Each row is one result in the report. A row that names a file under `results/` rewrites that file. Run the rows one at a time.

| Result in the report | Command | Output |
| --- | --- | --- |
| Ten misuse cases (Section 5.1) | `.venv/bin/python src/evaluation/run_plan_table.py` | `results/plan_cases.md` |
| Matched audit: which agent each design names for an added sentence | `.venv/bin/python src/evaluation/run_audit_comparison.py` | `results/audit_comparison.md` |
| Message bytes, audit bytes and request time | `.venv/bin/python src/evaluation/run_audit_comparison.py` and `.venv/bin/python src/evaluation/run_guidelines.py` | `results/audit_comparison.md` and `results/guidelines.md` |
| Lifecycle steps: enrolment, rotation, revocation and recovery | `.venv/bin/python src/evaluation/run_third_plan.py NEW_LABEL` | `results/third_plan.*`, with a copy under `results/verification/NEW_LABEL/`. A later section shows how to run it in a disposable copy. |
| 38 fault checks | `PYTHONPATH=src .venv/bin/python src/evaluation/run_fault_checks.py` | 38 results as JSON on standard output |
| Revocation window: how long a revoked key stays usable | `.venv/bin/python src/evaluation/run_enforcement.py` | `results/enforcement.md` |
| Cancellation | `.venv/bin/python src/evaluation/run_timings.py` | `results/timings.md` |
| Audit from the client's records alone (Section 5.1) | `.venv/bin/python src/evaluation/run_client_only_audit.py` | `results/client_only_audit.md` |
| Reply lost after the service acted (Section 5.1) | `.venv/bin/python src/evaluation/run_lost_reply.py` | `results/lost_reply.md` |
| Live run with NLIP's reference implementation | `./src/interop/setup_reference.sh` then `.venv/bin/python src/interop/run_interop.py` | `results/interop.md` |
| 348 conformance vectors | `.venv/bin/python src/conformance/v1/check_static.py` and `node src/conformance/independent-node/check.mjs` | verdicts on standard output |
| Session takeover in UIUC's unmodified code (Section 5.1) and a second observation not in the report | `.venv/bin/python -m pytest src/tests/test_upstream_issues.py` | test output |
| Session-key retirement after rotation (Section 5.2, Appendix A): the replaced key is refused on the session while still cached as good, with no flip-flop | `.venv/bin/python -m pytest src/tests/test_lifecycle.py -k old_key_is_dropped` | test output |

Two results need a local model. Both need Ollama and qwen3.5:9b.

| Result in the report | Command | Output |
| --- | --- | --- |
| Request time with a model | `.venv/bin/python src/evaluation/run_models.py --plan 2 --rounds 2` | `results/models_repeated.md` |
| Time per forwarding agent with a model | `.venv/bin/python src/evaluation/run_per_agent.py --rounds 2` | `results/per_agent.md` |

## All recorded runs

The local-model demo needs Ollama running with `qwen3.5:9b` pulled. In part 3,
the assistant uses the model but the go-between's added order is scripted.
The demo prints to the terminal; it does not overwrite the saved output below.
Runtime, wording and actions after revocation can differ between runs.

| Result | Command | Output |
| --- | --- | --- |
| Four-part demo with a local model and a scripted attack step | `.venv/bin/python -m nlip_trail.demo --model qwen3.5:9b` | Standard output; [saved 29 November run](../results/demo_model.md) |
| Misuse table, bytes, time per check | `.venv/bin/python src/evaluation/run_scripted.py` | `results/scripted.md` |
| Real-model runs, first plan, 12 requests (what the models wrote; timing superseded by the repeated run below) | `.venv/bin/python src/evaluation/run_models.py` | `results/models.md`, `results/models.json` |
| Real-model runs, second plan, 12 requests (timing superseded by the repeated run below) | `.venv/bin/python src/evaluation/run_models.py --plan 2` | `results/models_plan2.md`, `results/models_plan2.json` |
| Second plan: misuse table with login servers and the comparison design, login-server calls, time over TLS, revocation delay | `.venv/bin/python src/evaluation/run_second_plan.py` | `results/second_plan.md` |
| Selected guidelines profile: service-local misuse cases, login-server calls, time over TLS | `.venv/bin/python src/evaluation/run_guidelines.py` | `results/guidelines.md` |
| Bearer-token baseline; historical derived transport columns | `.venv/bin/python src/evaluation/run_bearer_tls.py` | `results/bearer_tls.md` |
| TLS-only baseline, actual wire and endpoint attacks | `.venv/bin/python src/evaluation/run_tls_only.py` | `results/tls_only.md`, `results/tls_only.json` |
| Time for a cancellation and a withdrawal of trust to take effect | `.venv/bin/python src/evaluation/run_timings.py` | `results/timings.md` |
| First expected refusal before any service action after revocation, cancellation or trust withdrawal | `.venv/bin/python src/evaluation/run_enforcement.py` | `results/enforcement.md`, `results/enforcement.json` |
| The plan's ten misuse cases against every compared design | `.venv/bin/python src/evaluation/run_plan_table.py` | `results/plan_cases.md` |
| Time added with real models (24 requests per cast at 2 rounds) | `.venv/bin/python src/evaluation/run_models.py --plan 2 --rounds 2` | `results/models_repeated.md` |
| Time added per forwarding agent with a real model (24 requests per cast at each chain length, 2 rounds) | `.venv/bin/python src/evaluation/run_per_agent.py --rounds 2` | `results/per_agent.md` |
| Reply substitution against every design | `.venv/bin/python src/evaluation/run_reply_cases.py` | `results/reply_cases.md` |
| The guidelines baseline's refusals over TLS | `.venv/bin/python src/evaluation/run_baseline_tls.py` | `results/baseline_tls.md` |
| Deployed later audit after real expiry and revocation | `.venv/bin/python src/evaluation/run_later_audit.py` | `results/later_audit.md` |
| Matched disclosed-evidence audit comparison | `.venv/bin/python src/evaluation/run_audit_comparison.py` | `results/audit_comparison.md` |
| Setup and results from an empty directory | `src/evaluation/fresh_check.sh EMPTY_DIR` | `results/fresh_check.md` |
| Two issues in UIUC's unmodified code | `.venv/bin/python -m pytest src/tests/test_upstream_issues.py` | test output |
| Selective disclosure and six adoption stages, scripted and local model | `.venv/bin/python src/evaluation/run_capabilities.py --model qwen3.5:9b` | `results/capabilities.json`, `.md` |
| Disclosure bytes at varying path/context sizes | `.venv/bin/python src/evaluation/run_capability_bytes.py` | `results/capability_bytes.json`, `.md` |
| Direct TLS endpoint/context observations and receiver downgrade controls | `.venv/bin/python src/evaluation/run_disclosure_observation.py --model qwen3.5:9b` | `results/disclosure_observation.json`, `.md` |
| Warmed, paired privacy timing | `.venv/bin/python src/evaluation/run_privacy_timing.py --rounds 5` | `results/privacy_timing.json`, `.md` |
| Optional: fresh local Ubuntu VM setup. Needs Lima on macOS ARM64. | `bash src/evaluation/fresh_vm_check.sh` | `results/fresh_vm.md`, verification logs |
| Frozen scripted evaluation with exit codes and source hashes | `.venv/bin/python src/evaluation/run_reproduction.py --label local-scripted --context "Describe the actual machine arrangement"` | `results/verification/local-scripted/` |
| Current model campaign (24 requests per cast/chain; 20 privacy pairs) | `.venv/bin/python src/evaluation/run_reproduction.py --models --label local-models --context "Describe the actual model and server arrangement"` | `results/verification/local-models/` |
| Third-plan lifecycle, rotation costs and renewal timings, no model | `.venv/bin/python src/evaluation/run_third_plan.py NEW_LABEL` | `results/third_plan.md`, `.json`, and copies under `results/verification/NEW_LABEL/` |
| Static conformance, Python and independent Node implementations | `.venv/bin/python src/conformance/v1/check_static.py` and `node src/conformance/independent-node/check.mjs` | stdout; 348 expected verdicts per checker |

Use a new verification label for every run; an existing label is refused to preserve evidence.
Run timing campaigns sequentially. The completed VM used fresh guest agents/login servers
and the existing host Ollama model over a localhost SSH tunnel; model weights were not
installed afresh. Receipts record this boundary.

## Reproduce the third-plan results

The retained host run's rotation counts (2, 2, 1), delays (7.81, 7.76, 6.90 seconds) and renewal
median (13.8 ms, 20 samples) come from the host run begun at 2026-11-24 06:48:23 UTC
(15:48:23 JST), retained in
`archive/verification/host-run/third_plan.md` and `.json`.
The matching top-level `results/third_plan.*` files are convenient copies, not permanent
run identifiers. Fresh-VM results are separately retained in
`archive/verification/fresh-vm-run/vm-third_plan.*`.
Timings and the number of actions during the cache interval can vary between runs.

Use a disposable copy so the evaluation cannot overwrite the retained top-level results.
From the repository root, with `rsync` available, create the copy:

```bash
set -e
repro_dir="$(mktemp -d "${TMPDIR:-/tmp}/safeose-third-plan.XXXXXX")"
rsync -a --exclude='.git/' --exclude='.venv/' --exclude='.tools/' \
  --exclude='vendor/' --exclude='__pycache__/' --exclude='.pytest_cache/' \
  ./ "$repro_dir/"
cd "$repro_dir"
```

Keep the retained result fixtures in the copy: some tests read them. A new directory on
the same host is an isolated rerun, not a fresh-environment reproduction. For a fresh
reproduction, use a new macOS/Linux machine or Ubuntu VM, copy the repository without
its environment/vendor caches, and run the following there. The recorded guest was
Ubuntu 24.04.5 ARM64 with no host mounts. It installed Node 22.14.0 separately; Node is
needed for the independent checker and is not installed by `setup.sh`.

```bash
set -e
run_label="third-plan-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p results/verification
mkdir "results/verification/$run_label"
./setup.sh --junitxml="results/verification/$run_label/tests.xml" \
  > "results/verification/$run_label/setup-tests.log" 2>&1
.venv/bin/python src/evaluation/run_third_plan.py "$run_label" \
  > "results/verification/$run_label/evaluation.log" 2>&1
.venv/bin/python src/conformance/v1/check_static.py \
  > "results/verification/$run_label/python-conformance.log"
node src/conformance/independent-node/check.mjs \
  > "results/verification/$run_label/node-conformance.json"
node --test src/conformance/independent-node/check.test.mjs \
  > "results/verification/$run_label/node-tests.log"
```

A fresh clone of this snapshot produces 814 passing tests, 87 expected lifecycle steps, 348
matching vectors in each checker and three passing Node tests; the frozen host and VM runs under
`archive/verification/` predate the session-key test and recorded 813. These are separate
commands: `setup.sh` installs the Python environment and runs the non-model test suite;
it does not run the lifecycle evaluation or install/run Node. The lifecycle evaluation
starts and stops its own TLS processes, including the login servers. It needs no model.
Keep the unique run directory, including any failure; do not reuse a label.

The additional 38 fault-injection assertions used in the final review can be rerun in
the disposable copy after setup, separately from those report measurements:

```bash
PYTHONPATH=src .venv/bin/python src/evaluation/run_fault_checks.py \
  > "results/verification/$run_label/atomic-probes.json"
```

### Historical driver and relocated paths

The exact local-VM orchestration is retained in
`archive/verification/host-run/fresh_snapshot.sh`, with the
original commands in the adjacent `commands.txt`. Both describe the 24 November
snapshot, before the repository was reorganised, and are preserved unchanged.
The absolute working-directory path in both files is the repository root (`.`)
on the original host; it is not a path a reviewer needs to create. The driver's macOS ARM64 Lima setup,
source inventory and fixed historical label also belong to that run. Do not
execute it unchanged against the current layout.

When locating files named by those historical commands, use these mappings:

| Historical path | Current location |
| --- | --- |
| `nlip_trail/` | `src/nlip_trail/` |
| `tests/` | `src/tests/` |
| `evaluation/` | `src/evaluation/` |
| `conformance/` | `src/conformance/` |
| `results/verification/2026-11-24-codex-1314-review/` | `archive/verification/host-run/` |
| `results/verification/2026-11-24-codex-1314-fresh/` | `archive/verification/fresh-vm-run/` |
| `results/verification/2026-11-24-codex-third-plan/conformance-first.json` | `archive/verification/first-conformance-pass/conformance-first.json` |

These mappings locate retained inputs and evidence; they are not instructions to
overwrite an archive or to substitute paths throughout the old driver. Current
commands above use `src/` and write new evidence to `results/verification/$run_label`.
They reproduce the third-plan checks in an already provisioned fresh environment,
not the earlier model or first/second-plan campaigns. A new run needs its own label
and source record; it does not renew the historical verification hashes.


## Historical records

The 26 November layout check passed 813 Python tests, 348 vectors in each conformance
checker and three Node tests. The [completion ledger](completion.json) has been
restored unchanged and records historical verification of particular source versions.
It is the historical completion record from 24 November and is expected to report stale
entries against the current tree.
Its gate can remain failing when source or evidence has changed, or evidence is omitted
from the checkout; no hashes were refreshed to make it pass. Those records do not certify
the current checkout. See [results/](../results/) for measurements and the
[run register](run-register.md) for historical attempts and the variation run's
exclusion from the report.
