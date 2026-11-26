# nlip-trail

Identity and authentication for chains of NLIP agents, built as one security extension on
UIUC's NLIP security framework (commit `a93b66c`). SafeOSE '27 hackathon, Area 02.

Retained verification on 24 November 2026: the first and second plans, evaluation and all four
third-plan tasks are implemented and verified within their recorded scope.
This is an engineering entry; a research problem or novel security advantage has
not been established. Criteria and pinned evidence are in `docs/completion.json`.
See `archive/reviews/codex-third-plan-1314-review.md` for final third-plan verification and
`docs/research-completion.md` for the retained earlier evidence.

Repository layout, 26 November: implementation, tests, evaluation scripts and shared
conformance tests live under `src/`. `memo.md` and `plan.md` remain at the root,
byte-for-byte unchanged. Historical runs and completed reviews are under `archive/`.
See [archive/README.md](archive/README.md) for old-path mappings. The relocation
also changes executable readers; historical verification hashes are preserved and
remain stale where source has changed. This is not a new acceptance verification.
The relocated tree passed all 813 Python tests, both 348-vector conformance
checkers and three Node tests. Details: [layout verification](archive/maintenance/2026-11-26-layout/README.md).

```text
safeose/
├── memo.md, plan.md         approved scope and acceptance conditions
├── README.md, AGENTS.md, STATE.md
├── pyproject.toml, uv.lock, setup.sh
├── src/
│   ├── nlip_trail/         implementation and supporting demo/baseline code
│   ├── tests/             Python tests
│   ├── evaluation/        evaluation and reproduction scripts
│   ├── conformance/       shared vectors and independent Node checker
│   └── vendor/            pinned login-server checkout (setup-generated)
├── docs/                  current designs, ledger and report reviews
├── results/               reported tables/data; new labelled runs go here
├── acmart-primary/        paper and ACM template
└── archive/               past evidence, completed reviews and move records
```

Python module commands are unchanged, for example `python -m nlip_trail.deploy`.
Run `uv sync --frozen` after moving an existing checkout so the editable install
points at `src/`. Run `uv run pytest -q -m "not model"` for the Python suite.
The optional variation scripts now live in `src/evaluation/variation/`; they still
write new output to `results/variation/`. No new variation run is part of this move.

- First plan (tasks 1.1 to 1.9): completed within the recorded scope.
  The retained 22 November snapshot passed all 699 tests in a fresh Ubuntu VM on this Mac. All fifteen
  scripted evaluations and four local-model commands exited zero on unchanged source.
  The scripted wrapper retains a nonzero comparison against old tables: eight call-count
  rows changed by one for the service's own status check; 232 other rows were unchanged.
  The original failure and explicit review remain preserved, alongside earlier failures.
  The completion ledger is `docs/completion.json`; run
  `python3 src/evaluation/check_completion.py` to check for unverified criteria or changed evidence.
  This bookkeeping check is not a security proof and does not replace review or tests.
- Second plan: tasks 2.2 to 2.4 implemented and tested, in one process and as six processes over
  TLS with NLIP's development login server (nlip-iam, commit `7b9fa9c`) extended by our agent-key
  app. The acceptance rules (task 2.1) are agreed and written in `docs/acceptance-rules.md`; the
  code reads them from a file per party.
- Scope, revised by Takumi on 24 November: the report, confirmed author names and
  affiliations, and preparation of the open-source repository are in scope and pending.
  Demo recording and video remain out. Licence creation, commits, publishing and
  submission await Takumi's decision. The memo's dated corrections and their originals
  are retained; the plan and acceptance rules are unchanged.
- Third plan (automated enrolment, renewal, rotation, expiry, recovery, shared tests):
  tasks 3.1–3.4 verified. The final host and fresh Ubuntu VM each passed 813 tests,
  87/87 lifecycle steps and 348/348 vectors in both checkers. The VM ran on this Mac;
  this is not separate-hardware or independent-operator replication. See
  `docs/third-plan-design.md` and the reproduction instructions below.
- The engineering gate still reports stale historical pins. They have not been refreshed
  to force a pass. Report/repository readiness is tracked separately under
  `submission_requirements` in the ledger; the existing engineering gate does not check
  that list. A successful engineering check alone would not establish submission readiness.
- The ten misuse cases listed in `plan.md`, against every design the plan compares, are in
  `results/plan_cases.md`. The other result files hold the cases we added.
- Comparison designs, in the plan's order:
  - Selected sender-bound-token and signed-request profile from NLIP's guidelines: built as
    `src/nlip_trail/wire.py` with DPoP and, for the signature, both RFC 9421 (the plan's wording)
    and detached JWS (the guidelines' wording). Run in one process and as six processes over
    TLS (`results/guidelines.md`).
  - Signed delegation ancestry: by analysis (`docs/analysis-delegation-ancestry.md`).
  - NLIP as shipped: run.
  - TLS on each connection: run with a TCP relay and endpoint attacks over real TLS,
    with certificate verification (`results/tls_only.md`). Cases without a corresponding
    token or note are explicitly unexecuted; endpoint and wire replay are distinguished.
  - Bearer token in NLIP's authentication-token field: built as `src/nlip_trail/bearer.py` and run.
  - OAuth Transaction Tokens: by analysis (`docs/analysis-transaction-tokens.md`).
  - Not in the plan: a strengthened token chain (`src/nlip_trail/actor.py`), one process only.
- Agents: the plan says to base them on NLIP's sample agents (`nlip_soln`, commit `170ec1a`).
  Those are written for the `nlip_server` library (commit `acdbfc1`), which has no security
  hooks, while our extension needs UIUC's framework. The current adaptation reuses the sample
  model client in `src/nlip_trail/third_party/nlip_soln_genai.py`, retaining UIUC's server hooks.
  Its provenance and Apache licence are included beside that file. Scripted TLS tests and
  the model campaigns exercise the adaptation through the complete forwarding path.
- No licence file has been added.

## What it does

When Alice's app sends a request through an assistant in her organisation and a go-between in
another organisation to the service that acts on it:

- every NLIP message carries a credential signed by the sender's organisation and a one-time
  proof, signed with the sender's key, for that receiver and that exact message;
- each server ties a session to the sender that opened it, and refuses a message it has seen;
- Alice's app signs her exact message before any model restates it;
- each agent that passes the request on signs a note: whom it received from, the hash of what it
  received, the hash of what it sent, to whom, and whether the two differ;
- the acting service checks every link from Alice's signature to itself before it acts, and
  returns a signed receipt of the trail it verified and the content it acted on;
- Alice's app checks the receipt and the returned trail, and shows the path and who changed the
  text.

With the second plan switched on, nobody is handed anyone else's key. Each party is told the
address of each trusted organisation's login server and its own rules. It fetches the login
server's key, asks a server "who are you?" before sending to it, asks the login server whether
a key is still good (remembered for up to 10 seconds, and asked again about a second before
that), and the acting service asks the user's login
server whether the request was cancelled.

All checks run in UIUC's ingress and egress hooks. The agent's handler and model never see the
signatures. One line inside each forwarding agent (`trail.link`) connects the request it received
to the request it sends, because UIUC's hooks do not cover what happens inside an agent.

## Draft trade-off capabilities

Takumi selected implementation of both capabilities on 21 November. `--mode privacy` seals
the exact original to the acting service and gives each forwarding agent only its configured
context plus the shared task. `--mode compat` supports staged deployment through explicitly
configured legacy routes; partial paths report lesser assurance, and full requests refuse a
legacy gap. See `docs/privacy-design.md` and `docs/adoption-design.md` for configuration,
security boundaries and test evidence. Neither mode adds a request-time cryptographic prompt.
The disclosure policy belongs to a fixed workflow template, not an AI classifier.

## Set up and test

Needs git, curl and tar on macOS or Linux. The setup script uses uv 0.13.5; if absent, it
downloads the official release into `.tools/` and verifies its pinned SHA-256 checksum.
Python 3.12 and every dependency are pinned in `.python-version` and `uv.lock`.

```bash
./setup.sh
```

This installs the environment and runs every test that needs no AI model, including the tests
that start four processes over TLS on localhost.

## Run the research testbed

One command provisions the second-plan cast, starts its servers, checks the expected
outcomes and stops the processes. A failing or interrupted run retains its logs.

```bash
.venv/bin/python -m nlip_trail.demo
```

This is an executable research check, not a video or presentation deliverable. For manual
experiments, the individual commands are below.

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

## Reproduce the reported results

| Result | Command | Output |
| --- | --- | --- |
| Misuse table, bytes, time per check | `.venv/bin/python src/evaluation/run_scripted.py` | `results/scripted.md` |
| Real-model runs, first plan, 12 requests (what the models wrote; timing superseded by the 60-request run) | `.venv/bin/python src/evaluation/run_models.py` | `results/models.md`, `results/models.json` |
| Real-model runs, second plan, 12 requests (timing superseded by the 60-request run) | `.venv/bin/python src/evaluation/run_models.py --plan 2` | `results/models_plan2.md`, `results/models_plan2.json` |
| Second plan: misuse table with login servers and the comparison design, login-server calls, time over TLS, revocation delay | `.venv/bin/python src/evaluation/run_second_plan.py` | `results/second_plan.md` |
| Selected guidelines profile: service-local misuse cases, login-server calls, time over TLS | `.venv/bin/python src/evaluation/run_guidelines.py` | `results/guidelines.md` |
| Bearer-token baseline; historical derived transport columns | `.venv/bin/python src/evaluation/run_bearer_tls.py` | `results/bearer_tls.md` |
| TLS-only baseline, actual wire and endpoint attacks | `.venv/bin/python src/evaluation/run_tls_only.py` | `results/tls_only.md`, `results/tls_only.json` |
| Time for a cancellation and a withdrawal of trust to take effect | `.venv/bin/python src/evaluation/run_timings.py` | `results/timings.md` |
| First expected refusal before any service action after revocation, cancellation or trust withdrawal | `.venv/bin/python src/evaluation/run_enforcement.py` | `results/enforcement.md`, `results/enforcement.json` |
| The plan's ten misuse cases against every compared design | `.venv/bin/python src/evaluation/run_plan_table.py` | `results/plan_cases.md` |
| Time added with real models (60 requests at 5 rounds) | `.venv/bin/python src/evaluation/run_models.py --plan 2 --rounds 5` | `results/models_repeated.md` |
| Time added per forwarding agent with a real model (60 requests at default 5 rounds) | `.venv/bin/python src/evaluation/run_per_agent.py` | `results/per_agent.md` |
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
| Fresh local Ubuntu VM setup, macOS ARM64 | `bash src/evaluation/fresh_vm_check.sh` | `results/fresh_vm.md`, verification logs |
| Frozen scripted evaluation with exit codes and source hashes | `.venv/bin/python src/evaluation/run_reproduction.py --label local-scripted --context "Describe the actual machine arrangement"` | `results/verification/local-scripted/` |
| Current model campaign (24 requests per cast/chain; 20 privacy pairs) | `.venv/bin/python src/evaluation/run_reproduction.py --models --label local-models --context "Describe the actual model and server arrangement"` | `results/verification/local-models/` |
| Third-plan lifecycle, rotation costs and renewal timings, no model | `.venv/bin/python src/evaluation/run_third_plan.py NEW_LABEL` | `results/third_plan.md`, `.json`, and copies under `results/verification/NEW_LABEL/` |
| Static conformance, Python and independent Node implementations | `.venv/bin/python src/conformance/v1/check_static.py` and `node src/conformance/independent-node/check.mjs` | stdout; 348 expected verdicts per checker |

Use a new verification label for every run; an existing label is refused to preserve evidence.
Run timing campaigns sequentially. The completed VM used fresh guest agents/login servers
and the existing host Ollama model over a localhost SSH tunnel; model weights were not
installed afresh. Receipts record this boundary.

## Reproduce the third-plan results

The report's rotation counts (2, 2, 1), delays (7.81, 7.76, 6.90 seconds) and renewal
median (13.8 ms, 20 samples) come from the host run begun at 2026-11-24 06:48:23 UTC
(15:48:23 JST), retained in
`archive/verification/2026-11-24-codex-1314-review/third_plan.md` and `.json`.
The matching top-level `results/third_plan.*` files are convenient copies, not permanent
run identifiers. Fresh-VM results are separately retained in
`archive/verification/2026-11-24-codex-1314-fresh/vm-third_plan.*`.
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

The reviewed snapshot produced 813 passing tests, 87 expected lifecycle steps, 348
matching vectors in each checker and three passing Node tests. These are separate
commands: `setup.sh` installs the Python environment and runs the non-model test suite;
it does not run the lifecycle evaluation or install/run Node. The lifecycle evaluation
starts and stops its own TLS processes, including the login servers. It needs no model.
Keep the unique run directory, including any failure; do not reuse a label.

The additional 38 fault-injection assertions used in the final review can be rerun in
the disposable copy after setup, separately from those report measurements:

```bash
PYTHONPATH=src .venv/bin/python \
  archive/verification/2026-11-24-codex-1314-review/atomic_probes.py \
  > "results/verification/$run_label/atomic-probes.json"
```

The exact local-VM orchestration is retained in
`archive/verification/2026-11-24-codex-1314-review/fresh_snapshot.sh`; its absolute
host path and macOS ARM64 Lima setup describe that run, not a portable entry point.
The commands above reproduce the third-plan checks in an already provisioned fresh
environment. They do not rerun the earlier model or first/second-plan campaigns.

## Layout

| Path | Contents |
| --- | --- |
| `memo.md`, `plan.md` | The approved memo and the plan this repository follows |
| `src/nlip_trail/core.py` | The five signed objects and their checks; no network, no hooks |
| `src/nlip_trail/extension.py` | The UIUC security extension: four hook positions |
| `src/nlip_trail/audit_store.py`, `audit.py` | Normal-path durable retention and independent offline verification |
| `src/nlip_trail/wire_audit.py` | Signed HTTP audit journals and their offline verifier |
| `src/nlip_trail/agents.py` | Alice's app, the forwarding agent, the acting service |
| `src/nlip_trail/testbed.py` | The cast on an in-process network an attacker controls |
| `src/nlip_trail/misuse.py` | Misuse cases against every configuration, with predictions written first |
| `src/nlip_trail/login.py` | The login server's logic and each party's client for it |
| `src/nlip_trail/iam_app/`, `iam_settings.py` | The same logic added to NLIP's login server (Django) |
| `src/nlip_trail/actor.py` | The comparison design: login-server tokens with an actor chain |
| `src/nlip_trail/wire.py`, `misuse_wire.py` | Selected HTTP authentication profile from NLIP's guidelines and its service-local misuse cases |
| `src/nlip_trail/bearer.py`, `misuse_bearer.py` | Baseline: a bearer token in the NLIP message, its misuse cases, and the derived TLS-only column |
| `src/nlip_trail/deploy.py` | Key and TLS setup, servers, login servers, Alice's command-line app |
| `docs/acceptance-rules.md` | Rules for accepting another organisation's keys (task 2.1) |
| `docs/third-plan-design.md` | Implemented third-plan policies, verification and remaining limits |
| `docs/trade-offs.md` | Privacy, usability, deployment and accountability, as built and measured |
| `docs/analysis-transaction-tokens.md` | OAuth Transaction Tokens, compared by analysis |
| `docs/analysis-delegation-ancestry.md` | Signed delegation ancestry, compared by analysis |
| `src/tests/` | Misuse table, field-by-field mutation, timing, upstream issues, network |
| `src/evaluation/` | Evaluation and reproduction scripts; tests and conformance runners also produce retained results |
| `results/` | Reported measurements and new labelled runs |
| `archive/` | Historical verification runs, source snapshots, completed reviews and move records |
| `setup.sh` | Installs the pinned environment, fetches NLIP's login server, runs the tests |

## What an accepted request guarantees, and what it does not

Accepted by the acting service means: the sender held the key its organisation's login server
vouched for; the message was for this service, was not altered and was not seen before; the
session belongs to that sender; Alice's signature covers her original message; every note is
signed by a key from a trusted organisation and each note links to the one before it.

It does not mean a rewrite was correct. A note records hashes and a changed flag. When several
agents reword the request, as models do, the flags are all true, and naming the agent that
added something needs the text each agent sent, checked against the hash in its note
(`src/tests/test_audit.py`). An agent that hands the work to a helper and signs the
result itself hides the helper; signatures cannot show it. Normal deployments now retain
signed evidence and exact intermediate content for the offline verifier described in
`docs/later-audit.md`. Agents that share keys can sign any
trail they like. Which agents may forward for which users, and which service may act, are
authorisation questions and are not decided here. Requests that split across several agents are
refused by an honest agent and not detected if a dishonest one does it. Every agent on the path
receives Alice's whole original message and her identity in basic `full` mode. Selective
disclosure (`privacy` mode) restricts plaintext to the configured recipients. A server still creates a session
before the sender is authenticated, so unauthenticated traffic can push out idle sessions.

Second plan, in addition: a revoked key keeps working for as long as a "good" answer is
remembered. An answer is remembered for 10 seconds by default and asked again from 9 seconds
on. If an early refresh encounters a transport failure, the still-valid answer remains usable
only until its original expiry; an explicit revoked or invalid response is refused. This
preserves the agreed ten-second bound rather than extending it. The acting service needs the user's login server for every
request, because it asks about cancellation each time; if that server is down, nothing is acted
on. A login server's own key is fetched once over TLS and kept; replacing it, and every other
part of renewal and recovery, is the third plan. The demo's TLS authority is created by the
setup command and handed to every party.

## What the comparison shows so far

The comparison design is login-server tokens with an actor chain (RFC 8693), which NLIP's
guidelines recommend, carrying the user's signed request as well (`actor+origin`) and
strengthened beyond the RFC as listed in `src/nlip_trail/actor.py`. One process, scripted agents.

With honest login servers the two designs give the same outcome on every misuse case except:

- the full trail names the agent that changed the text when only one agent changed it; when
  several reword, as models do, neither names it without the agents' own texts;
- the full trail refuses a trail with a missing note, which is true by construction;
- an agent revoked while its request is in flight is refused by the full trail only if the
  service has no remembered answer for that agent; with one remembered, both designs act.

Where the token chain does better: a revoked agent is refused on its very next request, because
it must ask its login server for a token each time. The trail keeps accepting it until the
remembered answer expires (10 seconds by default).

Where the trail does better: with the cancellation check off it keeps working when login
servers are unreachable, until the remembered answers expire, and it asks no login server per
request. With the cancellation check on it asks once per request and stops when the user's login
server is unreachable. The token chain asks once per sender, three calls per request in the
demo cast, and stops at once when a login server is down. And when one organisation's login
server colludes with its own agent, that single-issuer token chain can drop another
organisation's agent from the path; the trail refuses, since each agent signs its own link.
The delegation-ancestry paper cited in `plan.md` (arXiv:2608.30387v1, read as converted text)
already has both organisations sign each link, so a hidden agent is caught there too. This is
not a claim over existing designs.

See `results/second_plan.md`.

### Cancellation and withdrawal of trust

Our full design, six processes over TLS, scripted agents (`results/timings.md`).

- Cancellation prevents an action only if it reaches the login server before the service's
  check. The current VM run refused all 20 pre-cancelled requests; in-flight outcomes vary
  with timing and are recorded in `results/timings.md`. Nothing undoes an action.
- The separate first-refusal measurement requires the expected refusal code and no new
  service action. The generated table reports each revocation trial under 10-second and 2-second caches,
  pre-recorded cancellation, and trust withdrawal. Times include request/reply latency
  and polling effects.
  Actions before cached status expires and reply refusals after action are retained, not
  counted as prevention (`results/enforcement.md`, raw JSON alongside).

### Selected profile from NLIP's guidelines

`src/nlip_trail/wire.py`: DPoP-bound tokens by token exchange with an actor claim, a signature on
every message, replay memory, and each conversation token bound to its sender. The signature is
run two ways: HTTP Message Signatures (RFC 9421, `wire9421`), which `plan.md` names, and a
detached JWS (`wire+bind`), which the guidelines name. `wire` leaves the conversation-token
binding out. This is our implementation of selected authentication controls, not full
guidelines conformance or code shipped by NLIP. For a separate comparison with matched
evidence access, it strengthens the guideline's minimum logging by retaining signed
HTTP messages and signing input/output associations; it also propagates trace context.
Scripted agents; misuse cases in one process, timings as six processes over TLS.

- All 72 cells matched predictions written before they were run. Most follow from how the
  baseline is built, so the table confirms the build more than it tests anything.
- With either signature it refuses the forged, stolen, resent, misdirected and altered
  messages, a revoked agent's next request, and the session takeover, and it names the
  go-between when the go-between drops the assistant from the path.
- In the original service-local scoring (which did not inspect external audit logs),
  it misses, with either signature:
  - an agent rewriting or widening the request (04, 10, 10b), which every design that carries
    the user's signed request at least detects;
  - an agent revoked while its request is in flight (09c), which only our full design refuses,
    and only when the service has no remembered answer for that agent;
  - a remembered answer in the same situation (09d) and a hidden helper (12), which every
    design misses, ours included;
  - an agent submitting the same request twice with a second token exchange (06b), which our
    own sender-proof-only configuration also misses.
- A genuine reply to someone else's request handed to Alice (15b) is missed with the detached
  JWS and refused with RFC 9421, because we made the reply signature cover the digest of the
  request it answers. RFC 9421 allows that but does not require it, and neither the plan nor
  the guidelines ask for it. Our design refuses it too, by its audience check. The tie between a reply and its request is
  exercised by a second case, a withheld reply to Alice's own earlier request, which ours and
  the RFC 9421 baseline refuse and the detached-JWS baseline misses (`results/reply_cases.md`).
- The header formats cannot be checked inside UIUC's security hooks at commit `a93b66c`, which
  receive the NLIP message and not the HTTP headers. The baseline is therefore a wrapper around
  the server and a change to how the client posts, and the conversation-token binding needs that
  wrapper to read the NLIP message as well. `hop` and `actor` are the in-message equivalents.
- Cost: 2 login-server calls per later request against our 1 (cancellation check on) or 0.
  Five scripted TLS run medians and their ranges for RFC 9421, detached JWS and the full
  trail are in `results/guidelines.md`, tied to the final campaign receipt. These are local
  observations, not a general efficiency ranking.
- Revocation: a revoked forwarding agent is refused on its next request; ours acts until the
  remembered answer expires. A revoked user keeps working in both, in the baseline for up to
  the token's 10 minutes.
- Seven of its refusals were also run as separate processes over TLS, with both signature
  forms, and all were refused for the predicted reason (`results/baseline_tls.md`).
- Not run against this baseline: the four collusion cases, and the session takeover over TLS.

See `results/guidelines.md` and `docs/baseline-profile.md`. The separate comparison in
`results/audit_comparison.md` tests later attribution with the same parties' disclosed
evidence; it must be read alongside the service-local misuse table.

### Time added with real models

The full trail and shipped-code baseline run as separate processes over TLS, with the local
`qwen3.5:9b` model rewriting each forwarding request. Requests alternate between casts;
paired differences include only pairs with the same final text. Counts, timing intervals and
hook timings are generated in `results/models_repeated.md` and `results/per_agent.md`.

The 21 November pre-capability baseline is preserved with source hashes and raw logs under
`archive/history/2026-11-21-before-privacy-adoption/`. All 60 repeated two-agent requests and
all 60 requests at each of one, two and three agents were accepted. The two-agent paired mean
was +239 ms (95% interval +35 to +444); the per-agent slope was +93 ms (-30 to +216).
These figures precede selective-disclosure and gradual-adoption integration. They do not
verify the new code and do not establish a precise per-agent cost.

Earlier 83 ms, 91 ms and 27 ms two-agent results and the 49 ms per-agent slope remain
historical results, retained in the dated archives. Differences across runs are substantial.
Longer chains also cause more status-cache expiry, so the slope includes that deployment
cost; it is not an isolated cryptographic cost or evidence of a general efficiency advantage.

The current final model run accepted all 24 requests, and all 24 at each of one, two and
three forwarding agents. The per-agent slope was +135 ms (descriptive 95% interval +9 to
+262). The warmed privacy comparison accepted all 20 requests per cast; its paired mean
was +65.5 ms (−21.5 to +152.5). These measurements do not establish a general efficiency advantage.

The new privacy comparison has a different question: what extra work selective disclosure
adds when both casts forward the same common task. Its scripted and local-model results are
in `results/capabilities.md`, `results/privacy_timing.md` and `results/disclosure_observation.md`,
with raw observations and source hashes in their JSON and the final VM receipts.
An incomplete or failed result must not be treated as acceptance evidence.

### Bearer token and TLS only

Two weaker baselines from `plan.md`. The current executed TLS-only comparison is in
`results/tls_only.md` and feeds `results/plan_cases.md`. It includes real encrypted-byte replay,
byte alteration, certificate rejection, endpoint replay and unsigned rewriting. Cases with no
attack object are labelled "cannot be posed". Certificates all name localhost, so a live
connection redirected to another locally trusted agent can succeed; this does not establish
the same result for distinct host names.

The older, broader table below is retained as historical analysis. The bearer column is run;
its two TLS columns are derived, not run, by marking each case
whose attacker must sit between two honest parties as prevented by the transport. That holds
only if every hop checks certificates and nothing in between ends the encryption.

| Column | Refused | Prevented by TLS | Missed | Cannot be posed |
| --- | --- | --- | --- | --- |
| Bearer token, no encryption (run) | 6 | 0 | 16 | 2 |
| Bearer token over TLS (derived; what the standards require) | 5 | 7 | 10 | 2 |
| TLS only, NLIP as shipped (derived) | 0 | 7 | 14 | 3 |

- Bearer token (`src/nlip_trail/bearer.py`): a login-server token in the authentication-token
  submessage of ECMA-430 clause 6.2.2, valid 10 minutes, tied to nothing. This is one reading
  of that clause, which leaves the credential to the end-points; the check that the token
  names its receiver is our addition. Because the token sits in the NLIP message, this
  baseline is an ordinary UIUC security extension. Over TLS it still misses a token someone
  else holds, a session code someone else holds, an agent sending a request twice, and
  everything an agent on the path does to the request.
- Checks over real TLS. Shipped: a client with no credential had its request acted on, and
  with Alice's session code it continued her conversation as turn 2; a client trusting only
  the system's certificate authorities refused to connect; a go-between that added an order
  of its own had it acted on, and the service's record named no sender, user or agent.
  Bearer: a request with no token was
  refused; a request from another client carrying Alice's token was acted on.
- The login server's `token` and `key` operations exist only for these baselines and are
  always served, including when the demo runs our own design.

See `results/bearer_tls.md`.

## Borrowed designs

The sender proof follows DPoP (RFC 9449) and HTTP Message Signatures (RFC 9421), moved inside
the NLIP message because UIUC's hooks see the message and not the HTTP headers. The note chain
follows ARC (RFC 8617). Canonical JSON is JCS (RFC 8785). Signed forwarding records for agents
are an active area; see `plan.md` for the closest work.
