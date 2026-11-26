# nlip-trail

Identity and authentication for chains of NLIP agents, built as one security extension on
UIUC's NLIP security framework (commit `a93b66c`). SafeOSE '27 hackathon, Area 02.

Status on 20 November 2026:

- First plan (tasks 1.1 to 1.9): implemented and tested.
- Second plan: tasks 2.2 to 2.4 implemented and tested, in one process and as six processes over
  TLS with NLIP's development login server (nlip-iam, commit `7b9fa9c`) extended by our agent-key
  app. The acceptance rules (task 2.1) are agreed and written in `docs/acceptance-rules.md`; the
  code reads them from a file per party.
- Third plan (automated enrolment, renewal, rotation, recovery, shared tests): not built;
  written as design in `docs/third-plan-design.md`.
- The ten misuse cases listed in `plan.md`, against every design the plan compares, are in
  `results/plan_cases.md`. The other result files hold the cases we added.
- Comparison designs, in the plan's order:
  - Sender-bound tokens and signed requests as NLIP's guidelines recommend: built as
    `nlip_trail/wire.py` with DPoP and, for the signature, both RFC 9421 (the plan's wording)
    and detached JWS (the guidelines' wording). Run in one process and as six processes over
    TLS (`results/guidelines.md`).
  - Signed delegation ancestry: by analysis (`docs/analysis-delegation-ancestry.md`).
  - NLIP as shipped: run.
  - TLS on each connection: derived for cases that need an attacker on the wire, run over real
    TLS for the cases an endpoint can pose (`results/bearer_tls.md`).
  - Bearer token in NLIP's authentication-token field: built as `nlip_trail/bearer.py` and run.
  - OAuth Transaction Tokens: by analysis (`docs/analysis-transaction-tokens.md`).
  - Not in the plan: a strengthened token chain (`nlip_trail/actor.py`), one process only.
- Agents: the plan says to base them on NLIP's sample agents (`nlip_soln`, commit `170ec1a`).
  Those are written for the `nlip_server` library (commit `acdbfc1`), which has no security
  hooks, while our extension needs UIUC's framework. Ours are written on UIUC's framework and
  follow the sample chat agent's pattern (take the text, ask a local Ollama model, reply with
  text). No sample-agent code is reused. Whether to rebase is undecided.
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

## Set up and test

Needs [uv](https://docs.astral.sh/uv/) and git. Python 3.12 and every dependency are pinned in
`uv.lock`.

```bash
./setup.sh
```

This installs the environment and runs every test that needs no AI model, including the tests
that start four processes over TLS on localhost.

## Run the demo by hand

```bash
uv run python -m nlip_trail.deploy provision demo-state
```

```bash
uv run python -m nlip_trail.deploy serve demo-state service
```

```bash
uv run python -m nlip_trail.deploy serve demo-state gobetween
```

```bash
uv run python -m nlip_trail.deploy serve demo-state assistant
```

```bash
uv run python -m nlip_trail.deploy ask demo-state "Order 2 boxes of A4 paper for the Tokyo office."
```

For the second plan, provision with `--plan 2` and also start the two login servers, each in
its own terminal, before the agents:

```bash
uv run python -m nlip_trail.deploy provision demo-state --plan 2
```

```bash
uv run python -m nlip_trail.deploy serve-login demo-state orga
```

```bash
uv run python -m nlip_trail.deploy serve-login demo-state orgb
```

```bash
uv run python -m nlip_trail.deploy revoke demo-state gobetween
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
| Misuse table, bytes, time per check | `uv run python evaluation/run_scripted.py` | `results/scripted.md` |
| Real-model runs, first plan, 12 requests (what the models wrote; timing superseded by the 60-request run) | `uv run python evaluation/run_models.py` | `results/models.md`, `results/models.json` |
| Real-model runs, second plan, 12 requests (timing superseded by the 60-request run) | `uv run python evaluation/run_models.py --plan 2` | `results/models_plan2.md`, `results/models_plan2.json` |
| Second plan: misuse table with login servers and the comparison design, login-server calls, time over TLS, revocation delay | `uv run python evaluation/run_second_plan.py` | `results/second_plan.md` |
| NLIP's guidelines as written: misuse cases, login-server calls, time over TLS | `uv run python evaluation/run_guidelines.py` | `results/guidelines.md` |
| Bearer-token baseline and TLS-only column | `uv run python evaluation/run_bearer_tls.py` | `results/bearer_tls.md` |
| Time for a cancellation and a withdrawal of trust to take effect | `uv run python evaluation/run_timings.py` | `results/timings.md` |
| The plan's ten misuse cases against every compared design | `uv run python evaluation/run_plan_table.py` | `results/plan_cases.md` |
| Time added with real models, 60 requests | `uv run python evaluation/run_models.py --plan 2 --rounds 5` | `results/models_repeated.md` |
| Time added per forwarding agent with a real model; second 60-request run | `uv run python evaluation/run_per_agent.py` | `results/per_agent.md` |
| Reply substitution against every design | `uv run python evaluation/run_reply_cases.py` | `results/reply_cases.md` |
| The guidelines baseline's refusals over TLS | `uv run python evaluation/run_baseline_tls.py` | `results/baseline_tls.md` |
| Setup and results from an empty directory | `evaluation/fresh_check.sh EMPTY_DIR` | `results/fresh_check.md` |
| Two issues in UIUC's unmodified code | `uv run pytest tests/test_upstream_issues.py` | test output |

## Layout

| Path | Contents |
| --- | --- |
| `memo.md`, `plan.md` | The approved memo and the plan this repository follows |
| `nlip_trail/core.py` | The five signed objects and their checks; no network, no hooks |
| `nlip_trail/extension.py` | The UIUC security extension: four hook positions |
| `nlip_trail/agents.py` | Alice's app, the forwarding agent, the acting service |
| `nlip_trail/testbed.py` | The cast on an in-process network an attacker controls |
| `nlip_trail/misuse.py` | Misuse cases against every configuration, with predictions written first |
| `nlip_trail/login.py` | The login server's logic and each party's client for it |
| `nlip_trail/iam_app/`, `iam_settings.py` | The same logic added to NLIP's login server (Django) |
| `nlip_trail/actor.py` | The comparison design: login-server tokens with an actor chain |
| `nlip_trail/wire.py`, `misuse_wire.py` | Baseline: NLIP's guidelines as written, in HTTP headers, and its misuse cases |
| `nlip_trail/bearer.py`, `misuse_bearer.py` | Baseline: a bearer token in the NLIP message, its misuse cases, and the derived TLS-only column |
| `nlip_trail/deploy.py` | Key and TLS setup, servers, login servers, Alice's command-line app |
| `docs/acceptance-rules.md` | Rules for accepting another organisation's keys (task 2.1) |
| `docs/third-plan-design.md` | The third plan, as design only |
| `docs/trade-offs.md` | Privacy, usability, deployment and accountability, as built and measured |
| `docs/analysis-transaction-tokens.md` | OAuth Transaction Tokens, compared by analysis |
| `docs/analysis-delegation-ancestry.md` | Signed delegation ancestry, compared by analysis |
| `tests/` | Misuse table, field-by-field mutation, timing, upstream issues, network |
| `evaluation/` | Scripts that produce every number in `results/` |
| `results/` | The output of those scripts, as generated |
| `setup.sh` | Installs the pinned environment, fetches NLIP's login server, runs the tests |

## What an accepted request guarantees, and what it does not

Accepted by the acting service means: the sender held the key its organisation's login server
vouched for; the message was for this service, was not altered and was not seen before; the
session belongs to that sender; Alice's signature covers her original message; every note is
signed by a key from a trusted organisation and each note links to the one before it.

It does not mean a rewrite was correct. A note records hashes and a changed flag. When several
agents reword the request, as models do, the flags are all true, and naming the agent that
added something needs the text each agent sent, checked against the hash in its note
(`tests/test_audit.py`). An agent that hands the work to a helper and signs the
result itself hides the helper; signatures cannot show it. Agents that share keys can sign any
trail they like. Which agents may forward for which users, and which service may act, are
authorisation questions and are not decided here. Requests that split across several agents are
refused by an honest agent and not detected if a dishonest one does it. Every agent on the path
receives Alice's whole original message and her identity. A server still creates a session
before the sender is authenticated, so unauthenticated traffic can push out idle sessions.

Second plan, in addition: a revoked key keeps working for as long as a "good" answer is
remembered. An answer is remembered for 10 seconds by default and asked again from 9 seconds
on, so in practice a revoked key works for up to about 9 seconds; if that early question fails,
the still-valid answer is dropped and requests are refused. The acting service needs the user's login server for every
request, because it asks about cancellation each time; if that server is down, nothing is acted
on. A login server's own key is fetched once over TLS and kept; replacing it, and every other
part of renewal and recovery, is the third plan. The demo's TLS authority is created by the
setup command and handed to every party.

## What the comparison shows so far

The comparison design is login-server tokens with an actor chain (RFC 8693), which NLIP's
guidelines recommend, carrying the user's signed request as well (`actor+origin`) and
strengthened beyond the RFC as listed in `nlip_trail/actor.py`. One process, scripted agents.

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

- Cancelling one request works only until the acting service asks about it, just before it
  acts. A cancellation sent with the request was refused in 20 of 20 trials, one sent 5 ms
  later in 19 of 20, and one sent 10 ms or more later in none: the request had been acted on.
  Nothing undoes an action. The cancel call itself took a median 9.3 ms. With real models each
  agent takes about half a second, so the window would be longer; that was not measured.
- Withdrawing trust in an organisation by editing the service's rules file: in three trials no
  request was acted on after the file was written, and the next request was refused (about
  70 ms later, which is the gap between requests in the test).

### NLIP's guidelines as recommended

`nlip_trail/wire.py`: DPoP-bound tokens by token exchange with an actor claim, a signature on
every message, replay memory, and each conversation token bound to its sender. The signature is
run two ways: HTTP Message Signatures (RFC 9421, `wire9421`), which `plan.md` names, and a
detached JWS (`wire+bind`), which the guidelines name. `wire` leaves the conversation-token
binding out. Scripted agents; misuse cases in one process, timings as six processes over TLS.

- All 72 cells matched predictions written before they were run. Most follow from how the
  baseline is built, so the table confirms the build more than it tests anything.
- With either signature it refuses the forged, stolen, resent, misdirected and altered
  messages, a revoked agent's next request, and the session takeover, and it names the
  go-between when the go-between drops the assistant from the path.
- It misses, with either signature:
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
  Over TLS with scripted agents, median of five runs of 40 requests: 23.7 ms (RFC 9421) and
  23.6 ms (detached JWS) per request against 24.6 ms for our full design (run medians 23.2 to
  23.8 against 24.5 to 24.9). The baseline was about 1 ms faster in each of four sets of
  runs; in one of those sets the run medians overlapped. One token request took 3.9 ms.
- Revocation: a revoked forwarding agent is refused on its next request; ours acts until the
  remembered answer expires. A revoked user keeps working in both, in the baseline for up to
  the token's 10 minutes.
- Seven of its refusals were also run as separate processes over TLS, with both signature
  forms, and all were refused for the predicted reason (`results/baseline_tls.md`).
- Not run against this baseline: the four collusion cases, and the session takeover over TLS.

See `results/guidelines.md`.

### Time added with real models

Our full design beside NLIP as shipped, as separate processes over TLS, a local model
(`qwen3.5:9b`) rewording at every agent. Each run sends the same 60 honest requests to both
casts in alternating order and compares pairs where both casts' models wrote the same text.

- No honest request was refused in any of these runs: 60 of 60 with two agents
  (`results/models_repeated.md`), and 60 of 60 at each of one, two and three agents
  (`results/per_agent.md`).
- Added time per request with two agents is not pinned down. Two runs on the current code gave
  91 ms (95% interval 47 to 136) and 27 ms (-80 to +135). An earlier run, before the fix to
  status expiry and no longer on disk, gave 83 ms (39 to 127). The request itself takes 1.5 to
  2.1 s, and one model call varies by more than the effect.
- Per forwarding agent: with one, two and three agents the added time was 44, 91 and 143 ms,
  a slope of 49 ms per agent (95% interval 6 to 92). This is one run, and it is more than the
  10 to 40 ms predicted. It is also confounded: longer chains make each request slower, so
  more remembered key statuses lapse between requests and more login-server questions are
  asked. That effect was not separated from the cost of the longer trail.
- A second measure from timers inside our hooks, which includes login-server waits and leaves
  out the cost of larger messages: 37.0 ms per request summed over all parties in the latest
  two-agent run, 5.6 ms per forwarding agent, and 20.9 ms for the largest hook, the acting
  service's check on arrival. In the per-agent run the timers gave 4.8, 9.8 and 25.8 ms per
  agent at one, two and three agents.
- All of these are more than the 7 ms measured in one process with scripted agents.

### Bearer token and TLS only

Two weaker baselines from `plan.md`. Every cell was predicted and follows from how each is
built. The bearer column is run; the two TLS columns are derived, not run, by marking each case
whose attacker must sit between two honest parties as prevented by the transport. That holds
only if every hop checks certificates and nothing in between ends the encryption.

| Column | Refused | Prevented by TLS | Missed | Cannot be posed |
| --- | --- | --- | --- | --- |
| Bearer token, no encryption (run) | 6 | 0 | 16 | 2 |
| Bearer token over TLS (derived; what the standards require) | 5 | 7 | 10 | 2 |
| TLS only, NLIP as shipped (derived) | 0 | 7 | 14 | 3 |

- Bearer token (`nlip_trail/bearer.py`): a login-server token in the authentication-token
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
