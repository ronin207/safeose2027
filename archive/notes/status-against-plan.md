# Status against the memo and the plan

Nov 20, 2026. For discussion. Nothing in `memo.md` or `plan.md` has been edited.

Updated after the checklist in `docs/checklist.md` was worked through. Every number below
comes from a script in `evaluation/` and a file in `results/`. All 437 automated tests pass.
There is no report, no licence file, no git repository and no video.

"Implemented" below means built and tested. Where a task's own done-when line is not fully
met, the gap is named.

## 1. Against the memo

### 1.1 Issues

| Memo issue | What we have on it |
| --- | --- |
| A sender can state its own name; UIUC's code never records who sent a request | Reproduced: over real TLS a client with no credential had its request acted on (`results/bearer_tls.md`) |
| The login token works for whoever holds it; session taken over with a copied session code | Reproduced on UIUC's unmodified code (`tests/test_upstream_issues.py`) and over real TLS |
| Nothing marks a message as new | Reproduced: a resent message is acted on in NLIP as shipped |
| Identity is checked only at the first agent | Shown: as shipped, the service's record names no sender, user or agent |
| Each agent's model rewrites the request, so the user's words are lost | Shown with a real local model: all 60 requests were reworded on the way |
| No way to find keys; no issuing, renewing, cancelling or recovering them | Read in ECMA-434 (whole standard) and ECMA-430 (token and security clauses only): neither defines these |

### 1.2 Proposal

| Memo proposal | State |
| --- | --- |
| Login tokens usable only by their owner; refuse resent messages | Built and tested |
| The user's app signs her exact words before any model restates them | Built and tested |
| Each forwarding agent adds a signed note of what it received, sent and changed | Built and tested |
| The service checks the user's signature and the whole trail before acting; the user's app checks the trail on the reply | Built and tested |
| Each agent publishes its keys; the login server issues, renews, cancels and recovers them, and can cancel a single request | Publishing, issuing by an administrator, revoking and cancelling a request are built. Renewing and recovering are design only |

### 1.3 Benefits

| Memo benefit | State |
| --- | --- |
| Addresses what Area 02 lists | Identity across organisations, discovery, authentication between users and agents: built. Lifecycle: issuance, expiry, revocation built; rotation and recovery design only. Trade-offs: written from the code and measurements in `docs/trade-offs.md` |
| Uses NLIP's message format and UIUC's hooks, no format change | Holds. The guidelines' own recommended design cannot do this: its credentials are HTTP headers, which UIUC's hooks never receive |
| "Each check took under 1 ms" | **No longer holds.** Largest single check 1.73 ms; about 7 ms per request in one process, scripted. With a real model over TLS: 27 and 91 ms per request in two runs on the current code, and 49 ms per forwarding agent in one run (95% interval 6 to 92) |
| Gives later behaviour checks a reliable record | Not tested. Nothing consumes the record yet |

### 1.4 Plans and recommendation

The memo recommends the second plan as target with the first as fallback. Both are built. The
third is written as a draft design.

## 2. Against the plan

### 2.1 Submission requirements

| Item | State |
| --- | --- |
| Report | Stopped at your instruction. None exists |
| Code repository | Code, setup script and reproduction scripts exist. No git repository, no licence file |
| Demo | Runs by hand with several commands. No single command, no recorded run |
| Video | Not started |

### 2.2 First plan

| # | Task | State |
| --- | --- | --- |
| 1.1 | Pin the environment in one setup script | Implemented, with an acceptance gap. A copy in an empty directory, without environment or vendored code, passes setup and regenerates all 215 table rows identically (`results/fresh_check.md`). It was the same machine, not a separate one |
| 1.2 | Demo cast as separate servers, based on NLIP's sample agents, scripted and real-model modes | Implemented, with an acceptance gap. Four processes over TLS, both modes. **Not based on the sample agents** (see question 1) |
| 1.3 | Forwarding agent | Done |
| 1.4 | Carry the trail through real agent code | Done: honest run accepted, swapped request refused, honest run completes with real models |
| 1.5 | Tie tokens to the sender's key and sessions to the caller | Done: the takeover fails, honest sessions work |
| 1.6 | Refuse resent messages, including the first | Done |
| 1.7 | Check the whole trail before acting | Done |
| 1.8 | User's app check on the reply, with the service's signed summary | Done |
| 1.9 | Identities and trusted keys set up by hand | Done |

The decision gate of 22 November was passed on 19 November without a formal check with you.

### 2.3 Second plan

| # | Task | State |
| --- | --- | --- |
| 2.1 | One page of acceptance rules, agreed before coding | Done: `docs/acceptance-rules.md`, with the four defaults you accepted |
| 2.2 | Login servers sign keys; agents publish them; unsigned keys refused | Done, over TLS with NLIP's login server |
| 2.3 | Login server reports whether a key is still valid | Done |
| 2.4 | Enforce revocation, withdrawal of trust and cancellation; record how long each takes | Done. Revocation: a revoked agent's last action was 6.0 s after the revoke command returned with a 10 s memory, and 0.1 s with a 2 s memory. Withdrawal: next request. Cancellation: works only until the service asks, under 10 ms with scripted agents |

### 2.4 Third plan

| # | Task | State |
| --- | --- | --- |
| 3.1 to 3.4 | Enrolment, renewal and rotation, recovery, shared tests | Not built, as the plan allows. Draft design in `docs/third-plan-design.md`. The mechanisms in it are my proposals and need your review |

### 2.5 Evaluation: the deciding question

The plan asks whether the forwarding notes add anything over sender-bound tokens and signed
requests used as the guidelines recommend, and says to report it if they add nothing.

The ten cases, one by one (`results/plan_cases.md`; one process, scripted agents):

| Plan's case | Guidelines baseline (either signature) | Ours |
| --- | --- | --- |
| 1 Someone poses as the user | refused | refused |
| 2 A stolen login token is used | refused | refused |
| 3 A go-between poses as the agent behind it | refused | refused |
| 4 An agent that signs nothing rewrites the request | missed | refused |
| 5 A note is removed | acted on, credited to the go-between | refused |
| 6 The first message is sent again | refused | refused |
| 7 A copy is sent to a different agent | refused | refused |
| 8 A forwarding agent's note is removed from the trail | cannot be posed: it has no trail | acted on, caught by the user's app afterwards |
| 9 A revoked agent keeps sending | refused | refused, when the receiver has no remembered status for it |
| 10 An agent widens the request | missed | acted on, credited to the agent, when one agent changed the text |

- Cases 4 and 10 are closed by carrying the user's signed request, not by the notes alone:
  our configuration without notes already shows the change. What the notes add is refusing
  an unsigned rewrite before the action and naming the agent, and naming works only when a
  single agent changed the text. With a real model every request was reworded at both agents.
- Case 8 exists only because we return a trail. It is not a case the baseline fails.
- Ours is not faster: about 1 ms slower per request over TLS with scripted agents, and slower
  to stop a revoked agent.
- Against signed delegation ancestry, by analysis: equivalent evidence for the forwarding path.

### 2.6 Evaluation: the ten misuse cases

Done as listed: `results/plan_cases.md`. We also ran 15 further cases and 4 collusion cases,
which the plan did not ask for. Two of the further cases are reply substitution, run against
every design including ours (`results/reply_cases.md`).

### 2.7 Evaluation: compared against

| Plan row | How the plan says | What was done |
| --- | --- | --- |
| DPoP and signed requests (RFC 9421), as the guidelines recommend | Run | Run, in one process and over TLS, with RFC 9421 and with the detached signature the guidelines name. Seven of its refusals also run over TLS (`results/baseline_tls.md`) |
| Signed delegation ancestry | By analysis | By analysis: `docs/analysis-delegation-ancestry.md` |
| NLIP's code as shipped | Run | Run |
| TLS on each connection | Run | **Partly.** Three cases run over real TLS; cases needing an attacker on the wire are derived |
| Bearer token in NLIP's token field | Run | Run |
| OAuth Transaction Tokens | Run if time allows, otherwise analysis | By analysis: `docs/analysis-transaction-tokens.md` |

### 2.8 Evaluation: measured

| Plan item | State |
| --- | --- |
| Each misuse case: refused, credited or missed | Done |
| Honest rewrites: false refusals | 0 of 60 with a real model |
| Bytes added per message and per agent | Done: about 2.1 KB with one forwarding agent, 14.7 KB with sixteen |
| Time added per agent, end to end with real models | 49 ms per forwarding agent (95% interval 6 to 92), from one run with one, two and three agents (`results/per_agent.md`). Confounded: longer chains are slower, so more remembered statuses lapse between requests |
| Time from cancelling a key or a request to the first refusal | Done |
| Repeated runs | Five runs for the TLS timings. Two real-model runs of 60 requests on the current code: 91 ms (47 to 136) and 27 ms (-80 to +135) added per request. They do not agree to within their intervals' width, so the figure is not pinned down |

### 2.9 Evaluation: trade-offs required by Area 02

Written in `docs/trade-offs.md` from what the code does and what was measured. No trade-off
was studied with people. Two of the plan's lines do not hold as worded:

- Privacy: the plan says each agent receives only the user's sentences it needs. Every agent
  receives her whole original message.
- Deployment: the plan says agents can adopt it one at a time. Every party on a path must run
  it in the same configuration.

### 2.10 Things to be careful of

| Plan point | State |
| --- | --- |
| Do not claim the idea is new | Kept. The ancestry analysis says the path evidence is equivalent |
| Credit ARC and DPoP | Recorded in the README |
| Do not say NLIP has no authentication | Kept |
| Report overhead end to end with real models | Measured, not pinned down: 27 to 91 ms on a 1.5 to 2.1 s request; 49 ms per agent in one run |
| State the limits plainly | Recorded in the README and the test files |
| Say which results are real agents and which simulation | Each result file says so |
| Single chain only; no split requests | Kept. An agent refuses to send a second onward request |
| Model never sees signatures; trail not in echoed fields | Kept |
| Encrypted connections in the demo | Kept |
| Scope: no access-control decisions, no content blocking | Kept |

### 2.11 The plan's own open questions

All five are still open: licence approval, authors, local or hosted models (only local used so
far), single chain or branches (single chain so far), and anything for the research track.

## 2.12 A defect found and fixed on 20 November

The fresh-environment check failed at first because an honest request was refused. A
remembered key status could expire between being judged fresh and being read. A test that
steps a request across the expiry showed 5 refusals in 120. Statuses are now fetched again
about a second before they expire. Earlier runs had not hit it, so "no false refusals" was
true of those runs and not of the design. The 60-request real-model runs after the fix: 180
requests across three chain lengths and 60 more with two agents, all accepted.

## 3. Where I departed from the plan

| Departure | Why | Reversible |
| --- | --- | --- |
| Agents not based on NLIP's sample agents | The samples import a library without security hooks and cannot load under UIUC's | Yes |
| TLS-only comparison partly derived | TLS cannot be attacked in the test network | No better option found |
| Added a strengthened token chain, collusion cases and extra misuse cases | To make the comparison harder for our own design | Yes: can be removed or kept apart |
| Remembered key statuses are asked again from 9 seconds, not 10 | The fix for the refused honest request. It changes the effect of agreed rule D in `docs/acceptance-rules.md`, which I have not edited | Yes |
| Added reply-substitution case 15c and ran it against the baselines too | Case 15b did not reach the check it was meant to test | Yes |
| Added a third forwarding agent to the demo, for timing only | The plan asks for time added per agent, which needs more than one chain length | Yes |
| In the RFC 9421 baseline, a reply's signature covers its request | The RFC allows it; neither the plan nor the guidelines ask for it | Yes |
| Rebuilt the 17 November prototype | It was not on disk | No |
| Started the report early | Your "Move to report"; removed again at your instruction | Done |

## 4. Read depth of the sources used

| Source | Measured depth |
| --- | --- |
| ECMA-434 | Whole standard read as converted text; the reading ledger does not count that channel and shows title only |
| ECMA-430 | Clauses 6.2 and 7 only |
| NLIP security guidelines, commit `3ea9103` | Sections 3.3, 3.5, 4.1, 4.2, 4.9 and the ID-5 card |
| RFC 8693 | Section 4.1 only |
| RFC 9421 | Sections 2.3 to 2.5 and the Ed25519 example; RFC 9530 not read |
| Transaction Tokens draft -11 | Sections 1, 3 to 9.2.3, 12, parts of 13, and 14 |
| arXiv:2608.30387v1 (delegation ancestry) | Ledger: partial. I opened the whole converted text this week; the ledger counted part of it |

## 5. Questions before proceeding

Each is a decision of yours. I will not act on any of them until you answer.

**Following the plan as written**

1. **Agents (task 1.2).** Keep ours and state the departure, rebase onto NLIP's sample agents
   (which means leaving UIUC's framework), or attach our extension to UIUC's own example
   agents, which I have not read yet?
2. **TLS-only comparison.** The plan says "Run". Is the mix of three real-TLS runs and derived
   cells acceptable, or do you want a different way to run it?
3. **RFC 9421 reply binding.** Keep the choice I made, or remove it so the baseline does only
   what the plan and the guidelines name?
4. **Work the plan did not ask for.** Keep the strengthened token chain, the collusion cases
   and the 14 extra cases in the repository as a separate extension, or remove them?
5. **Third plan.** Is a written design enough, as the plan allows, and will you review the
   draft, or do you want any part built?

**Where the facts differ from the approved text**

6. **"Each check took under 1 ms."** The measurements contradict it. How do you want it
   worded?
7. **The deciding question.** The plan says to report it if the notes add little. Is the
   summary in section 2.5 the statement you want reported?

**What "evaluation complete" means**

8. The checklist in `docs/checklist.md` is worked through. Is anything else needed before the
   report restarts, for example a check on a separate machine, or the trade-offs studied with
   people?
9. Left not run, by the checklist: the collusion cases against the guidelines baseline, and
   the session takeover over TLS. One timing in the cancellation run is still unexplained
   (about 36 ms for an uncancelled request there, against about 25 ms elsewhere) and is not
   used in any reported result. Leave these as listed?

**Submission items in the plan**

10. May I create the git repository and make commits? Nothing has been committed.
11. Licence: has approval from Vulcan/AIFT been asked for, and which licence?
12. Authors and affiliations for the report.
13. Demo: is one command that starts all servers still what you want, with a recorded run as
    backup?
14. The plan's remaining open questions: local models only, single chain only, and whether
    anything goes to the research track.
