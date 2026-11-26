# Project plan: Area 02 entry

Nov 18, 2026 · @Takumi Otsuka

We build the second plan from the approved memo, with the first plan as the fallback, and submit by Nov 30, 2026 (anywhere on Earth).

## Submission requirements

The hackathon asks for four things, submitted through HotCRP \[1\]. The deadline is 30 November anywhere on Earth; HotCRP closes at 1 December 20:59 Japan time (19:59 Singapore time).

| Item | Requirement |
| --- | --- |
| Report | Up to 5 pages of main content plus up to 2 pages for references and appendix, ACM double-column format. Single-blind: authors' names and affiliations included |
| Code repository | Working implementation, evaluation artifacts, setup and usage instructions, and steps to reproduce every reported result |
| Demo | An end-to-end demonstration reviewers can run; a scaled-down setup or a recorded run if special resources are needed |
| Video | A 3 to 5 minute pitch and demo, recorded and presented by the authors |

Judging weights \[1\]: problem definition 10%, meaningful use of NLIP or related open standards 20%, design and implementation 30%, evaluation 25%, reproducibility and clarity 15%. Evaluation asks for realistic testing, appropriate baselines, efficiency, limitations and evidence.

Awards require releasing the work under a permissive licence such as MIT, Apache 2.0 or BSD. Cash prizes may be limited to US-based participants; certificates go to every winner. Winners are notified on 20 January 2027 and may present at the workshop in Seoul on 22 March 2027.

## Starting point

What exists today is a test prototype written on 17 November: two Python files of about 380 lines on UIUC's NLIP security framework \[2\].

**Built and tested**

- The user's app signs her exact words; each agent adds a signed note of what it received and sent; the acting service checks the user's signature and the last note; the user's app checks the whole trail on the reply.
- 11 test cases behave as designed, including forged notes, removed notes, resent messages, a copy sent to the wrong agent and a widened request.
- Through UIUC's NLIP library over 4 turns, a resent turn was refused and the receiving service's code never saw the trail.
- Each check took 0.3 to 0.5 ms; a request carried about 1.1 KB with one agent and 2.8 KB with 50.
- On UIUC's unmodified code we reproduced two issues: a session taken over with a copied session code, and one-time values resent on every turn (1, 2, 3, then 4 over 4 turns).

**Not built or not tested**

- No AI models: each agent's rewrite is a fixed line of text.
- No network: every party runs in one program.
- No login server: keys are created inside the program.
- No login-token binding, key publication, key status or credential lifecycle.
- The acting service checks only the user's signature and the last note before acting, not the whole trail.
- Only a single chain of agents. When a request was split across two agents, an omitted branch passed the user's check and an honest split failed (test run 18 November).
- The prototype needs UIUC's version of the NLIP library; the version installed with pip lacks the client class it uses.

## Work to do

Each task lists when it counts as done. Tasks are in the order they should be built, riskiest first.

**First plan (the fallback; decision gate on 22 November)**

| # | Task | Done when |
| --- | --- | --- |
| 1.1 | Fix the working environment: pin UIUC's NLIP library commit, Python version and signature library in one setup script | A fresh machine runs all existing tests from the script alone |
| 1.2 | Build the demo cast as separate servers: Alice's app; an assistant agent in organisation A; a go-between server and an acting service in organisation B. Base the agents on NLIP's sample agents \[3\], which use small local AI models through Ollama, and give each agent a scripted mode with fixed requests | Four processes talk over the network, in scripted mode and with a real model writing each agent's request |
| 1.3 | Write the forwarding agent. None of NLIP's sample agents passes a request to another NLIP agent | The assistant agent receives Alice's request and sends its own request on to the go-between |
| 1.4 | Carry the trail through real agent code: the note an agent signs must link the request it received to the request it sends, across the model call | In scripted mode, the service accepts an honest run and refuses a swapped outgoing request; the same honest run completes with real models |
| 1.5 | Tie login tokens to a key held by the sender, and sessions to the authenticated caller | The session takeover from Issues fails; an honest session still works |
| 1.6 | Refuse resent messages, including the first message of a conversation | Every resent message in the tests is refused; a slow honest message within the time window is accepted |
| 1.7 | Check the whole declared trail at the acting service before it acts, not only the last note | A trail with a broken link, or an altered or reordered note, is refused before execution |
| 1.8 | Keep the user's app check on the reply, and have the acting service return a signed summary of the exact trail it verified | The user's app compares the service's signed summary with the notes returned to it, and catches a note left out of the trail the service acted on. This happens after execution, and it cannot reveal an agent that passed the request on unchanged and never added a note |
| 1.9 | Set up identities and trusted keys for both organisations by hand | The demo runs across both organisations with no manual steps beyond the setup script |

**Second plan (the target; 23 to 25 November)**

| # | Task | Done when |
| --- | --- | --- |
| 2.1 | Write the rules for accepting another organisation's keys first, and keep them narrow: which organisations' login servers are trusted, for which agents, and for which kinds of request | One written page agreed before coding 2.2 to 2.4 |
| 2.2 | Each organisation's login server signs its agents' keys; each agent publishes its signed key at a fixed address on its own server. A service accepts a key only if a login server it trusts signed it. Publishing a key alone proves nothing, since anyone can publish a key and claim a name | Organisation B verifies organisation A's notes with no keys copied by hand, and refuses a key that claims to belong to A but was not signed by A's login server |
| 2.3 | Extend NLIP's development login server \[4\] to report whether a key is still valid | A revoked key is reported as revoked |
| 2.4 | Enforce revocation, withdrawal of trust and cancellation of a single request at each service | After each, the next affected request is refused; we record how long that takes |

**Third plan (only if the second is finished early; otherwise written as design)**

| # | Task | Done when |
| --- | --- | --- |
| 3.1 | Automated enrolment and issuance of credentials | A new agent joins without manual key setup |
| 3.2 | Renewal, rotation and expiration | A rotated key keeps working for new requests and old ones expire as stated |
| 3.3 | Authorised recovery | A recovered agent continues, and a fresh key does not erase its earlier refusals |
| 3.4 | Shared tests other NLIP implementations can run | Another implementation can run them without our code |

**Writing and submission (26 to 30 November)**

- Report: problem, design, evaluation, limits, trade-offs; 5 pages plus 2.
- Repository: code, setup script, scripts that reproduce every number in the report, licence file.
- Demo: one command starts all servers; a recorded run as backup.
- Video: 3 to 5 minutes, presented by the authors.

## Evaluation

Two kinds of run, reported separately. Scripted runs with fixed requests show whether each check holds; model behaviour cannot hide a failure there. Runs with real AI models show the trail works through real agents. Every run is reported, including those where our design loses.

**What an accepted action should guarantee**

- The requester and the acting service are authenticated.
- The request is fresh, and its session is bound to the authenticated caller.
- Every note in the declared trail is verified, with no broken link.
- First plan: every key matches the keys configured in advance for each organisation. Second plan: every key is also signed by a login server the service trusts and is reported as not revoked when checked.

It does not guarantee that a rewrite was correct. A note left out of an otherwise consistent trail is found only later, by the user's check. An agent that never recorded itself cannot be found from signatures at all.

**Deciding question.** If sender-bound tokens and signed requests, configured as NLIP's guidelines recommend, give the same guarantees under the same assumptions, we test whether the forwarding notes still add anything: attribution across agents, interoperability or verification cost. If they add nothing, we report that and claim no extra security. Doing better than those protections does not show novelty over signed delegation-ancestry designs \[7\], which already record forwarding history. That comparison stays in the report, by analysis if not run; if such a design gives equivalent evidence at matched assumptions and cost, the report says so.

**Misuse cases (10)**

1. Someone poses as the user.
2. A stolen login token is used.
3. A go-between poses as the agent behind it.
4. An agent that signs nothing rewrites the request.
5. A note is removed.
6. The first message is sent again.
7. A copy is sent to a different agent.
8. A forwarding agent's note is removed from the trail.
9. A revoked agent keeps sending.
10. An agent widens the request beyond the user's words; the test checks that the change is credited to that agent.

**Compared against (6)**

| Design | How it is compared |
| --- | --- |
| Sender-bound tokens (DPoP) \[9\] and signed requests (RFC 9421) \[6\], configured as NLIP's guidelines recommend \[11\] | Run. This is the main comparison: it shows what the forwarding notes add beyond existing protections used correctly |
| Signed delegation ancestry, with both organisations signing each link between them \[7\] | By analysis, under the same assumptions and costs |
| NLIP's code as shipped | Run |
| Encryption (TLS) on each connection | Run |
| Bearer-token authentication carried in NLIP's authentication-token field. ECMA-430 defines the field and leaves what the credential means to the endpoints \[16\] | Run |
| OAuth Transaction Tokens \[5\] | Run if time allows, otherwise by analysis, and the report says which |

**Measured**

- For each misuse case, reported separately: refused, accepted but credited to the agent responsible, or missed.
- Honest rewrites: real models paraphrase requests legitimately; any refusal of these counts as a false refusal. A rewrite must not be refused only because it uses words the user did not.
- Bytes added per message and per agent.
- Time added per agent, measured end to end with real models.
- Time from cancelling a key or a request to the first refusal.
- Repeated runs: timings in our tests varied by about a third between runs.

**Trade-offs (required by Area 02)**

- Privacy: each agent receives only the user's sentences it needs, but every agent learns who the user is, and one request number links the request across agents.
- Usability: the user does nothing extra.
- Deployment: agents can adopt it one at a time, inside NLIP's message format.
- Accountability: each note shows what its signer claimed; it does not by itself decide who is to blame.

## Schedule

| Dates | Work | Checkpoint |
| --- | --- | --- |
| 18 Nov | Memo approved. Task 1.1 | Setup script runs the existing tests |
| 19 to 20 Nov | Tasks 1.2 to 1.4: real agents over the network, trail carried through agent code | An honest real-agent run passes; a swapped request is refused. If this fails, stop and rethink before anything else |
| 21 to 22 Nov | Tasks 1.5 to 1.9 | Decision gate: if the first plan is not complete, drop the second plan and finish the first |
| 23 to 25 Nov | Tasks 2.1 to 2.4 | Second plan complete, or cut back to what works |
| 26 Nov | Evaluation runs | Every number for the report exists in a script |
| 27 to 28 Nov | Report | Full draft within the page limit |
| 29 Nov | Repository, demo command, recorded run, video | A fresh machine reproduces the results |
| 30 Nov | Submit on HotCRP | Submitted a day before HotCRP closes |

## Things to be careful of

**What we claim**

- Do not claim the idea is new. A signed record at each agent appears in at least 10 of 18 papers from 2026 we found and in at least 6 IETF drafts. The closest is the delegation-ancestry paper \[7\], which has both organisations sign each link between them. Our case rests on keeping the user's exact words and refusing resent messages across agents that rewrite the request, inside NLIP, and on how well it fits NLIP.
- Credit what we borrow: the note design follows ARC, the email standard for forwarded mail \[8\]; tokens tied to the sender follow DPoP \[9\].
- Do not say NLIP has no authentication. ECMA-434 requires clients to authenticate the agents they talk to, and the security guidelines recommend tokens tied to the sender, short token lifetimes and token refresh \[10, 11\]. The gaps are in NLIP's message format and code, and in what happens behind a go-between.
- Report overhead measured end to end with real models. Do not repeat "under 0.1% of a model call": it compared our measured check with a model timing from another paper.
- State the limits plainly: the trail shows what each signer claimed, not whether a change was right; a broken link in the trail the acting service sees is caught before it acts; a note left out of that trail while the rest stays consistent is caught only by the user afterwards; an agent that never recorded itself cannot be found from signatures at all.
- Say which results come from real agents and which from simulation.

**Technical traps**

- The riskiest step is carrying the trail through real agent code (task 1.4). If it fails, the design needs rethinking, so it comes first. UIUC's framework covers messages entering and leaving an agent, but not the agent's internal tool calls \[2\], so this link needs our own code inside the agent. The demo must not claim control over anything outside those boundaries.
- Small local models may not call the forwarding step reliably. Keep agent prompts simple and record every run.
- Requests that split across several agents are not supported. NLIP's go-between example sends one request to three agents \[12\], so either build the demo as a single chain or add branch support first. Do not demo a split until the user's check handles it.
- Remove the trail before the model reads the message, and add it back after; the model must never see or alter signatures.
- NLIP makes a receiver return certain fields unchanged, and UIUC's client resends all of them on every turn. Never carry the trail in those fields, and always take the newest one-time value.
- The first message of a conversation has no one-time value yet; it needs its own protection against being resent.
- NLIP's library reserves the name "authorization" where ECMA-430 says "authentication" \[13\]. Use the standard's name and note the mismatch.
- NLIP's reference client connects over plain http \[14\]. Use encrypted connections in the demo.
- Pin library versions: UIUC's NLIP library differs from the one installed with pip.

**Scope**

- Deciding whether an action is allowed belongs to Area 06. Blocking harmful content belongs to Area 03. Keep both out; the payment idea stays in its own tab.

**Submission rules**

- Single-blind: names and affiliations go in the report.
- Keep to 5 pages plus 2 in the ACM template.
- Add a permissive licence (MIT, Apache 2.0 or BSD) to the repository.
- Every number in the report must come from a script in the repository.
- Submit a day early; HotCRP closes at 1 December 20:59 Japan time.

## Open questions

- Does releasing the code under a permissive licence need approval from Vulcan/AIFT?
- Who are the authors on the report?
- Do we use only local models, or also a hosted model if access is available?
- Does the demo stay a single chain, or do we add branch support so the go-between can send to several agents?
- Does anything go to the SafeOSE research-paper track (10 December, 8 pages, double-blind) \[15\]: the payment idea, or accounting for every agent that accepted a request?

## Sources

1. [SafeOSE '27 hackathon page](https://safe-ose.github.io/hackathons.html)
2. [UIUC NLIP security extensions](https://github.com/systemsecurity-uiuc/NLIP-security-extensions)
3. [nlip\_soln, NLIP sample agents](https://github.com/nlip-project/nlip_soln)
4. [nlip-iam, NLIP development login server](https://github.com/nlip-project/nlip-iam)
5. [OAuth Transaction Tokens draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
6. [RFC 9421, HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
7. [Attesting Outputs and Delegation Ancestry, arXiv:2608.30387](https://arxiv.org/abs/2608.30387)
8. [RFC 8617, Authenticated Received Chain (ARC)](https://www.rfc-editor.org/rfc/rfc8617)
9. [RFC 9449, DPoP](https://www.rfc-editor.org/rfc/rfc9449)
10. [ECMA-434, NLIP security profiles](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf)
11. [NLIP security guidelines](https://github.com/nlip-project/security_guidelines)
12. [ECMA TR-113, NLIP use cases](https://ecma-international.org/wp-content/uploads/ECMA_TR-113_1st_edition_december_2025.pdf)
13. [nlip\_sdk, NLIP library](https://github.com/nlip-project/nlip_sdk)
14. [nlip\_client, NLIP reference client](https://github.com/nlip-project/nlip_client)
15. [SafeOSE '27 call for papers](https://safe-ose.github.io/cfp.html)
16. [ECMA-430, NLIP message format](https://ecma-international.org/publications-and-standards/standards/ecma-430/)
