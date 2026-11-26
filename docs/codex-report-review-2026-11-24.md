# Review of Claude's report draft — 24 November 2026

Codex reviewed `acmart-primary/report.tex`, `report.bib`, `Makefile.report` and all
seven section files. None was edited. This serves plan.md's report and repository
requirements, newly brought into scope by Takumi. No build, test campaign, model
run, licence, commit or publication was performed. The excluded variation result
was not used in this report review. This is not a new novelty investigation.

Verdict: the draft has a defensible engineering result and its quoted measurements
match the named files. It is not ready as a final report: qualifications, provenance,
comparison text, figures/tables, author details and the abstract need completion.
The numbered list below is the single findings handoff to Claude. Subsequent tables
record the checks supporting it, not additional implementation requests.

## Findings for Claude

1. **Introduction “Gap”; Related Work “One connection”; Problem Statement issues 1–5: narrow the baseline claims.** “These protections cover one connection” and “All of them end at the next server” are not properties of HTTP signatures or of the entire NLIP guidelines. RFC 9421 explicitly supports integrity/authenticity across intermediaries; the pinned guidelines include delegation-related controls and end-to-end tracing/logging. Say that the evaluated per-hop configuration does not automatically return the complete forwarding evidence to Alice. Likewise, scope “UIUC's code never records who sent a request,” “identity is checked only at the first agent,” and loss of original words to the unextended version/configuration and rewriting scenario tested. NLIP does not require every agent to rewrite or discard the original. This avoids inventing a universal unresolved gap. [RFC 9421, introduction and §1.3](https://www.rfc-editor.org/info/rfc9421/); [guidelines at 3ea9103, §§4.1, 4.2, 4.6](https://github.com/nlip-project/security_guidelines/blob/3ea9103186b609047cd6c0918e3b413695f7b658/README.md).

2. **Evaluation, Misuse Cases: complete the outcome accounting and retain its conditions.** Draft: bearer baseline “4 refused, 5 missed.” File: `results/plan_cases.md` reports **4 refused, 5 missed, 1 cannot be posed**. The printed numbers are correct but omit the tenth case. The “8 refused” total also needs the file's qualification: revoked-key case 9 uses a receiver with no cached good status; cached status permits actions until expiry. Case 10 is credited from the live trail when only one agent changed the text. Case 8 is specifically removal from the returned trail, detected after action. These conditions apply to the introduction and conclusion totals too. Do not present 8/10 as an unconditional security success rate. Distinguish the unsigned on-path actor of case 4 from an unrecorded helper behind a signer, which is missed.

3. **Evaluation Settings and each results subsection: separate in-process and deployed measurements.** The current blanket description of the cast as separate TLS processes does not describe every result. `results/plan_cases.md` is mainly an in-process attacker-controlled network; TLS-only is the separately deployed exception and bearer-over-TLS is derived. `results/audit_comparison.md` is in-process with durable files and fresh offline verifier processes. `results/scripted.md` uses no sockets. The model, enforcement, lifecycle and deployed later-audit runs are separate-process TLS runs. Label these settings where the results appear. Four executed comparison families plus two analytical families is correct; the guidelines family has two executed variants. Calling every comparison “run” would not be correct.

4. **Introduction Cost; Evaluation Honest Rewrites and Cost; Conclusion: 135 ms is an estimate from one run, not a per-agent guarantee.** Draft value: **135 ms, 95% interval 9–262 ms**. `results/per_agent.md`: **+135 ms (+9 to +262)**, the slope between the mean paired differences at one and three agents, with 24 requests per cast at each length. Keep those numbers, but say “estimated slope in this run.” Name the comparator, NLIP as shipped, and the matched-final-text pairing. The 9.6–29.1 ms figures are summed median hook timers, including login-server waits and excluding larger-message transport. They are not the same metric as the end-to-end slope. Earlier timing variability and the limited workload prevent a general performance claim. Date the 21 November measurements separately from the final 24 November lifecycle run; the final 813-test run is not a rerun of the model campaign.

5. **Evaluation audit comparison and Design Key idea: retain the exact evidence boundary.** The 45 count and all byte medians are correct. These are **15 matched scenario/round instances, each executed once per design**, not 45 independent tasks per design. Attribution is of a fixed added sentence, with all four parties' disclosed evidence, issuer anchors and baseline credentials supplied. With two rewrites, the trail's reply alone still lacks the intermediate text needed to locate the addition; `results/audit_comparison.md` explicitly says so. The reply supplies signed original/notes/receipt, not necessarily all later-audit inputs. State no demonstrated attribution-security gain under this comparison's assumptions; do not turn the finite comparison into a universal equivalence theorem. Byte figures count NLIP bodies plus headers and exclude TLS framing, HTTP start lines and login-server traffic; they are not total network traffic. External verifier inputs are counted separately from audit files.

6. **Evaluation Other designs: preserve the ancestry comparison's correction.** “Comparable forwarding evidence” is too vague without the scope. `docs/analysis-delegation-ancestry.md` restricts the common result to authenticated recorded adjacency under honest runtimes, trusted keys and uncompromised signers. The co-signed DAG endorses a child manifest including its output; our parent's earlier outgoing note does not establish that same consent. Include that distinction and the absence of a matched performance comparison. Do not imply full evidence equivalence or lower equal-security cost. The Transaction Tokens analysis should likewise remain explicitly analytical, revision 11, with workload authentication separate and cross-domain identity chaining unevaluated. [Ancestry body, §§V-D and VI-B1](https://arxiv.org/html/2608.30387v1); [Transaction Tokens revision 11](https://www.ietf.org/archive/id/draft-ietf-oauth-transaction-tokens-11.html).

7. **Design and Limits: make the implemented boundaries explicit.** “Everything travels inside the NLIP message” should refer to the trail and sender proofs; discovery, status and lifecycle operations also use separate login-server/HTTP endpoints. “Check the whole path” should say the whole **declared** trail. Declared branching is unsupported/refused by honest participants; an undisclosed branch/helper is not detectable from signatures. Establishing a name means an administrator authorizes enrolment under a configured organization, not proving a person's real-world identity or discovering arbitrary federations. Trusted issuer addresses, TLS trust and exact-name role rules remain configured. In the usability statement, “nothing extra” means no extra cryptographic step per request; operator setup still exists. The design appropriately discloses restart-based key loading and unimplemented issuer-key rotation; also retain identity-bound conversation tokens and the unbuilt token-dropping policy sentence as a limit, without fixing or waiving it.

8. **Evaluation scripted Bytes and enforcement sampling: correct the measurement labels.** Draft: “The trail takes 2,085 bytes ... 14,758.” `results/scripted.md`: these are **envelope bytes**, not bytes of forwarding notes alone. Draft: requests “sent at 50 ms intervals.” `results/enforcement.md`: requests are **sequential with a 50 ms pause**; request latency is additional. Counts and timing ranges match. Do not infer a 20-requests/second arrival rate from that pause or an exact invalidation instant from first observed refusal.

9. **Evaluation rotation: cite the retained host run explicitly.** The current `results/third_plan.md/.json` exactly match `results/verification/2026-11-24-codex-1314-review/third_plan.md/.json`, generated **2026-11-24 06:48:23 UTC (15:48:23 JST)**. This is the correct run for **2, 2, 1** actions with refused replies, **7.81, 7.76, 6.90 seconds** to the first pre-action refusal, and **13.8 ms** renewal median over **20** samples. The draft's **6.9–7.8 seconds** is valid rounding. It is not Claude's earlier snapshot's timing or the fresh VM's timing. Use the dated retained path in the source comment; explain that Alice starts a fresh process for each request while servers cache good status. These counts depend on that request pace. The cache policy does not make reply refusal undo the five completed actions.

10. **Evaluation Reproducibility: distinguish setup, evaluations and retained logs.** The claim that a fresh VM “ran the setup script alone” followed by all three result totals suggests one command produced them. `setup.sh` produced **813 passing tests**; `run_third_plan.py` separately produced **87/87**; the Python and Node checkers separately produced **348/348** each. Node was separately installed. The VM received a source copy before setup; “no project files” should mean no pre-existing project environment or host mounts, not that it ran without source. The setup result is recorded in JUnit/logs, and the checker totals in raw outputs, not only review prose. Replace “Every number ... is produced by a script” with a precise statement about experimental results being traceable to repository commands and retained outputs. Protocol identifiers, design counts, policy constants and bibliographic dates are not experimental script outputs. README now supplies third-plan reproduction steps; there is no new run in this review.

11. **Introduction/Design conformance and Conclusion next steps: qualify independence and interoperability.** 348 is correct: 178 object, 40 lifecycle, 101 message and 29 sender-signed message vectors. The Node implementation imports no Python project code and matches all of them. `conformance/independent-node/README.md` records that the conversation had previously seen portions of core code before the first assignment; it is not a fresh-context blind or independent-organization replication. The result establishes agreement on the static contract, not full live NLIP interoperability. A future second live NLIP implementation is therefore distinct from the checker already delivered. Phrase network separation, branching and live interoperability as possible future work, not work Takumi has now authorized.

12. **Report structure, metadata and finish: the bullet draft remains incomplete.** The abstract and authors/affiliations are placeholders; the system diagram and both tables are promises, not included artifacts. The main title is provisional. Complete those from existing evidence and Takumi's author details. Use `docs/report-source-metadata-2026-11-24.md` for the 16 references and explicit unknowns. In particular, ECMA TR/113's actual title is **Explanatory guide to the Natural Language Interaction Protocol (NLIP)**, not “NLIP use cases.” The retained compile log confirms five pages, but also contains two overfull-vbox warnings (8.69325 pt and 10.30675 pt) and an affiliation-city warning. Compilation alone is not evidence of a finished layout. This review did not rebuild or visually certify the PDF; recheck the page limit/layout after prose, tables, figure and author metadata are settled. Do not claim the repository is already openly licensed/published; those actions remain Takumi's decision.

No new implementation, hardening or experiment is requested by these findings. The draft
explicitly disclaims novelty and added attribution security; keep that position. Calling
the implementation, evaluation and shared vectors engineering contributions is defensible.

## Numerical audit

Every quantitative assertion in the seven sections was checked against its named source.
Repeated figures in the introduction/conclusion map to the same rows below. Apart from
the omitted bearer outcome, the quoted measurements have no numerical mismatch; the
findings distinguish incorrect labels, missing conditions and provenance from arithmetic.

| Section / assertion | Draft value | Named file's value | Disposition |
| --- | --- | --- | --- |
| Introduction, upstream defects | 2 defects; 5 turns; 0,1,2,3,4 one-time values | `tests/test_upstream_issues.py`: the two named tests; `range(5)` and asserted `[0,1,2,3,4]` | Matches test source; retained suite covers the tests. In-process transport, no extension. |
| Introduction/Evaluation, comparison count | 10 cases, 4 executed comparison families, 2 analytical; 6 total | `plan.md`, `results/plan_cases.md`: same families; two guidelines variants | Matches; variants and derived bearer-TLS column need labeling. |
| Introduction/Evaluation/Conclusion, ours | 8 refused, 1 credited, 1 late | `results/plan_cases.md`: 8 / 1 / 1 | Matches, with cached-status/single-change conditions. |
| Introduction/Evaluation, shipped | 9 missed | Same table: 9 missed, 1 cannot be posed | Matches; Evaluation includes the non-posable case. |
| Introduction/Evaluation, guidelines | 6 refused, 1 credited, 2 missed, 1 cannot be posed | Same table: 6 / 1 / 2 / 1 for each variant; missed cases 4 and 10 | Matches. |
| Evaluation, bearer | 4 refused, 5 missed | Same table: 4 refused, 5 missed, **1 cannot be posed** | Incomplete accounting, finding 2. |
| Introduction/Evaluation, matched audit | 3 designs × 3 cases × 5 rounds = 45; 15 per design; 30 additions, 15 controls | Recount of `results/audit_comparison.json`: exactly those counts and matching identities | Matches; 15 matched instances, not 45 distinct tasks. |
| Evaluation, audit files | 17,440 / 35,602 / 37,204 bytes | Recomputed medians: exactly those values for full / wire+bind / wire9421 | Matches. |
| Evaluation, transmitted messages | 20,931 / 7,270 / 7,657 bytes; about 3× | Recomputed medians: same; ratios approximately 2.88× and 2.73× | Matches approximation; byte exclusions matter. |
| Introduction/Evaluation/Conclusion, honest models | 24 reworded and 24 accepted | `results/models_repeated.md`: 24/24, 0 false refusals | Matches the observed workload, not semantic correctness certification. |
| Evaluation model settings | qwen3.5:9b, temperature 0 | `results/models_repeated.md`, `results/per_agent.md`: same | Configuration labels, not measured outputs. |
| Evaluation chain lengths | 1,2,3 agents; 24/24 each | `results/per_agent.md`: same for each cast and length | Matches. |
| Introduction/Evaluation/Conclusion slope | 135 ms; 95% interval 9–262 ms | `results/per_agent.md`: +135; +9 to +262 | Matches, descriptive one-run slope. |
| Evaluation hook time | 9.6–29.1 ms per agent | `results/per_agent.md`: 9.6, 21.4, 29.1 | Matches, distinct metric. |
| Evaluation scripted verification | 0.20 ms at 1 agent, 1.77 ms at 16 | `results/scripted.md`: same, medians of 200 | Matches. |
| Evaluation message bytes | First 212→1,549; reply 364→4,426 | `results/scripted.md`: shipped vs full, same values | Matches. |
| Evaluation envelope bytes | “trail” 2,085 at 1 agent, 14,758 at 16 | `results/scripted.md`: envelope 2,085 and 14,758 | Numbers match; label correction, finding 8. |
| Design/Limits cache | 10 seconds | `docs/acceptance-rules.md` rule 8 and lifecycle run configuration: 10 seconds | Policy/default, not measured universal delay. |
| Evaluation revocation, 10 s cache | 8.74–8.78 s; 110 or 111 actions | `results/enforcement.md`: 8766.0, 8741.6, 8783.9 ms; 111,110,110 | Correct rounding. |
| Evaluation revocation, 2 s cache | 1.20–1.27 s; 15 or 16 actions | Same file: 1203.3,1271.8,1218.4 ms; 15,16,15 | Correct rounding. |
| Evaluation revocation sampling | 50 ms intervals; 3 trials | Same file: 50 ms pause between sequential requests; 3 trials | Trial count matches; interval label correction. |
| Evaluation cancellation | 11.4–12.1 ms; no actions | Same file: 11.4,12.1,11.9 ms; 0 actions | Matches pre-recorded cancellation, not in-flight undo. |
| Evaluation trust withdrawal | 8.5–8.6 ms; no actions | Same file: 8.5,8.6,8.5 ms; 0 actions | Matches. |
| Evaluation lifecycle | 87/87 | `results/third_plan.json`: 87 steps, 0 not as expected | Matches final retained host run. |
| Evaluation rotation | 3 rounds; 2,2,1 actions/reply refusals; 6.9–7.8 s | Same file: 2,2,1; 7.81,7.76,6.90 s | Matches rounding; five completed actions total. |
| Evaluation renewal | 13.8 ms median, n=20 | Same file: median 13.8, n=20; range 12.7–38.2 ms | Matches host run. |
| Evaluation later audit | 9 checks pass | `results/later_audit.md`: nine True rows, PASS | Matches deployed retained run. |
| Introduction/Design/Evaluation/Conclusion conformance | 348 vectors / 348 matches | Four vector files sum 178+40+101+29=348; raw checker output has zero differences | Matches; static contract only. |
| Evaluation fresh VM | 813 tests; 87/87; both 348/348 | `.../2026-11-24-codex-1314-fresh/vm-tests.xml`: 813, 0 failures/errors/skips; `vm-third_plan.json`: 87/0; raw checker logs: 348/348 | Matches separate commands. |
| Design structural counts and algorithms | 2 organizations/apps; 4 hooks; 6 flow steps; one chain/note per forwarder; RFC 8785, Ed25519, SHA-256 | Plan, schema, extension description and design document agree | Design choices and standard identifiers, not experimental results. |
| Related Work groups; problem list; table/figure numbers | 3 groups, 6 issues, Table 1/2, Figure 1 | Editorial structure; tables/figure not present yet | Not script-generated findings; complete artifacts before final report. |

Machine-readable recount and reviewed-source hashes are in
`results/verification/2026-11-24-report-review/number-audit.json` and
`reviewed-input-sha256.json`. This audit only read retained data.

## Which numbers are only in logs or review documents?

The **813** figure's primary retained source is pytest JUnit (`vm-tests.xml`) and
`vm-setup.log`; it is not a row generated in a top-level evaluation Markdown table.
It is reproducible by the repository setup/test command. The **348** citations in the
introduction/design currently point to review prose, but there are better primary
records: the four vector JSON files, Node `vm-conformance.json` and
`vm-python-conformance.log`. It is not supported only by an uncheckable review claim.
The **87** figure has direct generated `vm-third_plan.json`/host JSON evidence.
No reported experimental total was found to depend solely on an unsupported review
document. The two upstream defect counts are assertions in test source and test
output. Structural counts and configured constants should not be called generated
measurements; reference numbers and bibliographic metadata are a different category.

## Claim audit against memo.md and plan.md

| Draft section | Relationship to approved scope and evidence |
| --- | --- |
| Introduction | Implements the proposed exact-original, forwarding trail, sender binding and lifecycle scope. Explicit non-novelty statement is appropriate. Baseline/gap wording, cost and interpretation of evidence need findings 1–5. |
| Related Work | ARC/DPoP borrowing is credited; six comparison families retained. HTTP limitation is overbroad and full ancestry equivalence is unestablished. OAuth remains analytical. No claim that NLIP has no authentication is justified. |
| Problem Statement | Four accepted-action guarantees follow plan.md. Six issues originate in memo.md but remain observations about the named setting/version, not universal statements about deployed NLIP. Real-world identity proof and arbitrary cross-domain trust are not established. |
| Design | Original, note, proof and receipt fields match schemas and hooks; key status/cancellation follow acceptance rules. Proof-of-possession, admin enrolment and restart-based lifecycle are supported. Findings 7 and 11 restrict path and interoperability wording to what was built. |
| Evaluation | Metrics and comparison families match the plan. Actual numerals match; findings 2–6 and 8–10 repair scope, methods and provenance. No additional efficiency or attribution superiority follows. |
| Limits | Correctly retains late detection, unsigned helpers, localhost organizations, configured privacy, absent usability study and no privacy/lifecycle joint run. Add the explicit limitations in findings 7 and 11 rather than promising to implement them. |
| Conclusion | Engineering feasibility is supported. Qualify the 8/10 and 135 ms repeats. Future branching/networks/live interoperability are suggestions, not new scope. |

The report should not include the excluded variation observation. No research problem,
novel construction, or superiority over signed HTTP with retained logs is established
by this review. No approved memo/plan text was changed.

## What the judging criteria still need in the draft

The weights and scope were checked against the [official hackathon brief](https://safe-ose.github.io/hackathons.html).

| Criterion | Missing or insufficient presentation; use existing evidence |
| --- | --- |
| Problem, 10% | A concrete workflow and consequence; scoped attacker/trust assumptions. Explain the engineering need without declaring an unresolved research gap. |
| NLIP use, 20% | Actual diagram/message mapping, hook boundaries and sample-client adaptation. Explain authenticated discovery and configured cross-organization trust; distinguish static checker interoperability from a second live implementation. |
| Design/implementation, 30% | Replace the promised diagram with the flow and trust boundaries; give succinct identity/credential and failure/retry procedures. State operator costs and configured privacy/adoption modes. Innovation is a judging dimension, not permission to invent novelty. |
| Evaluation, 25% | The actual misuse/cost tables; methods by result, units and sampling; baseline conditions and ancestry distinction; dated settings and timing uncertainty. |
| Reproducibility/clarity, 15% | Abstract, real author metadata, bibliography, fixed result locations, setup/evaluation distinction, artifact entry point and finished layout. Repository preparation is now in scope; release remains a separate decision. |

The venue also asks for runnable demonstration material and a video. Takumi keeps
recording/video out of this task; this review does not waive the venue's requirements
or quietly bring that work back into scope. No score or award likelihood is inferred.

## Changes made by Codex

README: corrected built status, scope and third-plan reproduction instructions.
STATE and completion ledger: recorded the scope change; S.report and S.repository
are pending in a separate `submission_requirements` list, removed from exclusions.
The historical engineering requirement records and their hashes are unchanged.
The existing engineering gate does not assess the new submission list; no report or
repository readiness is claimed from it. No gate implementation was changed.

Metadata handoff: `docs/report-source-metadata-2026-11-24.md`.
Prior documents and hashes of protected report/specification files were preserved in
`results/archive/2026-11-24-before-report-scope-review/`. The final integrity check is
in `results/verification/2026-11-24-report-review/document-check.json`.
