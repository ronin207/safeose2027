# Five subsequent search rounds against the memo and plan

Takumi requested five additional balanced rounds with Claude after the first
scouting round in `search-2026-11-21.md`. This document records rounds 2–6.
Status: complete — five subsequent rounds and their cross-reviews, not a claim of
novelty or of resolving the identified audit-benefit gap. Started 21 November 2026;
completed 22 November at 00:02 Japan time.

## Scope and readiness

Ready for reading, inspection of retained evidence, and mutual criticism. Not a
new implementation or experiment campaign. The five-round instruction authorizes
this bounded search even though earlier completion instructions prohibited starting
novelty work merely because an idea was interesting. Takumi remains the decision
maker; no advisor approval or agreement between assistants replaces his direction.

The question stays: what authenticated evidence can users and services rely on
across interacting NLIP agents? Broader literature informs that question; it does
not license claims that an area is empty or closed.

| Memo / plan obligation | How the search relates | Scope boundary |
| --- | --- | --- |
| Memo first plan; tasks 1.4–1.8: original, forwarding, session, replay, receipt | Inspect assumptions and candidate failures in the existing integration | Reading is not another executed acceptance test |
| Memo second plan; tasks 2.1–2.4: trust, discovery, status | Investigate meaning and timing of authenticated evidence | No new lifecycle mechanism or policy |
| Plan deciding question; configured sender-bound tokens and signed requests | Check fairness and exact interpretation of comparison baselines | A comparison profile is not compliance with every guideline |
| Plan privacy, usability, deployment, accountability trade-offs | Look for relevant empirical uncertainty and neighboring approaches | Do not replace missing measurements with an invented benefit |
| Memo third plan; task 3.4 interoperability | Consult other specifications for lessons and falsifiers | Implementing a second integration remains extra work |
| Plan says not to claim the idea is new | Keep implementation, useful observation and novel contribution separate | A five-round search cannot guarantee novelty |
| Plan excludes Area 03 content filtering and Area 06 action authorization | Keep candidate questions about identity/evidence rather than allowed actions | Reject silent scope migration |

The search adds inquiry beyond completing the selected design. It does not reopen
or rewrite the approved memo, drafted plan or acceptance rules. Documentary
contradictions discovered here must be reported, not hidden behind the old gate.

## Balance and round-completion rule

Each round has one deeper lead and a materially different challenger, with
independent initial assessments, source-based cross-review, a decision, and an
explicit next action. Comparable attention is a heuristic, not a measured 50:50
allocation. Roles rotate. Do not retain a weak branch merely to meet a quota;
replace it or explain why it is parked. Useful engineering corrections need not
be surprising. Neither ignorance nor an unknown number establishes novelty.

A round counts only once the actual Claude exchange has returned and its
decision-bearing evidence has been checked. Planned messages and queued requests
do not count. Five rounds are not five experiments and not five findings.

## Integrity baseline

The start-of-goal read-only snapshot `five-rounds-original-files.json` records 127
original project/source/result files. Final verification will compare their bytes.
The original memo/plan/acceptance hashes still matched those recorded in the
completion record when this goal began. New notes live under `research/`; pinned
completion documents, source and results are not edited for this search.

## Round 2 — Baseline interpretation versus identity naming

- Deeper lead, Claude: read all 1,716 lines of the guidelines at commit
  `3ea9103186b609047cd6c0918e3b413695f7b658`; compare relevant clauses to our baseline.
- Challenger, Codex: inspect normalization at routing and credential boundaries;
  compare the semantics to the SPIFFE identity specification.
- Initial prediction: a partial guideline interpretation may overstate “as written”;
  naming differences may cause rejection or wrong binding, requiring code-path distinction.
- Codex evidence: `agents.py:29–34` distinguishes routing name from authenticated id;
  UIUC client initialization normalizes aliases and rejects normalized duplicates;
  `core.py:234–265` compares credential identities exactly; `extension.py:147–170`
  verifies discovery nonce, endpoint and signed identity before storing the binding.
- SPIFFE selected sections 2–4, live primary documentation read on this date:
  https://spiffe.io/docs/latest/spiffe-specs/spiffe-id/ . Case rules differ by URI
  component and trust roots qualify identity names. This is a lesson for integration,
  not evidence of a deployed NLIP/SPIFFE bridge or a novel collision.
- Challenger disposition before cross-review: park/retire the current substitution
  hypothesis unless an actual bridge or execution path contradicts these checks.
- Claude cross-review: exact-name credential validation does not establish safety of every
  IAM/alias path. `privacy_extension.py:47` derives the routing alias from the identity's
  local part; different configured aliases can fail discovery. This is a conditional
  compatibility concern, not a demonstrated identity substitution. Retire the substitution
  hypothesis; retain naming contracts as a prerequisite to any future interoperability work.
- Guideline outcome: README clauses 498, 514, 516 and 562 cover rotation, key custody,
  certificate status and decommissioning/revocation. This contradicts `memo.md:12`'s
  “only token lifetimes and refresh” description. The memo remains unchanged; its
  description needs this explicit qualification when reporting the research.
- “As written” is too strong for the selected baseline: the README's main ID-4 uses
  `act`, while its checklist uses `azp`; trace propagation and external audit facilities
  are not in the implemented comparison; the mapping of `iat` to “nbf or equivalent”
  is an implementation choice. Reading did not produce new executed verdicts.
- Primary source provenance: guidelines README SHA-256
  `4e4738c292a2d0c623ada6d8dc53aa4739ef48de5550fc969cc25d428f975cf2`.
  Claude read all README text, not every referenced source. Codex checked selected
  normative clauses and both embedded diagrams (dual-DMZ and ZTNA); neither diagram
  supplied an HTTP reply/request signature-binding requirement. External references
  remain unread. No claim of complete enterprise-guideline conformance follows.
- Decision: deepen observer/evidence fairness in round 3; replace the retired naming
  branch with later verification. Actual exchange: Claude desktop session
  `local_3bbf33aa-6e50-4bdf-9228-4c09ac200538`, rounds explicitly labelled in prompts.

## Round 3 — Comparator evidence versus later verification

- Lead, Codex: match observer, verification time, retained information and cost before
  claiming added attribution over the guidelines baseline.
- Challenger, Claude: determine what can be verified later after expiry/revocation;
  consult established evidence standards rather than inventing a mechanism.
- Codex prediction: current verdicts describe the selected in-band profiles, not every
  deployment with external audit logs. Confirmed by inspection of
  `nlip_trail/misuse.py:251–262,386–415`, `misuse_wire.py:194–197,290–307`, and
  `agents.py:237–245`. The scorer inspects the last service action record. It never
  queries external traces, a SIEM or signed log batches. `ATTRIBUTED` requires exactly
  one matching `changed_by` identity; this is not a general auditor's inference.
- Guidelines README 471, 490 and 534–541 recommend token logs, trace propagation,
  structured logs and signed batches. Their sampling, scrubbing, retention and batch
  timing also do not by themselves establish exact per-request content evidence.
  Neither blanket inferiority nor equivalence has been established.
- Independent cross-check of Claude's historical concern: `extension.py:361–366`
  retains a plain report; `deploy.py:318–325,393–409` writes/prints plain summaries;
  `login.py:251–290` reduces signed status answers to state/time cache entries.
  `core.py:234–265` checks credential validity and status at the supplied verification
  time. Cryptographic signature validity is distinct from acceptance under current
  credentials and policy. A supplied past clock does not establish a trusted past time.
- `tests/test_audit.py` obtains signed envelopes and intermediate texts from the
  in-process test network; its helper locates a known added substring after matching
  hashes. It does not demonstrate deployed archival capture or later independent
  verification. This is relevant to memo line 46's audit benefit, not a reason to
  invent a perpetual verification requirement for plan task 1.8's check on reply.
- Claude cross-review confirmed the scorer restriction and sharpened it: `wire.py:460–465`
  supplies sender/user/path, never the scorer's original-text or changed-by fields. For
  cases 04/10/10b the selected outcome is structurally determined. The original result
  already admits most cells follow construction; this reading is not a surprise result.
- Historical source: Claude partially read RFC 5126 sections 4.4, 4.4.1, 4.5, 4.6 and
  C.4.1. Codex independently checked section 4.4 at
  https://www.rfc-editor.org/rfc/rfc5126.html#section-4.4 . Its CAdES validation data
  includes certificate/status evidence and trusted timing. This teaches an evidence
  distinction; it does not make our custom format CAdES or impose CAdES conformance.
- Disagreement retained: Claude suggested the built system is weaker for later audit
  than the guidelines. Codex accepts the retention gap but rejects a general ranking:
  guidance is not an evaluated deployment, and matching captures may come from places
  other than each agent's own log. Both the evidence available and the trust model matter.
- Decision: retire historical verification as a surprise hypothesis; retain the memo
  benefit gap prominently. The deployed app's plain output is insufficient evidence of
  durable independent audit. Signed material exists in active protocol processing and
  test captures, so “no signed material exists anywhere” would be false. No perpetual
  archival property is added to the selected acceptance criteria. Deepen the privacy
  observer boundary next, with independently administered trust as challenger.

## Round 4 — Privacy observers versus independent administration

- Lead, Claude: assess the evidence visible to user, forwarder and service under selective
  disclosure; distinguish a signed assertion from proof of decryption or correct action.
- Challenger, Codex: test the prediction that a shared provisioning fixture masks
  disagreement between organisations' trust policies.
- Falsifier found in existing evidence: `tests/test_second_plan.py:101–105` changes
  only the service's allowed forwarders; lines 192–198 withdraw trust at that service
  during an open session. `evaluation/run_enforcement.py:74–82` removes organisation A
  only from the deployed service's rules. The existing `results/enforcement.md` reports
  three withdrawal trials, zero subsequent actions and 6.8–7.2 ms to observed refusal.
  These are retained measurements, not new runs.
- `deploy.py:136–196` does generate all organisations' distinct keys and initial policy
  copies through one provisioning process. However, `shared/trust.json` is first-plan
  only (line 194), not the second plan's key distribution. The second plan loads each
  party's own rules and discovers login keys over TLS. Codex therefore rejects both
  “policies cannot differ” and “asymmetric policy is untested”.
- Remaining boundary: one host, shared deployment configuration and local TLS CA do not
  reproduce independently operated organisations' administration, network or recovery.
  This is a generalisation limit, not an acceptance failure for tasks 2.1–2.4, nor a new
  measurement. Third-plan key rotation remains design-only.
- Claude read the complete privacy design note and extension, selected component
  verification/opening functions and receipt generation/checking; Codex independently
  checked the extension, reply fields and existing observation report. Every forwarder
  can check signed commitments and ciphertext integrity; only recipients can open their
  boxes. The service opens the complete original before acting on forwarded public text.
  The user verifies a designated-service signature on the manifest and trail, not a
  cryptographic proof of decryption. This honest-runtime assumption is already documented.
- Claude corrected Codex's “reduces evidence” prediction: hidden-content evidence is
  relocated to recipients/the service, while a forwarder's comparison is limited to public
  content. Codex accepted this distinction. The user's `unchanged` flag likewise compares
  acted-on public text with the public origin; it says nothing about hidden-text use.
- The service's plain action log contains the full original but not its original signature.
  This reinforces round 3's retention gap; it is not a new disclosure attack. Existing
  observations use synthetic markers and do not show whether private lines are needed or
  useful for the task. The forwarding model deliberately receives no private context.
- Claude independently checked the trust challenger citations and withdrew its original
  `shared/trust.json` assumption. Disposition: retire untested-asymmetry hypothesis;
  retain the administrative generalisation limit. No new unexpected measured finding.
- Next: staged adoption versus an external discovery/signature interoperability question,
  to prevent the search remaining entirely inside our own implementation.

## Round 5 — Adoption assurance versus external discovery

- Lead, Codex: distinguish installing the extension from selecting/enforcing a security
  policy. Challenger, Claude: selected primary A2A discovery/signing/caching requirements
  and, if accessible, one shipping SDK path, as a source of interoperability questions.
- Codex checked `compat.py:119–126,140–186,203–223`, `docs/adoption-design.md`,
  `evaluation/run_capabilities.py:82–109` and existing `results/capabilities.json`.
  Six staged configurations accept their honest control. With all four participants
  installed but `compatible` selected, the app still reports only `authenticated_hop`.
  All four with `full` report a verified full path. Incomplete adoption with `full`
  refuses the known legacy gap before action. These are retained results, not new runs.
- Initial interpretation for critique: adoption is supported as deployment compatibility,
  not preservation of full guarantees across an unchanged intermediary. Policy and fresh
  conversations matter in addition to installed code. This follows existing documented
  design and is not an unexpected security contribution.
- Claude corrected “installation is not assurance progress”: installation can improve
  the adjacent hop. It does not automatically improve end-to-end assurance. Codex
  accepted this and compared the two saved report objects: all-four-compatible and
  a legacy gap produce equal user reports, while the service's records say
  `authenticated_hop` and `unverified`, respectively. One request per stage; no rate
  or deployment-wide frequency can be inferred. The same label concerns different
  adjacent hops for different observers.
- External primary source, partial read:
  https://a2a-protocol.org/latest/specification/ (sections 7–8 selected by Claude;
  Codex selected 8.3–8.6). Cards can be signed, but key trust still requires client
  policy. Caching guidance is not a demonstrated bound on identity-status freshness.
  Shared JCS/JWS does not establish equivalent identity binding. This is a lesson
  for task 2.2, not an A2A conformance claim or an implemented bridge.
- SDK pinned at `06cd52892e456ce7e9f81f400f816a729a60dece`:
  https://github.com/a2aproject/a2a-python/blob/06cd52892e456ce7e9f81f400f816a729a60dece/src/a2a/utils/signing.py .
  Both read this file; key lookup is an application callback. Codex also read all of
  `src/a2a/client/card_resolver.py` at that commit: optional verification occurs
  after legacy conversion and schema parsing. This does not show a deployed bypass.
- Claude raised preprocessing/default-field ambiguity and gave the strongest alternative:
  the hypothesised input might be invalid. Decision: inspect that falsifier in the final
  round rather than promote the suspicion. Key trust delegated to applications is an
  intentional layering possibility, not itself a flaw or novelty.

## Round 6 — Challenge the external lead; identity versus key continuity

- Lead, Claude: inspect validity constraints and existing cross-SDK tests before retaining
  the canonicalization suspicion. Challenger, Codex: inspect the previously proposed
  lifecycle/name-continuity question against implemented plan 2 and design-only plan 3.
- Lifecycle sources: full `docs/third-plan-design.md`; selected `login.py:31–51,68–110`,
  `iam_app/models.py`, `iam_app/views.py:51–56`, `iam_admin.py:27–30`,
  `extension.py:70–78,205–257`. Cancellation is keyed by identity/request id; key
  status by key id; session binding by sender identity; replay entries by rid/jti and
  process-local. A valid separately enrolled key for the same identity can authenticate
  cancellation. This is not proof of recovery across a lifecycle event.
- The third-plan design already distinguishes continued identity from old revoked keys
  and proposes new-key proofs and dropped old conversation tokens. These are not built
  acceptance results. Current administrator enrollment can reset `good=True` for the same
  key id; it must not be mistaken for that proposed permanent-revocation recovery policy
  or for an attacker exploit. Retire the broad “identity/key distinction is unspecified”
  suspicion; preserve the implementation/design distinction.
- Claude withdrew its empty-required-list example after reading A2A section 5.7; that
  example is not a conforming card. It retained a narrower empty-message/preprocessing
  question. Codex independently read the 79-line split of `test_signing_interop.py`
  and selected `proto_utils.py:262–280,347–398` at the same SDK commit. A warning-only
  validator is distinct from its rejecting validator; conformance and acceptance by a
  particular helper cannot be conflated.
- Existing interop tests contain four acceptance vectors and one rejection vector,
  deliberately avoiding defaults. Those are upstream test definitions, not tests run
  here. The test references prior issue
  https://github.com/a2aproject/A2A/issues/2122 . Codex read its full issue body:
  filed 10 August 2026, it reports preprocessing ambiguities and older SDK mismatches.
  Its executions are the reporter's historical evidence, not our reproduction and not
  evidence that today's pinned SDK still has all reported failures. This is direct prior
  disclosure: retire the topic as our novelty lead.
- A2A source depth remains partial. Claude added sections 1.4/5.7 and AgentCard /
  AgentCapabilities definitions, not the whole specification. Its source file revision
  was reported as `ff00f967`; Codex verified the live official clauses and the SDK's full
  commit, not that abbreviated spec revision. No external reference is treated as a
  request to change our code.
- Remaining questions about deployed key-provider policies or signed-card translations
  need evidence from actual independent implementations. They remain additional inquiry,
  not unfulfilled plan 2 criteria. No interoperability build or run was started.
- Last cross-review returned: Claude independently checked cancellation, the third-plan
  design and administrator revocation. It agreed to retire the lifecycle surprise claim;
  it did not independently check the enrollment `update_or_create` path, which Codex did.
  It noted deployed administrator revocation acts on all currently enrolled keys of an
  identity, unlike the in-process per-key operation. No recovery was executed.
- Claude accepted the direct prior disclosure and recommended stopping. Recursive removal
  of empty extension parameters remains a static semantic concern, dependent on an
  extension distinguishing empty from absent. Neither a forged accepted card nor a
  current cross-SDK failure was demonstrated. It is not promoted as our finding.

## What these five rounds add to the approved work

Priority order, with scope kept separate:

1. **Existing memo benefit needs reconciliation:** the ordinary deployed outputs do not
   retain signed envelopes/status evidence for independent later audit. Task 1.8's
   immediate reply check is a different, narrower property. Do not say every memo benefit
   is fulfilled because the completion ledger passes. This review neither implements
   archival verification nor silently changes the promise into a limitation.
2. **Existing comparison/claims need qualification:** memo line 12 understates the
   guidelines; the configured baseline is not full guideline conformance; attribution
   verdicts concern the selected in-band observer and exclude external audit stores.
   The result table is preserved, including its construction-based outcomes.
3. **Existing capabilities need precise interpretation:** privacy verifies recipient-bound
   commitments and an honest-service assertion; `unchanged` refers to public text.
   Incremental adoption improves adjacent-hop evidence, with full guarantees requiring
   complete participation and full policy. Saved controls do not demonstrate human
   usability, useful private-context processing or deployment-wide failure rates.
4. **Additional work remains additional:** independently administered deployments,
   A2A/NLIP translation studies, new model campaigns, lifecycle recovery/rotation
   implementation and independent cross-implementation runs were not added to the chosen
   first-/second-plan acceptance criteria. The third plan remains design-only.

Only this separate note records the qualifications. Pinned documents still contain their
old wording; this is a review result, not a claim that those documents have been corrected.

## Balance and evidence audit

Five subsequent rounds completed ten paired work slots: guidelines/naming,
comparator/later audit, privacy/administration, adoption/external discovery,
external-discrepancy falsification/lifecycle continuity. External discovery was deliberately
deepened once; weak naming and asymmetric-trust hypotheses were not expanded into builds.
These are assignment counts, not measurements of equal effort or an optimal search policy.

The evidence mix remained narrow: source reading and inspection of saved results. There
were zero new model or system experiments in these rounds. This balanced scrutiny across
questions, but does not establish a balanced empirical campaign or the strongest novelty.
Claude's suggestion that every prediction held is too broad: the untested-asymmetry
hypothesis was contradicted, the privacy-evidence prediction needed revision, and an A2A
example was withdrawn. Likewise, reading retained data can inform understanding of past
behavior; it is simply not a new execution. Agreement between assistants is not proof.

No new unexpected empirical contribution was established. That does not establish that
untried directions are exhausted. The concrete output is a better bounded account of the
existing evidence, one substantive audit-benefit gap, and retired or scoped hypotheses.

## Final audit

At 2026-11-21 15:02:28 UTC (22 November, 00:02 Japan), all 127 original files in
`five-rounds-original-files.json` matched their starting SHA-256 values. No changed
or missing file was found. The snapshot covers the selected original files, not every
file on the machine. Approved memo, drafted plan, acceptance rules, pinned completion
documents, source and selected result artifacts remain unchanged.

Claude's final response and stop were observed in desktop session
`local_3bbf33aa-6e50-4bdf-9228-4c09ac200538`, message 123. The five paired rounds and
scope comparison are complete. No code was built, no experiment or test rerun, no paid
API/cloud service started, and no external issue/comment submitted. New local research
notes and the integrity snapshot are the deliverables. No independent claim that all
29 acceptance criteria were re-evaluated is made; this was a research review.
