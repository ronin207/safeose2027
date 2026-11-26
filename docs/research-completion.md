# Engineering completion against the memo and plan

24 November 2026 final-source update: this is an engineering entry; memo.md and
plan.md never made a research claim. Third-plan 3.1–3.3 now meet their plan acceptance
conditions; 3.4 remains verified. Host and fresh Ubuntu each passed 813 tests and
87 expected evaluation steps, both checkers 348/348 and all 38 independent probes.
The new records preserve historical hashes; the gate still exposes stale old pins.
See [final snapshot review](codex-third-plan-1314-review.md) and STATE.md for Takumi's
reserved decisions, including policy 4's unbuilt second sentence. No research problem
is established and no optional research or submission action was taken. The dated
account below describes its earlier snapshot.

22 November 2026 (JST). The selected first- and second-plan research is implemented and
verified, including the later-audit promise and both capabilities selected by Takumi.
The 30 criteria in [completion.json](completion.json) pin reviewed source and evidence.
The memo has a dated baseline correction with its original archived; `plan.md` and the
acceptance rules are unchanged. This is research completion, not production certification
or an established strongest-novelty contribution.

| Requirement | Completed result | Evidence |
| --- | --- | --- |
| 1.1 | A fresh Ubuntu VM on this Mac ran setup alone without an existing project environment, dependency cache or host mounts: **699 tests, zero failures/errors/skips** | [Setup](../results/fresh_vm.md), [JUnit](../results/verification/2026-11-22-audit-final/vm-tests.xml) |
| 1.2–1.9 | Separate TLS agents, adapted NLIP sample model client, sender/session binding, replay protection, signed original, complete declared-trail checks before action, service receipt and user reply check | [Scripted cases](../results/scripted.md), [model results](../results/models_repeated.md) |
| 2.1–2.4 | Agreed rules, authenticated discovery, NLIP IAM status, revocation, trust withdrawal and cancellation, including the acting service's own credential check | [Second plan](../results/second_plan.md), [enforcement](../results/enforcement.md) |
| Memo's later audit | Normal deployments persist evidence before action; a fresh offline verifier works after real expiry and live revocation, with servers stopped and sockets blocked | [Nine deployed checks](../results/later_audit.md), [operation](later-audit.md) |
| Deciding comparison | Corrected DPoP/JWS/RFC 9421 profile; agreement on **45 requests**: the same agent in the 30 with an addition, none in the 15 without, given the same parties' disclosed evidence | [Comparison](../results/audit_comparison.md), [baseline profile](baseline-profile.md) |
| Required evaluation | Ten misuse cases; shipped, TLS, bearer and guideline profiles run; ancestry and Transaction Tokens use the permitted analysis route; bytes, repeated model timing and lifecycle delays measured | [Ten cases](../results/plan_cases.md), [per-agent timing](../results/per_agent.md), [ancestry](analysis-delegation-ancestry.md), [Transaction Tokens](analysis-transaction-tokens.md) |
| Selected capabilities | Recipient-specific disclosures, exact service original, bound receipt, staged adoption and receiver-enforced refusal of full-policy downgrades | [Disclosure](../results/disclosure_observation.md), [adoption](../results/capabilities.md), [trade-offs](trade-offs.md) |
| Third plan, now authorised | Tasks 3.1–3.4 and final-source fresh reproduction verified against their plan conditions; policy 4 token-dropping clause remains unbuilt and reserved for Takumi | [Current status](third-plan-design.md), [review](codex-third-plan-review.md) |

The audit closure includes failure handling: failed pre-action storage refuses execution
without consuming replay state; a reused request ID cannot overwrite old evidence; a failed
post-action receipt write leaves an incomplete record. A service-signed acceptance statement
binds ingress checks even during a long handler. Private originals/openings remain separate
and verify against the user's signature and commitments. Tests cover tampering, untrusted
anchors, unsigned policy downgrades, missing evidence and backdated signed claims.

The corrected baseline conclusion is substantive. Old service-local `MISSED` cells do not
show that signed HTTP evidence cannot support later attribution. Both baseline variants
locate the same known addition when full signed messages and signed input/output associations
are retained. This logging strengthens the guidelines' minimum and is explicitly labelled
as our implemented profile. The trail returns origin, notes and receipt automatically; the
baseline requires separate log collection. No extra audit-attribution security over that
strengthened baseline, or novelty over signed ancestry, is claimed.

Final local-model results (`qwen3.5:9b`, temperature 0):

- **24/24** full-trail requests accepted and user-verified, **0 false refusals**, all 24
  reworded; 23 pairs matched by final text with the shipped control.
- **24/24** accepted at each of one, two and three forwarding agents. Added time per agent:
  **+135 ms**, descriptive 95% interval **+9 to +262 ms**.
- Warmed privacy: **20/20 per cast** accepted, receipts and exact originals verified;
  paired added time **+65.5 ms**, descriptive interval **−21.5 to +152.5 ms**.
- Disclosure: 14 control/observation rows, eight endpoint observations, no failed expectations.
  Expected refusals are distinguished from honest successes.

These small repeated local tasks establish no general efficiency ranking. The fresh VM ran
NLIP/login-server processes; model calls used the existing Mac Ollama through a localhost
SSH tunnel. The model installation was not fresh, and this was neither separate physical
hardware nor independent replication. Guest dates are 21 November UTC; the final campaign
occurred on 22 November JST.

All **15 scripted evaluations** and **four model commands** exited zero on the same 91-file
source snapshot. The scripted wrapper remains **FAIL** because its old-table comparison
found eight intentional first-request call counts increased by one for the service's own
status check; the other 232 rows were unchanged. Timings and bytes are separate measurements.
[Exact review](../results/verification/2026-11-22-audit-final/table-change-review.json) and the
original failure are preserved; no failed wrapper is relabelled as a pass.

Claude independently checked the JUnit, source hashes, scripted receipt/result hashes,
table differences and audit comparison. The [joint review](claude-audit-review.md) records
resolved issues. [Final evidence](../results/verification/2026-11-22-audit-final/manifest.json)
includes receipts, frozen source and synthetic raw records. [The run register](run-register.md)
retains earlier source versions and failures.

Interpretation boundaries:

- Default-cache revocation first refused at **8.74–8.78 seconds**. Pre-recorded cancellation
  and trust withdrawal prevented the next affected action. Cancellation cannot undo an
  action; rejected replies after execution are counted separately.
- The deployed audit ran about 24 milliseconds after the last credential expiry and verified
  later revoked status separately. Passing later statuses into the verifier's reporting path
  has component coverage, not that deployed verdict.
- Dates are signer assertions, not trusted timestamps. Any key holder can backdate a claim.
  Offline verification does not retroactively authorize a live expired/revoked request.
- Privacy uses a configured sentence-line policy; authorized recipients can leak content.
  Partial compatible paths report weaker assurance; full policy is required at receivers.
- Replay memory remains process-local. Durable records do not prevent withheld/deleted
  evidence or reveal a never-recorded helper. Signatures do not judge rewrite correctness.

No video, presentation script, submission, publication, new novelty search or third-plan
implementation was added. Before reusing this completion claim, run
`python3 evaluation/check_completion.py`; changed pinned evidence/source makes it fail.
This gate enforces bookkeeping, not scientific truth.
