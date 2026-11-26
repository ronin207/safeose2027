# Codex third-plan second pass — 24 November 2026 (JST)

Serves plan tasks 3.1–3.4. The user's pasted work order authorises Codex's checker,
review, host runs and completion records, while forbidding edits to Claude's
lifecycle implementation, its tests, exporters and conformance/v1. None of those
protected files was edited. The sole Python test-harness change is the upper bound
in Codex's tests/test_network.py. Original checker/state/ledger/review/design,
network harness and latest third-plan outputs are preserved with SHA256SUMS under
results/archive/2026-11-24-before-codex-second-pass/.

## Independent conformance (3.4)

Input: conformance/v1/README.md, "Checking a whole message", steps 1–5, "The three
hashes" and "Admitting a signed object", plus the JSON documents. Neither core.py,
check_static.py nor an exporter was opened before saving the first full output.
The conversation had read parts of core.py before this assignment; this historical
exposure was already disclosed. Separate code/runtime does not imply fresh-context
blinding or organisational independence.

Command: `node conformance/independent-node/check.mjs`.
Unedited first output: results/verification/2026-11-24-codex-second-pass/conformance-first.json.
Exit 0; 348 actual verdicts, all matching: objects 178, lifecycle 40, messages 101,
sender-signed message supplement 29. Each suite uses its own metadata and each
vector's time override. No not_implemented results, no differing vectors and no
expectation-driven code corrections. Thus there is no differing-vector justification
to invent. conformance-review.json records this and confirms unchanged SHA-256 for
schemas.json, objects.json, lifecycle.json and messages.json against the first pass.

A copied checker plus six input files ran in /private/tmp outside the repository:
348 identical matching results, exit 0. Node built-ins only; no Python or project
runtime imports. The independent implementation did not run the live procedures
S1–S21; they are covered separately by lifecycle review and host tests. The three
Node tests include JCS numeric/Unicode edge cases, expect independence, alias
collision and unknown-field rejection. Input snapshots and checker-first.mjs are
retained. The README's integer lexical ambiguity (1 vs 1.0) remains explicitly
outside vector coverage; matching these vectors does not resolve it.

## R1 — lost-reply retry: confirmed fixed for the requested scenario

New probes.py uses a real Lifecycle/MemoryStore behind a transport that commits
but loses ONLY the first response. In both enrolment and rotation, retry installs
the issued key in key.pem, leaves exactly one newly issued server key and removes
pending-key.pem. A pending key revoked meanwhile is preserved in retired/.
The original first-pass reproduce_review.py is untouched: its transport loses
every response and is not a valid pass/fail check for the new reconciliation query.

## R2 — expiry re-enrolment: confirmed fixed at the requested boundaries

Both MemoryStore and real DjangoStore probes use ten-second credentials:
- At exactly exp, an ordinary code issues a new key and the old reason is expired.
- At exp minus 0.001 seconds, ordinary enrolment returns already_enrolled.
- A name revoked before or after expiry needs recovery_required with an ordinary
  code issued after revocation (an older code is invalidated instead).

## R3 — port range: confirmed fixed; Codex harness bounded too

The lifecycle allocator returns 65529 for the highest legal candidate under a
socket test double and raises RuntimeError when all candidates exceed the bound.
No invalid bind is attempted. The same check exposed the old unbounded copy in
Codex's tests/test_network.py; it now skips bases above 65529 and the deterministic
probe verifies RuntimeError for all-high candidates. This is a test-harness fix,
not a change to Claude's protected implementation.

## New credential query and permanent revocation checks

MemoryStore probes verify valid and repeated questions return the credential
without changing credentials, revocations, codes, replay entries, reasons or
lifecycle events. Unknown/wrong-identity keys return no_credential; forged and
stale requests are refused; revoked keys return credential_revoked and do not
change state. Real Django HTTP views (Django test client, temporary SQLite) also
return the expected results and leave the four protocol tables unchanged.

A temporary migrated database tested three resurrection attempts:
- iam_admin enrol on a revoked AgentKey: IntegrityError, still revoked.
- Direct ORM update to good=True: IntegrityError, still revoked.
- Authenticated Django admin page: good is not editable; a crafted POST containing
  good=on is ignored (302 response), and the row stays revoked.
These exercise the actual migration and admin views. They are local in-process
Django checks, not a remote penetration test. probes.json has 21 passing checks;
database-probes.json has 19 passing checks.

## R4 — newly added adoption path discards its recovery state too early

Location: lifecycle_deploy.py, _store/_adopt. _store writes key.pem, removes
pending-key.pem and pending-request.json, then writes cred.json. The _adopt
comment promises that a crash at any point is repaired by the next attempt.
That claim is contradicted by an injected OSError at the final credential write:

- Enrolment: key.pem exists, no pending key or credential remains; retry returns
  code_used rather than adopting the already-issued credential.
- Rotation: the same interruption leaves no credential/pending state; retry issues
  another new server key instead of completing the first rotation (two new keys).

adoption_probe.py uses real lifecycle operations and a local file-write fault,
not a simulated signature or fabricated server verdict. adoption-probe.json keeps
both observations. This is distinct from losing the network response (R1), which
now passes. No physical power-loss durability claim follows from this probe.

Claude should keep pending recovery state until both active key and credential are
successfully installed, and add interrupted-adoption regressions for enrolment and
rotation. If making a narrower crash-recovery claim is proposed instead, it must be
explicitly reviewed, not hidden by changing the expected answer. Codex has not edited
these protected files. Tasks 3.1/3.2 remain still failing on R4; 3.3 remains pending
because recovery enrolment shares the same installation path (that recovery variant
was not separately fault-injected). This is not a claim that the ordinary recovery
scenario or permanent-revocation checks failed.

## Code invalidation wording discrepancy

README S6b promises invalidation after another code is used or the name is revoked
or recovered. The work order says “any later event”. Renewal and rotation do not
invalidate outstanding codes: code_event_probe.py reproduced an earlier ordinary
code still marked unused after each event and accepted at the resulting credential's
expiry. code-event-probe.json preserves both results. This is consistent with S6b,
but does not establish the broader phrase. Claude should clarify which events are
intended before any broader guarantee is recorded. No protected implementation or
specification was changed to guess that policy.

## Host suites and end-to-end run

The requested host pytest command exited 0: 761 passed in 333.41 seconds;
tests.xml and tests.log retain the full result. This matches Claude's 761/0.
`node --test conformance/independent-node/check.test.mjs` exited 0: three passed,
zero failed (node-tests.log). No production implementation was changed between
these commands and this review. Every attempt has its own retained output;
no failing run was overwritten by a retry.

The requested end-to-end command, with label 2026-11-24-codex-second-pass,
exited 0: 59 steps, zero not as expected, matching Claude's 59/0. The dated
third_plan.json pins its source snapshot; all those hashes still match. Run UTC
date 23 November corresponds to 24 November JST. The earlier generated outputs
were archived before this run; the new outputs are also copied into its dated
evidence directory.

Rotation rounds counted 2, 7 and 9 actions whose replies were refused, with first
pre-action refusals after 2.72, 7.90 and 7.61 seconds. The table correctly labels
these as a cost, not prevented actions. These are counts at this run's sending
pace, not rates or a general bound. Renewal median was 11.1 ms over 20 local samples.

Reporting gap: the literal “every refusal has no action or ACTION TAKEN, reply
refused” check is not fully satisfied. The three rotation terminal rows have only
credential_revoked in the verdict cell (their step text says before any action).
The replay row has only 403 replayed; its separate action-count row is zero.
Several lifecycle-operation refusals likewise show only their refusal code.
The aggregate rotation cost is explicit, but is not a per-request labelling record.
Claude should make the generated reporting consistently explicit, distinguishing
business actions from lifecycle state changes. Codex did not edit the protected
generator or relabel the retained generated output.

## Limits required by the work order

- Conversation tokens are tied to identity, not key; dropping tokens on recovery
  (the old policy 4 wording) is not built. Each message still proves its key.
- Agents restart to switch keys/credentials; no live key-switch claim.
- Privacy mode was not exercised with lifecycle enabled in the campaign.
- Both organisations ran as separate processes on localhost, not separate networks.
- Message vectors do not reach untrusted_org, bad_key inside a message or
  wrong_sender. The README also identifies uncovered cycle-check branches.
- File-backed replay memory is tested across clean restarts. Power-loss persistence
  and shared replay-file writers are not established by those tests.

## Acceptance and next step

3.4 is verified for the stated independent static conformance condition. 3.1 and
3.2 are still failing on R4; 3.3 is pending the shared installation-path correction
and re-review. E.third_reproduction remains pending. I will use a new local Ubuntu
VM on this Mac, with no host mounts or reused project environment, after the R4
correction and a final source snapshot. No fresh run was performed in this pass;
a copied directory or host regression is not a substitute. No paid/cloud resources
or model calls are needed. Submission remains out of scope.

Historical evidence hashes will not be refreshed to force the gate to pass.
