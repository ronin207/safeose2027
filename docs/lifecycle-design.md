# Third plan: verified against plan acceptance conditions

## Submission decision — 29 November 2026

Takumi approved deferring policy 4's token-dropping clause for this submission.
Conversation tokens remain identity-bound and are not invalidated by key rotation.
The approved token-dropping clause remains unimplemented and is deferred. Existing
verification does not establish compliance with that clause.

Per-message signature and credential checks remain in place, subject to the
recorded good-status cache window. This decision does not assert immediate
refusal of messages signed with a rotated-out key. The original agreement and
historical verification records below are unchanged; this dated decision resolves
the previously open disposition without marking the clause implemented or waived.

## Historical verification — 24 November 2026

24 November 2026 (JST). An independent reviewer reviewed the 13:14 snapshot and made the
explicitly authorised one-line fix to its own cancellation test. Memo, plan and
acceptance rules are unchanged. The earlier design/status documents are archived
locally, outside this repository. See
[final snapshot review](../archive/reviews/lifecycle-review.md) for evidence and bounds.

## 3.1 Automated enrolment and issuance — verified

Done when: a new agent joins without manual key setup.

The administrator supplies an identity-bound, single-use code. The agent generates
its own key and proves possession; the login server issues the credential. Only
the code digest is stored. Issuance does not grant another party's role permissions.
Codes remain bearer secrets; administrator operations are not public endpoints.

Policy A is unchanged: code redemption ends other outstanding codes for the name;
administrative revocation/recovery also ends them, even with no remaining live key.
Each code also expires at its own deadline. Renewal and rotation do not invalidate
unused codes. A surviving code cannot add a second live key or bypass recovery;
it can work after credential expiry if its own expiry is later. No counter was added.

Initial pending-key creation now uses a temporary file and atomic replacement.
A partial write leaves no candidate exposed and sends no request. A retry can
complete with exactly one issuance. Issued-pair reconciliation uses the signed,
read-only credential query; unknown and revoked keys cannot use it to obtain a
credential. Enrolment and the named retry conditions pass independently.

## 3.2 Renewal, rotation and expiry — verified

Done when: a rotated key works for new requests and old credentials expire as stated.

Renewal uses the same good, unexpired key. Rotation requires both keys' signatures
and immediately revokes the old key at the issuer. There is no claimed-signing-time
exception. Receiver enforcement retains the agreed ten-second good-status cache;
actions completed before enforcement, even with refused replies, remain reported
costs. New-key requests succeed after agents restart to load the new pair.

At expiry, an ordinary code can re-enrol a name whose keys only expired; previous
unrevoked keys are retired with reason expired. Before expiry it is already_enrolled.
A revoked name still needs authorised recovery. These conditions and the deployed
request behaviour pass. Issuer-key rotation remains outside the built scope.

## 3.3 Authorised recovery — verified for the plan condition

Done when: a recovered agent continues and a fresh key does not erase earlier refusals.

Administrator recovery revokes previous keys and supplies a fresh recovery code.
Earlier codes end and old keys remain revoked. The recovered agent serves requests;
a copied request remains refused after recovery and receiver restart, with no new
action. Trust withdrawal and old-key refusals remain enforced. Replay memory is
on disk in the lifecycle deployment.

Retirement copies now use repeatable key-specific folders and atomic writes for
both key and credential. The client checks both archived files on retry. Partial
archive writes and failed renames no longer block installation of the retained,
already-issued pair. Credential/key installation finishes and verifies the pair
before pending cleanup. Independent probes confirm no duplicate issuance and
complete archival of the old pair.

Policy 4's second sentence about dropping conversation tokens is unbuilt. Tokens
are identity-bound. This verification does not satisfy, implement or waive that
sentence; Takumi retains its disposition separately from the plan's condition above.

## 3.4 Shared conformance implementation — remains verified

The independent Node checker and all conformance inputs are unchanged this round.
Both static checkers match 348/348 vectors: 178 objects, 40 lifecycle, 101 messages
and 29 sender-signed messages. The Node checker uses Node built-ins without project
runtime imports. The previously reviewed README clarification and its provenance
remain pinned; no expected labels were adjusted.

This is static conformance, not exhaustive verification or independent execution
of all live procedures by the Node implementation. Uncovered refusal branches and
historical source exposure remain disclosed in the earlier conformance records.

## Evaluation and fresh reproduction

The review host and a new Ubuntu VM each passed 813 tests and all 87 expected evaluation
steps; both checkers matched 348/348, three Node tests passed, and all 38 independent
probe assertions passed. The guest had no host mounts or pre-existing project
environment; its 129 source/input hashes matched before and after. Final host
source hashes (130 files) also remained unchanged. E.third_reproduction is verified
for this final snapshot; earlier runs and failed probes remain retained.

Cancellation callers use '--' before generated request IDs, including the reviewer's own
network test. The evaluation reports cancellation as a command, checks the exact
ID's recorded status, and states that an earlier action stands. A no-separator
invocation with a leading-hyphen ID is the explicit negative control.

## Limits and stopping boundary

Keys switch by restarting agents. Privacy with lifecycle enabled was not run.
Both organisations use localhost. Arbitrary power-loss/shared-writer durability
is not established. A private key damaged after issuance cannot be reconstructed
by the client; preserved damaged material and administrator recovery are the stated
boundary. No new mechanism or further hardening round follows this review.

The entry is engineering work. No research problem, novelty or attribution-security
advantage over signed HTTP with retained logs is established by this verification.
