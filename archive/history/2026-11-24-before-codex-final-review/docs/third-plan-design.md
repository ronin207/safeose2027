# Third plan: implementation reviewed; completion remains open

24 November 2026 (JST). Serves plan.md tasks 3.1–3.4, now authorised by Takumi.
The approved memo, plan and acceptance rules are unchanged. Previous versions are
preserved in results/archive/2026-11-24-before-codex-second-pass/ and the earlier
first-pass archive. Current evidence: [Codex second pass](codex-third-plan-second-pass.md).
Implementation, evaluation and fresh-environment reproduction are separate.

## 3.1 Automated enrolment and issuance

Done when: a new agent joins without manual key setup.

An administrator issues a single-use, identity-bound code, normally valid ten
minutes. The agent generates its key locally and signs the enrolment request.
Only the code digest is stored. Issuance does not grant another party's role
permissions. Code issuance, revocation and recovery are administrator operations,
not public lifecycle endpoints. Codes remain bearer secrets.

Using one code ends all outstanding codes for the name. Revocation and recovery
also invalidate earlier codes (README S6b). The work-order phrase “any later event”
is broader than the implementation: renewal and rotation do not invalidate an
unused code. Codex reproduced redemption of such a code after the new credential
expires. The report records this wording discrepancy for Claude to resolve;
this document does not silently extend the implemented rule.

A retry with a pending key asks the login server the signed, read-only “credential”
question before creating a replacement. Unknown and revoked keys receive no
credential. Lost-first-reply enrolment and rotation now pass independently.
However, installation deletes pending state before saving cred.json: an injected
write failure strands enrolment retry with code_used (R4). Task 3.1 remains failing.

## 3.2 Renewal, rotation and expiry

Done when: a rotated key works for new requests and old credentials expire as stated.

Renewal keeps the key and requires an unexpired credential and a good key.
Rotation requires both old- and new-key signatures. The issuer revokes the old key
immediately and keeps its record with reason “rotated”. This is hard cut-over,
not “rotated at T”: a claimed signing time cannot prove signing before compromise.

Issuer cut-over is not immediate receiver enforcement. The agreed second-plan
status cache can keep a good answer for ten seconds. Old-key requests can still
cause actions during that interval, including actions whose replies the restarted
user client refuses. Those actions are counted as a cost in results/third_plan.md.
Once status is fresh, the old key is refused regardless of claimed signing time.

At exactly credential expiry, an ordinary code can re-enrol a name whose keys
only expired; previous unrevoked keys are retired with reason “expired”. At one
millisecond before expiry the answer is already_enrolled. Revoked names need
recovery even after expiry. Codex checked these boundaries in both stores.

Agents restart to load changed keys/credentials. Issuer-key rotation is excluded;
unfamiliar issuer keys are not automatically trusted. Prior signed records remain
audit evidence, not live authorisation. R4 also affects rotation: retry after the
credential-write failure creates a second new key. Task 3.2 remains failing.

## 3.3 Authorised recovery

Done when: a recovered agent continues and a fresh key does not erase earlier refusals.

The administrator revokes all keys for the name and issues a recovery code.
Earlier codes expire as described above; old keys remain revoked. The actual
SQLite migration prevents re-enabling a revoked key through iam_admin enrol,
Django admin or direct ORM update; Codex exercised all three paths.

Conversation tokens are identity-bound, not key-bound. Policy 4's second sentence
about dropping tokens is not built; this is an explicitly requested limitation.
Each message proves its current key. Cancellation is keyed by identity and request.
Deployed lifecycle receivers persist replay memory on disk across clean restart.
That does not establish power-loss durability or safe shared-file writers.

Ordinary recovery and retained refusals have deployed checks. Final verification
remains pending because recovery enrolment shares the installer affected by R4;
that recovery-specific write failure was not separately injected.

## 3.4 Shared conformance tests

Done when: another implementation can run them without our code.

Verified: the independent Node implementation matches all 348 static vectors:
178 objects, 40 lifecycle, 101 messages and 29 sender-signed messages. It uses only
Node built-ins and copied specification files, with no project runtime imports.
The first full run is preserved, with no expectation-driven corrections. The four
original JSON hashes match the first pass. The revised README supplied the missing
message rules. Source-exposure provenance is disclosed in the review.

This does not claim independent execution of live procedures S1–S21, exhaustive
coverage or an independent organisation's replication. No vector reaches
untrusted_org, bad_key inside a message or wrong_sender. Numeric lexical forms
1 and 1.0 also remain outside the vectors' agreed coverage.

## Verification and reproduction

Codex's host test result is 761 passed; run details and the separate end-to-end
result are pinned in the second-pass review. Historical failures remain retained.
Privacy mode with lifecycle enabled was not run. Both organisations use localhost.
No novelty, superiority over the signed-HTTP baseline or production claim follows.

E.third_reproduction remains pending. After the installer correction and final
source review, Codex will run a new local Ubuntu VM on this Mac with no host mounts
or reused project environment. This pass did not perform that run. The earlier
699-test VM applies only to its historical first/second-plan snapshot.
