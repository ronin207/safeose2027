# Third plan: implementation reviewed; completion remains open

24 November 2026 (JST). Serves plan.md tasks 3.1–3.4, now authorised by Takumi.
The approved memo, plan and acceptance rules are unchanged. Previous versions are
preserved in results/archive/2026-11-24-before-codex-second-pass/ and the earlier
first-pass archive. Current evidence: [Codex snapshot review](codex-third-plan-final-review.md).
Implementation, evaluation and fresh-environment reproduction are separate.

## 3.1 Automated enrolment and issuance

Done when: a new agent joins without manual key setup.

An administrator issues a single-use, identity-bound code, normally valid ten
minutes. The agent generates its key locally and signs the enrolment request.
Only the code digest is stored. Issuance does not grant another party's role
permissions. Code issuance, revocation and recovery are administrator operations,
not public lifecycle endpoints. Codes remain bearer secrets.

Policy A: using one code ends all outstanding codes for the name. Administrative
revocation and recovery also end earlier codes, including revocation when no live
key remains. Codes also expire at their deadline. Renewal and rotation do not end
unused codes. A surviving code cannot add a second live key or bypass recovery;
it may work after credential expiry if its own lifetime has not ended. The broader
“any later event” wording is withdrawn. No counter mechanism was added.

A retry asks the signed, read-only credential question before replacing a pending
key. Installation now writes the credential and key atomically, checks the pair,
and removes pending state last. Codex's 12 requested write/cleanup interruption
checks pass, and missing/truncated/wrong-key credential repair issues no extra key.
The former deletion-before-credential-write defect is fixed.

Initial pending-key creation still uses a non-atomic write. A partial write then
error leaves retries raising ValueError before contacting the server. No issued
pair was lost, but automatic retry fails; task 3.1 remains open on that defect.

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
audit evidence, not live authorisation. A partial write while archiving the old
key now blocks subsequent retries: the replacement is issued and pending but
_retire cannot parse its incomplete archive. Task 3.2 remains failing on this
remaining R4 path; the credential-write retry itself no longer issues twice.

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

Ordinary recovery and retained refusals have deployed checks. Codex now separately
injected partial retirement copying during recovery: retry fails with ValueError
while the issued key remains pending and the old key is revoked. Task 3.3 remains
failing on that reproducible interruption path.

## 3.4 Shared conformance tests

Done when: another implementation can run them without our code.

The original verification matched all 348 static vectors, and the unchanged Node
checker still matches them. The current README adds policy-A live-procedure rows;
Takumi selected retaining and newly verifying the clarification (option b).
The old record remains archived; the new record pins the reviewed README. Vector
counts remain:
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

Host and a new Ubuntu VM each passed 797 tests and all 71 end-to-end steps. Both
conformance checkers matched all 348 vectors; the Node suite passed three tests.
The fresh VM had no host mounts or pre-existing project environment; 129 pinned
source/input hashes matched before setup and after evaluation. Codex's first VM
attempt omitted one historical test fixture (796 passed, one failed); that attempt
is preserved, and a second new VM with the complete input set passed.

E.third_reproduction is verified for this snapshot. The extra probes reproduced
the same pending-write, retirement-copy and cancellation-argument failures in the
fresh VM, so 3.1–3.3 remain open. The lifecycle generator also mislabels cancellation
as a state reading; the other business refusals and measured lifecycle commands
have the required action/key-record labels.

Privacy mode with lifecycle enabled was not run; both organisations use localhost.
Tokens remain identity-bound and agents restart for key switches. No arbitrary
power-loss/shared-writer durability, novelty or baseline superiority is claimed.
