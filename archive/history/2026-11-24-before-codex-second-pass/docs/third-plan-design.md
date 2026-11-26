# Third plan: implementation supplied, verification pending

24 November 2026 (JST). Serves plan.md tasks 3.1–3.4. Takumi has authorised
third-plan work. This supersedes the 20 November design-only description, preserved
in results/archive/2026-11-24-before-codex-third-plan/docs/third-plan-design.md.
The approved memo, plan and acceptance rules are unchanged.

Claude supplied lifecycle implementation and a retained 740-test report. Codex's
review and independent conformance work are in [codex-third-plan-review.md](codex-third-plan-review.md).
Implementation, evaluation and fresh-environment reproduction are separate; none
of the new acceptance criteria is marked verified merely on this build report.

## 3.1 Automated enrolment and issuance

Done when: a new agent joins without manual key setup.

An administrator issues a single-use, identity-bound code, normally valid ten
minutes. The agent generates a key locally and signs its enrolment request. Only
the code digest is stored. Issuing a credential does not grant another party's
role permissions. Recovery, revocation and code issuance are local administrator
operations, not public lifecycle endpoints. Codes remain bearer secrets.

Implemented in lifecycle.py and lifecycle_app/, with a TLS client in
lifecycle_deploy.py. Review reproduced a lost-response retry overwriting the key
that was successfully enrolled. Acceptance remains pending correction/review.

## 3.2 Renewal, rotation and expiry

Done when: a rotated key works for new requests and old credentials expire as stated.

Renewal uses the same key while its current credential is unexpired and its key
is still good. Rotation requires signatures by both old and new keys. The issuer
marks the old key revoked immediately and preserves its record with reason
"rotated". There is no "rotated at T" acceptance rule: a signer's claimed time
cannot establish that it signed before compromise.

Hard cut-over describes the issuer's state, not immediate receiver enforcement.
The unchanged second-plan status policy caches good answers for up to ten seconds.
Old-key requests can therefore still cause actions during that interval, including
actions whose replies the freshly started user client refuses. Once status is
fresh, old-key requests are refused regardless of claimed signing time and must
be resubmitted using a live key. These outcomes are distinguished in the retained
results/third_plan.md; a reply refusal is not pre-action prevention.

The deployed agent restarts to load a renewed credential or rotated key. Issuer-key
rotation and recovery are excluded; an unfamiliar published issuer key is not
trusted on sight. Prior signed evidence remains available for audit, not automatic
live authorisation.

Review found that policy 2's ordinary re-enrolment after credential expiry is not
implemented: the expired key still counts as good for enrolment and causes
already_enrolled. The documented contract and implementation must be reconciled;
this document does not resolve the discrepancy by silently changing the policy.

## 3.3 Authorised recovery

Done when: a recovered agent continues and a fresh key does not erase earlier refusals.

The administrator revokes all keys for the identity and provides a recovery code.
Earlier unused codes are invalidated; old keys remain revoked. Sessions remain
bound to identity and each message proves its current key. Cancellation is keyed
by user identity and request, not replacement key. The deployed receivers use
file-backed replay memory across restart. Local database constraints prohibit
changing a revoked key back to good.

Existing tests cover clean restart and lost/recovered-key refusals. These are not
a proof of power-loss durability or safety when multiple processes share a replay
file. The replay file is synced, but parent-directory durability for replacement
is not established. Full acceptance and fresh reproduction remain pending.

## 3.4 Shared conformance tests

Done when: another implementation can run them without our code.

conformance/v1 contains schemas, 178 object vectors, 40 lifecycle vectors and 101
message vectors, plus procedures needing servers or time. Codex alone owns
conformance/independent-node. It uses Node built-ins and no Python or project
runtime imports. First pass matches all 218 static object/lifecycle verdicts.
Every message vector is explicitly unimplemented because the README omits its
normative rules and points at core.py. Claude must fix the specification, not the
independent checker. Until then 3.4 is incomplete. Static vector agreement does
not claim execution of the documented live-server procedures.

## Verification and reproduction

The 24 November retained report has 740 tests, no failures/errors/skips, and 30
listed source/input hashes matching at Codex review. Its earlier overwritten run
outputs cannot be reconstructed from a prose run history. Preserve all subsequent
runs. A new host regression run is recorded separately in the Codex review.
Fresh-environment reproduction of the third plan remains pending; the old VM
verification applies to the historical first/second-plan snapshot only.
