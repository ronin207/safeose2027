# Codex review of the 24 November 13:14 snapshot

Scope: Takumi's bounded review of Claude's second-round pending-key, retirement-copy
and cancellation corrections. No new mechanism, policy-B counter, prior-work search
or further hardening campaign. Claude's lifecycle files, tests, exporters and
conformance/v1 were not edited. Codex changed only its own tests/test_network.py
invocation to pass the request ID after `--`; earlier files/results are archived at
results/archive/2026-11-24-before-codex-1314-review/ with SHA256SUMS.

## Snapshot and Claude's retained results

Reviewed docs/claude-third-plan-corrections.md, Second round, and the evidence under
results/verification/2026-11-24-pending-retire-cancel-fixes/.
Confirmed JUnit: 813 tests, zero failures/errors/skips. Evaluation: 87 steps, zero
not as expected. Both checkers: 348/348. All 32 source hashes are identical before
and after and match the submitted snapshot. The command logs include trailing
exit information after JSON; parsing the JSON payload separately confirms the
reported figures. These retained results are distinct from Codex's own runs.

## Re-pointed interruption probes

The old probes targeted deploy._write_private, which no longer writes these files.
They cannot demonstrate an injected failure on the new snapshot. Their historical
outputs remain unchanged. The new atomic_probes.py targets the actual .tmp write
and os.replace in _write_atomic, and asserts that every intended injection fired.

38 checks pass:
- 12 issued-pair installation/cleanup interruptions across enrolment, rotation and recovery.
- 12 missing/truncated/wrong-key credential and unauthorised-repair checks.
- 14 re-pointed checks: partial temporary-file writes and pre-rename failures for
  initial pending creation (all three operations), and retired key/credential
  copies (rotation and recovery).

For initial pending-key failures, no request is sent and no key is issued; retry
issues exactly one key. For retirement failures, the replacement is already
issued and remains pending; retry installs that same pair without another issuance.
The old key remains revoked, its archived key and credential are complete, and
pending/temporary files are gone. This closes the previously reproduced partial
pending/retirement write paths. No arbitrary power-loss or concurrent-writer claim
follows. Damage applied afterwards to an issued private key remains outside the
recoverable boundary; preserving damaged bytes does not reconstruct that key.

Claude's additional deployed archive-copy probes cover the complementary
rotation-credential and recovery-key cases, with a new process retry and unchanged
server key counts. The standard network suite/evaluation separately exercise
process interruption, TLS, issuance, credential expiry and recovery.

## Cancellation correction

Cast.cancel and the evaluation pass the full request ID after `--`. The generator
now reports cancellation as a command, reads back the exact ID's status and states
whether an earlier action stands. A leading-hyphen ID succeeds with the separator;
the no-separator invocation remains an explicit negative control, not a failure
of the supported command. Codex's tests/test_network.py caller now uses the same
safe form. No request-ID format or protocol was changed.

The deployed command check reaches recorded cancellation for the exact ID; the
cancelled-request refusal check is in-process. No single new deployed sequence
combines those two checks, and this review does not claim otherwise. This does
not introduce an additional acceptance condition for third-plan tasks 3.1–3.3.

## Plan acceptance decisions

The decisions below use plan.md's actual conditions, not a new hardening standard.
All three are verified against Codex's own host and fresh-VM runs below.

- 3.1 — verified: a new agent joins without manual key setup. The client creates its key,
  redeems an administrator-issued identity-bound code, and the deployed chain
  accepts the newly enrolled agent. The named interruption findings are closed.
- 3.2 — verified: a rotated key works for new requests and old credentials expire as stated.
  The deployed new-key requests succeed; old keys are revoked with the agreed
  status-cache delay, expiry is enforced, and ordinary re-enrolment after expiry
  works. Completed actions with refused replies remain measured costs.
- 3.3 — verified: a recovered agent continues and a fresh key does not erase earlier refusals.
  Administrator recovery revokes earlier keys; the new key works. A copied request
  remains refused after recovery and receiver restart, without a new action;
  trust withdrawal and old-key refusals remain enforced.

The unbuilt second sentence of policy 4 is a separate reserved decision for Takumi.
This review neither implements it nor treats its absence as satisfying that sentence.
The plan's recovery acceptance condition is assessed as written.

## Codex host and fresh-environment verification

Codex host: 813 tests, zero failures/errors/skips, 541.99 seconds; evaluation 87/87
expected outcomes, exit 0. Both static checkers match 348/348 and all three Node
tests pass. All 38 independent probe assertions pass. All 130 final source/input
hashes remain unchanged before and after these runs. One initial host-suite launch
was rejected because automatic approval review timed out before process creation;
the permitted retry launched successfully. It was not a test failure.

Fresh final-source reproduction: a new Ubuntu 24.04.5 ARM64 VM, with no host
filesystem mounts or pre-existing project environment, vendor checkout or uv.
Setup: 813 passed, zero failures/errors/skips in 237.99 seconds. Evaluation: 87/87
expected outcomes, exit 0. Both checkers: 348/348; Node v22.14.0 unit tests: 3/3;
all 38 independent probe assertions pass. All 129 guest source/input hashes match
before setup and after evaluation; all 130 host final-source hashes are unchanged.
The historical conformance-first.json required by a test was included and hashed.
The driver exited 0 and the VM was stopped. Evidence is under
results/verification/2026-11-24-codex-1314-fresh/.

E.third_reproduction is newly verified on this final source. This is a fresh local
VM on the same Mac, not separate physical hardware or independent organisational
replication. No model or paid calls were used. No finding remains from the bounded
checks requested for this snapshot. The new acceptance records do not certify
arbitrary power-loss durability, shared-file writers or every possible attack.

## Provenance and stopping boundary

The submitted snapshot is pinned before edits. The final source is separately
pinned after the one-line Codex test fix. Original outputs, prior failed probes,
verification records and historical evidence hashes are preserved. 3.4's reviewed
README, vector JSON and independent checker are unchanged in this round.

No further mechanism or hardening round is proposed. Takumi retains the decisions
on submission/walking away/deciding later, a dated variation-run correction, finishing
the prior-work check, and policy 4's unbuilt second sentence. Recording those
reserved decisions does not execute any of them.

## Position and stop

Memo and plan describe an engineering entry and never made a research claim.
First plan, second plan and evaluation are built and verified on the retained
evidence; third-plan 3.1–3.4 now meet their plan acceptance conditions. A research
problem is not established. The signed trail adds no attribution security over
signed HTTP with logs kept under the compared assumptions.

The one open observation is 8 of 126 signed requests arriving with wrong or missing
order details, in one run, not repeated and not checked against prior work.
This review does not correct or extend that run. No new mechanism, policy-B counter
or further hardening round was started. Work stops at this verification record.
