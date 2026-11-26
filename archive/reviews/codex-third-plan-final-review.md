# Codex review of Claude's correction snapshot — 24 November 2026 (JST)

Serves plan tasks 3.1–3.3, conformance provenance and fresh reproduction. No Claude
lifecycle file, test, exporter, conformance/v1 file or independent checker was edited.
Review probes and the fresh-VM harness are separate files under
results/verification/2026-11-24-codex-final-review/. Earlier documents/results were
archived with hashes at results/archive/2026-11-24-before-codex-final-review/.

## README decision and report location

After inspecting the diff, Codex recommends option (b): retain and review the
clarification rather than restore a file merely to recover its old hash. The initial
recommendation for (a) was too conservative and was corrected in conversation.
Takumi selected (b): retain and newly verify. The dated readme-review.json records
the row-by-row review. The previous 3.4 record and archived README remain preserved;
a new verification records the current README rather than rewriting the old run.

S6b makes explicit that revocation with zero good keys still ends outstanding codes.
S6c/S6d describe policy A's unchanged behaviour: renewal/rotation leave a code
unused, it cannot add a live key, and it can be redeemed after credential expiry
if it has not itself expired. S6e is supported for protocol rejection, not a failed
client command or lost reply after committed issuance. It states only that codes,
keys and credentials do not change; it must not be expanded to a claim that all
bookkeeping, including request-replay records, is unchanged. The static
message-checking rules and all vector JSON files are unchanged.

Claude's attributed correction report can remain at docs/claude-third-plan-corrections.md.
It is a review/handoff record, not authoritative acceptance evidence by itself.

## 1. R4 — requested injection points pass; retirement interruption still fails

Codex's independent_probes.py uses real Lifecycle and MemoryStore operations with
local transport dispatch. For enrolment, rotation and recovery, failures at
_write_atomic(cred.json), _write_atomic(key.pem), _clear_pending, and after removal
of pending-request.json all satisfy the requested retry condition: pending key is
the issued key, retry installs that same key and credential, one new server key,
no pending files left. All 12 cases pass. No protected tests were changed.

A deeper interruption inside the new retirement copy fails, for rotation and
recovery. retirement_probe.py writes only the first 25 bytes of retired/.../key.pem
and raises OSError in deploy._write_private. This happens after server issuance.
The next two attempts raise ValueError when _retire scans that incomplete archive.
The issued replacement remains safely in pending-key.pem; the old active key is
revoked; the replacement is never installed. Exactly one new server key exists.
This is a failure of retry recovery after a file-operation interruption, not a
power-loss claim. It keeps R4 open for 3.2/3.3, despite the earlier loss-of-pending
bug being fixed. Evidence: retirement-probe.json.

Claude should make retirement copying repeatable after partial writes and ensure
an incomplete archive does not prevent installation of a retained issued key.
Preserve the damaged evidence; do not silently discard private-key material.
Add partial-write regressions, not only a failure before _retire begins.

## 2. Repair with no pending key

Six independent checks cover enrolment and rotation with an issued key.pem and a
credential that is missing, truncated or belongs to another key. All query the
login server first, install its original credential, and issue no additional key.
Six further checks use an unknown, revoked or wrong-identity key with no credential:
none is adopted, none authorises enrolment without a valid code, and no new key is
issued. These are local component probes, distinct from the deployed host checks.
The 24 assertion cases in independent-probes.json pass (12 installation, 12 repair).

## 3. Truncated pending-key file

Agree with Claude's narrow statement: interruption during its initial write occurs
before any request is sent, so no already-issued pair is lost in that sequence.
However, this is reachable through an ordinary file-operation failure in the
supported client, not only arbitrary external corruption. Codex partially wrote
the initial pending key then raised OSError, for enrolment, rotation and recovery.
Both subsequent retries raised ValueError; no network call or issuance occurred.

This is a separate retry-availability defect. Initial enrolment needs manual repair,
and authorised recovery can remain blocked after old keys were revoked. It does
not by itself contradict preservation of an already-issued pair, but it contradicts
an unqualified promise that the next attempt repairs every interrupted file step.
Claude should prevent a partial pending file from becoming the durable candidate,
and specify conservative handling of an unreadable existing candidate. The probe
is not evidence that arbitrary disk corruption can safely be repaired by deleting
an unknown key. Evidence: final three rows of independent-probes.json.

## 4. Policy A

The requested consequences are covered in tests/test_lifecycle.py: two outstanding
codes (redeem either), revocation with zero live keys, recovery invalidating older
codes, protocol refusals, renewal/rotation leaving codes unused, code expiry,
redemption at credential expiry, and inability to bypass recovery. Existing tests
also cover concurrent redemption. New tests use MemoryStore; the host network
suite and deployed evaluation are separate database/network evidence.

Codex reran the unchanged code_event_probe.py: renewal and rotation still leave
the code unused and it is accepted at credential expiry. The lifecycle migration
files remain only 0001_initial.py and 0002_revoked_for_good.py. No counter/migration
for B was introduced. Policy A is a deliberate rule, not an unresolved policy gap.

## 5. Reporting

All 71 retained steps have service_action. Business-request refusals explicitly
say no action or ACTION TAKEN, reply refused. Lifecycle issuance/renewal/refusal
rows carry key-record labels. Rotation counts completed actions with rejected
replies as costs, not prevention. State-reading rows are separately marked.

One misclassification remains: the cancellation row actually runs a command but
is labelled 'a reading of state, nothing asked'. Thus the broader 'every login-server
command is labelled' claim is not literally satisfied. The measured lifecycle
commands do have key-record labels; setup/admin operations performed between
reported steps are not an exhaustive command log. No claim of unchanged codes or
request-replay bookkeeping follows from an unchanged key record.

## 6. Generated command-line values

new_code correctly rejects leading hyphens while permitting internal hyphens and
underscores; its deterministic and command-parser tests cover the intended fix.
But it is false that no other generated value reaches a command line. make_origin
uses token_urlsafe(16) for rid. run_third_plan.py passes the resulting rid to
'nlip_trail.deploy cancel STATE RID'. A real randomly generated leading-hyphen rid
made argparse exit 2 before cancel was called. Inserting '--' before rid parsed
correctly. Evidence: cli_probe.py and cli-probe.json. This is an argument-parsing
failure, not shell injection. Public keys/key IDs also reach iam_admin argv, but
that command indexes argv directly rather than interpreting them as options.

Claude should make the evaluation cancellation invocation accept the full generated
rid alphabet, and add a deterministic leading-hyphen case. The broader project
cancellation entry point should have a documented safe invocation. Codex made no
production or protected evaluation edit.

## 7. Hash coverage

Claude's 13 shared before/after source entries match; the after file additionally
lists two generated results. The evaluation's 18 embedded source hashes match the
snapshot. The 34-entry manifest is honestly labelled as taken after the run and
is useful for handoff, not retrospective proof of full before/after coverage.

Codex elected to run independently, as requested, with 129 source/input files
hashed before the host runs. Final comparisons and the fresh guest's own source
checks are retained separately. Neither the missing historical coverage nor an
old hash is repaired by silently changing an earlier receipt.

## Independent host and fresh-environment runs

Host suite: 797 passed, zero failures/errors/skips, 495.24 seconds. Host evaluation:
71 steps, zero not as expected, exit 0. Both checkers match 348/348 and the Node
unit suite passes all three tests. The host rotation rounds each recorded one
completed action whose reply was refused; first pre-action refusals occurred at
6.78, 6.88 and 6.92 seconds. Those counts are costs at the measured sending pace.
All 129 source/input hashes match before and after the host runs.

Fresh attempt 1: a new Ubuntu VM ran setup with 796 passed and one failed. Codex's
transfer had excluded results/verification, omitting the historical conformance-first.json
read by a protected test. The FileNotFoundError, full log and JUnit are preserved
under 2026-11-24-codex-third-fresh. This was a packaging error in Codex's harness,
not a product fix or a relaxed test. A second new VM included and hashed that input.

Fresh attempt 2, results/verification/2026-11-24-codex-third-fresh-run2:
797 passed, zero failures/errors/skips in 275.17 seconds; 71/71 evaluation steps;
Node v22.14.0 and Python checkers both match 348/348; three Node unit tests pass.
The guest used Ubuntu 24.04.5 ARM64 and Python 3.12.3. No host filesystem mounts,
pre-existing project environment, vendor checkout or uv were present before setup.
All 129 guest source/input hashes matched before setup and after evaluation. The
127 shared host/guest manifest entries match; the guest additionally pins Python's
version selector and the historical test fixture, while the host manifest also
includes the variation checksum and vendored-source licence. Those latter files
were copied too but are outside the guest source hash selection.

The guest independently reproduced the 24 passing probe assertions, all three
pending-write failures, both retirement-copy failures, and cancellation's leading-
hyphen parser failure (the argument-separator control succeeds). Fresh rotation
costs were 0, 18 and 18 completed actions with refused replies, with first pre-action
refusals at 1.67, 8.31 and 8.54 seconds. Different sending pace/cache age from the
host run prevents treating the counts as a security or efficiency ranking.

The second driver exited 0, source hashes were unchanged, and both VMs were stopped.
Their state and complete evidence are retained. E.third_reproduction is verified
for this reviewed snapshot; this is reproduction on a new local VM, not another
physical machine or independent organisation. It does not close known defects.

## Acceptance

3.1 remains still failing on interrupted initial pending-key creation; 3.2 and 3.3
remain still failing on partial retirement copying, with the same pending-key
limitation also affecting their client paths. Ordinary success and the targeted
R4 write/cleanup checks pass, but they do not establish the broader retry claim.
3.4 is newly verified on the retained README under Takumi's option-(b) decision;
its original static result and verification record are preserved. Fresh-environment reproduction is verified for this snapshot, with the first
packaging failure retained.

No new policy mechanism, model campaign, production readiness, novelty or advantage
over the strengthened signed-HTTP baseline is claimed.
