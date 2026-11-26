# Codex third-plan review — 24 November 2026 (JST)

Historical first pass. The [24 November second pass](codex-third-plan-second-pass.md)
supersedes its current-status conclusions: all 348 conformance verdicts match,
R1–R3 pass, and the separate installer defect R4 remains open. Original first-pass
report and evidence are archived and retained.

Serves plan.md tasks 3.1–3.4 and the reproduction obligation. Takumi requested an
independent checker, lifecycle review and honest pending completion records.
No lifecycle production code was changed in this review. Memo, plan and acceptance
rules remain unchanged. Prior completion/state/design/gate files were preserved at
results/archive/2026-11-24-before-codex-third-plan/.

## Independent implementation, task 3.4

Codex wrote conformance/independent-node/check.mjs in JavaScript using only Node
built-ins (crypto/fs/path/url), from conformance/v1/README.md and the four JSON files.
No Python or nlip_trail imports. Neither core.py nor check_static.py was opened
while writing it. Important limitation: the same Codex conversation had earlier
read portions of core.py during a previous audit. This is not a fresh-context
blind or organisationally independent replication. The checker was written and
its first result retained before reviewing the new lifecycle implementation.

Command: `node conformance/independent-node/check.mjs` (Node v26.10.0).
First output: results/verification/2026-11-24-codex-third-plan/conformance-first.json.
It includes every vector's id, expected result, actual result, input hashes and
checker hash. The first checker and inputs are copied alongside it.

- objects.json: 178/178 verdicts match; zero differences.
- lifecycle.json: 40/40 verdicts match; zero differences.
- messages.json: all 101 are `not_implemented_missing_specification` rather than
  their expected verdict. Each is individually reported. These are unimplemented
  cases, not 101 demonstrated protocol rejection bugs.
- Exit status 1 is intentional: incomplete coverage cannot report success.
- No expected-answer-driven revisions were made. There is therefore no changed
  verdict requiring a README-sentence justification.

The README says the message rules "are not restated here" and refers to core.py.
Missing rules include exact wire/envelope hash construction, credential admission,
trail linkage and verification order, time boundaries and refusal precedence.
Claude must supply normative rules in the README, not modify the independent
implementation. The expected labels are not a replacement specification.

The checker also ran in a copied directory under /private/tmp containing only
check.mjs and the five input documents. conformance-isolated.json retains its
command, directory, exit code and complete output: same 218 matches and 101
unimplemented. This proves runtime independence for the implemented subset on
this host, not a fresh-machine run or full NLIP interoperability. An earlier
attempt using the platform-default temporary directory failed before JSON output;
no protocol verdict was inferred from that launch failure.

Two Node tests validate canonical serialization edge cases (numbers, UTF-16 sort,
invalid Unicode), strict encoding, shape, and independence from expect fields.
Command: `node --test conformance/independent-node/check.test.mjs`.
The live-server procedures S1–S17 were not implemented in the independent checker.

## Lifecycle implementation review — findings

Reviewed lifecycle.py, lifecycle_app/ (models, views/store, admin, routes and
migrations), lifecycle_deploy.py, durable.py, lifecycle settings/admin, and all of
tests/test_lifecycle.py, tests/test_lifecycle_network.py and tests/test_durable.py.
These files were read only after freezing the independent checker. Their runtime
imports in review probes are separate from the checker.

### R1 — lost-response retry destroys the enrolled key (3.1/3.2)

lifecycle_deploy.py `_pending` writes a newly generated key to the same
pending-key.pem on every enrol/rotate invocation. If issuance succeeds but its
reply is lost, the first pending file correctly preserves the issued key. A retry
replaces it before the server rejects the used code (or revoked old rotation key).
The client then lacks the issued private key and requires administrative recovery.

Reproduced enrolment using a real MemoryStore/Lifecycle with a mock transport that
commits the request and raises TimeoutError before returning its response. A retry
returned code_used and the surviving pending key no longer matched the issued key.
No network or real credential state was involved. A second probe exercised rotation
with the same commit-then-lose-response transport: retry returned credential_revoked
and overwrote the issued pending key as well. The first output is retained separately
from review-probes-with-rotation.json; reproduce_review.py was extended for this check.

Required correction: preserve unresolved pending key/request state, reconcile a
possibly committed issuance before generating another key, and test lost-response
retries for both enrolment and rotation. Do not merely make the test expect failure.

### R2 — expiry re-enrolment contradicts declared policy 2 (3.1/3.2)

Policy 2 in lifecycle.py states that an expired credential is not renewed and the
agent enrols again. MemoryStore.good_kids and DjangoStore.good_kids include expired
but unrevoked keys. An expired identity with a fresh ordinary code therefore gets
already_enrolled. The commit-time live-key check also omits expiry. Removing only
the first check would expose the history/recovery_required branch, not fulfil the
stated flow.

Reproduced in MemoryStore with a ten-second credential and time advanced eleven
seconds: fresh-key ordinary enrolment returned already_enrolled. The corresponding
Django predicates were inspected; this exact case was not separately run over TLS.
Required correction: implement the approved expiry re-enrolment rule or obtain
Takumi's explicit policy revision; do not silently reinterpret expiry as recovery.

Both probes and exact outputs are retained as reproduce_review.py and
review-probes.json (first pass) and review-probes-with-rotation.json (expanded pass). Command:
`PYTHONPATH=. .venv/bin/python results/verification/2026-11-24-codex-third-plan/reproduce_review.py`.

### Durability and cut-over limits (3.2/3.3)

Hard cut-over revokes the key immediately at the issuer, while receivers can retain
cached good status under the unchanged ten-second policy. Existing tests and the
latest network report explicitly demonstrate actions followed by refused replies.
Do not promise instantaneous pre-action refusal or acceptance of pre-rotation
requests based on a signer-controlled timestamp.

DurableSeenOnce syncs file contents and tests clean reopen, truncated trailing
writes and failed storage. Its startup replacement does not sync the parent
directory; power-loss durability is not established. It ignores malformed lines
anywhere, not only a partial trailing line, and has no shared-writer coordination.
These are review limitations, not executed power-loss or multi-process attacks.
Third-plan reproduction and complete acceptance remain pending.

## Retained evidence and regression verification

The supplied tests.xml reports 740 tests, zero failures/errors/skips. All 30 paths
in the supplied sha256.txt matched at review. These are retained results, not a new
Codex run. results/third_plan.md reports 44 expected outcomes. The run history admits
that earlier raw outputs were overwritten; prose history cannot restore them.

A fresh full-suite attempt in the sandbox gave 730 passed, 6 failed and 5 errors;
network sockets were denied (PermissionError). It is preserved as tests.log/xml,
not relabelled as security refusals. A separate approved host run enables localhost
TLS sockets and writes tests-host.log/xml. The host run finished with **740 passed, one failed** in 255.98 seconds. It is
not a passing full suite. The failing test was
test_nothing_brings_a_revoked_name_or_key_back_over_tls: free_base_port in
lifecycle_cast.py selected an ephemeral base whose offsets exceeded 65535 and
raised OverflowError before provisioning. The catch handles OSError only.
This is a third review finding (R3): bound the base port before adding offsets.
A focused retry is retained separately as network-retry.log/xml; it cannot erase
the failed full run. The focused retry passed (1 test, 33.38 seconds).

## Completion bookkeeping

Tasks 3.1–3.4 and E.third_reproduction were added as pending; the gate requires all
five and tests omission as well as pending status. Old verification hashes were
preserved rather than silently repinned after gate/document edits. Thus the gate
reports both pending third-plan work and stale historical pins. That is not proof
that historical runtime behaviour regressed. No current whole-project completion
claim is made. The old 699-test VM is not third-plan reproduction evidence.
