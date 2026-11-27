# Research run register

21 November 2026. Results are retained by source version. A later pass does not erase a
failed attempt or make an older measurement evidence for changed code. This register
covers the recorded artifacts available in this project, not unobserved work elsewhere.

Paths under `results/archive/` and `results/verification/` in this register name folders
that are kept locally and are absent from this repository. The evidence included here is
under `archive/`.

## Added 27 November 2026: variation run of 22 November

The [retained variation run](../archive/variation/2026-11-22-run1/) contains the
original summary, raw requests, scorer outputs, labels and metadata. It remains
part of the experiment record although its numerical findings are excluded from
the short report. Read the summary with the
[dated correction and disposition](../archive/variation/2026-11-22-run1/DISPOSITION-2026-11-27.md):
both agents were named in `changed_by` in 118 of 126 honest full-trail requests,
not 126; semantic classifications remain unresolved; and the frozen exact-+2
attack outcome is separate from the later any-increase analysis. No experiment
was rerun, no original result was overwritten, and no verification hash was renewed.

## Historical register retained below

22 November audit implementation: all preceding completion results became historical.
The prior source/results are preserved in `results/archive/2026-11-22-before-later-audit/`.
An initial local audit test could not bind loopback under the sandbox; its authorized
network rerun successfully exercised retention, live revocation and live expiry, but the
offline worker failed during import because its socket-blocking test replaced Python's
socket class. This was a test-harness failure, not a security refusal. Both logs, inputs
and failed result are retained under `results/verification/later-audit-1795274414161962000/`.
An audit-hook guard corrected that import issue; the same retained records then verified
with all socket operations blocked. Final frozen-source runs are recorded separately.

The first audit revision passed 673 native tests. Its new VM setup ran the same suite:
672 passed and one privacy assertion failed on the three-character string `A17` in a
serialized wire record. Such a substring can occur in random base64 signatures/ciphertext;
the fixture now uses long private markers for whole-record scans. The failed run is retained,
not counted as a pass. Claude's final read-only review also found that a long-running handler
could leave ingress status evidence too old relative to its reply date. The source was
reopened to retain a signed service acceptance statement binding the ingress checks, rather
than widening the verifier's time window. That earlier revision's source archive, native
pass and VM failure are in `results/archive/2026-11-22-before-acceptance-record/`.

| Record | Outcome and use |
| --- | --- |
| `results/archive/2026-11-20-before-status-fix/` | Historical model results, including the recovered 83 ms run, with provenance. Superseded for current-code acceptance. |
| `results/archive/2026-11-21-before-completion/` | Earlier source and result tables before completion corrections. Historical derived TLS cells are not executed evidence. |
| `results/archive/2026-11-21-tls-first-attempt/` | Failed initial TLS-baseline attempt retained. Later executed TLS observations are separate. |
| `results/archive/2026-11-21-before-privacy-adoption/` | Completed pre-capability campaign: 476-test receipt, nine scripted evaluations, 60 model requests per cast and 60 at each path length. Does not validate later capabilities. |
| `results/archive/2026-11-21-capability-first-attempt/` | Four adoption cases failed because the client's URL normalization changed `/nlip-legacy`. All observations preserved; corrected route is `/legacy/nlip`. |
| `results/archive/2026-11-21-native-reproduction-reporting-failure/` | Native clean copy passed 578 tests and twelve evaluations; final wrapper failed because its script was edited during execution. The wrapper remains FAIL. Independent comparison found 240 unchanged non-timing rows. This is not the fresh-machine acceptance proof. |
| `results/archive/2026-11-21-vm-first-attempt/` | First VM attempt stopped before project setup after an erroneous mount guard. Unsupported configuration field and warning retained. Not counted as a clean-setup pass. |
| `results/archive/2026-11-21-before-vm-results/` | Top-level outputs preserved before installing VM tables. Mixed historical provenance is labelled; native capability results have their own runtime hashes. |
| `results/archive/2026-11-21-before-vm-results/results/capabilities.json` | Native corrected pre-review capability campaign: 56 observations, no failed expectations; six adoption stages plus full-policy controls, twelve requests per full/privacy cast in scripted and local-model modes. |
| `results/verification/native-capability-logs/` | Native capability raw application/model/timing logs. Synthetic data only; private keys excluded. |
| `results/verification/2026-11-21/capabilities.log` | Initial sandbox socket-bind failure; not a protocol failure or successful run. The authorized network rerun has a separate log. |
| `results/archive/2026-11-21-before-review-fixes/` | First successful fresh-VM setup and complete scripted/model campaigns, preserved before receiver-policy and observation fixes; source and synthetic raw logs included. |
| `results/verification/2026-11-21/review-focused-first.log` | Two new assertions initially predicted the wrong discovery refusal code. The actual checks were correct; corrected assertions and the 36-pass focused rerun are retained separately. |
| `results/verification/native-disclosure/` | Post-review scripted/model endpoint observation passed (14 rows, 8 endpoint records), with synthetic raw logs. No timing claim; full-suite tests overlapped part of this correctness observation. |
| `results/verification/2026-11-21/review-tests.log` | Native post-review suite: 585 passed, one cleanup assertion failed because the concurrent observation servers exited during its before/after process-list check. The demo itself passed. Retained; final fresh VM runs the suite alone. |
| `results/superseded/fresh_vm.md`, `results/verification/2026-11-21/vm-tests.xml` | Successful new Ubuntu VM setup: 578 tests, source checks and no pre-existing project dependencies or host mounts. |
| `results/verification/fresh-vm-export/results/verification/fresh-vm-scripted/` | Frozen VM scripted campaign: all twelve scripts and comparison exit 0; source unchanged; 240 compared rows, zero differences. Generated scripted tables also copied to top-level results. |

The final revised-source scripted campaign initially failed one capability-cast startup:
Linux refused the selected local port with `address already in use`. The other twelve
scripts and the comparison completed. A targeted retry of only `run_capabilities.py`
passed on unchanged source. The original failed receipt, failed service log and partial
capability observations are retained beside the retry and aggregate completion receipt.
Port probing is not a reservation; the research launcher can require a retry after a local
port collision. This is not reported as a protocol refusal or erased as a successful attempt.

Model evaluation in the VM uses fresh guest NLIP agents and login servers, but the already
installed host Ollama model through an explicit localhost SSH tunnel. It is not a fresh model
installation, another physical computer, a cloud deployment or an independent replication.
The guest campaign's receipt records command arguments, exits, source hashes and result
hashes; raw logs are retained separately. Status must be read from a completed receipt,
not inferred from the existence of a Markdown table copied into the guest beforehand.

Timing varies substantially across runs. The warmed privacy follow-up was specified after
seeing startup imbalance in the first native capability comparison. Both observations are
retained. Matched-output pairs estimate overhead only for those outputs; unmatched outcomes
and all requests remain in the available run artifacts. No general efficiency ranking follows.

Final revised-source evidence is in `results/verification/final-vm/`: the initial scripted
receipt, targeted capability retry and aggregate completion receipt, plus the complete
four-command model receipt. Current generated result files are copied from that export.
Only the top-level privacy timing Markdown has an added provenance note redirecting its
earlier-startup reference to the historical archive; measured values and the archived
generated file are unchanged. The final setup passed 586 tests without concurrent experiments.

## 22 November 2026: final audit and baseline closure

All dates in this paragraph are JST; guest-generated reports use 21 November UTC.
The final source is the 91-file snapshot in
`results/verification/2026-11-22-audit-final/vm-source.json`; frozen source bytes are retained
in `frozen-source.tar.gz` alongside it. A fresh Ubuntu 24.04.5 VM on this Mac ran setup alone:
699 tests, zero failures/errors/skips. Its no-host-mount/environment checks and JUnit are
retained. This is a fresh local VM, not independent hardware. Model calls used the existing
host Ollama through a localhost SSH tunnel; no fresh model installation or paid API.

The fifteen scripted evaluation commands all exited 0. The wrapper's comparison exited 1:
exactly eight old first-request call-count rows increased by one for the newly required
service credential-status lookup, while 232 compared rows were unchanged. The original
receipt remains FAIL. `table-change-review.json` records the exact before/after rows and
hashes; Claude independently reproduced that comparison by reading the tables. Timings
and bytes were deliberately excluded from this stable-row comparison and are retained as
measurements. No rerun was used to erase the comparison failure.

All four model commands subsequently exited 0, with complete/passed receipt and unchanged
source. Full trail:24/24 honest requests accepted and user-verified, zero false refusals,
24 model rewrites and 23 matching-output pairs. One/two/three-agent campaigns:24/24 each;
per-agent slope +135 ms (descriptive 95% interval +9 to +262). Warmed privacy:20/20 per cast,
all receipts/exact originals verified; paired +65.5 ms (−21.5 to +152.5). Deployed disclosure:
14 rows,8 endpoint observations, no failed expectations. The model receipt hashes all 36
output files; copied historical files among those 36 are not claimed as regenerated results.

Immutable exports:

- `results/verification/audit-final-scripted-export/`: final scripted outputs, original receipt,
  before tables, command logs and later-audit/comparison verifier inputs.
- `results/verification/audit-final-models-export/`: final model outputs, four-command receipt,
  command logs and scripted outputs carried forward unchanged.
- `results/verification/2026-11-22-audit-final/`: JUnit, environment/setup logs, source hashes,
  exact table review, both result archives, frozen source and synthetic runtime archive.
  `runtime-manifest.json` pins 13,426 files (42,707,472 uncompressed bytes). Signing/decryption
  keys, admin secrets and databases are excluded; private disclosures contain synthetic text.
- `results/archive/2026-11-22-before-final-audit-results/`: top-level files before final results
  were installed. Original native 673-pass source and VM 672-pass/1-fail attempt remain under
  `results/archive/2026-11-22-before-acceptance-record/`.

Current top-level generated reports are copied from the final export. The privacy timing
Markdown alone adds a provenance clarification locating the historical startup observation;
its unmodified generated report remains exported. The fresh-VM report remains the host's
completed setup report, not the RUNNING copy packed into the guest before setup.

The nine deployed later-audit checks passed. Offline verification ran after actual expiry
(about 24 ms beyond the last credential expiry), live revocation and server shutdown, with
socket operations blocked. The later revoked answer was verified separately; verifier
`later_statuses` reporting is component-tested, not claimed as part of that deployed verdict.
All 45 matched audit requests gave the same scripted attribution in the trail and the two
strengthened signed-HTTP profiles. Neither result establishes novelty or general superiority.

A read-only final archive recount verified all 13,426 file hashes and 42,707,472 uncompressed
bytes. `review-runtime.py` and `runtime-review.json` recount per-agent acceptance from service
actions and retained user records: 26 full records at each length, excluding one warmup and
one flush leaves 24 measured originals matching the exact request sequence; shipped has 25
including its warmup. This is evidence inspection, not a new run. The research SSH tunnel
and final VM were stopped after export; cleanup logs are retained in the final evidence folder.
