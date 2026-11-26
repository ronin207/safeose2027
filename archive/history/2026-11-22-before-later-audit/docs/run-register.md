# Research run register

21 November 2026. Results are retained by source version. A later pass does not erase a
failed attempt or make an older measurement evidence for changed code. This register
covers the recorded artifacts available in this project, not unobserved work elsewhere.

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
| `results/fresh_vm.md`, `results/verification/2026-11-21/vm-tests.xml` | Successful new Ubuntu VM setup: 578 tests, source checks and no pre-existing project dependencies or host mounts. |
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
