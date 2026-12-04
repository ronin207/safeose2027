# Third-plan evaluation: run history

`results/third_plan.md` and `.json` hold the latest run of `evaluation/run_third_plan.py`.
Earlier runs on the same day overwrote those two files; what they showed is kept here.

| Run (24 November 2026, JST) | Steps | What it reported about rotation | Status |
| --- | --- | --- | --- |
| 1, about 00:35 | 42, 0 differing | 0 requests accepted through the old key; first refusal 0.96, 0.88 and 0.97 seconds after rotation | **Wrong reading.** The script counted any refused request as "refused". Alice's app is a new process per request, has no remembered status, and refused the *reply*; the service had already acted. |
| 2, about 00:45 | 42, 0 differing | same figures (only the expiry step's code was changed from a recovery code to an ordinary one) | Same wrong reading. |
| 3, about 00:55 | 42, 0 differing | 1, 6 and 7 requests acted on through the old key with the reply refused by the user's app; first refusal before any action after 2.0, 7.0 and 7.9 seconds | Correct reading: each request now records whether the service acted. |
| 4, latest | see `third_plan.md` | as run 3, plus two steps added after review: an unused code after a revocation, and the second plan's administrator command on a revoked key | Run after two defects were fixed (below). |

Defects found by review on 24 November and fixed before run 4:

- An unused recovery code stayed valid after a later revocation and re-admitted the name
  with a live key. Reproduced in one process before the fix ("issued, live keys: 1").
  Every unused code for a name now ends when the name is revoked, recovered or enrolled.
- The second plan's administrator command (`iam_admin enrol`) set a revoked key back to
  good. Reproduced over the deployed login server before the fix. A rule in the database
  now refuses that change.

The first run's raw files were not kept; the figures above are from this session's output.

## Runs after the independent review's second pass (24 November 2026, JST)

Each run has its own folder under `results/verification/` with commands, exit statuses,
logs, source hashes and its own copy of `third_plan.md` and `.json`. None was overwritten.

| Folder | Tests | Evaluation steps | Outcome |
| --- | --- | --- | --- |
| `2026-11-24-installation-fix` | 780 passed | 61, 0 differing | Passed. Before the policy wording, mismatch repair and lifecycle labels were added. |
| `2026-11-24-policy-a-r4-completion` | 794 passed, **1 failed** | 71, **10 differing** | **Failed.** Nine steps and the test: the expiry checks used one-second codes and 20- or 25-second credentials counted from the start of the check; the new record read before each command made the codes expire before use, and on a busy machine a renewal came too late. One step: an expectation string that did not match the new label ("404 unknown operation"). All ten interrupted-installation steps were as expected. |
| `2026-11-24-policy-a-r4-completion-flaky-hunt` | expiry test, 8 runs, 8 passed | not run | Looking for a failure seen once (a command that printed no result). Not reproduced here. |
| `2026-11-24-policy-a-r4-completion-run2` | 795 passed | 71, **1 differing** | **Failed.** The harness now kept a crashed command's error text: `enrol: error: the following arguments are required: code`. The one-time code began with a hyphen and the command read it as an option. About one code in 64 did. The failure seen once before left no error text, so it cannot be shown to be the same one; it is consistent with it (same step, a command that printed nothing, and one failure in about thirteen runs fits one code in 64 with several codes per run). |
| `2026-11-24-policy-a-r4-completion-run3` | 797 passed | 71, 0 differing | Passed, after codes were made never to begin with a hyphen. This is the run `third_plan.md` and `.json` now hold. |

The expiry checks now take every wait from the credentials' own expiry times (45-second
credentials) and use one-second codes only for the one step that tests a code's expiry.

## Run after the final independent review (24 November 2026, JST)

| Folder | Tests | Evaluation steps | Outcome |
| --- | --- | --- | --- |
| `2026-11-24-pending-retire-cancel-fixes` | 813 passed | 87, 0 differing | Passed at the first attempt. Fixes: the pending key is created through a temporary file; archive copies are repeatable and repaired; request ids go after `--` in the cancel command. This is the run `third_plan.md` and `.json` now hold. |

Step count 71 to 87: the cancellation row became three command rows plus the request it
cancels (+3), and the cut-short stage added 13. No expected outcome was relaxed.
