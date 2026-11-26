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
