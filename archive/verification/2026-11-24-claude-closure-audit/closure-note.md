# Closure note: Claude's audit of the final records

24 November 2026 (JST). Written by Claude on a pasted four-step order: check Codex's
completion statements against memo.md and plan.md, audit the completion gate's
remaining failures, return one closure note, stop. No existing project file was
changed. The only addition is this folder with three files (this note, the gate
output, the hashes of the files read). Nothing was re-run except
`python3 evaluation/check_completion.py`, twice: its output after this folder was
added is identical to the saved one. No hash was refreshed.

Files read in full: `docs/codex-third-plan-1314-review.md`,
`docs/codex-third-plan-final-review.md`, `STATE.md`, `docs/research-completion.md`,
`docs/third-plan-design.md`, `memo.md`, `plan.md`, `docs/acceptance-rules.md`,
`evaluation/check_completion.py`. Read by script or search only:
`docs/completion.json`, `README.md`, `docs/run-register.md`, the JUnit files and
source manifests under `results/verification/2026-11-24-codex-1314-*`.

## 1. Codex's completion statements against the memo and plan

The statements match plan.md's acceptance conditions for 3.1 to 3.4. I found no
statement that claims more than the retained evidence shows. Four specific points,
none of which reverses a verification:

1. **README.md contradicts the current status.** Lines 28 to 29 say the third plan is
   "not built; written as design", and line 219 lists `docs/third-plan-design.md` as
   "The third plan, as design only". `STATE.md`, `docs/completion.json` and
   `docs/third-plan-design.md` say 3.1 to 3.4 are built and verified. README.md has
   not changed since 22 November and is pinned by the `E.all_runs` record only
   (checked across all 35 records), so correcting it adds one stale pin to a record
   that is already stale.
2. **The 3.2 condition is paraphrased in the ledger.** plan.md: "A rotated key keeps
   working for new requests and old ones expire as stated". Ledger and review: "A
   rotated key works for new requests and old credentials expire as stated". What is
   built: the old key is revoked at rotation (policy 3, approved by Takumi on
   24 November), and receivers enforce that within the ten-second status memory of
   acceptance rule 8. Old keys do not run to their expiry. The condition is met only
   with policy 3 read as the "as stated". The cost is reported, not hidden:
   `docs/codex-third-plan-final-review.md` gives, for its fresh run of the earlier
   snapshot, 0, 18 and 18 actions completed through the old key with the reply
   refused, and a first refusal before any action at 1.67, 8.31 and 8.54 seconds.
3. **docs/research-completion.md mixes two dates.** Its new header says "engineering
   entry" and third plan verified. Its 22 November body still says "This is research
   completion" (line 17) and "No ... third-plan implementation was added" (line 91),
   and the third-plan table row links the first review, not the 13:14 review. The
   header says the body describes the earlier snapshot, so this is confusing, not
   false.
4. **Two memo and rules sentences reach further than what 3.4 and 3.2 verify.** The
   memo's third plan names "interoperability with other NLIP implementations"; the
   evidence is one independent checker written by Codex in Node that ran 348 static
   vectors, and no other NLIP implementation ran them. Acceptance rule 2 says
   "Replacing a login server's key is part of the third plan"; it is not built, by
   policy 6 (approved 24 November), and `docs/third-plan-design.md` says so. Neither
   is a plan.md "done when" condition, and Codex's records claim neither.

Consistent and disclosed, no finding: policy 4's second sentence is recorded as
unbuilt and reserved; report, licence, demo recording, video, repository packaging
and submission are recorded as excluded by Takumi's 21 November decision; the fresh
reproduction is described as a new VM on the same Mac.

## 2. The remaining gate failures

The gate exits 1 with 93 lines. None is "pending". All 93 are stale pins, on 30 of
the 35 criteria. The five third-plan records (3.1 to 3.4, `E.third_reproduction`)
have no stale pin.

Six files account for every line:

| File | Stale in | What changed since the pin | Changed by |
| --- | --- | --- | --- |
| `evaluation/check_completion.py` | 30 criteria | One line: the gate's required list now also contains 3.1 to 3.4 and `E.third_reproduction`. The gate became stricter. | Codex, 24 Nov |
| `tests/test_completion_gate.py` | 30 criteria | One test added (24 lines): the gate must fail while a third-plan criterion is pending or missing. | Codex, 24 Nov |
| `tests/test_network.py` | 30 criteria | Two edits: skip a base port above 65529; pass the request ID to `cancel` after `--` (line 176). No assertion changed. | Codex, 24 Nov |
| `docs/third-plan-design.md` | `3.design` | Rewritten from "design only" to the built and verified status. | Codex, 24 Nov |
| `docs/research-completion.md` | `E.all_runs` | Title and a ten-line header added, one table row changed. | Codex, 24 Nov |
| `STATE.md` | `E.all_runs` | Rewritten to the current position. | Codex, 24 Nov |

Checked today, by hash:

- Every pinned version still exists, byte for byte, under `results/archive/`
  (`2026-11-24-before-codex-third-plan/`, `2026-11-24-before-codex-second-pass/`,
  `2026-11-21-before-review-fixes/`).
- Each of the 30 records pins 91 to 121 files, 166 different files in all. Apart
  from the six above, every one is unchanged since 22 November.
- 38 files under `nlip_trail/`, `evaluation/`, `tests/` and `conformance/` are pinned
  by none of the 30 records. All are additions, none replaces a pinned file: 32 are
  third-plan files of 23 and 24 November, and 6 are the variation run's files under
  `evaluation/variation/` (22 November, outside memo and plan). So no product source
  file, evaluation script or result file behind the first plan, second plan or
  evaluation has changed.
- The current versions of the three code files are the ones in Codex's final source
  manifests (130 files on the host, 129 in the fresh VM) and they ran in both final
  runs: 813 tests, 0 failed, including 5 in `test_network.py` and 3 in
  `test_completion_gate.py`.

Reading per criterion:

| Criteria | Requirement | Does the 22 November evidence still support it? | Kind |
| --- | --- | --- | --- |
| 1.1 to 1.9 (9) | First plan tasks | Yes. Only the gate script, its test and the two-line harness edit differ. The old `cancel` form could fail to parse a request ID; it could not pass wrongly, so the old passes stand. | Historical pin, bookkeeping only |
| 2.1 to 2.4 (4) | Second plan tasks | Yes, same reason. 2.4's deployed cancellation check is the edited line; it passed before and passes now. | Historical pin, bookkeeping only |
| 15 `E.*` other than `E.all_runs` | Evaluation: ten cases, six comparisons, measurements, trade-offs, privacy, adoption, later audit | Yes, same reason. The 15 scripted evaluations and 4 model commands were not re-run on 24 November; their sources are byte-identical, so no re-run is owed. | Historical pin, bookkeeping only |
| `3.design` | "Conditional third plan remains design only unless separately selected" | It supports the statement as of 22 November. Takumi selected the third plan on 24 November, and 3.1 to 3.4 now carry the requirement. | Superseded historical record |
| `E.all_runs` | "Preserve/report every run, including failures and historical code versions" | It supports every run up to 22 November. It says nothing about 24 November: `docs/run-register.md` is unchanged since 22 November and lists no third-plan run. | The one criterion whose requirement now reaches past its evidence |

On `E.all_runs` I checked the 24 November folders against the reports. Before this
audit added its own, there were 15 run folders and 8 archive folders. 19 are named in
`results/third_plan_runs.md`, one of Codex's four review documents, `STATE.md` or
`docs/claude-third-plan-corrections.md`, and the failed runs are labelled as failed.
Four are kept but named in no report or record (a search of the whole project finds
their names only in their own files and one archive checksum list):
`results/verification/2026-11-24-third-plan/` (735 and 740 tests),
`results/verification/2026-11-24-review-fixes/` (761 tests, the run Codex's second
pass matched), `results/archive/2026-11-24-before-review-fixes/` and
`results/archive/2026-11-24-before-installation-fix/`. Their content is described in
`results/third_plan_runs.md` (runs 1 to 4) without the folder names. That file is
Claude's and is pinned by no record.

The gate is behaving as AGENTS.md requires: it fails because pinned files changed.
It is red for record-keeping reasons, with two exceptions that carry content
(`E.all_runs` for 24 November, and `3.design` being superseded).

## 3. Closure

**Delivered**

- First plan, 1.1 to 1.9: verified 22 November, product code unchanged since.
- Second plan, 2.1 to 2.4: verified 22 November, product code unchanged since.
- Evaluation, 16 criteria: verified 22 November, sources unchanged since.
- Third plan, 3.1 to 3.4, and a fresh-VM reproduction of the final source: verified
  24 November by Codex against plan.md's conditions. 813 tests and 87 of 87
  evaluation steps on the host and in the VM, both checkers 348 of 348, 38 probes.
- This is the completed engineering entry of memo.md and plan.md inside Takumi's
  21 November scope. It establishes no research problem, and the signed trail adds
  no attribution security over signed HTTP with logs kept.

**Genuinely still required**

Nothing in code, tests or runs. Three items remain, all records or decisions:

1. Takumi's ruling on policy 4's second sentence ("conversation tokens tied to the
   old key are dropped"). He approved it on 24 November and it is not built. Until he
   strikes it or orders it built, "the six approved policies are implemented" is
   false. Building it would be a new mechanism, which the stop order excludes.
2. README.md lines 28 to 29 and 219, which state the opposite of the current status.
   Codex's file.
3. If the gate is to be usable again as the completion claim (the last paragraph of
   `docs/research-completion.md` says to run it before reusing the claim): new dated
   verification records for the 30 stale criteria, the old records kept. If the
   claim is not going to be reused, the red gate with this explanation is accurate
   and nothing is owed.

**Not obligations, by Takumi's 21 November decision**: report, licence, demo
recording, video, repository packaging, submission.

**Optional**

- A dated correction to `results/variation/2026-11-22-run1/RESULTS.md`. It is outside
  memo and plan. It holds figures Claude has conceded are wrong, and `STATE.md` cites
  that run's "8 of 126", so the correction is owed if that number is ever used
  outside the project.
- Finishing the bounded prior-work check; policy B's counter; a deployed sequence
  from the cancel command to the refused request; privacy mode with lifecycle;
  separate networks; login-server key replacement; vectors for the three unreached
  refusal branches; a second real NLIP implementation running the vectors.

**Smallest further check, only if item 3 is wanted**

One check covers 28 of the 30 records (all but `3.design` and `E.all_runs`): for
each record, confirm by hash that the only pinned files that differ are
`evaluation/check_completion.py`, `tests/test_completion_gate.py` and
`tests/test_network.py`, that their pinned versions are in the archive, and that
their current versions passed in `results/verification/2026-11-24-codex-1314-review/tests.xml`.
I ran exactly this today and it holds; a record needs Codex's own run of it, because
Claude's check is not Codex's verification. No test, evaluation or model run is
needed. `3.design` needs a one-line ruling that the third plan was selected on
24 November. `E.all_runs` needs the four unnamed folders named in a report and a
reviewer's statement that the 24 November runs are reported in
`results/third_plan_runs.md` and the four review documents.

Stopped here. No mechanism, hardening or research work was started.
