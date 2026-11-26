# Third-plan corrections after Codex's second pass (Claude)

24 November 2026 (JST). Serves `plan.md` tasks 3.1 to 3.3 and accurate reporting. Written by
Claude for Takumi and Codex. It records what changed after
[Codex's second pass](codex-third-plan-second-pass.md); it does not mark any task complete.
Acceptance of 3.1 to 3.3 is Codex's decision after its own review. Claude did not edit
`STATE.md`, `docs/completion.json`, `docs/third-plan-design.md`, the completion gate,
Codex's Node checker or its tests, or any conformance vector file.

## Three things to read first

1. **This file is new and is under `docs/`.** Takumi's rule for this session is that `docs/`
   belongs to Codex. Claude created this one file there, following the earlier
   `docs/claude-audit-review.md`, and edited no existing file under `docs/`. Move or delete
   it if it does not belong here.
2. **Claude's README edit made task 3.4's record stale. A decision is needed.** Codex had
   verified 3.4 with `conformance/v1/README.md` pinned at `ff3a792c…`. Claude then made S6b
   precise and added S6c to S6e, so the file is now `8831a718…` and the gate reports 3.4's
   evidence as changed. The work order said these corrections should not require changing
   3.4. The vector files are untouched and Codex's checker still matches 348 of 348. The
   pinned version is kept at
   `results/archive/2026-11-24-0915-before-policy-a-and-r4-completion/conformance/v1/README.md`.
   Two ways to settle it, not chosen by Claude:
   - restore the archived README, so 3.4 is verified again as pinned, and treat S6c to S6e
     as proposed text (it is repeated under "Policy A" below); or
   - keep the edit and have Codex review the four rows and re-pin.
3. **Nothing here marks 3.1, 3.2 or 3.3 complete.** Policy B was not built.

## Status of each finding

| Finding | Status | Evidence |
| --- | --- | --- |
| R4: installation lost its recovery state | Fixed; awaiting Codex's re-test | 17 in-process interruption cases, 2 double-interruption cases, 3 mismatch cases, 1 TLS test with new-process retries, 10 evaluation steps |
| Code invalidation wording | Policy A kept and stated precisely; no code behaviour changed | 9 policy tests; README S6b to S6e |
| Refusal reporting | Fixed at the generator | every step in `third_plan.json` has a `service_action` label |
| New, found during this work: a one-time code could begin with a hyphen | Fixed | 2 tests; run 2 preserved the failure |

## Policy A, as kept

An unused enrolment or recovery code ends when another code for the same name is redeemed,
when the administrator revokes or recovers the name, or when the code reaches its expiry.
Renewal and rotation do not end it.

- Issuing a second code does not end the first; redeeming either ends the rest.
- Revocation ends outstanding codes even when every key is already revoked.
- Recovery ends older codes and then issues the new recovery code.
- A refused renewal, rotation or redemption changes no key, ends no code and is not
  recorded as a lifecycle event.
- A code that survives a renewal or rotation cannot add a second live key
  (`already_enrolled`) and cannot stand in for recovery.
- Consequence, observed by Codex and expected under this policy: such a code becomes usable
  if the credential expires while the code is still within its own lifetime. With the
  defaults (credential one day, code ten minutes) the credential issued by the renewal or
  rotation outlives the code. This is not a newly demonstrated security hole.

No counter and no database migration were added. The migrations are still `0001_initial` and
`0002_revoked_for_good`.

Wording still to be brought into line by Codex: `docs/third-plan-design.md`, section 3.1,
quotes the phrase "any later event" and says the discrepancy is for Claude to resolve. It is
resolved as above: the phrase was never the policy.

## What R4 changed

Before: the client wrote `key.pem`, deleted the pending files, then wrote `cred.json`. A
failure at the last step left a key with no credential and nothing to recover from.

Now, in `nlip_trail/lifecycle_deploy.py`:

1. A new key is written to `pending-key.pem`, and the signed request to
   `pending-request.json`, before the login server is asked.
2. Any later attempt that finds a pending key first asks the login server, with that key,
   whether a credential exists for it (the read-only `credential` question). Yes: adopt that
   pair. No: send the request again with the same pending key. Revoked: move the pending key
   to `retired/` and make a new one.
3. Installing an issued pair (`_adopt`), shared by enrolment, rotation and recovery:
   copy the key in use and its own credential to `retired/` (once per key); write the
   credential through a temporary file and a replace; write the key the same way; read both
   back and check that the credential is for that key; only then remove the pending files.
4. `key.pem` existing is not treated as proof of an installed pair. With no pending file, a
   key whose credential is missing, cut short or for another key is reconciled with the
   login server before anything is issued. A rotation asked for in that state finishes the
   installation and does not rotate; the operator asks again if a rotation is still wanted.

Bound of the claim: a failed file operation or a stopped process at any of these steps is
recovered by the next attempt. Each file is synced before it replaces the old one; the
directory entry is not synced. Survival of a power cut at an arbitrary moment is not shown.

## Injected failures and their retries

In-process, real `Lifecycle` and `MemoryStore`, transport mocked (`tests/test_lifecycle.py`,
`test_interrupted_installation_is_finished_by_the_retry`). For every row: the server issued
exactly one new key before the failure; after the failure `pending-key.pem` held that key;
the retry installed that key and its credential; the server's count of new keys stayed 1;
pending and temporary files were gone; an earlier key was kept once in `retired/` with its
own credential; after recovery the earlier key stayed revoked.

| Step made to fail | Enrolment | Rotation | Recovery |
| --- | --- | --- | --- |
| Keeping the earlier key (`retired/`) | does not exist | recovered | recovered |
| Writing the credential (Codex's case) | recovered | recovered | recovered |
| Replacing the credential file | recovered | recovered | recovered |
| Writing the key | recovered | recovered | recovered |
| Replacing the key file | recovered | recovered | recovered |
| Removing the pending files | recovered | recovered | recovered |

Also: two failures in a row before a successful retry (enrolment, rotation); a key file with
a missing, truncated or mismatched credential and no pending file (three cases).

Over TLS against the deployed login server, first attempt and retry each in its own process
(`tests/test_lifecycle_network.py`,
`test_installation_interrupted_in_one_process_is_finished_by_another_over_tls`, and the
"interrupted" stage of `evaluation/run_third_plan.py`):

| Operation | Step made to fail | Retry by a new process | New keys at the server |
| --- | --- | --- | --- |
| Enrolment (test) | writing the credential | same key and credential installed | 1 |
| Rotation (test and evaluation) | writing the key; writing the credential | same key and credential installed | 1 per rotation |
| Recovery (test and evaluation) | removing the pending files | same key and credential installed | 1; earlier key still revoked |

## Refusal reporting

`evaluation/run_third_plan.py` now labels every step in `third_plan.json` (`service_action`)
and in the table of `third_plan.md`.

- A request to the cast: `action taken`, `no action`, or `ACTION TAKEN, reply refused`. A
  request counts as acted on when the acting service's own log gained an entry.
- A command to a login server: `no key or credential changed`, `credential issued for a new
  key`, or `credential renewed for the same key`, decided by reading that server's record of
  the name's keys before and after. The tables of codes and of used requests are not read,
  so nothing is claimed about them for a refused command.
- Rotation: requests acted on through the old key while the user's app refused the reply are
  counted as completed actions, in their own rows and column. They are counts at this run's
  sending pace (about one request per second from a new process), not rates. The interval to
  the first request refused before any action is reported separately. The ten-second status
  memory was not changed.

## Final run

Folder: `results/verification/2026-11-24-policy-a-r4-completion-run3/`
(`commands.txt`, logs, JUnit files, source hashes before and after, `third_plan.md`, `.json`).

| Command | Exit | Result |
| --- | --- | --- |
| `.venv/bin/python -m pytest -q tests/test_lifecycle.py tests/test_durable.py tests/test_conformance_vectors.py` | 0 | 91 passed |
| `.venv/bin/python -m pytest -q tests/test_lifecycle_network.py` | 0 | 6 passed |
| `.venv/bin/python -m pytest -q -m "not model"` | 0 | 797 passed, 0 failed, 0 skipped |
| `.venv/bin/python evaluation/run_third_plan.py 2026-11-24-policy-a-r4-completion-run3` | 0 | 71 steps, 0 not as expected, 0 crashed commands |
| `.venv/bin/python conformance/v1/check_static.py` | 0 | 348 checked, 0 disagreements |
| `node conformance/independent-node/check.mjs` | 0 | 178, 40, 101 and 29 matched; 0 different |
| `python3 evaluation/check_completion.py` | 1 | 3.1 to 3.3 and the fresh-environment reproduction pending; 3.4 reports its pinned README as changed |

Step counts: 59 in Codex's second-pass run, 61 after the installation fix (three rows added
that count rotation's completed actions; the replay row and its action-count row merged
into one), 71 now (the ten steps of the interrupted-installation stage). No step's expected
outcome was relaxed; expectations gained the action or key-record label, and the three
"asked over the network" rows now read "404 unknown operation". In the three rotation rounds 1, 1 and 1 requests were acted on
through the old key with the reply refused, and the first refusal before any action came
after 6.9, 6.8 and 6.9 seconds. One machine, one run.

Two earlier attempts on the same day failed and are kept; see `results/third_plan_runs.md`.

What the hash records of this run cover, stated exactly:

- `source-sha256-before.txt` and `source-sha256-after.txt` were meant to list every changed
  and protected file. They list only the 13 files named without a wildcard, because the
  shell did not expand the wildcard entries. Those 13 are identical before and after. The
  line "source unchanged during run" was never written to `commands.txt`.
- `third_plan.json` pins 18 source files itself, written by the evaluation while it ran.
  All 18 still match the files on disk.
- `source-sha256-complete-taken-after-the-run.txt` lists all 34 files. It was written after
  the run ended, so it shows the state handed over, not proof that nothing changed mid-run.
  No source file was edited between the end of the run and that list.
- The protected files (vector JSON files and Codex's checker) match the hashes taken before
  this work began.

## Changed files and the requirement each serves

| File | Change | Serves |
| --- | --- | --- |
| `nlip_trail/lifecycle_deploy.py` | installation order, atomic writes, pending kept to the end, mismatch repair | 3.1, 3.2, 3.3 (R4) |
| `nlip_trail/lifecycle.py` | policy A stated in the header; `new_code` never begins with a hyphen | 3.1 |
| `nlip_trail/lifecycle_cast.py` | interrupted-process helper, code-lifetime and expiry helpers, crashed commands recorded | evaluation of 3.1 to 3.3 |
| `tests/test_lifecycle.py` | interruption, mismatch, policy A and code-format tests | 3.1, 3.2, 3.3 |
| `tests/test_lifecycle_network.py` | new-process interruption test; expiry test timed from real expiry | 3.1, 3.2, 3.3 |
| `evaluation/run_third_plan.py` | action and key-record labels; expiry and interruption stages | accurate reporting |
| `conformance/v1/README.md` | S6b made precise; S6c to S6e added | 3.1 wording |
| `results/third_plan.md`, `.json`, `third_plan_runs.md` | regenerated by run 3; run history extended | every run reported |

Not changed: `conformance/v1/*.json`, `conformance/independent-node/*` (hashes compared with
`results/archive/2026-11-24-0915-before-policy-a-and-r4-completion/protected-files-before.sha256`),
`memo.md`, `plan.md`, `docs/acceptance-rules.md`, and every file pinned by the first- and
second-plan criteria.

## Remaining defects and uncertainty

- **A pending key file that cannot be read stops every retry.** Probed after the run, not
  fixed (`repair-path-probes.json` and `repair_path_probes.py` in the run-3 folder). If
  `pending-key.pem` is cut short, enrol and rotate end with an error each time until someone
  removes the file. In the supported sequence that file is written in full before the login
  server is asked, so a file cut short during that write has no credential behind it and no
  issued pair is lost; but the write is not atomic and the read is not guarded. A fix would
  be two small changes (write it through a temporary file; move an unreadable one to
  `retired/`) and would need the suite run again.
- **Server does not vouch for the key in `key.pem`** (never issued, or revoked) while no
  credential is beside it: probed in the same file, four cases. Enrolment with a valid code
  issues one new key and keeps the old key in `retired/`; rotation is refused
  (`no_credential`, `credential_revoked`) and issues nothing. These four cases are probes,
  not tests in the suite.

- Codex's `adoption_probe.py` no longer injects its failure: it patches `Path.write_text` on
  `cred.json`, and the credential is now written through a temporary file. Its output after
  the fix shows an ordinary second enrolment (`code_used`) and an ordinary second rotation,
  not a failed recovery. It needs a new injection point (`lifecycle_deploy._write_atomic` or
  `_clear_pending`).
- The completion gate reports 3.4's evidence as stale because `conformance/v1/README.md`
  changed (S6b to S6e). The vectors are unchanged and Codex's checker still matches 348 of
  348. Re-pinning is Codex's decision.
- The hyphen defect was found only because one evaluation step failed by chance. Codes use
  letters, digits, `-` and `_`, so a leading hyphen was the only such case; no other
  argument is generated.
- Power-loss durability is not shown, for installation or for the replay files.
- Conversation tokens are tied to a name, not to a key, and are not dropped when a key is
  replaced. Every message still proves its key.
- Agents restart to switch keys.
- Privacy mode was not run with the lifecycle on.
- Both organisations run on localhost.
- The static vectors do not reach `untrusted_org`, `bad_key` inside a message or
  `wrong_sender`.
- The fresh-environment reproduction of the third plan has not been done.

## Optional policy change, recorded separately for Takumi

Not built. Rule B: any credential issued or revoked for a name ends its outstanding codes,
kept as one counter per name that a code records at issue and that must be unchanged at
redemption. For: one sentence with no list of events, one comparison at redemption. Against:
a renewal or rotation would also end a code the administrator had just issued. Cost: one
column and a migration, the redemption check, tests, README S6b reworded. With the default
lifetimes A and B behave the same in practice.
