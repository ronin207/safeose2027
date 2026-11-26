# Archive

Kept for the record. Nothing here is needed to install, test, run or reproduce the project.

Moved here on 26 November 2026 by Claude, on Takumi's instruction that whatever is not
required goes into an archive folder. Three folders moved. No file was edited, deleted or
renamed inside them.

## One rule for old paths

A path `P` written before 26 November 2026 that starts with one of the three folders below
is now `archive/P`.

| Old path | Now | Files | What it holds |
| --- | --- | --- | --- |
| `research/` | `archive/research/` | 3 | Literature search notes of 21 November |
| `results/archive/` | `archive/results/archive/` | 1,112 | Earlier versions of results, sources and documents, saved before each change |
| `results/variation/` | `archive/results/variation/` | 9 | One run outside memo.md and plan.md, not used in the report |

`evaluation/variation/` (the scripts of that run) stays where it was, because four
completion records pin its files. Those scripts write to `results/variation/`.

## Effect on the completion gate

`python3 evaluation/check_completion.py` printed 97 lines before the move and 106 after.
The nine new lines are all in the record `E.all_runs`, which was already stale, and all
name a `results/archive/...` file that is now under `archive/`. No other record changed.
No hash in `docs/completion.json` was edited.

## Record of the move

`move-record-2026-11-26/` holds the SHA-256 list of the 1,124 files before and after
(identical), the gate output before and after, and the test run made after the move.

## Undo

```sh
mv archive/research research
mv archive/results/archive results/archive
mv archive/results/variation results/variation
```
