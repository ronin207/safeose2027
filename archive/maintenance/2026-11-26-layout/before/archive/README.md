# Archive

Kept for the record, separate from the current runtime and setup files. Historical
manifests here are still referenced by the completion ledger, and archived sources
and results are needed when inspecting or reconstructing earlier runs.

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
Running them would create new output at the old location; it would not modify the
archived run. This move does not authorize another variation run.

Pinned documents, including `docs/run-register.md`, the trade-off/design/analysis
documents, and dated Codex/Claude reviews, retain their original path text to
preserve historical evidence. Resolve those paths using the table above. Do not
rewrite archived manifests or their hashes to reflect the move.

## Effect on the completion gate

`python3 evaluation/check_completion.py` printed 97 lines before the move and 106 after.
The nine new lines are all in the record `E.all_runs`, which was already stale, and all
name a `results/archive/...` file that is now under `archive/`. No other record changed.
No hash in `docs/completion.json` was edited.

After checking the moved files on 26 November, Codex updated the nine current
E.all_runs evidence paths and their SHA-256 map keys to the new locations. The
digest values are unchanged; no stale content pin was refreshed. This removes the
nine move-induced failures, while the pre-existing gate failures remain. The gate
implementation is unchanged. See `reference-update-2026-11-26/` for the prior ledger,
exact path mapping and gate comparison.

## Record of the move

`move-record-2026-11-26/` holds the SHA-256 list of the 1,124 files before and after
(identical), the gate output before and after, and the test run made after the move.

## Undo

```sh
mv archive/research research
mv archive/results/archive results/archive
mv archive/results/variation results/variation
```

If undoing after Codex's reference update, also reverse the nine ledger path
changes listed in `reference-update-2026-11-26/relocations.json`, preserving their
digest values, and adjust the current README/STATE navigation. The commands above
move the directories only.
