# Archive

Historical evidence is retained here with its original bytes. The current code is
under `src/`; the current reported tables are under `results/`. This layout was
approved by Takumi on 26 November 2026. It serves the repository and reproducibility
requirements in plan.md, without adding a mechanism or a research claim.

| Directory | Contents |
| --- | --- |
| `verification/` | Retained runs, including failed attempts and final host/VM evidence |
| `history/` | Source, document and result snapshots saved before earlier changes |
| `reviews/` | Completed Claude/Codex implementation reviews |
| `variation/` | The uncorrected variation observation, excluded from the report |
| `research/` | Earlier literature notes; no research problem established |
| `notes/` | Historical working notes, not authoritative instructions |
| `maintenance/` | Move records, prior versions of changed readers and layout checks |

## Resolve historical paths

Paths inside historical files are deliberately unchanged. Apply the longest
matching prefix below once, starting from the repository root. Relative links
in archived documents describe their old location, not their archive directory.

| Old path | Current path |
| --- | --- |
| `nlip_trail/` | `src/nlip_trail/` |
| `tests/` | `src/tests/` |
| `evaluation/` | `src/evaluation/` |
| `conformance/` | `src/conformance/` |
| `vendor/` | `src/vendor/` |
| `docs/memo.md`, `docs/plan.md` | `memo.md`, `plan.md` |
| `results/verification/` (retained runs) | `archive/verification/` |
| `results/archive/`, `archive/results/archive/` | `archive/history/` |
| `results/variation/`, `archive/results/variation/` (retained run) | `archive/variation/` |
| `research/` | `archive/research/` |
| `.notes/` | `archive/notes/` |
| `docs/claude-*.md`, `docs/codex-third-plan-*.md` | `archive/reviews/` with the same basename |
| `archive/move-record-2026-11-26/` | `archive/maintenance/move-record-2026-11-26/` |
| `archive/plan-move-record-2026-11-26/` | `archive/maintenance/plan-move-record-2026-11-26/` |
| `archive/reference-update-2026-11-26/` | `archive/maintenance/reference-update-2026-11-26/` |

New runs still write to `results/verification/NEW_LABEL/`; optional variation
scripts still write to `results/variation/`. Those locations are new output, not
aliases for this archive. No variation or model run is part of the layout change.

## Integrity and verification

`maintenance/2026-11-26-layout/relocations.json` records the exact moves from the
immediately preceding layout. `before/` preserves edited readers and navigation.
The before/after inventory and integrity check distinguish unchanged moved files
from path-reader edits. Current ledger paths were relocated, with every recorded
SHA-256 value preserved. Historical manifests were not edited.

A successful test run after relocation verifies the tested behaviour on this host.
It does not refresh earlier acceptance evidence or reproduce a fresh VM campaign.
Use `python3 src/evaluation/check_completion.py` from the repository root to see
stale records. Read this pointer alongside retained design and review documents.
