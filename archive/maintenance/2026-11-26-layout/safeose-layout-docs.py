from pathlib import Path
import json
R=Path('/Users/takumi.otsuka/Documents/hackathons/safeose')
record=R/'archive/maintenance/2026-11-26-layout'
moves=json.loads((record/'relocations.json').read_text())
(R/'archive/README.md').write_text('''# Archive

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
''')
(R/'docs/README.md').write_text('''# Current documents

The approved [memo](../memo.md) and [plan](../plan.md) are at the repository root.

- `acceptance-rules.md`: the agreed cross-organisation trust rules.
- `completion.json`: acceptance ledger, including historical evidence pins.
- `third-plan-design.md`, `adoption-design.md`, `privacy-design.md`: design and limits.
- `baseline-profile.md`, `analysis-*.md`, `trade-offs.md`, `later-audit.md`: comparison and analysis.
- `evidence-ledger.md`, `research-completion.md`, `run-register.md`: retained evidence summaries.
- `codex-report-review-2026-11-24.md`, `report-source-metadata-2026-11-24.md`: report review and bibliography support.

Pinned documents retain their original path text and describe dated verification,
not automatic verification of later source changes. Resolve historical paths using
[the archive index](../archive/README.md). Completed implementation reviews are
under `archive/reviews/`; current status is in [STATE.md](../STATE.md).
''')
(R/'src/conformance/README.md').write_text('''# Shared conformance tests

The `v1/` specification and vectors, and `independent-node/` checker, moved here
unchanged on 26 November 2026. Paths in their frozen text refer to the earlier
layout: prefix `conformance/`, `evaluation/` and `nlip_trail/` with `src/`.
Historical evidence locations are mapped in `../../archive/README.md`.

From the repository root:

```sh
.venv/bin/python src/conformance/v1/check_static.py
node src/conformance/independent-node/check.mjs
node --test src/conformance/independent-node/check.test.mjs
```

Both implementations read the same 348 static vectors. This does not establish
live-server interoperability or exhaustive protocol correctness. No exporter was
run against the retained v1 files during relocation.
''')
p=R/'README.md';s=p.read_text()
for label in ('local-scripted','local-models','NEW_LABEL'): s=s.replace('archive/verification/'+label,'results/verification/'+label)
s=s.replace('Status on 24 November 2026:', 'Retained verification on 24 November 2026:')
p.write_text(s)
p=R/'STATE.md';s=p.read_text();pos=s.index('\n## Archive relocation')
s=s[:pos]+'''
## Current layout — 26 November

Takumi approved the full repository layout: `src/nlip_trail/`, `src/tests/`,
`src/evaluation/`, `src/conformance/` and the setup-managed `src/vendor/`.
`memo.md` and `plan.md` are at the root with unchanged bytes. The paper stays in
`acmart-primary/`, current designs and the ledger in `docs/`, reported tables in
`results/`. Historical runs, completed reviews and maintenance records are indexed
under `archive/README.md`.

This serves plan 1.1 and repository/reproducibility preparation. Packaging, script
roots, source inventories, fixture paths and setup commands were updated together.
Runtime implementation and frozen conformance bytes are unchanged. Ledger paths
were updated while preserving every digest value; old source verification is not
silently renewed. 3.1–3.3 and E.third_reproduction require review of the changed
readers; historical host/VM results below describe the 24 November snapshot.
No new research, model evaluation, protocol mechanism or fresh-VM run is part of
this change. Layout check results are recorded in
`archive/maintenance/2026-11-26-layout/README.md`.
''' +s[pos:]
# Keep the earlier narrative as a dated record; make its role explicit.
s=s.replace('## Archive relocation — 26 November','## Earlier archive relocation — 26 November')
s=s.replace('## Position\n','## Recorded position at the 24 November snapshot\n').replace('## Final verification\n','## Retained verification — 24 November\n')
for old,new in sorted(moves.items(), key=lambda kv:-len(kv[0])):
    if old.startswith(('docs/','results/verification','archive/')): s=s.replace(old+'/',new+'/').replace(old+';',new+';')
s=s.replace('`evaluation/variation/`','`src/evaluation/variation/`')
p.write_text(s)
