# Repository layout verification — 26 November 2026 (JST)

Takumi authorized the overall layout and updating paths/tests together. This serves
plan 1.1 and repository/reproducibility preparation. No protocol behaviour changed.

## Layout and preserved evidence

`src/` contains `nlip_trail/`, `tests/`, `evaluation/`, `conformance/` and the pinned,
setup-managed `vendor/`. The approved `memo.md` and `plan.md` are at the root with
unchanged bytes. `docs/` contains current designs, the ledger and report support;
`results/` retains reported tables. The paper/template is still in `acmart-primary/`.
Past runs, completed reviews, notes and move records are indexed in `archive/README.md`.

Exact relocations: `relocations.json`. Original readers/navigation: `before/`.
`before-sha256.json` and `after-sha256.json` inventory original files at their old
and new locations. `integrity.json` lists every changed file and checks that none
was lost. Runtime implementation, conformance inputs/checkers, memo/plan, paper,
reported results and existing archived evidence are byte-identical. No old digest
value was refreshed. Current ledger path keys and evidence pointers were relocated.
The optional variation runner's root/import path changed; its original source is
in `before/evaluation/variation/`. Its frozen hash list is deliberately unchanged.

## Checks

- Existing Python suite: **813 passed**, zero failures/errors, 448.11 seconds.
- Path-focused subset: **21 passed** (also covered by the full suite).
- Python conformance checker: **348/348**, no disagreements.
- Independent Node checker: **348/348**, no disagreements; **3 Node tests passed**.
- Offline editable installation refreshed; imports resolve to `src/nlip_trail/`.
- Shell syntax, Python source compilation and reproduction CLI help pass.
- The actual VM transfer command produces an archive containing the relocated
  sources, root specifications, conformance suite and required historical fixture.
  It excludes the environment and vendored checkout. All 116 source-manifest
  entries resolve. The IAM checkout still matches its pinned commit.

Commands/logs: `commands.txt`, `tests.log`, `tests.xml`, `path-tests.log`,
`path-checks.log`, `python-conformance.json`, `node-conformance.json`, `node-tests.log`.
The runtime tests and path checks ran on the host; this is not fresh-VM reproduction.
No model/evaluation campaign, paper build, commit or publication was performed.

## Acceptance records

The gate exits **1**, with **1,042 stale entries**, compared with 172 before this
layout change. These are repeated per-record pins on changed setup, evaluation
and test readers, including older stale evidence. No pinned path is missing.
**3.4 remains clean.** 3.1–3.3 and E.third_reproduction each have 34 stale entries.
The new tests support the layout change; they do not silently renew historical
acceptance or fresh-environment claims. See `gate-before.log` and `gate-after.log`.
