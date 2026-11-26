# Repository clean-up: triage and checklist

Nov 20, 2026. Written before anything was moved. A full copy of the project as it stood
(without the Python environment and the fetched login server) is in
`../safeose-backup-2026-11-20.tar.gz`. There is no git history, so that file is the way back.

## Rules

1. `memo.md` and `plan.md` are not edited or moved. Their hashes are checked before and after.
2. No file in `results/` is edited by hand. Hashes are checked before and after.
3. Nothing is kept or removed because of how its result reads. Missed cases, the confounded
   per-agent run, the two issues in UIUC's code and the plan lines that do not hold all stay.
4. A path named inside a real-model result file does not move, because those files cannot be
   regenerated without changing their numbers.
5. The test count stays at exactly 437.
6. Process notes that hold open decisions are moved, never deleted.

## Triage

| Item | Decision | Reason |
| --- | --- | --- |
| `README.md`, `memo.md`, `plan.md` | Keep at the top level | Named as the most important |
| `nlip_trail/` | Keep as one package, no split | See below |
| `tests/`, `evaluation/`, `results/` | Keep | Standard names; every reported number comes from them |
| `pyproject.toml`, `uv.lock`, `.python-version`, `setup.sh`, `.gitignore` | Keep | Needed to reproduce |
| `docs/acceptance-rules.md` | Keep | Task 2.1 of the plan; the code reads these rules |
| `docs/third-plan-design.md` | Keep | The plan asks for the third plan as design |
| `docs/trade-offs.md` | Keep | Required by Area 02 |
| `docs/analysis-*.md` | Keep | The plan's two comparisons by analysis |
| `docs/checklist.md`, `docs/status-against-plan.md` | Move to `.notes/` (ignored) | Working notes, not for readers of the repository; they hold open decisions |
| `snapshots/` | Remove | A tarball of an older tree; held in the backup |
| `nlip_trail.egg-info/`, `.pytest_cache/`, `__pycache__/` | Remove | Build leftovers, regenerated on demand |
| `.venv/`, `vendor/` | Leave on disk, ignored | Needed to run; rebuilt by `setup.sh` |

## Not done in this pass: splitting the package

A split into product, baselines and test harness would look tidy and would be wrong about the
code. `deploy.py` imports `testbed.py`, `testbed.py` imports `actor.py`, and `login.py` and
`core.py` hold parts that serve only the baselines. Twelve result files also name
`nlip_trail/misuse.py` and its neighbours by path, including real-model results that cannot be
rerun to the same numbers. Put to Takumi as a proposal, with that cost.

## Not done in this pass: trimming the README's findings sections

They are measured results with their settings. Whether the README should carry them, or only
point to `results/`, is Takumi's call; if trimmed, all are trimmed together.

## Checklist

- [x] Backup written outside the project; hashes of `memo.md`, `plan.md`, `results/*` recorded
- [x] Outcome cells in `evaluation/` come from runs; predictions are only compared against them
- [x] `snapshots/` and build leftovers removed
- [x] Two process notes moved to `.notes/`; `.notes/` ignored and left out of the fresh copy
- [x] README: snapshot line, status date and layout table corrected; nothing else changed
- [x] 437 tests collected and passing
- [x] Hashes of `memo.md`, `plan.md` and the real-model results unchanged
- [x] Fresh-copy check rerun last
