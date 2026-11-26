from pathlib import Path
import json, hashlib, shutil, subprocess, re
R=Path('/Users/takumi.otsuka/Documents/hackathons/safeose')
record=R/'archive/maintenance/2026-11-26-layout'
record.mkdir(parents=True, exist_ok=False)
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
skip={'.git','.venv','__pycache__','.pytest_cache'}
files=[p for p in R.rglob('*') if p.is_file() and not any(x in skip for x in p.relative_to(R).parts) and not p.is_relative_to(record)]
(record/'before-sha256.json').write_text(json.dumps({str(p.relative_to(R)):digest(p) for p in files},indent=2)+'\n')
backup=['AGENTS.md','STATE.md','README.md','pyproject.toml','setup.sh','.gitignore','.vscode/settings.json','docs/completion.json','archive/README.md']
backup += [str(p.relative_to(R)) for folder in ('evaluation','tests') for p in (R/folder).rglob('*') if p.is_file() and p.suffix in ('.py','.sh')]
for name in backup:
    dest=record/'before'/name; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(R/name,dest)
run=subprocess.run(['python3','evaluation/check_completion.py'],cwd=R,capture_output=True,text=True)
(record/'gate-before.log').write_text(run.stdout+run.stderr)
movements={x:'src/'+x for x in ('nlip_trail','tests','evaluation','conformance','vendor')}
movements.update({'docs/memo.md':'memo.md','docs/plan.md':'plan.md','results/verification':'archive/verification','archive/results/archive':'archive/history','archive/results/variation':'archive/variation','.notes':'archive/notes'})
for name in ('move-record-2026-11-26','plan-move-record-2026-11-26','reference-update-2026-11-26'):
    movements['archive/'+name]='archive/maintenance/'+name
for p in (R/'docs').glob('*.md'):
    if p.name.startswith(('claude-','codex-third-plan')): movements[str(p.relative_to(R))]='archive/reviews/'+p.name
if (R/'nlip_trail.egg-info').exists(): movements['nlip_trail.egg-info']='archive/maintenance/2026-11-26-layout/generated/nlip_trail.egg-info'
(record/'relocations.json').write_text(json.dumps(movements,indent=2)+'\n')
for old,new in movements.items():
    if not (R/old).exists(): continue
    assert not (R/new).exists(),new
    (R/new).parent.mkdir(parents=True,exist_ok=True)
    (R/old).rename(R/new)
(R/'archive/results').rmdir()
def map_path(s):
    for old,new in sorted(movements.items(),key=lambda kv:-len(kv[0])):
        if s==old or s.startswith(old+'/'): return new+s[len(old):]
    return s
# Only current ledger path fields change: historical methods and all digest values stay intact.
p=R/'docs/completion.json'; data=json.loads(p.read_text())
data['specification_sha256']={map_path(k):v for k,v in data['specification_sha256'].items()}
for item in data['requirements']+data.get('submission_requirements',[]):
    if 'evidence' in item: item['evidence']=[map_path(s) for s in item['evidence']]
    verification=item.get('verification') or {}
    if 'sha256' in verification: verification['sha256']={map_path(k):v for k,v in verification['sha256'].items()}
p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
# Source readers and tests: root is now two parents above their containing file.
for folder in ('src/evaluation','src/tests'):
    for p in (R/folder).rglob('*'):
        if not p.is_file() or p.suffix not in ('.py','.sh'): continue
        s=p.read_text()
        if p.parent==R/folder:
            s=s.replace('Path(__file__).resolve().parents[1]','Path(__file__).resolve().parents[2]')
            s=s.replace('Path(__file__).resolve().parent.parent','Path(__file__).resolve().parents[2]')
        s=s.replace('ROOT = HERE.parent.parent','ROOT = HERE.parent.parent.parent')
        s=s.replace('sys.path.insert(0, str(ROOT))','sys.path.insert(0, str(ROOT / "src"))')
        s=s.replace('$(dirname "$0")/.."','$(dirname "$0")/../.."')
        s=s.replace('docs/memo.md','memo.md').replace('docs/plan.md','plan.md')
        # Literal repository paths; dotted imports remain unchanged.
        s=re.sub(r'(?<![\w/])(?:nlip_trail|evaluation|tests|conformance)/',lambda m:'src/'+m.group(),s)
        for old in ('nlip_trail','evaluation','tests','conformance'):
            s=s.replace('"'+old+'"','"src/'+old+'"').replace("'"+old+"'","'src/"+old+"'")
        if p.name=='test_conformance_vectors.py': s=s.replace('ROOT / "results" / "verification"','ROOT / "archive" / "verification"')
        if p.name=='fresh_vm_check.sh':
            s=s.replace('mkdir "$PROOF"','mkdir -p "$(dirname "$PROOF")"\nmkdir "$PROOF"')
            s=s.replace('-C "$ROOT" nlip_trail tests evaluation setup.sh pyproject.toml', '-C "$ROOT" src/nlip_trail src/tests src/evaluation src/conformance setup.sh pyproject.toml')
            s=s.replace('uv.lock .python-version docs README.md AGENTS.md results .gitignore','uv.lock .python-version memo.md plan.md docs README.md AGENTS.md results .gitignore \\\n  archive/verification/2026-11-24-codex-third-plan/conformance-first.json')
        if p.name=='verify_clean_guest.py': s=s.replace('"vendor"','"src/vendor"')
        if s!=p.read_text(): p.write_text(s)
p=R/'setup.sh'; s=p.read_text().replace('./evaluation/','./src/evaluation/').replace('vendor/nlip-iam','src/vendor/nlip-iam').replace('mkdir -p vendor','mkdir -p src/vendor');p.write_text(s)
p=R/'pyproject.toml';s=p.read_text().replace('[tool.setuptools.packages.find]\n','[tool.setuptools.packages.find]\nwhere = ["src"]\n').replace('testpaths = ["tests"]','testpaths = ["src/tests"]');p.write_text(s)
p=R/'.vscode/settings.json';s=p.read_text().replace('"vendor"','"src/vendor"');p.write_text(s)
# Root navigation only; frozen specifications, conformance inputs, historical docs and report stay unchanged.
p=R/'README.md';s=p.read_text()
s=re.sub(r'(?<![\w/])(?:nlip_trail|evaluation|tests|conformance)/',lambda m:'src/'+m.group(),s)
for old,new in movements.items():
    if old.startswith(('docs/','archive/','results/verification')): s=s.replace(old,new)
a=s.index('Archive navigation, 26 November:');b=s.index('\n- First plan',a)
s=s[:a]+'''Repository layout, 26 November: implementation, tests, evaluation scripts and shared
conformance tests live under `src/`. `memo.md` and `plan.md` remain at the root,
byte-for-byte unchanged. Historical runs and completed reviews are under `archive/`.
See [archive/README.md](archive/README.md) for old-path mappings. The relocation
also changes executable readers; historical verification hashes are preserved and
remain stale where source has changed. This is not a new acceptance verification.

```text
safeose/
├── memo.md, plan.md         approved scope and acceptance conditions
├── README.md, AGENTS.md, STATE.md
├── pyproject.toml, uv.lock, setup.sh
├── src/
│   ├── nlip_trail/         implementation and supporting demo/baseline code
│   ├── tests/             Python tests
│   ├── evaluation/        evaluation and reproduction scripts
│   ├── conformance/       shared vectors and independent Node checker
│   └── vendor/            pinned login-server checkout (setup-generated)
├── docs/                  current designs, ledger and report reviews
├── results/               reported tables/data; new labelled runs go here
├── acmart-primary/        paper and ACM template
└── archive/               past evidence, completed reviews and move records
```

Python module commands are unchanged, for example `python -m nlip_trail.deploy`.
Run `uv sync --frozen` after moving an existing checkout so the editable install
points at `src/`. Run `uv run pytest -q -m "not model"` for the Python suite.
The optional variation scripts now live in `src/evaluation/variation/`; they still
write new output to `results/variation/`. No new variation run is part of this move.
''' +s[b:]
p.write_text(s)
p=R/'AGENTS.md';s=p.read_text().replace('`docs/memo.md`','`memo.md`').replace('`docs/plan.md`','`plan.md`')
a=s.index('On 26 November,');b=s.index('\nLater on',a)
s=s[:a]+'''On 26 November, Takumi approved the overall layout: `src/nlip_trail/`,
`src/tests/`, `src/evaluation/` and `src/conformance/`; `memo.md` and `plan.md`
stay at the root with unchanged bytes. Current paths are indexed in README.md;
resolve historical paths with archive/README.md. This serves plan 1.1 and the
repository/reproducibility requirement; it adds no protocol behaviour.
''' +s[b:]
s=s.replace('python3 evaluation/check_completion.py','python3 src/evaluation/check_completion.py').replace('`.notes/`','`archive/notes/`');p.write_text(s)
print(json.dumps({'moves':movements,'gate_before_exit':run.returncode,'record':str(record)},indent=2))
