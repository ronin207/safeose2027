"""Check the layout move against the preserved inventory; do not refresh old pins."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent
before = json.loads((RECORD / 'before-sha256.json').read_text())
moves = json.loads((RECORD / 'relocations.json').read_text())

def relocated(path):
    for old, new in sorted(moves.items(), key=lambda pair: -len(pair[0])):
        if path == old or path.startswith(old + '/'):
            return new + path[len(old):]
    return path

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

missing, changed, same, after = [], [], [], {}
for old, expected in before.items():
    name = relocated(old)
    path = ROOT / name
    if not path.is_file():
        missing.append(name)
        continue
    actual = digest(path)
    after[name] = actual
    (same if actual == expected else changed).append(old)
assert not missing, missing
assert not any(p.startswith(('nlip_trail/', 'conformance/', 'results/', 'acmart-primary/'))
               or p in ('docs/memo.md', 'docs/plan.md') for p in changed), changed
assert not any(p.startswith('archive/') and p != 'archive/README.md' for p in changed), changed
old_ledger = json.loads((RECORD / 'before/docs/completion.json').read_text())
ledger = json.loads((ROOT / 'docs/completion.json').read_text())
assert {relocated(k): v for k, v in old_ledger['specification_sha256'].items()} == ledger['specification_sha256']
missing_pins = []
for old, new in zip(old_ledger['requirements'], ledger['requirements'], strict=True):
    assert old['id'] == new['id']
    assert {relocated(k): v for k, v in old['verification']['sha256'].items()} == new['verification']['sha256']
    missing_pins.extend(k for k in new['verification']['sha256'] if not (ROOT / k).is_file())
assert not missing_pins, missing_pins
report = {'original_files': len(before), 'unchanged_files': len(same),
          'changed_files': changed, 'missing_files': missing,
          'all_ledger_digest_values_preserved': True, 'missing_pinned_paths': missing_pins,
          'runtime_conformance_specifications_paper_results_and_history_unchanged': True}
(RECORD / 'integrity.json').write_text(json.dumps(report, indent=2) + '\n')
(RECORD / 'after-sha256.json').write_text(json.dumps(after, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k != 'changed_files'}, indent=2))
print('Changed files:', len(changed))
