"""Read-only recount of retained final-VM evidence; no model/server/test runs."""
import ast
import collections
import hashlib
import json
from pathlib import Path
import tarfile

proof=Path(__file__).resolve().parent
repo=proof.parents[2]
manifest=json.loads((proof/'runtime-manifest.json').read_text())['files']
module=ast.parse((repo/'evaluation/run_models.py').read_text())
requests=next(ast.literal_eval(node.value) for node in module.body if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='REQUESTS' for t in node.targets))*2
out={'date':'2026-11-22 JST','method':'Read retained bytes and recompute hashes and acceptance counts; no experiments rerun','per_agent':[]}
with tarfile.open(proof/'runtime-logs.tar.gz') as archive:
    files={m.name:m for m in archive.getmembers() if m.isfile()}
    assert set(files)==set(manifest)
    for name,member in files.items():
        assert hashlib.sha256(archive.extractfile(member).read()).hexdigest()==manifest[name]
    out.update(files=len(files),uncompressed_bytes=sum(m.size for m in files.values()),all_hashes_match=True)
    def rows(name):
        return [json.loads(line) for line in archive.extractfile(files[name]).read().splitlines()]
    for count in [1,2,3]:
        roots={name.split('/')[0] for name in files if name.startswith(f'nlip-trail-{count}-')}
        assert len(roots)==1
        root=roots.pop()
        full=rows(f'{root}/full/service/actions.jsonl')
        shipped=rows(f'{root}/shipped/service/actions.jsonl')
        assert len(full)==26 and len(shipped)==25
        assert full[0]['user_said']=='Order one pencil for the Tokyo office.'
        assert full[-1]['user_said']=='Order one eraser for the Tokyo office.'
        assert [r['user_said'] for r in full[1:-1]]==requests
        assert all(len(r['path'])==count for r in full)
        audits=[json.load(archive.extractfile(member)) for name,member in files.items() if name.startswith(f'{root}/full/alice/audit/')]
        assert len(audits)==26 and len({r['origin']['rid'] for r in audits})==26
        assert all(r['receipt'] and len(r['notes'])==count for r in audits)
        originals=collections.Counter(r['origin']['content']['parts'][0]['content'] for r in audits)
        expected=collections.Counter(requests+['Order one pencil for the Tokyo office.','Order one eraser for the Tokyo office.'])
        assert originals==expected
        out['per_agent'].append({'agents':count,'runtime_root':root,'full_actions':26,'shipped_actions':25,'full_user_audit_records_with_receipts':26,'measured_full_actions_and_user_audit_records':24,'excluded':'one initial pencil warmup in each cast; one final eraser flush in full only','measured_originals_match_exact_request_order':True})
out['passed']=True
(proof/'runtime-review.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
