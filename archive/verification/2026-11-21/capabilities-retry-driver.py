import hashlib,json,shutil,subprocess,time
from pathlib import Path
root=Path('/tmp/safeose');proof=root/'results/verification'
original_path=proof/'final-scripted/receipt.json';original=json.loads(original_path.read_text())
failed=[c for c in original['commands'] if c['exit']!=0]
assert original['complete'] and not original['changed_sources']
assert len(failed)==1 and failed[0]['argv'][1]=='evaluation/run_capabilities.py'
failure=Path('/tmp/nlip-capability-ri67gky4/state/logs/service.log')
assert 'address already in use' in failure.read_text()
out=proof/'final-capabilities-retry';out.mkdir(exist_ok=False)
shutil.copy2(failure,out/'failed-service-start.log')
for n in ('capabilities.json','capabilities.md'):
 shutil.copy2(root/'results'/n,out/('previous-'+n))
source=original['source_sha256']
assert all(hashlib.sha256((root/n).read_bytes()).hexdigest()==h for n,h in source.items())
cmd=[str(root/'.venv/bin/python'),'evaluation/run_capabilities.py']
start=time.monotonic()
with (out/'run_capabilities.log').open('w') as log:
 code=subprocess.run(cmd,cwd=root,stdout=log,stderr=subprocess.STDOUT).returncode
changed=[n for n,h in source.items() if hashlib.sha256((root/n).read_bytes()).hexdigest()!=h]
retry={'context':'Targeted retry of OS port-in-use startup failure; no source changes; original failed receipt and artifacts retained.','complete':True,'passed':code==0 and not changed,'source_sha256':source,'changed_sources':changed,'commands':[{'argv':cmd,'exit':code,'seconds':time.monotonic()-start}]}
(out/'receipt.json').write_text(json.dumps(retry,indent=2))
assert retry['passed'],retry
assert not json.loads((root/'results/capabilities.json').read_text())['failures']
aggregate=proof/'final-scripted-completion';aggregate.mkdir(exist_ok=False)
combined={**retry,'context':'Thirteen scripted evaluations completed on identical frozen source: twelve passed in initial campaign; capability evaluation passed on targeted retry after an OS port collision. Initial failure is not erased.', 'commands':[c for c in original['commands'] if c['exit']==0]+retry['commands'], 'failed_attempts':failed,'input_receipts':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (original_path,out/'receipt.json')},'result_sha256':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (root/'results').iterdir() if p.is_file()}}
(aggregate/'receipt.json').write_text(json.dumps(combined,indent=2))
print('Targeted capability retry passed; aggregate scripted completion retains initial failure',flush=True)
