"""Probe the new _adopt docstring's 'crash at any point' repair claim.
Inject one credential-file write failure after server issuance; real local lifecycle,
mock transport only. No production files changed.
"""
import json,tempfile
from pathlib import Path
from unittest.mock import patch
from nlip_trail.core import Key,Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import Lifecycle,MemoryStore,enrol_request
from nlip_trail import lifecycle_deploy as client
results=[]
for op in ['enrol','rotate']:
 login=LoginServer('orga');cycle=Lifecycle('orga',login.key,MemoryStore(login));who='adoption@orga'
 with tempfile.TemporaryDirectory() as tmp:
  root=Path(tmp);(root/'agent').mkdir();old_kid=None
  if op=='rotate':
   old=Key();old_kid=old.kid;cred=cycle.enrol(enrol_request(old,who,cycle.issue_code(who)))
   (root/'agent/key.pem').write_bytes(old.to_pem());(root/'agent/cred.json').write_text(json.dumps(cred))
  initial=set(login.creds);code=cycle.issue_code(who);call=getattr(client,op)
  args=(root,'agent',code) if op=='enrol' else (root,'agent')
  original=Path.write_text;failed=[False]
  def write(path,*a,**kw):
   if path==root/'agent/cred.json' and not failed[0]:failed[0]=True;raise OSError('injected interruption writing credential')
   return original(path,*a,**kw)
  with patch.object(client,'_login',return_value=(who,'unused',None)),patch.object(client,'_ask',side_effect=lambda a,t,o,p:cycle.handle(o,p)):
   with patch.object(Path,'write_text',write):
    try:call(*args)
    except OSError:pass
   after_failure={'pending_exists':(root/'agent/pending-key.pem').exists(),'credential_exists':(root/'agent/cred.json').exists()}
   try:call(*args);retry='accepted'
   except Refused as e:retry=e.code
   results.append({'operation':op,'after_failure':after_failure,'retry':retry,'new_keys_after_retry':len(set(login.creds)-initial)})
print(json.dumps(results,indent=2))
