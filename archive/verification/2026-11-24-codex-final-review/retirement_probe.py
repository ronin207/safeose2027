"""Fault inside the new retirement copy, after the server has issued the replacement."""
import json,tempfile
from pathlib import Path
from unittest.mock import patch
from nlip_trail.core import Key,Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import Lifecycle,MemoryStore,enrol_request
from nlip_trail import lifecycle_deploy as c
rows=[]
for operation in ['rotate','recover']:
    login=LoginServer('orga');life=Lifecycle('orga',login.key,MemoryStore(login));who='retire@orga'
    old=Key();cred=life.enrol(enrol_request(old,who,life.issue_code(who)))
    code=life.recover(who) if operation=='recover' else ''
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);d=root/'agent';d.mkdir();(d/'key.pem').write_bytes(old.to_pem());(d/'cred.json').write_text(json.dumps(cred))
        initial=set(login.creds);real=c.deploy._write_private
        def partial(path,data):
            if 'retired' in path.parts and path.name=='key.pem':
                path.write_bytes(data[:25]);raise OSError('interrupted retired-key copy')
            return real(path,data)
        def call():return c.rotate(root,'agent') if operation=='rotate' else c.enrol(root,'agent',code)
        def outcome():
            try:call();return 'accepted'
            except Exception as e:return type(e).__name__
        with patch.object(c,'_login',return_value=(who,'unused',None)),patch.object(c,'_ask',side_effect=lambda a,t,o,p:life.handle(o,p)):
            with patch.object(c.deploy,'_write_private',side_effect=partial):first=outcome()
            pending=Key.from_pem((d/'pending-key.pem').read_bytes()).kid
            retry=outcome();again=outcome()
        rows.append({'operation':operation,'first':first,'retry':retry,'retry_again':again,
            'pending_key_is_issued':pending in login.creds,'new_server_keys':len(set(login.creds)-initial),
            'active_key_is_replacement':Key.from_pem((d/'key.pem').read_bytes()).kid==pending,
            'old_key_revoked':old.kid in login.revoked})
print(json.dumps(rows,indent=2))
