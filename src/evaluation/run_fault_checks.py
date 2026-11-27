"""Fault checks on installing a key: enrolment, rotation and recovery, each interrupted by a failed
write or rename or started from a damaged credential file, then retried. Prints 38 results as JSON."""
import json, tempfile
from pathlib import Path
from unittest.mock import patch
from contextlib import contextmanager
from nlip_trail.core import Key, Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import Lifecycle, MemoryStore, enrol_request
from nlip_trail import lifecycle_deploy as c

rows=[]
def record(name, actual, expected=None):
    row={'check':name,'actual':actual}
    if expected is not None: row.update(expected=expected,passed=actual==expected)
    rows.append(row)
def outcome(call):
    try: call(); return 'accepted'
    except Refused as e: return e.code
    except Exception as e: return type(e).__name__
@contextmanager
def scenario(operation):
    login=LoginServer('orga'); life=Lifecycle('orga',login.key,MemoryStore(login));who='probe@orga'
    with tempfile.TemporaryDirectory(prefix='fault-checks-') as tmp:
        root=Path(tmp);d=root/'agent';d.mkdir();old=None
        if operation!='enrol':
            old=Key();cred=life.enrol(enrol_request(old,who,life.issue_code(who)))
            (d/'key.pem').write_bytes(old.to_pem());(d/'cred.json').write_text(json.dumps(cred))
        code=life.recover(who) if operation=='recover' else life.issue_code(who)
        calls=[]
        def ask(a,t,op,p):calls.append(op);return life.handle(op,p)
        fn=(lambda:c.rotate(root,'agent')) if operation=='rotate' else (lambda:c.enrol(root,'agent',code))
        with patch.object(c,'_login',return_value=(who,'unused',None)),patch.object(c,'_ask',side_effect=ask):
            yield root,d,login,life,old,fn,calls

for operation in ['enrol','rotate','recover']:
    for point in ['cred.json','key.pem','clear','clear-after-request']:
        with scenario(operation) as (root,d,login,life,old,fn,calls):
            initial=set(login.creds);realwrite=c._write_atomic;failed=[False]
            def write(p,data,private=False):
                if p==d/point and not failed[0]:failed[0]=True;raise OSError('injected atomic write failure')
                return realwrite(p,data,private)
            def clear(r,n):
                if point=='clear-after-request':(r/n/'pending-request.json').unlink(missing_ok=True)
                failed[0]=True;raise OSError('injected pending cleanup failure')
            with patch.object(c,'_clear_pending',side_effect=clear) if point.startswith('clear') else patch.object(c,'_write_atomic',side_effect=write):
                first=outcome(fn)
            issued=set(login.creds)-initial;pending=Key.from_pem((d/'pending-key.pem').read_bytes()).kid
            retry=outcome(fn);active=Key.from_pem((d/'key.pem').read_bytes());cred=json.loads((d/'cred.json').read_text())
            actual={'injected':failed[0],'first':first,'pending_is_issued':issued=={pending},'retry':retry,
                    'installed_issued_pair':active.kid==pending and cred==login.creds[pending],
                    'new_server_keys':len(set(login.creds)-initial),
                    'pending_gone':not any((d/n).exists() for n in ['pending-key.pem','pending-request.json']),
                    'recovery_old_revoked':operation!='recover' or old.kid in login.revoked}
            record(operation+' interruption '+point,actual,{'injected':True,'first':'OSError','pending_is_issued':True,'retry':'accepted','installed_issued_pair':True,'new_server_keys':1,'pending_gone':True,'recovery_old_revoked':True})

for operation in ['enrol','rotate']:
    for damage in ['missing','truncated','other-key']:
        with scenario('rotate') as (root,d,login,life,old,unused,calls):
            original=login.creds[old.kid];initial=set(login.creds)
            if damage=='missing':(d/'cred.json').unlink()
            elif damage=='truncated':(d/'cred.json').write_text('{"kid":')
            else:
                stranger=Key();who='stranger@orga';other=life.enrol(enrol_request(stranger,who,life.issue_code(who)))
                (d/'cred.json').write_text(json.dumps(other));initial=set(login.creds)
            fn=(lambda:c.rotate(root,'agent')) if operation=='rotate' else (lambda:c.enrol(root,'agent','not-a-code'))
            result=outcome(fn)
            actual={'result':result,'calls':calls,'same_key':Key.from_pem((d/'key.pem').read_bytes()).kid==old.kid,
                    'correct_credential':json.loads((d/'cred.json').read_text())==original,'new_keys':len(set(login.creds)-initial)}
            record(operation+' repair '+damage,actual,{'result':'accepted','calls':['credential'],'same_key':True,'correct_credential':True,'new_keys':0})

for operation in ['enrol','rotate']:
    for bad in ['unknown','revoked','wrong-identity']:
        with scenario('rotate') as (root,d,login,life,old,unused,calls):
            if bad=='unknown':key=Key()
            elif bad=='revoked':key=old;life.revoke('probe@orga')
            else:
                key=Key();who='other@orga';life.enrol(enrol_request(key,who,life.issue_code(who)))
            (d/'key.pem').write_bytes(key.to_pem());(d/'cred.json').unlink()
            initial=set(login.creds)
            # No valid authority supplied: a rejected credential query cannot authorise enrolment.
            fn=(lambda:c.rotate(root,'agent')) if operation=='rotate' else (lambda:c.enrol(root,'agent','not-a-code'))
            result=outcome(fn)
            actual={'refused':result!='accepted','new_keys':len(set(login.creds)-initial),'query_first':calls[0]=='credential'}
            record(operation+' repair rejects '+bad,actual,{'refused':True,'new_keys':0,'query_first':True})


# Re-point the old pending/retirement probes at real temporary-file writes and replaces.
for operation,part in [('enrol','pending'),('rotate','pending'),('recover','pending'),
                       ('rotate','retired-key'),('rotate','retired-credential'),
                       ('recover','retired-key'),('recover','retired-credential')]:
    for fault in ['partial-write','replace']:
        with scenario(operation) as (root,d,login,life,old,fn,calls):
            initial=set(login.creds);oldcred=login.creds[old.kid] if old else None
            target=d/'pending-key.pem' if part=='pending' else d/'retired'/old.kid[:16]/('key.pem' if part=='retired-key' else 'cred.json')
            temporary=target.with_name(target.name+'.tmp');fired=[False]
            real_open=Path.open;real_replace=c.os.replace
            class Partial:
                def __init__(self,stream):self.stream=stream
                def __enter__(self):self.stream.__enter__();return self
                def __exit__(self,*args):return self.stream.__exit__(*args)
                def __getattr__(self,name):return getattr(self.stream,name)
                def write(self,data):
                    self.stream.write(data[:25]);self.stream.flush();fired[0]=True
                    raise OSError('injected partial temporary-file write')
            def opening(path,*args,**kw):
                stream=real_open(path,*args,**kw)
                return Partial(stream) if path==temporary and not fired[0] and (args[0] if args else kw.get('mode','r'))=='wb' else stream
            def replacing(src,dst):
                if Path(dst)==target and not fired[0]:
                    fired[0]=True;raise OSError('injected failure before atomic rename')
                return real_replace(src,dst)
            with patch.object(Path,'open',opening) if fault=='partial-write' else patch.object(c.os,'replace',replacing):
                first=outcome(fn)
            issued=set(login.creds)-initial
            if part=='pending':
                failure_safe=not (d/'pending-key.pem').exists() and not issued and calls==[]
            else:
                failure_safe=issued=={Key.from_pem((d/'pending-key.pem').read_bytes()).kid}
            retry=outcome(fn);active=Key.from_pem((d/'key.pem').read_bytes());cred=json.loads((d/'cred.json').read_text())
            archive_ok=True
            if old:
                archive=d/'retired'/old.kid[:16]
                archive_ok=Key.from_pem((archive/'key.pem').read_bytes()).kid==old.kid and json.loads((archive/'cred.json').read_text())==oldcred
            actual={'injected':fired[0],'first':first,'failure_safe':failure_safe,'retry':retry,
                    'new_server_keys':len(set(login.creds)-initial),'installed_issued_pair':cred==login.creds[active.kid] and cred['pub']==active.pub,
                    'same_issued_pair':not issued or issued=={active.kid},'archive_complete':archive_ok,
                    'old_key_revoked':old is None or old.kid in login.revoked,
                    'pending_and_temporary_gone':not any((d/n).exists() for n in ['pending-key.pem','pending-request.json']) and not list(d.rglob('*.tmp'))}
            expected={'injected':True,'first':'OSError','failure_safe':True,'retry':'accepted','new_server_keys':1,'installed_issued_pair':True,'same_issued_pair':True,'archive_complete':True,'old_key_revoked':True,'pending_and_temporary_gone':True}
            record(operation+' '+part+' '+fault,actual,expected)

print(json.dumps(rows,indent=2))
assert all(r.get('passed',False) for r in rows)
