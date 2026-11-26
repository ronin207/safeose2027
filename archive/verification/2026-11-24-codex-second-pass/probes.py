"""Codex second-pass lifecycle probes; separate from the independent Node verifier.
Run: PYTHONPATH=. .venv/bin/python <this file>. Uses disposable local state only.
"""
import copy
import importlib.util
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from nlip_trail.core import Key, Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import Lifecycle, MemoryStore, enrol_request, credential_request
from nlip_trail import lifecycle_deploy as client
from nlip_trail.lifecycle_cast import free_base_port

results=[]
def record(name, actual, expected):
    results.append(dict(check=name,actual=actual,expected=expected,passed=actual==expected))
def verdict(call):
    try: call(); return 'accepted'
    except Refused as e: return e.code

def lost_once(op):
    login=LoginServer('orga'); cycle=Lifecycle('orga',login.key,MemoryStore(login)); who='agent@orga'
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp); (root/'agent').mkdir()
        if op=='rotate':
            old=Key(); cred=cycle.enrol(enrol_request(old,who,cycle.issue_code(who)))
            (root/'agent/key.pem').write_bytes(old.to_pem());(root/'agent/cred.json').write_text(json.dumps(cred))
        baseline=set(login.creds); code=cycle.issue_code(who); lost=[False]; issued=[]
        def transport(address,tls,operation,payload):
            response=cycle.handle(operation,payload)
            if not lost[0]:
                lost[0]=True; issued.append(response['kid']); raise TimeoutError('lost first committed reply')
            return response
        args=(root,'agent',code) if op=='enrol' else (root,'agent')
        with patch.object(client,'_login',return_value=(who,'unused',None)),patch.object(client,'_ask',side_effect=transport):
            try: getattr(client,op)(*args)
            except TimeoutError: pass
            cred=getattr(client,op)(*args)
        record(op+' lost reply retry',{'key_matches':Key.from_pem((root/'agent/key.pem').read_bytes()).kid==issued[0]==cred['kid'],
            'new_server_keys':len(set(login.creds)-baseline),'pending_gone':not (root/'agent/pending-key.pem').exists()},
            {'key_matches':True,'new_server_keys':1,'pending_gone':True})
        # A later pending key is issued, reply lost, and then revoked by the admin.
        new=Key(); login.enrol('pending@orga',new.pub,new.kid); cycle.revoke('pending@orga')
        (root/'agent/pending-key.pem').write_bytes(new.to_pem())
        with patch.object(client,'_ask',side_effect=lambda a,t,o,p:cycle.handle(o,p)):
            client._pending(root,'agent','pending@orga','unused',None)
        kids=[Key.from_pem(p.read_bytes()).kid for p in (root/'agent/retired').glob('*/key.pem')]
        record(op+' revoked pending archived',new.kid in kids,True)

for op in ['enrol','rotate']:lost_once(op)
for delta,revoked in [(-.001,None),(0,None),(0,'before'),(1,'after')]:
    clock=[1800000000.0]; login=LoginServer('orga'); cycle=Lifecycle('orga',login.key,MemoryStore(login),clock=lambda:clock[0],cred_lifetime=10)
    key=Key(); who='expiry@orga'; cred=cycle.enrol(enrol_request(key,who,cycle.issue_code(who),now=clock[0]))
    if revoked=='before':cycle.revoke(who)
    clock[0]=cred['exp']+delta
    if revoked=='after':cycle.revoke(who)
    code=cycle.issue_code(who)
    actual=verdict(lambda:cycle.enrol(enrol_request(Key(),who,code,now=clock[0])))
    record(f'expiry delta={delta} revoke={revoked}',actual,'recovery_required' if revoked else ('already_enrolled' if delta<0 else 'accepted'))
    if delta==0 and not revoked:record('expired key retired',cycle.store.key(key.kid)['reason'],'expired')

login=LoginServer('orga'); cycle=Lifecycle('orga',login.key,MemoryStore(login)); key=Key();who='query@orga'
cred=cycle.enrol(enrol_request(key,who,cycle.issue_code(who)))
def snapshot():return copy.deepcopy((login.creds,login.revoked,cycle.store.codes,cycle.store.requests,cycle.store.reasons,cycle.events))
before=snapshot(); query=credential_request(key,who)
record('credential valid',cycle.credential(query)==cred,True)
record('credential replay read only',cycle.credential(query)==cred,True)
record('credential unknown',verdict(lambda:cycle.credential(credential_request(Key(),who))),'no_credential')
record('credential wrong identity',verdict(lambda:cycle.credential(credential_request(key,'other@orga'))),'no_credential')
forged=credential_request(key,who);forged['sig']=credential_request(Key(),who)['sig']
record('credential forged signature',verdict(lambda:cycle.credential(forged)),'bad_signature')
record('credential stale',verdict(lambda:cycle.credential(credential_request(key,who,now=0))),'stale')
record('credential operations changed no state',snapshot()==before,True)
cycle.revoke(who);before=snapshot()
record('credential revoked',verdict(lambda:cycle.credential(credential_request(key,who))),'credential_revoked')
record('credential revoked changed no state',snapshot()==before,True)

class Socket:
    candidate=65535
    def __enter__(self):return self
    def __exit__(self,*a):pass
    def bind(self,address):
        assert 0<=address[1]<=65535, 'invalid port attempted'
    def getsockname(self):return ('127.0.0.1',self.candidate)
with patch('socket.socket',return_value=Socket()):
    record('highest legal lifecycle base',free_base_port(candidate=lambda:65529),65529)
    try:free_base_port(candidate=lambda:65530,attempts=3); actual='returned'
    except Exception as e:actual=type(e).__name__
    record('all lifecycle candidates too high',actual,'RuntimeError')
    spec=importlib.util.spec_from_file_location('network_tests',Path('tests/test_network.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    try:mod.free_base_port();actual='returned'
    except Exception as e:actual=type(e).__name__
    record('all test_network candidates too high',actual,'RuntimeError')
print(json.dumps(results,indent=2))
raise SystemExit(0 if all(x['passed'] for x in results) else 1)
