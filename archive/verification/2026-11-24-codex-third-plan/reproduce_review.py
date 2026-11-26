"""Review probes for 3.1/3.2, not the independent conformance implementation.
Run with .venv/bin/python; mocks simulate lost HTTP replies after server commit.
No servers, external network, or production state. No private values printed.
"""
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from nlip_trail.lifecycle import Lifecycle, MemoryStore, enrol_request
from nlip_trail.login import LoginServer
from nlip_trail.core import Key, Refused
from nlip_trail import lifecycle_deploy as client

now = [1800000000.0]
login = LoginServer('orga', clock=lambda: now[0], cred_lifetime=10)
cycle = Lifecycle('orga', login.key, MemoryStore(login), clock=lambda: now[0], cred_lifetime=10)
who = 'agent@orga'
cycle.enrol(enrol_request(Key(), who, cycle.issue_code(who), now=now[0]))
now[0] += 11
try:
    cycle.enrol(enrol_request(Key(), who, cycle.issue_code(who), now=now[0]))
    expiry = 'accepted'
except Refused as e:
    expiry = e.code

login2 = LoginServer('orga')
cycle2 = Lifecycle('orga', login2.key, MemoryStore(login2))
code = cycle2.issue_code(who)
accepted = []
def lost_reply(address, tls, op, payload):
    cred = cycle2.handle(op, payload)
    accepted.append(cred['kid'])
    raise TimeoutError('simulated lost response after commit')

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    with patch.object(client, '_login', return_value=(who, 'unused', None)), patch.object(client, '_ask', side_effect=lost_reply):
        try:
            client.enrol(root, 'agent', code)
        except TimeoutError:
            pass
        first_preserved = Key.from_pem((root/'agent/pending-key.pem').read_bytes()).kid == accepted[0]
        try:
            client.enrol(root, 'agent', code)
        except Refused as e:
            retry = e.code
        after_retry = Key.from_pem((root/'agent/pending-key.pem').read_bytes()).kid == accepted[0]
        enrol_result = {'expired_identity_ordinary_reenrolment':expiry,
            'lost_reply_key_preserved_initially':first_preserved,
            'retry_refusal':retry,'issued_key_still_preserved_after_retry':after_retry}

login3 = LoginServer('orga')
cycle3 = Lifecycle('orga', login3.key, MemoryStore(login3))
old = Key()
old_cred = cycle3.enrol(enrol_request(old, who, cycle3.issue_code(who)))
rotated = []
def lost_rotation_reply(address, tls, op, payload):
    cred = cycle3.handle(op, payload)
    rotated.append(cred['kid'])
    raise TimeoutError('simulated lost rotation response after commit')

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    (root/'agent').mkdir()
    (root/'agent/key.pem').write_bytes(old.to_pem())
    (root/'agent/cred.json').write_text(json.dumps(old_cred))
    with patch.object(client, '_login', return_value=(who, 'unused', None)), patch.object(client, '_ask', side_effect=lost_rotation_reply):
        try:
            client.rotate(root, 'agent')
        except TimeoutError:
            pass
        first_preserved = Key.from_pem((root/'agent/pending-key.pem').read_bytes()).kid == rotated[0]
        try:
            client.rotate(root, 'agent')
        except Refused as e:
            retry = e.code
        after_retry = Key.from_pem((root/'agent/pending-key.pem').read_bytes()).kid == rotated[0]
        print(json.dumps({'enrolment':enrol_result,'rotation':{
            'lost_reply_key_preserved_initially':first_preserved,
            'retry_refusal':retry,'issued_key_still_preserved_after_retry':after_retry}},indent=2))
