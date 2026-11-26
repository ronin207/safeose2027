"""Check the work-order phrase 'any later event' against actual lifecycle rules."""
import json
from nlip_trail.core import Key, Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import (Lifecycle, MemoryStore, code_digest, enrol_request,
                                  renew_request, rotate_request)

rows = []
for operation in ('renew', 'rotate'):
    clock = [1800000000.0]
    login = LoginServer('orga')
    cycle = Lifecycle('orga', login.key, MemoryStore(login), clock=lambda: clock[0],
                      cred_lifetime=10)
    who = 'codes@orga'
    key = Key()
    cycle.enrol(enrol_request(key, who, cycle.issue_code(who), now=clock[0]))
    code = cycle.issue_code(who)
    clock[0] += 1
    if operation == 'renew':
        cred = cycle.renew(renew_request(key, who, now=clock[0]))
    else:
        cred = cycle.rotate(rotate_request(key, Key(), who, now=clock[0]))
    used_after_event = cycle.store.code(code_digest(code))['used']
    clock[0] = cred['exp']
    try:
        cycle.enrol(enrol_request(Key(), who, code, now=clock[0]))
        verdict = 'accepted'
    except Refused as exc:
        verdict = exc.code
    rows.append(dict(event=operation, earlier_code_marked_used=used_after_event,
                     earlier_code_at_expiry=verdict))
print(json.dumps(rows, indent=2))
