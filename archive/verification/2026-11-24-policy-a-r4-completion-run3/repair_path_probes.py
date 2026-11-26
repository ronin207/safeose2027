"""Two branches of the installation repair path that have no test in the run-3 snapshot.
Real Lifecycle and MemoryStore, mocked transport, temporary directories. No source changed.
Run: PYTHONPATH=. .venv/bin/python results/verification/2026-11-24-policy-a-r4-completion-run3/repair_path_probes.py
"""
import json, tempfile, traceback
from pathlib import Path
from unittest.mock import patch
from nlip_trail.core import Key, Refused
from nlip_trail.login import LoginServer
from nlip_trail.lifecycle import Lifecycle, MemoryStore, enrol_request
from nlip_trail import lifecycle_deploy as client

who = "agent@orga"
out = []

def world():
    login = LoginServer("orga"); cycle = Lifecycle("orga", login.key, MemoryStore(login))
    return login, cycle

def run(call):
    try:
        cred = call(); return {"result": "accepted", "kid": cred["kid"]}
    except Refused as r:
        return {"result": "refused: " + r.code}
    except Exception as e:
        return {"result": "CRASH " + type(e).__name__ + ": " + str(e)[:80]}

# A. key.pem with no credential beside it, and the server does not vouch for that key.
for state in ("never issued", "revoked"):
    for op in ("enrol", "rotate"):
        login, cycle = world()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); agent = root / "agent"; agent.mkdir()
            key = Key(); (agent / "key.pem").write_bytes(key.to_pem())
            if state == "revoked":
                cycle.enrol(enrol_request(key, who, cycle.issue_code(who))); cycle.revoke(who)
                code = cycle.recover(who)
            else:
                code = cycle.issue_code(who)
            before = set(login.creds)
            with patch.object(client, "_login", return_value=(who, "unused", None)), \
                 patch.object(client, "_ask", side_effect=lambda a, t, o, p: cycle.handle(o, p)):
                r = run((lambda: client.enrol(root, "agent", code)) if op == "enrol"
                        else (lambda: client.rotate(root, "agent")))
            kept = [Key.from_pem((d / "key.pem").read_bytes()).kid == key.kid
                    for d in (agent / "retired").iterdir()] if (agent / "retired").exists() else []
            installed = client._installed(root, "agent")
            out.append({"branch": "A: server does not vouch for key.pem", "key_state": state,
                        "operation": op, **{k: v for k, v in r.items() if k != "kid"},
                        "new_server_keys": len(set(login.creds) - before),
                        "unvouched_key_kept_in_retired": kept,
                        "key_and_credential_installed_and_matching": installed,
                        "live_keys_at_server": len(cycle.store.good_kids(who))})

# B. pending-key.pem unreadable (cut short), with and without an issued credential behind it.
for issued in (False, True):
    login, cycle = world()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp); agent = root / "agent"; agent.mkdir()
        key = Key(); code = cycle.issue_code(who)
        if issued:
            cycle.enrol(enrol_request(key, who, code))
        (agent / "pending-key.pem").write_bytes(key.to_pem()[:40])
        before = set(login.creds)
        with patch.object(client, "_login", return_value=(who, "unused", None)), \
             patch.object(client, "_ask", side_effect=lambda a, t, o, p: cycle.handle(o, p)):
            first = run(lambda: client.enrol(root, "agent", code))
            second = run(lambda: client.enrol(root, "agent", code))
        out.append({"branch": "B: pending-key.pem cut short",
                    "credential_already_issued_for_that_key": issued,
                    "first_retry": first["result"], "second_retry": second["result"],
                    "pending_file_still_there": (agent / "pending-key.pem").exists(),
                    "new_server_keys": len(set(login.creds) - before)})
print(json.dumps(out, indent=1))
