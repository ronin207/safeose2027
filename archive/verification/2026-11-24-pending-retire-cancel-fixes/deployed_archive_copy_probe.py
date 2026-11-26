"""Deployed probe, run after the verification sequence on the same unchanged source.
Completes the 2 x 2 that the work order asks for over TLS with a new-process retry:
the TLS test covers rotation + archived key and recovery + archived credential; this
probe covers recovery + archived key and rotation + archived credential.
Run: PYTHONPATH=. .venv/bin/python <this file>     (one machine, localhost, no AI model)
"""
import json, sys, tempfile, time
from pathlib import Path
from nlip_trail.core import Key
from nlip_trail.lifecycle_cast import Cast, provision

def kid_in(path): return Key.from_pem(path.read_bytes()).kid
def keys_at(cast, org, identity): return [(r["kid"], r["good"], (r["event"] or {}).get("reason")) for r in cast.record(org, identity)]

rows = []
with tempfile.TemporaryDirectory() as tmp:
    state = Path(tmp) / "state"
    provision(state, status_seconds=2.0)
    cast = Cast(state)
    try:
        s = str(state)
        for what, fault, op, name, org in (
                ("recovery", "retire key partial", "enrol", "service", "orgb"),
                ("rotation", "retire credential partial", "rotate", "gobetween", "orgb")):
            identity = f"{name}@{org}"
            directory = state / name
            old = kid_in(directory / "key.pem")
            extra = (cast.code(org, identity, "recover"),) if what == "recovery" else ()
            before = keys_at(cast, org, identity)
            first = cast.interrupted(fault, op, name, *extra)
            after = keys_at(cast, org, identity)
            new = [k for k, good, _ in after if good]
            archive = directory / "retired" / old[:16]
            state_after_failure = {
                "process_failed_with_the_injected_error": first.returncode != 0 and ("interrupted at: " + fault) in first.stderr,
                "keys_at_server_before": len(before), "keys_at_server_after_failure": len(after),
                "pending_key_is_the_issued_one": len(new) == 1 and kid_in(directory / "pending-key.pem") == new[0],
                "installed_key_is_still_the_old_one": kid_in(directory / "key.pem") == old,
                "archived_key_file_present": (archive / "key.pem").exists(),
                "archived_credential_file_present": (archive / "cred.json").exists(),
                "partial_temporary_file_bytes": [p.stat().st_size for p in archive.glob("*.tmp")]}
            retry = cast.do(op, s, name, *extra)          # a new process
            final = keys_at(cast, org, identity)
            rows.append({"operation": what, "write_cut_short": fault, **state_after_failure,
                "retry_ok": retry.get("ok") is True,
                "retry_installed_the_issued_key": retry.get("kid") == (new[0] if new else None)
                    and kid_in(directory / "key.pem") == new[0]
                    and json.loads((directory / "cred.json").read_text())["kid"] == new[0],
                "keys_at_server_after_retry": len(final),
                "server_record_unchanged_by_retry": final == after,
                "old_key_at_server": [(good, reason) for k, good, reason in final if k == old],
                "pending_files_gone": not (directory / "pending-key.pem").exists()
                    and not (directory / "pending-request.json").exists(),
                "temporary_files_left": [str(p.name) for p in directory.rglob("*.tmp")],
                "old_key_archived_with_its_own_credential": kid_in(archive / "key.pem") == old
                    and json.loads((archive / "cred.json").read_text())["kid"] == old,
                "archive_folders": len(list((directory / "retired").iterdir()))})
        for name in ("gobetween", "service"):
            cast.restart(name)
        time.sleep(2.6)
        out = cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")
        rows.append({"request_through_both_re_keyed_parties": "accepted" if out.get("ok") else str(out)[:200],
                     "actions": len(cast.actions()), "crashed_commands": cast.failures})
    finally:
        cast.stop()
print(json.dumps(rows, indent=1))
