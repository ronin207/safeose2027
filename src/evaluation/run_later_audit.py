"""Memo later-audit acceptance: real TLS retention, stopped servers, fresh process.

Predictions: retained signed claims remain verifiable after real credential expiry
and later revocation; live requests still fail. No timestamp/nonrepudiation claim.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

from nlip_trail import core, deploy
from nlip_trail.audit_store import AuditStore
from run_second_plan import Cast
from run_capabilities import CapabilityCast, TASKS, PRIVATE
from run_enforcement import observe, refused_before_action

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results"


def offline(record, anchors, rules, directory, *, disclosures=None, plan=2,
            require_cancellation=False):
    """Only exported public evidence and explicitly disclosed synthetic text enter."""
    directory.mkdir(parents=True, exist_ok=True)
    bundle = {"record": record, "anchors": anchors, "rules": rules,
              "disclosures": disclosures, "expected_plan": plan,
              "require_cancellation": require_cancellation, "require_acceptance": True}
    source = directory / "input.json"
    source.write_text(json.dumps(bundle))
    program = '''
import json,sys
def forbidden(event,args):
 if event.startswith("socket."): raise RuntimeError("offline audit attempted network")
sys.addaudithook(forbidden)
from nlip_trail.audit import verify_record
data=json.load(open(sys.argv[1]))
v=verify_record(data.pop("record"),**data)
print(json.dumps(v))
raise SystemExit(0 if v["accepted"] else 1)
'''
    done = subprocess.run([sys.executable, "-c", program, str(source)], cwd=ROOT,
                          capture_output=True, text=True, timeout=30)
    (directory / "stdout.json").write_text(done.stdout)
    (directory / "stderr.log").write_text(done.stderr)
    return {"exit": done.returncode,
            "verdict": json.loads(done.stdout) if done.stdout.strip() else None,
            "error": done.stderr, "sockets_blocked": True}


def public_anchors(state):
    # Exported by the deployment administrator, never taken from an audit record.
    return {p.name.removeprefix("login-"): core.Key.from_pem((p / "anchor.pem").read_bytes()).pub
            for p in state.glob("login-*") if p.is_dir()}


def read_record(state, name, rid):
    return json.loads(AuditStore(state / name / "audit", plan=2).path(rid).read_text())


def retain(state, output):
    for name in deploy.CAST:
        path = state / name / "audit"
        if path.exists():
            shutil.copytree(path, output / name)


async def main():
    output = OUT / "verification" / f"later-audit-{time.time_ns()}"
    output.mkdir(parents=True)
    results = {"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "raw": str(output.relative_to(ROOT)),
               "predictions": "Offline signed claims verify after expiry/revocation; live policy refuses.",
               "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in (ROOT / "src/nlip_trail").rglob("*.py")},
               "checks": {}, "passed": False}
    def save():
        (OUT / "later_audit.json").write_text(json.dumps(results, indent=2))
    save()
    cast = Cast(2, status_seconds=1, credential_lifetime=40)
    try:
        _, report = await cast.app.ask("Order two boxes of paper.")
        rid = report["rid"]
        record = read_record(cast.state, "service", rid)
        anchors = public_anchors(cast.state)
        rules = json.loads((cast.state / "service/rules.json").read_text())
        results["checks"]["retained_before_stop"] = bool(record["receipt"] and record["statuses"])
        revoke = subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "revoke",
                                 str(cast.state), "gobetween"], capture_output=True, text=True)
        results["revocation_command"] = {"exit": revoke.returncode, "stdout": revoke.stdout,
                                          "stderr": revoke.stderr}
        assert revoke.returncode == 0
        await asyncio.sleep(1.1)
        row = await observe(cast, "Order three boxes of paper.")
        results["live_revocation"] = row
        results["checks"]["live_revocation_refused"] = refused_before_action(row, "credential_revoked")
        directory = cast.app.trail.trust.directory
        subject = json.loads((cast.state / "gobetween/cred.json").read_text())["kid"]
        await directory.refresh([("orgb", subject)], fresh=True)
        later = directory.signed("orgb", subject)
        assert later is not None and later["state"] == "revoked"
        retain(cast.state, output / "retained")
        expires = max(c["exp"] for c in record["creds"])
    finally:
        cast.stop()
    results["checks"]["servers_stopped"] = all(p.poll() is not None for p in cast.procs)
    save()
    # Real wall clock, not an injected past date. Each wait is short and bounded.
    while time.time() <= expires:
        await asyncio.sleep(min(1, expires - time.time() + 0.02))
    results["audited_at"] = time.time()
    results["latest_credential_expiry"] = expires
    live = core.Trust(anchors)
    try:
        live.verify(record["origin"], "origin", "iss", core.creds_by_kid(record["creds"]), time.time())
    except core.Refused as error:
        results["live_expiry_refusal"] = error.code
    results["checks"]["live_expiry_refused"] = results.get("live_expiry_refusal") == "credential_expired"
    result = offline(record, anchors, rules, output / "after-expiry", require_cancellation=True)
    results["offline"] = result
    results["checks"]["offline_after_expiry_and_revocation"] = result["exit"] == 0
    # Later revocation is a separately retained issuer claim; it never erases old signatures.
    (output / "later-revocation.json").write_text(json.dumps(later))
    core.verify_sig(later, anchors["orgb"], later["iss_kid"])
    results["checks"]["later_revocation_signature"] = True
    save()

    private_cast = CapabilityCast("privacy")
    try:
        _, report = await private_cast.app.ask(TASKS[0] + "\n" + PRIVATE)
        rid = report["rid"]
        state = private_cast.state
        record = read_record(state, "service", rid)
        anchors, rules = public_anchors(state), json.loads((state / "service/rules.json").read_text())
        original = json.loads(AuditStore(state / "service/audit", plan=2).path(rid, True).read_text())
        recipient = json.loads(AuditStore(state / "assistant/audit", plan=2).path(rid, True).read_text())
        retain(state, output / "privacy-retained")
    finally:
        private_cast.stop()
    results["privacy"] = offline(record, anchors, rules, output / "privacy-original",
                                  disclosures={"private": [original]}, require_cancellation=True)
    results["recipient"] = offline(record, anchors, rules, output / "privacy-recipient",
                                    disclosures={"private": [recipient]}, require_cancellation=True)
    results["checks"]["private_original_verified_offline"] = (
        results["privacy"]["exit"] == 0 and
        results["privacy"]["verdict"]["disclosures"]["original_verified"] is True)
    results["checks"]["recipient_openings_verified_offline"] = (
        results["recipient"]["exit"] == 0 and
        len(results["recipient"]["verdict"]["disclosures"]["lines"]) == 1)
    results["checks"]["public_record_excludes_private_markers"] = all(
        marker not in json.dumps(record) for marker in PRIVATE.splitlines())
    results["passed"] = all(results["checks"].values())
    save()
    lines = ["# Later audit through deployed TLS agents", "", results["date"], "",
             "Normal hook files, fresh offline verifier process with sockets blocked, servers stopped.",
             "Credential expiry uses elapsed wall-clock time. Live checks retain their refusal policy.",
             "", "| Check | Passed |", "| --- | --- |", *[
                 f"| {k.replace('_', ' ')} | {v} |" for k, v in results["checks"].items()], "",
             f"Raw evidence: `{results['raw']}`. No private signing/decryption keys exported.",
             "Signatures authenticate recorded claims. Dates remain signer assertions, not independently trusted timestamps.",
             f"Outcome: {'PASS' if results['passed'] else 'FAIL'}."]
    (OUT / "later_audit.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if results["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
