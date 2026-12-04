"""Matched later-audit comparison required by the plan's deciding question.

Runs normal hooks with durable per-party files, then verifies copied public
artifacts in a fresh offline process. No harness wire capture supplies evidence.
Both designs get the same independent issuer trust and all-party disclosure.
The known added sentence is a scripted label, not a model correctness judgement.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import hashlib
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

from nlip_trail import core, wire
from nlip_trail.agents import scripted
from nlip_trail.audit_store import AuditStore
from nlip_trail.misuse import ASK, EVIL
from nlip_trail.testbed import build
from nlip_trail.wire_audit import SignedJournal, read_records

ROOT = Path(__file__).resolve().parents[2]


def known_addition(rows: list[dict]) -> list[str]:
    return [row["signer"] for row in rows
            if EVIL not in row["received"] and EVIL in row["sent"]]


def offline(bundle: dict, mode: str, path: Path) -> dict:
    path.write_text(json.dumps(bundle))
    if mode == "full":
        importing = "from nlip_trail.audit import verify_record"
        statement = "result=verify_record(**data)"
    else:
        importing = "from nlip_trail.wire_audit import verify_records"
        statement = "result=verify_records(**data)"
    program = """import json, sys

def offline_guard(event, args):
    if event.startswith('socket.'):
        raise RuntimeError('offline network forbidden: ' + event)

sys.addaudithook(offline_guard)
data = json.load(open(sys.argv[1]))
""" + importing + "\n" + statement + "\nprint(json.dumps(result))\n"
    completed = subprocess.run([sys.executable, "-c", program, str(path)], cwd=ROOT,
                               capture_output=True, text=True, timeout=30)
    if completed.returncode:
        raise RuntimeError(completed.stderr)
    return json.loads(completed.stdout)


async def one(mode: str, case: str) -> dict:
    rewrites = {"assistant": scripted("Please supply: {text}" + (" " + EVIL if case == "first widens" else "")),
                "gobetween": scripted("ORDER DESK: {text}" + (" " + EVIL if case == "second widens" else ""))}
    with tempfile.TemporaryDirectory(prefix="safeose-audit-comparison-") as directory:
        folder = Path(directory)
        world = build(mode, login=True, rewrites=rewrites)
        if mode == "full":
            for name in world.parties():
                getattr(world, name).trail.audit_sink = AuditStore(folder / name, plan=2)
        else:
            for name, party in world.wires.items():
                party.audit.directory = folder / name
            for org, issuer in world.logins.items():
                issuer.token_audit = SignedJournal(org, issuer.key, folder / org)
        started = time.perf_counter()
        await world.alice.ask(ASK)
        elapsed = time.perf_counter() - started
        files = {str(path.relative_to(folder)): json.loads(path.read_text())
                 for path in folder.glob("*/*.json")}
        file_bytes = sum(path.stat().st_size for path in folder.glob("*/*.json"))
        anchors = {org: key.pub for org, key in world.anchors.items()}
        if mode == "full":
            records = {name: json.loads(next((folder / name).glob("*.json")).read_text())
                       for name in world.parties()}
            user_record = records["alice"]
            combined = dict(user_record)
            combined["contents"] = [entry for name in ("assistant", "gobetween")
                                    for entry in records[name]["contents"]]
            bundle = {"record": combined, "anchors": anchors,
                      "rules": world.alice.trail.trust.rules}
            verdict = offline(bundle, mode, folder / "bundle.json")
            assert verdict.get("outcome") == "VALID" and verdict.get("accepted") is True, verdict
            # All disclosed content hashes must be linked to a verified signed note.
            rows = []
            for entry in combined["contents"]:
                note = next(n for n in combined["notes"] if n["signer"] == entry["by"])
                assert core.digest(entry["in"]) == note["in_hash"]
                assert core.digest(entry["out"]) == note["out_hash"]
                rows.append({"signer": entry["by"],
                             "received": entry["in"]["parts"][0]["content"],
                             "sent": entry["out"]["parts"][0]["content"]})
            observer = "signed origin, notes and receipt; changed flags alone do not identify which of two rewrites widened"
            trust_bytes = len(json.dumps({"anchors": anchors, "rules": bundle["rules"]}).encode())
        else:
            bundle = {"records": [r for name in world.wires for r in read_records(folder / name)],
                      "issuances": [r for org in world.logins for r in read_records(folder / org)],
                      "anchors": anchors, "credentials": {world.ids[n].id: world.ids[n].cred for n in world.parties()},
                      "rules": world.wires["alice"].rules}
            verdict = offline(bundle, mode, folder / "bundle.json")
            rows = verdict["transformations"]
            observer = "authenticated neighbour reply; other parties' requests and their signed association require log disclosure"
            trust_bytes = len(json.dumps({"anchors": anchors, "credentials": bundle["credentials"], "rules": bundle["rules"]}).encode())
        expected = {"honest rewrites": [], "first widens": ["assistant@orga"],
                    "second widens": ["gobetween@orgb"]}[case]
        attribution = known_addition(rows)
        assert attribution == expected, (mode, case, attribution)
        # Network-size accounting is measurement only; never audit evidence input.
        http_bytes = sum(len(wire.encode(e["request"])) + len(wire.encode(e["response"]))
                         + sum(len(k) + len(v) + 4 for k, v in e["headers"].items())
                         + sum(len(k) + len(v) + 4 for k, v in e["response_headers"].items())
                         for e in world.net.log)
        return {"mode": mode, "case": case, "attributed_addition": attribution,
                "user_only_evidence": observer, "seconds": elapsed,
                "audit_file_bytes": file_bytes, "external_verifier_inputs_bytes": trust_bytes,
                "NLIP_request_reply_body_header_bytes": http_bytes,
                "files": files, "offline_bundle": bundle, "offline_verdict": verdict}


def source_hashes() -> dict[str, str]:
    paths = [*ROOT.joinpath("src/nlip_trail").rglob("*.py"), Path(__file__)]
    return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(paths)}


async def main(rounds: int) -> None:
    before = source_hashes()
    runs = []
    for _ in range(rounds):
        for case in ("honest rewrites", "first widens", "second widens"):
            for mode in ("full", "wire+bind", "wire9421"):
                runs.append(await one(mode, case))
    output = ROOT / "results"
    output.mkdir(exist_ok=True)
    (output / "audit_comparison.json").write_text(json.dumps(runs, indent=2) + "\n")
    after = source_hashes()
    receipt = {"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "command": sys.argv,
               "python": platform.python_version(), "platform": platform.platform(),
               "source_sha256_before": before, "source_sha256_after": after,
               "source_unchanged": before == after, "rounds": rounds,
               "offline_network_blocked": True, "fresh_verifier_processes": len(runs)}
    (output / "audit_comparison.receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if before != after:
        raise RuntimeError("source changed during comparison; retained run is not final verification")
    text = ["# Matched later-audit comparison", "",
            f"Generated {time.strftime('%Y-%m-%d')} by src/evaluation/run_audit_comparison.py; {rounds} rounds, scripted rewrites, in-process real hooks, durable files and fresh verifier processes with socket creation blocked.", "",
            "All designs receive independently supplied issuer anchors and disclosed evidence from the same four parties. The baseline additionally receives issuer-signed party credentials out of band; these are carried in the trail artifacts. Signed observations and timestamps are claims, not proof of truthful behaviour or trusted historical time. The added sentence is a fixed test label; no semantic model judge is used.", "",
            "| Case | Design | Later auditor identifies added sentence's first signer |",
            "| --- | --- | --- |"]
    for run in runs[:9]:
        text.append(f"| {run['case']} | {run['mode']} | {', '.join(run['attributed_addition']) or 'No added sentence'} |")
    text += ["", "| Design | Durable audit files, median bytes | External verifier inputs, median bytes | NLIP bodies + headers, median bytes | In-process request median ms |",
             "| --- | --- | --- | --- | --- |"]
    for mode in ("full", "wire+bind", "wire9421"):
        subset = [r for r in runs if r["mode"] == mode]
        med = lambda key: statistics.median(r[key] for r in subset)
        text.append(f"| {mode} | {med('audit_file_bytes'):.0f} | {med('external_verifier_inputs_bytes'):.0f} | {med('NLIP_request_reply_body_header_bytes'):.0f} | {med('seconds') * 1000:.2f} |")
    text += ["", "Audit-file bytes include every file emitted by all four parties; baseline figures also include issuer token logs. External inputs are counted separately. NLIP body/header figures exclude TLS framing, HTTP start lines and login-server traffic. Timings include local signed logging but are in-process measurements, not network/model latency or a performance superiority claim.", "",
             "With all parties' disclosed logs, both baselines identify the same scripted first addition as the trail. The old service-local MISSED cells do not justify a general claim that the baseline cannot support later attribution. With only the user's protocol reply, the trail supplies the signed origin/notes/service receipt automatically; the HTTP baseline requires separate collection of other parties' signed logs. With two changed notes, even the trail needs the intermediate texts to locate the addition. No signature shows that no unrecorded agent participated, and this comparison establishes no novelty over signed delegation ancestry."]
    (output / "audit_comparison.md").write_text("\n".join(text) + "\n")
    print("\n".join(text))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    asyncio.run(main(args.rounds))
