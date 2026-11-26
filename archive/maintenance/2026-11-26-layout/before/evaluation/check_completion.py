"""Fail closed on unverified requirements or changed specifications/evidence.

This checks evidence bookkeeping, not scientific validity. A reviewer must verify
the criterion before recording a verification; passing tests alone is insufficient.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {*(f"1.{i}" for i in range(1, 10)), *(f"2.{i}" for i in range(1, 5)),
            *(f"3.{i}" for i in range(1, 5)), "E.third_reproduction",
            "3.design", "E.cases", "E.guidelines", "E.ancestry", "E.shipped", "E.tls",
            "E.bearer", "E.transactions", "E.honest", "E.bytes", "E.time", "E.lifecycle",
            "E.all_runs", "E.tradeoffs", "E.privacy", "E.adoption", "E.audit"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(root=ROOT):
    manifest = json.loads((root / "docs/completion.json").read_text())
    problems = []
    ids = [r["id"] for r in manifest["requirements"]]
    if set(ids) != REQUIRED or len(ids) != len(REQUIRED):
        problems.append("Requirement list is missing, duplicated, or outside the agreed scope")
    if set(manifest["specification_sha256"]) != {"docs/memo.md", "docs/plan.md", "docs/acceptance-rules.md"}:
        problems.append("Specification hash coverage is incomplete")
    for name, expected in manifest["specification_sha256"].items():
        if not (root / name).is_file() or digest(root / name) != expected:
            problems.append(f"Specification changed: {name}")
    for item in manifest["requirements"]:
        key = item["id"]
        if item["status"] != "verified":
            problems.append(f"{key}: {item['status']} — {item['criterion']}")
            continue
        record = item.get("verification") or {}
        if not all(record.get(k) for k in ("date", "reviewer", "method", "scope", "sha256")):
            problems.append(f"{key}: missing verification provenance")
            continue
        if not item["evidence"] or any(e not in record["sha256"] for e in item["evidence"]):
            problems.append(f"{key}: evidence is not pinned")
        for name, expected in record["sha256"].items():
            if not (root / name).is_file() or digest(root / name) != expected:
                problems.append(f"{key}: stale or missing evidence/source: {name}")
    return problems


if __name__ == "__main__":
    problems = check()
    if problems:
        print("RESEARCH NOT COMPLETE: acceptance criteria remain unverified or evidence changed.")
        print("\n".join(problems))
        sys.exit(1)
    print("All recorded research criteria verified; evidence hashes unchanged. Submission is out of scope. This is not a security proof.")
