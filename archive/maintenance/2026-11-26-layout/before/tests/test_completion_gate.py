"""A completion gate must fail on omissions, missing review, or changed evidence."""
import importlib.util
import json
from pathlib import Path


spec = importlib.util.spec_from_file_location("completion_gate", Path(__file__).resolve().parents[1] / "evaluation/check_completion.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def test_unverified_and_deleted_requirements_cannot_pass(tmp_path):
    (tmp_path / "docs").mkdir()
    manifest = {"specification_sha256": {}, "requirements": []}
    target = tmp_path / "docs/completion.json"
    target.write_text(json.dumps(manifest))
    assert gate.check(tmp_path)


def test_verified_records_become_stale_when_evidence_changes(tmp_path):
    (tmp_path / "docs").mkdir()
    names = ("docs/memo.md", "docs/plan.md", "docs/acceptance-rules.md", "evidence.txt")
    for name in names:
        (tmp_path / name).write_text("fixture\n")
    hashes = {n: gate.digest(tmp_path / n) for n in names}
    record = {"date": "2026-11-21", "reviewer": "fixture", "method": "fixture only", "scope": "test", "sha256": {"evidence.txt": hashes["evidence.txt"]}}
    manifest = {"specification_sha256": {n: hashes[n] for n in names[:3]},
                "requirements": [{"id": key, "status": "verified", "evidence": ["evidence.txt"], "verification": record} for key in sorted(gate.REQUIRED)]}
    (tmp_path / "docs/completion.json").write_text(json.dumps(manifest))
    assert gate.check(tmp_path) == []
    (tmp_path / "evidence.txt").write_text("changed\n")
    assert all("stale" in p for p in gate.check(tmp_path))


def test_third_plan_pending_or_removed_cannot_pass(tmp_path):
    (tmp_path / "docs").mkdir()
    names = ("docs/memo.md", "docs/plan.md", "docs/acceptance-rules.md", "evidence.txt")
    for name in names:
        (tmp_path / name).write_text("fixture\n")
    hashes = {n: gate.digest(tmp_path / n) for n in names}
    verification = {"date": "fixture", "reviewer": "fixture", "method": "fixture",
                    "scope": "fixture", "sha256": {"evidence.txt": hashes["evidence.txt"]}}
    records = [{"id": key, "status": "verified", "criterion": key,
                "evidence": ["evidence.txt"], "verification": verification}
               for key in sorted(gate.REQUIRED)]
    manifest = {"specification_sha256": {n: hashes[n] for n in names[:3]}, "requirements": records}
    target = tmp_path / "docs/completion.json"
    assert {"3.1", "3.2", "3.3", "3.4", "E.third_reproduction"} <= gate.REQUIRED
    for key in ("3.1", "3.2", "3.3", "3.4", "E.third_reproduction"):
        record = next(r for r in records if r["id"] == key)
        record["status"] = "pending"
        target.write_text(json.dumps(manifest))
        assert any(p.startswith(key + ": pending") for p in gate.check(tmp_path))
        record["status"] = "verified"
        target.write_text(json.dumps({**manifest, "requirements": [r for r in records if r["id"] != key]}))
        assert any("Requirement list" in p for p in gate.check(tmp_path))
