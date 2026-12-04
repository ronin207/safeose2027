"""Run a frozen research command set and preserve every exit code and log.

Default: all scripted evaluations, followed by the non-timing table comparison.
--models: repeated local-model and per-agent measurements plus warmed privacy cost.
Run only one benchmark process at a time. No paid model endpoint is used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ["run_scripted", "run_tls_only", "run_plan_table", "run_second_plan", "run_timings",
           "run_bearer_tls", "run_guidelines", "run_reply_cases", "run_baseline_tls",
           "run_enforcement", "run_capability_bytes", "run_capabilities", "run_disclosure_observation",
           "run_later_audit", "run_audit_comparison"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", action="store_true")
    parser.add_argument("--label", required=True)
    parser.add_argument("--context", required=True, help="Actual host/guest/model-service arrangement")
    args = parser.parse_args()
    if not args.label.replace("-", "").replace("_", "").isalnum():
        parser.error("label must be a simple directory name")
    output = ROOT / "results/verification" / args.label
    output.mkdir(parents=True, exist_ok=False)
    source = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
              for folder in ("src/nlip_trail", "src/tests", "src/evaluation")
              for p in (ROOT / folder).rglob("*") if p.is_file() and p.suffix in (".py", ".sh", ".yaml")}
    source.update({name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                   for name in ("setup.sh", "pyproject.toml", "uv.lock", ".python-version",
                                "memo.md", "plan.md", "docs/acceptance-rules.md")
                   if (ROOT / name).is_file()})
    data = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "context": args.context,
            "platform": platform.platform(), "python": sys.version, "source_sha256": source,
            "commands": [], "complete": False, "passed": False}
    def save():
        (output / "receipt.json").write_text(json.dumps(data, indent=2))
    save()
    commands = ([["run_models", "--plan", "2", "--rounds", "2"],
                 ["run_per_agent", "--rounds", "2"], ["run_privacy_timing", "--rounds", "5"],
                 ["run_disclosure_observation", "--model", "qwen3.5:9b"]]
                if args.models else [[s] for s in SCRIPTS])
    if not args.models:
        before = output / "before"
        before.mkdir()
        for p in (ROOT / "results").glob("*.md"):
            shutil.copy2(p, before / p.name)
    for spec in commands:
        cmd = [sys.executable, f"src/evaluation/{spec[0]}.py", *spec[1:]]
        started = time.monotonic()
        with (output / f"{spec[0]}.log").open("w") as log:
            code = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT).returncode
        data["commands"].append({"argv": cmd, "exit": code, "seconds": time.monotonic() - started})
        save()
        print(f"{spec[0]}: exit {code}", flush=True)
    if not args.models:
        cmd = [sys.executable, "src/evaluation/compare_results.py", str(before), str(ROOT / "results")]
        with (output / "comparison.log").open("w") as log:
            code = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT).returncode
        data["commands"].append({"argv": cmd, "exit": code})
    changed = [p for p, digest in source.items() if hashlib.sha256((ROOT / p).read_bytes()).hexdigest() != digest]
    data["changed_sources"] = changed
    data["complete"] = True
    data["passed"] = not changed and all(r["exit"] == 0 for r in data["commands"])
    data["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    data["result_sha256"] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in (ROOT / "results").iterdir() if p.is_file()}
    save()
    (output / "summary.md").write_text(
        f"# Research reproduction: {args.label}\n\n{args.context}\n\n"
        f"Outcome: {'PASS' if data['passed'] else 'FAIL'}. All exit codes, source hashes, "
        "result hashes and command logs are beside this summary.\n")
    return 0 if data["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
