"""Required lifecycle measurement: first verified refusal, not just last action.

Run after other benchmarks: uv run python src/evaluation/run_enforcement.py
Prediction recorded before this run: revocation may allow actions during cached
status validity; cancellation recorded beforehand and trust withdrawal must stop
the next affected request. A refused reply after an action is reported separately.
Scripted agents, real TLS, local processes; no paid services.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import subprocess
import sys
import time

from run_second_plan import Cast

ROOT = Path(__file__).resolve().parents[2]


def failure_detail(exc):
    body = getattr(getattr(exc, "response", None), "text", "")
    return f"{type(exc).__name__}: {body or str(exc)}"


async def observe(cast, text):
    before = len(cast.actions())
    started = time.monotonic()
    error = None
    try:
        await cast.app.ask(text)
    except Exception as exc:
        error = failure_detail(exc)
    return {"started": started, "finished": time.monotonic(), "error": error,
            "actions_added": len(cast.actions()) - before}


def refused_before_action(row, reason):
    return (row["actions_added"] == 0 and row["error"] is not None
            and reason in row["error"])


async def trial(kind, index, status_seconds=10):
    record = {"kind": kind, "trial": index, "status_seconds": status_seconds,
              "requests": [], "passed": False}
    cast = None
    try:
        cast = Cast(2, status_seconds)
        record["state_directory"] = str(cast.state)
        warm = await observe(cast, "Order one pencil for the Tokyo office.")
        record["control"] = warm
        assert warm["error"] is None and warm["actions_added"] == 1, warm
        if kind == "revocation":
            record["command_started"] = time.monotonic()
            done = subprocess.run(
                [sys.executable, "-m", "nlip_trail.deploy", "revoke", str(cast.state),
                 "gobetween"], capture_output=True, text=True, timeout=30)
            record["command_returned"] = time.monotonic()
            record["command_result"] = {"exit": done.returncode, "stdout": done.stdout,
                                        "stderr": done.stderr}
            assert done.returncode == 0 and "revoked 1 key(s)" in done.stdout
            reason = "credential_revoked"
        elif kind == "cancellation":
            rid = f"enforcement-{index}-{time.time_ns()}"
            record["command_started"] = time.monotonic()
            await cast.app.cancel(rid)
            record["command_returned"] = time.monotonic()
            session = cast.app.client.session(cast.app.first_hop)
            cast.app.trail._rid_hint[session.id] = rid
            reason = "request_cancelled"
        else:
            path = cast.state / "service" / "rules.json"
            rules = json.loads(path.read_text())
            del rules["orga"]
            record["command_started"] = time.monotonic()
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(rules))
            temporary.replace(path)
            record["command_returned"] = time.monotonic()
            reason = "untrusted_org"
        record["expected_reason"] = reason
        deadline = record["command_returned"] + status_seconds + 5
        while time.monotonic() < deadline:
            row = await observe(cast, "Order two pencils for the Tokyo office.")
            record["requests"].append(row)
            if row["error"]:
                assert reason in row["error"], row
            if refused_before_action(row, reason):
                record["first_preaction_refusal_seconds"] = (
                    row["finished"] - record["command_returned"])
                record["passed"] = True
                break
            assert kind == "revocation", row
            await asyncio.sleep(0.05)
        assert record["passed"], "No verified refusal before the deadline"
    except Exception as exc:
        record["failure"] = f"{type(exc).__name__}: {exc}"
    finally:
        if cast is not None:
            cast.stop()
    return record


async def main():
    records = []
    target = ROOT / "results/enforcement.json"
    (ROOT / "results/enforcement.md").write_text(
        "# Lifecycle measurement\n\nRUNNING or incomplete; see enforcement.json.\n")
    for kind, count, seconds in (("revocation", 3, 10), ("revocation", 3, 2),
                                 ("cancellation", 3, 10), ("withdrawal", 3, 10)):
        for index in range(1, count + 1):
            records.append(await trial(kind, index, seconds))
            target.write_text(json.dumps(records, indent=2))
            if not records[-1]["passed"]:
                print(json.dumps(records[-1], indent=2))
                raise SystemExit(1)
    lines = ["# First verified refusal after lifecycle changes", "",
             f"Generated {time.strftime('%Y-%m-%d')} by `src/evaluation/run_enforcement.py`.",
             "Scripted agents, separate processes, real TLS on one machine. Each trial starts",
             "with an accepted control. Only the expected refusal reason with no additional",
             "service action counts as a pre-action refusal. Raw observations are in",
             "`results/enforcement.json`. Times start when the change command returns and",
             "end when the app observes refusal, including request and reply latency.", "",
             "A pre-action refusal can occur at an upstream agent. Its response body is",
             "retained; zero service actions does not mean the service itself rejected it.", "",
             "| Change | Status cache | Trial | First pre-action refusal | Actions after change | Refused replies after action |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in records:
        actions = sum(x["actions_added"] for x in r["requests"])
        late = sum(bool(x["error"]) and x["actions_added"] > 0 for x in r["requests"])
        lines.append(f"| {r['kind']} | {r['status_seconds']} s | {r['trial']} | "
                     f"{r['first_preaction_refusal_seconds'] * 1000:.1f} ms | {actions} | {late} |")
    lines += ["", "Revocation requests are sampled sequentially with a 50 ms pause. This bounds",
              "the observed transition; it does not locate the exact invalidation instant.",
              "Cancellation here is recorded before sending its matching request. In-flight",
              "cancellation races are a separate measurement in `results/timings.md`.", ""]
    (ROOT / "results/enforcement.md").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
