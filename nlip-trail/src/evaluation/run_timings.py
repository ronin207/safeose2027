"""How long cancelling one request and withdrawing trust take to bite, as six
processes over TLS on one machine (scripted agents, no AI model).

    uv run python src/evaluation/run_timings.py

Writes results/timings.md. Nothing else should run on the machine meanwhile.

Predictions, written on 19 November 2026 before the first run:

  Withdrawal. Each party re-reads its rules file before every message, so no
  request that reaches the service after the file is written is acted on. The
  first refusal is the next request, one request interval later.

  Cancellation. The acting service asks the user's login server about the
  request, fresh, just before it acts. A request is refused if the cancellation
  was recorded before that question and acted on otherwise; nothing undoes an
  action. A scripted request reaches the service some 10 to 15 ms after it is
  sent and the cancel call takes several ms, so a cancellation sent together
  with the request should mostly win and one sent 20 ms later should lose.
"""

from __future__ import annotations

import asyncio
import json
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_second_plan import Cast, timed  # noqa: E402

from nlip_trail.misuse import ASK  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results" / "timings.md"
DELAYS_MS = (0, 5, 10, 15, 20, 30, 50)
TRIALS = 20


async def cancellation() -> list[str]:
    cast = Cast(2)
    rows = []
    try:
        app = cast.app
        await timed(app, "warm up")
        await timed(app, "warm up again")
        session = app.client.session(app.first_hop)
        # Cancelled before it is sent: the plain case.
        durations, plain = [], 0
        for index in range(TRIALS):
            rid = f"timing-pre-{index:04d}-{time.time_ns()}"
            started = time.perf_counter()
            await app.cancel(rid)
            durations.append(time.perf_counter() - started)
            app.trail._rid_hint[session.id] = rid  # noqa: SLF001
            before = len(cast.actions())
            try:
                await app.ask(f"{ASK} #pre{index}")
            except Exception:
                pass
            plain += len(cast.actions()) == before
        rows += ["| Measure | Result |", "| --- | --- |",
                 f"| One cancel call to the login server (new connection each time), "
                 f"median of {TRIALS} | {statistics.median(durations) * 1000:.1f} ms "
                 f"({min(durations) * 1000:.1f} to {max(durations) * 1000:.1f}) |",
                 f"| Requests cancelled before they were sent | {plain} of {TRIALS} refused |",
                 "", "| Cancel sent this long after the request | Refused before the action "
                 "| Acted on |", "| --- | --- | --- |"]
        # Cancelled while in flight.
        for delay in DELAYS_MS:
            refused = 0
            for index in range(TRIALS):
                rid = f"timing-{delay}-{index:04d}-{time.time_ns()}"
                app.trail._rid_hint[session.id] = rid  # noqa: SLF001
                before = len(cast.actions())
                request = asyncio.create_task(app.ask(f"{ASK} #{delay}.{index}"))
                await asyncio.sleep(delay / 1000)
                await app.cancel(rid)
                try:
                    await request
                except Exception:
                    pass
                refused += len(cast.actions()) == before
                await asyncio.sleep(0.02)
            rows.append(f"| {delay} ms | {refused} of {TRIALS} | {TRIALS - refused} of {TRIALS} |")
        plain_times = [await timed(app, f"{ASK} #plain{i}") for i in range(TRIALS)]
        rows += ["", f"An uncancelled request took a median "
                 f"{statistics.median(plain_times) * 1000:.1f} ms end to end in this run."]
    finally:
        cast.stop()
    return rows


async def withdrawal(trial: int) -> str:
    cast = Cast(2)
    try:
        await timed(cast.app, "warm up")
        path = cast.state / "service" / "rules.json"
        written = first_refusal = 0.0
        sent = 0
        while True:
            ok = True
            try:
                await cast.app.ask(f"{ASK} #{sent}")
            except Exception:
                ok = False
            sent += 1
            now = time.time()
            if written and not ok and not first_refusal:
                first_refusal = now
            if sent == 4:
                rules = json.loads(path.read_text())
                rules.pop("orga")  # the service's organisation stops trusting OrgA
                temp = path.with_suffix(".tmp")
                temp.write_text(json.dumps(rules, indent=1))
                temp.replace(path)
                written = time.time()
            if written and now > written + 2.0:
                break
            await asyncio.sleep(0.05)
        actions = cast.actions()
        after = sum(a["at"] > written for a in actions)
        last = max(a["at"] for a in actions)
        return (f"| {trial} | {sent} | {after} | {(last - written) * 1000:.0f} ms "
                f"| {(first_refusal - written) * 1000:.0f} ms |")
    finally:
        cast.stop()


async def main() -> None:
    text = [
        "# Cancellation and trust-withdrawal timings", "",
        f"Generated by `src/evaluation/run_timings.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()}. Our full design, six "
        "processes over TLS on one machine, scripted agents, no AI model. Predictions are in "
        "the script's header and were written before the first run.", "",
        "## Cancelling one request", "",
        "Alice's app picks the request's id, sends the request, and sends a signed "
        "cancellation to her login server after the stated delay. The acting service asks "
        "that login server about the request just before acting. Scripted agents answer in "
        "milliseconds; with a real model each agent takes about half a second, so the window "
        "in which a cancellation still wins would be correspondingly longer. That was not "
        "measured.", "",
        *(await cancellation()), "",
        "## Withdrawing trust in an organisation", "",
        "The service's rules file is rewritten without OrgA while Alice's app sends requests "
        "one after another (one request, then a 50 ms pause). A negative time means the last "
        "action was before the file was written.", "",
        "| Trial | Requests sent | Actions after the file was written "
        "| Last action relative to the write | First refusal after the write |",
        "| --- | --- | --- | --- | --- |",
        *[await withdrawal(trial) for trial in (1, 2, 3)], "",
    ]
    OUT.write_text("\n".join(text))
    print("\n".join(text))


if __name__ == "__main__":
    asyncio.run(main())
