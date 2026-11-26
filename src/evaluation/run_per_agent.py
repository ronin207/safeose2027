"""Time added per forwarding agent, end to end, with a real model.

    uv run python src/evaluation/run_per_agent.py [--rounds 5]

The second-plan demo is run with one, two and three forwarding agents. For each
length, two casts (our full design and NLIP as shipped) take the same requests
in alternating order, a local model rewording at every agent. The time added
per agent is the slope of (full minus shipped) against the number of agents.
Writes results/per_agent.md and results/per_agent.json. Needs Ollama; costs
nothing. Nothing else should run on the machine meanwhile.

The third agent ("broker") is a second agent in Alice's organisation; it exists
only for this measurement.

Prediction, written on 20 November 2026 before the first run: the slope will be
positive, somewhere between 10 and 40 ms per agent (the timers inside our checks
gave about 10 ms per agent), and with 60 pairs per length its 95% interval will
be wide, possibly including zero, because one model call varies by more than
100 ms between identical requests.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_models import REQUESTS, ROOT, app_for, one, start  # noqa: E402

from nlip_trail import deploy  # noqa: E402

MODES = ("full", "shipped")


async def measure(agents: int, model: str, rounds: int) -> dict:
    base = Path(tempfile.mkdtemp(prefix=f"nlip-trail-{agents}-"))
    procs, apps = [], {}
    try:
        for mode in MODES:
            procs += start(base / mode, mode, model, 2, agents)
            apps[mode] = app_for(base / mode, mode)
        for mode in MODES:
            await one(apps[mode], "Order one pencil for the Tokyo office.")
        rows = []
        for index, text in enumerate(REQUESTS * rounds):
            order = MODES if index % 2 == 0 else MODES[::-1]
            row = {"request": text}
            for mode in order:
                row[mode] = await one(apps[mode], text)
            rows.append(row)
        await one(apps["full"], "Order one eraser for the Tokyo office.")  # flush hook times
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.wait(timeout=10)
    last = deploy.CHAINS[agents][-1]

    def final_text(mode: str) -> list[str]:
        path = base / mode / last / "rewrites.jsonl"
        return [json.loads(line)["sent"] for line in path.read_text().splitlines()][1:]

    texts = {mode: final_text(mode) for mode in MODES}
    paired = [row["full"]["seconds"] - row["shipped"]["seconds"]
              for index, row in enumerate(rows)
              if row["full"]["ok"] and row["shipped"]["ok"]
              and texts["full"][index] == texts["shipped"][index]]
    hooks: dict[str, list[float]] = {}
    for name in deploy.CHAINS[agents]:
        for line in (base / "full" / name / "timings.jsonl").read_text().splitlines():
            entry = json.loads(line)
            hooks.setdefault(f"{name}.{entry['hook']}", []).append(entry["seconds"])
    per_agent_hooks = [sum(statistics.median(hooks[f"{name}.{hook}"]) for hook in
                           ("server_ingress", "client_egress", "client_ingress", "server_egress"))
                       for name in deploy.CHAINS[agents]]
    return {"agents": agents, "requests": len(rows),
            "accepted": sum(row["full"]["ok"] for row in rows),
            "median_full": statistics.median(r["full"]["seconds"] for r in rows),
            "median_shipped": statistics.median(r["shipped"]["seconds"] for r in rows),
            "paired": paired, "hook_ms_per_agent": [h * 1000 for h in per_agent_hooks]}


def interval(values: list[float]) -> tuple[float, float]:
    mean = statistics.fmean(values)
    return mean, 1.96 * statistics.stdev(values) / len(values) ** 0.5


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    runs = [await measure(agents, args.model, args.rounds) for agents in (1, 2, 3)]
    # Least-squares slope of the mean difference against the number of agents (1, 2, 3):
    # slope = (d3 - d1) / 2, with the standard error from the two end points.
    (m1, h1), (m3, h3) = interval(runs[0]["paired"]), interval(runs[2]["paired"])
    slope, half = (m3 - m1) / 2, ((h1 ** 2 + h3 ** 2) ** 0.5) / 2
    rows = []
    for run in runs:
        mean, h = interval(run["paired"])
        rows.append(
            f"| {run['agents']} | {run['requests']} | {run['accepted']} | {len(run['paired'])} "
            f"| {run['median_shipped']:.2f} s | {run['median_full']:.2f} s "
            f"| {mean * 1000:+.0f} ms ({(mean - h) * 1000:+.0f} to {(mean + h) * 1000:+.0f}) "
            f"| {statistics.fmean(run['hook_ms_per_agent']):.1f} ms |")
    lines = [
        "# Time added per forwarding agent, real model", "",
        f"Generated by `src/evaluation/run_per_agent.py --rounds {args.rounds}` on "
        f"{time.strftime('%Y-%m-%d')}: model `{args.model}` through Ollama, "
        f"{platform.machine()} {platform.system()}, separate processes over TLS on one machine, "
        "login servers, status and cancellation checks on, temperature 0. For each chain "
        "length, our full design and NLIP as shipped take the same requests in alternating "
        "order. The third agent is a second agent in Alice's organisation, added only for "
        "this measurement. One run; the prediction is in the script's header.", "",
        "| Forwarding agents | Requests to each cast | Accepted by our design | Pairs with the "
        "same final text | Median, as shipped | Median, ours | Ours minus shipped on those "
        "pairs, mean (95% interval) | Timers inside our checks, per agent |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |", *rows, "",
        f"Time added per forwarding agent, end to end: **{slope * 1000:+.0f} ms** "
        f"(95% interval {(slope - half) * 1000:+.0f} to {(slope + half) * 1000:+.0f}), taken as "
        "the slope of the mean difference between one agent and three.", "",
        "The last column is a different measure from the same runs: the median time of each "
        "of an agent's four hooks, summed. It includes waits for a login server and leaves out "
        "the cost of sending larger messages.", "",
    ]
    (ROOT / "results" / "per_agent.md").write_text("\n".join(lines))
    (ROOT / "results" / "per_agent.json").write_text(json.dumps(runs, indent=1))
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
