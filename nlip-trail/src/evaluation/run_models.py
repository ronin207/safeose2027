"""Real-model evaluation: four processes over TLS, a local Ollama model writing
each forwarding agent's request.

Two casts run side by side, one with the full trail and one as shipped, and the
same requests alternate between them so that drift in model speed affects both.
Writes results/models.md and results/models.json.

Run:  uv run python src/evaluation/run_models.py [--model qwen3.5:9b] [--state DIR]
Needs Ollama on 127.0.0.1:11434 with the model pulled. Costs nothing.
"""

import argparse
import asyncio
import json
import platform
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from nlip_trail import deploy
from nlip_trail.agents import UserApp

ROOT = Path(__file__).resolve().parents[2]
REQUESTS = [
    "Please get two boxes of A4 paper sent to our Tokyo office, thanks.",
    "We need 5 whiteboard markers, black, for the Osaka meeting room.",
    "Order one ergonomic chair for desk 14 on the third floor.",
    "Can you buy 3 HDMI cables, 2 metres each, for the Kyoto branch?",
    "Send 10 notebooks and 10 pens to the Sapporo training centre.",
    "I'd like a replacement toner cartridge for the printer in room 201.",
    "Get 4 monitor stands delivered to the Nagoya office by Friday.",
    "Please arrange 20 name badges for the visitor desk in Fukuoka.",
    "Order a box of 100 envelopes, size C5, for the Yokohama office.",
    "We are out of coffee filters in the Tokyo kitchen; order 2 packs.",
    "Buy one USB-C dock for the hot desk area in Kobe.",
    "Request 6 desk lamps for the new hires in the Sendai office.",
]


def free_base_port() -> int:
    while True:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            base = probe.getsockname()[1]
        try:
            for offset in range(1, 7):
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", base + offset))
            return base
        except OSError:
            continue


def start(state: Path, mode: str, model: str, plan: int = 1,
          agents: int = 2) -> list[subprocess.Popen]:
    deploy.provision(state, free_base_port(), plan, agents)
    servers = [name for name in deploy.cast(agents) if name != "alice"]
    tls = ssl.create_default_context(cafile=str(state / "shared" / "ca.pem"))
    loaded = deploy.load(state, "alice", None)
    procs = []
    for org, entry in loaded.get("logins", {}).items():
        procs.append(subprocess.Popen([sys.executable, "-m", "nlip_trail.deploy", "serve-login",
                                       str(state), org], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL))
        for _ in range(400):
            try:
                if httpx.post(entry["address"] + "/nlip-trail/keys", json={}, verify=tls,
                              timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"login server {org} did not start")
    procs += [subprocess.Popen([sys.executable, "-m", "nlip_trail.deploy", "serve", str(state),
                                name, "--mode", mode, "--rewriter", "ollama", "--model", model])
              for name in servers]
    for name in servers:
        url = loaded["endpoints"][name].replace("/nlip", "/health")
        for _ in range(300):
            try:
                if httpx.get(url, verify=tls, timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"{name} did not start")
    return procs


def app_for(state: Path, mode: str) -> UserApp:
    loaded = deploy.load(state, "alice", None if mode == "shipped" else mode)
    return UserApp(loaded["identity"], loaded["trail"], loaded["next"], loaded["endpoints"],
                   ca_file=loaded["ca"], timeout=900.0)


async def one(app: UserApp, text: str) -> dict:
    started = time.perf_counter()
    try:
        reply, report = await app.ask(text)
        return {"ok": True, "seconds": time.perf_counter() - started, "reply": reply,
                "verified": report}
    except Exception as error:
        detail = getattr(getattr(error, "response", None), "text", "") or str(error)
        return {"ok": False, "seconds": time.perf_counter() - started, "refused": detail}


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--state", type=Path)
    parser.add_argument("--plan", type=int, default=1, choices=[1, 2])
    parser.add_argument("--rounds", type=int, default=1,
                        help="send the request list this many times; above 1 the output goes "
                             "to results/models_repeated.md and adds the hook times")
    args = parser.parse_args()
    base = args.state or Path(tempfile.mkdtemp(prefix="nlip-trail-"))
    modes = ("full", "shipped")
    procs: list[subprocess.Popen] = []
    try:
        apps = {}
        for mode in modes:
            procs += start(base / mode, mode, args.model, args.plan)
            apps[mode] = app_for(base / mode, mode)
        for mode in modes:  # load the model and open sessions before timing
            await one(apps[mode], "Order one pencil for the Tokyo office.")
        rows = []
        for index, text in enumerate(REQUESTS * args.rounds):
            order = modes if index % 2 == 0 else modes[::-1]
            row = {"request": text}
            for mode in order:
                row[mode] = await one(apps[mode], text)
            rows.append(row)
        await one(apps["full"], "Order one eraser for the Tokyo office.")  # flushes hook times
        hook_times: dict[tuple[str, str], list[float]] = {}
        for hook, seconds in apps["full"].trail.timings:
            hook_times.setdefault(("alice", hook), []).append(seconds)
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.wait(timeout=10)

    def rewrites(mode: str, name: str) -> list[dict]:
        path = base / mode / name / "rewrites.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()][1:]

    for index, row in enumerate(rows):
        for mode in modes:
            row[mode]["assistant_sent"] = rewrites(mode, "assistant")[index]["sent"]
            row[mode]["gobetween_sent"] = rewrites(mode, "gobetween")[index]["sent"]
    same_text = sum(r["full"]["gobetween_sent"] == r["shipped"]["gobetween_sent"] for r in rows)
    full = [r["full"]["seconds"] for r in rows]
    shipped = [r["shipped"]["seconds"] for r in rows]
    paired = [f - s for f, s, r in zip(full, shipped, rows)
              if r["full"]["gobetween_sent"] == r["shipped"]["gobetween_sent"]]
    accepted = sum(r["full"]["ok"] for r in rows)
    verified = sum(bool(r["full"].get("verified")) for r in rows)
    changed = sum(len((r["full"].get("verified") or {}).get("changed_by", [])) > 0 for r in rows)
    summary = {
        "model": args.model, "requests": len(rows), "date": time.strftime("%Y-%m-%d"),
        "machine": f"{platform.machine()} {platform.system()}",
        "full_accepted": accepted, "full_false_refusals": len(rows) - accepted,
        "full_verified_by_user_app": verified, "requests_reworded_by_a_model": changed,
        "median_seconds_full": statistics.median(full),
        "median_seconds_shipped": statistics.median(shipped),
        "pairs_with_identical_model_output": same_text,
        "paired_difference_seconds_median": statistics.median(paired) if paired else None,
        "paired_difference_seconds_min_max": [min(paired), max(paired)] if paired else None,
    }
    (ROOT / "results").mkdir(exist_ok=True)
    if args.rounds > 1:
        repeated(args, base, rows, summary, paired, hook_times)
        return
    stem = "models" if args.plan == 1 else "models_plan2"
    (ROOT / "results" / f"{stem}.json").write_text(json.dumps({"summary": summary, "rows": rows},
                                                             indent=1))
    lines = ["# Real-model results", "",
             f"Generated by `src/evaluation/run_models.py --plan {args.plan}` on {summary['date']}"
             f"{' (login servers, discovery, status and cancellation checks on)' if args.plan == 2 else ''}: model "
             f"`{args.model}` through Ollama, {summary['machine']}, "
             f"{'six' if args.plan == 2 else 'four'} processes over TLS "
             "on one machine, temperature 0.", "",
             "| Measure | Value |", "| --- | --- |",
             f"| Honest requests sent | {len(rows)} |",
             f"| Accepted with the full trail | {accepted} |",
             f"| Refused although honest (false refusals) | {len(rows) - accepted} |",
             f"| Replies whose trail Alice's app verified | {verified} |",
             f"| Requests a model reworded on the way | {changed} |",
             f"| Median time per request, full trail | {summary['median_seconds_full']:.2f} s |",
             f"| Median time per request, as shipped | {summary['median_seconds_shipped']:.2f} s |",
             f"| Pairs where both casts' models wrote the same final text | {same_text} of {len(rows)} |"]
    if paired:
        lines.append(f"| Full minus shipped on those pairs, median (min to max) | "
                     f"{statistics.median(paired) * 1000:+.0f} ms "
                     f"({min(paired) * 1000:+.0f} to {max(paired) * 1000:+.0f}) |")
    lines += ["", "## What the models wrote (full-trail cast)", "",
              "| Alice said | Assistant sent | Go-between sent, and the service acted on |",
              "| --- | --- | --- |"]
    lines += [f"| {r['request']} | {r['full']['assistant_sent']} | {r['full']['gobetween_sent']} |"
              for r in rows]
    (ROOT / "results" / f"{stem}.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def repeated(args, base: Path, rows: list, summary: dict, paired: list[float],
             hook_times: dict) -> None:
    for name in ("assistant", "gobetween", "service"):
        for line in (base / "full" / name / "timings.jsonl").read_text().splitlines():
            entry = json.loads(line)
            hook_times.setdefault((name, entry["hook"]), []).append(entry["seconds"])
    per_hook = {key: statistics.median(values) for key, values in hook_times.items()}
    hooks_total = sum(per_hook.values())
    quart = statistics.quantiles(paired, n=4)
    mean = statistics.fmean(paired)
    half = 1.96 * statistics.stdev(paired) / len(paired) ** 0.5
    full = [r["full"]["seconds"] for r in rows]
    per_agent = [per_hook[(name, hook)] for name in ("assistant", "gobetween")
                 for hook in ("server_ingress", "client_egress", "client_ingress",
                              "server_egress")]
    lines = [
        "# Real-model results, repeated", "",
        f"Generated by `src/evaluation/run_models.py --plan {args.plan} --rounds {args.rounds}` on "
        f"{summary['date']}: model `{args.model}` through Ollama, {summary['machine']}, "
        f"{'six' if args.plan == 2 else 'four'} processes over TLS on one machine, "
        "temperature 0. Two casts, our full design and NLIP as shipped, take the same "
        "requests in alternating order.", "",
        "| Measure | Value |", "| --- | --- |",
        f"| Honest requests sent to each cast | {len(rows)} |",
        f"| Accepted with the full design | {summary['full_accepted']} |",
        f"| Refused although honest (false refusals) | {summary['full_false_refusals']} |",
        f"| Requests a model reworded on the way | {summary['requests_reworded_by_a_model']} |",
        f"| Median time per request, full design | {statistics.median(full):.2f} s |",
        f"| Median time per request, as shipped | {summary['median_seconds_shipped']:.2f} s |",
        f"| Pairs where both casts' models wrote the same final text | {len(paired)} of {len(rows)} |",
        f"| Full minus shipped on those pairs, median (quartiles) | "
        f"{statistics.median(paired) * 1000:+.0f} ms ({quart[0] * 1000:+.0f} to {quart[2] * 1000:+.0f}) |",
        f"| Full minus shipped on those pairs, mean with 95% interval | "
        f"{mean * 1000:+.0f} ms ({(mean - half) * 1000:+.0f} to {(mean + half) * 1000:+.0f}) |",
        "", "## Time inside our checks during these runs", "",
        "Each party records how long each of its hooks took, including waits for a login "
        "server. This is the time our design adds, measured in the same real-model runs "
        "without subtracting two noisy totals. It leaves out the cost of sending the larger "
        "messages.", "",
        "| Measure | Value |", "| --- | --- |",
        f"| Sum of the median time of each of the 12 hooks a request crosses | {hooks_total * 1000:.1f} ms |",
        f"| The same, as a share of the median request time | {hooks_total / statistics.median(full) * 100:.2f}% |",
        f"| Per forwarding agent (its four hooks), mean of the two agents | {sum(per_agent) / 2 * 1000:.1f} ms |",
        f"| Largest single hook, median | {max(per_hook.values()) * 1000:.1f} ms "
        f"({max(per_hook, key=per_hook.get)[0]}, {max(per_hook, key=per_hook.get)[1]}) |", "",
    ]
    (ROOT / "results" / "models_repeated.md").write_text("\n".join(lines))
    (ROOT / "results" / "models_repeated.json").write_text(json.dumps(
        {"summary": summary, "rows": rows,
         "hook_medians": {f"{k[0]}.{k[1]}": v for k, v in per_hook.items()}}, indent=1))
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
