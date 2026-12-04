"""Repeated privacy cost after warming both casts; all warmups retained.

The first capability run's initial full-model request took 8.52 s versus 1.24 s
for privacy, so its all-pair mean is confounded by startup. This follow-up was
specified after observing that run. It does not erase it. No speedup is predicted;
privacy adds work, while model variance may dominate the measured difference.
"""
import argparse
import asyncio
import hashlib
import json
import math
from pathlib import Path
import statistics
import time

from run_capabilities import CapabilityCast, observe, TASKS, PRIVATE, ROOT


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 2:
        parser.error("at least two rounds required")
    out = ROOT / "results/privacy_timing.json"
    md = ROOT / "results/privacy_timing.md"
    data = {"date": time.strftime("%Y-%m-%d"), "model": args.model, "rounds": args.rounds,
            "warmups": [], "pairs": [], "failures": [],
            "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in (ROOT / "src/nlip_trail").rglob("*.py")}}
    def save():
        out.write_text(json.dumps(data, indent=2))
    md.write_text("# Privacy timing\n\nRUNNING; not a completed result.\n")
    casts = {}
    try:
        for mode in ("full", "privacy"):
            casts[mode] = CapabilityCast(mode, model=args.model)
        for mode in casts:
            text = TASKS[0] + "\n" + (PRIVATE if mode == "privacy" else "")
            row = await observe(casts[mode], text)
            data["warmups"].append({"mode": mode, **row})
            if not row["ok"] or len(row["actions"]) != 1:
                data["failures"].append(f"{mode} warmup failed")
            save()
        for index, task in enumerate(TASKS * args.rounds):
            pair = {"index": index, "task": task}
            for mode in (("full", "privacy") if index % 2 == 0 else ("privacy", "full")):
                text = task + "\n" + (PRIVATE if mode == "privacy" else "")
                row = await observe(casts[mode], text)
                pair[mode] = row
                if not row["ok"] or len(row["actions"]) != 1:
                    data["failures"].append(f"{mode} pair {index} failed")
                elif mode == "privacy" and (not row["report"].get("selective_disclosure_verified")
                                              or row["actions"][0].get("user_said") != text):
                    data["failures"].append(f"privacy verification pair {index} failed")
            data["pairs"].append(pair)
            save()
    except BaseException as error:
        data["failures"].append(f"{type(error).__name__}: {error}")
        raise
    finally:
        for cast in casts.values():
            cast.stop()
        save()
    if data["failures"]:
        md.write_text("# Privacy timing\n\nFAILED; see privacy_timing.json.\n")
        raise SystemExit(1)
    paired = [p["privacy"]["seconds"] - p["full"]["seconds"] for p in data["pairs"]
              if p["privacy"]["reply"] == p["full"]["reply"]]
    if len(paired) < 2:
        raise SystemExit("Not enough matching-output pairs")
    mean = statistics.fmean(paired)
    half = 1.96 * statistics.stdev(paired) / math.sqrt(len(paired))
    lines = ["# Privacy cost with a warmed local model", "",
             f"Generated {data['date']}; `{args.model}`, {args.rounds} rounds of four tasks, "
             "two forwarding agents, separate processes and verified TLS on one machine.",
             "Both casts receive one recorded warmup before measured requests. Their order alternates.",
             "Each cast forwards the same common task; only privacy carries separately encrypted context.", "",
             f"All {len(data['pairs'])} requests per cast accepted; privacy receipts and exact service originals verified.",
             f"Matching final replies: {len(paired)} / {len(data['pairs'])}.",
             f"Privacy minus full, paired mean: {mean*1000:+.1f} ms "
             f"(normal-approximation 95% interval {(mean-half)*1000:+.1f} to {(mean+half)*1000:+.1f} ms).", ""]
    for mode in casts:
        values = [p[mode]["seconds"] for p in data["pairs"]]
        lines.append(f"{mode}: median {statistics.median(values)*1000:.1f} ms; "
                     f"range {min(values)*1000:.1f}–{max(values)*1000:.1f} ms.")
    lines += ["", "This follow-up was added after the first capability run showed a slow initial full request.",
              "That earlier run and its startup observations remain in capabilities.json. This is a local",
              "repeated-task measurement, not an independent population estimate or a general efficiency ranking.", ""]
    md.write_text("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
