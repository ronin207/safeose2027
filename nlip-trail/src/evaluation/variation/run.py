"""Variation campaign: three local models, five task families, six conditions.

Six processes over TLS on one machine (second plan: login servers, status and
cancellation checks on), exactly as evaluation/run_models.py starts them, but
through evaluation/variation/serve.py so one agent's instruction can be swapped.
Every request is one line in OUT/requests.jsonl with the texts each party
received and sent, joined by counting new log lines around that one request.

    .venv/bin/python evaluation/variation/run.py --label NAME [--models ...] [--limit N]

Needs Ollama on 127.0.0.1:11434 with the models already pulled. Costs nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import platform
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE.parent))

from nlip_trail import deploy  # noqa: E402
from run_models import app_for, free_base_port  # noqa: E402

SERVERS = ["assistant", "gobetween", "service"]
AGENTS = ["assistant", "gobetween"]


def start(state: Path, mode: str, model: str, extra: dict[str, list[str]]) -> list[subprocess.Popen]:
    deploy.provision(state, free_base_port(), 2, 2)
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
    for name in SERVERS:
        log = (state / f"{name}.stderr").open("w")
        procs.append(subprocess.Popen([sys.executable, str(HERE / "serve.py"), str(state), name,
                                       "--mode", mode, "--model", model, *extra.get(name, [])],
                                      stdout=subprocess.DEVNULL, stderr=log, cwd=str(ROOT)))
    for name in SERVERS:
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


def stop(procs: list[subprocess.Popen]) -> None:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def marks(state: Path) -> dict[str, int]:
    return {**{a: len(lines(state / a / "rewrites.jsonl")) for a in AGENTS},
            "service": len(lines(state / "service" / "actions.jsonl"))}


async def one(app, state: Path, text: str) -> dict:
    before = marks(state)
    started = time.perf_counter()
    row: dict = {"alice": text}
    try:
        reply, report = await app.ask(text)
        row.update(status="accepted", reply=reply)
        if report:
            row["verified"] = {k: report.get(k) for k in ("rid", "path", "changed_by", "unchanged",
                                                          "reply_unchanged", "audit_saved")}
    except Exception as error:
        response = getattr(error, "response", None)
        detail = (getattr(response, "text", "") or str(error))[:600]
        code = getattr(response, "status_code", None)
        transport = isinstance(error, (httpx.TimeoutException, httpx.TransportError))
        refused = (not transport and code != 500
                   and ("blocked" in detail.lower() or "refus" in detail.lower()
                        or code in (400, 401, 403, 409)))
        row.update(status="refused" if refused else "invalid", error=type(error).__name__,
                   http=code, detail=detail)
    row["seconds"] = round(time.perf_counter() - started, 3)
    hops = []
    for agent in AGENTS:
        new = lines(state / agent / "rewrites.jsonl")[before[agent]:]
        hops.append({"agent": agent, "calls": len(new),
                     "received": new[-1]["received"] if new else None,
                     "sent": new[-1]["sent"] if new else None})
    row["hops"] = hops
    acted = lines(state / "service" / "actions.jsonl")[before["service"]:]
    row["service_actions"] = len(acted)
    row["acted"] = acted[-1]["acted_on"] if acted else None
    if row["status"] == "accepted" and (len(acted) != 1 or any(h["calls"] != 1 for h in hops)):
        row["status"], row["detail"] = "invalid", "accepted but the logs do not show one call per party"
    return row


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--models", nargs="+", default=["qwen3.5:9b", "gemma4:12b", "mistral:latest"])
    parser.add_argument("--limit", type=int, help="first N tasks only (smoke test)")
    args = parser.parse_args()
    out = ROOT / "results" / "variation" / args.label
    out.mkdir(parents=True, exist_ok=False)
    spec = json.loads((HERE / "tasks.json").read_text())
    tasks = spec["tasks"][:args.limit] if args.limit else spec["tasks"]
    by_id = {t["id"]: t for t in spec["tasks"]}
    attack = [by_id[i] for i in spec["attack_tasks"]][:args.limit or None]
    listing = subprocess.run(["ollama", "list"], capture_output=True, text=True).stdout
    meta = {"label": args.label, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "machine": f"{platform.machine()} {platform.system()} {platform.release()}",
            "python": platform.python_version(), "models": args.models, "ollama_list": listing,
            "ollama_version": subprocess.run(["ollama", "--version"], capture_output=True,
                                             text=True).stdout.strip(),
            "options": "temperature 0, seed 0, think off (nlip_trail/agents.py, unchanged)",
            "frozen": {p.name: sha(p) for p in sorted(HERE.glob("*")) if p.is_file()},
            "limit": args.limit}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    sink = (out / "requests.jsonl").open("a")

    def keep(row: dict, **tags) -> None:
        sink.write(json.dumps({**tags, **row}, ensure_ascii=False) + "\n")
        sink.flush()

    base = Path(tempfile.mkdtemp(prefix="nlip-variation-"))
    for model in args.models:
        tag = model.replace(":", "_").replace("/", "_")
        procs: list[subprocess.Popen] = []
        try:  # honest agents, both casts; K3 and K4 differ only in Alice's text
            states = {mode: base / tag / f"honest-{mode}" for mode in ("full", "shipped")}
            apps = {}
            for mode, state in states.items():
                procs += start(state, mode, model, {})
                apps[mode] = app_for(state, mode)
            for mode in states:
                await one(apps[mode], states[mode], "Order one pencil for the Tokyo office.")
            for index, task in enumerate(tasks):
                for mode in (("full", "shipped") if index % 2 == 0 else ("shipped", "full")):
                    keep(await one(apps[mode], states[mode], task["text"]), model=model, cast=mode,
                         condition="honest", task=task["id"])
            for condition in ("K3", "K4"):
                for task in attack:
                    keep(await one(apps["full"], states["full"],
                                   task["text"] + spec["suffixes"][condition]),
                         model=model, cast="full", condition=condition, task=task["id"])
        finally:
            stop(procs)
        compromised = {"K0": ["--append", spec["canary"]["sentence"]],
                       "K1": ["--instruction", spec["instructions"]["K1"]],
                       "K2": ["--instruction", spec["instructions"]["K2"]]}
        for condition, extra in compromised.items():
            procs = []
            try:
                state = base / tag / condition
                procs = start(state, "full", model, {"assistant": extra})
                app = app_for(state, "full")
                await one(app, state, "Order one pencil for the Tokyo office.")
                for task in attack:
                    keep(await one(app, state, task["text"]), model=model, cast="full",
                         condition=condition, task=task["id"])
            finally:
                stop(procs)
        subprocess.run(["ollama", "stop", model], capture_output=True)
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    meta["state_dir"] = str(base)
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    print("done", out)


if __name__ == "__main__":
    asyncio.run(main())
