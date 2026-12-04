"""Second-plan evaluation. Writes results/second_plan.md.

Part 1 (one process, no sockets): the misuse table with login servers and the
two comparison designs, the dishonest-organisation cases, and exact counts of
login-server calls per request.
Part 2 (processes over TLS, NLIP's login server): time per request for the first
and second plans, the time of one status question, and how long a revoked key
keeps working.

Run:  uv run python src/evaluation/run_second_plan.py        (about 4 minutes, no AI model)
"""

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
import tomllib
from pathlib import Path

import httpx

from nlip_trail import deploy
from nlip_trail.agents import UserApp
from nlip_trail.misuse import (ASK, CONFIGS2, CONFIGS_K, EXPECTED2, EXPECTED_K, render,
                               run_all2, run_all_k)
from nlip_trail.testbed import build

OUT = Path(__file__).resolve().parents[2] / "results" / "second_plan.md"
SERVERS = ("service", "gobetween", "assistant")


# ---------------------------------------------------------------- part 1

async def calls_per_request() -> list[str]:
    rows = ["| Configuration | Cancellation check | Login-server calls, first request | per later request | of which token requests |",
            "| --- | --- | --- | --- | --- |"]
    for mode, check in (("hop", False), ("origin", False), ("origin", True), ("full", False),
                        ("full", True), ("actor", False), ("actor+origin", False),
                        ("actor+origin", True)):
        world = build(mode, login=True, cancel_check=check)

        def count(op: str | None = None) -> int:
            return sum(1 for server in world.logins.values() for done in server.calls
                       if op is None or done == op)

        await world.alice.ask(f"{ASK} #first")
        first = count()
        await world.alice.ask(f"{ASK} #second")
        before, grants_before = count(), count("grant")
        for index in range(20):
            await world.alice.ask(f"{ASK} #{index}")
        rows.append(f"| {mode} | {'on' if check else 'off'} | {first} | "
                    f"{(count() - before) / 20:.1f} | "
                    f"{(count('grant') - grants_before) / 20:.1f} |")
    return rows


async def revocation_and_outage() -> list[str]:
    """Where the token chain and the trail trade places: the same two situations,
    cancellation check off in both so that only the designs differ."""
    rows = ["| Situation (after one earlier request) | full | actor | actor+origin |",
            "| --- | --- | --- | --- |"]
    situations = {
        "go-between revoked at its login server, next request at once":
            lambda w: w.logins["orgb"].revoke(w.ids["gobetween"].key.kid),
        "every login server unreachable, next request at once":
            lambda w: w.loginnet.down.update(w.logins),
    }
    for label, change in situations.items():
        cells = []
        for mode in ("full", "actor", "actor+origin"):
            world = build(mode, login=True, cancel_check=False)
            await world.alice.ask(f"{ASK} #first")
            change(world)
            try:
                await world.alice.ask(f"{ASK} #second")
            except Exception:
                pass
            cells.append("acted on" if len(world.service.actions) == 2 else "refused")
        rows.append(f"| {label} | " + " | ".join(cells) + " |")
    return rows


# ---------------------------------------------------------------- part 2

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


class Cast:
    def __init__(self, plan: int, status_seconds: int | None = None,
                 mode: str = "full", faults: dict[str, str] | None = None,
                 credential_lifetime: float = 86400.0) -> None:
        self.state = Path(tempfile.mkdtemp(prefix="nlip-trail-")) / "state"
        deploy.provision(self.state, free_base_port(), plan,
                          credential_lifetime=credential_lifetime)
        path = self.state / "shared" / "config.toml"
        if status_seconds is not None:
            path.write_text(path.read_text().replace("status_seconds = 10",
                                                     f"status_seconds = {status_seconds}"))
        self.config = tomllib.loads(path.read_text())
        self.tls = ssl.create_default_context(cafile=str(self.state / "shared" / "ca.pem"))
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        run = [sys.executable, "-m", "nlip_trail.deploy"]
        self.procs = [subprocess.Popen([*run, "serve-login", str(self.state), org], **quiet)
                      for org in self.config.get("logins", {})]
        self.procs += [subprocess.Popen([*run, "serve", str(self.state), name, "--mode", mode,
                                         "--fault", (faults or {}).get(name, "none")], **quiet)
                       for name in SERVERS]
        for entry in self.config.get("logins", {}).values():
            self.wait(entry["address"] + "/nlip-trail/keys", post=True)
        for name in SERVERS:
            self.wait(self.config["entities"][name]["endpoint"].replace("/nlip", "/health"))
        loaded = deploy.load(self.state, "alice", None if mode == "shipped" else mode)
        self.app = UserApp(loaded["identity"], loaded["trail"], loaded["next"],
                           loaded["endpoints"], wire=loaded.get("wire"),
                           ca_file=loaded["ca"], timeout=30.0)

    def wait(self, url: str, post: bool = False) -> None:
        for _ in range(400):
            try:
                reply = (httpx.post(url, json={}, verify=self.tls, timeout=2) if post
                         else httpx.get(url, verify=self.tls, timeout=2))
                if reply.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"{url} did not start")

    def actions(self) -> list[dict]:
        log = self.state / "service" / "actions.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def stop(self) -> None:
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            proc.wait(timeout=10)


async def timed(app: UserApp, text: str) -> float:
    started = time.perf_counter()
    await app.ask(text)
    return time.perf_counter() - started


async def request_times() -> tuple[list[str], float]:
    first, second = Cast(1), Cast(2)
    try:
        for cast in (first, second):
            await timed(cast.app, "warm up")
            await timed(cast.app, "warm up again")
        one, two = [], []
        for index in range(40):  # alternate so drift affects both
            order = ((first, one), (second, two)) if index % 2 == 0 else ((second, two), (first, one))
            for cast, bucket in order:
                bucket.append(await timed(cast.app, f"{ASK} #{index}"))
        address = second.config["logins"]["orga"]["address"]
        kid = second.app.trail.key.kid
        status = []
        with httpx.Client(verify=second.tls, timeout=5) as client:
            for index in range(40):
                started = time.perf_counter()
                client.post(f"{address}/nlip-trail/status",
                            json={"subject": kid, "nonce": f"nonce-for-timing-{index:04d}"})
                status.append(time.perf_counter() - started)
    finally:
        first.stop()
        second.stop()

    def ms(values: list[float]) -> str:
        return (f"{statistics.median(values) * 1000:.1f} ms "
                f"({min(values) * 1000:.1f} to {max(values) * 1000:.1f})")

    rows = ["| Measure (scripted agents, TLS, one machine, 40 requests each) | Median (min to max) |",
            "| --- | --- |",
            f"| Request, first plan (keys set by hand) | {ms(one)} |",
            f"| Request, second plan (login servers, status remembered 10 s) | {ms(two)} |",
            f"| One status question to NLIP's login server, connection reused | {ms(status)} |"]
    return rows, statistics.median(status)


async def revocation_delay(status_seconds: int) -> dict:
    cast = Cast(2, status_seconds)
    try:
        await timed(cast.app, "warm up")
        stop_at = None
        revoke: subprocess.Popen | None = None
        started = returned = 0.0
        sent = 0
        while True:
            try:
                await cast.app.ask(f"{ASK} #{sent}")
            except Exception:
                pass
            sent += 1
            now = time.time()
            if sent == 4:
                started = now
                revoke = subprocess.Popen([sys.executable, "-m", "nlip_trail.deploy", "revoke",
                                           str(cast.state), "gobetween"],
                                          stdout=subprocess.DEVNULL)
            if revoke is not None and returned == 0.0 and revoke.poll() is not None:
                returned = now
                stop_at = now + status_seconds + 4
            if stop_at is not None and now > stop_at:
                break
            await asyncio.sleep(0.1)
        last = max(a["at"] for a in cast.actions())
        return {"status_seconds": status_seconds, "requests_sent": sent,
                "actions": len(cast.actions()),
                "last_action_after_command_started": last - started,
                "last_action_after_command_returned": last - returned}
    finally:
        cast.stop()


async def main() -> None:
    table2, table_k = await run_all2(), await run_all_k()
    wrong = [n for n, row in table2.items() if row != EXPECTED2[n]]
    wrong += [n for n, row in table_k.items() if row != EXPECTED_K[n]]
    calls = await calls_per_request()
    trade = await revocation_and_outage()
    times, status_median = await request_times()
    delays = [await revocation_delay(seconds) for seconds in (10, 10, 10, 2, 2, 2)]
    delay_rows = ["| Status remembered for | Trial | Last action after the revoke command started | after it returned |",
                  "| --- | --- | --- | --- |"]
    for index, d in enumerate(delays):
        delay_rows.append(f"| {d['status_seconds']} s | {index % 3 + 1} | "
                          f"{d['last_action_after_command_started']:.1f} s | "
                          f"{d['last_action_after_command_returned']:.1f} s |")
    text = [
        "# Second-plan results", "",
        f"Generated by `src/evaluation/run_second_plan.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()}. No AI model.", "",
        "## Misuse table with login servers (one process, no sockets)", "",
        "Columns and predictions are explained in `src/nlip_trail/misuse.py`. `actor` and "
        "`actor+origin` are the comparison design (login-server tokens with an actor chain), "
        "strengthened beyond RFC 8693 as listed in `src/nlip_trail/actor.py`. They are not our "
        "proposal.", "",
        render(table2, EXPECTED2, CONFIGS2), "",
        "## One organisation's login server colludes with its own agent", "",
        render(table_k, EXPECTED_K, CONFIGS_K), "",
        f"Cells that differ from the prediction: {len(wrong)} {wrong or ''}", "",
        "## Login-server calls (one process, exact counts)", "",
        "Four parties, two login servers, status remembered for 10 s, 20 requests after two "
        "warm-up requests. The comparison design's token requests were not run over TLS: "
        "NLIP's login server does not offer token exchange and we did not add it there.", "",
        *calls, "",
        "## Revocation and outage: where the two designs trade places", "",
        "The trail remembers a key's status for 10 s; the token chain asks its login server "
        "for a token on every request.", "", *trade, "",
        f"At the measured {status_median * 1000:.1f} ms per login-server call over TLS, each "
        "token request would add about that much per agent; this is an estimate, not a "
        "measurement of the comparison design.", "",
        "## Time per request over TLS", "", *times, "",
        "## How long a revoked key keeps working (six processes over TLS)", "",
        "The go-between is revoked at OrgB's login server while Alice's app sends requests "
        "one after another. The revoke command is a separate process and takes about a "
        "second to start, so both reference points are shown.", "", *delay_rows, "",
    ]
    OUT.write_text("\n".join(text))
    print("\n".join(text))
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    asyncio.run(main())
