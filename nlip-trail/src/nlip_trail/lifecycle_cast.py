"""Start, stop and drive the networked cast with the third plan on.

Used by tests/test_lifecycle_network.py and evaluation/run_third_plan.py. Every
party is its own Python process over certificate-checked TLS on localhost.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

import httpx

SERVERS = ("assistant", "gobetween", "service")


def run(*args: str, timeout: float = 120) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "nlip_trail.lifecycle_deploy", *args],
                          capture_output=True, text=True, timeout=timeout)


PORT_SPAN = 7       # base .. base + 6: the cast's servers and two login servers
HIGHEST_PORT = 65535


def _candidate() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def free_base_port(candidate=_candidate, attempts: int = 50) -> int:
    """A base port whose whole range is free and exists. The system hands out
    candidates from the top of the port space, so a candidate near 65535 is
    skipped: its later offsets are not ports (found by Codex on 24 November
    2026, when base + offset passed 65535 and bind raised OverflowError)."""
    for _ in range(attempts):
        base = candidate()
        if base < 1 or base + PORT_SPAN - 1 > HIGHEST_PORT:
            continue
        try:
            for offset in range(PORT_SPAN):
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", base + offset))
            return base
        except (OSError, OverflowError):
            continue
    raise RuntimeError("no free ports")


def provision(state: Path, *, credential_seconds: float = 86400.0, code_seconds: float = 600.0,
              status_seconds: float | None = None) -> None:
    done = run("provision", str(state), "--base-port", str(free_base_port()),
               "--credential-seconds", str(credential_seconds),
               "--code-seconds", str(code_seconds))
    if done.returncode != 0:
        raise RuntimeError(done.stdout + done.stderr)
    if status_seconds is not None:
        # How long a party remembers a key-status answer (rule 8; 10 seconds by default).
        config = state / "shared" / "config.toml"
        config.write_text(config.read_text().replace("status_seconds = 10",
                                                     f"status_seconds = {status_seconds:g}"))


def set_code_seconds(state: Path, seconds: float) -> None:
    """Change how long codes issued from now on last. The administrator's command
    reads this file each time it runs; a running login server is not affected."""
    config = tomllib.loads((state / "shared" / "config.toml").read_text())
    for org in config["logins"]:
        path = state / f"login-{org}" / "lifecycle.json"
        options = json.loads(path.read_text())
        options["code_seconds"] = seconds
        path.write_text(json.dumps(options))


def credential_expiry(state: Path, name: str) -> float:
    return float(json.loads((state / name / "cred.json").read_text())["exp"])


def wait_until(moment: float) -> None:
    time.sleep(max(0.0, moment - time.time()))


class Cast:
    def __init__(self, state: Path, start: tuple[str, ...] = SERVERS,
                 mode: str = "full") -> None:
        self.state, self.mode = state, mode
        self.config = tomllib.loads((state / "shared" / "config.toml").read_text())
        self.tls = ssl.create_default_context(cafile=str(state / "shared" / "ca.pem"))
        self.procs: dict[str, subprocess.Popen] = {}
        self.commands: list[str] = []
        self.failures: list[dict] = []
        for org in self.config["logins"]:
            self.start_login(org)
        for name in start:
            self.start(name)

    # ------------------------------------------------------------ processes

    def _spawn(self, key: str, *args: str) -> None:
        log = (self.state / f"{key}.log").open("a")
        self.procs[key] = subprocess.Popen(
            [sys.executable, "-m", "nlip_trail.lifecycle_deploy", *args],
            stdout=log, stderr=log)

    def start_login(self, org: str) -> None:
        self._spawn(f"login-{org}", "serve-login", str(self.state), org)
        self.wait(self.config["logins"][org]["address"] + "/nlip-trail/keys", post=True)

    def start(self, name: str) -> None:
        self._spawn(name, "serve", str(self.state), name, "--mode", self.mode)
        self.wait(self.endpoint(name).replace("/nlip", "/health"))

    def stop_one(self, key: str) -> None:
        proc = self.procs.pop(key, None)
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=10)

    def restart(self, name: str) -> None:
        self.stop_one(name)
        self.start(name)

    def stop(self) -> None:
        for key in list(self.procs):
            self.stop_one(key)

    def wait(self, url: str, post: bool = False) -> None:
        deadline = time.time() + 40
        while True:
            try:
                reply = (httpx.post(url, json={}, verify=self.tls, timeout=2) if post
                         else httpx.get(url, verify=self.tls, timeout=2))
                if reply.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.time() > deadline:
                self.stop()
                raise RuntimeError(f"{url} did not start")
            time.sleep(0.1)

    # ------------------------------------------------------------ addresses

    def endpoint(self, name: str) -> str:
        return self.config["entities"][name]["endpoint"]

    def login(self, org: str) -> str:
        return self.config["logins"][org]["address"]

    # ------------------------------------------------------------ actions

    def do(self, *args: str) -> dict:
        """A lifecycle command. Returns its JSON answer, or the raw text."""
        self.commands.append("python -m nlip_trail.lifecycle_deploy " + " ".join(
            a if a != str(self.state) else "STATE" for a in args))
        done = run(*args)
        text = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else ""
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if not isinstance(answer, dict) and done.returncode == 0:
            answer = {"ok": True, "value": text}  # e.g. "forget", which prints a count
        if not isinstance(answer, dict):
            # The command ended with an error and printed no result. Keep what it
            # said, so that a crash is never mistaken for a refusal or passed over.
            answer = {"ok": False, "refused": "command failed without an answer",
                      "exit_code": done.returncode, "stdout": text,
                      "stderr": done.stderr.strip()[-1500:]}
            self.failures.append({"command": args[0], "name": args[2] if len(args) > 2 else "",
                                  **answer})
        return answer

    INTERRUPT = """
import sys
from pathlib import Path
from nlip_trail import lifecycle_deploy as client

fault, operation, state, name = sys.argv[1:5]
PARTIAL = {
    "pending key partial": lambda p: p.name == "pending-key.pem.tmp",
    "retire key partial": lambda p: p.name == "key.pem.tmp" and "retired" in p.parts,
    "retire credential partial": lambda p: p.name == "cred.json.tmp" and "retired" in p.parts,
}
if fault in PARTIAL:
    # The write really starts: 25 bytes reach the disk, then it stops.
    real_open, fired = Path.open, [False]
    class Half:
        def __init__(self, handle):
            self.handle = handle
        def write(self, data):
            self.handle.write(data[:25]); self.handle.flush(); fired[0] = True
            raise OSError("interrupted at: " + fault)
        def __getattr__(self, item):
            return getattr(self.handle, item)
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            self.handle.close(); return False
    def opener(self, *args, **kwargs):
        handle = real_open(self, *args, **kwargs)
        if not fired[0] and args[:1] == ("wb",) and PARTIAL[fault](self):
            return Half(handle)
        return handle
    Path.open = opener
elif fault == "clear pending":
    def stop(*args):
        raise OSError("interrupted at: clear pending")
    client._clear_pending = stop
else:
    wanted = "cred.json" if fault == "write credential" else "key.pem"
    original = client._write_atomic
    def write(path, data, private=False):
        if path.name == wanted and "retired" not in path.parts:
            raise OSError("interrupted at: " + fault)
        return original(path, data, private)
    client._write_atomic = write
call = getattr(client, operation)
call(Path(state), name, *sys.argv[5:])
"""

    def interrupted(self, fault: str, operation: str, name: str, *extra: str,
                    ) -> subprocess.CompletedProcess:
        """Run an agent's enrol or rotate in its own process and make one step of
        installing the issued key fail there ("write credential", "write key" or
        "clear pending"). The login server, TLS and database are the real ones;
        the process ends with the error, as a crash at that step would leave it."""
        self.commands.append(f"(process with an injected failure at '{fault}') "
                             f"lifecycle_deploy {operation} STATE {name}")
        return subprocess.run([sys.executable, "-c", self.INTERRUPT, fault, operation,
                               str(self.state), name, *extra],
                              capture_output=True, text=True, timeout=120)

    def cancel(self, rid: str) -> subprocess.CompletedProcess:
        """Alice withdraws one request. The request id goes after "--": ids are
        random text that can begin with a hyphen, and without the separator the
        command reads such an id as an option and stops (found by Codex on 24
        November 2026)."""
        self.commands.append(f"python -m nlip_trail.deploy cancel STATE -- {rid}")
        return subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "cancel",
                               str(self.state), "--", rid],
                              capture_output=True, text=True, timeout=120)

    def request_status(self, user: str, rid: str) -> str:
        """What the user's login server says about one request: live or cancelled."""
        org = user.partition("@")[2]
        reply = httpx.post(f"{self.login(org)}/nlip-trail/status", verify=self.tls, timeout=30,
                           json={"subject": f"rid:{user}:{rid}", "nonce": "n" * 22})
        return reply.json().get("state", f"http {reply.status_code}")

    def code(self, org: str, identity: str, action: str = "code") -> str:
        self.commands.append(f"python -m nlip_trail.lifecycle_deploy admin STATE {org} "
                             f"{action} {identity}")
        done = run("admin", str(self.state), org, action, identity)
        if done.returncode != 0:
            raise RuntimeError(done.stderr.strip() or done.stdout.strip())
        return done.stdout.strip().splitlines()[-1]

    def record(self, org: str, identity: str) -> list[dict]:
        return json.loads(run("admin", str(self.state), org, "record", identity).stdout)

    def ask(self, text: str) -> dict:
        self.commands.append(f'python -m nlip_trail.deploy ask STATE "{text}" --mode {self.mode}')
        done = subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "ask",
                               str(self.state), text, "--mode", self.mode],
                              capture_output=True, text=True, timeout=120)
        try:
            return json.loads(done.stdout)
        except ValueError:
            return {"ok": False, "refused": done.stdout + done.stderr}

    def actions(self) -> list[dict]:
        log = self.state / "service" / "actions.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def ask_recorded(self, text: str) -> tuple[bool, list[dict]]:
        """Alice's app asks, and keeps the exact bytes it sent, so that the test
        can send them again later as someone who copied them would."""
        from . import deploy
        from .agents import UserApp

        loaded = deploy.load(self.state, "alice", "full")
        sent: list[dict] = []
        endpoint = loaded["endpoints"][loaded["next"]]

        async def poster(src: str, dst: str, body: dict, headers: Any = None) -> httpx.Response:
            sent.append(json.loads(json.dumps(body)))
            async with httpx.AsyncClient(timeout=60.0, verify=self.tls) as client:
                return await client.post(endpoint, json=body)

        app = UserApp(loaded["identity"], loaded["trail"], loaded["next"], loaded["endpoints"],
                      poster=poster)
        try:
            asyncio.run(app.ask(text))
            return True, sent
        except Exception:
            return False, sent

    def post(self, name: str, body: dict) -> httpx.Response:
        return httpx.post(self.endpoint(name), json=body, verify=self.tls, timeout=30)

    def lifecycle_post(self, org: str, op: str, payload: dict) -> httpx.Response:
        return httpx.post(f"{self.login(org)}/nlip-trail-lifecycle/{op}", json=payload,
                          verify=self.tls, timeout=30)
