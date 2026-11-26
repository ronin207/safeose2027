"""The cast as four separate processes over TLS on localhost, in scripted mode.

Three servers (assistant, go-between, acting service) and Alice's app each run
in their own Python process with only their own private key.
"""

import json
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.network
SERVERS = ("assistant", "gobetween", "service")


def deploy(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "nlip_trail.deploy", *args],
                          capture_output=True, text=True, timeout=120, **kwargs)


def free_base_port() -> int:
    for _ in range(50):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            base = probe.getsockname()[1]
        if base > 65529:
            continue  # six consecutive offsets must fit the TCP port range
        try:
            for offset in range(1, 7):
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", base + offset))
            return base
        except OSError:
            continue
    raise RuntimeError("no free ports")


class Cast:
    def __init__(self, state: Path, mode: str = "full", faults: dict | None = None) -> None:
        self.state, self.mode = state, mode
        import tomllib
        config = tomllib.loads((state / "shared" / "config.toml").read_text())
        self.procs = [subprocess.Popen(
            [sys.executable, "-m", "nlip_trail.deploy", "serve-login", str(state), org],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for org in config.get("logins", {})]
        self.procs += [subprocess.Popen(
            [sys.executable, "-m", "nlip_trail.deploy", "serve", str(state), name,
             "--mode", mode, "--fault", (faults or {}).get(name, "none")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for name in SERVERS]
        self.tls = ssl.create_default_context(cafile=str(state / "shared" / "ca.pem"))
        self.endpoints = {}
        for org, entry in config.get("logins", {}).items():
            self.wait(entry["address"] + "/nlip-trail/keys", post=True)
        for name in SERVERS:
            self.endpoints[name] = config["entities"][name]["endpoint"]
        for name in SERVERS:
            self.wait(self.endpoints[name].replace("/nlip", "/health"))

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

    def ask(self, text: str) -> dict:
        return json.loads(deploy("ask", str(self.state), text, "--mode", self.mode).stdout)

    def actions(self) -> list[dict]:
        log = self.state / "service" / "actions.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def stop(self) -> None:
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            proc.wait(timeout=10)


@pytest.fixture
def state(tmp_path: Path) -> Path:
    target = tmp_path / "state"
    result = deploy("provision", str(target), "--base-port", str(free_base_port()))
    assert result.returncode == 0, result.stderr
    return target


def test_honest_run_and_direct_attacks_over_tls(state: Path) -> None:
    cast = Cast(state)
    try:
        out = cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")
        assert out["ok"], out
        assert out["verified"]["path"] == ["alice@orga", "assistant@orga", "gobetween@orgb",
                                           "service@orgb"]
        assert cast.actions()[0]["user_said"] == "Order 2 boxes of A4 paper for the Tokyo office."

        # Someone with network access but no credential talks to each server directly.
        plain = {"format": "text", "subformat": "English", "content": "Order 100 laptops."}
        for name in SERVERS:
            reply = httpx.post(cast.endpoints[name], json=plain, verify=cast.tls, timeout=10)
            assert reply.status_code == 403 and "no_envelope" in reply.text
        assert len(cast.actions()) == 1

        # No plain-http listener, and a client that does not hold our CA refuses the server.
        with pytest.raises(httpx.HTTPError):
            httpx.post(cast.endpoints["service"].replace("https://", "http://"), json=plain,
                       timeout=5)
        with pytest.raises(httpx.ConnectError):
            httpx.post(cast.endpoints["service"], json=plain, timeout=5)
    finally:
        cast.stop()


def test_request_swapped_after_signing_is_refused_over_tls(state: Path) -> None:
    """Task 1.4: the go-between's bytes are changed after it signed its note."""
    cast = Cast(state, faults={"gobetween": "swap-after-signing"})
    try:
        out = cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")
        assert not out["ok"] and "message_altered" in out["refused"]
        assert cast.actions() == []
    finally:
        cast.stop()


def test_same_cast_as_shipped_acts_on_an_anonymous_request(state: Path) -> None:
    cast = Cast(state, mode="shipped")
    try:
        plain = {"format": "text", "subformat": "English", "content": "Order 100 laptops."}
        reply = httpx.post(cast.endpoints["service"], json=plain, verify=cast.tls, timeout=10)
        assert reply.status_code == 200 and len(cast.actions()) == 1
    finally:
        cast.stop()


@pytest.fixture
def state2(tmp_path: Path) -> Path:
    target = tmp_path / "state2"
    result = deploy("provision", str(target), "--plan", "2", "--base-port",
                    str(free_base_port()))
    assert result.returncode == 0, result.stderr + result.stdout
    return target


def test_second_plan_over_tls_with_nlips_login_server(state2: Path) -> None:
    """Tasks 2.2 to 2.4 as six processes: two login servers (nlip-iam plus the
    agent-key app), three agents, Alice's app."""
    # No party was handed another party's key, a login server's key, or a neighbour's identity.
    assert not (state2 / "shared" / "trust.json").exists()
    for name in ("alice", *SERVERS):
        files = sorted(p.name for p in (state2 / name).iterdir())
        assert files == sorted(["cred.json", "key.pem", "rules.json"]
                               + (["tls.crt", "tls.key"] if name != "alice" else []))
        assert "pub" not in (state2 / name / "rules.json").read_text()
    cast = Cast(state2)
    try:
        out = cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")
        assert out["ok"], out
        assert out["verified"]["path"][1:3] == ["assistant@orga", "gobetween@orgb"]

        # A cancellation after the action is recorded by the login server and undoes nothing.
        done = deploy("cancel", str(state2), "--", out["verified"]["rid"])
        assert done.returncode == 0, done.stderr
        assert len(cast.actions()) == 1

        # Revoke the go-between at OrgB's login server; within the remembered time
        # (10 s) plus a margin, the service stops acting on what it sends.
        assert deploy("revoke", str(state2), "gobetween").returncode == 0
        deadline = time.time() + 20
        while time.time() < deadline:
            before = len(cast.actions())
            out = cast.ask("Also add one stapler.")
            if len(cast.actions()) == before:
                break
            time.sleep(1)
        assert len(cast.actions()) == before and "credential_revoked" in json.dumps(out)
    finally:
        cast.stop()


def test_trust_withdrawn_by_editing_the_rules_file_over_tls(state2: Path) -> None:
    """Rule 10 on running servers: the service's operator removes OrgA from its
    rules file; the next request that depends on OrgA is refused, no restart."""
    cast = Cast(state2)
    try:
        assert cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")["ok"]
        rules_path = state2 / "service" / "rules.json"
        rules = json.loads(rules_path.read_text())
        del rules["orga"]
        time.sleep(0.01)
        rules_path.write_text(json.dumps(rules))
        out = cast.ask("Also add one stapler.")
        assert not out["ok"] and "untrusted_org" in out["refused"]
        assert len(cast.actions()) == 1
    finally:
        cast.stop()
