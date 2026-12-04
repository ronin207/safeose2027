"""The one-command demo (nlip_trail/demo.py): when it reports success, and that it
leaves no server running. The decision is tested without servers; two tests run the
demo itself over TLS with scripted agents."""

import signal
import subprocess
import sys
import time

import pytest

from nlip_trail import demo

GOOD = {"ok": True, "reply": "Done", "verified": {"path": ["alice@orga", "service@orgb"]}}
ORDER = demo.ADDED.strip()
RECORD = {"acted_on": "Order 2 boxes. " + ORDER, "user_said": "Order 2 boxes.",
          "changed_by": ["assistant@orga", "gobetween@orgb"]}
REVOKED = {"ok": False, "refused": "trail blocked ingress: credential_revoked: gobetween@orgb",
           "stage": "refused before any action"}
LATE = "reply not verified; the request may have been acted on"


def test_every_step_passes_on_the_expected_observations() -> None:
    assert demo.check_honest(GOOD, 1) == []
    assert demo.check_stranger(403, '{"detail": "trail blocked ingress: no_envelope"}', 0) == []
    assert demo.check_widened(GOOD, [RECORD]) == []
    assert demo.check_revoked(REVOKED, 0) == []


@pytest.mark.parametrize("why", [
    demo.check_honest({"ok": False, "refused": "x"}, 0),
    demo.check_honest(GOOD, 2),
    demo.check_honest({"ok": True, "reply": "Done", "verified": None}, 1),
    demo.check_stranger(500, "Internal Server Error", 0),   # no action, but not our refusal
    demo.check_stranger(403, "Forbidden", 0),
    demo.check_stranger(403, "trail blocked ingress", 1),
    demo.check_stranger(200, "ok", 1),
    demo.check_widened({"ok": False, "refused": "x"}, []),
    demo.check_widened(GOOD, []),
    demo.check_widened(GOOD, [{**RECORD, "acted_on": "Order 2 boxes."}]),
    demo.check_widened(GOOD, [{**RECORD, "changed_by": ["assistant@orga"]}]),
    demo.check_widened(GOOD, [{**RECORD, "user_said": RECORD["acted_on"]}]),
    demo.check_revoked(GOOD, 1),                             # still accepted after 20 s
    demo.check_revoked({"ok": False, "refused": "ConnectError"}, 0),
    demo.check_revoked({"ok": False, "refused": "not json"}, 0),
    demo.check_revoked(REVOKED, 1),
    demo.check_revoked({**REVOKED, "stage": LATE}, 0),
])
def test_each_wrong_observation_fails_its_step(why: list[str]) -> None:
    assert why != []


def servers() -> str:
    return subprocess.run(["pgrep", "-f", "nlip_trail.deploy serve"], capture_output=True,
                          text=True).stdout


@pytest.mark.network
def test_the_whole_demo_passes_and_leaves_no_server_running(capsys) -> None:
    before = servers()
    assert demo.main([]) == 0
    out = capsys.readouterr().out
    assert "FAILED" not in out and out.count("   ok ") == 4
    assert servers() == before


@pytest.mark.network
def test_an_interrupted_demo_stops_its_servers_and_keeps_its_logs() -> None:
    before = servers()
    proc = subprocess.Popen([sys.executable, "-m", "nlip_trail.demo"], stdout=subprocess.PIPE,
                            text=True)
    assert proc.stdout is not None
    for line in proc.stdout:  # until the servers are up and the first step has begun
        if line.startswith("1."):
            break
    assert servers() != before
    proc.send_signal(signal.SIGINT)
    rest = proc.stdout.read()
    assert proc.wait(timeout=30) == 130
    time.sleep(0.5)
    assert servers() == before
    assert "kept because the demo did not succeed" in rest
