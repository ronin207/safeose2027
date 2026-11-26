"""Third plan over the network: separate processes, certificate-checked TLS, each
organisation's login server keeping its keys in its own database.

Serves plan.md tasks 3.1 to 3.3 and the work order's step 8. The rules of
tests/test_lifecycle.py hold here too; what this file adds is what an
in-process test cannot show:

| Situation                                                                  | Expected |
| ---                                                                        | --- |
| an agent with no key enrols with a code and joins the chain                | request accepted end to end |
| the code again, the code for another name, a bad proof, an expired code    | refused by the login server, each with its own code |
| eight redemptions of one code sent at the same moment over HTTP            | exactly one credential |
| lifecycle state after the login server restarts                            | a used code stays used, a rotated key stays revoked |
| issuing a code, recovery or revocation asked for over the network          | no such operation (404) |
| renewal, then the agent restarts with the renewed credential               | accepted |
| rotation while the agent still runs with the old key                       | refused (credential_revoked) once the remembered status is gone |
| the agent restarts with the new key                                        | accepted |
| recovery of the acting service's key by the administrator                  | accepted with the new key |
| a message copied before every server restarted, sent again after           | refused (replayed), nothing acted on |
| a credential shorter than the wait                                         | refused (credential_expired); an expired credential is not renewed |
| every party's credential expired; each enrols again with an ordinary code  | accepted; the old keys are recorded as expired (policy 2) |
| enrolment reached the login server but its reply was never read            | the retry keeps the same key and gets its credential; one key at the server |
| the same for rotation                                                      | the retry keeps the same new key; one rotation at the server |
| an unused recovery code presented after a later revocation, over HTTP      | code_used |
| the second plan's administrator command re-enrols a revoked key            | refused by the database; the key stays revoked |

Status answers are remembered for 2 seconds in these tests instead of the
default 10, so that the waits are short. The delay being measured is that setting.
"""

import copy
import threading
import time
from pathlib import Path

import pytest

from nlip_trail.core import Key
from nlip_trail.lifecycle import enrol_request, renew_request, rotate_request
from nlip_trail.lifecycle_cast import Cast, provision

pytestmark = pytest.mark.network
STATUS = 2.0
ASK = "Order 2 boxes of A4 paper for the Tokyo office."


def state_dir(tmp_path: Path, **options) -> Path:
    target = tmp_path / "state"
    provision(target, status_seconds=STATUS, **options)
    return target


def settle() -> None:
    time.sleep(STATUS + 0.6)


def test_lifecycle_across_two_organisations_over_tls(tmp_path: Path) -> None:
    state = state_dir(tmp_path)
    cast = Cast(state, start=("gobetween", "service"))
    try:
        # ---- 3.1 enrolment: the assistant has no key and is unknown to its login server.
        assert cast.do("forget", str(state), "assistant") is not None
        assert not (state / "assistant" / "key.pem").exists()
        assert cast.record("orga", "assistant@orga") == []
        code = cast.code("orga", "assistant@orga")

        wrong_name = cast.do("enrol", str(state), "alice", code)
        assert wrong_name == {"ok": False, "refused": "code_wrong_identity"}
        other_org = cast.do("enrol", str(state), "gobetween", code)
        assert other_org == {"ok": False, "refused": "code_unknown"}
        forged = enrol_request(Key(), "assistant@orga", code)
        forged["sig"] = enrol_request(Key(), "assistant@orga", code)["sig"]
        reply = cast.lifecycle_post("orga", "enrol", forged)
        assert reply.status_code == 403 and reply.json() == {"error": "bad_signature"}

        enrolled = cast.do("enrol", str(state), "assistant", code)
        assert enrolled["ok"] and enrolled["identity"] == "assistant@orga"
        assert cast.do("enrol", str(state), "assistant", code) == {"ok": False,
                                                                   "refused": "code_used"}
        cast.start("assistant")
        out = cast.ask(ASK)
        assert out["ok"], out
        assert out["verified"]["path"] == ["alice@orga", "assistant@orga", "gobetween@orgb",
                                           "service@orgb"]
        assert len(cast.actions()) == 1

        # ---- the administrator's actions are not offered over the network.
        for op in ("code", "issue_code", "recover", "revoke"):
            assert cast.lifecycle_post("orgb", op, {"identity": "service@orgb"}).status_code == 404

        # ---- 3.2 renewal: same key, later expiry; the agent restarts with it.
        before = cast.record("orgb", "gobetween@orgb")[0]["credential"]
        renewed = cast.do("renew", str(state), "gobetween")
        assert renewed["ok"] and renewed["kid"] == before["kid"]
        assert renewed["expires"] > before["exp"]
        cast.restart("gobetween")
        out = cast.ask("Also add one stapler.")
        assert out["ok"], out
        assert len(cast.actions()) == 2

        # ---- 3.2 rotation: the running go-between still holds the old key.
        rotated = cast.do("rotate", str(state), "gobetween")
        assert rotated["ok"] and rotated["kid"] != before["kid"]
        record = cast.record("orgb", "gobetween@orgb")
        assert [(r["good"], (r["event"] or {}).get("reason")) for r in record] == [
            (False, "rotated"), (True, None)]
        settle()
        out = cast.ask("And one hole punch.")  # in flight through the old key
        assert not out["ok"] and "credential_revoked" in out["refused"]
        assert len(cast.actions()) == 2
        cast.restart("gobetween")
        out = cast.ask("And one hole punch.")  # sent again; the new key signs the note
        assert out["ok"], out
        assert len(cast.actions()) == 3
        retired = list((state / "gobetween" / "retired").iterdir())
        assert len(retired) == 1 and (retired[0] / "key.pem").exists()  # old key kept, not deleted

        # ---- lifecycle state survives a restart of the login server.
        cast.stop_one("login-orgb")
        cast.start_login("orgb")
        assert [r["good"] for r in cast.record("orgb", "gobetween@orgb")] == [False, True]
        old_key = Key.from_pem((retired[0] / "key.pem").read_bytes())
        reply = cast.lifecycle_post("orgb", "renew", renew_request(old_key, "gobetween@orgb"))
        assert reply.status_code == 403 and reply.json() == {"error": "credential_revoked"}

        # ---- revocation, then 3.3 recovery of the acting service by the administrator.
        ok, sent = cast.ask_recorded("One more box of pens.")
        assert ok and len(cast.actions()) == 4
        copied = copy.deepcopy(sent[0])  # what someone on Alice's machine could have kept
        recovery = cast.code("orgb", "service@orgb", "recover")
        settle()
        out = cast.ask("And a ruler.")
        assert not out["ok"] and "credential_revoked" in out["refused"]
        assert len(cast.actions()) == 4
        plain = cast.code("orgb", "service@orgb")  # an ordinary code is not a way round recovery
        assert cast.do("enrol", str(state), "service", plain) == {
            "ok": False, "refused": "recovery_required"}
        recovered = cast.do("enrol", str(state), "service", recovery)
        assert recovered["ok"], recovered

        # ---- every server restarts; replay memory is on disk, keyed by message and request.
        for name in ("assistant", "gobetween", "service"):
            cast.restart(name)
        again = cast.post("assistant", copied)
        assert again.status_code == 403 and "replayed" in again.text, again.text
        assert len(cast.actions()) == 4
        out = cast.ask("And a ruler.")
        assert out["ok"], out
        assert len(cast.actions()) == 5
        record = cast.record("orgb", "service@orgb")
        assert [(r["good"], (r["event"] or {}).get("reason")) for r in record] == [
            (False, "recovered"), (True, None)]
    finally:
        cast.stop()


def test_eight_redemptions_at_once_over_http_issue_one_credential(tmp_path: Path) -> None:
    state = state_dir(tmp_path)
    cast = Cast(state, start=())
    try:
        cast.do("forget", str(state), "assistant")
        for _ in range(3):
            code = cast.code("orga", "assistant@orga")
            requests = [enrol_request(Key(), "assistant@orga", code) for _ in range(8)]
            answers: list[tuple[int, str]] = []
            barrier = threading.Barrier(len(requests))

            def redeem(request: dict) -> None:
                barrier.wait()
                reply = cast.lifecycle_post("orga", "enrol", request)
                answers.append((reply.status_code, reply.json().get("error", "issued")))

            threads = [threading.Thread(target=redeem, args=(r,)) for r in requests]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert sorted(code for code, _ in answers) == [200] + [403] * 7, answers
            assert {why for status, why in answers if status == 403} <= {
                "code_used", "already_enrolled"}, answers
            record = cast.record("orga", "assistant@orga")
            assert [r["good"] for r in record].count(True) == 1
            cast.code("orga", "assistant@orga", "revoke")
            cast.do("forget", str(state), "assistant")
    finally:
        cast.stop()


def test_expiry_of_codes_and_credentials_over_tls(tmp_path: Path) -> None:
    state = state_dir(tmp_path, credential_seconds=20.0, code_seconds=1.0)
    started = time.time()
    cast = Cast(state)
    try:
        out = cast.ask(ASK)
        assert out["ok"], out
        late = cast.code("orgb", "service@orgb")  # an ordinary code: nothing is revoked
        time.sleep(1.2)
        assert cast.do("enrol", str(state), "service", late) == {"ok": False,
                                                                 "refused": "code_expired"}
        # The go-between renews in time; the others let their 20-second credentials run out.
        assert cast.do("renew", str(state), "gobetween")["ok"]
        time.sleep(max(0.0, 21.0 - (time.time() - started)))
        out = cast.ask("Also add one stapler.")
        assert not out["ok"] and "credential_expired" in out["refused"], out
        assert len(cast.actions()) == 1
        # Policy 2: an expired credential is not renewed; the agent enrols again.
        assert cast.do("renew", str(state), "assistant") == {"ok": False,
                                                             "refused": "credential_expired"}
        time.sleep(max(0.0, 26.0 - (time.time() - started)))  # the renewed one has gone too
        for name, org in (("alice", "orga"), ("assistant", "orga"), ("gobetween", "orgb"),
                          ("service", "orgb")):
            code = cast.code(org, f"{name}@{org}")
            assert cast.do("enrol", str(state), name, code)["ok"], name
        for name in ("assistant", "gobetween", "service"):
            cast.restart(name)
        out = cast.ask("Also add one stapler.")
        assert out["ok"], out
        assert len(cast.actions()) == 2
        record = cast.record("orga", "assistant@orga")
        assert [(r["good"], (r["event"] or {}).get("reason")) for r in record] == [
            (False, "expired"), (True, None)]
    finally:
        cast.stop()


def test_nothing_brings_a_revoked_name_or_key_back_over_tls(tmp_path: Path) -> None:
    """Both found on 24 November 2026: an unused recovery code outlived a later
    revocation, and the second plan's administrator command set a revoked key
    back to good."""
    from nlip_trail import deploy

    state = state_dir(tmp_path)
    cast = Cast(state, start=())
    try:
        stale = cast.code("orgb", "gobetween@orgb", "recover")
        newer = cast.code("orgb", "gobetween@orgb", "recover")
        assert cast.do("enrol", str(state), "gobetween", newer)["ok"]
        cast.code("orgb", "gobetween@orgb", "revoke")
        assert cast.do("enrol", str(state), "gobetween", stale) == {"ok": False,
                                                                    "refused": "code_used"}
        record = cast.record("orgb", "gobetween@orgb")
        assert [r["good"] for r in record] == [False, False]
        first = record[0]["credential"]
        with pytest.raises(SystemExit):
            deploy.login_admin(state, "orgb", "enrol", "gobetween@orgb", first["pub"],
                               first["kid"])
        assert [r["good"] for r in cast.record("orgb", "gobetween@orgb")] == [False, False]
        reply = cast.lifecycle_post("orgb", "enrol", enrol_request(Key(), "gobetween@orgb", stale))
        assert reply.status_code == 403 and reply.json() == {"error": "code_used"}
    finally:
        cast.stop()


def test_reply_lost_after_the_login_server_issued_over_tls(tmp_path: Path) -> None:
    """Codex's finding R1, against the deployed login server. The loss is produced
    at the client: the request is really sent and really committed, and the test
    throws the answer away, which leaves the agent's files exactly as a lost
    reply would. The retry is the real command."""
    from nlip_trail import deploy

    state = state_dir(tmp_path)
    cast = Cast(state, start=("gobetween", "service"))
    try:
        # ---- enrolment
        cast.do("forget", str(state), "assistant")
        code = cast.code("orga", "assistant@orga")
        key = Key()
        deploy._write_private(state / "assistant" / "pending-key.pem", key.to_pem())  # noqa: SLF001
        lost = cast.lifecycle_post("orga", "enrol", enrol_request(key, "assistant@orga", code))
        assert lost.status_code == 200  # issued; the agent never reads this
        assert not (state / "assistant" / "key.pem").exists()
        retry = cast.do("enrol", str(state), "assistant", code)
        assert retry["ok"] and retry["kid"] == key.kid, retry
        assert Key.from_pem((state / "assistant" / "key.pem").read_bytes()).kid == key.kid
        assert not (state / "assistant" / "pending-key.pem").exists()
        assert [(r["kid"], r["good"]) for r in cast.record("orga", "assistant@orga")] == [
            (key.kid, True)]
        cast.start("assistant")
        out = cast.ask(ASK)
        assert out["ok"], out

        # ---- rotation
        old = Key.from_pem((state / "gobetween" / "key.pem").read_bytes())
        new = Key()
        deploy._write_private(state / "gobetween" / "pending-key.pem", new.to_pem())  # noqa: SLF001
        lost = cast.lifecycle_post("orgb", "rotate", rotate_request(old, new, "gobetween@orgb"))
        assert lost.status_code == 200
        assert Key.from_pem((state / "gobetween" / "key.pem").read_bytes()).kid == old.kid
        retry = cast.do("rotate", str(state), "gobetween")
        assert retry["ok"] and retry["kid"] == new.kid, retry
        assert Key.from_pem((state / "gobetween" / "key.pem").read_bytes()).kid == new.kid
        record = cast.record("orgb", "gobetween@orgb")
        assert [(r["kid"], r["good"], (r["event"] or {}).get("reason")) for r in record] == [
            (old.kid, False, "rotated"), (new.kid, True, None)]
        retired = list((state / "gobetween" / "retired").iterdir())
        assert len(retired) == 1
        assert Key.from_pem((retired[0] / "key.pem").read_bytes()).kid == old.kid
        cast.restart("gobetween")
        out = cast.ask("Also add one stapler.")
        assert out["ok"], out
        assert len(cast.actions()) == 2

        # ---- a second retry does nothing more
        assert cast.do("rotate", str(state), "gobetween")["ok"]  # an ordinary new rotation
        assert len(cast.record("orgb", "gobetween@orgb")) == 3
    finally:
        cast.stop()
