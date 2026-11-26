"""Third-plan evaluation: the whole key lifecycle across two organisations, as
separate processes over certificate-checked TLS. Writes results/third_plan.md and
results/third_plan.json.

Serves plan.md tasks 3.1 to 3.3 and the work order's step 8. Every step states
what was expected before it ran; a step whose observation differs is kept in the
table and makes this script exit non-zero.

Run:  .venv/bin/python src/evaluation/run_third_plan.py [LABEL]   (about 6 minutes, no AI model)

With a LABEL the two result files are also copied to
results/verification/LABEL/, so that a later run does not replace this one.
"""

import hashlib
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from nlip_trail.core import Key  # noqa: E402
from nlip_trail.lifecycle import enrol_request, renew_request  # noqa: E402
from nlip_trail.lifecycle_cast import (Cast, credential_expiry, provision,  # noqa: E402
                                       set_code_seconds, wait_until)

OUT = ROOT / "results" / "third_plan"
SOURCE = ["src/nlip_trail/lifecycle.py", "src/nlip_trail/lifecycle_deploy.py",
          "src/nlip_trail/lifecycle_cast.py", "src/nlip_trail/lifecycle_admin.py",
          "src/nlip_trail/lifecycle_settings.py", "src/nlip_trail/lifecycle_app/models.py",
          "src/nlip_trail/lifecycle_app/views.py", "src/nlip_trail/lifecycle_app/admin.py",
          "src/nlip_trail/lifecycle_app/urls.py", "src/nlip_trail/lifecycle_app/apps.py",
          "src/nlip_trail/lifecycle_app/migrations/0001_initial.py", "src/nlip_trail/durable.py",
          "src/nlip_trail/login.py", "src/nlip_trail/extension.py", "src/nlip_trail/core.py",
          "src/nlip_trail/deploy.py", "src/evaluation/run_third_plan.py",
          "src/nlip_trail/lifecycle_app/migrations/0002_revoked_for_good.py"]
steps: list[dict] = []
command_failures: list[dict] = []  # commands that crashed without printing a result


NO_ACTION = "no action"
ACTED_REFUSED = "ACTION TAKEN, reply refused"
ACTED = "action taken"
# For a command sent to a login server. Checked against that server's record of the
# name's keys (key ids, good or not, each credential's expiry) read before and after.
# The tables of codes and of used requests are not read, so nothing is claimed
# about them.
NO_KEY_CHANGE = "no key or credential changed"
ISSUED = "credential issued for a new key"
RENEWED = "credential renewed for the same key"
RECORD_CHANGED = "KEY RECORD CHANGED"
# For the cancel command. "Recorded" is read back from the user's login server; "the
# earlier action stands" means the acting service's log lost no entry.
CANCELLED_STANDS = "cancellation recorded, earlier action stands"
CANCELLED_NOTHING_TO_UNDO = "cancellation recorded, no action existed for that id"
NOT_CANCELLED = "NOT RECORDED"
LABELS = (ACTED_REFUSED, NO_ACTION, ACTED, NO_KEY_CHANGE, ISSUED, RENEWED, RECORD_CHANGED,
          CANCELLED_STANDS, CANCELLED_NOTHING_TO_UNDO, NOT_CANCELLED)
ORG = {"alice": "orga", "assistant": "orga", "gobetween": "orgb", "service": "orgb"}


def step(stage: str, what: str, expected: str, observed: str) -> bool:
    """One row. For a request sent to the cast, ``observed`` comes from ``asked``
    and always ends in one of the three action labels; ``service_action`` repeats
    it as its own field so that no refusal has to be read out of free text."""
    ok = expected == observed
    action = next((label for label in LABELS if observed.endswith(label)),
                  "a reading of state, nothing asked")
    steps.append({"stage": stage, "step": what, "expected": expected, "observed": observed,
                  "service_action": action, "as_expected": ok})
    print(("ok   " if ok else "DIFF ") + f"{stage}: {what} -> {observed}", flush=True)
    return ok


def verdict(answer: dict) -> str:
    if answer.get("ok"):
        return "accepted"
    refused = str(answer.get("refused", answer))
    for code in ("credential_revoked", "credential_expired", "untrusted_org", "code_used",
                 "code_wrong_identity", "code_unknown", "code_expired", "recovery_required",
                 "already_enrolled", "key_reused", "request_cancelled", "replayed",
                 "status_unavailable", "not_permitted"):
        if code in refused:
            return code
    return "refused: " + refused[:120]


def asked(cast: Cast, text: str) -> str:
    """One request, and whether the acting service acted on it. Every outcome
    carries a label: "accepted, action taken", "<code>, no action", or
    "<code>, ACTION TAKEN, reply refused" (the service acted and the user's app
    then refused the reply). A refusal is never reported without one."""
    before = len(cast.actions())
    answer = cast.ask(text)
    acted = len(cast.actions()) - before
    if answer.get("ok"):
        return f"accepted, {ACTED}" if acted else "accepted, but NO ACTION RECORDED"
    return f"{verdict(answer)}, {NO_ACTION if acted == 0 else ACTED_REFUSED}"


def keys_of(cast: Cast, name: str) -> list[tuple]:
    return [(r["kid"], r["good"], r["credential"]["exp"])
            for r in cast.record(ORG[name], f"{name}@{ORG[name]}")]


def key_outcome(before: list[tuple], after: list[tuple]) -> str:
    if before == after:
        return NO_KEY_CHANGE
    if {k for k, _, _ in after} - {k for k, _, _ in before}:
        return ISSUED
    if [(k, g) for k, g, _ in before] == [(k, g) for k, g, _ in after]:
        return RENEWED
    return RECORD_CHANGED


def commanded(cast: Cast, name: str, op: str, *args: str) -> str:
    """An agent's lifecycle command, with what it did to the login server's key
    record for that agent's name. A refusal is never reported without that."""
    before = keys_of(cast, name)
    answer = cast.do(op, str(cast.state), name, *args)
    return f"{verdict(answer)}, {key_outcome(before, keys_of(cast, name))}"


def posted(cast: Cast, name: str, op: str, payload: dict) -> str:
    """A lifecycle request sent straight to the login server over TLS."""
    before = keys_of(cast, name)
    reply = cast.lifecycle_post(ORG[name], op, payload)
    try:
        error = reply.json().get("error")
    except ValueError:
        error = None
    head = f"{reply.status_code}" + (f" {error}" if error else "")
    return f"{head}, {key_outcome(before, keys_of(cast, name))}"


def lifecycle(state: Path) -> dict:
    """Default settings: status answers remembered for 10 seconds."""
    measured: dict = {}
    cast = Cast(state, start=("gobetween", "service"))
    try:
        s = str(state)
        # ---------------- enrolment
        cast.do("forget", s, "assistant")
        # No request is sent here: the assistant's server is not running yet, so a
        # refusal would be a connection failure and no evidence about credentials.
        step("enrol", "login server's record of the assistant before enrolment", "no keys",
             "no keys" if cast.record("orga", "assistant@orga") == [] else "has keys")
        code = cast.code("orga", "assistant@orga")
        step("enrol", "code presented under another name (alice)", f"code_wrong_identity, {NO_KEY_CHANGE}", commanded(cast, "alice", "enrol", code))
        step("enrol", "code presented to the other organisation's login server", f"code_unknown, {NO_KEY_CHANGE}", commanded(cast, "gobetween", "enrol", code))
        forged = enrol_request(Key(), "assistant@orga", code)
        forged["sig"] = enrol_request(Key(), "assistant@orga", code)["sig"]
        step("enrol", "request not signed by the key it names",
             f"403 bad_signature, {NO_KEY_CHANGE}", posted(cast, "assistant", "enrol", forged))
        step("enrol", "assistant enrols with the code", f"accepted, {ISSUED}",
             commanded(cast, "assistant", "enrol", code))
        step("enrol", "the same code again", f"code_used, {NO_KEY_CHANGE}",
             commanded(cast, "assistant", "enrol", code))
        cast.start("assistant")
        # ---------------- authentication
        before_first = len(cast.actions())
        out = cast.ask("Order 2 boxes of A4 paper for the Tokyo office.")
        step("authenticate", "request through the newly enrolled assistant",
             f"accepted, {ACTED}",
             f"accepted, {ACTED}" if out.get("ok") and len(cast.actions()) == before_first + 1
             else f"{verdict(out)}, " + (NO_ACTION if len(cast.actions()) == before_first
                                         else ACTED_REFUSED))
        step("authenticate", "path the user's app verified",
             "alice@orga > assistant@orga > gobetween@orgb > service@orgb",
             " > ".join(out.get("verified", {}).get("path", [])))
        step("authenticate", "evidence stored before the action", "True",
             str(out.get("verified", {}).get("audit_saved")))
        for op in ("code", "recover", "revoke"):
            step("authority", f"'{op}' asked of the login server over the network",
                 f"404 unknown operation, {NO_KEY_CHANGE}",
                 posted(cast, "service", op, {"identity": "service@orgb"}))
        # ---------------- renewal
        before = cast.record("orgb", "gobetween@orgb")[0]["credential"]
        keys_before = keys_of(cast, "gobetween")
        renewed = cast.do("renew", s, "gobetween")
        step("renew", "go-between renews", f"accepted, {RENEWED}",
             f"{verdict(renewed)}, {key_outcome(keys_before, keys_of(cast, 'gobetween'))}")
        step("renew", "same key, later expiry", "True",
             str(renewed.get("kid") == before["kid"] and renewed.get("expires", 0) > before["exp"]))
        cast.restart("gobetween")
        step("renew", "request after the go-between restarts with the renewed credential",
             f"accepted, {ACTED}", asked(cast, "Also add one stapler."))
        # ---------------- rotation, with the delay measured three times
        delays, switch = [], []
        for round_ in range(3):
            cast.ask(f"Warm-up {round_}.")  # receivers now remember the current key as good
            rotated_at = time.time()
            step("rotate", f"round {round_ + 1}: go-between rotates its key",
                 f"accepted, {ISSUED}", commanded(cast, "gobetween", "rotate"))
            acted_reply_ok, acted_reply_refused, first_refusal = 0, 0, None
            while time.time() - rotated_at < 40:
                sent_at, before = time.time(), len(cast.actions())
                answer = cast.ask(f"In flight {round_}.")
                acted = len(cast.actions()) - before
                if answer.get("ok"):
                    acted_reply_ok += 1
                elif acted:
                    acted_reply_refused += 1  # the service acted; Alice's app refused the reply
                else:
                    first_refusal = (sent_at - rotated_at, verdict(answer))
                    break
            step("rotate", f"round {round_ + 1}: requests through the old key that the "
                 "service acted on while the user's app refused the reply (a cost, counted)",
                 "counted", "counted" if acted_reply_refused >= 0 else "")
            steps[-1]["count"] = acted_reply_refused
            steps[-1]["service_action"] = ACTED_REFUSED if acted_reply_refused else NO_ACTION
            step("rotate", f"round {round_ + 1}: the first request through the old key that "
                 "was refused before the service acted", f"credential_revoked, {NO_ACTION}",
                 f"{first_refusal[1]}, {NO_ACTION}" if first_refusal
                 else "never refused before the action")
            delays.append({"seconds_until_a_request_was_refused_before_any_action":
                           round(first_refusal[0], 2) if first_refusal else None,
                           "acted_on_and_reply_accepted": acted_reply_ok,
                           "acted_on_and_reply_refused_by_the_users_app": acted_reply_refused})
            down_from = time.time()
            cast.restart("gobetween")
            answer = asked(cast, f"After switch {round_}.")
            switch.append(round(time.time() - down_from, 2))
            step("rotate", f"round {round_ + 1}: request after the restart with the new key",
                 f"accepted, {ACTED}", answer)
        measured["rotation"] = delays
        measured["restart_and_first_accepted_request_seconds"] = switch
        record = cast.record("orgb", "gobetween@orgb")
        step("rotate", "login server's record of the go-between's keys",
             "rotated, rotated, rotated, good",
             ", ".join((r["event"] or {}).get("reason") or ("good" if r["good"] else "revoked")
                       for r in record))
        step("rotate", "old keys kept on the agent's machine", "3",
             str(len(list((state / "gobetween" / "retired").iterdir()))))
        # ---------------- existing guarantees with the lifecycle on
        before_cancel = len(cast.actions())
        out = cast.ask("One box of envelopes.")
        rid = out.get("verified", {}).get("rid", "")
        acted_before = len(cast.actions())
        step("unchanged", "a request that is then cancelled is first acted on",
             f"accepted, {ACTED}",
             f"accepted, {ACTED}" if out.get("ok") and acted_before == before_cancel + 1
             else f"{verdict(out)}, {NO_ACTION}")
        done = cast.cancel(rid)  # the id goes after "--": it may begin with a hyphen
        recorded = cast.request_status("alice@orga", rid) == "cancelled"
        step("unchanged", "cancel command for that request, after its action",
             f"exit 0, {CANCELLED_STANDS}",
             f"exit {done.returncode}, " + (NOT_CANCELLED if not recorded else CANCELLED_STANDS
                                            if len(cast.actions()) == acted_before
                                            else "cancellation recorded, ACTION LOG CHANGED"))
        made_up = "-Lz_3-begins-with-a-hyphen"
        without = subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "cancel", s,
                                  made_up], capture_output=True, text=True)
        step("unchanged", "cancel command, id beginning with a hyphen, without the separator",
             f"exit 2, {NOT_CANCELLED}",
             f"exit {without.returncode}, " + (NOT_CANCELLED if cast.request_status(
                 "alice@orga", made_up) == "live" else "cancellation recorded"))
        done = cast.cancel(made_up)
        step("unchanged", "the same id after \"--\"", f"exit 0, {CANCELLED_NOTHING_TO_UNDO}",
             f"exit {done.returncode}, " + (CANCELLED_NOTHING_TO_UNDO if cast.request_status(
                 "alice@orga", made_up) == "cancelled" else NOT_CANCELLED))
        # ---------------- revocation and recovery
        before_copy = len(cast.actions())
        ok, sent = cast.ask_recorded("One more box of pens.")
        took = len(cast.actions()) - before_copy
        step("recover", "a request whose bytes the test keeps a copy of", f"accepted, {ACTED}",
             f"accepted, {ACTED}" if ok and took == 1
             else "refused, " + (NO_ACTION if took == 0 else ACTED_REFUSED))
        acted = len(cast.actions())
        recovery = cast.code("orgb", "service@orgb", "recover")
        time.sleep(11)
        step("revoke", "request after the service's keys were revoked for recovery",
             "credential_revoked, no action", asked(cast, "And a ruler."))
        plain = cast.code("orgb", "service@orgb")
        step("recover", "an ordinary enrolment code for the revoked name", f"recovery_required, {NO_KEY_CHANGE}", commanded(cast, "service", "enrol", plain))
        step("recover", "service enrols a new key with the recovery code",
             f"accepted, {ISSUED}", commanded(cast, "service", "enrol", recovery))
        for name in ("assistant", "gobetween", "service"):
            cast.restart(name)
        again = cast.post("assistant", sent[0])
        step("recover", "the copied request sent again after every server restarted",
             f"403 replayed, {NO_ACTION}",
             f"{again.status_code} " + ("replayed" if "replayed" in again.text
                                        else again.text[:80])
             + ", " + (NO_ACTION if len(cast.actions()) == acted else ACTED_REFUSED))
        step("recover", "request through the recovered service", f"accepted, {ACTED}",
             asked(cast, "And a ruler."))
        record = cast.record("orgb", "service@orgb")
        step("recover", "login server's record of the service's keys", "recovered, good",
             ", ".join((r["event"] or {}).get("reason") or ("good" if r["good"] else "revoked")
                       for r in record))
        old = next((state / "service" / "retired").iterdir())
        lost = Key.from_pem((old / "key.pem").read_bytes())
        step("recover", "the lost key asks for a renewal",
             f"403 credential_revoked, {NO_KEY_CHANGE}",
             posted(cast, "service", "renew", renew_request(lost, "service@orgb")))
        # ---------------- trust withdrawal still works
        rules = state / "service" / "rules.json"
        kept = json.loads(rules.read_text())
        rules.write_text(json.dumps({org: r for org, r in kept.items() if org != "orga"}))
        step("unchanged", "service stops trusting orga (rules file), next request",
             "untrusted_org, no action", asked(cast, "And a pencil."))
        step("unchanged", "renewal by orga's agents does not bring the trust back",
             "untrusted_org, no action", (commanded(cast, "assistant", "renew"),
                                          cast.restart("assistant"),
                                          asked(cast, "And a pencil."))[2])
        # ---------------- time of one lifecycle operation, measured at the client
        key = Key.from_pem((state / "gobetween" / "key.pem").read_bytes())
        times = []
        for _ in range(20):
            started = time.perf_counter()
            reply = cast.lifecycle_post("orgb", "renew", renew_request(key, "gobetween@orgb"))
            times.append((time.perf_counter() - started) * 1000)
            assert reply.status_code == 200, reply.text
        measured["renewal_round_trip_ms"] = {"n": 20, "median": round(statistics.median(times), 1),
                                             "min": round(min(times), 1),
                                             "max": round(max(times), 1)}
        # ---------------- last, because it revokes the go-between for good
        stale = cast.code("orgb", "gobetween@orgb")  # issued, never used
        cast.code("orgb", "gobetween@orgb", "revoke")
        step("revoke", "an unused code presented after the name was revoked",
             f"code_used, {NO_KEY_CHANGE}", commanded(cast, "gobetween", "enrol", stale))
        gone = cast.record("orgb", "gobetween@orgb")[0]["credential"]
        revived = subprocess.run([sys.executable, "-m", "nlip_trail.iam_admin", "enrol",
                                  "gobetween@orgb", gone["pub"], gone["kid"]],
                                 env=__import__("nlip_trail.deploy", fromlist=["x"]).login_env(
                                     state, "orgb"), capture_output=True, text=True)
        step("revoke", "second plan's administrator command re-enrols a revoked key",
             f"refused by the database, {NO_KEY_CHANGE}",
             f"refused by the database, {NO_KEY_CHANGE}" if revived.returncode != 0 and not any(
                 r["good"] for r in cast.record("orgb", "gobetween@orgb")) else "key revived")
        measured["commands"] = cast.commands
    finally:
        command_failures.extend(cast.failures)
        cast.stop()
    return measured


def expiry(state: Path) -> None:
    """45-second credentials. Every wait is taken from the credentials' own expiry
    times. Codes last one second for the one step that tests a code's expiry and
    ten minutes afterwards. (A first form of this stage used one-second codes
    throughout; once each command also read the key record first, the codes died
    before they were used. That run is kept under
    results/verification/2026-11-24-policy-a-r4-completion/.)"""
    parties = (("alice", "orga"), ("assistant", "orga"), ("gobetween", "orgb"),
               ("service", "orgb"))
    last_expiry = max(credential_expiry(state, name) for name, _ in parties)
    cast = Cast(state)
    try:
        s = str(state)
        step("expire", "request with fresh 45-second credentials", f"accepted, {ACTED}",
             asked(cast, "Order 1 box of pens."))
        late = cast.code("orgb", "service@orgb")  # an ordinary code: nothing is revoked
        time.sleep(1.3)
        step("expire", "a one-second code presented after 1.3 seconds",
             f"code_expired, {NO_KEY_CHANGE}", commanded(cast, "service", "enrol", late))
        set_code_seconds(state, 600.0)
        wait_until(last_expiry + 0.5)
        step("expire", "request after every credential's 45 seconds have passed",
             "credential_expired, no action", asked(cast, "Also add one stapler."))
        step("expire", "renewal asked with an expired credential",
             f"credential_expired, {NO_KEY_CHANGE}", commanded(cast, "assistant", "renew"))
        # Policy 2: expired, never revoked, so each party enrols again with an ordinary code.
        for name, org in parties:
            step("expire", f"{name} enrols again with an ordinary code", f"accepted, {ISSUED}",
                 commanded(cast, name, "enrol", cast.code(org, f"{name}@{org}")))
        for name in ("assistant", "gobetween", "service"):
            cast.restart(name)
        step("expire", "request after all four enrolled again", f"accepted, {ACTED}",
             asked(cast, "Also add one stapler."))
        record = cast.record("orga", "assistant@orga")
        step("expire", "login server's record of the assistant's keys", "expired, good",
             ", ".join((r["event"] or {}).get("reason") or ("good" if r["good"] else "revoked")
                       for r in record))
        cast.code("orgb", "gobetween@orgb", "revoke")
        wait_until(credential_expiry(state, "gobetween") + 0.5)  # revoked, and now expired too
        step("expire", "revoked and expired name uses an ordinary code",
             f"recovery_required, {NO_KEY_CHANGE}",
             commanded(cast, "gobetween", "enrol", cast.code("orgb", "gobetween@orgb")))
    finally:
        command_failures.extend(cast.failures)
        cast.stop()


def lost_reply(state: Path) -> None:
    """Codex's finding R1. The request really reaches the login server and is
    really committed; this script discards the answer, which leaves the agent's
    files as a lost reply would. The retry is the real command."""
    from nlip_trail import deploy
    from nlip_trail.lifecycle import rotate_request

    cast = Cast(state, start=("gobetween", "service"))
    try:
        s = str(state)
        cast.do("forget", s, "assistant")
        code = cast.code("orga", "assistant@orga")
        key = Key()
        deploy._write_private(state / "assistant" / "pending-key.pem", key.to_pem())  # noqa: SLF001
        step("lost reply", "enrolment reaches the login server; the reply is discarded",
             f"200, {ISSUED}", posted(cast, "assistant", "enrol",
                                      enrol_request(key, "assistant@orga", code)))
        keys_before = keys_of(cast, "assistant")
        retry = cast.do("enrol", s, "assistant", code)
        step("lost reply", "the agent's retry installs the key that was already issued",
             f"same key, {NO_KEY_CHANGE}",
             ("same key" if retry.get("ok") is True and retry.get("kid") == key.kid
              else "DIFFERENT KEY OR REFUSED") + ", "
             + key_outcome(keys_before, keys_of(cast, "assistant")))
        step("lost reply", "keys the login server holds for the assistant", "1",
             str(len(cast.record("orga", "assistant@orga"))))
        cast.start("assistant")
        step("lost reply", "request through the assistant", f"accepted, {ACTED}",
             asked(cast, "Order 1 box of pens."))
        old = Key.from_pem((state / "gobetween" / "key.pem").read_bytes())
        new = Key()
        deploy._write_private(state / "gobetween" / "pending-key.pem", new.to_pem())  # noqa: SLF001
        step("lost reply", "rotation reaches the login server; the reply is discarded",
             f"200, {ISSUED}", posted(cast, "gobetween", "rotate",
                                      rotate_request(old, new, "gobetween@orgb")))
        keys_before = keys_of(cast, "gobetween")
        retry = cast.do("rotate", s, "gobetween")
        step("lost reply", "the agent's retry installs the new key that was already issued",
             f"same key, {NO_KEY_CHANGE}",
             ("same key" if retry.get("ok") is True and retry.get("kid") == new.kid
              else "DIFFERENT KEY OR REFUSED") + ", "
             + key_outcome(keys_before, keys_of(cast, "gobetween")))
        record = cast.record("orgb", "gobetween@orgb")
        step("lost reply", "login server's record of the go-between's keys", "rotated, good",
             ", ".join((r["event"] or {}).get("reason") or ("good" if r["good"] else "revoked")
                       for r in record))
        cast.restart("gobetween")
        step("lost reply", "request through the go-between's new key", f"accepted, {ACTED}",
             asked(cast, "Also add one stapler."))
        # ---- Codex's finding R4: the agent's process dies while installing an issued
        # key. Each first attempt and each retry is its own process.
        for fault, op, name, what in (
                ("write credential", "rotate", "assistant", "rotation"),
                ("write key", "rotate", "gobetween", "rotation"),
                ("clear pending", "enrol", "service", "recovery")):
            extra = ()
            if what == "recovery":
                extra = (cast.code("orgb", "service@orgb", "recover"),)
            before = keys_of(cast, name)
            first = cast.interrupted(fault, op, name, *extra)
            issued = keys_of(cast, name)
            step("interrupted", f"{what} by {name}: process stopped at '{fault}' after the "
                 "login server answered", f"process failed, {ISSUED}",
                 ("process failed" if first.returncode != 0 else "PROCESS DID NOT FAIL") + ", "
                 + key_outcome(before, issued))
            pending = state / name / "pending-key.pem"
            new_kid = [k for k, good, _ in issued if good][-1] if issued else ""
            step("interrupted", f"{what} by {name}: pending key still on disk and is the "
                 "issued one", "True",
                 str(pending.exists() and Key.from_pem(pending.read_bytes()).kid == new_kid))
            retry = cast.do(op, s, name, *extra)
            installed = (state / name / "key.pem").exists() and Key.from_pem(
                (state / name / "key.pem").read_bytes()).kid == new_kid and json.loads(
                (state / name / "cred.json").read_text()).get("kid") == new_kid
            step("interrupted", f"{what} by {name}: a new process retries",
                 f"same key and its credential installed, pending files gone, {NO_KEY_CHANGE}",
                 ("same key and its credential installed" if retry.get("ok") is True
                  and retry.get("kid") == new_kid and installed else "NOT INSTALLED")
                 + (", pending files gone" if not pending.exists()
                    and not (state / name / "pending-request.json").exists()
                    else ", PENDING FILES LEFT") + ", "
                 + key_outcome(issued, keys_of(cast, name)))
        # ---- Codex's findings of 24 November: a write cut short after 25 bytes.
        before = keys_of(cast, "assistant")
        first = cast.interrupted("pending key partial", "rotate", "assistant")
        pending = state / "assistant" / "pending-key.pem"
        step("cut short", "rotation by assistant: process stopped 25 bytes into creating "
             "the pending key", f"process failed, {NO_KEY_CHANGE}",
             ("process failed" if first.returncode != 0 else "PROCESS DID NOT FAIL") + ", "
             + key_outcome(before, keys_of(cast, "assistant")))
        step("cut short", "rotation by assistant: no half-written pending key was left",
             "True", str(not pending.exists()))
        step("cut short", "rotation by assistant: a new process retries",
             f"accepted, {ISSUED}", commanded(cast, "assistant", "rotate"))
        for fault, op, name, what in (
                ("retire key partial", "rotate", "gobetween", "rotation"),
                ("retire credential partial", "enrol", "service", "recovery")):
            extra = (cast.code("orgb", "service@orgb", "recover"),) if what == "recovery" else ()
            old_kid = Key.from_pem((state / name / "key.pem").read_bytes()).kid
            before = keys_of(cast, name)
            first = cast.interrupted(fault, op, name, *extra)
            issued = keys_of(cast, name)
            new_kid = [k for k, good, _ in issued if good][-1] if issued else ""
            pending = state / name / "pending-key.pem"
            step("cut short", f"{what} by {name}: process stopped 25 bytes into "
                 f"'{fault}', after the login server answered", f"process failed, {ISSUED}",
                 ("process failed" if first.returncode != 0 else "PROCESS DID NOT FAIL") + ", "
                 + key_outcome(before, issued))
            step("cut short", f"{what} by {name}: pending key still on disk and is the "
                 "issued one", "True",
                 str(pending.exists() and Key.from_pem(pending.read_bytes()).kid == new_kid))
            retry = cast.do(op, s, name, *extra)
            installed = (state / name / "key.pem").exists() and Key.from_pem(
                (state / name / "key.pem").read_bytes()).kid == new_kid and json.loads(
                (state / name / "cred.json").read_text()).get("kid") == new_kid
            step("cut short", f"{what} by {name}: a new process retries",
                 f"same key and its credential installed, pending files gone, {NO_KEY_CHANGE}",
                 ("same key and its credential installed" if retry.get("ok") is True
                  and retry.get("kid") == new_kid and installed else "NOT INSTALLED")
                 + (", pending files gone" if not pending.exists() else ", PENDING FILES LEFT")
                 + ", " + key_outcome(issued, keys_of(cast, name)))
            archive = state / name / "retired" / old_kid[:16]
            try:
                whole = (Key.from_pem((archive / "key.pem").read_bytes()).kid == old_kid
                         and json.loads((archive / "cred.json").read_text()).get("kid") == old_kid)
            except (OSError, ValueError):
                whole = False
            step("cut short", f"{what} by {name}: old key archived with its own credential",
                 "True", str(whole))
            step("cut short", f"{what} by {name}: old key at the login server",
                 "revoked", "revoked" if not [g for k, g, _ in keys_of(cast, name)
                                              if k == old_kid][0] else "STILL GOOD")
        for name in ("assistant", "gobetween", "service"):
            cast.restart(name)
        time.sleep(11)  # the revoked keys' remembered status is gone
        step("interrupted", "request through all three re-keyed parties",
             f"accepted, {ACTED}", asked(cast, "And one hole punch."))
    finally:
        command_failures.extend(cast.failures)
        cast.stop()


def main() -> int:
    began = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        provision(Path(tmp) / "a")
        measured = lifecycle(Path(tmp) / "a")
        provision(Path(tmp) / "b", credential_seconds=45.0, code_seconds=1.0)
        expiry(Path(tmp) / "b")
        provision(Path(tmp) / "c")
        lost_reply(Path(tmp) / "c")
    different = [s for s in steps if not s["as_expected"]]
    record = {"date_utc": began.isoformat(timespec="seconds"),
              "python": platform.python_version(), "machine": platform.machine(),
              "system": platform.platform(),
              "command": ".venv/bin/python src/evaluation/run_third_plan.py",
              "setting": "seven processes on one machine over TLS on localhost: two login "
                         "servers (nlip-iam 7b9fa9c with the agent-key and lifecycle apps), "
                         "assistant, go-between, acting service, and Alice's app per request; "
                         "scripted rewrites, no AI model; status answers remembered 10 seconds",
              "source_sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in SOURCE},
              "command_failures": command_failures,
              "steps": steps, "steps_total": len(steps),
              "steps_not_as_expected": len(different), "measured": measured}
    OUT.with_suffix(".json").write_text(json.dumps(record, indent=1))
    lines = ["# Third-plan results: key lifecycle across two organisations", "",
             f"Generated by `src/evaluation/run_third_plan.py` on {began:%Y-%m-%d %H:%M} UTC, "
             f"Python {record['python']}, {record['machine']}. No AI model.", "",
             record["setting"][0].upper() + record["setting"][1:] + ".", "",
             f"{len(steps)} steps, {len(different)} not as expected. Expectations were written "
             "in the script before it ran.", "",
             "Every request sent to the cast is labelled in the last column: `action taken`, "
             "`no action`, or `ACTION TAKEN, reply refused` (the service acted and the "
             "user's app then refused the reply). A request counts as acted on when the "
             "acting service's own log gained an entry.", "",
             "Every command to a login server is labelled by what it did to that server's "
             "record of the name's keys, read before and after: `no key or credential "
             "changed`, `credential issued for a new key`, or `credential renewed for the "
             "same key`. The record read is key ids, good or not, and each credential's "
             "expiry. The login server's tables of codes and of used requests were not "
             "read, so a refused command is not claimed to have left those untouched.", "",
             "| Requests | Count |", "| --- | --- |",
             *[f"| {label} | {sum(1 for s in steps if s['service_action'] == label and 'count' not in s)} |"
               for label in (ACTED, NO_ACTION, ACTED_REFUSED)],
             f"| requests acted on through a rotated key with the reply refused (counted "
             f"in the rotation rows) | {sum(s.get('count', 0) for s in steps)} |", "",
             *[f"| login-server commands: {label} | {sum(1 for s in steps if s['service_action'] == label)} |"
               for label in (NO_KEY_CHANGE, ISSUED, RENEWED, RECORD_CHANGED)], "",
             "| Stage | Step | Expected | Observed | Effect |",
             "| --- | --- | --- | --- | --- |"]
    lines += [f"| {s['stage']} | {s['step']} | {s['expected']} | "
              f"{s['observed'] if s['as_expected'] else '**' + s['observed'] + '**'}"
              f"{' (' + str(s['count']) + ')' if 'count' in s else ''} | "
              f"{s['service_action']} |"
              for s in steps]
    rotation = measured.get("rotation", [])
    lines += ["", "## Cost of the hard cut-over at rotation", "",
              "The go-between kept running with its old key after rotating, and Alice's app "
              "sent one request after another, each from a new process. The parties that stay "
              "running remember a status answer for 10 seconds. Alice's app starts with no "
              "memory, so it asks afresh when the reply comes back.", "",
              "| Round | Acted on, reply accepted | Acted on by the service, reply refused by "
              "the user's app | Seconds from rotation to the first request refused before any "
              "action | Seconds to restart with the new key and get a request accepted |",
              "| --- | --- | --- | --- | --- |"]
    lines += [f"| {i + 1} | {r['acted_on_and_reply_accepted']} | "
              f"{r['acted_on_and_reply_refused_by_the_users_app']} | "
              f"{r['seconds_until_a_request_was_refused_before_any_action']} | "
              f"{measured['restart_and_first_accepted_request_seconds'][i]} |"
              for i, r in enumerate(rotation)]
    renewal = measured.get("renewal_round_trip_ms", {})
    lines += ["", "Each request is a new process for Alice's app, about one second each, so the "
              "counts are at that pace and are not rates. In the third column the action "
              "happened and the user's app then refused the reply: that is the status delay "
              "of the second plan (rule 8), seen from the user's side. A request in the "
              "fourth column was not acted on and has to be sent again.", "",
              "## Time of one renewal", "",
              f"Round trip measured at the client over TLS, n = {renewal.get('n')}: median "
              f"{renewal.get('median')} ms, range {renewal.get('min')} to {renewal.get('max')} ms. "
              "One machine, one run.", "",
              "## Limits of this run", "",
              "- One machine; the two organisations are two login servers and two sets of "
              "processes on localhost, not two networks.",
              "- A running agent reads its key at start, so each agent was restarted after "
              "enrolment or rotation. Switching keys without a restart was not built.",
              "- A login server's own key was not rotated or recovered (policy 6).",
              "- The enrolment code is a secret anyone holding it can use for its lifetime.",
              "- Selective disclosure (privacy mode) was not run with the lifecycle on in "
              "this script.",
              "- Conversation tokens are tied to a name, not to a key; they are not dropped "
              "when a key is replaced. Every message still has to prove its key.",
              "- The interrupted and cut-short steps stop a process with an error at one "
              "file step, in the second case after 25 bytes were written. A power cut at "
              "an arbitrary moment was not tried.",
              "- A pending key that was complete and is damaged afterwards by something "
              "else is kept aside, not recovered. If it had been issued, only the "
              "administrator's recovery helps.",
              "- `python -m nlip_trail.deploy cancel STATE -- RID`: the request id goes "
              "after `--`. Without it, an id beginning with a hyphen stops the command.",
              ""]
    OUT.with_suffix(".md").write_text("\n".join(lines))
    if len(sys.argv) > 1:
        keep = ROOT / "results" / "verification" / sys.argv[1]
        keep.mkdir(parents=True, exist_ok=True)
        for suffix in (".md", ".json"):
            (keep / ("third_plan" + suffix)).write_bytes(OUT.with_suffix(suffix).read_bytes())
    print(f"wrote {OUT}.md and .json; {len(different)} step(s) not as expected")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
