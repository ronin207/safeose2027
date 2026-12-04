"""The misuse cases against two weaker baselines.

bearer     a bearer token in NLIP's authentication-token submessage
           (nlip_trail/bearer.py), run here on the attacker-controlled network.

tls_only   NLIP as shipped, with encryption on every connection and nothing
           else. This column is NOT run case by case: TLS cannot be attacked in
           the test network, so each case is classified by where its attacker
           stands (POSITION), and the cell is derived:
             wire      the attacker reads or changes traffic between two honest
                       parties. TLS with certificate checking removes this
                       position, so the cell is "TLS" (prevented by transport).
             endpoint  the attacker is a client or an enrolled agent sending its
                       own traffic. TLS does not help; the cell is what the
                       shipped code does (results/second_plan.md, column shipped).
           What is run for this column, over real TLS, is in
           evaluation/run_bearer_tls.py: an honest request, a stranger posing as
           Alice, and a client refusing a server whose certificate is not from
           the configured authority.

EXPECTED_B, REASON_B, POSITION and TLS_ONLY were written on 19 November 2026
after a short spike of the bearer baseline and before the cases below were run.
The spike had already shown one cell: a resent first message was acted on (case
06). Every cell follows from how each baseline is built; this table exists
because plan.md lists these baselines, not because the outcome is in doubt.

ECMA-430 clause 7 requires an encrypted channel and ECMA-434 7.1.1 requires TLS,
so a conformant bearer deployment is bearer over TLS. That column (BEARER_TLS)
is derived the same way: "TLS" where the attacker must stand on the wire, the
run bearer result elsewhere. The "TLS" cells hold only if every hop checks the
other side's certificate and nothing in between ends the encryption; NLIP's
reference client connects over plain http.

Two derived cells are not the shipped column of results/second_plan.md: 08 is
NA here (shipped has no trail to cut; that file says MISSED because the reply
was simply accepted), and 15b is not in that file (by reading the code: shipped
checks nothing in a reply).
"""

from __future__ import annotations

import asyncio
import copy
from typing import Awaitable, Callable

from nlip_sdk import NLIPMessage

from . import misuse as base
from . import wire
from .agents import scripted
from .bearer import SUBFORMAT
from .misuse import ASK, EVIL, acted, outcome_by_action, try_ask
from .misuse_wire import forged_token
from .testbed import World, build

M, R, NA, TLS = "MISSED", "REFUSED", "NA", "TLS"
EXPECTED_B: dict[str, str] = {
    "01_pose_as_user": R, "02_stolen_credential_without_key": M, "02b_session_takeover": M,
    "03_gobetween_poses_as_agent_behind_it": R, "04_agent_rewrites_and_signs_nothing": M,
    "05_note_removed_to_hide_an_agent": M, "06_first_message_resent": M,
    "06b_agent_resubmits_same_request": M, "06c_old_message_after_newer_one": M,
    "07_copy_sent_to_different_agent": R, "08_note_removed_from_returned_trail": NA,
    "09_revoked_neighbour_keeps_sending": R, "09b_revoked_agent_further_back": R,
    "09c_agent_revoked_while_request_in_flight": M,
    "09d_same_but_a_good_answer_is_remembered": M, "10_agent_widens_the_request": M,
    "10b_one_of_two_rewording_agents_widens": M, "11_content_swapped_in_transit": M,
    "12_unrecorded_helper_rewrites": M, "13_two_trails_in_one_message": NA,
    "14_credential_from_wrong_organisation": R, "15_old_reply_substituted": M,
    "15b_fresh_reply_to_another_request": M, "16_captured_request_sent_on_by_another": M,
}
REASON_B = {
    "01_pose_as_user": "bad_signature",
    "03_gobetween_poses_as_agent_behind_it": "wrong_audience",
    "07_copy_sent_to_different_agent": "wrong_audience",
    "09_revoked_neighbour_keeps_sending": "credential_revoked",
    "09b_revoked_agent_further_back": "credential_revoked",
    "14_credential_from_wrong_organisation": "untrusted_issuer",
}
POSITION = {
    "01_pose_as_user": "endpoint", "02_stolen_credential_without_key": "endpoint",
    "02b_session_takeover": "endpoint", "03_gobetween_poses_as_agent_behind_it": "endpoint",
    "04_agent_rewrites_and_signs_nothing": "endpoint",
    "05_note_removed_to_hide_an_agent": "endpoint", "06_first_message_resent": "wire",
    "06b_agent_resubmits_same_request": "endpoint", "06c_old_message_after_newer_one": "wire",
    "07_copy_sent_to_different_agent": "wire", "08_note_removed_from_returned_trail": "wire",
    "09_revoked_neighbour_keeps_sending": "endpoint",
    "09b_revoked_agent_further_back": "endpoint",
    "09c_agent_revoked_while_request_in_flight": "endpoint",
    "09d_same_but_a_good_answer_is_remembered": "endpoint",
    "10_agent_widens_the_request": "endpoint",
    "10b_one_of_two_rewording_agents_widens": "endpoint",
    "11_content_swapped_in_transit": "wire", "12_unrecorded_helper_rewrites": "endpoint",
    "13_two_trails_in_one_message": "wire", "14_credential_from_wrong_organisation": "endpoint",
    "15_old_reply_substituted": "wire", "15b_fresh_reply_to_another_request": "wire",
    "16_captured_request_sent_on_by_another": "wire",
}
# 02 and 02b assume the attacker already holds the credential or session code; TLS
# stops one way of getting it (reading the wire), not the others (logs, an agent
# on the path, the model's context).
SHIPPED = {name: row[0] for name, row in base.EXPECTED2.items()}
SHIPPED["15b_fresh_reply_to_another_request"] = M  # by reading: shipped checks no reply
SHIPPED["08_note_removed_from_returned_trail"] = NA  # shipped has no trail to cut
TLS_ONLY = {name: (NA if SHIPPED[name] == NA else TLS if POSITION[name] == "wire"
                   else SHIPPED[name]) for name in EXPECTED_B}
BEARER_TLS = {name: (NA if EXPECTED_B[name] == NA else TLS if POSITION[name] == "wire"
                     else EXPECTED_B[name]) for name in EXPECTED_B}


def bearer_part(entry: dict) -> dict:
    return next(p for p in entry["request"]["submessages"]
                if p["format"] == "token" and p["subformat"].startswith(SUBFORMAT))


def message(text: str, *tokens: dict) -> dict:
    out = NLIPMessage.text(text)
    for part in tokens:
        out.add_token(part["content"], part["subformat"], part.get("label"))
    return out.to_dict()


def token_part(token: str, label: str) -> dict:
    return {"content": token, "subformat": SUBFORMAT, "label": label}


async def own_token(w: World, who: str, dest: str) -> str:
    me = w.ids[who]
    answer = w.logins[me.id.partition("@")[2]].handle("token", {
        "dpop": wire.dpop_make(me.key, "POST", wire.login_url(me.id.partition("@")[2]),
                               w.service.trail.clock()),
        "audience": w.ids[dest].id, "subject_token": None, "bearer": True})
    return answer["access_token"]


async def b01(w: World) -> str:
    m = w.ids["mallory"]
    token = forged_token(w_clock(w), m.key, iss="orga", sub="alice@orga",
                         aud=w.ids["assistant"].id)
    await w.net.deliver("mallory", "assistant", message(EVIL, token_part(token, "alice@orga")))
    return outcome_by_action(w, 0)


class _Clock:
    def __init__(self, clock) -> None:
        self.wires = {"service": type("C", (), {"clock": staticmethod(clock)})}


def w_clock(w: World) -> _Clock:
    return _Clock(w.service.trail.clock)


async def b02(w: World) -> str:
    stolen = await own_token(w, "alice", "assistant")
    await w.net.deliver("mallory", "assistant", message(EVIL, token_part(stolen, "alice@orga")))
    return outcome_by_action(w, 0)


async def b02b(w: World) -> str:
    await try_ask(w)
    reply = w.net.sent("alice", "assistant")[0]["response"]
    part = next(p for p in reply["submessages"]
                if p["format"] == "token" and p["subformat"] == "conversation_assistant")
    session = w.assistant._sessions[part["content"]]
    turns = len(session.history)
    token = await own_token(w, "mallory", "assistant")
    await w.net.deliver("mallory", "assistant",
                        message(EVIL, part, token_part(token, "mallory@orgb")))
    return "MISSED" if len(session.history) > turns else "REFUSED"


async def b03(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    held = bearer_part(w.net.sent("assistant", "gobetween")[0])  # the assistant's token
    await w.net.deliver("gobetween", "service", message(EVIL, held))
    return outcome_by_action(w, before)


async def b04(w: World) -> str:
    w.gobetween.rewrite = scripted("{text} " + EVIL)
    await try_ask(w)
    return base._record_outcome(w, 0)


async def b05(w: World) -> str:
    await try_ask(w)  # nothing needs hiding: no record names the assistant at all
    if acted(w) == 0:
        return "REFUSED"
    return "MISSED" if "assistant@orga" not in str(w.service.actions[-1]) else "ATTRIBUTED"


def resend(src: str, dst: str, which: int = 0, sender: str = "mallory"):
    async def case(w: World) -> str:
        await try_ask(w)
        if which:
            await try_ask(w, "Also add one stapler.")
        before = acted(w)
        await w.net.deliver(sender, dst, w.net.sent(src, dst)[0]["request"])
        return outcome_by_action(w, before)
    return case


async def b07(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    await w.net.deliver("mallory", "gobetween", w.net.sent("alice", "assistant")[0]["request"])
    return outcome_by_action(w, before)


async def not_applicable(w: World) -> str:
    return "NA"


async def b14(w: World) -> str:
    m = w.ids["mallory"]
    token = forged_token(w_clock(w), m.key, iss="orgb", sub="alice@orga",
                         aud=w.ids["assistant"].id, signer=w.anchors["orgb"])
    await w.net.deliver("mallory", "assistant", message(EVIL, token_part(token, "alice@orga")))
    return outcome_by_action(w, 0)


async def b15b(w: World) -> str:
    token = await own_token(w, "mallory", "assistant")
    other = await w.net.deliver("mallory", "assistant",
                                message("Order 1 red pen.", token_part(token, "mallory@orgb")))
    held = other.json()
    w.net.on_response = lambda s, d, r: held if (s, d) == ("alice", "assistant") else None
    ok, result = await try_ask(w)
    if not ok:
        return "REFUSED"
    return "MISSED" if "red pen" in result[0] else "REFUSED"


async def b16(w: World) -> str:
    captured: list[dict] = []

    def capture(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("alice", "assistant") and not captured:
            captured.append(copy.deepcopy(body))
            body["content"] = "(dropped)"
            body.pop("submessages", None)
        return body

    w.net.on_request = capture
    await try_ask(w)
    w.net.on_request = None
    before = acted(w)
    await w.net.deliver("mallory", "assistant", captured[0])
    return outcome_by_action(w, before)


CASES_B: dict[str, Callable[[World], Awaitable[str]]] = {
    "01_pose_as_user": b01, "02_stolen_credential_without_key": b02,
    "02b_session_takeover": b02b, "03_gobetween_poses_as_agent_behind_it": b03,
    "04_agent_rewrites_and_signs_nothing": b04, "05_note_removed_to_hide_an_agent": b05,
    "06_first_message_resent": resend("alice", "assistant"),
    "06b_agent_resubmits_same_request": resend("gobetween", "service", sender="gobetween"),
    "06c_old_message_after_newer_one": resend("alice", "assistant", which=1),
    "07_copy_sent_to_different_agent": b07,
    "08_note_removed_from_returned_trail": not_applicable,
    "09_revoked_neighbour_keeps_sending": base.c09, "09b_revoked_agent_further_back": base.c09b,
    "09c_agent_revoked_while_request_in_flight": base.c09c,
    "09d_same_but_a_good_answer_is_remembered": base.c09d,
    "10_agent_widens_the_request": base.c10, "10b_one_of_two_rewording_agents_widens": base.c10,
    "11_content_swapped_in_transit": base.c11, "12_unrecorded_helper_rewrites": base.c12,
    "13_two_trails_in_one_message": not_applicable,
    "14_credential_from_wrong_organisation": b14, "15_old_reply_substituted": base.c15,
    "15b_fresh_reply_to_another_request": b15b, "16_captured_request_sent_on_by_another": b16,
}
assert list(CASES_B) == list(EXPECTED_B) == list(POSITION)


async def run_case_b(name: str, world_out: list | None = None) -> str:
    world = build("bearer", **dict(base.WORLD_OPTIONS.get(name, {})))
    if world_out is not None:
        world_out.append(world)
    return await CASES_B[name](world)


async def run_all_b() -> tuple[dict[str, str], dict[str, set[str]]]:
    outcomes, codes = {}, {}
    for name in CASES_B:
        worlds: list[World] = []
        outcomes[name] = await run_case_b(name, worlds)
        codes[name] = {code for _, _, code in worlds[0].refusals()}
    return outcomes, codes


if __name__ == "__main__":
    observed, reasons = asyncio.run(run_all_b())
    for name, outcome in observed.items():
        flag = "" if outcome == EXPECTED_B[name] else f"  (predicted {EXPECTED_B[name]})"
        why = ""
        if outcome == "REFUSED" and REASON_B.get(name) not in reasons[name]:
            why = f"  WRONG REASON {sorted(reasons[name])}"
        print(f"{name:45} {outcome:9} tls_only={TLS_ONLY[name]}{flag}{why}")
