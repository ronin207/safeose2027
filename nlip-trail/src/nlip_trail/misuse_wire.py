"""The misuse cases against the guidelines baseline (nlip_trail/wire.py).

Columns:
  wire+bind  our selected guidelines profile: DPoP-bound tokens by token exchange with
             an actor claim, detached JWS on every message, replay memory, and
             each conversation token bound to the sender it was given to (line
             202). The binding needs the server wrapper to read the NLIP
             message body as well as the headers.
  wire       the same with the line-202 binding left out: what a deployment gets
             if it protects only the HTTP layer

Each case is the same misuse as in nlip_trail/misuse.py, restated for a design
whose credentials are HTTP headers. Where a case cannot be posed (there is no
trail to remove a note from) the cell is NA.

Scoring here observes the acting service's local action record, not disclosed
external audit logs. In particular MISSED for rewrites/widening does not establish
that the baseline lacks later attribution. See evaluation/run_audit_comparison.py
for verification with the same parties' retained evidence disclosed to an auditor.

EXPECTED_W and REASON_W were written on 19 November 2026 after the two-case
spike (honest request accepted; resent request refused) and before any case
below was run. Most cells follow from how the baseline is built. Cells this
table predicts to differ from the strengthened token chain (``actor``):
06b MISSED here, because nothing in the guidelines stops a second exchange of
the same subject token; 02b MISSED without the session binding.

15b was added on 19 November 2026 after a review pointed out that case 15 only
covers a reply the client has already seen. Its prediction (MISSED in both
columns: the reply signature is not tied to the request) was written before it
was run. Our own design ties a reply to its request (``reply_to`` in the proof,
checked in ``TrailExtension._client_ingress``); 15b has not been run against it.

Not run against this baseline: the four collusion cases (K1 to K4).

A third column, ``wire9421``, was added on 20 November 2026 to follow plan.md,
which names RFC 9421 for signed requests: the same as ``wire+bind`` with the
detached JWS replaced by HTTP Message Signatures. Its prediction was written
before it was run: identical to ``wire+bind`` except 15b, REFUSED, because the
reply's signature covers the digest of the request it answers. The reason code
for 15 and 15b in that column is ``message_altered`` (the signature fails
before the replay memory is consulted).
"""

from __future__ import annotations

import asyncio
import copy
import secrets
from typing import Any, Awaitable, Callable

from nlip_sdk import NLIPMessage

from . import misuse as base
from . import wire
from .misuse import ASK, EVIL, acted, outcome_by_action, revoke, try_ask
from .testbed import World, build

CONFIGS_W = ("wire", "wire+bind", "wire9421")
M, R, A, NA = "MISSED", "REFUSED", "ATTRIBUTED", "NA"
EXPECTED_W: dict[str, tuple[str, ...]] = {
    "01_pose_as_user":                           (R, R),
    "02_stolen_credential_without_key":          (R, R),
    "02b_session_takeover":                      (M, R),
    "03_gobetween_poses_as_agent_behind_it":     (R, R),
    "04_agent_rewrites_and_signs_nothing":       (M, M),
    "05_note_removed_to_hide_an_agent":          (A, A),
    "06_first_message_resent":                   (R, R),
    "06b_agent_resubmits_same_request":          (M, M),
    "06c_old_message_after_newer_one":           (R, R),
    "07_copy_sent_to_different_agent":           (R, R),
    "08_note_removed_from_returned_trail":       (NA, NA),
    "09_revoked_neighbour_keeps_sending":        (R, R),
    "09b_revoked_agent_further_back":            (R, R),
    "09c_agent_revoked_while_request_in_flight": (M, M),
    "09d_same_but_a_good_answer_is_remembered":  (M, M),
    "10_agent_widens_the_request":               (M, M),
    "10b_one_of_two_rewording_agents_widens":    (M, M),
    "11_content_swapped_in_transit":             (R, R),
    "12_unrecorded_helper_rewrites":             (M, M),
    "13_two_trails_in_one_message":              (NA, NA),
    "14_credential_from_wrong_organisation":     (R, R),
    "15_old_reply_substituted":                  (R, R),
    "15b_fresh_reply_to_another_request":        (M, M),
    "16_captured_request_sent_on_by_another":    (R, R),
}
EXPECTED_W = {name: (*row, R if name.startswith("15b") else row[1])
              for name, row in EXPECTED_W.items()}
REASON_9421 = {"15_old_reply_substituted": "message_altered",
               "15b_fresh_reply_to_another_request": "message_altered"}
# The refusal code a REFUSED cell must show; any other code means the attack
# message was broken, not that the check works.
REASON_W = {
    "01_pose_as_user": "bad_signature", "02_stolen_credential_without_key": "wrong_sender",
    "02b_session_takeover": "session_not_yours",
    "03_gobetween_poses_as_agent_behind_it": "bad_signature",
    "06_first_message_resent": "replayed", "06c_old_message_after_newer_one": "replayed",
    "07_copy_sent_to_different_agent": "wrong_audience",
    "09_revoked_neighbour_keeps_sending": "credential_revoked",
    "09b_revoked_agent_further_back": "credential_revoked",
    "11_content_swapped_in_transit": "message_altered",
    "14_credential_from_wrong_organisation": "untrusted_issuer",
    "15_old_reply_substituted": "replayed",
    "16_captured_request_sent_on_by_another": "wrong_sender",
}


# ---------------------------------------------------------------- helpers

def mallory(w: World) -> wire.WireAuth:
    """Mallory's own honest client: an enrolled OrgB identity that misbehaves."""
    me = w.ids["mallory"]
    return wire.WireAuth(me=me.id, key=me.key, peers={n: i.id for n, i in w.ids.items()},
                         endpoint="https://mallory.test/nlip", logins=list(w.anchors),
                         ask=w.loginnet.call)


async def send(w: World, src: str, dest: str, token: str, text: str, *, key: Any,
               tokens: list[dict] = ()) -> Any:
    """A request built by hand: this token, signed with this key."""
    message = NLIPMessage.text(text)
    for part in tokens:
        message.add_token(part["content"], part["subformat"], part.get("label"))
    body = message.to_dict()
    target = w.wires[dest]
    headers = target.headers(token, target.endpoint, wire.encode(body), key=key)
    return await w.net.deliver(src, dest, body, headers)


def forged_token(w: World, key: Any, *, iss: str, sub: str, aud: str, act: list[str] = (),
                 signer: Any = None) -> str:
    now = w.wires["service"].clock()
    claims: dict = {"iss": iss, "sub": sub, "aud": aud, "iat": int(now), "exp": int(now + 600),
                    "jti": secrets.token_urlsafe(16),
                    "cnf": {"jkt": wire.jkt_of(wire.jwk_of(key.pub))}}
    nested = None
    for actor in act:
        nested = {"sub": actor, **({"act": nested} if nested else {})}
    if nested:
        claims["act"] = nested
    signer = signer or key
    return wire.jwt_make(signer, {"typ": "at+jwt", "kid": signer.kid}, claims)


def insider_gobetween(w: World, text: Callable[[str], str], own_token: bool = False) -> None:
    """The go-between's forwarding replaced by code that holds its real key."""
    gb = w.wires["gobetween"]

    async def handle(message: NLIPMessage, session: Any) -> NLIPMessage:
        received = message.extract_text(language=None) or ""
        subject = None if own_token else wire.CURRENT.get().token
        token = await gb.token_for(w.ids["service"].id, subject)
        response = await send(w, "gobetween", "service", token, text(received), key=gb.key)
        return NLIPMessage.text("ok" if response.status_code == 200 else "refused downstream")

    w.gobetween.handle = handle  # type: ignore[method-assign]


def token_in(entry: dict) -> str:
    return entry["headers"][wire.H_AUTH].partition(" ")[2]


# ---------------------------------------------------------------- cases

async def w01(w: World) -> str:
    m = w.ids["mallory"]
    token = forged_token(w, m.key, iss="orga", sub="alice@orga", aud=w.ids["assistant"].id)
    await send(w, "mallory", "assistant", token, EVIL, key=m.key)
    return outcome_by_action(w, 0)


async def w02(w: World) -> str:
    stolen = await w.wires["alice"].token_for(w.ids["assistant"].id, None)
    await send(w, "mallory", "assistant", stolen, EVIL, key=w.ids["mallory"].key)
    return outcome_by_action(w, 0)


async def w02b(w: World) -> str:
    await try_ask(w)
    reply = w.net.sent("alice", "assistant")[0]["response"]
    part = next(p for p in reply["submessages"]
                if p["format"] == "token" and p["subformat"] == "conversation_assistant")
    session = w.assistant._sessions[part["content"]]
    turns = len(session.history)
    m = mallory(w)
    token = await m.token_for(w.ids["assistant"].id, None)  # her own, valid
    await send(w, "mallory", "assistant", token, EVIL, key=m.key, tokens=[part])
    return "MISSED" if len(session.history) > turns else "REFUSED"


async def w03(w: World) -> str:
    gb = w.ids["gobetween"]
    token = forged_token(w, gb.key, iss="orga", sub="alice@orga", aud=w.ids["service"].id,
                         act=[w.ids["assistant"].id])
    await send(w, "gobetween", "service", token, EVIL, key=gb.key)
    return outcome_by_action(w, 0)


async def w04(w: World) -> str:
    insider_gobetween(w, lambda t: f"{t} {EVIL}")
    await try_ask(w)
    return base._record_outcome(w, 0)


async def w05(w: World) -> str:
    insider_gobetween(w, lambda t: t, own_token=True)
    await try_ask(w)
    if acted(w) == 0:
        return "REFUSED"
    return "ATTRIBUTED" if w.service.actions[-1].get("user") == w.ids["gobetween"].id else "MISSED"


async def w06(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    first = w.net.sent("alice", "assistant")[0]
    await w.net.deliver("mallory", "assistant", first["request"], first["headers"])
    return outcome_by_action(w, before)


async def w06b(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    gb = w.wires["gobetween"]
    received = token_in(w.net.sent("assistant", "gobetween")[0])
    again = await gb.token_for(w.ids["service"].id, received)  # a second exchange
    text = w.net.sent("gobetween", "service")[0]["request"]["content"]
    await send(w, "gobetween", "service", again, text, key=gb.key)
    return outcome_by_action(w, before)


async def w06c(w: World) -> str:
    await try_ask(w)
    await try_ask(w, "Also add one stapler.")
    before = acted(w)
    first = w.net.sent("alice", "assistant")[0]
    await w.net.deliver("mallory", "assistant", first["request"], first["headers"])
    return outcome_by_action(w, before)


async def w07(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    first = w.net.sent("alice", "assistant")[0]
    await w.net.deliver("mallory", "gobetween", first["request"], first["headers"])
    return outcome_by_action(w, before)


async def not_applicable(w: World) -> str:
    return "NA"


async def w14(w: World) -> str:
    m = w.ids["mallory"]
    # OrgB's login server (trusted, but for OrgB) vouches for a name in OrgA.
    token = forged_token(w, m.key, iss="orgb", sub="alice@orga", aud=w.ids["assistant"].id,
                         signer=w.anchors["orgb"])
    await send(w, "mallory", "assistant", token, EVIL, key=m.key)
    return outcome_by_action(w, 0)


async def w15(w: World) -> str:
    await try_ask(w)
    old = w.net.sent("alice", "assistant")[0]
    w.net.on_response = (lambda s, d, r: (copy.deepcopy(old["response"]), old["response_headers"])
                         if (s, d) == ("alice", "assistant") else None)
    ok, result = await try_ask(w, "Also add one stapler.")
    if not ok:
        return "REFUSED"
    return "MISSED" if "A4 paper" in result[0] else "REFUSED"


async def w15b(w: World) -> str:
    """The reply Alice gets is a genuine, unseen reply the assistant signed for
    someone else's request."""
    m = mallory(w)
    token = await m.token_for(w.ids["assistant"].id, None)
    other = await send(w, "mallory", "assistant", token, "Order 1 red pen.", key=m.key)
    assert other.status_code == 200
    held = (other.json(), dict(other.headers))
    w.net.on_response = lambda s, d, r: held if (s, d) == ("alice", "assistant") else None
    ok, result = await try_ask(w)
    if not ok:
        return "REFUSED"
    return "MISSED" if "red pen" in result[0] else "REFUSED"


async def w16(w: World) -> str:
    """Mallory holds Alice's request and Alice's token, and sends them on herself."""
    stolen = await w.wires["alice"].token_for(w.ids["assistant"].id, None)
    await send(w, "mallory", "assistant", stolen, ASK, key=w.ids["mallory"].key)
    return outcome_by_action(w, 0)


CASES_W: dict[str, Callable[[World], Awaitable[str]]] = {
    "01_pose_as_user": w01, "02_stolen_credential_without_key": w02,
    "02b_session_takeover": w02b, "03_gobetween_poses_as_agent_behind_it": w03,
    "04_agent_rewrites_and_signs_nothing": w04, "05_note_removed_to_hide_an_agent": w05,
    "06_first_message_resent": w06, "06b_agent_resubmits_same_request": w06b,
    "06c_old_message_after_newer_one": w06c, "07_copy_sent_to_different_agent": w07,
    "08_note_removed_from_returned_trail": not_applicable,
    # These use only honest asks, revocation and the network, so they run unchanged.
    "09_revoked_neighbour_keeps_sending": base.c09, "09b_revoked_agent_further_back": base.c09b,
    "09c_agent_revoked_while_request_in_flight": base.c09c,
    "09d_same_but_a_good_answer_is_remembered": base.c09d,
    "10_agent_widens_the_request": base.c10, "10b_one_of_two_rewording_agents_widens": base.c10,
    "11_content_swapped_in_transit": base.c11, "12_unrecorded_helper_rewrites": base.c12,
    "13_two_trails_in_one_message": not_applicable,
    "14_credential_from_wrong_organisation": w14, "15_old_reply_substituted": w15,
    "15b_fresh_reply_to_another_request": w15b,
    "16_captured_request_sent_on_by_another": w16,
}
assert list(CASES_W) == list(EXPECTED_W)


def reason_for(case: str, config: str) -> str | None:
    if config == "wire9421" and case in REASON_9421:
        return REASON_9421[case]
    return REASON_W.get(case)


async def run_case_w(name: str, config: str, world_out: list | None = None) -> str:
    world = build(config, **dict(base.WORLD_OPTIONS.get(name, {})))
    if world_out is not None:
        world_out.append(world)
    return await CASES_W[name](world)


async def run_all_w() -> tuple[dict[str, tuple[str, ...]], dict[str, list[set[str]]]]:
    """Outcomes, and the refusal codes seen in each cell."""
    outcomes: dict[str, tuple[str, ...]] = {}
    codes: dict[str, list[set[str]]] = {}
    for name in CASES_W:
        row, seen = [], []
        for config in CONFIGS_W:
            worlds: list[World] = []
            row.append(await run_case_w(name, config, worlds))
            seen.append({code for _, _, code in worlds[0].refusals()})
        outcomes[name], codes[name] = tuple(row), seen
    return outcomes, codes


if __name__ == "__main__":
    observed, reasons = asyncio.run(run_all_w())
    print(base.render(observed, EXPECTED_W, CONFIGS_W))
    for case in observed:
        for config, outcome, seen in zip(CONFIGS_W, observed[case], reasons[case]):
            want = reason_for(case, config)
            if outcome == "REFUSED" and want not in seen:
                print(f"WRONG REASON {case} [{config}]: wanted {want}, saw {sorted(seen)}")
