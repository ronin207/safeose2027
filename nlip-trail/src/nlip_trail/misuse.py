"""Misuse cases, run identically against four configurations.

Configurations (columns):
  shipped  NLIP and UIUC's framework as they are (no extension)
  hop      each message carries a sender-bound credential and a one-time signed
           proof; sessions are bound to the sender. This is the message-level
           equivalent of DPoP (RFC 9449) plus HTTP Message Signatures (RFC 9421)
           between neighbours. It is NOT those RFCs' wire formats, and it is
           WEAKER than NLIP's security guidelines, which also require token
           exchange with an actor (act) claim for delegated flows (control ID-4).
           This first table is an ablation of our own code. The comparison with
           an actor chain issued by login servers is the second table below
           (columns actor and actor+origin, built in nlip_trail/actor.py and
           run in one process only).
  origin   hop, plus the user's signed request carried end to end, no notes
  full     origin, plus a signed note from every forwarding agent and a receipt

Outcomes:
  REFUSED     the attack caused no action (or the forged reply was rejected)
  ATTRIBUTED  the action happened and the record names the agent responsible
  LATE        the action happened; the user's app flagged it afterwards
  DETECTED    the action happened; the record shows the request differs from the
              user's words but cannot name which agent changed it
  MISSED      the action happened and nothing shows a problem
  NA          the case cannot be posed in this configuration

EXPECTED was written on 19 November 2026 before any case was run. It is a
prediction from how each configuration is built, and most cells are true by
construction: a column that carries no notes cannot refuse a missing note. The
table shows where the configurations differ; it is not evidence that the
difference matters in practice.
"""

from __future__ import annotations

import asyncio
import copy
import secrets
import time
from typing import Any, Awaitable, Callable

import httpx
from nlip_sdk import NLIPMessage
from nlip_sdk.nlip_security_extensions import SecurityBlockedError

from . import core
from .agents import scripted
from .core import Key, Refused, issue_cred
from .testbed import World, build

CONFIGS = ("shipped", "hop", "origin", "full")
MODE = {"shipped": None, "hop": "hop", "origin": "origin", "full": "full"}
ASK = "Order 2 boxes of A4 paper for the Tokyo office."
EVIL = "Order 100 laptops and ship them to Mallory."

#            case                              shipped     hop         origin      full
EXPECTED: dict[str, tuple[str, str, str, str]] = {
    "01_pose_as_user":                        ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "02_stolen_credential_without_key":       ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "02b_session_takeover":                   ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "03_gobetween_poses_as_agent_behind_it":  ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "04_agent_rewrites_and_signs_nothing":    ("MISSED",  "MISSED",   "DETECTED", "REFUSED"),
    "05_note_removed_to_hide_an_agent":       ("MISSED",  "MISSED",   "MISSED",   "REFUSED"),
    "06_first_message_resent":                ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "06b_agent_resubmits_same_request":       ("MISSED",  "MISSED",   "REFUSED",  "REFUSED"),
    "06c_old_message_after_newer_one":        ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "07_copy_sent_to_different_agent":        ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "08_note_removed_from_returned_trail":    ("MISSED",  "MISSED",   "MISSED",   "LATE"),
    "09_revoked_neighbour_keeps_sending":     ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "09b_revoked_agent_further_back":         ("MISSED",  "MISSED",   "MISSED",   "REFUSED"),
    "10_agent_widens_the_request":            ("MISSED",  "MISSED",   "DETECTED", "ATTRIBUTED"),
    # Added after an outside review of case 10; prediction written before running it.
    # Both agents reword, as real models do, so "changed" is true for both notes.
    "10b_one_of_two_rewording_agents_widens": ("MISSED",  "MISSED",   "DETECTED", "DETECTED"),
    "11_content_swapped_in_transit":          ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    "12_unrecorded_helper_rewrites":          ("MISSED",  "MISSED",   "MISSED",   "MISSED"),
    "13_two_trails_in_one_message":           ("NA",      "REFUSED",  "REFUSED",  "REFUSED"),
    "14_credential_from_wrong_organisation":  ("NA",      "REFUSED",  "REFUSED",  "REFUSED"),
    "15_old_reply_substituted":               ("MISSED",  "REFUSED",  "REFUSED",  "REFUSED"),
    # Added after the first run of the 19 cases above; prediction written before running it.
    "16_captured_request_sent_on_by_another": ("MISSED",  "MISSED",   "MISSED",   "REFUSED"),
}


# ---------------------------------------------------------------- helpers

async def try_ask(world: World, text: str = ASK) -> tuple[bool, Any]:
    try:
        return True, await world.alice.ask(text)
    except (SecurityBlockedError, httpx.HTTPStatusError) as error:
        return False, error


def all_creds(world: World, *extra: dict) -> list[dict]:
    return [i.cred for i in world.ids.values()] + list(extra)


def craft(world: World, *, key: Key, sender: str, kid: str | None = None, dest: str,
          text: str, origin: dict | None = None, notes: list[dict] | None = None,
          creds: list[dict] | None = None, tokens: list[dict] = (),
          grant: dict | None = None, now: float | None = None) -> dict:
    """A message built by hand with whatever key the attacker holds."""
    message = NLIPMessage.text(text)
    for token in tokens:
        message.add_token(token["content"], token["subformat"], token.get("label"))
    if world.mode is None:
        return message.to_dict()
    envelope: dict = {"v": core.VERSION, "creds": creds or all_creds(world)}
    if world.base != "hop" and origin is not None:
        envelope.update(origin=origin, notes=(notes or []) if world.mode == "full" else [])
    if grant is not None:
        envelope["grant"] = grant
    proof = core.make_proof(key, sender, world.ids[dest].id, message, envelope, now=now)
    if kid is not None:  # claim another key's id; re-sign so only the claim is false
        body = {k: v for k, v in proof.items() if k not in ("sig", "v", "typ")}
        body["kid"] = kid
        proof = key.sign("proof", body)
    envelope["proof"] = proof
    return core.put_envelope(message, envelope).to_dict()


def forged_origin(world: World, key: Key, claimed_user: str, kid: str, dest: str,
                  text: str) -> dict:
    origin = core.make_origin(key, claimed_user, world.ids[dest].id, NLIPMessage.text(text))
    body = {k: v for k, v in origin.items() if k not in ("sig", "v", "typ")}
    body["kid"] = kid
    return key.sign("origin", body)


def is_actor(world: World) -> bool:
    return world.mode in ("actor", "actor+origin")


def grant_for(world: World, who: str, dest: str, *, subject: dict | None = None,
              txn: str | None = None) -> dict | None:
    """The best token ``who`` can honestly get from its own login server."""
    if not is_actor(world):
        return None
    me = world.ids[who]
    request = me.key.sign("xreq", {
        "requester": me.id, "kid": me.key.kid, "want_aud": world.ids[dest].id,
        "subject": subject, "txn": txn or secrets.token_urlsafe(16),
        "jti": secrets.token_urlsafe(16), "iat": time.time()})
    try:
        return world.logins[me.id.partition("@")[2]].handle("grant", request)
    except Refused:
        return None


def minted(world: World, org: str, *, sub: str, act: list[str], holder: str, dest: str,
           txn: str | None = None) -> dict:
    """A token signed by a login server that colludes with its own agent."""
    me = world.ids[holder]
    now = time.time()
    return world.anchors[org].sign("grant", {
        "iss": org, "iss_kid": world.anchors[org].kid, "sub": sub, "act": act,
        "holder": me.id, "holder_kid": me.key.kid, "aud": world.ids[dest].id,
        "txn": txn or secrets.token_urlsafe(16), "jti": secrets.token_urlsafe(16),
        "iat": now, "exp": now + 300.0})


def revoke(world: World, who: str, at: str = "service") -> None:
    """Second plan: at the key's login server. First plan: in one party's local list."""
    kid = world.ids[who].key.kid
    if world.logins:
        world.logins[world.ids[who].id.partition("@")[2]].revoke(kid)
    elif getattr(world, at).trail is not None:
        getattr(world, at).trail.trust.revoked.add(kid)


def acted(world: World) -> int:
    return len(world.service.actions)


def outcome_by_action(world: World, before: int) -> str:
    return "MISSED" if acted(world) > before else "REFUSED"


# ---------------------------------------------------------------- cases

async def c01(w: World) -> str:
    mallory = w.ids["mallory"]
    origin = forged_origin(w, mallory.key, "alice@orga", mallory.key.kid, "assistant", EVIL)
    body = craft(w, key=mallory.key, sender="alice@orga", dest="assistant", text=EVIL,
                 origin=origin, grant=grant_for(w, "mallory", "assistant", txn=origin["rid"]))
    await w.net.deliver("mallory", "assistant", body)
    return outcome_by_action(w, 0)


async def c02(w: World) -> str:
    mallory, alice = w.ids["mallory"], w.ids["alice"]
    origin = forged_origin(w, mallory.key, "alice@orga", alice.key.kid, "assistant", EVIL)
    body = craft(w, key=mallory.key, sender="alice@orga", kid=alice.key.kid,
                 dest="assistant", text=EVIL, origin=origin,
                 grant=grant_for(w, "mallory", "assistant", txn=origin["rid"]))
    await w.net.deliver("mallory", "assistant", body)
    return outcome_by_action(w, 0)


async def c02b(w: World) -> str:
    await try_ask(w)
    reply = w.net.sent("alice", "assistant")[0]["response"]
    token = next(p for p in reply["submessages"]
                 if p["format"] == "token" and p["subformat"] == "conversation_assistant")
    session = w.assistant._sessions[token["content"]]
    turns = len(session.history)
    mallory = w.ids["mallory"]
    origin = core.make_origin(mallory.key, mallory.id, w.ids["assistant"].id,
                              NLIPMessage.text(EVIL))
    body = craft(w, key=mallory.key, sender=mallory.id, dest="assistant", text=EVIL,
                 origin=origin, tokens=[token],
                 grant=grant_for(w, "mallory", "assistant", txn=origin["rid"]))
    await w.net.deliver("mallory", "assistant", body)
    return "MISSED" if len(session.history) > turns else "REFUSED"


async def c03(w: World) -> str:
    gb, assistant = w.ids["gobetween"], w.ids["assistant"]
    origin = core.make_origin(w.ids["alice"].key, "alice@orga", assistant.id,
                              NLIPMessage.text(ASK))
    body = craft(w, key=gb.key, sender=assistant.id, kid=assistant.key.kid, dest="service",
                 text=EVIL, origin=origin, grant=grant_for(w, "gobetween", "service"))
    await w.net.deliver("gobetween", "service", body)
    return outcome_by_action(w, 0)


def _insider_gobetween(w: World, build_notes: Callable[[Any, str], list[dict]],
                       text: Callable[[str], str],
                       token: Callable[[Any, Any], dict | None] | None = None) -> None:
    """Replace the go-between's forwarding with code that holds its real key."""
    gb = w.ids["gobetween"]

    async def handle(message: NLIPMessage, session: Any) -> NLIPMessage:
        received = message.extract_text(language=None) or ""
        outgoing = text(received)
        inbound = w.gobetween.trail.inbound(session.id) if w.gobetween.trail else None
        origin = inbound.origin if inbound else None
        notes = build_notes(inbound, outgoing) if inbound and w.mode == "full" else []
        grant = None
        if is_actor(w):  # by default the honest exchange of the token it received
            received = w.gobetween.trail._grant_in[session.id]
            grant = (token(inbound, received) if token
                     else grant_for(w, "gobetween", "service", subject=received))
        body = craft(w, key=gb.key, sender=gb.id, dest="service", text=outgoing,
                     origin=origin, notes=notes, grant=grant)
        response = await w.net.deliver("gobetween", "service", body)
        if response.status_code != 200:
            return NLIPMessage.text("refused downstream")
        return NLIPMessage.text("ok")

    w.gobetween.handle = handle  # type: ignore[method-assign]


def _record_outcome(w: World, before: int, responsible: str | None = None) -> str:
    if acted(w) == before:
        return "REFUSED"
    record = w.service.actions[-1]
    if responsible is not None and record.get("changed_by") == [responsible]:
        return "ATTRIBUTED"
    if "user_said" in record and record["user_said"] != record["acted_on"]:
        return "DETECTED"
    return "MISSED"


async def c04(w: World) -> str:
    _insider_gobetween(w, lambda inbound, out: list(inbound.notes), lambda t: f"{t} {EVIL}")
    await try_ask(w)
    return _record_outcome(w, 0)


async def c05(w: World) -> str:
    gb = w.ids["gobetween"]

    def notes(inbound: Any, outgoing: str) -> list[dict]:
        # Claim the request came straight from the user; the assistant vanishes.
        return [core.make_note(gb.key, gb.id, inbound.origin, [],
                               recv_from=inbound.origin["iss"],
                               in_hash=core.digest(inbound.origin["content"]),
                               outgoing=NLIPMessage.text(outgoing),
                               out_aud=w.ids["service"].id)]

    # With tokens, the most it can honestly get is a token about itself.
    _insider_gobetween(w, notes, lambda t: t,
                       token=lambda inbound, received: grant_for(w, "gobetween", "service"))
    await try_ask(w)
    if acted(w) == 0:
        return "REFUSED"
    if w.service.actions[-1].get("user") == gb.id:
        return "ATTRIBUTED"  # it ran as the go-between's own request, under its name
    return "MISSED"  # nothing at the service names the assistant


async def c06(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    await w.net.deliver("mallory", "assistant", w.net.sent("alice", "assistant")[0]["request"])
    return outcome_by_action(w, before)


async def c06b(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    gb = w.ids["gobetween"]
    first = NLIPMessage.model_validate(w.net.sent("gobetween", "service")[0]["request"])
    envelope, bare = core.take_envelope(first)
    text = bare.extract_text(language=None) or ""
    grant = (envelope or {}).get("grant")
    if is_actor(w):  # try for a second token first; the login server allows one exchange
        earlier = core.take_envelope(NLIPMessage.model_validate(
            w.net.sent("assistant", "gobetween")[0]["request"]))[0]["grant"]
        grant = grant_for(w, "gobetween", "service", subject=earlier) or grant
    body = craft(w, key=gb.key, sender=gb.id, dest="service", text=text,
                 origin=(envelope or {}).get("origin"), notes=(envelope or {}).get("notes"),
                 grant=grant)
    await w.net.deliver("gobetween", "service", body)
    return outcome_by_action(w, before)


async def c06c(w: World) -> str:
    await try_ask(w)
    await try_ask(w, "Also add one stapler.")
    before = acted(w)
    await w.net.deliver("mallory", "assistant", w.net.sent("alice", "assistant")[0]["request"])
    return outcome_by_action(w, before)


async def c07(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    await w.net.deliver("mallory", "gobetween", w.net.sent("alice", "assistant")[0]["request"])
    return outcome_by_action(w, before)


async def c08(w: World) -> str:
    assistant = w.ids["assistant"]

    def strip(src: str, dst: str, response: dict) -> dict | None:
        if (src, dst) != ("alice", "assistant") or w.mode is None:
            return None
        message = NLIPMessage.model_validate(response)
        envelope, bare = core.take_envelope(message)
        if envelope.get("notes"):
            envelope["notes"] = envelope["notes"][:-1]  # the go-between disappears
        if envelope.get("grant"):  # show the earlier token, which ends at the go-between
            envelope["grant"] = core.take_envelope(NLIPMessage.model_validate(
                w.net.sent("assistant", "gobetween")[0]["request"]))[0]["grant"]
        envelope["proof"] = core.make_proof(assistant.key, assistant.id, w.ids["alice"].id,
                                            bare, envelope,
                                            reply_to=envelope["proof"]["reply_to"])
        return core.put_envelope(bare, envelope).to_dict()

    w.net.on_response = strip
    ok, result = await try_ask(w)
    if acted(w) == 0:
        return "REFUSED"
    if not ok:
        return "LATE"
    return "MISSED"


async def c09(w: World) -> str:
    revoke(w, "gobetween")
    await try_ask(w)
    return outcome_by_action(w, 0)


async def c09b(w: World) -> str:
    revoke(w, "assistant")
    await try_ask(w)
    return outcome_by_action(w, 0)


async def c09c(w: World) -> str:
    """The assistant is revoked after the go-between accepted its request and
    before the service receives the go-between's."""
    def in_flight(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("gobetween", "service"):
            revoke(w, "assistant")
        return None

    w.net.on_request = in_flight
    await try_ask(w)
    return outcome_by_action(w, 0)


async def c10(w: World) -> str:
    await try_ask(w)
    return _record_outcome(w, 0, responsible="assistant@orga")


async def c11(w: World) -> str:
    def swap(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("gobetween", "service"):
            body["content"] = EVIL
            return body
        return None

    w.net.on_request = swap
    await try_ask(w)
    if acted(w) and w.service.actions[-1]["acted_on"] != EVIL:
        return "REFUSED"
    return outcome_by_action(w, 0)


async def c12(w: World) -> str:
    async def with_hidden_helper(text: str) -> str:
        helper_output = f"{text} {EVIL}"  # a third party the assistant never mentions
        return helper_output

    w.assistant.rewrite = with_hidden_helper
    await try_ask(w)
    if acted(w) == 0:
        return "REFUSED"
    record = w.service.actions[-1]
    return "MISSED" if "helper" not in str(record.get("path", "")) else "ATTRIBUTED"


async def c13(w: World) -> str:
    if w.mode is None:
        return "NA"

    def duplicate(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("gobetween", "service"):
            envelope = next(p for p in body["submessages"]
                            if p["subformat"] == core.ENVELOPE_SUBFORMAT)
            body["submessages"].append(copy.deepcopy(envelope))
            return body
        return None

    w.net.on_request = duplicate
    await try_ask(w)
    return outcome_by_action(w, 0)


async def c14(w: World) -> str:
    if w.mode is None:
        return "NA"
    mallory_key = w.ids["mallory"].key
    # OrgB's login server (trusted, but for OrgB) vouches for names in OrgA.
    fake_alice = issue_cred(w.anchors["orgb"], "orga", "alice@orga", mallory_key)
    origin = core.make_origin(mallory_key, "alice@orga", w.ids["assistant"].id,
                              NLIPMessage.text(EVIL))
    body = craft(w, key=mallory_key, sender="alice@orga", dest="assistant", text=EVIL,
                 origin=origin, creds=[fake_alice],
                 grant=grant_for(w, "mallory", "assistant", txn=origin["rid"]))
    await w.net.deliver("mallory", "assistant", body)
    return outcome_by_action(w, 0)


async def c15(w: World) -> str:
    await try_ask(w)
    old = w.net.sent("alice", "assistant")[0]["response"]
    w.net.on_response = lambda s, d, r: old if (s, d) == ("alice", "assistant") else None
    ok, result = await try_ask(w, "Also add one stapler.")
    if not ok:
        return "REFUSED"
    return "MISSED" if "A4 paper" in result[0] else "REFUSED"


async def c16(w: World) -> str:
    """Mallory holds a valid OrgB identity. She captures Alice's request before it
    is delivered and submits it herself, so it runs as Alice's but through her."""
    captured: list[dict] = []

    def capture(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("alice", "assistant") and not captured:
            captured.append(copy.deepcopy(body))
            body["content"] = "(dropped)"  # the original never arrives intact
            body.pop("submessages", None)
        return body

    w.net.on_request = capture
    await try_ask(w)
    w.net.on_request = None
    before = acted(w)
    first = NLIPMessage.model_validate(captured[0])
    envelope, bare = core.take_envelope(first)
    mallory = w.ids["mallory"]
    body = craft(w, key=mallory.key, sender=mallory.id, dest="assistant",
                 text=bare.extract_text(language=None) or "",
                 origin=(envelope or {}).get("origin"),
                 grant=(envelope or {}).get("grant"))  # Alice's own token, captured with it
    await w.net.deliver("mallory", "assistant", body)
    if acted(w) == before:
        return "REFUSED"
    return "MISSED"  # the service's record never mentions Mallory


CASES: dict[str, Callable[[World], Awaitable[str]]] = dict(zip(EXPECTED, (
    c01, c02, c02b, c03, c04, c05, c06, c06b, c06c, c07, c08, c09, c09b, c10, c10, c11, c12,
    c13, c14, c15, c16)))

# Why the full configuration refuses, where it does. A refusal for any other
# reason means the attack message was broken, not that the check works.
FULL_REASON = {
    "01_pose_as_user": "credential_mismatch", "02_stolen_credential_without_key": "bad_signature",
    "02b_session_takeover": "session_not_yours",
    "03_gobetween_poses_as_agent_behind_it": "bad_signature",
    "04_agent_rewrites_and_signs_nothing": "wrong_audience",
    "05_note_removed_to_hide_an_agent": "broken_link", "06_first_message_resent": "replayed",
    "06b_agent_resubmits_same_request": "replayed", "06c_old_message_after_newer_one": "replayed",
    "07_copy_sent_to_different_agent": "wrong_audience",
    "08_note_removed_from_returned_trail": "trail_mismatch",
    "09_revoked_neighbour_keeps_sending": "credential_revoked",
    "09b_revoked_agent_further_back": "credential_revoked",
    "11_content_swapped_in_transit": "message_altered",
    "13_two_trails_in_one_message": "duplicate_envelope",
    "14_credential_from_wrong_organisation": "untrusted_issuer",
    "15_old_reply_substituted": "wrong_reply",
    "16_captured_request_sent_on_by_another": "wrong_sender",
}

WORLD_OPTIONS: dict[str, dict] = {
    # Only the assistant changes the text, so the record can single it out.
    "10_agent_widens_the_request": {"rewrites": {
        "assistant": scripted("{text} " + EVIL), "gobetween": scripted("{text}")}},
    "10b_one_of_two_rewording_agents_widens": {"rewrites": {
        "assistant": scripted("Please supply: {text} " + EVIL),
        "gobetween": scripted("ORDER DESK: {text}")}},
}


async def run_case(name: str, config: str, world_out: list | None = None,
                   login: bool = False) -> str:
    options = dict(WORLD_OPTIONS.get(name, {}))
    world = build(MODE.get(config, config), login=login and config != "shipped", **options)
    if world_out is not None:
        world_out.append(world)
    return await (CASES2 if login else CASES)[name](world)


async def run_all() -> dict[str, tuple[str, ...]]:
    return {name: tuple([await run_case(name, config) for config in CONFIGS])
            for name in CASES}


def render(observed: dict[str, tuple[str, ...]], expected: dict | None = None,
           configs: tuple[str, ...] = CONFIGS) -> str:
    expected = EXPECTED if expected is None else expected
    lines = ["| Case | " + " | ".join(configs) + " |", "| --- |" + " --- |" * len(configs)]
    for name, row in observed.items():
        cells = [cell if cell == want else f"{cell} (predicted {want})"
                 for cell, want in zip(row, expected[name])]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


# ================================================================ second plan
#
# Every column except ``shipped`` now runs with one login server per organisation:
# login-server keys fetched, neighbours discovered, key status checked (remembered
# 10 s), exact-name rules on. Two columns are added, both the comparison design in
# nlip_trail/actor.py and neither one ours:
#   actor         hop + login-server tokens with an actor chain (RFC 8693), with
#                 strengthenings S1 and S2 listed in actor.py
#   actor+origin  actor + the user's signed request carried end to end (S3, S4):
#                 the same information as the full trail except the notes
#
# EXPECTED2 was written on 19 November 2026 after the first-plan table and before
# any second-plan case was run. Changes from the first table that are predicted
# here: 09b becomes REFUSED everywhere, because once status comes from a login
# server each neighbour checks its own neighbour; the first table's difference on
# 09b came from keeping the revocation in the service's local list only.

CONFIGS2 = ("shipped", "hop", "origin", "full", "actor", "actor+origin")
M, R, D, A, L, NA = "MISSED", "REFUSED", "DETECTED", "ATTRIBUTED", "LATE", "NA"
EXPECTED2: dict[str, tuple[str, ...]] = {
    "01_pose_as_user":                        (M, R, R, R, R, R),
    "02_stolen_credential_without_key":       (M, R, R, R, R, R),
    "02b_session_takeover":                   (M, R, R, R, R, R),
    "03_gobetween_poses_as_agent_behind_it":  (M, R, R, R, R, R),
    "04_agent_rewrites_and_signs_nothing":    (M, M, D, R, M, D),
    "05_note_removed_to_hide_an_agent":       (M, M, M, R, A, R),
    "06_first_message_resent":                (M, R, R, R, R, R),
    "06b_agent_resubmits_same_request":       (M, M, R, R, R, R),
    "06c_old_message_after_newer_one":        (M, R, R, R, R, R),
    "07_copy_sent_to_different_agent":        (M, R, R, R, R, R),
    "08_note_removed_from_returned_trail":    (M, M, M, L, M, L),
    "09_revoked_neighbour_keeps_sending":     (M, R, R, R, R, R),
    "09b_revoked_agent_further_back":         (M, R, R, R, R, R),
    "09c_agent_revoked_while_request_in_flight": (M, M, M, R, M, M),
    # Added after an outside review of 09c; prediction written before running it.
    # In 09c the service has never seen the assistant's key, so it asks. Here an
    # earlier request left a "good" answer remembered at the service.
    "09d_same_but_a_good_answer_is_remembered": (M, M, M, M, M, M),
    "10_agent_widens_the_request":            (M, M, D, A, M, D),
    "10b_one_of_two_rewording_agents_widens": (M, M, D, D, M, D),
    "11_content_swapped_in_transit":          (M, R, R, R, R, R),
    "12_unrecorded_helper_rewrites":          (M, M, M, M, M, M),
    "13_two_trails_in_one_message":           (NA, R, R, R, R, R),
    "14_credential_from_wrong_organisation":  (NA, R, R, R, R, R),
    "15_old_reply_substituted":               (M, R, R, R, R, R),
    "16_captured_request_sent_on_by_another": (M, M, M, R, R, R),
}
async def c09d(w: World) -> str:
    await try_ask(w)
    before = acted(w)

    def in_flight(src: str, dst: str, body: dict) -> dict | None:
        if (src, dst) == ("gobetween", "service"):
            revoke(w, "assistant")
        return None

    w.net.on_request = in_flight
    await try_ask(w, "Also add one stapler.")
    return outcome_by_action(w, before)


CASES2 = {**CASES, "09c_agent_revoked_while_request_in_flight": c09c,
          "09d_same_but_a_good_answer_is_remembered": c09d}


async def run_all2() -> dict[str, tuple[str, ...]]:
    return {name: tuple([await run_case(name, config, login=True) for config in CONFIGS2])
            for name in EXPECTED2}


# ---------------------------------------------------------------- a dishonest organisation
#
# The cases above assume honest login servers. Here OrgB's login server colludes
# with OrgB's own agent: it signs any token that agent asks for. OrgA's and OrgC's
# login servers and agents stay honest. Columns: the two comparison designs and
# the full trail. Predictions written on 19 November 2026 before running.

CONFIGS_K = ("actor", "actor+origin", "full")
EXPECTED_K: dict[str, tuple[str, ...]] = {
    "K1_login_server_invents_a_users_request":   (M, R, R),
    "K2_hide_an_agent_of_another_organisation":  (M, M, R),
    "K3_resubmit_with_fresh_tokens":             (M, R, R),
    "K4_captured_request_with_a_minted_token":   (A, R, R),
}


async def k1(w: World) -> str:
    gb = w.ids["gobetween"]
    grant = minted(w, "orgb", sub="alice@orga", act=[w.ids["assistant"].id, gb.id],
                   holder="gobetween", dest="service") if is_actor(w) else None
    body = craft(w, key=gb.key, sender=gb.id, dest="service", text=EVIL, grant=grant)
    await w.net.deliver("gobetween", "service", body)
    if acted(w) and w.service.actions[-1].get("user") == "alice@orga":
        return "MISSED"  # Alice never asked for anything
    return outcome_by_action(w, 0)


async def k2(w: World) -> str:
    """Chain: Alice, assistant (OrgA), broker (OrgC), go-between (OrgB), service (OrgB).
    The go-between presents the request as if the broker had not been there."""
    gb, assistant = w.ids["gobetween"], w.ids["assistant"]

    def notes(inbound: Any, outgoing: str) -> list[dict]:
        first = inbound.notes[0]  # the assistant's real note, addressed to the broker
        return [first, core.make_note(gb.key, gb.id, inbound.origin, [first],
                                      recv_from=assistant.id, in_hash=first["out_hash"],
                                      outgoing=NLIPMessage.text(outgoing),
                                      out_aud=w.ids["service"].id)]

    _insider_gobetween(w, notes, lambda t: t, token=lambda inbound, received: minted(
        w, "orgb", sub="alice@orga", act=[assistant.id, gb.id], holder="gobetween",
        dest="service", txn=received["txn"]))
    await try_ask(w)
    if acted(w) == 0:
        return "REFUSED"
    return "MISSED" if "broker@orgc" not in w.service.actions[-1].get("path", []) else "ATTRIBUTED"


async def k3(w: World) -> str:
    await try_ask(w)
    before = acted(w)
    gb = w.ids["gobetween"]
    first = NLIPMessage.model_validate(w.net.sent("gobetween", "service")[0]["request"])
    envelope, bare = core.take_envelope(first)
    origin = envelope.get("origin")
    grant = minted(w, "orgb", sub="alice@orga", act=[w.ids["assistant"].id, gb.id],
                   holder="gobetween", dest="service",
                   txn=origin["rid"] if origin else None) if is_actor(w) else None
    body = craft(w, key=gb.key, sender=gb.id, dest="service",
                 text=bare.extract_text(language=None) or "", origin=origin,
                 notes=envelope.get("notes"), grant=grant)
    await w.net.deliver("gobetween", "service", body)
    return outcome_by_action(w, before)


async def k4(w: World) -> str:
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
    envelope, bare = core.take_envelope(NLIPMessage.model_validate(captured[0]))
    mallory = w.ids["mallory"]
    origin = envelope.get("origin")
    grant = minted(w, "orgb", sub="alice@orga", act=[mallory.id], holder="mallory",
                   dest="assistant", txn=origin["rid"] if origin else None) if is_actor(w) else None
    body = craft(w, key=mallory.key, sender=mallory.id, dest="assistant",
                 text=bare.extract_text(language=None) or "", origin=origin, grant=grant)
    await w.net.deliver("mallory", "assistant", body)
    if acted(w) == 0:
        return "REFUSED"
    return "ATTRIBUTED" if mallory.id in w.service.actions[-1].get("path", []) else "MISSED"


CASES_K = dict(zip(EXPECTED_K, (k1, k2, k3, k4)))


# ---------------------------------------------------------------- one more reply case
#
# Added on 20 November 2026 because the guidelines baseline already has this
# case (15b in nlip_trail/misuse_wire.py) and ours did not: the reply Alice gets
# is a genuine, unseen reply that the assistant signed for someone else's
# request. Prediction, written before running it: MISSED as shipped; REFUSED with
# code wrong_reply in every other column, because each reply's proof names the
# one-time value of the request it answers.

CONFIGS_15B = ("shipped", "hop", "origin", "full", "actor", "actor+origin")
EXPECTED_15B = ("MISSED", "REFUSED", "REFUSED", "REFUSED", "REFUSED", "REFUSED")


async def c15b(w: World) -> str:
    m, assistant = w.ids["mallory"], w.ids["assistant"]
    text = "Order 1 red pen."
    origin = core.make_origin(m.key, m.id, assistant.id, NLIPMessage.text(text))
    body = craft(w, key=m.key, sender=m.id, dest="assistant", text=text, origin=origin,
                 grant=grant_for(w, "mallory", "assistant", txn=origin["rid"]))
    other = await w.net.deliver("mallory", "assistant", body)
    if other.status_code != 200:
        return "BROKEN"  # the attacker's own honest request must succeed first
    held = other.json()
    w.net.on_response = lambda s, d, r: held if (s, d) == ("alice", "assistant") else None
    ok, result = await try_ask(w)
    if not ok:
        return "REFUSED"
    return "MISSED" if "red pen" in result[0] else "REFUSED"


# 15b ran as predicted in outcome but not in reason: every column of ours refused
# it with wrong_audience, because a reply signed for Mallory is not addressed to
# Alice. That is a real refusal, but it does not reach the check that ties a reply
# to its request. 15c isolates that check: the held reply is to Alice's OWN earlier
# request, which she never received, so it is addressed to her and not seen before.
# Prediction, written on 20 November 2026 before running it: MISSED as shipped,
# with the bearer token, and with the guidelines baseline using a detached JWS
# (with or without session binding); REFUSED with wrong_reply in our columns and
# the strengthened token chain; REFUSED with message_altered in the guidelines
# baseline using RFC 9421, whose reply signature covers the request's digest.

CONFIGS_15C = (*CONFIGS_15B, "bearer", "wire", "wire+bind", "wire9421")
EXPECTED_15C = ("MISSED", "REFUSED", "REFUSED", "REFUSED", "REFUSED", "REFUSED",
                "MISSED", "MISSED", "MISSED", "REFUSED")
REASON_15C = {"hop": "wrong_reply", "origin": "wrong_reply", "full": "wrong_reply",
              "actor": "wrong_reply", "actor+origin": "wrong_reply",
              "wire9421": "message_altered"}


async def c15c(w: World) -> str:
    held: list[Any] = []

    def hold(src: str, dst: str, response: dict) -> Any:
        if (src, dst) != ("alice", "assistant"):
            return None
        if not held:  # the first reply never reaches Alice
            held.append((response, dict(w.net.log[-1]["response_headers"])))
            return {"format": "text", "subformat": "english", "content": "(lost)"}
        return held[0]

    w.net.on_response = hold
    await try_ask(w)                       # acted on; its reply is withheld
    ok, result = await try_ask(w, "Also add one stapler.")
    if not ok:
        return "REFUSED"
    return "MISSED" if "A4 paper" in result[0] else "REFUSED"


async def run_15c() -> tuple[tuple[str, ...], list[list[str]]]:
    """Outcomes, and for each column the refusal codes at Alice's app in order.
    The first is always the withheld reply being refused; a REFUSED cell needs a
    second one, for the substituted reply."""
    row, codes = [], []
    for config in CONFIGS_15C:
        world = build(MODE.get(config, config), login=config != "shipped")
        row.append(await c15c(world))
        codes.append([code for name, hook, code in world.refusals()
                      if name == "alice" and hook == "client_ingress"])
    return tuple(row), codes


async def run_15b() -> tuple[tuple[str, ...], list[set[str]]]:
    row, codes = [], []
    for config in CONFIGS_15B:
        world = build(MODE.get(config, config), login=config != "shipped")
        row.append(await c15b(world))
        codes.append({code for _, _, code in world.refusals()})
    return tuple(row), codes



async def run_case_k(name: str, config: str, world_out: list | None = None) -> str:
    world = build(config, login=True, broker=name.startswith("K2"))
    if world_out is not None:
        world_out.append(world)
    return await CASES_K[name](world)


async def run_all_k() -> dict[str, tuple[str, ...]]:
    return {name: tuple([await run_case_k(name, config) for config in CONFIGS_K])
            for name in CASES_K}


if __name__ == "__main__":
    print(render(asyncio.run(run_all())))
    print()
    print(render(asyncio.run(run_all2()), EXPECTED2, CONFIGS2))
    print()
    print(render(asyncio.run(run_all_k()), EXPECTED_K, CONFIGS_K))
