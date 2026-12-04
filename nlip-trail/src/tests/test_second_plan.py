"""Tasks 2.2 to 2.4: discovery, key status, withdrawal of trust, cancelling one
request. Full trail, one login server per organisation, exact-name rules.

Written before the tests were run:

| Situation                                                                 | Expected |
| ---                                                                       | --- |
| OrgB verifies OrgA's notes; no party is given any key or neighbour id     | accepted |
| a key that claims an OrgA name but is signed by OrgB's login server       | refused (misuse case 14) |
| a server answers "who are you" with another agent's published credential  | refused before any request is sent |
| a server relays the real agent's answer from another address              | refused before any request is sent |
| identity trusted but not listed for the role it acts in                   | refused |
| a control message, or content that is not text                            | refused |
| login server unreachable, no answer remembered                            | refused (fails closed) |
| an agent's login server unreachable, answer remembered, younger than 10 s | accepted |
| an agent's login server unreachable, remembered answer older than 10 s    | refused |
| the USER's login server unreachable, key answers remembered               | predicted accepted, OBSERVED REFUSED: the cancellation check asks the user's login server on every request, so that server must be up for anything to be acted on |
| the same, with the cancellation check switched off                        | accepted |
| key revoked, "good" remembered and younger than 10 s                      | ACCEPTED: this is the revocation delay |
| key revoked, remembered answer older than 10 s                            | refused |
| an old signed "good" answer shown again after revocation                  | refused |
| a status answer signed by another organisation's login server             | refused |
| trust in an organisation withdrawn while a session is open                | next message refused |
| the user cancels a request before the service acts                        | refused before the action |
| another user of the same organisation cancels it                          | no effect, action happens |
| a cancellation arrives after the action                                   | action stands; nothing undoes it |
| a cancellation signed with a revoked key                                  | login server refuses it |

No test yet:
| a login server's own key replaced or stolen                               | untested; its key is kept for the life of the process (third plan) |
| the TLS certificate authority in the demo                                 | untested; one demo authority is handed to every party by the setup command |
| many unauthenticated messages making a party query login servers          | untested; each message can trigger up to 20 status questions |
"""

import copy

import httpx

import pytest
from nlip_sdk import NLIPMessage

from nlip_trail import core
from nlip_trail.misuse import ASK, try_ask
from nlip_trail.testbed import build


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def codes(world) -> set[str]:
    return {code for _, _, code in world.refusals()}


async def test_no_key_or_neighbour_identity_is_configured_by_hand() -> None:
    world = build("full", login=True)
    for name in world.parties():
        trail = getattr(world, name).trail
        assert trail.trust.anchors == {} and trail.peers == {}
    _, report = await world.alice.ask(ASK)
    assert report["path"][-1] == "service@orgb"
    assert world.service.trail.trust.directory.anchor("orga") == world.anchors["orga"].pub


async def test_server_showing_another_agents_credential_is_refused() -> None:
    world = build("full", login=True)
    # The go-between's address is answered by Mallory's server, which shows the
    # go-between's real, public credential but can only sign with its own key.
    mallory, real = world.ids["mallory"], world.ids["gobetween"]

    honest = world.net.identity

    async def identity(src: str, dst: str, nonce: str) -> dict:
        if dst != "gobetween":
            return await honest(src, dst, nonce)
        hello = mallory.key.sign("hello", {"id": real.id, "kid": real.key.kid, "nonce": nonce,
                                           "endpoint": "https://gobetween.test/nlip",
                                           "iat": world.assistant.trail.clock()})
        return {"cred": real.cred, "hello": hello}

    world.net.identity = identity  # type: ignore[method-assign]
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert world.net.sent("assistant", "gobetween") == []  # nothing was disclosed to it
    assert ("assistant", "client_egress", "bad_signature") in world.refusals()


async def test_relayed_identity_answer_from_another_address_is_refused() -> None:
    world = build("full", login=True)
    world.net.who_answers["gobetween"] = "service"  # a real server, at the wrong address
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert world.net.sent("assistant", "gobetween") == []
    assert ("assistant", "client_egress", "bad_hello") in world.refusals()


async def test_identity_not_listed_for_its_role_is_refused() -> None:
    world = build("full", login=True)
    world.service.trail.trust.rules["orga"]["forwarders"] = []
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == [] and "not_permitted" in codes(world)


@pytest.mark.parametrize("kind", ["control", "structured"])
async def test_only_text_requests_are_accepted(kind: str) -> None:
    world = build("full", login=True)
    message = (NLIPMessage.control("shutdown") if kind == "control"
               else NLIPMessage.structured({"order": "100 laptops"}))
    with pytest.raises(Exception):
        await world.alice.client.session("assistant").send(message)
    assert world.service.actions == [] and "kind_not_accepted" in codes(world)


@pytest.mark.parametrize("down,remembered,wait,cancel_check,accepted", [
    ({"orga", "orgb"}, False, 0, True, False),
    ({"orgb"}, True, 5, True, True),
    ({"orgb"}, True, 11, True, False),
    ({"orga"}, True, 5, True, False),   # the finding: the user's login server is needed every time
    ({"orga"}, True, 5, False, True),
])
async def test_login_server_unreachable(down, remembered, wait, cancel_check, accepted) -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    world.service.trail.check_cancel = cancel_check
    if remembered:
        await world.alice.ask(ASK)
    world.loginnet.down.update(down)
    clock.now += wait
    before = len(world.service.actions)
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert ok is accepted and (len(world.service.actions) > before) is accepted
    if not accepted and remembered:
        assert "status_unavailable" in codes(world)


@pytest.mark.parametrize("wait,accepted", [(5, True), (11, False)])
async def test_revoked_key_works_until_the_remembered_answer_expires(wait, accepted) -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    await world.alice.ask(ASK)
    world.logins["orgb"].revoke(world.ids["gobetween"].key.kid)
    clock.now += wait
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert ok is accepted and len(world.service.actions) == (2 if accepted else 1)
    if not accepted:
        assert "credential_revoked" in codes(world)


async def test_old_good_answer_shown_again_after_revocation_is_refused() -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    kid = world.ids["gobetween"].key.kid
    old: list[dict] = []

    def record_then_replay(address, op, payload, answer):
        if op == "status" and payload["subject"] == kid:
            if not old:
                old.append(copy.deepcopy(answer))
            elif answer["state"] == "revoked":
                return old[0]
        return None

    world.loginnet.on_answer = record_then_replay
    await world.alice.ask(ASK)
    world.logins["orgb"].revoke(kid)
    clock.now += 11
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert not ok and len(world.service.actions) == 1 and "status_unavailable" in codes(world)


async def test_status_signed_by_another_organisations_login_server_is_refused() -> None:
    world = build("full", login=True)
    kid = world.ids["gobetween"].key.kid

    def forged(address, op, payload, answer):
        if op == "status" and payload["subject"] == kid:
            body = {k: v for k, v in answer.items() if k not in ("v", "typ", "sig")}
            body.update(state="good", iss_kid=world.anchors["orga"].kid)
            return world.anchors["orga"].sign("status", body)
        return None

    world.logins["orgb"].revoke(kid)
    world.loginnet.on_answer = forged
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == [] and "status_unavailable" in codes(world)


async def test_trust_withdrawn_during_an_open_session() -> None:
    world = build("full", login=True)
    await world.alice.ask(ASK)
    world.service.trail.trust.withdraw("orga")
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert not ok and len(world.service.actions) == 1
    assert ("service", "server_ingress", "untrusted_org") in world.refusals()


def cancel_in_flight(world, signer: str) -> None:
    """Sign a cancellation while the request is between go-between and service."""
    seen: dict = {}

    def on_request(src, dst, body):
        if (src, dst) == ("alice", "assistant"):
            seen["rid"] = core.take_envelope(NLIPMessage.model_validate(body))[0]["origin"]["rid"]
        if (src, dst) == ("gobetween", "service"):
            who = world.ids[signer]
            cancel = who.key.sign("cancel", {"rid": seen["rid"], "iss": who.id,
                                             "kid": who.key.kid, "iat": world.alice.trail.clock()})
            world.logins[who.id.partition("@")[2]].handle("cancel", cancel)
        return None

    world.net.on_request = on_request


async def test_user_cancels_before_the_service_acts() -> None:
    world = build("full", login=True)
    cancel_in_flight(world, "alice")
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert ("service", "server_ingress", "request_cancelled") in world.refusals()


async def test_someone_else_cannot_cancel_the_request() -> None:
    world = build("full", login=True)
    cancel_in_flight(world, "assistant")  # same organisation, valid key, not the user
    ok, _ = await try_ask(world)
    assert ok and len(world.service.actions) == 1


async def test_cancellation_after_the_action_changes_nothing() -> None:
    world = build("full", login=True)
    _, report = await world.alice.ask(ASK)
    await world.alice.cancel(report["rid"])
    assert ("alice@orga", report["rid"]) in world.logins["orga"].cancelled
    assert len(world.service.actions) == 1


async def test_cancellation_signed_with_a_revoked_key_is_refused_by_the_login_server() -> None:
    world = build("full", login=True)
    _, report = await world.alice.ask(ASK)
    world.logins["orga"].revoke(world.ids["alice"].key.kid)
    with pytest.raises(core.Refused, match="credential_revoked"):
        await world.alice.cancel(report["rid"])


async def test_honest_request_is_not_refused_when_a_remembered_status_is_about_to_expire() -> None:
    """Found on 20 November 2026 in a fresh-environment run: a remembered status
    could expire between the moment it was judged fresh enough and the moment a
    check read it, and the honest request was refused (status_unavailable). The
    clock here moves 1 ms each time it is read, and the second request is placed
    at every 2 ms step across the 10-second mark."""
    refused = []
    for step in range(120):
        now = [1_800_000_000.0]

        def clock() -> float:
            now[0] += 0.001
            return now[0]

        world = build("full", login=True, clock=clock, ttl=10.0)
        await world.alice.ask(ASK)
        now[0] += 9.90 + step * 0.002
        try:
            await world.alice.ask("Also add one stapler.")
        except Exception:
            refused.append((step, sorted(set(world.refusals()))))
    assert refused == []


async def test_every_party_on_a_path_must_run_the_same_configuration() -> None:
    """Adoption is path by path, not agent by agent (docs/trade-offs.md)."""
    world = build("full", login=True)
    plain = NLIPMessage.text(ASK).to_dict()            # a sender without the extension
    reply = await world.net.deliver("alice", "assistant", plain)
    assert reply.status_code == 403 and "no_envelope" in reply.text
    world = build("full", login=True)
    world.service.trail.mode = "hop"                   # a receiver in a lesser configuration
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert ("service", "server_ingress", "malformed") in world.refusals()


# Early refresh and outages (rule 9 of docs/acceptance-rules.md). A status is asked
# again from 9 s. Written before these were run:
#
# | Between 9 s and 10 s after the last good answer                    | Expected |
# | ---                                                                | --- |
# | the agent's login server cannot be reached                         | accepted on the remembered answer |
# | the same, and then a request after 10 s, server still unreachable  | refused: the answer's age is never reset |
# | the login server answers "revoked"                                 | refused as revoked |
# | an old signed "good" answer is shown again in place of the new one | refused: an invalid answer is not a reason to keep the old one |
# | the login server refuses the question                              | refused |
async def test_unreachable_login_server_does_not_shorten_a_remembered_answer() -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    world.service.trail.check_cancel = False
    await world.alice.ask(ASK)
    world.loginnet.down.add("orgb")
    clock.now += 9.5
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert ok and len(world.service.actions) == 2
    clock.now += 1.0   # 10.5 s after the only good answer
    ok, _ = await try_ask(world, "And one ruler.")
    assert not ok and len(world.service.actions) == 2 and "status_unavailable" in codes(world)


async def test_revoked_answer_in_the_early_refresh_replaces_the_remembered_one() -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    world.service.trail.check_cancel = False
    await world.alice.ask(ASK)
    world.logins["orgb"].revoke(world.ids["gobetween"].key.kid)
    clock.now += 9.5
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert not ok and len(world.service.actions) == 1 and "credential_revoked" in codes(world)


@pytest.mark.parametrize("kind", ["old_answer_shown_again", "question_refused"])
async def test_invalid_answer_in_the_early_refresh_is_not_a_reason_to_keep_the_old_one(kind) -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    world.service.trail.check_cancel = False
    kid = world.ids["gobetween"].key.kid
    old: list[dict] = []

    def tamper(address, op, payload, answer):
        if op == "status" and payload["subject"] == kid:
            if not old:
                old.append(copy.deepcopy(answer))
            elif not armed:
                return None
            elif kind == "old_answer_shown_again":
                return old[0]
            else:
                raise core.Refused("refused")
        return None

    armed: list[bool] = []
    world.loginnet.on_answer = tamper
    await world.alice.ask(ASK)
    armed.append(True)
    clock.now += 9.5
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert not ok and len(world.service.actions) == 1 and "status_unavailable" in codes(world)


@pytest.mark.parametrize("failure,kept", [
    (httpx.ConnectError("no route"), True),          # the server was not reached
    (httpx.ReadTimeout("slow"), True),
    (httpx.HTTPStatusError("500", request=httpx.Request("POST", "https://login"),
                           response=httpx.Response(500)), False),  # it answered, badly
    (ValueError("not json"), False),
])
async def test_only_a_transport_failure_keeps_a_remembered_answer(failure, kept) -> None:
    """The directory alone, with the failures a real HTTP caller raises."""
    from nlip_trail.login import Directory, LoginServer
    now, fail = [1_800_000_000.0], []
    server = LoginServer("orgb", clock=lambda: now[0])

    async def call(address: str, op: str, payload: dict) -> dict:
        if fail:
            raise fail[0]
        return server.handle(op, payload)

    directory = Directory({"orgb": "https://login"}, call, ttl=10.0, clock=lambda: now[0])
    await directory.refresh([("orgb", "some-key")])
    first = directory.state("orgb", "some-key", now[0])
    assert first != "unavailable"
    fail.append(failure)
    now[0] += 9.5
    await directory.refresh([("orgb", "some-key")])
    assert directory.state("orgb", "some-key", now[0]) == (first if kept else "unavailable")
    now[0] += 1.0   # past its time: never extended
    await directory.refresh([("orgb", "some-key")])
    assert directory.state("orgb", "some-key", now[0]) == "unavailable"
