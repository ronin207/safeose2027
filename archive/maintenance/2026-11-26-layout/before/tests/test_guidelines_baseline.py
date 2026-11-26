"""The guidelines baseline (nlip_trail/wire.py): it is a comparison design, so these
tests check that it is built as described, not that it is good.

Matrix of what is tested for its replay memory and bindings:

| Object            | resent as is | used by another key | sent to another party | altered |
| ----------------- | ------------ | ------------------- | --------------------- | ------- |
| request + headers | 06, 06c      | 02, 16              | 07                    | 11      |
| reply + header    | 15           | not tested          | 15b (missed: by design) | below |
| conversation token| not a replay | 02b (both columns)  | not tested            | n/a     |

Not tested: a token used after its 10 minutes, a restart of a server (its replay
memory is in the process), two servers sharing one identity.
"""

import pytest

from nlip_trail import wire
from nlip_trail.misuse import ASK
from nlip_trail.misuse_wire import CASES_W, CONFIGS_W, EXPECTED_W, reason_for, run_case_w
from nlip_trail.testbed import build

CELLS = [(case, config) for case in CASES_W for config in CONFIGS_W]


@pytest.mark.parametrize("case,config", CELLS)
async def test_cell_matches_prediction(case: str, config: str) -> None:
    worlds: list = []
    outcome = await run_case_w(case, config, worlds)
    assert outcome == EXPECTED_W[case][CONFIGS_W.index(config)]
    if outcome == "REFUSED":
        assert reason_for(case, config) in {code for _, _, code in worlds[0].refusals()}


@pytest.mark.parametrize("config", CONFIGS_W)
async def test_honest_requests_and_the_record(config: str) -> None:
    world = build(config)
    await world.alice.ask(ASK)
    await world.alice.ask("Also add one stapler.")
    assert [a["session_turn"] for a in world.service.actions] == [1, 2]
    assert world.service.actions[0]["user"] == "alice@orga"
    assert world.service.actions[0]["path"] == ["assistant@orga", "gobetween@orgb"]
    assert world.refusals() == []


async def test_altered_reply_is_refused() -> None:
    world = build("wire")

    def alter(src: str, dst: str, body: dict):
        if (src, dst) == ("alice", "assistant"):
            body["content"] = "Done: something else"
            return body
        return None

    world.net.on_response = alter
    with pytest.raises(Exception):
        await world.alice.ask(ASK)
    assert ("alice", "client_ingress", "message_altered") in world.refusals()


async def test_rfc9421_fields_are_sent_and_a_changed_address_is_refused() -> None:
    world = build("wire9421")
    await world.alice.ask(ASK)
    sent = world.net.sent("gobetween", "service")[0]
    assert {wire.H_DIGEST, wire.H_INPUT, wire.H_SIGNATURE} <= set(sent["headers"])
    assert wire.REQUEST_COVERED in sent["headers"][wire.H_INPUT]
    assert '"content-digest";req' in sent["response_headers"][wire.H_INPUT]
    # The signature covers the target address: the same signed request sent to
    # another party's address fails there even before its token is looked at.
    service = world.wires["service"]
    with pytest.raises(Exception) as error:
        wire.http_sig_check(sent["headers"], wire.REQUEST_COVERED,
                            ["POST", "https://elsewhere.test/nlip", sent["headers"][wire.H_DIGEST]],
                            world.ids["gobetween"].key.pub, service.clock())
    assert "message_altered" in str(error.value)


async def test_credentials_are_http_headers_only() -> None:
    """The NLIP message itself carries nothing: UIUC's hooks would see no credential."""
    world = build("wire")
    await world.alice.ask(ASK)
    sent = world.net.sent("gobetween", "service")[0]
    assert set(sent["headers"]) == {wire.H_AUTH, wire.H_DPOP, wire.H_SIG, "traceparent"}
    assert "submessages" not in sent["request"] or not any(
        "trail" in str(p.get("subformat", "")) for p in sent["request"]["submessages"])


def test_signature_base_reproduces_rfc9421_ed25519_example() -> None:
    """RFC 9421 appendix B.2.6 with the key of B.1.4. Ed25519 is deterministic, so
    our signature-base code and encoding must reproduce the published signature."""
    import base64

    from cryptography.hazmat.primitives import serialization

    private = serialization.load_pem_private_key(
        b"-----BEGIN PRIVATE KEY-----\n"
        b"MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n"
        b"-----END PRIVATE KEY-----\n", password=None)
    covered = '"date" "@method" "@path" "@authority" "content-type" "content-length"'
    values = ["Tue, 20 Apr 2021 02:07:55 GMT", "POST", "/foo", "example.com",
              "application/json", "18"]
    params = f'({covered});created=1618884473;keyid="test-key-ed25519"'
    base = wire.signature_base(covered, values, params)
    assert base.splitlines()[-1] == f'"@signature-params": {params}' and not base.endswith("\n")
    published = ("wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1"
                 "u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==")
    assert base64.b64encode(private.sign(base.encode())).decode() == published


@pytest.mark.parametrize("field", ["azp", "client_id"])
async def test_authorized_party_must_match_actor(field):
    from nlip_trail.core import Refused
    world = build("wire9421")
    sender, receiver = world.wires["alice"], world.wires["assistant"]
    token = await sender.token_for(receiver.me, None)
    header, claims, _, _ = wire.jwt_parts(token)
    claims[field] = "gobetween@orgb"
    changed = wire.jwt_make(world.anchors["orga"], header, claims)
    body = wire.encode({"format": "text", "content": "hello"})
    with pytest.raises(Refused, match="authorized party"):
        await receiver.check_request(sender.headers(changed, receiver.endpoint, body), body)


@pytest.mark.parametrize("kind", ["missing_nbf", "future", "overlong", "expired"])
async def test_detached_reply_validity_window(kind):
    from nlip_trail.core import Refused
    world = build("wire+bind")
    sender, receiver = world.wires["assistant"], world.wires["alice"]
    now = receiver.clock()
    body = b'{"content":"answer"}'
    head = {"kid": sender.key.kid, "iss": sender.me, "iat": int(now), "nbf": int(now),
            "exp": int(now + 300), "jti": "fresh-reply"}
    if kind == "missing_nbf":
        del head["nbf"]
    elif kind == "future":
        head.update(iat=int(now + 100), nbf=int(now + 100), exp=int(now + 400))
    elif kind == "overlong":
        head["exp"] = int(now + 301)
    else:
        head.update(iat=int(now - 400), nbf=int(now - 400), exp=int(now - 100))
    with pytest.raises(Refused, match="stale"):
        await receiver.check_response("assistant", {wire.H_SIG: wire.detached_make(sender.key, head, body)}, body)
