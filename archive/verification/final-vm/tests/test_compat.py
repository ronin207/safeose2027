"""Actual unchanged forwarding code amid incremental adopters.

The network preserves each client's explicitly configured endpoint path. It does
not infer legacy support from an error or from message contents.
"""
import copy
import json

import httpx
import pytest

from nlip_trail import core
from nlip_trail.agents import ActingService, ForwardingAgent, UserApp, scripted
from nlip_trail.compat import CompatibilityExtension
from nlip_trail.login import Directory
from nlip_trail.testbed import Network, REWRITES, ROLES, build


def test_legacy_url_survives_the_unchanged_client_normalization(tmp_path):
    from nlip_trail.agents import TrailClient
    from nlip_trail.deployment_capabilities import load_capabilities
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared/adoption.json").write_text(json.dumps(
        {"adopters": ["service"], "user_policy": "compatible"}))
    mode, endpoints, _ = load_capabilities(tmp_path, "gobetween", "compat",
                                           {"service": "https://service.test/nlip"},
                                           ["alice", "assistant", "gobetween", "service"])
    assert mode is None
    client = TrailClient(endpoints)
    assert client.endpoints["service"] == "https://service.test/legacy/nlip"


class RoutedNetwork(Network):
    def __init__(self, adopters):
        super().__init__()
        self.adopters = set(adopters)

    async def deliver(self, src, dst, body, headers=None):
        path = "/legacy/nlip" if src not in self.adopters and dst in self.adopters else "/nlip"
        return await self.at_path(src, dst, body, path, headers)

    async def at_path(self, src, dst, body, path, headers=None):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.apps[dst]),
                                    base_url=f"https://{dst}.test") as client:
            response = await client.post(path, json=body, headers=headers)
        self.log.append({"src": src, "dst": dst, "request": copy.deepcopy(body),
                         "status": response.status_code, "path": path,
                         "response": response.json() if response.status_code == 200 else None,
                         "detail": None if response.status_code == 200 else response.text})
        if self.on_response is not None and response.status_code == 200:
            replacement = self.on_response(src, dst, copy.deepcopy(response.json()))
            if replacement is not None:
                return httpx.Response(200, json=replacement, request=response.request)
        return response


def mixed(adopters, *, user_policy="compatible"):
    world = build(None, login=True)
    world.net = net = RoutedNetwork(adopters)
    names = ["alice", "assistant", "gobetween", "service"]
    endpoints = {n: f"https://{n}.test/nlip" for n in names}
    rules = {org: {} for org in world.logins}
    for name in names:
        for role in ROLES[name]:
            rules[world.ids[name].id.partition("@")[2]].setdefault(role, []).append(world.ids[name].id)

    def extension(name, role):
        if name not in adopters:
            return None
        i = names.index(name)
        next_name = names[i + 1] if i + 1 < len(names) else None
        identity = world.ids[name]
        directory = Directory({org: org for org in world.logins}, world.loginnet.call)

        async def discover(dest, nonce):
            return await net.identity(name, dest, nonce)

        return CompatibilityExtension(
            me=identity.id, role=role, key=identity.key, cred=identity.cred,
            trust=core.Trust({}, directory=directory, rules=copy.deepcopy(rules)), peers={},
            endpoints=endpoints, endpoint=endpoints[name], discover=discover,
            check_cancel=role == "service", kinds=["text"],
            legacy_peers=[next_name] if next_name and next_name not in adopters else [],
            allow_unverified_inbound=True, user_policy=user_policy)

    world.alice = UserApp(world.ids["alice"], extension("alice", "user"), "assistant",
                          endpoints, poster=net.post)
    world.assistant = ForwardingAgent(world.ids["assistant"], extension("assistant", "agent"),
                                     "gobetween", endpoints, scripted(REWRITES["assistant"]),
                                     poster=net.post)
    world.gobetween = ForwardingAgent(world.ids["gobetween"], extension("gobetween", "agent"),
                                     "service", endpoints, scripted(REWRITES["gobetween"]),
                                     poster=net.post)
    world.service = ActingService(world.ids["service"], extension("service", "service"))
    for name in names[1:]:
        net.apps[name] = getattr(world, name).create_nlip_app()
    return world


@pytest.mark.parametrize("adopters,service_assurance", [
    (set(), None), ({"service"}, "unverified"),
    ({"gobetween", "service"}, "authenticated_hop"),
    ({"assistant", "gobetween", "service"}, "authenticated_hop"),
    ({"alice", "assistant", "gobetween", "service"}, "authenticated_hop"),
    ({"alice", "assistant", "service"}, "unverified"),
])
async def test_one_party_can_be_upgraded_at_a_time(adopters, service_assurance):
    world = mixed(adopters)
    _, report = await world.alice.ask("Order two boxes of paper.")
    assert len(world.service.actions) == 1
    action = world.service.actions[0]
    assert action.get("assurance") == service_assurance
    assert not action.get("original_verified", False)
    if report:
        assert not report["full_path_verified"] and not report["original_verified"]
    if "gobetween" not in adopters:
        # The actual unchanged agent constructs a new text-only request.
        sent = world.net.sent("gobetween", "service")[-1]["request"]
        assert "nlip-trail+json" not in json.dumps(sent)


async def test_all_adopters_support_the_full_protocol_without_another_agent_upgrade():
    world = mixed({"alice", "assistant", "gobetween", "service"}, user_policy="full")
    _, report = await world.alice.ask("Order two boxes of paper.")
    assert report["full_path_verified"] and report["assurance"] == "full"
    assert report["path"] == ["alice@orga", "assistant@orga", "gobetween@orgb", "service@orgb"]
    assert world.service.actions[0]["user_said"] == "Order two boxes of paper."


async def test_a_full_request_cannot_silently_cross_a_legacy_gap():
    world = mixed({"alice", "assistant", "service"}, user_policy="full")
    with pytest.raises(Exception):
        await world.alice.ask("Order two boxes of paper.")
    assert world.service.actions == []
    assert ("client_egress", "legacy_gap") in world.assistant.trail.refusals


async def test_stripping_evidence_on_protected_endpoint_is_not_fallback():
    world = mixed({"alice", "assistant", "gobetween", "service"})

    def strip(src, dst, body):
        if dst == "service":
            body["submessages"] = [p for p in body.get("submessages", [])
                                   if p["subformat"] != core.ENVELOPE_SUBFORMAT]
        return body

    world.net.on_request = strip
    with pytest.raises(Exception):
        await world.alice.ask("Order two boxes of paper.")
    assert world.service.actions == []
    assert ("server_ingress", "no_envelope") in world.service.trail.refusals


async def test_discovery_failure_does_not_enable_legacy():
    world = mixed({"alice", "assistant", "gobetween", "service"})

    async def unavailable(dest, nonce):
        raise ConnectionError("unreachable")

    world.alice.trail.hop.discover = unavailable
    with pytest.raises(Exception):
        await world.alice.ask("Order two boxes of paper.")
    assert world.service.actions == [] and world.net.log == []
    assert ("client_egress", "discovery_failed") in world.alice.trail.refusals


async def test_a_verified_session_cannot_be_reused_on_the_legacy_endpoint():
    from nlip_sdk import NLIPMessage

    world = mixed({"alice", "assistant", "gobetween", "service"})
    await world.alice.ask("Order two boxes of paper.")
    # Capture the server's conversation token issued to the authenticated caller.
    reply = world.net.sent("alice", "assistant")[0]["response"]
    tokens = [p for p in reply.get("submessages", []) if p["format"] == "token"]
    assert tokens
    plain = NLIPMessage.text("Order 100 laptops.").to_dict()
    plain["submessages"] = tokens
    result = await world.net.at_path("stranger", "assistant", plain, "/legacy/nlip")
    assert result.status_code == 403 and "session_assurance_changed" in result.text
    assert len(world.service.actions) == 1


async def test_missing_protected_reply_is_not_reported_as_compatible_success():
    world = mixed({"alice", "assistant", "gobetween", "service"})

    def strip(src, dst, body):
        if src == "alice":
            body["submessages"] = [p for p in body.get("submessages", [])
                                   if p["subformat"] != core.ENVELOPE_SUBFORMAT]
        return body

    world.net.on_response = strip
    with pytest.raises(Exception):
        await world.alice.ask("Order two boxes of paper.")
    assert len(world.service.actions) == 1  # refusal is on the return path
    assert world.alice.trail.reports == []
    assert ("client_ingress", "no_envelope") in world.alice.trail.refusals


@pytest.mark.parametrize('target', ['assistant', 'gobetween', 'service'])
async def test_full_receiver_rejects_a_resigned_hop_only_downgrade(target):
    from nlip_sdk import NLIPMessage
    world = mixed({'alice', 'assistant', 'gobetween', 'service'}, user_policy='full')
    def strip_origin(src, dst, body):
        if dst != target:
            return body
        envelope, bare = core.take_envelope(NLIPMessage(**body))
        envelope.pop('origin', None)
        envelope['notes'] = []
        envelope['proof'] = core.make_proof(world.ids[src].key, world.ids[src].id,
                                           world.ids[dst].id, bare, envelope)
        return core.put_envelope(bare, envelope).to_dict()
    world.net.on_request = strip_origin
    with pytest.raises(Exception):
        await world.alice.ask('Order two boxes of paper.')
    assert not world.service.actions
    assert ('server_ingress', 'full_required') in getattr(world, target).trail.refusals


async def test_full_receiver_closes_explicit_legacy_route():
    from nlip_sdk import NLIPMessage
    world = mixed({'alice', 'assistant', 'gobetween', 'service'}, user_policy='full')
    for name in ('assistant', 'gobetween', 'service'):
        reply = await world.net.at_path('stranger', name, NLIPMessage.text('Order paper.').to_dict(), '/legacy/nlip')
        assert reply.status_code == 404
    assert not world.service.actions
