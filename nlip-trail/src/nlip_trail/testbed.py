"""The four-party cast wired through an in-process network that an attacker controls.

Requests still pass through each party's real FastAPI app and UIUC pipeline; only
the socket is replaced, so a test can read, alter, drop or resend any message.
The same cast over real TLS sockets is in ``nlip_trail.serve``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from .agents import (ActingService, ForwardingAgent, Identity, UserApp, make_trail,
                     scripted)
from .actor import ActorExtension
from .core import Json, Key, Refused, Trust, issue_cred
from .extension import TrailExtension
from .login import Directory, LoginServer

ORG_OF = {"alice": "orga", "assistant": "orga", "gobetween": "orgb", "service": "orgb",
          "mallory": "orgb"}
BROKER_ORG = "orgc"  # an optional third organisation between the assistant and the go-between
REWRITES = {"assistant": "On behalf of a user at OrgA: {text}",
            "gobetween": "ORDER DESK: {text}", "broker": "VIA BROKER: {text}"}
# Second plan, rule 5: exact names per role. Mallory is an enrolled OrgB agent
# that misbehaves, so the rules list her; otherwise every case involving her
# would be refused by the list and would test nothing else.
ROLES = {"alice": ["users", "senders"], "assistant": ["senders", "forwarders", "peers"],
         "broker": ["senders", "forwarders", "peers"],
         "gobetween": ["senders", "forwarders", "peers"], "service": ["services", "peers"],
         "mallory": ["senders", "forwarders", "users"]}


class Network:
    def __init__(self) -> None:
        self.apps: dict[str, Any] = {}
        self.log: list[Json] = []
        self.on_request: Callable[[str, str, Json], Json | None] | None = None
        self.on_response: Callable[[str, str, Json], Json | None] | None = None
        self.who_answers: dict[str, str] = {}  # a name whose address another server answers

    async def post(self, src: str, dst: str, body: Json,
                   headers: dict[str, str] | None = None) -> httpx.Response:
        body = copy.deepcopy(body)
        if self.on_request is not None:
            body = self.on_request(src, dst, body) or body
        return await self.deliver(src, dst, body, headers)

    async def deliver(self, src: str, dst: str, body: Json,
                      headers: dict[str, str] | None = None) -> httpx.Response:
        """``headers`` are the HTTP headers the sender attached (the guidelines
        baseline keeps its credentials there). The body always travels as the
        same compact bytes, so a signature over the body can be checked."""
        from .wire import SIGNING_HEADERS, encode
        transport = httpx.ASGITransport(app=self.apps[dst])
        async with httpx.AsyncClient(transport=transport, base_url="https://net") as client:
            response = await client.post("/nlip", content=encode(body), headers={
                "content-type": "application/json", **(headers or {})})
        entry: Json = {"src": src, "dst": dst, "request": copy.deepcopy(body),
                       "headers": dict(headers or {}),
                       "status": response.status_code,
                       "response": response.json() if response.status_code == 200 else None,
                       "response_headers": dict(response.headers),
                       "detail": None if response.status_code == 200 else response.text}
        self.log.append(entry)
        if self.on_response is not None and response.status_code == 200:
            altered = self.on_response(src, dst, copy.deepcopy(entry["response"]))
            if altered is not None:
                # The attacker may also substitute the headers: return (body, headers).
                sent = dict(response.headers)
                if isinstance(altered, tuple):
                    altered, sent = altered
                keep = {h: sent[h] for h in SIGNING_HEADERS if h in sent}
                response = httpx.Response(200, content=encode(altered), request=response.request,
                                          headers={"content-type": "application/json", **keep})
        return response

    async def identity(self, src: str, dst: str, nonce: str) -> Json:
        """A client asking a server who it is (second plan)."""
        target = self.who_answers.get(dst, dst)
        transport = httpx.ASGITransport(app=self.apps[target])
        async with httpx.AsyncClient(transport=transport, base_url="https://net") as client:
            response = await client.get("/.well-known/nlip-identity", params={"nonce": nonce})
        response.raise_for_status()
        return response.json()

    def sent(self, src: str, dst: str) -> list[Json]:
        return [e for e in self.log if e["src"] == src and e["dst"] == dst]


class LoginNet:
    """The login servers, reachable or not, with every answer open to tampering."""

    def __init__(self, servers: dict[str, LoginServer]) -> None:
        self.servers = servers
        self.down: set[str] = set()
        self.on_answer: Callable[[str, str, Json, Json], Json | None] | None = None

    async def call(self, address: str, op: str, payload: Json) -> Json:
        if address in self.down:
            raise ConnectionError(f"login server {address} unreachable")
        answer = self.servers[address].handle(op, copy.deepcopy(payload))
        if self.on_answer is not None:
            answer = self.on_answer(address, op, payload, copy.deepcopy(answer)) or answer
        return answer


@dataclass
class World:
    mode: str | None
    net: Network
    ids: dict[str, Identity]
    anchors: dict[str, Key]
    trust: Trust
    alice: UserApp
    assistant: ForwardingAgent
    gobetween: ForwardingAgent
    service: ActingService
    options: Json = field(default_factory=dict)
    logins: dict[str, LoginServer] = field(default_factory=dict)
    loginnet: LoginNet | None = None
    broker: ForwardingAgent | None = None
    wires: dict[str, Any] = field(default_factory=dict)  # the guidelines baseline, per party

    @property
    def base(self) -> str | None:
        """Which of our own configurations the comparison design is built on."""
        return {"actor": "hop", "actor+origin": "origin"}.get(self.mode or "", self.mode)

    def parties(self) -> list[str]:
        return ["alice", "assistant", *(["broker"] if self.broker else []), "gobetween",
                "service"]

    def refusals(self) -> list[tuple[str, str, str]]:
        """(entity, hook, code) for every refusal, in no particular order."""
        out = []
        for name in self.parties():
            trail = getattr(self, name).trail or self.wires.get(name)
            out += [(name, hook, code) for hook, code in (trail.refusals if trail else [])]
        return out

    def round_trips(self) -> int:
        return sum(getattr(self, n).trail.trust.directory.round_trips for n in self.parties()
                   if getattr(self, n).trail and getattr(self, n).trail.trust
                   and getattr(self, n).trail.trust.directory)


def make_identities(names: dict[str, str] = ORG_OF, *, now: float | None = None,
                    lifetime: float = 86400.0) -> tuple[dict[str, Identity], dict[str, Key]]:
    anchors = {org: Key() for org in sorted(set(names.values()))}
    ids = {}
    for name, org in names.items():
        key = Key()
        identity = f"{name}@{org}"
        ids[name] = Identity(name, identity, key,
                             issue_cred(anchors[org], org, identity, key,
                                        lifetime=lifetime, now=now))
    return ids, anchors


def build(mode: str | None = "full", *, rewrites: dict[str, Any] | None = None,
          login: bool = False, broker: bool = False, ttl: float = 10.0,
          rules: bool | None = None, cancel_check: bool | None = None,
          **options: Any) -> World:
    """``mode``: "full", "origin", "hop", None for NLIP as shipped, or the
    comparison designs "actor" and "actor+origin".

    ``login=False`` is the first plan: keys and trust set by hand, identities of
    neighbours configured. ``login=True`` is the second plan: one login server
    per organisation, keys and neighbours discovered, status checked, rules on.
    """
    actor = mode in ("actor", "actor+origin")
    wired = mode in ("wire", "wire+bind", "wire9421")  # the guidelines baseline, wire.py
    login = login or actor or wired or mode == "bearer"
    names = dict(ORG_OF)
    if broker:
        names["broker"] = BROKER_ORG
    clock = options.get("clock")
    ids, anchors = make_identities(names, now=clock() if clock else None)
    net = Network()
    endpoints = {name: f"https://{name}.test/nlip" for name in ids}
    rewrites = {**{k: scripted(v) for k, v in REWRITES.items()}, **(rewrites or {})}
    logins: dict[str, LoginServer] = {}
    loginnet = None
    if login:
        for org, key in anchors.items():
            logins[org] = LoginServer(org, key, **({"clock": clock} if clock else {}))
            logins[org].peer_anchors = {o: k.pub for o, k in anchors.items() if o != org}
        for identity in ids.values():
            identity.cred = logins[identity.id.partition("@")[2]].enrol(
                identity.id, identity.key.pub, identity.key.kid)
        loginnet = LoginNet(logins)
    use_rules = login if rules is None else rules
    rule_table = {org: {} for org in anchors}
    for name, roles in ROLES.items():
        if name in ids:
            for role in roles:
                rule_table[names[name]].setdefault(role, []).append(ids[name].id)

    wires: dict[str, Any] = {}

    def wire(name: str):
        if not wired:
            return None
        from .wire import WireAuth
        wires[name] = WireAuth(
            me=ids[name].id, key=ids[name].key, peers={n: i.id for n, i in ids.items()},
            endpoint=endpoints[name], logins=list(anchors), ask=loginnet.call,
            rules=copy.deepcopy(rule_table) if use_rules else None,
            bind_session=(mode != "wire"), ttl=ttl,
            sig="9421" if mode == "wire9421" else "jws",
            **({"clock": clock} if clock else {}))
        return wires[name]

    def trail(name: str, role: str):
        if mode is None or wired:
            return None
        if mode == "bearer":
            from .bearer import BearerExtension
            return BearerExtension(
                me=ids[name].id, key=ids[name].key, peers={n: i.id for n, i in ids.items()},
                logins=list(anchors), ask=loginnet.call,
                rules=copy.deepcopy(rule_table) if use_rules else None,
                **({"clock": clock} if clock else {}))
        extra: dict[str, Any] = dict(options)
        if login:
            directory = Directory({org: org for org in anchors}, loginnet.call, ttl=ttl,
                                  **({"clock": clock} if clock else {}))
            own = Trust({}, directory=directory,
                        rules=copy.deepcopy(rule_table) if use_rules else None)
            peers: dict[str, str] = {}

            async def discover(dest: str, nonce: str, name: str = name) -> Json:
                return await net.identity(name, dest, nonce)

            extra.update(endpoint=endpoints[name], endpoints=endpoints, discover=discover,
                         check_cancel=(role == "service" and mode not in ("hop", "actor")
                                       and (not actor if cancel_check is None
                                            else cancel_check)),
                         kinds=["text"] if use_rules else None)
        else:
            # Each party holds its own trust settings, as separate organisations would.
            own = Trust({org: key.pub for org, key in anchors.items()})
            peers = {n: identity.id for n, identity in ids.items()}
        common = dict(me=ids[name].id, role=role, key=ids[name].key, cred=ids[name].cred,
                      trust=own, peers=peers, **extra)
        if actor:
            return ActorExtension(with_origin=(mode == "actor+origin"), **common)
        return TrailExtension(mode=mode, **common)

    chain = ["assistant", *(["broker"] if broker else []), "gobetween", "service"]
    alice = UserApp(ids["alice"], trail("alice", "user"), "assistant", endpoints,
                    wire=wire("alice"), poster=net.post)
    agents: dict[str, ForwardingAgent] = {}
    for index, name in enumerate(chain[:-1]):
        agents[name] = ForwardingAgent(ids[name], trail(name, "agent"), chain[index + 1],
                                       endpoints, rewrites[name], wire=wire(name),
                                       poster=net.post)
    service = ActingService(ids["service"], trail("service", "service"), wire("service"))
    for name, server in (*agents.items(), ("service", service)):
        net.apps[name] = server.create_nlip_app()
    shared = Trust({org: key.pub for org, key in anchors.items()})
    return World(mode, net, ids, anchors, shared, alice, agents["assistant"],
                 agents["gobetween"], service, dict(options), logins, loginnet,
                 agents.get("broker"), wires)
