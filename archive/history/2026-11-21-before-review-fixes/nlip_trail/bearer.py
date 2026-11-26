"""Baseline: a bearer token in NLIP's authentication-token submessage.

ECMA-430 clause 6.2.2 defines a token submessage whose subformat begins with
"authentication", says its content is opaque and interpreted by the end-points,
and obliges the receiver to return it unmodified. It does not say what the
credential is. This baseline fills that in with the simplest common choice:

  - each sender asks its own organisation's login server for a signed token
    naming itself and the receiver, valid 10 minutes (guidelines ID-7), and
    reuses it until it is about to expire;
  - the receiver checks the login server's signature, that the token is for it,
    that it has not expired, and that the sender is allowed by its rules;
  - the receiver returns the token in its reply, as clause 6.2 requires.

Nothing ties the token to a key, a message, a session or a request, and nothing
remembers a message. The token sits in the NLIP message, so unlike the guidelines
baseline this one is an ordinary UIUC security extension. It is not our proposal.

UIUC's library spells the reserved subformat "authorization"; this uses the
standard's "authentication".
"""

from __future__ import annotations

import time
from typing import Any, Awaitable, Callable

from nlip_sdk import NLIPMessage
from nlip_sdk.nlip_security_extensions import SecurityDecision, SecurityEvent, SecurityExtension

from . import core, wire
from .core import Json, Key, Refused, org_of

SUBFORMAT = "authentication"
Ask = Callable[[str, str, Json], Awaitable[Json]]


def split(message: NLIPMessage) -> tuple[list[Json], NLIPMessage]:
    """(authentication token parts, the message without them)."""
    body = message.to_dict()
    parts = body.get("submessages") or []
    mine = [p for p in parts if str(p.get("format", "")).casefold() == "token"
            and str(p.get("subformat", "")).casefold().startswith(SUBFORMAT)]
    if mine:
        rest = [p for p in parts if p not in mine]
        if rest:
            body["submessages"] = rest
        else:
            body.pop("submessages", None)
    return mine, NLIPMessage.model_validate(body)


class BearerExtension(SecurityExtension):
    def __init__(self, *, me: str, key: Key, peers: dict[str, str], logins: list[str],
                 ask: Ask, rules: dict | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.me, self.key, self.ask, self.clock = me, key, ask, clock
        self.peers = {name.casefold(): identity for name, identity in peers.items()}
        self.logins, self.rules = list(logins), rules
        self._anchors: dict[str, str] = {}
        self._held: dict[str, tuple[str, float]] = {}   # audience -> (token, exp)
        self._sender: dict[str, str] = {}               # server session id -> authenticated sender
        self._echo: dict[str, Json] = {}                # server session id -> token to return
        self.refusals: list[tuple[str, str]] = []
        self.timings: list[tuple[str, float]] = []
        self.reports: list[Json] = []
        self.trust = None  # no key directory in this baseline

    # What the agents call on any extension.
    def link(self, outbound_session_id: str, inbound_session_id: str) -> None:
        return None

    def forget(self, server_session_id: str) -> None:
        self._sender.pop(server_session_id, None)
        self._echo.pop(server_session_id, None)

    def describe(self, server_session_id: str) -> Json:
        sender = self._sender.get(server_session_id)
        return {"sender": sender} if sender else {}

    def hello(self, nonce: str) -> Json:
        raise Refused("not_offered", "this baseline has no discovery")

    async def _call(self, org: str, op: str, payload: Json) -> Json:
        try:
            return await self.ask(org, op, payload)
        except Refused:
            raise
        except Exception as error:
            raise Refused("login_unavailable", type(error).__name__) from error

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        hook = f"{event.component}_{event.point.value}"
        started = time.perf_counter()
        try:
            message = await getattr(self, f"_{hook}")(event)
        except Refused as refusal:
            self.refusals.append((hook, refusal.code))
            return SecurityDecision.block(str(refusal))
        finally:
            self.timings.append((hook, time.perf_counter() - started))
        return SecurityDecision.replace(message)

    async def _client_egress(self, event: SecurityEvent) -> NLIPMessage:
        audience = self.peers.get((event.peer or "").casefold())
        if audience is None:
            raise Refused("unknown_peer", str(event.peer))
        now = self.clock()
        held = self._held.get(audience)
        if held is None or now >= held[1] - 30.0:
            org = org_of(self.me)
            answer = await self._call(org, "token", {
                "dpop": wire.dpop_make(self.key, "POST", wire.login_url(org), now),
                "audience": audience, "subject_token": None, "bearer": True})
            token = answer["access_token"]
            held = (token, wire.jwt_parts(token)[1]["exp"])
            self._held[audience] = held
        _, bare = split(event.message)
        bare.add_token(held[0], SUBFORMAT, self.me)
        return bare

    async def _server_ingress(self, event: SecurityEvent) -> NLIPMessage:
        parts, bare = split(event.message)
        if len(parts) != 1 or not isinstance(parts[0].get("content"), str):
            raise Refused("no_token")
        _, claims, signed, sig = wire.jwt_parts(parts[0]["content"])
        iss = claims.get("iss")
        if iss not in self.logins:
            raise Refused("untrusted_org", str(iss))
        if iss not in self._anchors:
            self._anchors[iss] = (await self._call(iss, "keys", {}))["pub"]
        wire._verify(self._anchors[iss], signed, sig, "bad_signature")  # noqa: SLF001
        now = self.clock()
        if claims.get("aud") != self.me:
            raise Refused("wrong_audience", "token is for someone else")
        if not (isinstance(claims.get("exp"), (int, float)) and now < claims["exp"]):
            raise Refused("stale", "token")
        sender = claims.get("sub")
        if not isinstance(sender, str) or org_of(sender) != iss:
            raise Refused("untrusted_issuer", "token not issued by the sender's login server")
        if self.rules is not None and sender not in self.rules.get(iss, {}).get("senders", []):
            raise Refused("not_permitted", f"{sender} as sender")
        self._sender[event.session.id] = sender
        self._echo[event.session.id] = parts[0]
        return bare  # the agent's handler and model never see the token

    async def _server_egress(self, event: SecurityEvent) -> NLIPMessage:
        part = self._echo.get(event.session.id)
        if part is not None:  # ECMA-430 6.2: return a received token unmodified
            event.message.add_token(part["content"], part["subformat"], part.get("label"))
        return event.message

    async def _client_ingress(self, event: SecurityEvent) -> NLIPMessage:
        return split(event.message)[1]  # nothing in a reply is checked
