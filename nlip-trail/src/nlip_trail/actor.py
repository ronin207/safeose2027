"""The comparison design: login-server-issued tokens with an actor chain.

This is what NLIP's security guidelines recommend for delegated flows (token
exchange, audience check, an actor claim, sender-constrained tokens; controls
ID-4 and ID-5), built on the same message-level sender proof as our ``hop``
configuration so that only the token chain differs. It is not our proposal.

Each party asks its own organisation's login server for a token before it
sends. The user's token names the user. An agent exchanges the token it
received for one that keeps the user and appends the agent to the actor chain.
The receiver checks the login server's signature, that the token is for it,
and that the sender holds the token.

RFC 8693 section 4.1 says earlier actors are "informational only and are not to
be considered in access control decisions". Points where this build is stronger
than the RFC and the guidelines, to give the comparison its best case:
  S1  a token can be exchanged once (login server) and used once (receiver)
  S2  the request id (txn) is carried through every exchange and used once
  S3  with_origin: the user's signed request travels too, and must match the
      token's user and request id, and name the first actor as its addressee
  S4  with_origin: the service's receipt covers the token it accepted, and the
      user's app checks the returned token against it
"""

from __future__ import annotations

import secrets
from typing import Any, Callable

from nlip_sdk.nlip_security_extensions import SecurityEvent

from . import core
from .core import Json, Refused, org_of
from .extension import Inbound, TrailExtension


class ActorExtension(TrailExtension):
    def __init__(self, *, with_origin: bool, **options: Any) -> None:
        options["mode"] = "origin" if with_origin else "hop"
        super().__init__(**options)
        self.with_origin = with_origin
        self._grant_in: dict[str, Json] = {}    # server session id -> token accepted
        self._grant_out: dict[str, Json] = {}   # outbound session id -> token to send
        self._seen = core.SeenOnce()

    async def _prepare(self, hook: str, event: SecurityEvent) -> None:
        await super()._prepare(hook, event)
        if hook != "client_egress":
            return
        dest = self._peer_id(event)
        if self.role == "user":
            subject, txn = None, secrets.token_urlsafe(16)
            self._rid_hint[event.session.id] = txn
        else:
            subject = self._grant_in.get(self._links.get(event.session.id, ""))
            if subject is None:
                raise Refused("unlinked", "no token stands behind this request")
            txn = subject["txn"]
        request = self.key.sign("xreq", {
            "requester": self.me, "kid": self.key.kid, "want_aud": dest, "subject": subject,
            "txn": txn, "jti": secrets.token_urlsafe(16), "iat": self.clock()})
        try:
            grant = await self.trust.directory.ask(org_of(self.me), "grant", request)
        except Refused:
            raise
        except Exception as error:
            raise Refused("login_unavailable", type(error).__name__) from error
        self._grant_out[event.session.id] = core.check_shape(grant, "grant")

    def _check_grant(self, grant: Any, now: float) -> Json:
        core.check_shape(grant, "grant")
        anchor = self.trust.anchor(grant["iss"])
        if anchor is None:
            raise Refused("untrusted_org", grant["iss"])
        core.verify_sig(grant, anchor, grant["iss_kid"])
        if not all(isinstance(a, str) for a in grant["act"]) or len(grant["act"]) > core.MAX_NOTES:
            raise Refused("malformed", "actor chain")
        return grant

    def _ingress_extra(self, event: SecurityEvent, envelope: Json, proof: Json,
                       origin: Json | None, now: float) -> Callable[[], None] | None:
        grant = envelope.get("grant")
        if grant is None:
            raise Refused("no_grant")
        self._check_grant(grant, now)
        if grant["aud"] != self.me:
            raise Refused("wrong_audience", "token is for someone else")
        if grant["holder"] != proof["sender"] or grant["holder_kid"] != proof["kid"]:
            raise Refused("wrong_sender", "sender does not hold this token")
        if grant["iss"] != org_of(grant["holder"]):
            raise Refused("untrusted_issuer", "token not issued by the holder's login server")
        if not (grant["iat"] - core.MAX_SKEW <= now < grant["exp"]):
            raise Refused("stale", "token expired")
        act = grant["act"]
        if (not act and grant["sub"] != grant["holder"]) or (act and act[-1] != grant["holder"]):
            raise Refused("broken_link", "holder is not the current actor")
        if origin is not None:  # S3
            if origin["iss"] != grant["sub"] or origin["rid"] != grant["txn"]:
                raise Refused("broken_link", "token and signed request disagree")
            if origin["aud"] != (act[0] if act else self.me):
                raise Refused("broken_link", "first actor is not the request's addressee")
        if self._seen.seen("jti:" + grant["jti"]) or self._seen.seen("txn:" + grant["txn"]):
            raise Refused("replayed", "token or request already used")

        def commit() -> None:
            self._seen.add("jti:" + grant["jti"], grant["exp"], now)
            self._seen.add("txn:" + grant["txn"], grant["exp"], now)
            self._grant_in[event.session.id] = grant
        return commit

    def _egress_extra(self, hook: str, event: SecurityEvent) -> Json:
        if hook == "client_egress":
            return {"grant": self._grant_out.pop(event.session.id)}
        if self.role == "service" and event.session.id in self._grant_in:
            return {"grant": self._grant_in[event.session.id]}  # so the user can see the path
        return {}

    def _receipt_evidence(self, inbound: Inbound, session_id: str) -> list[Json]:
        return [self._grant_in[session_id]]  # S4

    def _reply_extra(self, envelope: Json, pending: Json, now: float) -> None:
        grant = envelope.get("grant")
        if grant is None:
            raise Refused("no_grant", "reply does not show the path")
        self._check_grant(grant, now)
        if grant["sub"] != self.me or grant["txn"] != pending["grant"]["txn"]:
            raise Refused("wrong_origin", "returned token is about another request")
        report = {"path": [self.me, *grant["act"], grant["aud"]]}
        if self.with_origin:
            receipt = envelope["receipt"]
            if (receipt["trail_hash"] != core.digest([core.digest(grant)])
                    or grant["aud"] != receipt["service"]):
                raise Refused("trail_mismatch", "token differs from the one the service accepted")
            self.reports[-1].update(report)
        else:
            self.reports.append(report)

    def describe(self, server_session_id: str) -> Json:
        record = super().describe(server_session_id)
        grant = self._grant_in.get(server_session_id)
        if grant is not None:
            record.update(user=grant["sub"], path=list(grant["act"]))
        return record

    def forget(self, server_session_id: str) -> None:
        super().forget(server_session_id)
        self._grant_in.pop(server_session_id, None)
