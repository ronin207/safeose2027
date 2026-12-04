"""Explicit incremental deployment, without treating legacy traffic as verified.

An upgraded party understands full trails and authenticated adjacent hops. An
operator may additionally allow anonymous incoming traffic and explicitly name
legacy outbound peers. Those are deployment permissions, never inferred from a
timeout, a failed discovery, or a missing/invalid credential. The full protocol
still refuses to cross a legacy gap.

UIUC's unchanged forwarding agent discards extensions. No complete user/path
claim can survive that gap. Hop-only and legacy results are labelled accordingly.
"""
from __future__ import annotations

import time
from contextvars import ContextVar
from typing import Any

from nlip_sdk.nlip_security_extensions import (
    SecurityAction, SecurityDecision, SecurityEvent, SecurityExtension,
)

from . import core
from .core import Json, Refused
from .extension import Inbound, TrailExtension

_legacy_request = ContextVar("nlip_trail_legacy_request", default=False)


class CompatibilityExtension(SecurityExtension):
    def __init__(self, *, legacy_peers=(), allow_unverified_inbound: bool = False,
                 user_policy: str = "full", **options: Any):
        if user_policy not in ("full", "compatible"):
            raise ValueError("user_policy must be full or compatible")
        if options.pop("mode", "full") != "full":
            raise ValueError("compatibility wraps full and hop modes itself")
        if isinstance(legacy_peers, str) or any(not isinstance(n, str) or not n for n in legacy_peers):
            raise ValueError("legacy_peers must be a list of exact routing names")
        self.legacy_peers = frozenset(n.casefold() for n in legacy_peers)
        self.allow_unverified_inbound = allow_unverified_inbound
        self.user_policy = user_policy
        self.strict = TrailExtension(mode="full", **options)
        self.hop = TrailExtension(mode="hop", **{**options, "check_cancel": False})
        self._server_modes: dict[str, str] = {}
        self._client_modes: dict[str, str] = {}
        self._links: dict[str, str] = {}
        self._own_refusals: list[tuple[str, str]] = []
        self.timings: list[tuple[str, float]] = []
        self.reports = self.strict.reports

    # App-facing identity/discovery is the existing authenticated protocol.
    @property
    def trust(self):
        return self.strict.trust

    @property
    def me(self):
        return self.strict.me

    @property
    def role(self):
        return self.strict.role

    @property
    def key(self):
        return self.strict.key

    @property
    def cred(self):
        return self.strict.cred

    @property
    def clock(self):
        return self.strict.clock

    @property
    def refusals(self):
        return [*self._own_refusals, *self.strict.refusals, *self.hop.refusals]

    def hello(self, nonce):
        return self.strict.hello(nonce)

    def wrap(self, app):
        """Keep /nlip protected; opt-in legacy clients use /legacy/nlip.

        The unchanged client only needs a configured endpoint URL. A stripped
        envelope on the protected route cannot be mistaken for legacy traffic.
        No sender identity is inferred from access to the legacy route.
        """
        async def wrapped(scope, receive, send):
            if scope["type"] != "http":
                return await app(scope, receive, send)
            legacy = scope.get("path") == "/legacy/nlip"
            if legacy and (not self.allow_unverified_inbound or self.user_policy == "full"):
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b"Not found"})
                return
            if legacy:
                scope = {**scope, "path": "/nlip", "raw_path": b"/nlip"}
            token = _legacy_request.set(legacy)
            try:
                return await app(scope, receive, send)
            finally:
                _legacy_request.reset(token)
        return wrapped

    def link(self, outbound_session_id, inbound_session_id):
        self._links[outbound_session_id] = inbound_session_id
        self.strict.link(outbound_session_id, inbound_session_id)
        self.hop.link(outbound_session_id, inbound_session_id)

    def forget(self, session_id):
        for out_id in [o for o, i in self._links.items() if i == session_id]:
            self._client_modes.pop(out_id, None)
            del self._links[out_id]
        self._server_modes.pop(session_id, None)
        self.strict.forget(session_id)
        self.hop.forget(session_id)

    def describe(self, session_id) -> Json:
        mode = self._server_modes.get(session_id)
        if mode == "full":
            return {**self.strict.describe(session_id), "assurance": "full"}
        if mode == "hop":
            return {**self.hop.describe(session_id), "assurance": "authenticated_hop",
                    "full_path_verified": False, "original_verified": False}
        return {"assurance": "unverified", "full_path_verified": False,
                "original_verified": False}

    @staticmethod
    def _split(message):
        envelope, bare = core.take_envelope(message)
        # A malformed attempt at protection must not be reclassified as legacy.
        if envelope is None and any(
            p.subformat.casefold() == core.ENVELOPE_SUBFORMAT
            or p.label == core.ENVELOPE_LABEL for p in message.iter_parts()
        ):
            raise Refused("malformed", "misplaced protection envelope")
        return envelope, bare

    def _select(self, hook, event):
        sid = event.session.id
        if hook == "server_ingress":
            envelope, _ = self._split(event.message)
            if envelope is None:
                if not (self.allow_unverified_inbound and _legacy_request.get()):
                    raise Refused("no_envelope")
                mode = "legacy"
            else:
                if _legacy_request.get():
                    raise Refused("protected_message_on_legacy_route")
                core.check_envelope(envelope)
                mode = "full" if envelope.get("origin") is not None else "hop"
            # The receiver's configured minimum cannot be selected by a sender
            # who removes the origin and signs a valid hop-only proof instead.
            if self.user_policy == "full" and mode != "full":
                raise Refused("full_required")
            previous = self._server_modes.get(sid)
            if previous is not None and previous != mode:
                raise Refused("session_assurance_changed")
            return mode
        if hook == "server_egress":
            if sid not in self._server_modes:
                raise Refused("internal", "reply without an accepted request")
            return self._server_modes[sid]
        if hook == "client_ingress":
            if sid not in self._client_modes:
                raise Refused("unexpected_reply")
            return self._client_modes[sid]
        if hook != "client_egress":
            raise Refused("internal", "unknown hook")
        if self.role == "user":
            mode = "full" if self.user_policy == "full" else "hop"
        else:
            inbound_id = self._links.get(sid)
            incoming = self._server_modes.get(inbound_id)
            if incoming is None:
                raise Refused("unlinked")
            mode = "full" if incoming == "full" else "hop"
        if (event.peer or "").casefold() in self.legacy_peers:
            if mode == "full":
                raise Refused("legacy_gap", "a full request cannot cross an unverified peer")
            mode = "legacy"
        previous = self._client_modes.get(sid)
        if previous is not None and previous != mode:
            raise Refused("session_assurance_changed", "open a new session after changing policy")
        return mode

    def _legacy(self, hook, event):
        envelope, bare = self._split(event.message)
        if envelope is not None:
            raise Refused("unexpected_envelope", "legacy mode cannot discard supplied evidence")
        if hook == "server_ingress":
            # Only the hop delegate may use this as context to sign its OWN next
            # request. It asserts no authenticated incoming sender or original.
            self.hop._inbound[event.session.id] = Inbound(
                "", "", None, [], [], core.digest(core.content_of(bare)))
        if hook == "client_ingress" and self.role == "user":
            self.reports.append({"assurance": "unverified", "full_path_verified": False,
                                 "original_verified": False,
                                 "warning": "Unverified reply; request may have been acted on."})
        return SecurityDecision.replace(bare)

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        hook = f"{event.component}_{event.point.value}"
        started = time.perf_counter()
        try:
            mode = self._select(hook, event)
            if mode == "legacy":
                decision = self._legacy(hook, event)
            else:
                delegate = self.strict if mode == "full" else self.hop
                before = len(self.reports)
                decision = await delegate.evaluate(event)
                if decision.action is not SecurityAction.BLOCK and hook == "client_ingress" and self.role == "user":
                    if mode == "full" and len(self.reports) > before:
                        self.reports[-1]["assurance"] = "full"
                        self.reports[-1]["full_path_verified"] = True
                    elif mode == "hop":
                        self.reports.append({"assurance": "authenticated_hop",
                                             "peer": self.hop.peers.get((event.peer or "").casefold()),
                                             "full_path_verified": False,
                                             "original_verified": False})
            if decision.action is not SecurityAction.BLOCK:
                if hook == "server_ingress":
                    self._server_modes[event.session.id] = mode
                elif hook == "client_egress":
                    self._client_modes[event.session.id] = mode
            return decision
        except Refused as refusal:
            self._own_refusals.append((hook, refusal.code))
            return SecurityDecision.block(str(refusal))
        finally:
            self.timings.append((hook, time.perf_counter() - started))
