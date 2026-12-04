"""The demo cast: Alice's app, forwarding agents, and the acting service.

Each is an ordinary UIUC ``NLIPServer`` / ``NLIPClient`` with one TrailExtension.
The forwarding agent is the only place where our code sits inside an agent: it
links the request it received to the request it sends (``trail.link``), because
UIUC's hooks cover messages entering and leaving, not what happens in between.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import HTTPException
from nlip_sdk import NLIPClient, NLIPMessage, NLIPServer, NLIPSession
from nlip_sdk.nlip_security_extensions import (
    EnforcementPoint,
    SecurityBlockedError,
    SecurityExtensionManager,
)

from .core import Json, Key, Refused, Trust
from .extension import TrailExtension

Rewriter = Callable[[str], Awaitable[str]]
Poster = Callable[..., Awaitable[httpx.Response]]  # (src, dst, body[, headers])


@dataclass
class Identity:
    name: str      # NLIP entity name used for routing, e.g. "assistant"
    id: str        # authenticated identity, e.g. "assistant@orga"
    key: Key
    cred: Json


def scripted(template: str) -> Rewriter:
    """A fixed rewrite, so a test failure cannot be blamed on a model."""
    async def rewrite(text: str) -> str:
        return template.format(text=text)
    return rewrite


def ollama(model: str, instruction: str, url: str = "http://127.0.0.1:11434") -> Rewriter:
    """A local model writes the agent's outgoing request.

    The model is reached through ``OllamaClient``, the class NLIP's sample agents
    use (``third_party/nlip_soln_genai.py``, from nlip_soln commit 170ec1a), and the
    step is the sample chat agent's: take the text, ask the model, return its text.
    The sample's server class is not used. It is written for ``nlip_server``, which
    has no security hooks, so the agent around this call is UIUC's ``NLIPServer``.
    The sample's client blocks, so it runs in a worker thread.
    """
    import asyncio
    from urllib.parse import urlsplit

    from .third_party.nlip_soln_genai import OllamaClient

    parts = urlsplit(url)
    client = OllamaClient(host=parts.hostname or "127.0.0.1", port=parts.port or 11434,
                          model=model, timeout=300.0)
    system = {"role": "system", "content": instruction}

    async def rewrite(text: str) -> str:
        reply = await asyncio.to_thread(
            client.chat, {"role": "user", "content": text}, [system],
            think=False, options={"temperature": 0, "seed": 0})
        return reply["content"].strip()
    return rewrite


class TrailClient(NLIPClient):
    """UIUC's client with one change: how bytes leave. ``poster`` routes through
    a test network; otherwise TLS is verified against ``ca_file`` (UIUC's client
    would use the system store, and NLIP's reference client uses plain http)."""

    def __init__(self, *args: Any, poster: Poster | None = None,
                 ca_file: str | None = None, wire: Any = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._poster = poster
        self._tls = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self._wire = wire  # the guidelines baseline (nlip_trail/wire.py); never with a trail

    async def _post_wire(self, destination: str, message: NLIPMessage) -> httpx.Response:
        from .wire import encode
        body = message.to_dict()
        raw = encode(body)
        try:
            headers = await self._wire.outgoing(destination, self.endpoints[destination], raw)
        except Refused as refusal:
            self._wire.refusals.append(("client_egress", refusal.code))
            raise SecurityBlockedError("wire", EnforcementPoint.EGRESS, str(refusal)) from refusal
        if self._poster is not None:
            response = await self._poster(self.identity, destination, body, headers)
        else:
            async with httpx.AsyncClient(timeout=self.timeout, verify=self._tls or True) as client:
                response = await client.post(
                    self.endpoints[destination], content=raw,
                    headers={"content-type": "application/json", **headers})
        if response.status_code == 200:
            try:
                await self._wire.check_response(destination, response.headers,
                                                response.content, headers)
            except Refused as refusal:
                raise SecurityBlockedError("wire", EnforcementPoint.INGRESS,
                                           str(refusal)) from refusal
        return response

    async def _post(self, destination: str, message: NLIPMessage) -> httpx.Response:
        if self._wire is not None:
            if self._poster is None and not self.endpoints[destination].startswith("https://"):
                raise RuntimeError("refusing to send over plain http")
            return await self._post_wire(destination, message)
        if self._poster is not None:
            return await self._poster(self.identity, destination, message.to_dict())
        if self._tls is None and not self.endpoints[destination].startswith("https://"):
            raise RuntimeError("refusing to send over plain http")
        async with httpx.AsyncClient(timeout=self.timeout, verify=self._tls or True) as client:
            response = await client.post(self.endpoints[destination], json=message.to_dict())
        return _drop_null_label(response) if DROP_NULL_LABEL else response


# NLIP's reference server (nlip_server 0.1.3) writes "label": null on the top-level
# message of every reply. ECMA-430 clause 5.1 has no top-level label, and UIUC's
# message model refuses the field. A null label carries nothing and every hash here
# already reads an absent label as null, so the field is dropped before parsing.
# NLIP_TRAIL_KEEP_NULL_LABEL=1 keeps it (src/interop/run_interop.py uses this to
# show the failure).
DROP_NULL_LABEL = os.environ.get("NLIP_TRAIL_KEEP_NULL_LABEL") != "1"


def _drop_null_label(response: httpx.Response) -> httpx.Response:
    try:
        body = response.json()
    except ValueError:
        return response
    if not (isinstance(body, dict) and "label" in body and body["label"] is None):
        return response
    del body["label"]
    return httpx.Response(response.status_code, headers={"content-type": "application/json"},
                          json=body, request=response.request)


IDENTITY_PATH = "/.well-known/nlip-identity"


def _publish_identity(app: Any, trail: TrailExtension | None) -> Any:
    """Second plan: each server answers "who are you?" at a fixed address."""
    if trail is not None:
        @app.get(IDENTITY_PATH)
        async def identity(nonce: str) -> dict:
            try:
                return trail.hello(nonce)
            except Exception as error:
                raise HTTPException(status_code=400, detail=str(error)) from error
    return trail.wrap(app) if trail is not None and hasattr(trail, "wrap") else app


def http_discover(endpoints: dict[str, str], ca_file: str) -> Callable[[str, str], Awaitable[dict]]:
    tls = ssl.create_default_context(cafile=ca_file)

    async def discover(name: str, nonce: str) -> dict:
        base = endpoints[name].rsplit("/nlip", 1)[0]
        async with httpx.AsyncClient(timeout=10.0, verify=tls) as client:
            response = await client.get(base + IDENTITY_PATH, params={"nonce": nonce})
        response.raise_for_status()
        return response.json()
    return discover


def _manager(name: str, trail: TrailExtension | None) -> SecurityExtensionManager:
    manager = SecurityExtensionManager(name)
    if trail is not None:
        manager.register("trail", trail, list(EnforcementPoint))
    return manager


def make_trail(identity: Identity, role: str, trust: Trust, peers: dict[str, str],
               mode: str | None, **options: Any) -> TrailExtension | None:
    """``mode=None`` builds the entity with no extension: NLIP as shipped."""
    if mode is None:
        return None
    if mode == "compat":
        from .compat import CompatibilityExtension
        return CompatibilityExtension(me=identity.id, role=role, key=identity.key,
                                       cred=identity.cred, trust=trust, peers=peers, **options)
    if mode == "privacy":
        from .privacy_extension import PrivacyExtension
        return PrivacyExtension(me=identity.id, role=role, key=identity.key,
                                 cred=identity.cred, trust=trust, peers=peers, **options)
    return TrailExtension(me=identity.id, role=role, key=identity.key, cred=identity.cred,
                          trust=trust, peers=peers, mode=mode, **options)


class ForwardingAgent(NLIPServer):
    """Receives a request, restates it, and sends its own request to one next agent."""

    def __init__(self, identity: Identity, trail: TrailExtension | None, next_hop: str,
                 endpoints: dict[str, str], rewrite: Rewriter, wire: Any = None,
                 context_consumer: Callable[[list[tuple[int, str]], str], Awaitable[None]] | None = None,
                 **client_options: Any) -> None:
        manager = _manager(identity.name, trail)
        super().__init__(identity.name, security=manager)
        self.trail, self.next_hop, self.rewrite, self.wire = trail, next_hop, rewrite, wire
        if context_consumer is not None and not hasattr(trail, "local_context"):
            raise ValueError("context consumer requires selective disclosure")
        self.context_consumer = context_consumer
        self.client = TrailClient({next_hop: endpoints[next_hop]}, identity=identity.name,
                                  security=manager, wire=wire, **client_options)

    async def session_ended(self, session: NLIPSession) -> None:
        self.client.clear_scope(session.id)
        if self.trail is not None:
            self.trail.forget(session.id)

    async def handle(self, message: NLIPMessage, session: NLIPSession) -> NLIPMessage:
        if self.context_consumer is not None:
            await self.context_consumer(self.trail.local_context(session.id), session.id)
        text = message.extract_text(language=None) or ""
        outgoing = await self.rewrite(text)
        return await self.forward(outgoing, session)

    def create_nlip_app(self) -> Any:
        app = _publish_identity(super().create_nlip_app(), self.trail)
        return self.wire.wrap(app) if self.wire is not None else app

    async def forward(self, outgoing: str, session: NLIPSession) -> NLIPMessage:
        downstream = self.client.session(self.next_hop, scope=session.id)
        if self.trail is not None:
            # The one line that carries the trail across the model call.
            self.trail.link(downstream.id, session.id)
        try:
            reply = await downstream.send(NLIPMessage.text(outgoing))
        except SecurityBlockedError as error:
            raise HTTPException(status_code=502, detail=f"{self.identity}: {error}") from error
        except httpx.HTTPStatusError as error:
            detail = error.response.text[:300]
            raise HTTPException(status_code=502,
                                detail=f"{self.next_hop} refused: {detail}") from error
        return NLIPMessage.text(reply.extract_text(language=None) or "")


class ActingService(NLIPServer):
    """Acts on the request it is handed. The action is a line in ``actions``."""

    def __init__(self, identity: Identity, trail: TrailExtension | None,
                 wire: Any = None) -> None:
        super().__init__(identity.name, security=_manager(identity.name, trail))
        self.trail, self.wire = trail, wire
        self.actions: list[Json] = []

    async def session_ended(self, session: NLIPSession) -> None:
        if self.trail is not None:
            self.trail.forget(session.id)

    async def handle(self, message: NLIPMessage, session: NLIPSession) -> NLIPMessage:
        text = message.extract_text(language=None) or ""
        record: Json = {"acted_on": text, "session_turn": len(session.history) + 1}
        if self.trail is not None:
            record.update(self.trail.describe(session.id))
        if self.wire is not None:
            record.update(self.wire.describe())
        self.actions.append(record)
        return NLIPMessage.text(f"Done ({len(self.actions)}): {text}")

    def create_nlip_app(self) -> Any:
        app = _publish_identity(super().create_nlip_app(), self.trail)
        return self.wire.wrap(app) if self.wire is not None else app


class UserApp:
    """Alice's app: signs her exact words, sends them, checks the reply."""

    def __init__(self, identity: Identity, trail: TrailExtension | None, first_hop: str,
                 endpoints: dict[str, str], wire: Any = None, **client_options: Any) -> None:
        self.trail, self.first_hop, self.wire = trail, first_hop, wire
        self.client = TrailClient({first_hop: endpoints[first_hop]}, identity=identity.name,
                                  security=_manager(identity.name, trail), wire=wire,
                                  **client_options)

    async def ask(self, text: str) -> tuple[str, Json | None]:
        """Returns (reply text, verification report or None when not running the trail)."""
        before = len(self.trail.reports) if self.trail is not None else 0
        reply = await self.client.session(self.first_hop).send(NLIPMessage.text(text))
        report = None
        if self.trail is not None and len(self.trail.reports) > before:
            report = self.trail.reports[-1]
        return reply.extract_text(language=None) or "", report

    async def cancel(self, rid: str) -> None:
        """Second plan: withdraw one request. Signed with Alice's key and held by
        her organisation's login server, where the acting service asks."""
        from .core import org_of
        trail = self.trail
        assert trail is not None and trail.trust.directory is not None
        cancel = trail.key.sign("cancel", {"rid": rid, "iss": trail.me, "kid": trail.key.kid,
                                           "iat": trail.clock()})
        await trail.trust.directory.ask(org_of(trail.me), "cancel", cancel)
