"""The trail as one UIUC security extension, registered at ingress and egress.

One instance serves one entity's server and its outbound client. It never lets
the trail reach the agent's handler or model: the envelope is removed on the way
in and added on the way out. The four hook positions are:

server ingress   authenticate the sender, refuse replays, bind the session,
                 verify the whole trail, then hand over the bare message
client egress    sign the origin (user's app) or a note (forwarding agent)
client ingress   authenticate the reply; the user's app checks the returned trail
server egress    sign the reply; the acting service adds its receipt

UIUC's client egress hook sees only the outbound session. The link from the
request an agent received to the request it sends is made by the agent's own
forwarding code calling ``link()``; the framework cannot make it.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from nlip_sdk.nlip_security_extensions import (
    EnforcementPoint,
    SecurityDecision,
    SecurityEvent,
    SecurityExtension,
)

from . import core
from .core import Json, Key, Refused, Trust, org_of
from .login import rid_subject

MODES = ("full", "origin", "hop")  # full trail; user's signed request only; sender proof only
ROLES = ("user", "agent", "service")


@dataclass
class Inbound:
    sender: str
    jti: str
    origin: Json | None
    notes: list[Json]
    creds: list[Json]
    in_hash: str
    content: Json | None = None


class TrailExtension(SecurityExtension):
    supports_privacy = False
    def __init__(self, *, me: str, role: str, key: Key, cred: Json, trust: Trust,
                 peers: dict[str, str], mode: str = "full", window: float = 60.0,
                 origin_lifetime: float = 300.0,
                 clock: Callable[[], float] = time.time,
                 endpoint: str = "", endpoints: dict[str, str] | None = None,
                 discover: Callable[[str, str], Any] | None = None,
                 check_cancel: bool = False, kinds: list[str] | None = None,
                 audit_sink: Callable[[str, Json], None] | None = None) -> None:
        if mode not in MODES or role not in ROLES:
            raise ValueError("unknown mode or role")
        self.me, self.role, self.key, self.cred, self.trust = me, role, key, cred, trust
        self.peers = {name.casefold(): identity for name, identity in peers.items()}
        self.mode, self.window, self.origin_lifetime, self.clock = mode, window, origin_lifetime, clock
        # Second plan, all off by default: who a destination is gets discovered
        # from the destination itself instead of being configured (``discover``);
        # the acting service asks whether the request was cancelled; only listed
        # kinds of content are accepted.
        self.endpoint, self.endpoints = endpoint, dict(endpoints or {})
        self.discover, self.check_cancel, self.kinds = discover, check_cancel, kinds
        self.audit_sink = audit_sink
        self.audit_errors: list[str] = []
        self._jti = core.SeenOnce()
        self._rid = core.SeenOnce()
        self._bound: dict[str, str] = {}        # server session id -> authenticated sender
        self._bound_kid: dict[str, str] = {}    # server session id -> sender's current key on it
        self._retired: dict[str, set[str]] = {} # server session id -> keys superseded on it
        self._inbound: dict[str, Inbound] = {}  # server session id -> current verified request
        self._links: dict[str, str] = {}        # outbound session id -> server session id
        self._pending: dict[str, Json] = {}     # outbound session id -> request awaiting reply
        self._downstream: dict[str, Json] = {}  # server session id -> trail returned from below
        self._forwarded: dict[str, str] = {}    # server session id -> request id already sent on
        self._rid_hint: dict[str, str] = {}     # outbound session id -> request id chosen early
        self.reports: list[Json] = []           # user's app: one per verified reply
        self.refusals: list[tuple[str, str]] = []  # (hook, code), for tests and the demo
        self.timings: list[tuple[str, float]] = []  # (hook, seconds)

    # ------------------------------------------------------------ app-facing

    def link(self, outbound_session_id: str, inbound_session_id: str) -> None:
        """Called by forwarding code: this outbound conversation serves that request."""
        self._links[outbound_session_id] = inbound_session_id

    def inbound(self, server_session_id: str) -> Inbound | None:
        return self._inbound.get(server_session_id)

    def forget(self, server_session_id: str) -> None:
        self._bound.pop(server_session_id, None)
        self._bound_kid.pop(server_session_id, None)
        self._retired.pop(server_session_id, None)
        self._inbound.pop(server_session_id, None)
        self._downstream.pop(server_session_id, None)
        self._forwarded.pop(server_session_id, None)
        for out_id in [o for o, i in self._links.items() if i == server_session_id]:
            del self._links[out_id]
            self._pending.pop(out_id, None)

    # ------------------------------------------------------------ hook entry

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        hook = f"{event.component}_{event.point.value}"
        started = time.perf_counter()
        try:
            await self._prepare(hook, event)
            message = getattr(self, f"_{hook}")(event)
        except Refused as refusal:
            self.refusals.append((hook, refusal.code))
            return SecurityDecision.block(str(refusal))
        finally:
            self.timings.append((hook, time.perf_counter() - started))
        return SecurityDecision.replace(message)

    async def _prepare(self, hook: str, event: SecurityEvent) -> None:
        """The only network waits: learn who the destination is, and bring key
        and request status up to date. The checks themselves then run without
        waiting, so check-then-record stays one uninterrupted step."""
        if self.trust.reloader is not None:
            self.trust.reloader()
        if hook == "client_egress" and self.discover is not None:
            name = (event.peer or "").casefold()
            if name not in self.peers:
                await self._discover(name)
        directory = self.trust.directory
        if directory is None or not hook.endswith("ingress"):
            return
        try:
            envelope, _ = core.take_envelope(event.message)
        except Refused:
            return  # the check that follows refuses it
        if not isinstance(envelope, dict):
            return
        creds = envelope.get("creds")
        wanted = [(c["org"], c["kid"]) for c in (creds if isinstance(creds, list) else [])[:20]
                  if isinstance(c, dict) and isinstance(c.get("org"), str)
                  and isinstance(c.get("kid"), str)]
        if hook == "server_ingress" and self.role == "service" and self.mode != "hop":
            wanted.append((self.cred["org"], self.cred["kid"]))
        await directory.refresh(wanted)
        origin = envelope.get("origin")
        if (hook == "server_ingress" and self.check_cancel and isinstance(origin, dict)
                and isinstance(origin.get("iss"), str) and isinstance(origin.get("rid"), str)
                and origin["iss"].count("@") == 1):
            await directory.refresh([(origin["iss"].partition("@")[2],
                                      rid_subject(origin["iss"], origin["rid"]))], fresh=True)

    async def _discover(self, name: str) -> None:
        """Ask the destination who it is. Its published credential alone proves
        nothing; it must sign our fresh value and the address we dialled."""
        if name not in self.endpoints:
            raise Refused("unknown_peer", name)
        nonce = secrets.token_urlsafe(16)
        try:
            document = await self.discover(name, nonce)  # type: ignore[misc]
            cred, hello = document["cred"], document["hello"]
            core.check_shape(cred, "cred")
            core.check_shape(hello, "hello")
        except Refused:
            raise
        except Exception as error:
            raise Refused("discovery_failed", f"{name}: {type(error).__name__}") from error
        if self.trust.directory is not None:
            await self.trust.directory.refresh([(cred["org"], cred["kid"])])
        now = self.clock()
        self.trust.verify(hello, "hello", "id", {cred["kid"]: cred}, now)
        if hello["nonce"] != nonce or abs(hello["iat"] - now) > self.window:
            raise Refused("bad_hello", "answer is not to our question")
        if hello["endpoint"] != self.endpoints[name]:
            raise Refused("bad_hello", "answer was signed for another address")
        self.peers[name] = hello["id"]

    def hello(self, nonce: str) -> Json:
        """What this party's server publishes at /.well-known/nlip-identity."""
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise Refused("malformed", "nonce")
        return {"cred": self.cred, "hello": self.key.sign("hello", {
            "id": self.me, "kid": self.key.kid, "nonce": nonce,
            "endpoint": self.endpoint, "iat": self.clock()})}

    def _peer_id(self, event: SecurityEvent) -> str:
        identity = self.peers.get((event.peer or "").casefold())
        if identity is None:
            raise Refused("unknown_peer", str(event.peer))
        return identity

    @staticmethod
    def _merge(*cred_lists: list[Json]) -> list[Json]:
        table: dict[str, Json] = {}
        for creds in cred_lists:
            for cred in creds:
                table.setdefault(cred["kid"], cred)
        return list(table.values())

    # ------------------------------------------------------------ server ingress

    def _server_ingress(self, event: SecurityEvent) -> Any:
        if event.point is not EnforcementPoint.INGRESS:
            raise Refused("internal")
        now = self.clock()
        envelope, bare = core.take_envelope(event.message)
        if envelope is None:
            raise Refused("no_envelope")
        core.check_envelope(envelope)
        creds = core.creds_by_kid(envelope["creds"])
        proof = core.verify_proof(envelope["proof"], envelope, bare, creds, self.trust,
                                  me=self.me, now=now, window=self.window)
        if self._jti.seen(proof["jti"]):
            raise Refused("replayed", "message already received")
        sender = proof["sender"]
        kid = proof["kid"]
        bound = self._bound.get(event.session.id)
        if bound is not None and bound != sender:
            raise Refused("session_not_yours", "session belongs to another sender")
        # The session follows its sender's current key: a later valid key continues it
        # (rotation, recovery, re-enrolment) and retires the old one, so a key the sender
        # has rotated away from can no longer carry the session, without waiting for status.
        if bound is not None and kid != self._bound_kid[event.session.id] \
                and kid in self._retired.get(event.session.id, frozenset()):
            raise Refused("session_rekeyed", "this key was superseded on this session")

        origin = envelope.get("origin")
        if isinstance(origin, dict) and "privacy" in origin and not self.supports_privacy:
            raise Refused("privacy_not_supported")
        notes = envelope.get("notes", [])
        in_hash = core.digest(core.content_of(bare))
        if envelope.get("receipt") is not None:
            raise Refused("malformed", "a request carries no receipt")
        if self.kinds is not None:
            content = core.content_of(bare)
            if content["messagetype"] is not None or any(
                    part["format"] not in self.kinds for part in content["parts"]):
                raise Refused("kind_not_accepted")
        if self.mode == "hop":
            if origin is not None or notes:
                raise Refused("malformed", "unexpected trail")
        else:
            if origin is None:
                raise Refused("no_origin")
            if self.mode == "full":
                core.verify_trail(origin, notes, creds, self.trust, final_aud=self.me,
                                  final_hash=in_hash, last_sender=sender, now=now)
            else:
                if notes:
                    raise Refused("malformed", "unexpected notes")
                self.trust.verify(origin, "origin", "iss", creds, now)
                if not (origin["iat"] <= now + core.MAX_SKEW and now < origin["exp"]):
                    raise Refused("stale", "origin expired")
            if self._rid.seen(origin["rid"]):
                raise Refused("replayed", "request already received")
            if self.role == "service":
                # In original/full mode, the acting party needs a valid credential before
                # executing, not discover its own revocation only on the reply.
                self.trust.resolve(self.me, self.key.kid,
                                   {**creds, self.key.kid: self.cred}, now)
            if self.check_cancel:
                state = self.trust.directory.state(
                    org_of(origin["iss"]), rid_subject(origin["iss"], origin["rid"]), now)
                if state == "cancelled":
                    raise Refused("request_cancelled")
                if state != "live":
                    raise Refused("status_unavailable", f"request status {state}")

        commit_extra = self._ingress_extra(event, envelope, proof, origin, now)
        if self.role == "service" and origin is not None:
            self._audit("service_accepted", {
                "origin": origin, "notes": notes,
                "creds": self._merge(list(creds.values()), [self.cred]),
                "cancellation_required": self.check_cancel,
                "private": self._audit_private(event.session.id, origin)
                           if self.audit_sink is not None else None,
            }, required=True, now=now)
        # Every check passed; only now record anything, so a bad message cannot
        # use up an honest message's one-time values.
        self._jti.add(proof["jti"], proof["iat"] + self.window + core.MAX_SKEW, now)
        if origin is not None:
            self._rid.add(origin["rid"], origin["exp"], now)
        if bound is not None and kid != self._bound_kid.get(event.session.id):
            self._retired.setdefault(event.session.id, set()).add(
                self._bound_kid[event.session.id])
        self._bound[event.session.id] = sender
        self._bound_kid[event.session.id] = kid
        self._inbound[event.session.id] = Inbound(sender, proof["jti"], origin, notes,
                                                  list(creds.values()), in_hash)
        self._downstream.pop(event.session.id, None)
        if commit_extra is not None:
            commit_extra()
        self._inbound[event.session.id].content = core.content_of(bare)
        return bare

    def _audit_private(self, session_id: str, origin: Json) -> Json | None:
        return None

    def _audit(self, event: str, payload: Json, *, required: bool = False,
               now: float | None = None) -> bool:
        if self.audit_sink is None:
            return False
        directory = self.trust.directory
        if directory is not None and "origin" in payload:
            wanted = [(c["org"], c["kid"]) for c in payload.get("creds", [])]
            origin = payload.get("origin")
            if self.check_cancel and origin:
                wanted.append((org_of(origin["iss"]), rid_subject(origin["iss"], origin["rid"])))
            payload["statuses"] = [answer for org, subject in dict.fromkeys(wanted)
                                   if (answer := directory.signed(org, subject, now=now)) is not None]
        try:
            if event == "service_accepted":
                from .audit import make_acceptance
                payload["acceptance"] = make_acceptance(
                    self.key, self.me, payload, now=self.clock() if now is None else now)
            self.audit_sink(event, payload)
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.audit_errors.append(f"{event}: {type(error).__name__}")
            if required:
                raise Refused("audit_unavailable", "evidence could not be retained") from error
            return False
        return True

    # Extension points used only by the comparison design in actor.py.

    def _ingress_extra(self, event: SecurityEvent, envelope: Json, proof: Json,
                       origin: Json | None, now: float) -> Callable[[], None] | None:
        if envelope.get("grant") is not None:
            raise Refused("malformed", "unexpected grant")
        if origin is not None and "privacy" in origin:
            raise Refused("privacy_not_supported")
        return None

    def _egress_extra(self, hook: str, event: SecurityEvent) -> Json:
        return {}

    def _receipt_evidence(self, inbound: Inbound, session_id: str) -> list[Json]:
        return inbound.notes

    def _reply_extra(self, envelope: Json, pending: Json, now: float) -> None:
        return None

    def describe(self, server_session_id: str) -> Json:
        """What the acting service writes in its record about the request."""
        inbound = self._inbound.get(server_session_id)
        if inbound is None:
            return {}
        record: Json = {"sender": inbound.sender}
        if inbound.origin is not None:
            record["user"] = inbound.origin["iss"]
            record["user_said"] = inbound.origin["content"]["parts"][0]["content"]
            record["path"] = [n["signer"] for n in inbound.notes]
            record["changed_by"] = [n["signer"] for n in inbound.notes if n["changed"]]
        return record

    # ------------------------------------------------------------ client egress

    def _make_origin(self, event, bare, dest, now):
        return core.make_origin(self.key, self.me, dest, bare,
                                lifetime=self.origin_lifetime, now=now,
                                rid=self._rid_hint.pop(event.session.id, None)), bare

    def _client_egress(self, event: SecurityEvent) -> Any:
        now = self.clock()
        _, bare = core.take_envelope(event.message)
        dest = self._peer_id(event)
        envelope: Json = {"v": core.VERSION, "creds": [self.cred]}
        origin = None
        if self.role == "user":
            if self.mode != "hop":
                origin, bare = self._make_origin(event, bare, dest, now)
                envelope.update(origin=origin, notes=[])
        else:
            inbound = self._inbound.get(self._links.get(event.session.id, ""))
            if inbound is None:
                raise Refused("unlinked", "no received request stands behind this one")
            if self.mode != "hop":
                assert inbound.origin is not None
                # One request in, one request out. A request that fans out to several
                # agents would leave branches the user's check cannot see, so an
                # honest agent refuses to sign a second onward request (or a retry).
                inbound_id = self._links[event.session.id]
                if self._forwarded.get(inbound_id) == inbound.origin["rid"]:
                    raise Refused("already_forwarded", "one onward request per request")
                notes = list(inbound.notes)
                if self.mode == "full":
                    notes.append(core.make_note(
                        self.key, self.me, inbound.origin, inbound.notes,
                        recv_from=inbound.sender, in_hash=inbound.in_hash,
                        outgoing=bare, out_aud=dest, now=now))
                envelope.update(origin=inbound.origin, notes=notes,
                                creds=self._merge(inbound.creds, [self.cred]))
                self._audit("agent_forwarded", {
                    "origin": inbound.origin, "notes": notes, "creds": envelope["creds"],
                    "contents": [{"by": self.me, "kid": self.key.kid,
                                  "in": inbound.content, "out": core.content_of(bare)}],
                    "private": self._audit_private(inbound_id, inbound.origin)
                               if self.audit_sink is not None else None,
                }, required=True)
                self._forwarded[inbound_id] = inbound.origin["rid"]
        envelope.update(self._egress_extra("client_egress", event))
        proof = core.make_proof(self.key, self.me, dest, bare, envelope, now=now)
        envelope["proof"] = proof
        self._pending[event.session.id] = {"jti": proof["jti"], "origin": origin, "dest": dest,
                                           "grant": envelope.get("grant")}
        return core.put_envelope(bare, envelope)

    # ------------------------------------------------------------ client ingress

    def _client_ingress(self, event: SecurityEvent) -> Any:
        now = self.clock()
        pending = self._pending.pop(event.session.id, None)
        if pending is None:
            raise Refused("unexpected_reply")
        envelope, bare = core.take_envelope(event.message)
        if envelope is None:
            raise Refused("no_envelope")
        core.check_envelope(envelope)
        creds = core.creds_by_kid(envelope["creds"])
        proof = core.verify_proof(envelope["proof"], envelope, bare, creds, self.trust,
                                  me=self.me, now=now, window=self.window,
                                  expect_sender=pending["dest"],
                                  expect_reply_to=pending["jti"])
        self._jti.add(proof["jti"], proof["iat"] + self.window + core.MAX_SKEW, now)
        if self.role == "user":
            if self.mode == "full":
                report = core.verify_reply(pending["origin"], pending["dest"],
                                           envelope, self.trust, now=now)
                # Agents may reword the reply on its way back; say so, do not refuse.
                report["reply_unchanged"] = (envelope["receipt"]["result_hash"]
                                             == core.digest(core.content_of(bare)))
                self.reports.append(report)
            elif self.mode == "origin":
                receipt = envelope.get("receipt")
                if receipt is None:
                    raise Refused("no_receipt")
                self.trust.verify(receipt, "receipt", "service", creds, now)
                if receipt["origin_hash"] != core.digest(pending["origin"]):
                    raise Refused("wrong_origin")
                self.reports.append({"service": receipt["service"], "acted_on": receipt["acted"]})
            self._reply_extra(envelope, pending, now)
            if envelope.get("origin") is not None and self.audit_sink is not None:
                saved = self._audit("user_verified", {
                    "origin": envelope["origin"], "notes": envelope.get("notes", []),
                    "receipt": envelope.get("receipt"), "creds": envelope["creds"],
                })
                if self.reports:
                    self.reports[-1]["audit_saved"] = saved
        else:
            inbound_id = self._links.get(event.session.id)
            if inbound_id is not None and (envelope.get("receipt") is not None
                                           or envelope.get("grant") is not None):
                self._downstream[inbound_id] = {
                    "origin": envelope.get("origin"), "notes": envelope.get("notes", []),
                    "receipt": envelope.get("receipt"), "creds": envelope["creds"],
                    "grant": envelope.get("grant")}
        return bare

    # ------------------------------------------------------------ server egress

    def _server_egress(self, event: SecurityEvent) -> Any:
        now = self.clock()
        inbound = self._inbound.get(event.session.id)
        if inbound is None or event.related_message is None:
            raise Refused("internal", "reply without a verified request")
        _, bare = core.take_envelope(event.message)
        envelope: Json = {"v": core.VERSION, "creds": [self.cred]}
        if self.role == "service" and inbound.origin is not None:
            receipt = core.make_receipt(self.key, self.me, inbound.origin,
                                        self._receipt_evidence(inbound, event.session.id),
                                        event.related_message, bare, now=now)
            envelope.update(origin=inbound.origin, notes=inbound.notes, receipt=receipt,
                            creds=self._merge(inbound.creds, [self.cred]))
            self._audit("service_replied", {"rid": inbound.origin["rid"],
                                            "receipt": receipt,
                                            "result": core.content_of(bare)})
        elif self.role == "agent":
            below = self._downstream.pop(event.session.id, None)
            if below is not None:
                if below["receipt"] is not None:
                    envelope.update(origin=below["origin"], notes=below["notes"],
                                    receipt=below["receipt"])
                if below.get("grant") is not None:
                    envelope["grant"] = below["grant"]
                envelope["creds"] = self._merge(below["creds"], [self.cred])
        envelope.update(self._egress_extra("server_egress", event))
        envelope["proof"] = core.make_proof(self.key, self.me, inbound.sender, bare,
                                            envelope, reply_to=inbound.jti, now=now)
        return core.put_envelope(bare, envelope)
