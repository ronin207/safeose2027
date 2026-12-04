"""An organisation's login server, and the client each party uses to ask it things.

``LoginServer`` is plain Python with no web framework. The same object is called
directly by the in-process tests and wrapped by NLIP's development login server
(Django) for the networked demo (``nlip_trail/iam_app``).

What it does for the second plan: holds the organisation's signing key, issues
one credential per identity, publishes its public key, answers "is this key still
good?" with a signed answer tied to the question, and holds users' signed
cancellations of single requests.

``grant`` and ``exchange`` exist only for the comparison design in
``nlip_trail/actor.py`` (token exchange with an actor chain, RFC 8693).
"""

from __future__ import annotations

import secrets
import time

import httpx
from typing import Any, Awaitable, Callable

from . import core
from .core import Json, Key, Refused, issue_cred, org_of


class LoginServer:
    def __init__(self, org: str, key: Key | None = None, *,
                 clock: Callable[[], float] = time.time,
                 cred_lifetime: float = 86400.0) -> None:
        self.org, self.key, self.clock = org, key or Key(), clock
        self.cred_lifetime = cred_lifetime
        self.creds: dict[str, Json] = {}          # kid -> credential
        self.revoked: set[str] = set()            # kids
        self.cancelled: set[tuple[str, str]] = set()  # (user, rid)
        self.peer_anchors: dict[str, str] = {}    # other organisations' login keys (comparison)
        self._exchanged = core.SeenOnce()
        self.calls: list[str] = []                # every operation asked of this server

    # ------------------------------------------------------------ administration

    def enrol(self, identity: str, pub: str, kid: str) -> Json:
        """An administrator's action in the second plan; automated in the third."""
        if org_of(identity) != self.org:
            raise Refused("not_permitted", "identity belongs to another organisation")
        subject = type("Subject", (), {"pub": pub, "kid": kid})
        cred = issue_cred(self.key, self.org, identity, subject,  # type: ignore[arg-type]
                          lifetime=self.cred_lifetime, now=self.clock())
        self.creds[kid] = cred
        return cred

    def revoke(self, kid: str) -> None:
        self.revoked.add(kid)

    # ------------------------------------------------------------ public operations

    def handle(self, op: str, payload: Json) -> Json:
        """One entry point, so every transport exposes exactly the same operations."""
        self.calls.append(op)
        operations = {"keys": self.keys, "status": self.status, "cancel": self.cancel,
                      "grant": self.grant, "exchange": self.grant,
                      "token": self.token, "key": self.key_of}
        if op not in operations:
            raise Refused("malformed", f"unknown operation {op}")
        return operations[op](payload)

    def keys(self, payload: Json | None = None) -> Json:
        return {"org": self.org, "kid": self.key.kid, "pub": self.key.pub}

    def status(self, payload: Json) -> Json:
        subject, nonce = payload.get("subject"), payload.get("nonce")
        if not isinstance(subject, str) or not isinstance(nonce, str) or len(nonce) < 16:
            raise Refused("malformed", "status needs a subject and a nonce")
        if subject.startswith("rid:"):
            _, _, rest = subject.partition(":")
            user, _, rid = rest.partition(":")
            state = "cancelled" if (user, rid) in self.cancelled else "live"
        elif subject in self.revoked:
            state = "revoked"
        else:
            state = "good" if subject in self.creds else "unknown"
        return self.key.sign("status", {"org": self.org, "subject": subject, "state": state,
                                        "nonce": nonce, "iat": self.clock(),
                                        "iss_kid": self.key.kid})

    def _own(self, obj: Json, typ: str, identity_field: str) -> Json:
        """Verify something signed by one of this organisation's own identities."""
        core.check_shape(obj, typ)
        cred = self.creds.get(obj["kid"])
        if cred is None or cred["sub"] != obj[identity_field]:
            raise Refused("no_credential", str(obj.get(identity_field)))
        if obj["kid"] in self.revoked:
            raise Refused("credential_revoked", obj[identity_field])
        now = self.clock()
        if not (cred["iat"] - core.MAX_SKEW <= now < cred["exp"]):
            raise Refused("credential_expired", obj[identity_field])
        core.verify_sig(obj, cred["pub"], obj["kid"])
        if not (now - 60.0 <= obj["iat"] <= now + core.MAX_SKEW):
            raise Refused("stale", typ)
        return obj

    def cancel(self, payload: Json) -> Json:
        """Recorded under the signer's own name, so only the user who signed a
        request can cancel it: services ask about (that user, that request)."""
        cancel = self._own(payload, "cancel", "iss")
        self.cancelled.add((cancel["iss"], cancel["rid"]))
        return {"ok": True}

    # ------------------------------------------------------------ comparison design

    def grant(self, payload: Json) -> Json:
        """Token exchange with an actor chain (RFC 8693), sender-constrained.

        With no subject token the requester gets a token about itself. With one,
        the requester must be the audience of the subject token, and the new
        token keeps the user and appends the requester to the actor chain.
        Two rules here go beyond RFC 8693 and make this comparison stronger:
        a subject token can be exchanged once, and the request id (txn) is
        carried through every exchange.
        """
        request = self._own(payload, "xreq", "requester")
        now = self.clock()
        subject = request["subject"]
        if subject is None:
            user, act, txn = request["requester"], [], request["txn"]
        else:
            core.check_shape(subject, "grant")
            anchor = (self.key.pub if subject["iss"] == self.org
                      else self.peer_anchors.get(subject["iss"]))
            if anchor is None:
                raise Refused("untrusted_org", subject["iss"])
            core.verify_sig(subject, anchor, subject["iss_kid"])
            if subject["aud"] != request["requester"]:
                raise Refused("wrong_audience", "subject token is for someone else")
            if now >= subject["exp"]:
                raise Refused("stale", "subject token expired")
            self._exchanged.add(subject["jti"], subject["exp"], now)
            user, act, txn = subject["sub"], [*subject["act"], request["requester"]], subject["txn"]
        return self.key.sign("grant", {
            "iss": self.org, "iss_kid": self.key.kid, "sub": user, "act": act,
            "holder": request["requester"], "holder_kid": request["kid"],
            "aud": request["want_aud"], "txn": txn, "jti": secrets.token_urlsafe(16),
            "iat": now, "exp": now + 300.0})

    # ------------------------------------------------------------ guidelines baseline

    def key_of(self, payload: Json) -> Json:
        """The credential of one of this organisation's identities, so that a
        reply signed with that key can be checked (nlip_trail/wire.py)."""
        now = self.clock()
        for cred in self.creds.values():
            if (cred["sub"] == payload.get("identity") and cred["kid"] not in self.revoked
                    and now < cred["exp"]):
                return cred
        raise Refused("no_credential", str(payload.get("identity")))

    def token(self, payload: Json) -> Json:
        """A DPoP-bound access token as a JWT, by token exchange (RFC 8693) when a
        subject token is given. Our selected profile permits repeated exchanges;
        it does not carry an end-to-end request identifier in the token."""
        from . import wire
        now = self.clock()
        jwk, proof = wire.dpop_check(payload.get("dpop"), "POST", wire.login_url(self.org), now)
        kid = core._thumb(core.b64d(jwk["x"]))  # noqa: SLF001
        cred = self.creds.get(kid)
        if cred is None:
            raise Refused("no_credential")
        if kid in self.revoked:
            raise Refused("credential_revoked", cred["sub"])
        if not (cred["iat"] - core.MAX_SKEW <= now < cred["exp"]):
            raise Refused("credential_expired", cred["sub"])
        self._exchanged.add("dpop:" + kid + proof["jti"], now + wire.PROOF_WINDOW, now)
        requester, audience = cred["sub"], payload.get("audience")
        if not isinstance(audience, str):
            raise Refused("malformed", "audience")
        claims: Json = {"iss": self.org, "sub": requester, "aud": audience, "iat": int(now),
                        "azp": requester, "client_id": requester,
                        "exp": int(now + wire.TOKEN_LIFETIME),
                        "jti": secrets.token_urlsafe(16), "cnf": {"jkt": wire.jkt_of(jwk)}}
        subject = payload.get("subject_token")
        if payload.get("bearer") is True:  # nlip_trail/bearer.py: a token any holder can use
            del claims["cnf"]
            subject = None
        if subject is not None:
            _, held, signed, sig = wire.jwt_parts(subject)
            issuer = held.get("iss")
            anchor = self.key.pub if issuer == self.org else self.peer_anchors.get(issuer)
            if anchor is None:
                raise Refused("untrusted_org", str(issuer))
            wire._verify(anchor, signed, sig, "bad_signature")  # noqa: SLF001
            if held.get("aud") != requester:
                raise Refused("wrong_audience", "subject token is for someone else")
            if not isinstance(held.get("exp"), (int, float)) or now >= held["exp"]:
                raise Refused("stale", "subject token expired")
            claims["sub"] = held["sub"]
            claims["act"] = {"sub": requester, **({"act": held["act"]} if "act" in held else {})}
        # A signed structured issuance record, held apart from the access token.
        # Deployment may attach a durable directory to this journal.
        from .wire_audit import SignedJournal
        if not hasattr(self, "token_audit"):
            self.token_audit = SignedJournal(self.org, self.key)
        self.token_audit.append({"event": "token_issuance", **wire.token_log_fields(claims)})
        return {"access_token": wire.jwt_make(self.key, {"typ": "at+jwt", "kid": self.key.kid},
                                              claims),
                "token_type": "DPoP", "expires_in": int(wire.TOKEN_LIFETIME)}


Caller = Callable[[str, str, Json], Awaitable[Json]]
# Failures that mean the login server was not reached at all. Anything else that goes
# wrong is an answer, and a bad one.
UNREACHABLE = (OSError, TimeoutError, httpx.TransportError)


class Directory:
    """One party's view of the login servers it trusts.

    ``logins`` maps an organisation to its login server's address; ``call`` sends
    one operation to an address. Answers are remembered for ``ttl`` seconds.
    Nothing is assumed when a login server cannot be reached: the state is then
    "unavailable" and the caller refuses.

    An answer is fetched again a little before it expires (``margin``), so that
    one judged fresh enough when a message arrives cannot expire while that
    message is being checked. Without this an honest request was refused about
    once in several hundred.
    """

    def __init__(self, logins: dict[str, str], call: Caller, *, ttl: float = 10.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.logins, self.call, self.ttl, self.clock = dict(logins), call, ttl, clock
        self.margin = min(1.0, ttl / 4)
        self._anchors: dict[str, str] = {}
        self._states: dict[tuple[str, str], tuple[str, float]] = {}
        self._signed: dict[tuple[str, str], Json] = {}
        self.round_trips = 0

    def anchor(self, org: str) -> str | None:
        return self._anchors.get(org) if org in self.logins else None

    def forget(self, org: str) -> None:
        self.logins.pop(org, None)
        self._anchors.pop(org, None)
        for key in [k for k in self._states if k[0] == org]:
            del self._states[key]
            self._signed.pop(key, None)

    def signed(self, org: str, subject: str, *, now: float | None = None) -> Json | None:
        """The actual signed answer used by the current cache entry, not a summary."""
        import copy
        if self.state(org, subject, self.clock() if now is None else now) in ("untrusted", "unavailable"):
            return None
        return copy.deepcopy(self._signed.get((org, subject)))

    def state(self, org: str, subject: str, now: float) -> str:
        if org not in self.logins:
            return "untrusted"
        entry = self._states.get((org, subject))
        if entry is None or now - entry[1] > self.ttl:
            return "unavailable"
        return entry[0]

    async def ask(self, org: str, op: str, payload: Json) -> Json:
        self.round_trips += 1
        return await self.call(self.logins[org], op, payload)

    async def refresh(self, wanted: list[tuple[str, str]], *, fresh: bool = False) -> None:
        """Fetch what is missing or about to expire.

        If the login server cannot be reached, an answer already remembered is kept
        until its own time runs out; its age is never reset, and ``state`` checks
        the age again when the answer is used. That exception does not apply when
        the caller needs a new answer now (``fresh``). Any answer that does arrive
        replaces the remembered one, and an answer that fails a check removes it:
        a refusal, a bad signature, or an answer to some other question.
        """
        now = self.clock()
        for org, subject in dict.fromkeys(wanted):
            if org not in self.logins:
                continue
            entry = self._states.get((org, subject))
            if entry is not None and not fresh and now - entry[1] <= self.ttl - self.margin:
                continue
            try:
                keys = None if org in self._anchors else await self.ask(org, "keys", {})
                nonce = secrets.token_urlsafe(16)
                answer = (await self.ask(org, "status", {"subject": subject, "nonce": nonce})
                          if keys is None or self._good_keys(org, keys) else None)
            except UNREACHABLE:
                if fresh or entry is None or now - entry[1] > self.ttl:
                    self._states.pop((org, subject), None)
                    self._signed.pop((org, subject), None)
                continue
            except Exception:
                self._states.pop((org, subject), None)
                self._signed.pop((org, subject), None)
                continue
            self._states.pop((org, subject), None)
            self._signed.pop((org, subject), None)
            try:
                core.check_shape(answer, "status")
                core.verify_sig(answer, self._anchors[org], answer["iss_kid"])
            except Exception:
                continue
            if (answer["org"], answer["subject"], answer["nonce"]) != (org, subject, nonce):
                continue  # an answer to some other question
            if abs(answer["iat"] - now) > 60.0:
                continue
            self._states[(org, subject)] = (answer["state"], now)
            self._signed[(org, subject)] = answer

    def _good_keys(self, org: str, keys: Json) -> bool:
        if keys.get("org") != org or not isinstance(keys.get("pub"), str):
            return False
        self._anchors[org] = keys["pub"]
        return True


def rid_subject(user: str, rid: str) -> str:
    return f"rid:{user}:{rid}"
