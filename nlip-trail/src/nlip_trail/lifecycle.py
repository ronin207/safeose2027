"""Third plan, tasks 3.1 to 3.3: enrolment by one-time code, renewal, rotation, recovery.

Serves ``plan.md`` tasks 3.1, 3.2 and 3.3. The six policies were approved by
Takumi on 24 November 2026:

1. Enrolment authority: only the organisation's administrator creates a code. It
   names one identity, works once and lasts ten minutes. Issuing a credential
   puts the agent on nobody's list of accepted identities.

   When an unused code ends (kept as approved, 24 November 2026): an unused
   enrolment or recovery code ends when another code for the same name is
   redeemed, when the name is revoked or recovered by the administrator, or
   when the code reaches its expiry. Renewal and rotation do not end it.
   - Issuing a second code does not end the first; redeeming either ends the rest.
   - Revocation ends outstanding codes even when every key is already revoked.
   - Recovery ends older codes, then issues the new recovery code.
   - A refused renewal, rotation or redemption changes nothing and ends no code.
   - A code that survives a renewal or rotation still cannot add a second live
     key (already_enrolled) and cannot stand in for recovery.
   - Consequence: such a code becomes usable if the credential expires while
     the code is still within its own lifetime. With the defaults (credential
     one day, code ten minutes) the credential issued by the renewal or
     rotation outlives the code.
2. Renewal: same key, credential not yet expired, key still good. An expired
   credential is not renewed; the agent enrols again with an ordinary code from
   the administrator. Enrolment therefore treats a key whose credential has
   expired as no longer live, and retires it when the new key is issued. A name
   whose keys were revoked (not merely expired) still needs recovery.
3. Rotation is a hard cut-over. The old key is reported as revoked from the
   moment of rotation. Nothing is accepted on the strength of the time an old
   key claims to have signed at, because the holder of a stolen key chooses
   that time. A request signed with the old key and not yet accepted is refused
   and has to be sent again.
4. Sessions are bound to an identity's current key, and every message proves its
   key, so a session continues only on messages signed with the new key. The
   approved policy also says "conversation tokens tied to the old key are
   dropped": a receiver's session follows its sender's current key, so once the
   new key carries the session the old key is retired from it and can no longer
   continue it, without waiting for status (extension.py _bound_kid, _retired).
5. Recovery: administrator only. The lost key cannot authorise its own
   recovery. Every key of the identity is revoked for good before the new one
   is enrolled.
6. A login server's own key is not rotated here. A newly published login-server
   key is never trusted on sight.

Nothing in this file changes ``nlip_trail/login.py``. ``Lifecycle`` works on a
``Store``; ``MemoryStore`` keeps its keys inside an existing ``LoginServer`` so
that the status answers every receiver already checks reflect each change, and
``nlip_trail/lifecycle_app`` keeps them in the login server's database.

A rotated key is reported to receivers with the existing state "revoked". The
reason (rotated, recovered, administrator) is kept in the login server's record
only: receivers need to know that the key is dead, not why.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from typing import Any, Callable, Protocol

from . import core
from .core import Json, Key, Refused, issue_cred, org_of

_STR, _NUM, _OBJ = (str,), (int, float), (dict,)
# Registered at import: the signed requests an agent sends to its login server.
core.SCHEMAS.setdefault("enrol", {"identity": _STR, "kid": _STR, "pub": _STR, "code": _STR,
                                  "jti": _STR, "iat": _NUM})
core.SCHEMAS.setdefault("renew", {"identity": _STR, "kid": _STR, "jti": _STR, "iat": _NUM})
# "Was a credential issued for this key?" Asked with the key itself after a reply was lost.
core.SCHEMAS.setdefault("credential", {"identity": _STR, "kid": _STR, "jti": _STR,
                                       "iat": _NUM})
core.SCHEMAS.setdefault("rotate_new", {"identity": _STR, "old_kid": _STR, "kid": _STR,
                                       "pub": _STR, "jti": _STR, "iat": _NUM})
core.SCHEMAS.setdefault("rotate", {"identity": _STR, "kid": _STR, "jti": _STR, "iat": _NUM,
                                   "new": _OBJ})

REQUEST_WINDOW = 60.0   # seconds a signed lifecycle request stays acceptable
CODE_LIFETIME = 600.0   # policy 1: ten minutes
PURPOSES = ("enrol", "recover")
OPERATIONS = ("enrol", "renew", "rotate", "credential")


def new_code() -> str:
    """A fresh one-time code: 32 random bytes as text. It never begins with "-",
    because a person or a script passes it to a command, and a leading hyphen
    is read there as an option. Found on 24 November 2026: about one code in 64
    began with a hyphen and the agent's enrol command refused to start."""
    while True:
        code = secrets.token_urlsafe(32)
        if not code.startswith("-"):
            return code


def code_digest(code: str) -> str:
    """Only this digest is stored, so a copy of the database yields no usable code."""
    return hashlib.sha256(("nlip-trail enrolment code:" + code).encode()).hexdigest()


class Store(Protocol):
    """Where a login server keeps its keys and codes. Every method that changes
    something is one atomic step and refuses when its condition no longer holds."""

    def key(self, kid: str) -> Json | None: ...            # identity, credential, good, reason
    def good_kids(self, identity: str) -> list[str]: ...
    def known_identity(self, identity: str) -> bool: ...
    def add_code(self, digest: str, identity: str, purpose: str, expires: float) -> None: ...
    def code(self, digest: str) -> Json | None: ...        # identity, purpose, expires, used
    def use_request(self, jti: str, until: float, now: float) -> None: ...
    def issue_with_code(self, digest: str, now: float, kid: str, identity: str,
                        cred: Json) -> None: ...
    def renew(self, kid: str, cred: Json) -> None: ...
    def rotate(self, old_kid: str, new_kid: str, identity: str, cred: Json,
               now: float) -> None: ...
    def revoke_identity(self, identity: str, reason: str, now: float) -> int: ...
    # ``revoke_identity`` (used by revocation and by recovery) and
    # ``issue_with_code`` (a successful redemption) also end every unused code for
    # the identity in the same step. ``renew`` and ``rotate`` do not. Found on 24
    # November 2026: a recovery code left unused stayed valid after a revocation
    # that came after it and re-admitted the identity.


class MemoryStore:
    """Keys live in a ``LoginServer`` (``creds`` and ``revoked``), so its status
    answers change with every lifecycle step. One lock makes each step atomic."""

    def __init__(self, login: Any) -> None:
        self.login = login
        self.reasons: dict[str, tuple[str, float]] = {}   # kid -> (reason, when)
        self.codes: dict[str, Json] = {}
        self.requests: dict[str, float] = {}
        self.lock = threading.Lock()

    def key(self, kid: str) -> Json | None:
        cred = self.login.creds.get(kid)
        if cred is None:
            return None
        return {"identity": cred["sub"], "credential": cred,
                "good": kid not in self.login.revoked,
                "reason": self.reasons.get(kid, (None, 0.0))[0]}

    def good_kids(self, identity: str) -> list[str]:
        return [kid for kid, cred in self.login.creds.items()
                if cred["sub"] == identity and kid not in self.login.revoked]

    def known_identity(self, identity: str) -> bool:
        return any(cred["sub"] == identity for cred in self.login.creds.values())

    def add_code(self, digest: str, identity: str, purpose: str, expires: float) -> None:
        with self.lock:
            self.codes[digest] = {"identity": identity, "purpose": purpose,
                                  "expires": expires, "used": False}

    def code(self, digest: str) -> Json | None:
        entry = self.codes.get(digest)
        return dict(entry) if entry else None

    def use_request(self, jti: str, until: float, now: float) -> None:
        with self.lock:
            for old in [j for j, t in self.requests.items() if t <= now]:
                del self.requests[old]
            if jti in self.requests:
                raise Refused("replayed", "lifecycle request already used")
            self.requests[jti] = until

    def issue_with_code(self, digest: str, now: float, kid: str, identity: str,
                        cred: Json) -> None:
        with self.lock:
            entry = self.codes.get(digest)
            if entry is None or entry["used"] or now >= entry["expires"]:
                raise Refused("code_used")
            if kid in self.login.creds:
                raise Refused("key_reused")
            unrevoked = [k for k, c in self.login.creds.items()
                         if c["sub"] == identity and k not in self.login.revoked]
            if any(now < self.login.creds[k]["exp"] for k in unrevoked):
                raise Refused("already_enrolled")   # a key that is still live
            for k in unrevoked:                     # expired, never revoked: retired now
                self.login.revoked.add(k)
                self.reasons[k] = ("expired", now)
            for other in self.codes.values():       # one use ends every code for the name
                if other["identity"] == identity:
                    other["used"] = True
            self.login.creds[kid] = cred

    def renew(self, kid: str, cred: Json) -> None:
        with self.lock:
            if kid not in self.login.creds or kid in self.login.revoked:
                raise Refused("credential_revoked")
            self.login.creds[kid] = cred

    def rotate(self, old_kid: str, new_kid: str, identity: str, cred: Json,
               now: float) -> None:
        with self.lock:
            if old_kid not in self.login.creds or old_kid in self.login.revoked:
                raise Refused("credential_revoked")
            if new_kid in self.login.creds:
                raise Refused("key_reused")
            self.login.revoked.add(old_kid)
            self.reasons[old_kid] = ("rotated", now)
            self.login.creds[new_kid] = cred

    def revoke_identity(self, identity: str, reason: str, now: float) -> int:
        with self.lock:
            kids = [kid for kid, cred in self.login.creds.items()
                    if cred["sub"] == identity and kid not in self.login.revoked]
            for kid in kids:
                self.login.revoked.add(kid)
                self.reasons[kid] = (reason, now)
            for entry in self.codes.values():       # codes issued earlier die with the keys
                if entry["identity"] == identity:
                    entry["used"] = True
            return len(kids)


class _Subject:
    def __init__(self, pub: str, kid: str) -> None:
        self.pub, self.kid = pub, kid


class Lifecycle:
    """The lifecycle operations of one organisation's login server."""

    def __init__(self, org: str, key: Key, store: Store, *,
                 clock: Callable[[], float] = time.time, cred_lifetime: float = 86400.0,
                 code_lifetime: float = CODE_LIFETIME) -> None:
        self.org, self.key, self.store, self.clock = org, key, store, clock
        self.cred_lifetime, self.code_lifetime = cred_lifetime, code_lifetime
        self.events: list[Json] = []   # what happened, for the administrator's record

    # ------------------------------------------------------------ administrator

    def _own_identity(self, identity: str) -> None:
        if org_of(identity) != self.org:
            raise Refused("not_permitted", "identity belongs to another organisation")

    def issue_code(self, identity: str, purpose: str = "enrol") -> str:
        """Policy 1. Returns the code once; only its digest is kept."""
        self._own_identity(identity)
        if purpose not in PURPOSES:
            raise Refused("malformed", "unknown purpose")
        code = new_code()
        now = self.clock()
        self.store.add_code(code_digest(code), identity, purpose, now + self.code_lifetime)
        self.events.append({"event": "code_issued", "identity": identity, "purpose": purpose,
                            "at": now})
        return code

    def recover(self, identity: str) -> str:
        """Policy 5. Revokes every key of the identity for good, then returns a
        code with which the agent enrols a new key under the same name."""
        self._own_identity(identity)
        if not self.store.known_identity(identity):
            raise Refused("no_credential", identity)
        now = self.clock()
        count = self.store.revoke_identity(identity, "recovered", now)
        self.events.append({"event": "recovery_started", "identity": identity,
                            "keys_revoked": count, "at": now})
        return self.issue_code(identity, "recover")

    def revoke(self, identity: str) -> int:
        self._own_identity(identity)
        now = self.clock()
        count = self.store.revoke_identity(identity, "administrator", now)
        self.events.append({"event": "revoked", "identity": identity, "keys_revoked": count,
                            "at": now})
        return count

    # ------------------------------------------------------------ agent requests

    def handle(self, op: str, payload: Json) -> Json:
        if op not in OPERATIONS:
            raise Refused("malformed", f"unknown operation {op}")
        return getattr(self, op)(payload)

    def _fresh(self, obj: Json, now: float) -> None:
        if not (now - REQUEST_WINDOW <= obj["iat"] <= now + core.MAX_SKEW):
            raise Refused("stale", obj["typ"])

    def _issue(self, identity: str, pub: str, kid: str, now: float) -> Json:
        return issue_cred(self.key, self.org, identity, _Subject(pub, kid),  # type: ignore[arg-type]
                          lifetime=self.cred_lifetime, now=now)

    def _current(self, obj: Json, now: float) -> Json:
        """The request is signed by a key this login server issued to that
        identity, which is good and unexpired at this moment."""
        record = self.store.key(obj["kid"])
        if record is None or record["identity"] != obj["identity"]:
            raise Refused("no_credential", obj["identity"])
        if not record["good"]:
            raise Refused("credential_revoked", obj["identity"])
        cred = record["credential"]
        if not (cred["iat"] - core.MAX_SKEW <= now < cred["exp"]):
            raise Refused("credential_expired", obj["identity"])
        core.verify_sig(obj, cred["pub"], obj["kid"])
        self._fresh(obj, now)
        return cred

    def enrol(self, payload: Json) -> Json:
        """Task 3.1. The agent made its key itself and proves it holds it by
        signing the code, its name and the key with that key."""
        request = core.check_shape(payload, "enrol")
        now = self.clock()
        identity = request["identity"]
        self._own_identity(identity)
        core.verify_sig(request, request["pub"], request["kid"])   # possession of the new key
        self._fresh(request, now)
        digest = code_digest(request["code"])
        entry = self.store.code(digest)
        if entry is None:
            raise Refused("code_unknown")
        if entry["identity"] != identity:
            raise Refused("code_wrong_identity")
        if now >= entry["expires"]:
            raise Refused("code_expired")
        if entry["used"]:
            raise Refused("code_used")
        if self.store.key(request["kid"]) is not None:
            raise Refused("key_reused", "this key was issued before")
        # Read "has this name a history" before "has it a live key": another
        # redemption finishing between the two reads then shows up as a live
        # key, never as a history without one (seen over HTTP on 24 November).
        known = self.store.known_identity(identity)
        unrevoked = self.store.good_kids(identity)
        if any(now < self.store.key(kid)["credential"]["exp"] for kid in unrevoked):
            # A code never adds a second live key.
            raise Refused("already_enrolled", identity)
        # Policy 2: keys that only expired do not stand in the way of an ordinary
        # code (they are retired at issue). Keys that were revoked do: then the
        # name has a history and no unrevoked key, and only recovery brings it back.
        if entry["purpose"] == "enrol" and known and not unrevoked:
            raise Refused("recovery_required", identity)
        if entry["purpose"] == "recover" and not known:
            raise Refused("no_credential", identity)
        cred = self._issue(identity, request["pub"], request["kid"], now)
        self.store.issue_with_code(digest, now, request["kid"], identity, cred)
        self.events.append({"event": "enrolled" if entry["purpose"] == "enrol" else "recovered",
                            "identity": identity, "kid": request["kid"], "at": now})
        return cred

    def renew(self, payload: Json) -> Json:
        """Task 3.2, policy 2. A new expiry for the same key."""
        request = core.check_shape(payload, "renew")
        now = self.clock()
        self._own_identity(request["identity"])
        cred = self._current(request, now)
        self.store.use_request("renew:" + request["jti"], request["iat"] + REQUEST_WINDOW
                               + core.MAX_SKEW, now)
        renewed = self._issue(request["identity"], cred["pub"], request["kid"], now)
        self.store.renew(request["kid"], renewed)
        self.events.append({"event": "renewed", "identity": request["identity"],
                            "kid": request["kid"], "at": now})
        return renewed

    def credential(self, payload: Json) -> Json:
        """The credential issued for the key that signs this question, if any.
        An agent whose enrolment or rotation reply was lost asks this before it
        makes another key. The answer is public information; nothing changes."""
        request = core.check_shape(payload, "credential")
        now = self.clock()
        self._own_identity(request["identity"])
        record = self.store.key(request["kid"])
        if record is None or record["identity"] != request["identity"]:
            raise Refused("no_credential", request["identity"])
        if not record["good"]:
            raise Refused("credential_revoked", request["identity"])
        core.verify_sig(request, record["credential"]["pub"], request["kid"])
        self._fresh(request, now)
        return record["credential"]

    def rotate(self, payload: Json) -> Json:
        """Task 3.2, policy 3. Signed with the old key and with the new one. The
        old key is dead from this moment."""
        request = core.check_shape(payload, "rotate")
        new = core.check_shape(request["new"], "rotate_new")
        now = self.clock()
        identity = request["identity"]
        self._own_identity(identity)
        self._current(request, now)
        if (new["identity"], new["old_kid"], new["jti"], new["iat"]) != (
                identity, request["kid"], request["jti"], request["iat"]):
            raise Refused("malformed", "the two halves of the rotation disagree")
        if new["kid"] == request["kid"]:
            raise Refused("key_reused", "rotation needs a new key")
        core.verify_sig(new, new["pub"], new["kid"])               # possession of the new key
        if self.store.key(new["kid"]) is not None:
            raise Refused("key_reused", "this key was issued before")
        self.store.use_request("rotate:" + request["jti"], request["iat"] + REQUEST_WINDOW
                               + core.MAX_SKEW, now)
        cred = self._issue(identity, new["pub"], new["kid"], now)
        self.store.rotate(request["kid"], new["kid"], identity, cred, now)
        self.events.append({"event": "rotated", "identity": identity, "old_kid": request["kid"],
                            "kid": new["kid"], "at": now})
        return cred


# ---------------------------------------------------------------- the agent's side

def enrol_request(key: Key, identity: str, code: str, *, now: float | None = None) -> Json:
    return key.sign("enrol", {"identity": identity, "kid": key.kid, "pub": key.pub,
                              "code": code, "jti": secrets.token_urlsafe(16),
                              "iat": time.time() if now is None else now})


def renew_request(key: Key, identity: str, *, now: float | None = None) -> Json:
    return key.sign("renew", {"identity": identity, "kid": key.kid,
                              "jti": secrets.token_urlsafe(16),
                              "iat": time.time() if now is None else now})


def credential_request(key: Key, identity: str, *, now: float | None = None) -> Json:
    return key.sign("credential", {"identity": identity, "kid": key.kid,
                                   "jti": secrets.token_urlsafe(16),
                                   "iat": time.time() if now is None else now})


def rotate_request(old: Key, new: Key, identity: str, *, now: float | None = None) -> Json:
    iat = time.time() if now is None else now
    jti = secrets.token_urlsafe(16)
    inner = new.sign("rotate_new", {"identity": identity, "old_kid": old.kid, "kid": new.kid,
                                    "pub": new.pub, "jti": jti, "iat": iat})
    return old.sign("rotate", {"identity": identity, "kid": old.kid, "jti": jti, "iat": iat,
                               "new": inner})
