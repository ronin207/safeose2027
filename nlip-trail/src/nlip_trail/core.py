"""Signed objects and their checks. No network, no NLIP hooks, no AI model.

Five signed objects, each a flat JSON object with a ``typ`` and a ``sig``:

cred     an organisation's login server binds an identity ("name@org") to a key
proof    the sender of one NLIP message proves it holds that key, for one receiver, once
origin   the user's app signs her exact message before any model restates it
note     a forwarding agent signs what it received, what it sent, and to whom
receipt  the acting service signs the trail it verified and the content it acted on

Borrowed designs: the proof follows DPoP (RFC 9449) and HTTP Message Signatures
(RFC 9421) moved inside the NLIP message; the note chain follows ARC (RFC 8617).
Canonical form is JCS (RFC 8785); signatures are Ed25519.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from nlip_sdk import AllowedFormat, NLIPMessage, NLIPSubMessage

VERSION = 1
ENVELOPE_SUBFORMAT = "nlip-trail+json"
ENVELOPE_LABEL = "nlip-trail"
MAX_NOTES = 16
MAX_SKEW = 5.0  # seconds a signer's clock may run ahead of ours

Json = dict[str, Any]


class Refused(Exception):
    """A check failed. ``code`` is stable and is what tests and reports compare."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------- encoding

def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise Refused("malformed", "bad base64url")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as error:
        raise Refused("malformed", "bad base64url") from error
    if b64e(data) != text:  # one spelling per value
        raise Refused("malformed", "non-canonical base64url")
    return data


def canon(obj: Any) -> bytes:
    try:
        return rfc8785.dumps(obj)
    except Exception as error:
        raise Refused("malformed", f"not canonicalisable: {error}") from error


def digest(obj: Any) -> str:
    return b64e(hashlib.sha256(canon(obj)).digest())


# ---------------------------------------------------------------- schemas

_STR, _INT, _NUM, _BOOL, _OBJ = (str,), (int,), (int, float), (bool,), (dict,)
_OPT_STR = (str, type(None))
_LIST, _OPT_OBJ = (list,), (dict, type(None))

SCHEMAS: dict[str, dict[str, tuple[type, ...]]] = {
    "cred": {"sub": _STR, "org": _STR, "kid": _STR, "pub": _STR, "iat": _NUM,
             "exp": _NUM, "iss_kid": _STR},
    "proof": {"sender": _STR, "kid": _STR, "aud": _STR, "jti": _STR, "iat": _NUM,
              "wire_hash": _STR, "env_hash": _STR, "reply_to": _OPT_STR},
    "origin": {"rid": _STR, "iss": _STR, "kid": _STR, "aud": _STR, "iat": _NUM,
               "exp": _NUM, "content": _OBJ},
    "note": {"rid": _STR, "i": _INT, "signer": _STR, "kid": _STR, "recv_from": _STR,
             "in_hash": _STR, "out_hash": _STR, "out_aud": _STR, "changed": _BOOL,
             "prev": _STR, "iat": _NUM},
    "receipt": {"rid": _STR, "service": _STR, "kid": _STR, "origin_hash": _STR,
                "trail_hash": _STR, "n_notes": _INT, "acted": _OBJ,
                "result_hash": _STR, "iat": _NUM},
    # Second plan: status from a login server, cancelling one request, and the
    # signed answer a server gives when a client asks who it is.
    "status": {"org": _STR, "subject": _STR, "state": _STR, "nonce": _STR, "iat": _NUM,
               "iss_kid": _STR},
    "cancel": {"rid": _STR, "iss": _STR, "kid": _STR, "iat": _NUM},
    "hello": {"id": _STR, "kid": _STR, "nonce": _STR, "endpoint": _STR, "iat": _NUM},
    # Comparison design only (nlip_trail/actor.py): a login-server-issued token
    # with an actor chain, and the signed request an agent makes to obtain one.
    "grant": {"iss": _STR, "iss_kid": _STR, "sub": _STR, "act": _LIST, "holder": _STR,
              "holder_kid": _STR, "aud": _STR, "txn": _STR, "jti": _STR, "iat": _NUM,
              "exp": _NUM},
    "xreq": {"requester": _STR, "kid": _STR, "want_aud": _STR, "subject": _OPT_OBJ,
             "txn": _STR, "jti": _STR, "iat": _NUM},
}


def check_shape(obj: Any, typ: str) -> Json:
    """Exact key set and exact types; anything else is refused, not ignored."""
    schema = dict(SCHEMAS[typ])
    if not isinstance(obj, dict):
        raise Refused("malformed", f"{typ} is not an object")
    # Explicit opt-in protocol extension. Legacy objects retain their exact shape;
    # old implementations reject these additional fields rather than ignoring them.
    if typ == "origin" and "privacy" in obj:
        schema["privacy"] = _OBJ
    if typ == "receipt" and "privacy_hash" in obj:
        schema["privacy_hash"] = _STR
    if set(obj) != set(schema) | {"v", "typ", "sig"}:
        raise Refused("malformed", f"{typ} has wrong fields")
    if obj["v"] != VERSION or type(obj["v"]) is not int or obj["typ"] != typ:
        raise Refused("malformed", f"{typ} has wrong version or type")
    if not isinstance(obj["sig"], str):
        raise Refused("malformed", f"{typ} signature is not text")
    for name, kinds in schema.items():
        value = obj[name]
        if not isinstance(value, kinds) or (isinstance(value, bool) and bool not in kinds):
            raise Refused("malformed", f"{typ}.{name} has wrong type")
    return obj


# ---------------------------------------------------------------- keys

def _thumb(pub_raw: bytes) -> str:
    return b64e(hashlib.sha256(pub_raw).digest())


def _signing_input(obj: Json) -> bytes:
    body = {k: v for k, v in obj.items() if k != "sig"}
    return b"nlip-trail/v1/" + obj["typ"].encode() + b"\n" + canon(body)


class Key:
    """An Ed25519 key pair. ``kid`` is the SHA-256 thumbprint of the public key."""

    def __init__(self, private: Ed25519PrivateKey | None = None) -> None:
        self._private = private or Ed25519PrivateKey.generate()
        raw = self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.pub = b64e(raw)
        self.kid = _thumb(raw)

    def sign(self, typ: str, body: Json) -> Json:
        obj = {"v": VERSION, "typ": typ, **body}
        obj["sig"] = b64e(self._private.sign(_signing_input(obj)))
        return check_shape(obj, typ)

    def to_pem(self) -> bytes:
        return self._private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @classmethod
    def from_pem(cls, pem: bytes) -> "Key":
        private = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise ValueError("not an Ed25519 private key")
        return cls(private)


def verify_sig(obj: Json, pub: str, kid: str) -> None:
    raw = b64d(pub)
    if len(raw) != 32 or _thumb(raw) != kid:
        raise Refused("bad_key", "key does not match its id")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64d(obj["sig"]), _signing_input(obj))
    except InvalidSignature as error:
        raise Refused("bad_signature", obj["typ"]) from error


# ---------------------------------------------------------------- trust

ROLE_OF = {"proof": "sender", "origin": "user", "note": "forwarder",
           "receipt": "service", "hello": "peer", "cancel": "user", "xreq": "sender"}


def org_of(identity: str) -> str:
    name, sep, org = identity.partition("@")
    if not name or not sep or not org or "@" in org:
        raise Refused("malformed", "identity must be name@org")
    return org


@dataclass
class Trust:
    """What one verifier accepts.

    First plan: ``anchors`` maps an organisation to its login server's public
    key, set by hand, and ``revoked`` is a local list of key ids.
    Second plan: ``directory`` fetches each login server's key and asks it for
    key status; ``rules`` says which identities may act in which role.
    """

    anchors: dict[str, str]
    revoked: set[str] = field(default_factory=set)
    directory: Any = None
    rules: dict[str, dict[str, list[str]]] | None = None
    reloader: Any = None  # called before each message; lets a rules file take effect live

    def anchor(self, org: str) -> str | None:
        if org in self.anchors:
            return self.anchors[org]
        return self.directory.anchor(org) if self.directory is not None else None

    def withdraw(self, org: str) -> None:
        """Stop trusting an organisation, effective for the next message."""
        self.anchors.pop(org, None)
        if self.rules is not None:
            self.rules.pop(org, None)
        if self.directory is not None:
            self.directory.forget(org)

    def resolve(self, identity: str, kid: str, creds: dict[str, Json], now: float,
                role: str | None = None) -> str:
        """Return the public key for ``identity`` under ``kid``, or refuse."""
        cred = creds.get(kid)
        if cred is None:
            raise Refused("no_credential", identity)
        check_shape(cred, "cred")
        org = org_of(identity)
        if cred["sub"] != identity or cred["org"] != org or cred["kid"] != kid:
            raise Refused("credential_mismatch", identity)
        anchor = self.anchor(org)
        if anchor is None:
            raise Refused("untrusted_org", org)
        if cred["iss_kid"] != _thumb(b64d(anchor)):
            raise Refused("untrusted_issuer", org)
        verify_sig(cred, anchor, cred["iss_kid"])
        if not (cred["iat"] - MAX_SKEW <= now < cred["exp"]):
            raise Refused("credential_expired", identity)
        if kid in self.revoked or cred["iss_kid"] in self.revoked:
            raise Refused("credential_revoked", identity)
        if _thumb(b64d(cred["pub"])) != kid:
            raise Refused("bad_key", "credential key does not match its id")
        if self.rules is not None and role is not None:
            allowed = self.rules.get(org, {}).get(role + "s", [])
            if identity not in allowed and "*" not in allowed:
                raise Refused("not_permitted", f"{identity} as {role}")
        if self.directory is not None:
            state = self.directory.state(org, kid, now)
            if state == "revoked":
                raise Refused("credential_revoked", identity)
            if state != "good":
                raise Refused("status_unavailable", f"{identity}: {state}")
        return cred["pub"]

    def verify(self, obj: Json, typ: str, identity_field: str, creds: dict[str, Json],
               now: float) -> Json:
        check_shape(obj, typ)
        role = ROLE_OF.get(typ)
        if typ == "proof" and obj["reply_to"] is not None:
            role = "peer"  # a reply is signed by the server we sent to, not by a sender
        pub = self.resolve(obj[identity_field], obj["kid"], creds, now, role)
        verify_sig(obj, pub, obj["kid"])
        return obj


def issue_cred(anchor: Key, org: str, identity: str, subject: Key, *,
               lifetime: float = 86400.0, now: float | None = None) -> Json:
    now = time.time() if now is None else now
    return anchor.sign("cred", {"sub": identity, "org": org, "kid": subject.kid,
                                "pub": subject.pub, "iat": now, "exp": now + lifetime,
                                "iss_kid": anchor.kid})


# ---------------------------------------------------------------- messages

def _part(part: NLIPSubMessage) -> Json:
    return {"format": part.format.value, "subformat": part.subformat,
            "content": part.content, "label": part.label}


def is_envelope(part: NLIPSubMessage) -> bool:
    return (part.format == AllowedFormat.structured
            and part.subformat.casefold() == ENVELOPE_SUBFORMAT)


def content_of(message: NLIPMessage) -> Json:
    """Everything a receiver could read as content: every part except session
    tokens and our envelope. Built from the validated model, so the wire's
    case-insensitive field names and enum spellings cannot give two hashes."""
    parts = [_part(p) for p in message.iter_parts()
             if p.format != AllowedFormat.token and not is_envelope(p)]
    return {"messagetype": message.messagetype, "parts": parts}


def wire_of(message: NLIPMessage) -> Json:
    """The whole message except our envelope, session tokens included."""
    return {"messagetype": message.messagetype,
            "parts": [_part(p) for p in message.iter_parts() if not is_envelope(p)]}


def take_envelope(message: NLIPMessage) -> tuple[Json | None, NLIPMessage]:
    """Split a message into (envelope, message without it). Two envelopes refuse."""
    found = [p for p in message.submessages or [] if is_envelope(p)]
    if len(found) > 1:
        raise Refused("duplicate_envelope")
    primary = next(message.iter_parts())
    if is_envelope(primary):
        raise Refused("malformed", "envelope must be a submessage")
    stripped = message.model_copy(deep=True)
    rest = [p for p in stripped.submessages or [] if not is_envelope(p)]
    stripped.submessages = rest or None
    if not found:
        return None, stripped
    envelope = found[0].content
    if not isinstance(envelope, dict):
        raise Refused("malformed", "envelope is not an object")
    return envelope, stripped


def put_envelope(message: NLIPMessage, envelope: Json) -> NLIPMessage:
    _, out = take_envelope(message)
    out.add_submessage(NLIPSubMessage(format=AllowedFormat.structured,
                                      subformat=ENVELOPE_SUBFORMAT,
                                      content=envelope, label=ENVELOPE_LABEL))
    return out


ENVELOPE_KEYS = {"v", "creds", "proof", "origin", "notes", "receipt", "grant"}


def check_envelope(envelope: Json) -> Json:
    if set(envelope) - ENVELOPE_KEYS or not {"v", "creds", "proof"} <= set(envelope):
        raise Refused("malformed", "envelope has wrong fields")
    if envelope["v"] != VERSION or type(envelope["v"]) is not int:
        raise Refused("malformed", "envelope version")
    creds = envelope["creds"]
    if not isinstance(creds, list) or len(creds) > MAX_NOTES + 3:
        raise Refused("malformed", "creds must be a short list")
    notes = envelope.get("notes", [])
    if not isinstance(notes, list) or len(notes) > MAX_NOTES:
        raise Refused("malformed", "notes must be a short list")
    return envelope


def creds_by_kid(creds: list[Any]) -> dict[str, Json]:
    table: dict[str, Json] = {}
    for cred in creds:
        check_shape(cred, "cred")
        if cred["kid"] in table:
            raise Refused("malformed", "two credentials for one key")
        table[cred["kid"]] = cred
    return table


def trail_part(envelope: Json) -> Json:
    """The part of an envelope that the sender's proof covers."""
    return {"origin": envelope.get("origin"), "notes": envelope.get("notes", []),
            "receipt": envelope.get("receipt"), "grant": envelope.get("grant")}


# ---------------------------------------------------------------- makers

def make_origin(key: Key, user: str, first_hop: str, message: NLIPMessage, *,
                lifetime: float = 300.0, now: float | None = None,
                rid: str | None = None) -> Json:
    now = time.time() if now is None else now
    return key.sign("origin", {"rid": rid or secrets.token_urlsafe(16), "iss": user,
                               "kid": key.kid, "aud": first_hop, "iat": now,
                               "exp": now + lifetime, "content": content_of(message)})


def make_note(key: Key, signer: str, origin: Json, notes: list[Json], *, recv_from: str,
              in_hash: str, outgoing: NLIPMessage, out_aud: str,
              now: float | None = None) -> Json:
    out_hash = digest(content_of(outgoing))
    return key.sign("note", {
        "rid": origin["rid"], "i": len(notes) + 1, "signer": signer, "kid": key.kid,
        "recv_from": recv_from, "in_hash": in_hash, "out_hash": out_hash,
        "out_aud": out_aud, "changed": in_hash != out_hash,
        "prev": digest(notes[-1] if notes else origin),
        "iat": time.time() if now is None else now})


def make_proof(key: Key, sender: str, aud: str, message: NLIPMessage, envelope: Json, *,
               reply_to: str | None = None, now: float | None = None) -> Json:
    return key.sign("proof", {
        "sender": sender, "kid": key.kid, "aud": aud, "jti": secrets.token_urlsafe(16),
        "iat": time.time() if now is None else now,
        "wire_hash": digest(wire_of(message)), "env_hash": digest(trail_part(envelope)),
        "reply_to": reply_to})


def make_receipt(key: Key, service: str, origin: Json, notes: list[Json],
                 acted: NLIPMessage, result: NLIPMessage, *,
                 now: float | None = None) -> Json:
    extra = {}
    if "privacy" in origin:
        from .privacy import manifest_hash
        extra["privacy_hash"] = manifest_hash(origin["privacy"]["origin"])
    return key.sign("receipt", {
        "rid": origin["rid"], "service": service, "kid": key.kid,
        "origin_hash": digest(origin), "trail_hash": digest([digest(n) for n in notes]),
        "n_notes": len(notes), "acted": content_of(acted),
        "result_hash": digest(content_of(result)),
        "iat": time.time() if now is None else now, **extra})


# ---------------------------------------------------------------- checks

def verify_proof(proof: Json, envelope: Json, message: NLIPMessage, creds: dict[str, Json],
                 trust: Trust, *, me: str, now: float, window: float,
                 expect_sender: str | None = None, expect_reply_to: str | None = None) -> Json:
    """Who sent this exact message, to me, recently. Replay is the caller's cache."""
    trust.verify(proof, "proof", "sender", creds, now)
    if proof["aud"] != me:
        raise Refused("wrong_audience", f"proof is for {proof['aud']}")
    if expect_sender is not None and proof["sender"] != expect_sender:
        raise Refused("wrong_sender", proof["sender"])
    if proof["reply_to"] != expect_reply_to:
        raise Refused("wrong_reply", "reply does not answer this request")
    if not (now - window <= proof["iat"] <= now + MAX_SKEW):
        raise Refused("stale", "proof outside the time window")
    if proof["wire_hash"] != digest(wire_of(message)):
        raise Refused("message_altered")
    if proof["env_hash"] != digest(trail_part(envelope)):
        raise Refused("trail_altered")
    return proof


def verify_trail(origin: Json, notes: list[Json], creds: dict[str, Json], trust: Trust, *,
                 final_aud: str, final_hash: str, last_sender: str | None,
                 now: float, check_expiry: bool = True) -> None:
    """Every link from the user's signed message to ``final_aud``.

    Accepts only a single unbroken chain: the user addressed the first signer,
    each signer received what the previous one sent, from that one, and sent on
    to the next; the last signer addressed ``final_aud`` with ``final_hash``.
    ``last_sender`` (the authenticated sender of the message that carried the
    trail) must be the last signer; pass None when re-checking a returned trail.
    """
    trust.verify(origin, "origin", "iss", creds, now)
    if origin["iat"] > now + MAX_SKEW or origin["exp"] <= origin["iat"]:
        raise Refused("stale", "origin times")
    if check_expiry and now >= origin["exp"]:
        raise Refused("stale", "origin expired")
    if len(notes) > MAX_NOTES:
        raise Refused("malformed", "too many notes")
    prev_obj, prev_id, expect_aud = origin, origin["iss"], origin["aud"]
    prev_out = digest(origin["content"])
    seen = {origin["iss"]}
    for index, note in enumerate(notes, start=1):
        trust.verify(note, "note", "signer", creds, now)
        if note["rid"] != origin["rid"]:
            raise Refused("broken_link", f"note {index} belongs to another request")
        if note["i"] != index or note["prev"] != digest(prev_obj):
            raise Refused("broken_link", f"note {index} is out of order")
        if note["signer"] != expect_aud:
            raise Refused("broken_link", f"note {index} signer was not the addressee")
        if note["recv_from"] != prev_id or note["in_hash"] != prev_out:
            raise Refused("broken_link", f"note {index} did not receive what was sent")
        if note["changed"] != (note["in_hash"] != note["out_hash"]):
            raise Refused("broken_link", f"note {index} misstates whether it changed")
        if note["signer"] in seen:
            raise Refused("broken_link", f"{note['signer']} appears twice")
        if not (origin["iat"] - MAX_SKEW <= note["iat"] <= now + MAX_SKEW):
            raise Refused("stale", f"note {index} time")
        seen.add(note["signer"])
        prev_obj, prev_id = note, note["signer"]
        expect_aud, prev_out = note["out_aud"], note["out_hash"]
    if expect_aud != final_aud:
        raise Refused("wrong_audience", f"trail ends at {expect_aud}")
    if final_aud in seen:
        raise Refused("broken_link", f"{final_aud} appears twice")
    if prev_out != final_hash:
        raise Refused("content_mismatch", "content is not what the last signer sent")
    if last_sender is not None and prev_id != last_sender:
        raise Refused("wrong_sender", "sender is not the last signer")


def verify_reply(my_origin: Json, sent_to: str, envelope: Json, trust: Trust, *,
                 now: float) -> Json:
    """The user's app, on the reply: did the service act on my request, and
    through which agents. Returns a plain report for display."""
    origin, notes, receipt = envelope.get("origin"), envelope.get("notes", []), envelope.get("receipt")
    if origin is None or receipt is None:
        raise Refused("no_receipt")
    creds = creds_by_kid(envelope["creds"])
    if digest(check_shape(origin, "origin")) != digest(my_origin):
        raise Refused("wrong_origin", "reply is about another request")
    trust.verify(receipt, "receipt", "service", creds, now)
    if receipt["rid"] != my_origin["rid"] or receipt["origin_hash"] != digest(my_origin):
        raise Refused("wrong_origin", "receipt is about another request")
    if (receipt["n_notes"] != len(notes)
            or receipt["trail_hash"] != digest([digest(n) for n in notes])):
        raise Refused("trail_mismatch", "notes differ from the trail the service verified")
    verify_trail(my_origin, notes, creds, trust, final_aud=receipt["service"],
                 final_hash=digest(receipt["acted"]), last_sender=None, now=now,
                 check_expiry=False)
    if my_origin["aud"] != sent_to:
        raise Refused("wrong_audience", "origin was addressed elsewhere")
    extra = {}
    if "privacy" in my_origin:
        from .privacy import manifest, manifest_hash
        inner = my_origin["privacy"]["origin"]
        if receipt.get("privacy_hash") != manifest_hash(inner) or receipt["service"] != inner["service"]:
            raise Refused("privacy_receipt_mismatch")
        extra = {"selective_disclosure_verified": True, "disclosure_manifest": manifest(inner)}
    elif "privacy_hash" in receipt:
        raise Refused("privacy_receipt_mismatch", "unexpected privacy assertion")
    return {
        **extra,
        "rid": my_origin["rid"], "service": receipt["service"],
        "path": [my_origin["iss"], *[n["signer"] for n in notes], receipt["service"]],
        "changed_by": [n["signer"] for n in notes if n["changed"]],
        "acted_on": receipt["acted"],
        "unchanged": digest(receipt["acted"]) == digest(my_origin["content"]),
    }


# ---------------------------------------------------------------- replay

class SeenOnce:
    """Remember values until they expire; refuse a second sighting. Bounded:
    when full of unexpired values it refuses new ones (fails closed)."""

    def __init__(self, capacity: int = 100_000) -> None:
        self._until: dict[str, float] = {}
        self._capacity = capacity

    def seen(self, value: str) -> bool:
        return value in self._until

    def add(self, value: str, until: float, now: float) -> None:
        if value in self._until:
            raise Refused("replayed")
        if len(self._until) >= self._capacity:
            for key in [k for k, t in self._until.items() if t <= now]:
                del self._until[key]
            if len(self._until) >= self._capacity:
                raise Refused("overloaded", "replay cache full")
        self._until[value] = until
