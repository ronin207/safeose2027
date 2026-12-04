"""Selective disclosure of the user's request: who gets which lines.

This module is self-contained. It adds no field to the objects in ``core.py`` and
is not used by the running system until it is wired in (see docs/privacy-design.md).

The user's request is split into lines. Her app's configured policy says, by line
number, which lines are

- public: the task the forwarding agents work on, sent in the clear along the path;
- context for one named recipient: encrypted to that recipient only;
- and the acting service always gets the exact original, encrypted to it.

What the user signs (``p.origin``) holds no line of text. It holds one salted
commitment per line, the policy, and a hash of every encrypted box, so that no
party can swap a box, a line or a recipient without breaking her signature.

    sealed = seal_request(key, "alice@orga", "assistant", text, policy, enc_keys)
    # every party, on receipt:
    check_bundle(sealed.bundle, alice_pub, now=now)
    task = open_public(sealed.bundle)                       # the public lines, as text
    mine = open_context(sealed.bundle, "broker@orga", my_enc_key)   # [(line number, text)]
    # the acting service, before it acts:
    original = open_original(sealed.bundle, "service@orgb", my_enc_key, alice_pub)

Encryption is X25519, HKDF-SHA256 and ChaCha20-Poly1305 from ``cryptography``, one
fresh sender key per box. It is built the usual way but it has not been checked
against RFC 9180, so it is not called HPKE.

What this does not do is listed at the end of docs/privacy-design.md. In short: a
recipient can pass on what it was given; everyone sees who the user is, the request
id, how many lines there are, who gets which line numbers, and roughly how long each
box is.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import core
from .core import Json, Key, Refused, b64d, b64e, canon, digest

MAX_LINES = 256
MAX_TEXT_BYTES = 64 * 1024
MAX_RECIPIENTS = 16
MAX_LIFETIME = 3600.0
MAX_SKEW = 60.0
PAD_BLOCK = 256           # box plaintexts are padded to a multiple of this many bytes
SALT_BYTES = 16

_D_COMMIT = b"nlip-trail/privacy/v1/commit\n"
_D_KEY = b"nlip-trail/privacy/v1/key\n"
_D_BOX = b"nlip-trail/privacy/v1/box\n"
T_ORIGIN, T_ORIGINAL, T_ENCKEY = "p.origin", "p.original", "p.enckey"
KIND_CONTEXT, KIND_ORIGINAL = "context", "original"

_STR, _INT, _NUM, _LIST, _OBJ = (str,), (int,), (int, float), (list,), (dict,)
_SCHEMAS: dict[str, dict[str, tuple[type, ...]]] = {
    T_ORIGIN: {"rid": _STR, "iss": _STR, "kid": _STR, "aud": _STR, "iat": _NUM, "exp": _NUM,
               "n": _INT, "commits": _LIST, "public": _LIST, "contexts": _OBJ,
               "service": _STR, "boxes": _OBJ, "enc": _OBJ},
    T_ORIGINAL: {"rid": _STR, "iss": _STR, "kid": _STR, "text": _STR, "commits_hash": _STR,
                 "iat": _NUM},
    T_ENCKEY: {"id": _STR, "kid": _STR, "enc": _STR, "nonce": _STR, "iat": _NUM, "exp": _NUM},
}
_BOX_KEYS = {"to", "kind", "ekid", "epk", "nonce", "ct"}
_BUNDLE_KEYS = {"origin", "public", "boxes"}
_OPENING_KEYS = {"i", "salt", "text"}
_PLAIN_KEYS = {"rid", "to", "kind", "openings", "original", "pad"}


# ---------------------------------------------------------------- small helpers

def _shape(obj: Any, typ: str) -> Json:
    """Exact key set and exact types, as ``core.check_shape`` does for its objects."""
    schema = _SCHEMAS[typ]
    if not isinstance(obj, dict):
        raise Refused("malformed", f"{typ} is not an object")
    if set(obj) != set(schema) | {"v", "typ", "sig"}:
        raise Refused("malformed", f"{typ} has wrong fields")
    if obj["v"] != core.VERSION or type(obj["v"]) is not int or obj["typ"] != typ:
        raise Refused("malformed", f"{typ} has wrong version or type")
    if not isinstance(obj["sig"], str):
        raise Refused("malformed", f"{typ} signature is not text")
    for name, kinds in schema.items():
        value = obj[name]
        if not isinstance(value, kinds) or isinstance(value, bool):
            raise Refused("malformed", f"{typ}.{name} has wrong type")
    return obj


def _sign(key: Key, typ: str, body: Json) -> Json:
    """``Key.sign`` accepts only the object types of ``core.SCHEMAS``; this signs the
    same way (same prefix, same canonical form) for the types of this module."""
    obj = {"v": core.VERSION, "typ": typ, **body}
    obj["sig"] = b64e(key._private.sign(core._signing_input(obj)))  # noqa: SLF001
    return _shape(obj, typ)


def _indices(value: Any, n: int, what: str) -> list[int]:
    """A strictly increasing list of line numbers below ``n``."""
    if not isinstance(value, list) or any(type(i) is not int for i in value):
        raise Refused("malformed", f"{what} is not a list of line numbers")
    if any(i < 0 or i >= n for i in value) or any(a >= b for a, b in zip(value, value[1:])):
        raise Refused("malformed", f"{what} is out of range or not increasing")
    return value


def _identity(value: Any, what: str) -> str:
    if not isinstance(value, str) or value.count("@") != 1 or not all(value.split("@")):
        raise Refused("malformed", f"{what} is not an identity")
    return value


# ---------------------------------------------------------------- lines

def split_lines(text: str) -> list[str]:
    """One sentence per line. Only ``\\n`` ends a line, and it stays on its line, so
    ``join_lines(split_lines(text)) == text`` for every text, byte for byte. A
    ``\\r`` before it stays too. A last line with no ending is a line."""
    if not isinstance(text, str) or not text:
        raise Refused("malformed", "the request is empty")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise Refused("malformed", "the request is not valid text") from error
    if size > MAX_TEXT_BYTES:
        raise Refused("malformed", "the request is too long")
    lines = re.findall(r"[^\n]*\n|[^\n]+", text)
    if len(lines) > MAX_LINES:
        raise Refused("malformed", "the request has too many lines")
    return lines


def join_lines(lines: list[str]) -> str:
    return "".join(lines)


def commit(rid: str, index: int, salt: bytes, line: str) -> str:
    """The commitment to one line. The salt is random per line and per request, so the
    same short line never gives the same value twice and cannot be found by guessing."""
    if len(salt) != SALT_BYTES:
        raise Refused("malformed", "salt has wrong length")
    head = _D_COMMIT + canon([rid, index, b64e(salt)]) + b"\n"
    try:
        raw = line.encode("utf-8")
    except UnicodeEncodeError as error:  # a lone surrogate can arrive in JSON from the wire
        raise Refused("malformed", "a line is not valid text") from error
    return b64e(hashlib.sha256(head + raw).digest())


# ---------------------------------------------------------------- policy

@dataclass(frozen=True)
class Policy:
    """Set in the app's configuration, by line number. No model decides it.

    ``public``    lines every forwarding agent works on, sent in the clear.
    ``contexts``  for a named recipient, the lines only that recipient may read.
    ``service``   the acting service, which always receives the exact original.
    """

    public: tuple[int, ...]
    service: str
    contexts: dict[str, tuple[int, ...]] = field(default_factory=dict)

    @classmethod
    def from_config(cls, config: Json) -> "Policy":
        """``{"public": [0], "service": "service@orgb", "contexts": {"broker@orga": [1]}}``"""
        if not isinstance(config, dict) or set(config) - {"public", "service", "contexts"}:
            raise Refused("policy_invalid", "unknown policy field")
        contexts = config.get("contexts", {})
        if not isinstance(contexts, dict) or not isinstance(config.get("public"), list):
            raise Refused("policy_invalid", "public or contexts has wrong type")
        try:
            return cls(tuple(config["public"]), config["service"],
                       {who: tuple(lines) for who, lines in contexts.items()})
        except (KeyError, TypeError) as error:
            raise Refused("policy_invalid", str(error)) from error

    def check(self, n: int) -> None:
        try:
            _identity(self.service, "service")
            _indices(list(self.public), n, "public")
            for who, lines in self.contexts.items():
                _identity(who, "recipient")
                _indices(list(lines), n, f"context of {who}")
                if not lines:
                    raise Refused("malformed", f"context of {who} is empty")
        except Refused as refusal:
            raise Refused("policy_invalid", refusal.detail) from refusal
        if self.service in self.contexts:
            raise Refused("policy_invalid", "the service already receives every line")
        if len(self.contexts) > MAX_RECIPIENTS:
            raise Refused("policy_invalid", "too many recipients")


# ---------------------------------------------------------------- encryption keys

class EncKey:
    """A party's X25519 key for receiving boxes. It is separate from its Ed25519
    signing key; ``binding`` is the signed statement that ties the two together."""

    def __init__(self, private: X25519PrivateKey | None = None) -> None:
        self._private = private or X25519PrivateKey.generate()
        self.raw_pub = self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pub = b64e(self.raw_pub)
        self.ekid = ekid_of(self.raw_pub)

    def to_bytes(self) -> bytes:
        return self._private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())

    @classmethod
    def from_bytes(cls, raw: bytes) -> "EncKey":
        return cls(X25519PrivateKey.from_private_bytes(raw))

    def binding(self, sign_key: Key, me: str, nonce: str, *, now: float | None = None,
                lifetime: float = 600.0) -> Json:
        """Signed with this party's identity key, over the asker's fresh ``nonce``.
        Meant to be returned beside the existing ``hello`` answer, not inside it."""
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise Refused("malformed", "nonce")
        now = time.time() if now is None else now
        return _sign(sign_key, T_ENCKEY, {"id": me, "kid": sign_key.kid, "enc": self.pub,
                                          "nonce": nonce, "iat": now, "exp": now + lifetime})

    def _shared(self, epk: bytes) -> bytes:
        return _exchange(self._private, epk)


def ekid_of(raw_pub: bytes) -> str:
    return b64e(hashlib.sha256(b"x25519\n" + raw_pub).digest())


def check_enc_binding(binding: Json, signer_pub: str, *, expect_id: str, nonce: str,
                      now: float | None = None) -> str:
    """Returns the recipient's encryption key (base64url) or refuses.

    ``signer_pub`` is the Ed25519 key the caller has already resolved for
    ``expect_id`` under ``binding["kid"]`` (``Trust.resolve``): this function checks
    the signature, the name, the freshness and the key's form, not the credential.
    """
    _shape(binding, T_ENCKEY)
    core.verify_sig(binding, signer_pub, binding["kid"])
    if binding["id"] != expect_id:
        raise Refused("wrong_identity", binding["id"])
    if binding["nonce"] != nonce:
        raise Refused("stale_enc_key", "not an answer to this question")
    now = time.time() if now is None else now
    if not (binding["iat"] - MAX_SKEW <= now < binding["exp"]) or abs(binding["iat"] - now) > MAX_SKEW:
        raise Refused("stale_enc_key", "not fresh")
    _public_key(binding["enc"])
    return binding["enc"]


def _public_key(enc: str) -> bytes:
    raw = b64d(enc)
    if len(raw) != 32:
        raise Refused("bad_enc_key", "wrong length")
    return raw


def _exchange(private: X25519PrivateKey, peer_raw: bytes) -> bytes:
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(peer_raw))
    except Exception as error:  # the library refuses some weak points itself
        raise Refused("bad_enc_key", "key agreement failed") from error
    if shared == bytes(32):
        raise Refused("bad_enc_key", "weak key")
    return shared


# ---------------------------------------------------------------- boxes

def _context(rid: str, iss: str, to: str, kind: str) -> Json:
    return {"rid": rid, "iss": iss, "to": to, "kind": kind}


def _box_key(shared: bytes, epk: bytes, rpk: bytes, context: Json) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + rpk,
                info=_D_KEY + canon(context)).derive(shared)


def _aad(context: Json, ekid: str, epk: str) -> bytes:
    return _D_BOX + canon({**context, "ekid": ekid, "epk": epk})


def _seal_box(context: Json, recipient_enc: str, plain: Json) -> Json:
    """Encrypt ``plain`` to one recipient under a fresh sender key. The request id,
    the user, the recipient and the kind are bound into both the key and the tag."""
    rpk = _public_key(recipient_enc)
    sender = X25519PrivateKey.generate()
    epk = sender.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw)
    key = _box_key(_exchange(sender, rpk), epk, rpk, context)
    body = {**plain, "pad": ""}
    body["pad"] = " " * (-len(canon(body)) % PAD_BLOCK)
    nonce = secrets.token_bytes(12)
    ekid, epk_text = ekid_of(rpk), b64e(epk)
    ct = ChaCha20Poly1305(key).encrypt(nonce, canon(body), _aad(context, ekid, epk_text))
    return {"to": context["to"], "kind": context["kind"], "ekid": ekid, "epk": epk_text,
            "nonce": b64e(nonce), "ct": b64e(ct)}


def _check_box(box: Any) -> Json:
    if not isinstance(box, dict) or set(box) != _BOX_KEYS:
        raise Refused("malformed", "box has wrong fields")
    if any(not isinstance(box[name], str) for name in _BOX_KEYS):
        raise Refused("malformed", "box field is not text")
    if box["kind"] not in (KIND_CONTEXT, KIND_ORIGINAL):
        raise Refused("malformed", "box kind")
    return box


def _open_box(box: Json, context: Json, enc_key: EncKey) -> Json:
    """Decrypt a box that was sealed to ``enc_key`` in exactly this ``context``."""
    _check_box(box)
    if box["to"] != context["to"] or box["kind"] != context["kind"]:
        raise Refused("not_recipient", box["to"])
    if box["ekid"] != enc_key.ekid:
        raise Refused("stale_enc_key", "sealed to another key")
    epk, nonce = b64d(box["epk"]), b64d(box["nonce"])
    if len(epk) != 32 or len(nonce) != 12:
        raise Refused("malformed", "box key or nonce length")
    key = _box_key(enc_key._shared(epk), epk, enc_key.raw_pub, context)  # noqa: SLF001
    try:
        raw = ChaCha20Poly1305(key).decrypt(nonce, b64d(box["ct"]),
                                            _aad(context, box["ekid"], box["epk"]))
    except InvalidTag as error:
        raise Refused("bad_box", "does not decrypt in this context") from error
    try:
        plain = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise Refused("malformed", "box content") from error
    if not isinstance(plain, dict) or set(plain) != _PLAIN_KEYS:
        raise Refused("malformed", "box content has wrong fields")
    if (plain["rid"], plain["to"], plain["kind"]) != (context["rid"], context["to"],
                                                       context["kind"]):
        raise Refused("bad_box", "content names another request or recipient")
    return plain


# ---------------------------------------------------------------- sealing (the user's app)

@dataclass(frozen=True)
class Sealed:
    """What the user's app produces for one request.

    ``bundle``       travels with the message, unchanged, to every party on the path:
                     ``{"origin": ..., "public": [openings], "boxes": {recipient: box}}``.
    ``public_text``  the public lines joined; this is the text of the message itself.
    """

    bundle: Json
    public_text: str

    @property
    def origin(self) -> Json:
        return self.bundle["origin"]


def seal_request(key: Key, user: str, first_hop: str, text: str, policy: Policy,
                 enc_keys: dict[str, str], *, now: float | None = None,
                 lifetime: float = 300.0, rid: str | None = None) -> Sealed:
    """Sign and seal one request.

    ``enc_keys`` maps each recipient named in the policy, and the service, to the
    encryption key obtained from ``check_enc_binding``. A recipient with no key
    refuses the whole request: nothing is sent to it in the clear instead.
    """
    lines = split_lines(text)
    policy.check(len(lines))
    now = time.time() if now is None else now
    if not 0 < lifetime <= MAX_LIFETIME:
        raise Refused("malformed", "lifetime")
    rid = rid or secrets.token_urlsafe(16)
    recipients = [*policy.contexts, policy.service]
    missing = [who for who in recipients if who not in enc_keys]
    if missing:
        raise Refused("no_enc_key", ", ".join(missing))

    salts = [secrets.token_bytes(SALT_BYTES) for _ in lines]
    commits = [commit(rid, i, salts[i], lines[i]) for i in range(len(lines))]

    def opening(i: int) -> Json:
        return {"i": i, "salt": b64e(salts[i]), "text": lines[i]}

    original = _sign(key, T_ORIGINAL, {"rid": rid, "iss": user, "kid": key.kid, "text": text,
                                       "commits_hash": digest(commits), "iat": now})
    boxes: dict[str, Json] = {}
    for who, wanted in policy.contexts.items():
        boxes[who] = _seal_box(_context(rid, user, who, KIND_CONTEXT), enc_keys[who], {
            "rid": rid, "to": who, "kind": KIND_CONTEXT,
            "openings": [opening(i) for i in wanted], "original": None})
    boxes[policy.service] = _seal_box(
        _context(rid, user, policy.service, KIND_ORIGINAL), enc_keys[policy.service], {
            "rid": rid, "to": policy.service, "kind": KIND_ORIGINAL,
            "openings": [opening(i) for i in range(len(lines))], "original": original})

    origin = _sign(key, T_ORIGIN, {
        "rid": rid, "iss": user, "kid": key.kid, "aud": first_hop, "iat": now,
        "exp": now + lifetime, "n": len(lines), "commits": commits,
        "public": list(policy.public),
        "contexts": {who: list(wanted) for who, wanted in policy.contexts.items()},
        "service": policy.service,
        "boxes": {who: digest(box) for who, box in boxes.items()},
        "enc": {who: box["ekid"] for who, box in boxes.items()}})
    bundle = {"origin": origin, "public": [opening(i) for i in policy.public], "boxes": boxes}
    return Sealed(bundle, join_lines([lines[i] for i in policy.public]))


# ---------------------------------------------------------------- checking (every party)

def check_origin(origin: Any, user_pub: str, *, now: float | None = None) -> Json:
    """Shape, the user's signature, the time window and internal consistency.

    ``user_pub`` is the key the caller resolved for ``origin["iss"]`` under
    ``origin["kid"]`` (``Trust.resolve`` with the role "user").
    """
    _shape(origin, T_ORIGIN)
    core.verify_sig(origin, user_pub, origin["kid"])
    now = time.time() if now is None else now
    if not origin["iat"] - MAX_SKEW <= now < origin["exp"]:
        raise Refused("expired", "request outside its time window")
    if origin["exp"] - origin["iat"] > MAX_LIFETIME:
        raise Refused("malformed", "lifetime too long")
    n = origin["n"]
    if type(n) is not int or not 0 < n <= MAX_LINES or len(origin["commits"]) != n:
        raise Refused("malformed", "line count")
    if any(not isinstance(c, str) or len(b64d(c)) != 32 for c in origin["commits"]):
        raise Refused("malformed", "commitment")
    _identity(origin["iss"], "user")
    _identity(origin["service"], "service")
    _indices(origin["public"], n, "public")
    contexts = origin["contexts"]
    if len(contexts) > MAX_RECIPIENTS or origin["service"] in contexts:
        raise Refused("malformed", "recipients")
    for who, wanted in contexts.items():
        _identity(who, "recipient")
        if not _indices(wanted, n, f"context of {who}"):
            raise Refused("malformed", f"context of {who} is empty")
    expected = set(contexts) | {origin["service"]}
    if set(origin["boxes"]) != expected or set(origin["enc"]) != expected:
        raise Refused("malformed", "boxes do not match the recipients")
    if any(not isinstance(v, str) for v in [*origin["boxes"].values(), *origin["enc"].values()]):
        raise Refused("malformed", "box hash or key id")
    return origin


def check_bundle(bundle: Any, user_pub: str, *, now: float | None = None) -> Json:
    """Everything a party can check without a decryption key: the signed origin,
    that every box is the one the user signed, and the public lines. Run this
    before anything is decrypted and before the message's text is used."""
    if not isinstance(bundle, dict) or set(bundle) != _BUNDLE_KEYS:
        raise Refused("malformed", "bundle has wrong fields")
    origin = check_origin(bundle["origin"], user_pub, now=now)
    boxes = bundle["boxes"]
    if not isinstance(boxes, dict) or set(boxes) != set(origin["boxes"]):
        raise Refused("box_missing", "a box is missing or extra")
    for who, box in boxes.items():
        _check_box(box)
        kind = KIND_ORIGINAL if who == origin["service"] else KIND_CONTEXT
        if box["to"] != who or box["kind"] != kind or box["ekid"] != origin["enc"][who]:
            raise Refused("box_mismatch", who)
        if digest(box) != origin["boxes"][who]:
            raise Refused("box_mismatch", who)
    open_public(bundle)
    return bundle


def _check_openings(origin: Json, openings: Any, wanted: list[int]) -> list[tuple[int, str]]:
    """The openings must be exactly the lines ``wanted``, in order, and each must
    match the commitment the user signed."""
    if not isinstance(openings, list) or len(openings) != len(wanted):
        raise Refused("opening_mismatch", "wrong number of lines")
    out = []
    for index, opening in zip(wanted, openings):
        if not isinstance(opening, dict) or set(opening) != _OPENING_KEYS:
            raise Refused("malformed", "opening has wrong fields")
        if type(opening["i"]) is not int or not isinstance(opening["text"], str) \
                or not isinstance(opening["salt"], str):
            raise Refused("malformed", "opening field has wrong type")
        if opening["i"] != index:
            raise Refused("opening_mismatch", "wrong line number")
        line = opening["text"]
        if not line or "\n" in line[:-1]:
            raise Refused("opening_mismatch", "not one line")
        if commit(origin["rid"], index, b64d(opening["salt"]), line) != origin["commits"][index]:
            raise Refused("opening_mismatch", f"line {index}")
        out.append((index, line))
    return out


def open_public(bundle: Json) -> str:
    """The public lines, checked against the signed commitments, joined in order.
    The receiving party compares this with the text of the message it was sent."""
    origin = bundle["origin"]
    lines = _check_openings(origin, bundle["public"], origin["public"])
    return join_lines([line for _, line in lines])


def open_context(bundle: Json, me: str, enc_key: EncKey) -> list[tuple[int, str]]:
    """This recipient's own lines as ``(line number, text)``. A party the policy
    gives nothing gets an empty list. Call ``check_bundle`` first.

    The result is for this party's own code. It must not be added to the text given
    to the model that writes the outgoing request: that output is forwarded.
    """
    origin = bundle["origin"]
    if me not in origin["contexts"]:
        return []
    context = _context(origin["rid"], origin["iss"], me, KIND_CONTEXT)
    plain = _open_box(bundle["boxes"][me], context, enc_key)
    if plain["original"] is not None:
        raise Refused("malformed", "a context box carries an original")
    return _check_openings(origin, plain["openings"], origin["contexts"][me])


@dataclass(frozen=True)
class Original:
    text: str            # the user's exact request, byte for byte
    lines: list[str]
    signed: Json         # her signature over that text (typ "p.original")


def open_original(bundle: Json, me: str, enc_key: EncKey, user_pub: str) -> Original:
    """For the acting service, before it acts: every line, checked against every
    commitment, and the user's signature over the exact text. Call ``check_bundle``
    first."""
    origin = bundle["origin"]
    if me != origin["service"]:
        raise Refused("not_recipient", me)
    context = _context(origin["rid"], origin["iss"], me, KIND_ORIGINAL)
    plain = _open_box(bundle["boxes"][me], context, enc_key)
    opened = _check_openings(origin, plain["openings"], list(range(origin["n"])))
    lines = [line for _, line in opened]
    signed = _shape(plain["original"], T_ORIGINAL)
    core.verify_sig(signed, user_pub, signed["kid"])
    if (signed["rid"], signed["iss"], signed["kid"]) != (origin["rid"], origin["iss"],
                                                         origin["kid"]):
        raise Refused("original_mismatch", "signed by or for something else")
    if signed["commits_hash"] != digest(origin["commits"]) or signed["text"] != join_lines(lines):
        raise Refused("original_mismatch", "text does not match the signed lines")
    if split_lines(signed["text"]) != lines:
        raise Refused("original_mismatch", "lines are not split as the text is")
    return Original(signed["text"], lines, signed)


# ---------------------------------------------------------------- the receipt's part

def manifest(origin: Json) -> Json:
    """What was disclosed to whom, for the acting service's receipt. It names line
    numbers and recipients and one hash of the signed origin. It holds no line, no
    salt, no commitment and no hash of any single line."""
    return {"rid": origin["rid"], "origin_hash": digest(origin), "n": origin["n"],
            "public": list(origin["public"]),
            "contexts": {who: list(wanted) for who, wanted in origin["contexts"].items()},
            "service": origin["service"]}


def manifest_hash(origin: Json) -> str:
    return digest(manifest(origin))
