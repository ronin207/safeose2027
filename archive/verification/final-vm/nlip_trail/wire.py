"""The guidelines baseline: what NLIP's security guidelines recommend, as written,
in the wire formats they name. It is not our proposal.

Read from the guidelines at commit 3ea9103 (partial read: sections 3.3, 3.5, 4.1,
4.2, 4.9 and the ID-5 card):

  ID-4   the receiver checks aud == self; a delegated token carries an actor
         (act) claim and the receiver validates it
  3.3    token exchange: never forward the user's token, mint a scoped one
  ID-5   tokens are sender-constrained with DPoP (RFC 9449)
  ID-7   token lifetime at most 10 minutes
  4.2    messages are signed with a detached JWS (or COSE_Sign1) that carries a
         kid and an expiry of at most 300 s; DPoP proofs and message signatures
         are remembered for 300 s and refused when seen again
  3.5    (line 202) an in-band conversation token is a session credential and
         is bound to the client identity

The guidelines name detached JWS. plan.md names HTTP Message Signatures (RFC
9421) for the same job, so both are built: ``sig="jws"`` and ``sig="9421"``.
With RFC 9421 a request's signature covers the method, the target address and
the Content-Digest of the body; a reply's signature covers its status, its
Content-Digest and the Content-Digest of the request it answers (RFC 9421
section 2.4), which ties a reply to its request. The detached JWS has no such
tie because the guidelines do not ask for one.

Everything here travels in HTTP headers. UIUC's security hooks receive only the
NLIP message, never the headers, so none of this can be written as a UIUC
security extension: it is an ASGI wrapper around the server and a change to how
the client posts. The session binding of line 202 needs the wrapper to read the
NLIP message body as well; it is a switch (``bind_session``) so both are run.

Not here, because the guidelines do not ask for it: a token that can be
exchanged only once, a request id carried through exchanges, the user's own
signed request, any record of what an agent changed.
"""

from __future__ import annotations

import contextvars
import hashlib
import base64
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import core
from .core import Json, Key, Refused, b64d, b64e, org_of

TOKEN_LIFETIME = 600.0   # ID-7
PROOF_WINDOW = 300.0     # section 4.2
H_AUTH, H_DPOP, H_SIG = "authorization", "dpop", "nlip-signature"
H_DIGEST, H_INPUT, H_SIGNATURE = "content-digest", "signature-input", "signature"
SIGNING_HEADERS = (H_SIG, H_DIGEST, H_INPUT, H_SIGNATURE)
REQUEST_COVERED = '"@method" "@target-uri" "content-digest"'
REPLY_COVERED = '"@status" "content-digest" "content-digest";req'
_PARAMS = re.compile(r'^sig1=(\((.*)\);created=(\d+);expires=(\d+);nonce="([A-Za-z0-9_-]{8,64})"'
                     r';keyid="([A-Za-z0-9_-]{8,64})";alg="ed25519")$')
_SIGVALUE = re.compile(r"^sig1=:([A-Za-z0-9+/]+={0,2}):$")


def encode(body: Json) -> bytes:
    """The exact bytes that are signed and sent."""
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


# ---------------------------------------------------------------- JOSE, Ed25519 only

def jwk_of(pub: str) -> Json:
    return {"kty": "OKP", "crv": "Ed25519", "x": pub}


def jkt_of(jwk: Any) -> str:
    """RFC 7638 thumbprint."""
    if (not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519"
            or not isinstance(jwk.get("x"), str)):
        raise Refused("malformed", "jwk")
    return b64e(hashlib.sha256(core.canon(
        {"crv": "Ed25519", "kty": "OKP", "x": jwk["x"]})).digest())


def _b64json(obj: Json) -> str:
    return b64e(json.dumps(obj, separators=(",", ":")).encode())


def _unb64json(text: str) -> Json:
    try:
        obj = json.loads(b64d(text))
    except Refused:
        raise
    except Exception as error:
        raise Refused("malformed", "jose part") from error
    if not isinstance(obj, dict):
        raise Refused("malformed", "jose part")
    return obj


def _sign(key: Key, data: bytes) -> str:
    return b64e(key._private.sign(data))  # noqa: SLF001  same package


def _verify(pub: str, data: bytes, sig: str, code: str) -> None:
    raw = b64d(pub)
    if len(raw) != 32:
        raise Refused("bad_key")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64d(sig), data)
    except InvalidSignature as error:
        raise Refused(code) from error


def jwt_make(key: Key, header: Json, claims: Json) -> str:
    head = _b64json({"alg": "EdDSA", **header})
    body = _b64json(claims)
    return f"{head}.{body}.{_sign(key, f'{head}.{body}'.encode())}"


def jwt_parts(token: Any) -> tuple[Json, Json, bytes, str]:
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 8192:
        raise Refused("malformed", "jwt")
    head, body, sig = token.split(".")
    header = _unb64json(head)
    if header.get("alg") != "EdDSA":
        raise Refused("malformed", "alg")
    return header, _unb64json(body), f"{head}.{body}".encode(), sig


def detached_make(key: Key, header: Json, payload: bytes) -> str:
    head = _b64json({"alg": "EdDSA", **header})
    return f"{head}..{_sign(key, head.encode() + b'.' + b64e(payload).encode())}"


def detached_parts(value: Any, payload: bytes) -> tuple[Json, bytes, str]:
    if not isinstance(value, str) or value.count("..") != 1 or len(value) > 4096:
        raise Refused("malformed", "detached jws")
    head, sig = value.split("..")
    header = _unb64json(head)
    if header.get("alg") != "EdDSA":
        raise Refused("malformed", "alg")
    return header, head.encode() + b"." + b64e(payload).encode(), sig


def content_digest(body: bytes) -> str:
    """RFC 9530 Content-Digest with SHA-256."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def signature_base(covered: str, values: list[str], params: str) -> str:
    """RFC 9421 section 2.5: one line per covered component, then the signature
    parameters, with no final newline. Checked against the RFC's Ed25519 example
    (appendix B.2.6) in tests/test_guidelines_baseline.py."""
    lines = [f"{name}: {value}" for name, value in zip(covered.split(" "), values)]
    return "\n".join([*lines, f'"@signature-params": {params}'])


def http_sig_make(key: Key, keyid: str, covered: str, values: list[str],
                  now: float) -> dict[str, str]:
    """RFC 9421 Signature-Input and Signature fields, Ed25519, label sig1."""
    params = (f'({covered});created={int(now)};expires={int(now + PROOF_WINDOW)}'
              f';nonce="{secrets.token_urlsafe(16)}";keyid="{keyid}";alg="ed25519"')
    base = signature_base(covered, values, params)
    sig = base64.b64encode(key._private.sign(base.encode())).decode()  # noqa: SLF001
    return {H_INPUT: f"sig1={params}", H_SIGNATURE: f"sig1=:{sig}:"}


def http_sig_check(headers: Any, covered: str, values: list[str], pub: str,
                   now: float) -> tuple[str, str, int]:
    """Returns (keyid, nonce, expires). The covered components must be exactly
    ``covered``; ``values`` are taken from the message as received."""
    found = _PARAMS.match(str(headers.get(H_INPUT, "")))
    value = _SIGVALUE.match(str(headers.get(H_SIGNATURE, "")))
    if not found or not value:
        raise Refused("malformed", "http signature")
    params, listed, created, expires, nonce, keyid = found.groups()
    if listed != covered:
        raise Refused("malformed", "covered components")
    base = signature_base(covered, values, params)
    raw = b64d(pub)
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(value.group(1)),
                                                       base.encode())
    except (InvalidSignature, ValueError) as error:
        raise Refused("message_altered") from error
    created, expires = int(created), int(expires)
    if not (created - core.MAX_SKEW <= now < expires and expires - created <= PROOF_WINDOW):
        raise Refused("stale", "message signature")
    return keyid, nonce, expires


def actors(claims: Json) -> list[str]:
    """The actor chain, oldest first. RFC 8693 nests it newest outermost."""
    chain: list[str] = []
    act = claims.get("act")
    while isinstance(act, dict) and len(chain) <= core.MAX_NOTES:
        if not isinstance(act.get("sub"), str):
            raise Refused("malformed", "act")
        chain.append(act["sub"])
        act = act.get("act")
    return chain[::-1]


def dpop_make(key: Key, method: str, url: str, now: float, token: str | None = None) -> str:
    claims: Json = {"htm": method, "htu": url, "iat": int(now), "jti": secrets.token_urlsafe(16)}
    if token is not None:
        claims["ath"] = b64e(hashlib.sha256(token.encode()).digest())
    return jwt_make(key, {"typ": "dpop+jwt", "jwk": jwk_of(key.pub)}, claims)


def dpop_check(proof: Any, method: str, url: str, now: float,
               token: str | None = None) -> tuple[Json, Json]:
    """Returns (jwk, claims). Does not consult or fill the replay memory."""
    header, claims, signed, sig = jwt_parts(proof)
    if header.get("typ") != "dpop+jwt":
        raise Refused("malformed", "dpop typ")
    jwk = header.get("jwk")
    jkt_of(jwk)
    _verify(jwk["x"], signed, sig, "bad_signature")
    if claims.get("htm") != method or claims.get("htu") != url:
        raise Refused("wrong_audience", "proof is for another address")
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or not (now - PROOF_WINDOW <= iat <= now + core.MAX_SKEW):
        raise Refused("stale", "proof")
    if not isinstance(claims.get("jti"), str):
        raise Refused("malformed", "jti")
    if token is not None and claims.get("ath") != b64e(hashlib.sha256(token.encode()).digest()):
        raise Refused("wrong_sender", "proof is not for this token")
    return jwk, claims


def login_url(org: str) -> str:
    return f"urn:nlip-login:{org}:token"


# ---------------------------------------------------------------- one party

@dataclass
class Auth:
    actor: str        # who sent this request (the current actor)
    user: str         # the token's subject
    path: list[str]   # actor chain, oldest first
    token: str


CURRENT: contextvars.ContextVar[Auth | None] = contextvars.ContextVar("wire_auth", default=None)
Ask = Callable[[str, str, Json], Awaitable[Json]]


class WireAuth:
    def __init__(self, *, me: str, key: Key, peers: dict[str, str], endpoint: str,
                 logins: list[str], ask: Ask, rules: dict | None = None,
                 bind_session: bool = False, ttl: float = 10.0, sig: str = "jws",
                 clock: Callable[[], float] = time.time) -> None:
        if sig not in ("jws", "9421"):
            raise ValueError("sig must be jws or 9421")
        self.sig = sig
        self.me, self.key, self.endpoint, self.ask = me, key, endpoint, ask
        self.peers = {name.casefold(): identity for name, identity in peers.items()}
        self.logins, self.rules, self.bind_session = list(logins), rules, bind_session
        self.ttl, self.clock = ttl, clock
        self._anchors: dict[str, str] = {}
        self._seen = core.SeenOnce()
        self._own_token: dict[str, tuple[str, float]] = {}        # audience -> (token, exp)
        self._peer_keys: dict[str, tuple[Json, float]] = {}       # identity -> (credential, at)
        self._bound: dict[str, str] = {}                          # conversation token -> sender
        self.refusals: list[tuple[str, str]] = []
        self.timings: list[tuple[str, float]] = []
        self.round_trips = 0

    # ------------------------------------------------------------ login server

    async def _call(self, org: str, op: str, payload: Json) -> Json:
        self.round_trips += 1
        try:
            return await self.ask(org, op, payload)
        except Refused:
            raise
        except Exception as error:
            raise Refused("login_unavailable", type(error).__name__) from error

    async def _anchor(self, org: str) -> str:
        if org not in self.logins:
            raise Refused("untrusted_org", org)
        if org not in self._anchors:
            keys = await self._call(org, "keys", {})
            if keys.get("org") != org or not isinstance(keys.get("pub"), str):
                raise Refused("login_unavailable", "bad keys answer")
            self._anchors[org] = keys["pub"]
        return self._anchors[org]

    async def token_for(self, audience: str, subject: str | None) -> str:
        now = self.clock()
        if subject is None:
            held = self._own_token.get(audience)
            if held is not None and now < held[1] - 30.0:
                return held[0]
        org = org_of(self.me)
        answer = await self._call(org, "token", {
            "dpop": dpop_make(self.key, "POST", login_url(org), now),
            "audience": audience, "subject_token": subject})
        token = answer.get("access_token")
        if not isinstance(token, str):
            raise Refused("login_unavailable", "no token")
        if subject is None:
            self._own_token[audience] = (token, jwt_parts(token)[1].get("exp", 0.0))
        return token

    # ------------------------------------------------------------ sending

    async def outgoing(self, destination: str, url: str, body: bytes) -> dict[str, str]:
        dest = self.peers.get(destination.casefold())
        if dest is None:
            raise Refused("unknown_peer", destination)
        inbound = CURRENT.get()
        token = await self.token_for(dest, inbound.token if inbound else None)
        return self.headers(token, url, body)

    def headers(self, token: str, url: str, body: bytes, *, key: Key | None = None) -> dict[str, str]:
        key = key or self.key
        now = self.clock()
        if self.sig == "9421":
            digest = content_digest(body)
            return {H_AUTH: f"DPoP {token}", H_DPOP: dpop_make(key, "POST", url, now, token),
                    H_DIGEST: digest,
                    **http_sig_make(key, jkt_of(jwk_of(key.pub)), REQUEST_COVERED,
                                    ["POST", url, digest], now)}
        return {
            H_AUTH: f"DPoP {token}",
            H_DPOP: dpop_make(key, "POST", url, now, token),
            H_SIG: detached_make(key, {"kid": jkt_of(jwk_of(key.pub)), "iat": int(now),
                                       "exp": int(now + PROOF_WINDOW),
                                       "jti": secrets.token_urlsafe(16)}, body),
        }

    async def check_response(self, destination: str, headers: Any, body: bytes,
                             request_headers: dict[str, str] | None = None) -> None:
        try:
            expected = self.peers[destination.casefold()]
            cred = await self._peer_key(expected)
            if self.sig == "9421":
                now = self.clock()
                digest = content_digest(body)
                if headers.get(H_DIGEST) != digest:
                    raise Refused("message_altered", "content digest")
                keyid, nonce, expires = http_sig_check(
                    headers, REPLY_COVERED,
                    ["200", digest, (request_headers or {}).get(H_DIGEST, "")], cred["pub"], now)
                if keyid != cred["kid"]:
                    raise Refused("wrong_reply", "signed by someone else")
                self._seen.add("reply:" + nonce, expires, now)
                return
            header, signed, sig = detached_parts(headers.get(H_SIG), body)
            if header.get("kid") != cred["kid"] or header.get("iss") != expected:
                raise Refused("wrong_reply", "signed by someone else")
            _verify(cred["pub"], signed, sig, "message_altered")
            now = self.clock()
            if not (isinstance(header.get("exp"), (int, float)) and now < header["exp"]
                    and isinstance(header.get("jti"), str)):
                raise Refused("stale", "reply")
            self._seen.add("reply:" + header["jti"], header["exp"], now)
        except Refused as refusal:
            self.refusals.append(("client_ingress", refusal.code))
            raise

    async def _peer_key(self, identity: str) -> Json:
        now = self.clock()
        held = self._peer_keys.get(identity)
        if held is not None and now - held[1] <= self.ttl:
            return held[0]
        org = org_of(identity)
        anchor = await self._anchor(org)
        cred = core.check_shape(await self._call(org, "key", {"identity": identity}), "cred")
        core.verify_sig(cred, anchor, cred["iss_kid"])
        if cred["sub"] != identity or cred["org"] != org or not (now < cred["exp"]):
            raise Refused("no_credential", identity)
        self._peer_keys[identity] = (cred, now)
        return cred

    # ------------------------------------------------------------ receiving

    async def check_request(self, headers: dict[str, str], body: bytes) -> Auth:
        now = self.clock()
        scheme, _, token = headers.get(H_AUTH, "").partition(" ")
        if scheme != "DPoP" or not token:
            raise Refused("no_token")
        header, claims, signed, sig = jwt_parts(token)
        iss = claims.get("iss")
        if not isinstance(iss, str):
            raise Refused("malformed", "iss")
        _verify(await self._anchor(iss), signed, sig, "bad_signature")
        for name in ("sub", "aud", "jti"):
            if not isinstance(claims.get(name), str):
                raise Refused("malformed", name)
        if claims["aud"] != self.me:
            raise Refused("wrong_audience", "token is for someone else")
        exp, iat = claims.get("exp"), claims.get("iat")
        if not (isinstance(exp, (int, float)) and isinstance(iat, (int, float))
                and iat - core.MAX_SKEW <= now < exp):
            raise Refused("stale", "token")
        path = actors(claims)
        actor = path[-1] if path else claims["sub"]
        if org_of(actor) != iss:  # ID-4: the actor claim is validated
            raise Refused("untrusted_issuer", "token not issued by the sender's login server")
        if self.rules is not None and actor not in self.rules.get(iss, {}).get("senders", []):
            raise Refused("not_permitted", f"{actor} as sender")
        jwk, proof = dpop_check(headers.get(H_DPOP), "POST", self.endpoint, now, token)
        cnf = claims.get("cnf")
        if not isinstance(cnf, dict) or cnf.get("jkt") != jkt_of(jwk):
            raise Refused("wrong_sender", "sender does not hold this token")
        if self.sig == "9421":
            digest = content_digest(body)
            if headers.get(H_DIGEST) != digest:
                raise Refused("message_altered", "content digest")
            keyid, nonce, expires = http_sig_check(
                headers, REQUEST_COVERED, ["POST", self.endpoint, digest], jwk["x"], now)
            if keyid != cnf["jkt"]:
                raise Refused("wrong_sender", "message signed with another key")
            sig_header = {"jti": nonce, "exp": expires}
        else:
            sig_header, sig_input, body_sig = detached_parts(headers.get(H_SIG), body)
            if sig_header.get("kid") != cnf["jkt"]:
                raise Refused("wrong_sender", "message signed with another key")
            _verify(jwk["x"], sig_input, body_sig, "message_altered")
            if not (isinstance(sig_header.get("exp"), (int, float))
                    and isinstance(sig_header.get("iat"), (int, float))
                    and isinstance(sig_header.get("jti"), str)
                    and sig_header["iat"] - core.MAX_SKEW <= now < sig_header["exp"]
                    and sig_header["exp"] - sig_header["iat"] <= PROOF_WINDOW):
                raise Refused("stale", "message signature")
        if (self._seen.seen("dpop:" + cnf["jkt"] + proof["jti"])
                or self._seen.seen("msg:" + sig_header["jti"])):
            raise Refused("replayed", "message already received")
        if self.bind_session:
            for value in _conversation_tokens(body):
                if self._bound.get(value, actor) != actor:
                    raise Refused("session_not_yours", "session belongs to another sender")
        self._seen.add("dpop:" + cnf["jkt"] + proof["jti"], now + PROOF_WINDOW, now)
        self._seen.add("msg:" + sig_header["jti"], sig_header["exp"], now)
        return Auth(actor, claims["sub"], path, token)

    def sign_response(self, body: bytes, auth: Auth,
                      request_digest: str = "") -> dict[str, str]:
        if self.bind_session:
            for value in _conversation_tokens(body):
                self._bound.setdefault(value, auth.actor)
        now = self.clock()
        if self.sig == "9421":
            digest = content_digest(body)
            return {H_DIGEST: digest,
                    **http_sig_make(self.key, self.key.kid, REPLY_COVERED,
                                    ["200", digest, request_digest], now)}
        return {H_SIG: detached_make(self.key, {
            "kid": self.key.kid, "iss": self.me, "iat": int(now),
            "exp": int(now + PROOF_WINDOW), "jti": secrets.token_urlsafe(16)}, body)}

    def describe(self) -> Json:
        """What the acting service can write in its record."""
        auth = CURRENT.get()
        if auth is None:
            return {}
        return {"sender": auth.actor, "user": auth.user, "path": list(auth.path)}

    # ------------------------------------------------------------ ASGI wrapper

    def wrap(self, app: Any) -> Any:
        wire = self

        async def wrapped(scope: Json, receive: Any, send: Any) -> None:
            if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != "/nlip":
                await app(scope, receive, send)
                return
            chunks, more = [], True
            while more:
                event = await receive()
                chunks.append(event.get("body", b""))
                more = event.get("more_body", False)
            body = b"".join(chunks)
            headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                       for k, v in scope["headers"]}
            started = time.perf_counter()
            try:
                auth = await wire.check_request(headers, body)
            except Refused as refusal:
                wire.refusals.append(("server_ingress", refusal.code))
                await _plain(send, 403, encode({"detail": str(refusal)}))
                return
            finally:
                wire.timings.append(("server_ingress", time.perf_counter() - started))

            async def replay() -> Json:
                return {"type": "http.request", "body": body, "more_body": False}

            start: Json = {}
            out: list[bytes] = []

            async def capture(event: Json) -> None:
                if event["type"] == "http.response.start":
                    start.update(event)
                elif event["type"] == "http.response.body":
                    out.append(event.get("body", b""))

            reset = CURRENT.set(auth)
            try:
                await app(scope, replay, capture)
            finally:
                CURRENT.reset(reset)
            payload = b"".join(out)
            head = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
            if start.get("status") == 200:
                signed = wire.sign_response(payload, auth, headers.get(H_DIGEST, ""))
                head += [(k.encode(), v.encode()) for k, v in signed.items()]
            head.append((b"content-length", str(len(payload)).encode()))
            await send({"type": "http.response.start", "status": start.get("status", 500),
                        "headers": head})
            await send({"type": "http.response.body", "body": payload})

        return wrapped


def _conversation_tokens(body: bytes) -> list[str]:
    """Server-issued conversation tokens anywhere in an NLIP message body."""
    try:
        message = json.loads(body)
    except Exception:
        return []
    found = []
    parts = [message, *(message.get("submessages") or [])] if isinstance(message, dict) else []
    for part in parts:
        if (isinstance(part, dict) and str(part.get("format", "")).casefold() == "token"
                and str(part.get("subformat", "")).casefold().startswith("conversation")
                and isinstance(part.get("content"), str)):
            found.append(part["content"])
    return found


async def _plain(send: Any, status: int, payload: bytes) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})
