"""Offline evidence for the *selected* HTTP baseline, using signed local logs.

This is our concrete log profile, not an implementation shipped by NLIP: each
entry is a one-leaf signed batch. An entry records a party's claim of observation,
not proof that its metadata is truthful or that no other activity occurred.
Independent issuer anchors and credentials are required; no network or current
credential-status query is made. This API never authorizes a live request.
"""
from __future__ import annotations

import copy
import json
import os
import secrets
from pathlib import Path
from typing import Any

from . import core
from .core import Json, Key, Refused

DOMAIN = b"nlip-http-audit/v1\n"


def request_id(url: str, body: bytes, headers: Any) -> str:
    from . import wire
    names = (wire.H_AUTH, wire.H_DPOP, *wire.SIGNING_HEADERS,
             "traceparent", "tracestate")
    return core.digest({"url": url, "body": core.b64e(body),
                        "headers": {n: headers[n] for n in names if n in headers}})


class SignedJournal:
    """Append-only signed observations; optional durable private directory.

    Each process has a distinct journal ID. A missing middle entry is detectable;
    detecting an omitted whole journal or truncated tail needs an independently
    retained final record/request ID. This is also true of disclosed audit logs.
    """
    def __init__(self, owner: str, key: Key, directory: str | Path | None = None):
        self.owner, self.key, self.directory = owner, key, directory
        self.journal = secrets.token_urlsafe(16)
        self.records: list[Json] = []

    def append(self, entry: Json) -> Json:
        record = {"v": 1, "owner": self.owner, "kid": self.key.kid,
                  "journal": self.journal, "seq": len(self.records),
                  "previous": core.digest(self.records[-1]) if self.records else None,
                  "entry": copy.deepcopy(entry)}
        record["sig"] = core.b64e(self.key._private.sign(DOMAIN + core.canon(record)))
        if self.directory is not None:
            directory = Path(self.directory)
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = directory / f"{self.journal}-{record['seq']:08d}.json"
            # Exclusive creation and fsync: never silently overwrite prior evidence.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                json.dump(record, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
        self.records.append(record)
        return record


def read_records(directory: str | Path) -> list[Json]:
    return [json.loads(p.read_text()) for p in sorted(Path(directory).glob("*.json"))]


def _credential(identity: str, credentials: dict[str, Json], anchors: dict[str, str]) -> Json:
    credential = core.check_shape(credentials.get(identity), "cred")
    org = core.org_of(identity)
    anchor = anchors.get(org)
    if anchor is None or credential["org"] != org or credential["sub"] != identity:
        raise Refused("untrusted_org", identity)
    if credential["iss_kid"] != core._thumb(core.b64d(anchor)):
        raise Refused("untrusted_issuer", identity)
    core.verify_sig(credential, anchor, credential["iss_kid"])
    if credential["kid"] != core._thumb(core.b64d(credential["pub"])):
        raise Refused("bad_key", identity)
    return credential


def _request(entry: Json, credentials: dict[str, Json], anchors: dict[str, str],
             rules: dict | None = None) -> Json:
    """Check retained signatures and claim bindings, not acceptance at a past clock."""
    from . import wire
    body, headers, url = core.b64d(entry["body"]), entry["headers"], entry["url"]
    if entry["request_id"] != request_id(url, body, headers):
        raise Refused("audit_link", "request identifier")
    scheme, _, token = headers.get(wire.H_AUTH, "").partition(" ")
    if scheme != "DPoP":
        raise Refused("no_token")
    head, claims, signed, signature = wire.jwt_parts(token)
    issuer = claims.get("iss")
    if issuer not in anchors or head.get("kid") != core._thumb(core.b64d(anchors[issuer])):
        raise Refused("untrusted_issuer", str(issuer))
    wire._verify(anchors[issuer], signed, signature, "bad_signature")
    path = wire.actors(claims)
    actor = path[-1] if path else claims["sub"]
    credential = _credential(actor, credentials, anchors)
    if core.org_of(actor) != issuer or claims["aud"] != entry["receiver"]:
        raise Refused("wrong_audience")
    if claims.get("azp") != actor or claims.get("client_id") != actor:
        raise Refused("wrong_sender", "authorized party")
    if rules is not None:
        if actor not in rules.get(core.org_of(actor), {}).get("senders", []):
            raise Refused("not_permitted", f"{actor} as sender")
        if not path and actor not in rules.get(core.org_of(actor), {}).get("users", []):
            raise Refused("not_permitted", f"{actor} as user")
    proof_head, proof, proof_input, proof_sig = wire.jwt_parts(headers[wire.H_DPOP])
    jwk = proof_head.get("jwk")
    if (proof_head.get("typ") != "dpop+jwt" or jwk != wire.jwk_of(credential["pub"])
            or claims.get("cnf", {}).get("jkt") != wire.jkt_of(jwk)):
        raise Refused("wrong_sender")
    wire._verify(credential["pub"], proof_input, proof_sig, "bad_signature")
    import hashlib
    if (proof.get("htm") != "POST" or proof.get("htu") != url
            or proof.get("ath") != core.b64e(hashlib.sha256(token.encode()).digest())):
        raise Refused("wrong_audience", "proof")
    # Verify cryptographic bases directly. Calling the live verifier with a chosen
    # past clock would incorrectly turn self-asserted dates into acceptance evidence.
    if entry["profile"] == "9421":
        found = wire._PARAMS.fullmatch(headers.get(wire.H_INPUT, ""))
        value = wire._SIGVALUE.fullmatch(headers.get(wire.H_SIGNATURE, ""))
        if not found or not value:
            raise Refused("malformed", "HTTP signature")
        params, covered, _created, _expires, _nonce, kid = found.groups()
        digest = wire.content_digest(body)
        if covered != wire.REQUEST_COVERED or headers.get(wire.H_DIGEST) != digest or kid != wire.jkt_of(jwk):
            raise Refused("message_altered")
        import base64
        wire._verify(credential["pub"], wire.signature_base(
            covered, ["POST", url, digest], params).encode(),
            core.b64e(base64.b64decode(value[1])), "message_altered")
    elif entry["profile"] == "jws":
        sig_head, sig_input, sig = wire.detached_parts(headers.get(wire.H_SIG), body)
        if sig_head.get("kid") != wire.jkt_of(jwk):
            raise Refused("wrong_sender")
        wire._verify(credential["pub"], sig_input, sig, "message_altered")
    else:
        raise Refused("malformed", "audit profile")
    return {"sender": actor, "receiver": claims["aud"], "user": claims["sub"],
            "path": path, "body": json.loads(body), "request_id": entry["request_id"],
            "issuer": issuer, "token_fields": wire.token_log_fields(claims)}


def verify_records(records: list[Json], *, anchors: dict[str, str],
                   credentials: dict[str, Json], expected_request_id: str | None = None,
                   rules: dict | None = None, issuances: list[Json] | None = None) -> Json:
    """Verify disclosed journals and exact-text transformations across the chain.

    Complete means each disclosed sent request has a matching accepted observation
    and reply. It is not a claim that undisclosed transactions never occurred.
    """
    from . import wire
    journals: dict[tuple[str, str], list[Json]] = {}
    seen = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {"v", "owner", "kid", "journal", "seq", "previous", "entry", "sig"} or record["v"] != 1:
            raise Refused("malformed", "audit record")
        credential = _credential(record["owner"], credentials, anchors)
        if record["kid"] != credential["kid"]:
            raise Refused("wrong_sender", "audit signer")
        unsigned = {k: v for k, v in record.items() if k != "sig"}
        wire._verify(credential["pub"], DOMAIN + core.canon(unsigned), record["sig"], "bad_signature")
        identity = (record["owner"], record["journal"], record["seq"])
        if identity in seen:
            raise Refused("audit_duplicate")
        seen.add(identity)
        journals.setdefault(identity[:2], []).append(record)
    sent, received, replies, reply_receipts = {}, {}, set(), set()
    reply_values: dict[tuple[str, str], str] = {}
    for journal in journals.values():
        journal.sort(key=lambda r: r["seq"])
        previous = None
        for index, record in enumerate(journal):
            if record["seq"] != index or record["previous"] != previous:
                raise Refused("audit_incomplete", "journal gap")
            previous = core.digest(record)
            entry, owner = record["entry"], record["owner"]
            event = entry.get("event")
            if event in ("request_sent", "request_received"):
                verified = _request(entry, credentials, anchors, rules)
                if owner != verified["sender" if event == "request_sent" else "receiver"]:
                    raise Refused("wrong_sender", "observation owner")
                destination = sent if event == "request_sent" else received
                rid = entry["request_id"]
                if rid in destination:
                    raise Refused("audit_duplicate", "request observation")
                destination[rid] = {**verified, "entry": entry}
            elif event in ("response_sent", "response_received"):
                # The log signature binds these exact response bytes to the exact
                # request. HTTP signature verification below independently checks
                # the service's response signature and (9421) request-digest tie.
                request = entry["request"]
                verified = _request(request, credentials, anchors, rules)
                if owner != verified["receiver" if event == "response_sent" else "sender"]:
                    raise Refused("wrong_sender", "reply observation owner")
                body, headers = core.b64d(entry["body"]), entry["headers"]
                cred = _credential(verified["receiver"], credentials, anchors)
                if request["profile"] == "9421":
                    found = wire._PARAMS.fullmatch(headers.get(wire.H_INPUT, ""))
                    value = wire._SIGVALUE.fullmatch(headers.get(wire.H_SIGNATURE, ""))
                    if not found or not value:
                        raise Refused("malformed", "reply signature")
                    params, covered, _, _, _, kid = found.groups()
                    digest = wire.content_digest(body)
                    if covered != wire.REPLY_COVERED or headers.get(wire.H_DIGEST) != digest or kid != cred["kid"]:
                        raise Refused("message_altered", "reply")
                    import base64
                    wire._verify(cred["pub"], wire.signature_base(covered,
                        ["200", digest, request["headers"][wire.H_DIGEST]], params).encode(),
                        core.b64e(base64.b64decode(value[1])), "message_altered")
                else:
                    head, signed, sig = wire.detached_parts(headers.get(wire.H_SIG), body)
                    if head.get("kid") != cred["kid"] or head.get("iss") != verified["receiver"]:
                        raise Refused("wrong_sender", "reply")
                    wire._verify(cred["pub"], signed, sig, "message_altered")
                collection = replies if event == "response_sent" else reply_receipts
                if request["request_id"] in collection:
                    raise Refused("audit_duplicate", "reply")
                collection.add(request["request_id"])
                reply_values[(event, request["request_id"])] = core.digest({
                    "body": entry["body"], "headers": entry["headers"]})
            elif event != "token_redemption":
                raise Refused("malformed", "audit event")
    if expected_request_id is not None and expected_request_id not in sent:
        raise Refused("audit_incomplete", "expected request absent")
    if not sent or set(sent) != set(received) or set(sent) != replies or set(sent) != reply_receipts:
        raise Refused("audit_incomplete", "missing sent/accepted/replied observation")
    if any(reply_values[("response_sent", rid)] != reply_values[("response_received", rid)]
           for rid in sent):
        raise Refused("audit_link", "sent and received reply differ")
    if issuances is not None:
        verify_issuance_records(issuances, anchors=anchors)
        issued = {(r["owner"], r["entry"]["jti"]): r["entry"] for r in issuances}
        if len(issued) != len(issuances):
            raise Refused("audit_duplicate", "issuance token identifier")
        for request in sent.values():
            fields = request["token_fields"]
            entry = issued.get((request["issuer"], fields["jti"]))
            if entry is None or {k: entry[k] for k in fields} != fields:
                raise Refused("audit_incomplete", "matching issuance absent")
    transformations, roots = [], []
    children: dict[str, str] = {}
    for rid, request in sent.items():
        parent = request["entry"].get("parent_request_id")
        if parent is None:
            roots.append(rid)
            if request["path"]:
                raise Refused("audit_incomplete", "forwarded request lacks parent")
            continue
        if parent not in received or parent in children:
            raise Refused("audit_link", "missing or split parent")
        incoming = received[parent]
        if incoming["receiver"] != request["sender"] or incoming["user"] != request["user"] or request["path"] != [*incoming["path"], request["sender"]]:
            raise Refused("audit_link", "wrong forwarding association")
        before_trace = incoming["entry"]["headers"].get("traceparent", "").split("-")
        after_trace = request["entry"]["headers"].get("traceparent", "").split("-")
        if len(before_trace) != 4 or len(after_trace) != 4 or before_trace[1] != after_trace[1]:
            raise Refused("audit_link", "trace association")
        children[parent] = rid
        before, after = incoming["body"].get("content"), request["body"].get("content")
        transformations.append({"signer": request["sender"], "received": before,
                                "sent": after, "changed": before != after,
                                "parent_request_id": parent, "request_id": rid})
    reachable = set()
    for root in roots:
        here = root
        while here not in reachable:
            reachable.add(here)
            if here not in children:
                break
            here = children[here]
    if reachable != set(sent):
        raise Refused("audit_link", "cycle or disconnected chain")
    return {"verified": True, "semantics": "signed observations, not live acceptance or proof of truthful metadata",
            "roots": sorted(roots), "requests": len(sent), "transformations": transformations}


def verify_issuance_records(records: list[Json], *, anchors: dict[str, str]) -> Json:
    """Verify issuer-signed ID-10 observations with independent issuer anchors."""
    from . import wire
    previous: dict[tuple[str, str], tuple[int, str | None]] = {}
    for record in sorted(records, key=lambda r: (r["owner"], r["journal"], r["seq"])):
        owner = record["owner"]
        anchor = anchors.get(owner)
        if anchor is None or record["kid"] != core._thumb(core.b64d(anchor)):
            raise Refused("untrusted_issuer", owner)
        if set(record) != {"v", "owner", "kid", "journal", "seq", "previous", "entry", "sig"} or record["v"] != 1:
            raise Refused("malformed", "issuance record")
        wire._verify(anchor, DOMAIN + core.canon({k: v for k, v in record.items() if k != "sig"}),
                     record["sig"], "bad_signature")
        identity = (owner, record["journal"])
        sequence, prior = previous.get(identity, (0, None))
        if record["seq"] != sequence or record["previous"] != prior:
            raise Refused("audit_incomplete", "issuance journal gap or duplicate")
        entry = record["entry"]
        if set(entry) != {"event", "sub", "aud", "azp", "jti", "client_id", "jkt"} or entry["event"] != "token_issuance":
            raise Refused("malformed", "issuance fields")
        previous[identity] = (sequence + 1, core.digest(record))
    return {"verified": True, "issuances": len(records)}
