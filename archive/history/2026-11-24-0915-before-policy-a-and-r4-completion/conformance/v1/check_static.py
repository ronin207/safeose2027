"""Check objects.json and lifecycle.json with nothing from the nlip_trail package.

    python conformance/v1/check_static.py [DIRECTORY]

Needs only: JCS (RFC 8785; the ``rfc8785`` package), Ed25519 (``cryptography``),
SHA-256 and base64url without padding. Written from README.md in this directory.
It is by the same author as the implementation, so it shows that the vectors and
the README are enough to check signed objects; it is not the independent second
implementation that task 3.4 asks for (that one is conformance/independent-node,
by Codex). Since 24 November 2026 it also checks messages.json and
messages-signed-by-sender.json, written from the README section "Checking a
whole message", to test that the section says enough.
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool,
         "object": dict, "array": list, "null": type(None)}


class Refused(Exception):
    pass


def b64d(text):
    if not isinstance(text, str) or "=" in text:
        raise Refused("malformed")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:
        raise Refused("malformed")
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode() != text:
        raise Refused("malformed")
    return data


def thumb(raw):
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()


def check_shape(obj, typ, schemas):
    if not isinstance(obj, dict):
        raise Refused("malformed")
    schema = dict(schemas[typ])
    if typ == "origin" and "privacy" in obj:
        schema["privacy"] = ["object"]
    if typ == "receipt" and "privacy_hash" in obj:
        schema["privacy_hash"] = ["string"]
    if set(obj) != set(schema) | {"v", "typ", "sig"}:
        raise Refused("malformed")
    if obj["v"] != 1 or type(obj["v"]) is not int or obj["typ"] != typ:
        raise Refused("malformed")
    if not isinstance(obj["sig"], str):
        raise Refused("malformed")
    for name, kinds in schema.items():
        value = obj[name]
        allowed = tuple(t for k in kinds for t in (TYPES[k] if isinstance(TYPES[k], tuple)
                                                   else (TYPES[k],)))
        if not isinstance(value, allowed) or (isinstance(value, bool) and bool not in allowed):
            raise Refused("malformed")


def verify_sig(obj, pub, kid):
    raw = b64d(pub)
    if len(raw) != 32 or thumb(raw) != kid:
        raise Refused("bad_key")
    body = {k: v for k, v in obj.items() if k != "sig"}
    try:
        signed = b"nlip-trail/v1/" + obj["typ"].encode() + b"\n" + rfc8785.dumps(body)
    except Exception:
        raise Refused("malformed")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64d(obj["sig"]), signed)
    except InvalidSignature:
        raise Refused("bad_signature")


def object_verdict(vector, schemas):
    try:
        check_shape(vector["object"], vector["typ"], schemas)
        verify_sig(vector["object"], vector["public_key"], vector["kid"])
    except Refused as refusal:
        return str(refusal)
    return "valid"


def lifecycle_verdict(vector, schemas):
    request, typ, current = vector["request"], vector["typ"], vector["current_credential"]
    try:
        check_shape(request, typ, schemas)
        if typ == "enrol":
            verify_sig(request, request["pub"], request["kid"])
            return "valid"
        if current["kid"] != request["kid"] or current["sub"] != request["identity"]:
            raise Refused("no_credential")
        verify_sig(request, current["pub"], request["kid"])
        if typ == "rotate":
            new = request["new"]
            check_shape(new, "rotate_new", schemas)
            if (new["identity"], new["old_kid"], new["jti"], new["iat"]) != (
                    request["identity"], request["kid"], request["jti"], request["iat"]):
                raise Refused("malformed")
            if new["kid"] == request["kid"]:
                raise Refused("key_reused")
            verify_sig(new, new["pub"], new["kid"])
    except Refused as refusal:
        return str(refusal)
    return "valid"


FORMATS = {"text", "token", "structured", "binary", "location", "generic"}
ALIASES = {"messagetype": "messagetype", "message_type": "messagetype", "format": "format",
           "subformat": "subformat", "content": "content", "label": "label",
           "submessages": "submessages"}


def digest(value):
    try:
        return base64.urlsafe_b64encode(hashlib.sha256(rfc8785.dumps(value)).digest()) \
            .rstrip(b"=").decode()
    except Exception:
        raise Refused("malformed")


def read_part(raw, allowed):
    if not isinstance(raw, dict):
        raise Refused("malformed")
    out = {}
    for name, value in raw.items():
        key = ALIASES.get(str(name).casefold(), name)
        if key in out or key not in allowed:
            raise Refused("malformed")
        out[key] = value
    if not {"format", "subformat", "content"} <= set(out):
        raise Refused("malformed")
    if not isinstance(out["format"], str) or out["format"].casefold() not in FORMATS:
        raise Refused("malformed")
    if not isinstance(out["subformat"], str):
        raise Refused("malformed")
    for optional in ("label", "messagetype"):
        if out.get(optional) is not None and not isinstance(out[optional], str):
            raise Refused("malformed")
    return {**out, "format": out["format"].casefold()}


def identity_org(identity):
    name, sep, org = identity.partition("@")
    if not name or not sep or not org or "@" in org:
        raise Refused("malformed")
    return org


def admit(obj, typ, field, creds, keys, now, skew, schemas):
    check_shape(obj, typ, schemas)
    cred = creds.get(obj["kid"])
    if cred is None:
        raise Refused("no_credential")
    org = identity_org(obj[field])
    if cred["sub"] != obj[field] or cred["org"] != org or cred["kid"] != obj["kid"]:
        raise Refused("credential_mismatch")
    if org not in keys:
        raise Refused("untrusted_org")
    if cred["iss_kid"] != thumb(b64d(keys[org])):
        raise Refused("untrusted_issuer")
    verify_sig(cred, keys[org], cred["iss_kid"])
    if not (cred["iat"] - skew <= now < cred["exp"]):
        raise Refused("credential_expired")
    if thumb(b64d(cred["pub"])) != obj["kid"]:
        raise Refused("bad_key")
    verify_sig(obj, cred["pub"], obj["kid"])


def message_verdict(raw, suite, now, schemas):
    receiver, window, skew = suite["receiver"], suite["window_seconds"], suite["max_skew_seconds"]
    keys = suite["login_server_keys"]
    try:
        # Step 1
        message = read_part(raw, {"messagetype", "format", "subformat", "content", "submessages"})
        subs = message.get("submessages")
        if subs is not None and (not isinstance(subs, list) or not subs):
            raise Refused("malformed")
        subs = [read_part(p, {"format", "subformat", "content", "label"}) for p in subs or []]
        part = lambda p: {"format": p["format"], "subformat": p["subformat"],  # noqa: E731
                          "content": p["content"], "label": p.get("label")}
        primary = part({**message, "label": None})
        is_env = lambda p: (p["format"] == "structured"  # noqa: E731
                            and p["subformat"].casefold() == "nlip-trail+json")
        # Step 2
        found = [p for p in subs if is_env(p)]
        if len(found) > 1:
            raise Refused("duplicate_envelope")
        if is_env(primary):
            raise Refused("malformed")
        if not found:
            raise Refused("no_envelope")
        envelope = found[0]["content"]
        if not isinstance(envelope, dict):
            raise Refused("malformed")
        # Step 3
        if set(envelope) - {"v", "creds", "proof", "origin", "notes", "receipt", "grant"} \
                or not {"v", "creds", "proof"} <= set(envelope):
            raise Refused("malformed")
        if envelope["v"] != 1 or type(envelope["v"]) is not int:
            raise Refused("malformed")
        notes = envelope.get("notes", [])
        if not isinstance(envelope["creds"], list) or len(envelope["creds"]) > 19:
            raise Refused("malformed")
        if not isinstance(notes, list) or len(notes) > 16:
            raise Refused("malformed")
        creds = {}
        for cred in envelope["creds"]:
            check_shape(cred, "cred", schemas)
            if cred["kid"] in creds:
                raise Refused("malformed")
            creds[cred["kid"]] = cred
        # The three hashes
        rest = [primary] + [part(p) for p in subs if not is_env(p)]
        messagetype = message.get("messagetype")
        wire = digest({"messagetype": messagetype, "parts": rest})
        content = digest({"messagetype": messagetype,
                          "parts": [p for p in rest if p["format"] != "token"]})
        trail = digest({"origin": envelope.get("origin"), "notes": notes,
                        "receipt": envelope.get("receipt"), "grant": envelope.get("grant")})
        # Step 4
        proof = envelope["proof"]
        admit(proof, "proof", "sender", creds, keys, now, skew, schemas)
        if proof["aud"] != receiver:
            raise Refused("wrong_audience")
        if proof["reply_to"] is not None:
            raise Refused("wrong_reply")
        if not (now - window <= proof["iat"] <= now + skew):
            raise Refused("stale")
        if proof["wire_hash"] != wire:
            raise Refused("message_altered")
        if proof["env_hash"] != trail:
            raise Refused("trail_altered")
        # Step 5
        origin = envelope.get("origin")
        if origin is None:
            raise Refused("no_origin")
        admit(origin, "origin", "iss", creds, keys, now, skew, schemas)
        if origin["iat"] > now + skew or origin["exp"] <= origin["iat"]:
            raise Refused("stale")
        if now >= origin["exp"]:
            raise Refused("stale")
        previous, party, expected = origin, origin["iss"], origin["aud"]
        output, seen = digest(origin["content"]), {origin["iss"]}
        for n, note in enumerate(notes, start=1):
            admit(note, "note", "signer", creds, keys, now, skew, schemas)
            if note["rid"] != origin["rid"]:
                raise Refused("broken_link")
            if note["i"] != n or note["prev"] != digest(previous):
                raise Refused("broken_link")
            if note["signer"] != expected:
                raise Refused("broken_link")
            if note["recv_from"] != party or note["in_hash"] != output:
                raise Refused("broken_link")
            if note["changed"] != (note["in_hash"] != note["out_hash"]):
                raise Refused("broken_link")
            if note["signer"] in seen:
                raise Refused("broken_link")
            if not (origin["iat"] - skew <= note["iat"] <= now + skew):
                raise Refused("stale")
            seen.add(note["signer"])
            previous, party = note, note["signer"]
            expected, output = note["out_aud"], note["out_hash"]
        if expected != receiver:
            raise Refused("wrong_audience")
        if receiver in seen:
            raise Refused("broken_link")
        if output != content:
            raise Refused("content_mismatch")
        if party != proof["sender"]:
            raise Refused("wrong_sender")
    except Refused as refusal:
        return str(refusal)
    return "accepted"


def main():
    schemas = json.loads((HERE / "schemas.json").read_text())["schemas"]
    wrong, total = [], 0
    for name, verdict in (("objects.json", object_verdict), ("lifecycle.json", lifecycle_verdict)):
        for vector in json.loads((HERE / name).read_text())["vectors"]:
            total += 1
            got = verdict(vector, schemas)
            if got != vector["expect"]:
                wrong.append((vector["id"], vector["expect"], got))
    for name in ("messages.json", "messages-signed-by-sender.json"):
        if not (HERE / name).exists():
            continue
        suite = json.loads((HERE / name).read_text())
        for vector in suite["vectors"]:
            total += 1
            got = message_verdict(vector["message"], suite, vector.get("now", suite["now"]),
                                  schemas)
            if got != vector["expect"]:
                wrong.append((vector["id"], vector["expect"], got))
    assert not any(module == "nlip_trail" or module.startswith("nlip_trail.")
                   for module in sys.modules), "the implementation under test was imported"
    print(json.dumps({"checked": total, "disagreements": wrong}))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
