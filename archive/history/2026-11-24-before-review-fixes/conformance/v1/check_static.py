"""Check objects.json and lifecycle.json with nothing from the nlip_trail package.

    python conformance/v1/check_static.py [DIRECTORY]

Needs only: JCS (RFC 8785; the ``rfc8785`` package), Ed25519 (``cryptography``),
SHA-256 and base64url without padding. Written from README.md in this directory.
It is by the same author as the implementation, so it shows that the vectors and
the README are enough to check signed objects; it is not the independent second
implementation that task 3.4 asks for. messages.json is not checked here.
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


def main():
    schemas = json.loads((HERE / "schemas.json").read_text())["schemas"]
    wrong, total = [], 0
    for name, verdict in (("objects.json", object_verdict), ("lifecycle.json", lifecycle_verdict)):
        for vector in json.loads((HERE / name).read_text())["vectors"]:
            total += 1
            got = verdict(vector, schemas)
            if got != vector["expect"]:
                wrong.append((vector["id"], vector["expect"], got))
    assert not any(module == "nlip_trail" or module.startswith("nlip_trail.")
                   for module in sys.modules), "the implementation under test was imported"
    print(json.dumps({"checked": total, "disagreements": wrong}))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
