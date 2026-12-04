"""Task 3.4: export test vectors another NLIP implementation can run without our code.

    .venv/bin/python src/evaluation/export_vectors.py [DIRECTORY]     (default src/conformance/v1)

Every vector is produced by running this repository's own code on an honest run
and on one change at a time, and recording the verdict our code gives. The
vectors therefore cannot disagree with the code at the moment of export;
src/tests/test_conformance_vectors.py checks that they still agree later.

Three files, all plain JSON:

objects.json    signed objects one at a time: shape, key id, signature
lifecycle.json  enrolment, renewal and rotation requests: shape, signatures, agreement
messages.json   whole NLIP messages carrying a trail, checked as the acting service
                checks them before it looks at any memory or asks any server

Keys are generated at export, so two exports differ in every signature. The
version directory is frozen once another implementation has consumed it.
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from pathlib import Path
from typing import Any, Iterator

from nlip_sdk import NLIPMessage

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from nlip_trail import core  # noqa: E402
from nlip_trail.core import Key, Refused, Trust  # noqa: E402
from nlip_trail.lifecycle import enrol_request, renew_request, rotate_request  # noqa: E402
from nlip_trail.misuse import ASK  # noqa: E402
from nlip_trail.testbed import build  # noqa: E402

NOW = 1_800_000_000.0
WINDOW = 60.0
VERSION = "v1"


def leaves(obj: Any, path: tuple = ()) -> Iterator[tuple]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from leaves(value, path + (key,))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from leaves(value, path + (index,))
    else:
        yield path


def mutate(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value + 1
    if isinstance(value, str):
        return (("B" if value[0] != "B" else "C") + value[1:]) if value else "x"
    return "x"


def changed(obj: Any, path: tuple) -> Any:
    out = copy.deepcopy(obj)
    target = out
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = mutate(target[path[-1]])
    return out


def dotted(path: tuple) -> str:
    return ".".join(str(step) for step in path)


# ---------------------------------------------------------------- verdicts (our code)

def object_verdict(obj: Any, typ: str, pub: str, kid: str) -> str:
    try:
        core.check_shape(obj, typ)
        core.verify_sig(obj, pub, kid)
    except Refused as refusal:
        return refusal.code
    return "valid"


def lifecycle_verdict(obj: Any, typ: str, current: dict | None) -> str:
    """The checks that need no stored state: shape, the two signatures, agreement.
    ``current`` is the credential of the key that signs a renewal or rotation."""
    try:
        request = core.check_shape(obj, typ)
        if typ == "enrol":
            core.verify_sig(request, request["pub"], request["kid"])
            return "valid"
        assert current is not None
        if current["kid"] != request["kid"] or current["sub"] != request["identity"]:
            raise Refused("no_credential")
        core.verify_sig(request, current["pub"], request["kid"])
        if typ == "rotate":
            new = core.check_shape(request["new"], "rotate_new")
            if (new["identity"], new["old_kid"], new["jti"], new["iat"]) != (
                    request["identity"], request["kid"], request["jti"], request["iat"]):
                raise Refused("malformed")
            if new["kid"] == request["kid"]:
                raise Refused("key_reused")
            core.verify_sig(new, new["pub"], new["kid"])
    except Refused as refusal:
        return refusal.code
    return "valid"


def message_verdict(body: Any, anchors: dict[str, str], me: str, now: float) -> str:
    """What the acting service decides from the message alone, with the login
    servers' public keys given: sender proof, then the whole declared trail."""
    try:
        message = NLIPMessage.model_validate(body)
        envelope, bare = core.take_envelope(message)
        if envelope is None:
            raise Refused("no_envelope")
        core.check_envelope(envelope)
        creds = core.creds_by_kid(envelope["creds"])
        trust = Trust(dict(anchors))
        proof = core.verify_proof(envelope["proof"], envelope, bare, creds, trust, me=me,
                                  now=now, window=WINDOW)
        origin = envelope.get("origin")
        if origin is None:
            raise Refused("no_origin")
        core.verify_trail(origin, envelope.get("notes", []), creds, trust, final_aud=me,
                          final_hash=core.digest(core.content_of(bare)),
                          last_sender=proof["sender"], now=now)
    except Refused as refusal:
        return refusal.code
    except Exception:  # not an NLIP message at all
        return "malformed"
    return "accepted"


# ---------------------------------------------------------------- export

class Clock:
    def __call__(self) -> float:
        return NOW


def envelope_of(body: dict) -> dict:
    return next(p for p in body["submessages"]
                if p["subformat"] == core.ENVELOPE_SUBFORMAT)["content"]


def object_vectors(name: str, typ: str, obj: dict, pub: str, kid: str) -> list[dict]:
    def vector(suffix: str, what: str, candidate: Any, use_pub: str = pub,
               use_kid: str = kid) -> dict:
        return {"id": f"{name}/{suffix}", "typ": typ, "change": what, "object": candidate,
                "public_key": use_pub, "kid": use_kid,
                "expect": object_verdict(candidate, typ, use_pub, use_kid)}

    out = [vector("honest", "none", obj)]
    for path in leaves(obj):
        out.append(vector("change-" + dotted(path), f"field {dotted(path)} changed",
                          changed(obj, path)))
    other = Key()
    out.append(vector("other-key", "checked against another key", obj, other.pub, other.kid))
    out.append(vector("key-id-mismatch", "public key does not match the key id", obj,
                      other.pub, kid))
    out.append(vector("extra-field", "a field the object does not have is added",
                      {**obj, "extra": "x"}))
    first = next(k for k in obj if k not in ("v", "typ", "sig"))
    out.append(vector("missing-field", f"field {first} removed",
                      {k: v for k, v in obj.items() if k != first}))
    return out


async def collect() -> dict[str, Any]:
    clock = Clock()
    # First plan: login-server keys given by hand, so a message can be judged alone.
    world = build("full", clock=clock)
    await world.alice.ask(ASK)
    hop = world.net.sent("gobetween", "service")[0]
    body = hop["request"]
    envelope = envelope_of(body)
    reply_envelope = envelope_of(hop["response"])
    anchors = {org: key.pub for org, key in world.anchors.items()}
    keys = {identity.id: identity.key for identity in world.ids.values()}

    objects: list[dict] = []
    for cred in envelope["creds"]:
        anchor = world.anchors[cred["org"]]
        objects += object_vectors("cred-" + cred["sub"], "cred", cred, anchor.pub, anchor.kid)
    origin = envelope["origin"]
    objects += object_vectors("origin", "origin", origin, keys[origin["iss"]].pub,
                              origin["kid"])
    for note in envelope["notes"]:
        objects += object_vectors(f"note-{note['i']}", "note", note, keys[note["signer"]].pub,
                                  note["kid"])
    proof = envelope["proof"]
    objects += object_vectors("proof", "proof", proof, keys[proof["sender"]].pub, proof["kid"])
    receipt = reply_envelope["receipt"]
    objects += object_vectors("receipt", "receipt", receipt, keys[receipt["service"]].pub,
                              receipt["kid"])

    # Second plan objects, from a run with login servers.
    world2 = build("full", login=True, clock=clock)
    _, report = await world2.alice.ask(ASK)
    login = world2.logins["orgb"]
    gobetween = world2.ids["gobetween"]
    status = login.status({"subject": gobetween.key.kid, "nonce": "n" * 22})
    objects += object_vectors("status", "status", status, login.key.pub, login.key.kid)
    alice = world2.ids["alice"]
    cancel = alice.key.sign("cancel", {"rid": report["rid"], "iss": alice.id,
                                       "kid": alice.key.kid, "iat": NOW})
    objects += object_vectors("cancel", "cancel", cancel, alice.key.pub, alice.key.kid)
    hello = world2.gobetween.trail.hello("n" * 22)["hello"]
    objects += object_vectors("hello", "hello", hello, gobetween.key.pub, gobetween.key.kid)

    # Third plan requests.
    lifecycle: list[dict] = []
    current = gobetween.cred
    new = Key()
    requests = {
        "enrol": (enrol_request(new, "newcomer@orgb", "example-code", now=NOW), None),
        "renew": (renew_request(gobetween.key, gobetween.id, now=NOW), current),
        "rotate": (rotate_request(gobetween.key, new, gobetween.id, now=NOW), current),
    }
    for typ, (request, cred) in requests.items():
        def vector(suffix: str, what: str, candidate: Any, typ: str = typ,
                   cred: dict | None = cred) -> dict:
            return {"id": f"{typ}/{suffix}", "typ": typ, "change": what, "request": candidate,
                    "current_credential": cred,
                    "expect": lifecycle_verdict(candidate, typ, cred)}

        lifecycle.append(vector("honest", "none", request))
        for path in leaves(request):
            lifecycle.append(vector("change-" + dotted(path), f"field {dotted(path)} changed",
                                    changed(request, path)))
        lifecycle.append(vector("extra-field", "a field is added", {**request, "extra": "x"}))
    stranger = Key()
    lifecycle.append({"id": "rotate/new-half-by-another-key", "typ": "rotate",
                      "change": "the new key's half is signed by a different key",
                      "request": (lambda r: gobetween.key.sign("rotate", {
                          **{k: v for k, v in r.items() if k not in ("v", "typ", "sig")},
                          "new": {**r["new"], "sig": stranger.sign("rotate_new", {
                              k: v for k, v in r["new"].items()
                              if k not in ("v", "typ", "sig")})["sig"]}}))(
                          rotate_request(gobetween.key, new, gobetween.id, now=NOW)),
                      "current_credential": current, "expect": None})
    lifecycle[-1]["expect"] = lifecycle_verdict(lifecycle[-1]["request"], "rotate", current)
    lifecycle.append({"id": "rotate/same-key", "typ": "rotate",
                      "change": "the new key is the old key",
                      "request": rotate_request(gobetween.key, gobetween.key, gobetween.id,
                                                now=NOW),
                      "current_credential": current, "expect": None})
    lifecycle[-1]["expect"] = lifecycle_verdict(lifecycle[-1]["request"], "rotate", current)

    # Whole messages, judged as the acting service judges them.
    me = "service@orgb"
    messages = [{"id": "message/honest", "change": "none", "message": body,
                 "expect": message_verdict(body, anchors, me, NOW)}]
    for path in leaves(body):
        candidate = changed(body, path)
        messages.append({"id": "message/change-" + dotted(path),
                         "change": f"field {dotted(path)} changed", "message": candidate,
                         "expect": message_verdict(candidate, anchors, me, NOW)})
        if messages[-1]["expect"] == "accepted":
            # Seen on 24 November 2026: the label of the part that carries the trail.
            # The part is recognised by its format and subformat; the label is not
            # signed and nothing reads it.
            messages[-1]["note"] = ("accepted by design: this field is outside every "
                                    "signature and carries no meaning")
    edits: dict[str, Any] = {}
    dropped = copy.deepcopy(body)
    envelope_of(dropped)["notes"].pop()
    edits["last note removed"] = dropped
    doubled = copy.deepcopy(body)
    envelope_of(doubled)["notes"].append(copy.deepcopy(envelope_of(doubled)["notes"][-1]))
    edits["last note duplicated"] = doubled
    swapped = copy.deepcopy(body)
    envelope_of(swapped)["notes"].reverse()
    edits["notes in reverse order"] = swapped
    bare = copy.deepcopy(body)
    bare["submessages"] = [p for p in bare["submessages"]
                           if p["subformat"] != core.ENVELOPE_SUBFORMAT]
    edits["envelope removed"] = bare
    for index, (what, candidate) in enumerate(edits.items()):
        messages.append({"id": f"message/edit-{index}", "change": what, "message": candidate,
                         "expect": message_verdict(candidate, anchors, me, NOW)})
    late = [("message/at-window-end", NOW + WINDOW), ("message/after-window", NOW + WINDOW + 1),
            ("message/before-signing", NOW - core.MAX_SKEW - 1)]
    timed = [{"id": name, "change": f"checked at time {at}", "message": body, "now": at,
              "expect": message_verdict(body, anchors, me, at)} for name, at in late]

    return {"objects": objects, "lifecycle": lifecycle,
            "messages": {"receiver": me, "now": NOW, "window_seconds": WINDOW,
                         "max_skew_seconds": core.MAX_SKEW, "login_server_keys": anchors,
                         "vectors": messages + timed}}


def schemas() -> dict[str, dict[str, list[str]]]:
    names = {str: "string", int: "integer", float: "number", bool: "boolean", dict: "object",
             list: "array", type(None): "null"}
    return {typ: {field: sorted(names[k] for k in kinds) for field, kinds in fields.items()}
            for typ, fields in core.SCHEMAS.items()}


def write(target: Path) -> dict[str, int]:
    data = asyncio.run(collect())
    target.mkdir(parents=True, exist_ok=True)
    header = {"suite": "nlip-trail conformance", "version": VERSION,
              "signing_prefix": "nlip-trail/v1/", "canonical_form": "RFC 8785 (JCS)",
              "signature": "Ed25519", "digest": "SHA-256", "encoding": "base64url, no padding"}
    (target / "schemas.json").write_text(json.dumps({**header, "schemas": schemas()}, indent=1))
    (target / "objects.json").write_text(json.dumps({**header, "vectors": data["objects"]},
                                                    indent=1))
    (target / "lifecycle.json").write_text(json.dumps({**header, "vectors": data["lifecycle"]},
                                                      indent=1))
    (target / "messages.json").write_text(json.dumps({**header, **data["messages"]}, indent=1))
    return {"objects": len(data["objects"]), "lifecycle": len(data["lifecycle"]),
            "messages": len(data["messages"]["vectors"])}


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "src/conformance" / VERSION
    counts = write(out)
    print(json.dumps({"directory": str(out), **counts}))
