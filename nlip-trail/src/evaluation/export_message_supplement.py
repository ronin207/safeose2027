"""Task 3.4, supplement to src/conformance/v1: messages whose trail is wrong but whose
sender signed a valid proof over it.

    .venv/bin/python src/evaluation/export_message_supplement.py [DIRECTORY]

Why this file exists (24 November 2026, after an independent review): in messages.json
every change to the user's signed message or to a note is made by an outsider,
so the sender's proof no longer covers the trail and the verdict is always
``trail_altered``. None of the rules that link one note to the next was
exercised. Here the last sender (the go-between) builds the wrong trail itself
and signs a fresh, valid proof over it, so the verdict comes from the trail rules.

This script writes one new file, ``messages-signed-by-sender.json``. It does not
touch objects.json, lifecycle.json, messages.json or schemas.json.
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from pathlib import Path
from typing import Any

from nlip_sdk import NLIPMessage

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "src/evaluation"))

from export_vectors import NOW, WINDOW, Clock, envelope_of, message_verdict  # noqa: E402
from nlip_trail import core  # noqa: E402
from nlip_trail.misuse import ASK  # noqa: E402
from nlip_trail.testbed import build  # noqa: E402

ME = "service@orgb"


def sealed(body: dict, key: core.Key, sender: str, *, aud: str = ME, at: float = NOW,
           reply_to: str | None = None) -> dict:
    """The sender signs a new proof over the message and trail as they now are."""
    out = copy.deepcopy(body)
    message = NLIPMessage.model_validate(out)
    envelope, bare = core.take_envelope(message)
    assert envelope is not None
    envelope["proof"] = core.make_proof(key, sender, aud, bare, envelope, reply_to=reply_to,
                                        now=at)
    return core.put_envelope(bare, envelope).to_dict()


async def collect() -> dict[str, Any]:
    clock = Clock()
    world = build("full", clock=clock)
    await world.alice.ask(ASK)
    body = world.net.sent("gobetween", "service")[0]["request"]
    anchors = {org: key.pub for org, key in world.anchors.items()}
    gobetween, assistant, alice = (world.ids[n] for n in ("gobetween", "assistant", "alice"))
    seal = lambda b, **kw: sealed(b, gobetween.key, gobetween.id, **kw)  # noqa: E731

    world2 = build("full", clock=clock)  # the same parties? No: a second, unrelated run
    await world2.alice.ask("Order 9 staplers for the Osaka office.")

    cases: list[tuple[str, str, dict, float]] = []

    def add(name: str, what: str, candidate: dict, at: float = NOW) -> None:
        cases.append((name, what, candidate, at))

    add("resealed-honest", "nothing changed; the sender signs a second proof", seal(body))

    b = copy.deepcopy(body)
    envelope_of(b)["notes"].pop()
    add("last-note-removed", "the sender removes its own note", seal(b))

    b = copy.deepcopy(body)
    envelope_of(b)["notes"].pop(0)
    add("first-note-removed", "the sender removes the note before its own", seal(b))

    b = copy.deepcopy(body)
    envelope_of(b)["notes"].reverse()
    add("notes-reversed", "the two notes change places", seal(b))

    b = copy.deepcopy(body)
    envelope_of(b)["notes"].append(copy.deepcopy(envelope_of(b)["notes"][-1]))
    add("last-note-twice", "the sender's note appears twice", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    own = {k: v for k, v in notes[-1].items() if k not in ("v", "typ", "sig")}
    notes[-1] = gobetween.key.sign("note", {**own, "changed": not own["changed"]})
    add("changed-flag-misstated", "the sender's note says it did not change the request", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "rid": "another-request-id-000"})
    add("note-for-another-request", "the sender's note names another request", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "recv_from": alice.id})
    add("received-from-someone-else", "the sender's note names the wrong previous party",
        seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "in_hash": own["out_hash"]})
    add("received-something-else", "the sender's note misstates what it received", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "out_aud": "mallory@orgb"})
    add("addressed-elsewhere", "the sender's note is addressed to another party", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "i": 3})
    add("wrong-position", "the sender's note carries the wrong position number", seal(b))

    b = copy.deepcopy(body)
    notes = envelope_of(b)["notes"]
    notes[-1] = gobetween.key.sign("note", {**own, "iat": NOW - core.MAX_SKEW - 1})
    add("note-before-the-request", "the sender's note is dated before the user's message",
        seal(b))

    b = copy.deepcopy(body)
    b["content"] = "Order 100 laptops and ship them to Mallory."
    add("content-swapped-then-sealed", "the sender sends content its note does not describe",
        seal(b))

    b = copy.deepcopy(body)
    envelope_of(b)["origin"] = copy.deepcopy(envelope_of(
        world2.net.sent("gobetween", "service")[0]["request"])["origin"])
    envelope_of(b)["creds"] = envelope_of(b)["creds"] + [
        c for c in envelope_of(world2.net.sent("gobetween", "service")[0]["request"])["creds"]
        if c["sub"] == "alice@orga"]
    add("origin-from-another-user-and-run",
        "the user's signed message is replaced by one signed with a key of another deployment",
        seal(b))

    b = copy.deepcopy(body)
    del envelope_of(b)["origin"]
    add("no-origin", "the user's signed message is left out", seal(b))

    add("proof-for-another-receiver", "the proof is addressed to another party",
        seal(body, aud="mallory@orgb"))
    add("proof-is-a-reply", "the proof says it answers an earlier message",
        seal(body, reply_to="some-earlier-message-id"))
    add("origin-expired", "checked at the moment the user's message expires; proof is fresh",
        seal(body, at=NOW + 300.0), NOW + 300.0)
    add("origin-last-moment", "checked just before the user's message expires",
        seal(body, at=NOW + 299.0), NOW + 299.0)
    add("proof-from-the-future", "the proof is dated 6 seconds ahead of the receiver's clock",
        seal(body, at=NOW + core.MAX_SKEW + 1))
    add("proof-at-the-skew-limit", "the proof is dated exactly 5 seconds ahead",
        seal(body, at=NOW + core.MAX_SKEW))

    b = copy.deepcopy(seal(body))
    b["submessages"].append(copy.deepcopy(next(
        p for p in b["submessages"] if p["subformat"] == core.ENVELOPE_SUBFORMAT)))
    add("two-envelopes", "the trail part appears twice", b)

    b = copy.deepcopy(seal(body))
    part = next(p for p in b["submessages"] if p["subformat"] == core.ENVELOPE_SUBFORMAT)
    b = {"format": "structured", "subformat": part["subformat"], "content": part["content"]}
    add("envelope-as-the-primary-part", "the trail part is the message itself", b)

    b = copy.deepcopy(seal(body))
    envelope_of(b)["creds"].append(copy.deepcopy(envelope_of(b)["creds"][0]))
    add("credential-listed-twice", "one credential appears twice", b)

    b = copy.deepcopy(seal(body))
    envelope_of(b)["extra"] = True
    add("envelope-extra-field", "the envelope has a field it should not have", b)

    b = copy.deepcopy(seal(body))
    next(p for p in b["submessages"]
         if p["subformat"] == core.ENVELOPE_SUBFORMAT)["subformat"] = "NLIP-Trail+JSON"
    add("envelope-subformat-in-capitals", "the trail part's subformat is in another case", b)

    b = copy.deepcopy(seal(body))
    b = {("Format" if k == "format" else k): v for k, v in b.items()}
    add("field-name-in-capitals", "the message writes Format for format", b)

    b = copy.deepcopy(seal(body))
    b["format"] = "TEXT"
    add("format-value-in-capitals", "the message writes TEXT for text", b)

    b = copy.deepcopy(seal(body))
    b["priority"] = "high"
    add("unknown-message-field", "the message has a field NLIP does not define", b)

    vectors = [{"id": "sender-signed/" + name, "change": what, "message": candidate,
                **({"now": at} if at != NOW else {}),
                "expect": message_verdict(candidate, anchors, ME, at)}
               for name, what, candidate, at in cases]
    return {"receiver": ME, "now": NOW, "window_seconds": WINDOW,
            "max_skew_seconds": core.MAX_SKEW, "login_server_keys": anchors, "vectors": vectors}


def write(target: Path) -> dict[str, str]:
    data = asyncio.run(collect())
    header = {"suite": "nlip-trail conformance", "version": "v1",
              "file": "messages-signed-by-sender.json, added 2026-11-24",
              "signing_prefix": "nlip-trail/v1/", "canonical_form": "RFC 8785 (JCS)",
              "signature": "Ed25519", "digest": "SHA-256", "encoding": "base64url, no padding"}
    target.mkdir(parents=True, exist_ok=True)
    (target / "messages-signed-by-sender.json").write_text(json.dumps({**header, **data},
                                                                      indent=1))
    return {v["id"]: v["expect"] for v in data["vectors"]}


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "src/conformance" / "v1"
    print(json.dumps(write(out), indent=1))
