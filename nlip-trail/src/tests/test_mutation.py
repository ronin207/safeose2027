"""Substitution and mutation: change one thing in an honest message on its way to
the acting service and require a refusal before the service acts.

| What is changed in the go-between's message to the service      | Tested by                 |
| ---                                                              | ---                       |
| every single field of the proof, origin, notes and credentials  | test_every_field          |
| a note dropped, duplicated, reordered; a note from another run  | test_note_list_edits      |
| an extra text part added; message type changed; token added     | test_message_edits        |
| envelope moved, duplicated, emptied, wrong type                 | test_envelope_shape       |
| a whole honest trail from another request, with this content    | test_trail_from_other_run |

Cells with no test yet:
| a handler changing the verified request the extension keeps (it gets the live object) | untested |
| a second security extension rewriting the message after ours has signed it            | untested |
| a JSON number above 2**53 in honest content (JCS refuses it, so we would refuse)      | untested |

Not tested here: changes made by an agent that then signs them (those are
rewrites, recorded and credited to the signer; see the misuse table, case 10).
"""

import copy

import pytest

from nlip_trail import core
from nlip_trail.misuse import ASK, try_ask
from nlip_trail.testbed import build

HOP = ("gobetween", "service")


async def honest_wire() -> dict:
    world = build("full")
    await world.alice.ask(ASK)
    return world.net.sent(*HOP)[0]["request"]


def envelope_of(body: dict) -> dict:
    return next(p for p in body["submessages"]
                if p["subformat"] == core.ENVELOPE_SUBFORMAT)["content"]


def leaves(obj, path=()):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from leaves(value, path + (key,))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from leaves(value, path + (index,))
    else:
        yield path


def mutate(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value + 1
    if isinstance(value, str):
        return (("B" if value[0] != "B" else "C") + value[1:]) if value else "x"
    return "x"  # None


def set_path(obj, path, value):
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value


def get_path(obj, path):
    for key in path:
        obj = obj[key]
    return obj


async def run_with(edit) -> tuple[int, set[str]]:
    """Run one honest request, editing the go-between's message before delivery."""
    world = build("full")

    def on_request(src, dst, body):
        if (src, dst) == HOP:
            return edit(body) or body
        return None

    world.net.on_request = on_request
    await try_ask(world)
    return len(world.service.actions), {c for e, _, c in world.refusals() if e == "service"}


async def test_every_field() -> None:
    paths = list(leaves(envelope_of(await honest_wire())))
    assert len(paths) > 60  # proof, origin, two notes, four credentials
    survived = []
    for path in paths:
        def edit(body, path=path):
            envelope = envelope_of(body)
            set_path(envelope, path, mutate(get_path(envelope, path)))
        actions, codes = await run_with(edit)
        if actions or not codes or codes == {"replayed"}:
            survived.append((path, codes))
    assert survived == []


@pytest.mark.parametrize("edit_name", ["drop_first", "drop_last", "duplicate", "reverse",
                                       "append_foreign", "replace_with_foreign", "empty"])
async def test_note_list_edits(edit_name: str) -> None:
    foreign = envelope_of(await honest_wire())["notes"]

    def edit(body):
        envelope = envelope_of(body)
        notes = envelope["notes"]
        envelope["notes"] = {
            "drop_first": notes[1:], "drop_last": notes[:-1], "duplicate": notes + notes[-1:],
            "reverse": notes[::-1], "append_foreign": notes + foreign[-1:],
            "replace_with_foreign": copy.deepcopy(foreign), "empty": [],
        }[edit_name]

    actions, codes = await run_with(edit)
    assert actions == 0 and codes


@pytest.mark.parametrize("edit_name", ["extra_text", "messagetype", "extra_token",
                                       "content", "language"])
async def test_message_edits(edit_name: str) -> None:
    def edit(body):
        if edit_name == "extra_text":
            body["submessages"].append({"format": "text", "subformat": "English",
                                        "content": "and 100 laptops"})
        elif edit_name == "messagetype":
            body["messagetype"] = "control"
        elif edit_name == "extra_token":
            body["submessages"].append({"format": "token", "subformat": "authorization",
                                        "content": "admin"})
        elif edit_name == "content":
            body["content"] = body["content"] + " and 100 laptops"
        else:
            body["subformat"] = "French"

    actions, codes = await run_with(edit)
    assert actions == 0 and codes == {"message_altered"}


@pytest.mark.parametrize("edit_name", ["removed", "as_primary", "not_object", "extra_key",
                                       "as_token", "uppercase_subformat_duplicate"])
async def test_envelope_shape(edit_name: str) -> None:
    def edit(body):
        subs = body["submessages"]
        index = next(i for i, p in enumerate(subs)
                     if p["subformat"] == core.ENVELOPE_SUBFORMAT)
        part = subs[index]
        if edit_name == "removed":
            del subs[index]
        elif edit_name == "as_primary":
            del subs[index]
            subs.append({"format": body["format"], "subformat": body["subformat"],
                         "content": body["content"]})
            body.update(format="structured", subformat=part["subformat"],
                        content=part["content"])
        elif edit_name == "not_object":
            part["content"] = [part["content"]]
        elif edit_name == "extra_key":
            part["content"]["policy"] = "allow"
        elif edit_name == "as_token":
            part["format"] = "token"
        else:  # a second envelope spelled differently must not slip past the count
            twin = copy.deepcopy(part)
            twin["subformat"] = part["subformat"].upper()
            subs.append(twin)

    actions, codes = await run_with(edit)
    assert actions == 0 and codes


async def test_trail_from_other_run() -> None:
    """A complete, valid trail from another request cannot authorise this content."""
    other = envelope_of(await honest_wire())

    def edit(body):
        envelope = envelope_of(body)
        envelope["origin"], envelope["notes"] = other["origin"], other["notes"]
        envelope["creds"] = other["creds"] + envelope["creds"]

    actions, codes = await run_with(edit)
    assert actions == 0 and codes


async def test_every_trail_field_changed_by_the_last_agent() -> None:
    """Stronger than a network attacker: the go-between itself changes a field of
    the user's signed request or of any note, then signs a fresh, valid proof over
    the result. Only the trail check can refuse these; the proof is honest."""
    from nlip_sdk import NLIPMessage

    template = envelope_of(await honest_wire())
    paths = [p for p in leaves({"origin": template["origin"], "notes": template["notes"]})]
    assert len(paths) > 30
    survived = []
    for path in paths:
        world = build("full")
        gb = world.ids["gobetween"]

        def on_request(src, dst, body, path=path, world=world, gb=gb):
            if (src, dst) != HOP:
                return None
            envelope, bare = core.take_envelope(NLIPMessage.model_validate(body))
            set_path(envelope, path, mutate(get_path(envelope, path)))
            envelope["proof"] = core.make_proof(gb.key, gb.id, world.ids["service"].id,
                                                bare, envelope)
            return core.put_envelope(bare, envelope).to_dict()

        world.net.on_request = on_request
        await try_ask(world)
        codes = {c for e, _, c in world.refusals() if e == "service"}
        if world.service.actions or not codes or "trail_altered" in codes:
            survived.append((path, codes))
    assert survived == []


@pytest.mark.parametrize("field,value,code", [
    ("rid", "another-request", "broken_link"), ("i", 3, "broken_link"),
    ("recv_from", "alice@orga", "broken_link"), ("in_hash", "x" * 43, "broken_link"),
    ("prev", "x" * 43, "broken_link"), ("changed", False, "broken_link"),
    ("out_hash", "x" * 43, "content_mismatch"), ("out_aud", "assistant@orga", "wrong_audience"),
    ("iat", 4_000_000_000.0, "stale"), ("iat", 1.0, "stale"),
])
async def test_last_agent_signs_a_false_note(field: str, value, code: str) -> None:
    """The go-between signs, with its real key, a note that is false in one field.
    Signatures all verify; only the link rules can refuse."""
    from nlip_sdk import NLIPMessage

    world = build("full")
    gb = world.ids["gobetween"]

    def on_request(src, dst, body):
        if (src, dst) != HOP:
            return None
        envelope, bare = core.take_envelope(NLIPMessage.model_validate(body))
        note = {k: v for k, v in envelope["notes"][-1].items() if k not in ("v", "typ", "sig")}
        note[field] = value
        if field == "out_hash":
            note["changed"] = True
        envelope["notes"][-1] = gb.key.sign("note", note)
        envelope["proof"] = core.make_proof(gb.key, gb.id, world.ids["service"].id,
                                            bare, envelope)
        return core.put_envelope(bare, envelope).to_dict()

    world.net.on_request = on_request
    await try_ask(world)
    assert world.service.actions == []
    assert ("service", "server_ingress", code) in world.refusals()
