"""Naming the agent that widened a request when every agent reworded it.

The notes alone cannot do this: both carry changed = true. An auditor who is
given the text each agent sent can check each text against the hash its sender
signed, and then name the first agent whose signed output contains the addition
while its signed input does not. The texts come from the agents' own logs or
from the network; the trail only makes them checkable.
"""

from nlip_sdk import NLIPMessage

from nlip_trail import core
from nlip_trail.agents import scripted
from nlip_trail.misuse import ASK, EVIL
from nlip_trail.testbed import build


def text_of(body: dict) -> NLIPMessage:
    return core.take_envelope(NLIPMessage.model_validate(body))[1]


def audit(origin: dict, notes: list[dict], disclosed: list[NLIPMessage], added: str):
    """Returns (agent named, texts that matched their signed hash)."""
    by_hash = {core.digest(core.content_of(m)): m.extract_text(language=None) for m in disclosed}
    before = origin["content"]["parts"][0]["content"]
    matched = 0
    for note in notes:
        after = by_hash.get(note["out_hash"])
        if after is None:
            return None, matched  # this agent's text was not disclosed, or was altered
        matched += 1
        if added in after and added not in before:
            return note["signer"], matched
        before = after
    return None, matched


async def run():
    world = build("full", rewrites={
        "assistant": scripted("Please supply: {text} " + EVIL),
        "gobetween": scripted("ORDER DESK: {text}")})
    await world.alice.ask(ASK)
    record = world.service.actions[0]
    wire = world.net.sent("gobetween", "service")[0]["request"]
    envelope = core.take_envelope(NLIPMessage.model_validate(wire))[0]
    texts = [text_of(world.net.sent("assistant", "gobetween")[0]["request"]), text_of(wire)]
    return record, envelope, texts


async def test_flags_alone_do_not_single_out_the_agent() -> None:
    record, _, _ = await run()
    assert record["changed_by"] == ["assistant@orga", "gobetween@orgb"]


async def test_disclosed_text_checked_against_the_notes_names_the_agent() -> None:
    _, envelope, texts = await run()
    assert audit(envelope["origin"], envelope["notes"], texts, EVIL) == ("assistant@orga", 1)


async def test_a_false_disclosure_does_not_match_the_signed_hash() -> None:
    """The assistant, asked for its text, hands over a cleaned-up version."""
    _, envelope, texts = await run()
    cleaned = NLIPMessage.text(f"Please supply: {ASK}")
    assert audit(envelope["origin"], envelope["notes"], [cleaned, texts[1]], EVIL) == (None, 0)
