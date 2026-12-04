"""The misuse table: every case against every configuration, compared with the
prediction frozen in nlip_trail.misuse.EXPECTED. See that module for what the
columns and outcomes mean and for why most cells are true by construction."""

import pytest

from nlip_trail.misuse import CASES, CONFIGS, EXPECTED, FULL_REASON, run_case
from nlip_trail.testbed import build


@pytest.mark.parametrize("config", CONFIGS)
@pytest.mark.parametrize("name", list(CASES))
async def test_case(name: str, config: str) -> None:
    worlds: list = []
    observed = await run_case(name, config, worlds)
    assert observed == EXPECTED[name][CONFIGS.index(config)]
    if config == "full" and name in FULL_REASON:
        codes = {code for _, _, code in worlds[0].refusals()}
        assert FULL_REASON[name] in codes, codes


@pytest.mark.parametrize("config", CONFIGS)
async def test_honest_two_turns_are_accepted(config: str) -> None:
    world = build({"shipped": None}.get(config, config))
    first, report = await world.alice.ask("Order 2 boxes of A4 paper for the Tokyo office.")
    second, _ = await world.alice.ask("Also add one stapler.")
    assert "A4 paper" in first and "stapler" in second
    assert len(world.service.actions) == 2 and world.refusals() == []
    if config == "full":
        assert report["path"] == ["alice@orga", "assistant@orga", "gobetween@orgb",
                                  "service@orgb"]
        assert report["changed_by"] == ["assistant@orga", "gobetween@orgb"]
        record = world.service.actions[0]
        # The service acted on the rewritten text and still holds the user's exact words.
        assert record["user_said"] == "Order 2 boxes of A4 paper for the Tokyo office."
        assert record["acted_on"] != record["user_said"]


async def test_honest_agent_signs_one_onward_request_per_request() -> None:
    """Requests that split across several agents are not supported: the second
    onward request for the same incoming request is refused by the agent's own hook."""
    from nlip_sdk import NLIPMessage

    world = build("full")
    original = world.assistant.forward

    async def forward_twice(outgoing, session):
        await original(outgoing, session)
        try:
            return await original(outgoing + " (again)", session)
        except Exception:
            return NLIPMessage.text("second onward request refused")

    world.assistant.forward = forward_twice
    reply, _ = await world.alice.ask("Order 2 boxes of A4 paper for the Tokyo office.")
    assert reply == "second onward request refused"
    assert len(world.service.actions) == 1
    assert ("assistant", "client_egress", "already_forwarded") in world.refusals()


async def test_report_says_when_the_reply_was_reworded() -> None:
    world = build("full")
    _, report = await world.alice.ask("Order 2 boxes of A4 paper for the Tokyo office.")
    assert report["reply_unchanged"] is True

    world = build("full")
    original = world.gobetween.forward

    async def reword(outgoing, session):
        from nlip_sdk import NLIPMessage
        reply = await original(outgoing, session)
        return NLIPMessage.text("All done! " + (reply.extract_text(language=None) or ""))

    world.gobetween.forward = reword
    reply, report = await world.alice.ask("Order 2 boxes of A4 paper for the Tokyo office.")
    assert reply.startswith("All done!") and report["reply_unchanged"] is False
