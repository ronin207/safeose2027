"""The bearer-token baseline (nlip_trail/bearer.py) and the derived TLS-only column.
Comparison designs: these tests check they are built as described."""

import pytest

from nlip_trail.misuse import ASK
from nlip_trail.misuse_bearer import (CASES_B, EXPECTED_B, POSITION, REASON_B, SHIPPED,
                                      TLS_ONLY, run_case_b)
from nlip_trail.testbed import build


@pytest.mark.parametrize("case", list(CASES_B))
async def test_cell_matches_prediction(case: str) -> None:
    worlds: list = []
    outcome = await run_case_b(case, worlds)
    assert outcome == EXPECTED_B[case]
    if outcome == "REFUSED":
        assert REASON_B[case] in {code for _, _, code in worlds[0].refusals()}


async def test_token_is_in_the_message_and_returned() -> None:
    world = build("bearer")
    await world.alice.ask(ASK)
    entry = world.net.sent("gobetween", "service")[0]
    assert entry["headers"] == {}
    sent = [p for p in entry["request"]["submessages"] if p["subformat"] == "authentication"]
    back = [p for p in entry["response"]["submessages"] if p["subformat"] == "authentication"]
    assert len(sent) == 1 and back[0]["content"] == sent[0]["content"]  # ECMA-430 6.2
    assert world.service.actions[0]["sender"] == "gobetween@orgb"
    assert "user" not in world.service.actions[0]


def test_tls_only_column_is_derived_from_position() -> None:
    for case, where in POSITION.items():
        if SHIPPED[case] == "NA":
            assert TLS_ONLY[case] == "NA"
        elif where == "wire":
            assert TLS_ONLY[case] == "TLS"
        else:
            assert TLS_ONLY[case] == SHIPPED[case]


@pytest.mark.parametrize("mode", ["bearer", "wire+bind"])
async def test_honest_request_after_the_token_expired(mode: str) -> None:
    import time
    now = [time.time()]
    world = build(mode, clock=lambda: now[0])
    await world.alice.ask(ASK)
    now[0] += 700.0  # tokens live 600 s
    await world.alice.ask("Also add one stapler.")
    assert len(world.service.actions) == 2 and world.refusals() == []
