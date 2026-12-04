"""Second plan: the misuse table with login servers, the two comparison designs,
and the cases where an organisation's login server colludes with its own agent.
Predictions and column meanings are in nlip_trail.misuse (EXPECTED2, EXPECTED_K)."""

import pytest

from nlip_trail.misuse import (CONFIGS2, CONFIGS_K, EXPECTED2, EXPECTED_K, run_case,
                               run_case_k)
from nlip_trail.testbed import build

# Why a cell is refused, for the cells that separate the designs.
REASONS = {
    ("05_note_removed_to_hide_an_agent", "actor+origin"): "broken_link",
    ("05_note_removed_to_hide_an_agent", "full"): "broken_link",
    ("06b_agent_resubmits_same_request", "actor"): "replayed",
    ("09_revoked_neighbour_keeps_sending", "hop"): "credential_revoked",
    ("09b_revoked_agent_further_back", "hop"): "credential_revoked",
    ("09c_agent_revoked_while_request_in_flight", "full"): "credential_revoked",
    ("16_captured_request_sent_on_by_another", "actor"): "wrong_sender",
    ("16_captured_request_sent_on_by_another", "full"): "wrong_sender",
}
REASONS_K = {
    ("K1_login_server_invents_a_users_request", "actor+origin"): "no_origin",
    ("K2_hide_an_agent_of_another_organisation", "full"): "broken_link",
    ("K3_resubmit_with_fresh_tokens", "actor+origin"): "replayed",
    ("K4_captured_request_with_a_minted_token", "actor+origin"): "broken_link",
    ("K4_captured_request_with_a_minted_token", "full"): "wrong_sender",
}


@pytest.mark.parametrize("config", CONFIGS2)
@pytest.mark.parametrize("name", list(EXPECTED2))
async def test_case_with_login_servers(name: str, config: str) -> None:
    worlds: list = []
    observed = await run_case(name, config, worlds, login=True)
    assert observed == EXPECTED2[name][CONFIGS2.index(config)]
    if (name, config) in REASONS:
        assert REASONS[(name, config)] in {c for _, _, c in worlds[0].refusals()}


@pytest.mark.parametrize("config", CONFIGS_K)
@pytest.mark.parametrize("name", list(EXPECTED_K))
async def test_case_with_a_dishonest_organisation(name: str, config: str) -> None:
    worlds: list = []
    observed = await run_case_k(name, config, worlds)
    assert observed == EXPECTED_K[name][CONFIGS_K.index(config)]
    if (name, config) in REASONS_K:
        assert REASONS_K[(name, config)] in {c for _, _, c in worlds[0].refusals()}


@pytest.mark.parametrize("mode", ["hop", "origin", "full", "actor", "actor+origin"])
@pytest.mark.parametrize("broker", [False, True])
async def test_honest_two_turns_with_login_servers(mode: str, broker: bool) -> None:
    world = build(mode, login=True, broker=broker)
    first, report = await world.alice.ask("Order 2 boxes of A4 paper for the Tokyo office.")
    second, _ = await world.alice.ask("Also add one stapler.")
    assert "A4 paper" in first and "stapler" in second
    assert len(world.service.actions) == 2 and world.refusals() == []
    if mode in ("full", "actor", "actor+origin"):
        middle = ["assistant@orga", *(["broker@orgc"] if broker else []), "gobetween@orgb"]
        assert report["path"] == ["alice@orga", *middle, "service@orgb"]


async def test_reply_substitution_cases_match_their_predictions() -> None:
    """15b and 15c (nlip_trail/misuse.py). 15b is refused by the audience check,
    not by the reply-to-request tie; 15c is the case that reaches the tie."""
    from nlip_trail.misuse import (CONFIGS_15B, CONFIGS_15C, EXPECTED_15B, EXPECTED_15C,
                                   REASON_15C, run_15b, run_15c)
    row, codes = await run_15b()
    assert row == EXPECTED_15B
    for config, outcome, seen in zip(CONFIGS_15B, row, codes):
        if outcome == "REFUSED":
            assert "wrong_audience" in seen and "wrong_reply" not in seen
    row, codes = await run_15c()
    assert row == EXPECTED_15C
    for config, outcome, seen in zip(CONFIGS_15C, row, codes):
        # ``seen`` is Alice's refusals in order: the withheld first reply, then,
        # only if the substituted reply was refused, that refusal.
        if outcome == "REFUSED":
            assert seen[1:] == [REASON_15C[config]], config
        elif config != "shipped" and config != "bearer":
            assert len(seen) == 1, config
