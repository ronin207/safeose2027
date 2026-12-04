"""Situations where the comparison design (login-server tokens) may do better
than the trail. Cancellation check off in both, so only the designs differ.

Written before running:

| Situation, after one earlier request                         | full                     | actor / actor+origin |
| ---                                                          | ---                      | ---                  |
| go-between revoked, next request at once                     | acted on (until 10 s)    | refused at once: a revoked agent gets no token |
| every login server unreachable, next request at once         | acted on (until 10 s)    | refused at once: no token without the login server |
"""

import pytest

from nlip_trail.misuse import ASK, try_ask
from nlip_trail.testbed import build


@pytest.mark.parametrize("mode,acted", [("full", True), ("actor", False), ("actor+origin", False)])
@pytest.mark.parametrize("situation", ["revoked", "unreachable"])
async def test_next_request_after_a_change(situation: str, mode: str, acted: bool) -> None:
    world = build(mode, login=True, cancel_check=False)
    await world.alice.ask(ASK)
    if situation == "revoked":
        world.logins["orgb"].revoke(world.ids["gobetween"].key.kid)
    else:
        world.loginnet.down.update(world.logins)
    await try_ask(world, "Also add one stapler.")
    assert (len(world.service.actions) == 2) is acted
