"""Freshness, with a clock the test controls.

| Replay or delay                                             | Expected  |
| ---                                                         | ---       |
| honest message delayed 50 s (window 60 s)                   | accepted  |
| honest message delayed 70 s                                 | refused   |
| first message resent at once                                | refused   |
| first message resent after the window (70 s)                | refused   |
| first message resent after the origin lifetime (400 s)      | refused   |
| request older than the origin lifetime, fresh proof         | refused   |
| credential expired                                          | refused   |
| replay memory full of live entries                          | refused (fails closed) |
| message resent after the receiving server restarts          | untested; replay memory is in process memory, so a restart inside the time window forgets it |
| two servers of one party behind a load balancer             | untested; they would not share replay memory |
"""

import pytest

from nlip_trail import core
from nlip_trail.misuse import ASK, try_ask
from nlip_trail.testbed import build


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize("delay,accepted", [(50, True), (70, False)])
async def test_delayed_honest_message(delay: float, accepted: bool) -> None:
    clock = Clock()
    world = build("full", clock=clock)

    def slow(src, dst, body):
        if (src, dst) == ("gobetween", "service"):
            clock.now += delay
        return None

    world.net.on_request = slow
    ok, _ = await try_ask(world)
    # A late reply also fails the caller's own window, so judge by the action.
    assert (len(world.service.actions) == 1) is accepted
    if not accepted:
        assert ("service", "server_ingress", "stale") in world.refusals()


@pytest.mark.parametrize("wait,code", [(0, "replayed"), (70, "stale"), (400, "stale")])
async def test_first_message_resent_later(wait: float, code: str) -> None:
    clock = Clock()
    world = build("full", clock=clock)
    await world.alice.ask(ASK)
    clock.now += wait
    response = await world.net.deliver("mallory", "assistant",
                                       world.net.sent("alice", "assistant")[0]["request"])
    assert response.status_code == 403 and len(world.service.actions) == 1
    assert world.refusals()[-1] == ("assistant", "server_ingress", code)


async def test_old_request_with_fresh_proof() -> None:
    """The go-between holds a request past its lifetime, then submits it freshly signed."""
    clock = Clock()
    world = build("full", clock=clock, origin_lifetime=300.0)

    def hold(src, dst, body):
        if (src, dst) == ("assistant", "gobetween"):
            clock.now += 301  # the go-between signs its note and proof after this
        return None

    world.net.on_request = hold
    await try_ask(world)
    assert world.service.actions == []
    assert ("gobetween", "server_ingress", "stale") in world.refusals()


async def test_expired_credential() -> None:
    clock = Clock()
    world = build("full", clock=clock)
    clock.now += 86400 + 1
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert world.refusals()[0][2] == "credential_expired"


def test_replay_memory_fails_closed() -> None:
    seen = core.SeenOnce(capacity=2)
    seen.add("a", until=100, now=0)
    seen.add("b", until=100, now=0)
    with pytest.raises(core.Refused, match="overloaded"):
        seen.add("c", until=100, now=1)
    seen.add("c", until=200, now=150)  # expired entries make room
    with pytest.raises(core.Refused, match="replayed"):
        seen.add("c", until=300, now=160)
