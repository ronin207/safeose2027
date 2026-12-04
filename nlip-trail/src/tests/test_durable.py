"""Task 3.3: refusals that must outlive a restart (nlip_trail/durable.py).

| Situation                                                              | Expected |
| ---                                                                    | --- |
| a value seen, then the memory is opened again from its file            | still refused (replayed) |
| a value past its time, memory opened again                             | forgotten, and gone from the file |
| a last line cut short by a crash                                       | ignored; earlier values kept |
| the file cannot be written                                             | the new value is refused (overloaded), nothing accepted |
| the acting service restarts with the SECOND plan's memory              | OBSERVED: a copied request is acted on a second time |
| the acting service restarts with memory on disk                        | refused (replayed), nothing acted on |
| the same, and the service's key was replaced as well                   | refused (replayed) |
"""

import copy
from pathlib import Path

import pytest

from nlip_trail import core
from nlip_trail.core import Key, Refused
from nlip_trail.durable import DurableSeenOnce, make_durable
from nlip_trail.lifecycle import Lifecycle, MemoryStore, enrol_request
from nlip_trail.misuse import ASK
from nlip_trail.testbed import build


def test_values_survive_reopening_and_expired_ones_are_dropped(tmp_path: Path) -> None:
    path = tmp_path / "seen.jsonl"
    memory = DurableSeenOnce(path, clock=lambda: 100.0)
    memory.add("kept", 500.0, 100.0)
    memory.add("short", 150.0, 100.0)
    with pytest.raises(Refused, match="replayed"):
        memory.add("kept", 500.0, 100.0)
    reopened = DurableSeenOnce(path, clock=lambda: 200.0)
    assert reopened.seen("kept") and not reopened.seen("short")
    with pytest.raises(Refused, match="replayed"):
        reopened.add("kept", 900.0, 200.0)
    assert "short" not in path.read_text()


def test_a_line_cut_short_by_a_crash_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "seen.jsonl"
    DurableSeenOnce(path, clock=lambda: 0.0).add("whole", 500.0, 0.0)
    with path.open("a") as out:
        out.write('["half", 5')
    reopened = DurableSeenOnce(path, clock=lambda: 1.0)
    assert reopened.seen("whole") and not reopened.seen("half")


def test_a_value_that_cannot_be_stored_is_refused(tmp_path: Path) -> None:
    memory = DurableSeenOnce(tmp_path / "seen.jsonl", clock=lambda: 0.0)
    memory._file.close()  # noqa: SLF001  the disk has gone away
    with pytest.raises(Refused, match="overloaded"):
        memory.add("lost", 500.0, 0.0)
    assert not memory.seen("lost")


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def restart(trail, directory: Path | None) -> None:
    """What a restart does to a receiver's replay memory."""
    if directory is None:
        trail._jti, trail._rid = core.SeenOnce(), core.SeenOnce()  # noqa: SLF001
    else:
        make_durable(trail, directory)


@pytest.mark.parametrize("durable,new_key", [(False, False), (True, False), (True, True)])
async def test_copied_request_after_the_service_restarts(tmp_path: Path, durable: bool,
                                                        new_key: bool) -> None:
    clock = Clock()
    world = build("full", login=True, clock=clock)
    directory = tmp_path / "replay" if durable else None
    if durable:
        make_durable(world.service.trail, directory)
    await world.alice.ask(ASK)
    copied = copy.deepcopy(world.net.sent("gobetween", "service")[0]["request"])
    if new_key:
        cycle = Lifecycle("orgb", world.anchors["orgb"], MemoryStore(world.logins["orgb"]),
                          clock=clock)
        key = Key()
        cred = cycle.enrol(enrol_request(key, "service@orgb", cycle.recover("service@orgb"),
                                         now=clock()))
        world.ids["service"].key, world.ids["service"].cred = key, cred
        world.service.trail.key, world.service.trail.cred = key, cred
    restart(world.service.trail, directory)
    reply = await world.net.deliver("gobetween", "service", copied)
    if durable:
        assert reply.status_code == 403 and "replayed" in reply.text
        assert len(world.service.actions) == 1
    else:
        # The second plan as built: memory is in the process, so a restart forgets it.
        assert reply.status_code == 200 and len(world.service.actions) == 2
