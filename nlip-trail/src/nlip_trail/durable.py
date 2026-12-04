"""Replay memory that survives a restart (third plan, task 3.3).

``core.SeenOnce`` lives in the process: a restarted receiver has forgotten every
message and request id it refused to see twice. Task 3.3 asks that a fresh key
"does not erase its earlier refusals", and a recovery usually comes with a
restart, so the memory is written to a file here.

Each accepted value is appended and synced to disk before ``add`` returns. If
the file cannot be written the value is refused (fails closed). On start the
file is read back; values past their time are dropped and the file is rewritten.
The memory is keyed by message id and request id, never by anyone's key.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable

from .core import Refused, SeenOnce


class DurableSeenOnce(SeenOnce):
    def __init__(self, path: Path, capacity: int = 100_000,
                 clock: Callable[[], float] = time.time) -> None:
        super().__init__(capacity)
        self.path = Path(path)
        now = clock()
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                try:
                    value, until = json.loads(line)
                except ValueError:
                    continue  # a line cut short by a crash; the value was never acknowledged
                if until > now:
                    self._until[value] = until
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        with temporary.open("w") as out:
            for value, until in self._until.items():
                out.write(json.dumps([value, until]) + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, self.path)
        self._file = self.path.open("a")

    def add(self, value: str, until: float, now: float) -> None:
        if value in self._until:
            raise Refused("replayed")
        try:
            self._file.write(json.dumps([value, until]) + "\n")
            self._file.flush()
            os.fsync(self._file.fileno())
        except (OSError, ValueError) as error:
            raise Refused("overloaded", "replay memory could not be stored") from error
        super().add(value, until, now)


def make_durable(trail: object, directory: Path) -> None:
    """Give a party's extension replay memory kept under ``directory``."""
    directory.mkdir(parents=True, exist_ok=True)
    clock = getattr(trail, "clock", time.time)
    trail._jti = DurableSeenOnce(directory / "messages.jsonl", clock=clock)  # type: ignore[attr-defined]  # noqa: SLF001
    trail._rid = DurableSeenOnce(directory / "requests.jsonl", clock=clock)  # type: ignore[attr-defined]  # noqa: SLF001
