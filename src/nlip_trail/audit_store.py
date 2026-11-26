"""Durable evidence at the existing hooks (memo: later behaviour checks).

Files are local evidence, not trust roots. The offline verifier requires the
auditor's own anchors and rules. Private disclosures stay in a separate file.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from . import core


def atomic_json(path: Path, value: dict, *, replace: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".audit-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            # Atomic exclusive publication: even another process cannot replace
            # a retained request between our existence check and this write.
            os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class AuditStore:
    """One directory per party; one atomically replaced record per request."""

    def __init__(self, directory: Path, *, plan: int):
        self.directory, self.plan = Path(directory), plan

    def path(self, rid: str, private: bool = False) -> Path:
        return self.directory / (core.digest({"rid": rid}) + (".private" if private else "") + ".json")

    def __call__(self, event: str, payload: dict) -> None:
        origin = payload.get("origin")
        rid = payload.get("rid") or (origin or {}).get("rid")
        if rid is None:
            return  # hop-only/legacy traffic has no attributable origin
        path = self.path(rid)
        if event == "service_replied":
            record = json.loads(path.read_text())
            receipt = payload["receipt"]
            if (record["receipt"] is not None or receipt["rid"] != rid
                    or receipt["origin_hash"] != core.digest(record["origin"])
                    or receipt["n_notes"] != len(record["notes"])
                    or receipt["trail_hash"] != core.digest([core.digest(n) for n in record["notes"]])):
                raise ValueError("receipt does not complete the retained request")
            record["receipt"] = receipt
            record["contents"].append({"by": receipt["service"], "kid": receipt["kid"],
                                       "in": receipt["acted"], "out": payload["result"]})
        else:
            if path.exists():
                raise ValueError("request identifier already has retained evidence")
            record = {"v": 1, "kind": "nlip-audit", "plan": self.plan,
                      "origin": origin, "notes": payload.get("notes", []),
                      "receipt": payload.get("receipt"), "creds": payload.get("creds", []),
                      "statuses": payload.get("statuses", []),
                      "acceptance": payload.get("acceptance"),
                      "contents": payload.get("contents", []),
                      "cancellation_required": payload.get("cancellation_required", False)}
        private = payload.get("private")
        if private:
            private_path = self.path(rid, True)
            value = {"v": 1, "kind": "nlip-audit-private", "rid": rid, **private}
            if private_path.exists():
                if json.loads(private_path.read_text()) != value:
                    raise ValueError("private evidence already retained for another request")
            else:
                atomic_json(private_path, value, replace=False)
        atomic_json(path, record, replace=(event == "service_replied"))
