"""The guidelines baseline's refusals as separate processes over TLS.

    uv run python src/evaluation/run_baseline_tls.py

Until now the baseline's refusals were tested in one process only; over TLS
only honest requests had been sent. This sends, from a script acting as a
client, requests the baseline should refuse, to real servers. Writes
results/baseline_tls.md. Scripted agents, no AI model.

Predictions, written on 20 November 2026 before the first run: every row is
refused with the code shown in WANT and nothing is acted on; the honest request
before and after is acted on.

Not covered here: the session takeover, which needs a second enrolled user that
the networked demo does not provision, and anything altered on the wire, which
TLS prevents.
"""

from __future__ import annotations

import asyncio
import platform
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_second_plan import Cast  # noqa: E402

from nlip_trail import wire  # noqa: E402
from nlip_trail.core import Key  # noqa: E402
from nlip_trail.misuse import ASK, EVIL  # noqa: E402
from nlip_trail.misuse_bearer import message  # noqa: E402
from nlip_trail.misuse_wire import forged_token  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results" / "baseline_tls.md"
WANT = {
    "A request with no credentials": "no_token",
    "Alice's own request sent a second time, with its headers": "replayed",
    "Alice's token used with another key": "wrong_sender",
    "A token signed by the attacker's own key": "bad_signature",
    "Alice's signed request with its text changed": "message_altered",
    "Alice's request for the assistant sent to the go-between": "wrong_audience",
    "An honest request after the go-between's key is revoked": "credential_revoked",
}


class Holder:  # forged_token only needs a clock
    def __init__(self, clock) -> None:
        self.wires = {"service": type("C", (), {"clock": staticmethod(clock)})}


async def run(mode: str) -> list[str]:
    cast = Cast(2, mode=mode)
    rows = []
    try:
        alice = cast.app.wire
        url = {name: cast.config["entities"][name]["endpoint"]
               for name in ("assistant", "gobetween")}

        def send(target: str, body: dict, headers: dict) -> tuple[int, str]:
            reply = httpx.post(url[target], content=wire.encode(body), verify=cast.tls,
                               timeout=30, headers={"content-type": "application/json",
                                                    **headers})
            return reply.status_code, reply.text

        def record(label: str, result: tuple[int, str], before: int) -> None:
            status, text = result
            acted = len(cast.actions()) - before
            shown = WANT[label] if WANT[label] in text else text[:60].replace("|", " ")
            rows.append(f"| {label} | HTTP {status}, {shown} "
                        f"| {'yes' if WANT[label] in text else 'NO'} "
                        f"| {'none' if acted == 0 else str(acted) + ' ACTED ON'} |")

        await cast.app.ask(ASK)
        honest_before = len(cast.actions())
        token = await alice.token_for("assistant@orga", None)
        other = Key()
        body = message(EVIL)
        n = len(cast.actions())
        record("A request with no credentials", send("assistant", body, {}), n)
        headers = alice.headers(token, url["assistant"], wire.encode(message(ASK + " again")))
        first = send("assistant", message(ASK + " again"), headers)
        n = len(cast.actions())
        record("Alice's own request sent a second time, with its headers",
               send("assistant", message(ASK + " again"), headers), n)
        record("Alice's token used with another key",
               send("assistant", body, alice.headers(token, url["assistant"],
                                                     wire.encode(body), key=other)), n)
        forged = forged_token(Holder(time.time), other, iss="orga", sub="alice@orga",
                              aud="assistant@orga")
        record("A token signed by the attacker's own key",
               send("assistant", body, alice.headers(forged, url["assistant"],
                                                     wire.encode(body), key=other)), n)
        signed = alice.headers(token, url["assistant"], wire.encode(message(ASK + " third")))
        record("Alice's signed request with its text changed",
               send("assistant", message(EVIL), signed), n)
        fresh = alice.headers(token, url["assistant"], wire.encode(message(ASK + " fourth")))
        record("Alice's request for the assistant sent to the go-between",
               send("gobetween", message(ASK + " fourth"), fresh), n)
        subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "revoke", str(cast.state),
                        "gobetween"], check=True, stdout=subprocess.DEVNULL)
        n = len(cast.actions())
        try:
            await cast.app.ask(ASK + " after revocation")
            result = (200, "")
        except Exception as error:
            result = (getattr(getattr(error, "response", None), "status_code", 0),
                      getattr(getattr(error, "response", None), "text", "") or str(error))
        record("An honest request after the go-between's key is revoked", result, n)
        rows.insert(0, f"| Honest requests before any of the above (2 sent) | HTTP 200 and "
                       f"{first[0]} | | {honest_before + 1 if first[0] == 200 else honest_before}"
                       " acted on |")
    finally:
        cast.stop()
    return rows


async def main() -> None:
    text = ["# The guidelines baseline's refusals over TLS", "",
            f"Generated by `src/evaluation/run_baseline_tls.py` on {time.strftime('%Y-%m-%d')}, "
            f"Python {platform.python_version()}, {platform.machine()}. Six processes over TLS "
            "on one machine, scripted agents. A script acting as a client sends each request "
            "to the real servers. Predictions are in the script's header. Not covered: the "
            "session takeover (the networked demo has no second user) and changes on the "
            "wire, which TLS prevents.", ""]
    bad = 0
    for mode, name in (("wire+bind", "DPoP + detached JWS"), ("wire9421", "DPoP + RFC 9421")):
        rows = await run(mode)
        bad += sum(" NO " in row or "ACTED ON" in row for row in rows[1:])
        text += [f"## {name}", "",
                 "| What was sent | Answer | Predicted reason seen | Actions it caused |",
                 "| --- | --- | --- | --- |", *rows, ""]
    text += [f"Rows that differ from the prediction: {bad}.", ""]
    OUT.write_text("\n".join(text))
    print("\n".join(text))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    asyncio.run(main())
