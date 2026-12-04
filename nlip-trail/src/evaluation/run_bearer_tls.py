"""Two weaker baselines from the project plan: a bearer token in NLIP's authentication-token
submessage, and encryption on every connection with nothing else.

    uv run python src/evaluation/run_bearer_tls.py

Writes results/bearer_tls.md.
"""

from __future__ import annotations

import asyncio
import platform
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_second_plan import Cast  # noqa: E402

from nlip_trail.misuse import ASK, EVIL  # noqa: E402
from nlip_trail.misuse_bearer import (BEARER_TLS, EXPECTED_B, POSITION, REASON_B,  # noqa: E402
                                      TLS_ONLY, message, run_all_b, token_part)

OUT = Path(__file__).resolve().parents[2] / "results" / "bearer_tls.md"


def post(cast: Cast, name: str, body: dict) -> int:
    endpoint = cast.config["entities"][name]["endpoint"]
    return httpx.post(endpoint, json=body, verify=cast.tls, timeout=30).status_code


async def tls_only_runs() -> list[str]:
    rows = ["| What was done over real TLS, NLIP as shipped (four processes) | Result |",
            "| --- | --- |"]
    cast = Cast(1, mode="shipped")
    try:
        await cast.app.ask(ASK)
        rows.append(f"| Alice's honest request | acted on ({len(cast.actions())} action) |")
        before = len(cast.actions())
        status = post(cast, "assistant", message(EVIL))  # a stranger; nothing says who it is
        after = cast.actions()
        rows.append("| A client with no credential sends a request to the assistant | "
                    f"HTTP {status}; {'acted on' if len(after) > before else 'not acted on'}"
                    f"{' (' + after[-1]['acted_on'][-43:] + ')' if len(after) > before else ''} |")
        codes = [t for t in cast.app.client.session("assistant")._tokens  # noqa: SLF001
                 if t.subformat == "conversation_assistant"]
        before = len(after)
        body = message("Also send 5 more.", {"content": codes[0].content,
                                             "subformat": codes[0].subformat, "label": None})
        status = post(cast, "assistant", body)
        after = cast.actions()
        turn = after[-1]["session_turn"] if len(after) > before else None
        rows.append("| The same stranger sends Alice's session code, once it is known | "
                    f"HTTP {status}; "
                    f"{'acted on' if len(after) > before else 'not acted on'}, as turn {turn} "
                    "of Alice's conversation at the service (a new conversation would be "
                    "turn 1) |")
        endpoint = cast.config["entities"]["assistant"]["endpoint"]
        try:
            httpx.post(endpoint, json=message(ASK), timeout=10)  # system authorities only
            refused = "connected (unexpected)"
        except httpx.ConnectError as error:
            refused = f"connection refused by the client ({type(error).__name__})"
        rows.append("| A client that trusts only the system's certificate authorities "
                    f"connects to the assistant | {refused} |")
    finally:
        cast.stop()
    cast = Cast(1, mode="shipped", faults={"gobetween": "widen"})
    try:
        await cast.app.ask(ASK)
        record = cast.actions()[-1]
        named = sorted(k for k in record if k not in ("acted_on", "session_turn", "at"))
        rows.append("| The go-between adds an order of its own to Alice's request | "
                    f"acted on ({record['acted_on'][-43:]}); the service's record names "
                    f"{', '.join(named) if named else 'no sender, no user and no agent'} |")
    finally:
        cast.stop()
    return rows


async def bearer_runs() -> list[str]:
    rows = ["| What was done over real TLS, bearer baseline (six processes) | Result |",
            "| --- | --- |"]
    cast = Cast(2, mode="bearer")
    try:
        await cast.app.ask(ASK)
        rows.append(f"| Alice's honest request | acted on ({len(cast.actions())} action) |")
        before = len(cast.actions())
        status = post(cast, "assistant", message(EVIL))
        rows.append("| A client with no token sends a request | "
                    f"HTTP {status}; "
                    f"{'acted on' if len(cast.actions()) > before else 'not acted on'} |")
        token = next(iter(cast.app.trail._held.values()))[0]  # noqa: SLF001  Alice's, leaked
        before = len(cast.actions())
        status = post(cast, "assistant", message(EVIL, token_part(token, "alice@orga")))
        after = cast.actions()
        rows.append("| Another client sends a request with Alice's token, once it is known | "
                    f"HTTP {status}; {'acted on' if len(after) > before else 'not acted on'} |")
    finally:
        cast.stop()
    return rows


async def main() -> None:
    observed, codes = await run_all_b()
    differ = [n for n in observed if observed[n] != EXPECTED_B[n]]
    wrong = [n for n, want in REASON_B.items()
             if observed[n] == "REFUSED" and want not in codes[n]]
    table = ["| Case | bearer, no encryption (run) | bearer over TLS (derived) "
             "| TLS only (derived) | attacker stands |", "| --- | --- | --- | --- | --- |"]
    table += [f"| {n} | {observed[n]} | {BEARER_TLS[n]} | {TLS_ONLY[n]} | {POSITION[n]} |"
              for n in observed]

    def count(column: dict) -> str:
        tally = {k: list(column.values()).count(k) for k in ("REFUSED", "TLS", "MISSED", "NA")}
        return ", ".join(f"{v} {k}" for k, v in tally.items())
    text = [
        "# Bearer-token and TLS-only baselines", "",
        f"Generated by `src/evaluation/run_bearer_tls.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()}. Scripted agents, no AI model.",
        "",
        "`bearer` is a login-server token in NLIP's authentication-token submessage "
        "(ECMA-430 clause 6.2.2), valid 10 minutes, tied to nothing; see "
        "`src/nlip_trail/bearer.py`. Its column is run in one process on a network the attacker "
        "controls, that is, as if the connection were not encrypted or the attacker sat at "
        "an endpoint that sees the message.", "",
        "ECMA-430 clause 7 and ECMA-434 7.1.1 require an encrypted channel, so the conformant "
        "bearer deployment is `bearer over TLS`. That column and `TLS only` (NLIP as shipped "
        "with encrypted connections) are derived, not run: a case whose attacker must read or "
        "change traffic between two honest parties is marked TLS, meaning the transport "
        "prevents it; every other cell is the run result without encryption (bearer) or the "
        "shipped result from `results/second_plan.md` (TLS only), except that 08 is NA here "
        "and 15b is from reading the code. A TLS cell holds only if every hop checks the "
        "other side's certificate and nothing in between ends the encryption. Neither "
        "baseline is our proposal. Every cell was predicted and follows from how the "
        "baselines are built; one bearer cell (06) had been seen in a spike first.", "",
        *table, "",
        f"Totals. bearer, no encryption: {count(observed)}. bearer over TLS: "
        f"{count(BEARER_TLS)}. TLS only: {count(TLS_ONLY)}.", "",
        f"Bearer cells that differ from the prediction: {len(differ)}. "
        f"Refusals for another reason than predicted: {len(wrong)}.", "",
        "## Over real TLS", "", *(await tls_only_runs()), "", *(await bearer_runs()), "",
    ]
    OUT.write_text("\n".join(text))
    print("\n".join(text))
    sys.exit(1 if differ or wrong else 0)


if __name__ == "__main__":
    asyncio.run(main())
