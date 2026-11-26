"""The guidelines baseline (src/nlip_trail/wire.py): misuse cases, login-server calls,
and time per request over TLS beside our full design.

    uv run python src/evaluation/run_guidelines.py

Writes results/guidelines.md. Nothing else should run on the machine meanwhile.
"""

from __future__ import annotations

import asyncio
import platform
import statistics
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_second_plan import Cast, timed  # noqa: E402

from nlip_trail import wire  # noqa: E402
from nlip_trail.misuse import ASK, render  # noqa: E402
from nlip_trail.misuse_wire import CONFIGS_W, EXPECTED_W, reason_for, run_all_w  # noqa: E402
from nlip_trail.testbed import build  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "results" / "guidelines.md"


async def calls() -> list[str]:
    rows = ["| Configuration | Login-server calls, first request | per later request "
            "| of which token requests |", "| --- | --- | --- | --- |"]
    for mode, options in (("full", {"cancel_check": False}), ("full", {"cancel_check": True}),
                          ("wire+bind", {}), ("wire9421", {}), ("wire", {})):
        world = build(mode, login=True, **options)
        servers = world.logins.values()
        await world.alice.ask(f"{ASK} #0")
        first = sum(len(s.calls) for s in servers)
        await world.alice.ask(f"{ASK} #1")
        before = {s.org: len(s.calls) for s in servers}
        for index in range(20):
            await world.alice.ask(f"{ASK} #{index + 2}")
        later = sum(len(s.calls) - before[s.org] for s in servers) / 20
        tokens = sum(s.calls[before[s.org]:].count("token") for s in servers) / 20
        label = mode + (", cancellation check on" if options.get("cancel_check") else
                        ", cancellation check off" if mode == "full" else "")
        rows.append(f"| {label} | {first} | {later:.1f} | {tokens:.1f} |")
    return rows


async def revocation() -> list[str]:
    rows = ["| Situation (after one earlier request) | full, check off | wire+bind |",
            "| --- | --- | --- |"]
    situations = {
        "go-between revoked at its login server, next request at once":
            lambda w: w.logins["orgb"].revoke(w.ids["gobetween"].key.kid),
        "Alice revoked at her login server, next request at once":
            lambda w: w.logins["orga"].revoke(w.ids["alice"].key.kid),
        "every login server unreachable, next request at once":
            lambda w: w.loginnet.down.update(w.logins),
    }
    for label, change in situations.items():
        cells = []
        for mode, options in (("full", {"cancel_check": False}), ("wire+bind", {})):
            world = build(mode, login=True, **options)
            await world.alice.ask(f"{ASK} #first")
            change(world)
            try:
                await world.alice.ask(f"{ASK} #second")
            except Exception:
                pass
            cells.append("acted on" if len(world.service.actions) == 2 else "refused")
        rows.append(f"| {label} | " + " | ".join(cells) + " |")
    return rows


RUNS = 5


async def over_tls() -> list[str]:
    runs = [await one_tls_run() for _ in range(RUNS)]

    def ms(index: int) -> str:
        medians = [statistics.median(run[index]) * 1000 for run in runs]
        return f"{statistics.median(medians):.1f} ms ({min(medians):.1f} to {max(medians):.1f})"

    acted = sum(run[4] for run in runs)
    return [f"| Measure (scripted agents, six processes over TLS, one machine; {RUNS} runs of "
            "40 requests, each run with freshly started servers) | Median of run medians "
            "(lowest to highest run median) |", "| --- | --- |",
            f"| Request, our full design (login servers, status remembered 10 s, "
            f"cancellation check on) | {ms(0)} |",
            f"| Request, guidelines baseline with detached JWS (wire+bind) | {ms(1)} |",
            f"| Request, guidelines baseline with RFC 9421 (wire9421) | {ms(2)} |",
            f"| One token request to the login server, connection reused | {ms(3)} |",
            "", f"The two baselines' services acted on {acted} of {84 * RUNS} honest requests "
            "over TLS. No refusal was tested over TLS for the baselines."]


async def one_tls_run() -> tuple[list[float], list[float], list[float], list[float], int]:
    ours, theirs, third = Cast(2), Cast(2, mode="wire+bind"), Cast(2, mode="wire9421")
    try:
        for cast in (ours, theirs, third):
            await timed(cast.app, "warm up")
            await timed(cast.app, "warm up again")
        one, two, three = [], [], []
        pairs = [(ours, one), (theirs, two), (third, three)]
        for index in range(40):  # rotate the order so drift affects all three
            for cast, bucket in pairs[index % 3:] + pairs[:index % 3]:
                bucket.append(await timed(cast.app, f"{ASK} #{index}"))
        acted = len(theirs.actions()) + len(third.actions())
        key = theirs.app.wire.key
        address = theirs.config["logins"]["orga"]["address"]
        token = []
        with httpx.Client(verify=theirs.tls, timeout=5) as client:
            for _ in range(40):
                proof = wire.dpop_make(key, "POST", wire.login_url("orga"), time.time())
                started = time.perf_counter()
                reply = client.post(f"{address}/nlip-trail/token", json={
                    "dpop": proof, "audience": "assistant@orga", "subject_token": None})
                token.append(time.perf_counter() - started)
                reply.raise_for_status()
    finally:
        ours.stop()
        theirs.stop()
        third.stop()
    return one, two, three, token, acted


async def main() -> None:
    observed, codes = await run_all_w()
    wrong = [f"{case} [{config}]: wanted {reason_for(case, config)}, saw {sorted(seen)}"
             for case in observed
             for config, outcome, seen in zip(CONFIGS_W, observed[case], codes[case])
             if outcome == "REFUSED" and reason_for(case, config) not in seen]
    differ = sum(a != b for case in observed for a, b in zip(observed[case], EXPECTED_W[case]))
    text = [
        "# Guidelines baseline results", "",
        f"Generated by `src/evaluation/run_guidelines.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()}. No AI model.", "",
        "`wire+bind` is our selected authentication and signed-log profile of NLIP's "
        "guidelines at commit 3ea9103, not full conformance or a vendor implementation. "
        "It uses DPoP/token exchange with validated act plus azp/client_id, detached JWS "
        "with explicit nbf/exp, replay memory and sender-bound conversation tokens. "
        "`wire` omits conversation binding; `wire9421` uses RFC 9421 signatures instead. "
        "The RFC 9421 reply additionally signs the request digest (an optional profile "
        "choice). The guidelines' main ID-4 requires act and allows azp, while the "
        "checklist names azp; this profile validates both consistently. The session "
        "binding sentence follows the line-202 session-credential MUST; it is not "
        "itself separately labelled MUST. HTTP-header credentials require an ASGI "
        "wrapper because UIUC a93b66c hooks receive only the NLIP message. "
        "The baseline now propagates trace context and retains raw signed requests "
        "and replies in signed local log entries, plus token issuance/redemption "
        "fields. One-entry signed batches are our concrete audit profile. Enterprise "
        "SIEM, KMS, retention and other guideline deployment controls are not claimed. "
        "The four collusion cases remain outside this baseline table.",
        "", "The table below preserves its original **service-local, live** observer: "
        "the last action record and protocol reply, without collecting other parties' "
        "logs. MISSED therefore does not mean no later audit evidence exists. "
        "`results/audit_comparison.md` separately evaluates disclosed signed logs "
        "against the trail at matched evidence access. Neither table establishes "
        "novelty or superiority over signed delegation ancestry.",
        "", "## Misuse cases (one process, no sockets)", "",
        "Predictions and reasons were written before the cases were run; see "
        "`src/nlip_trail/misuse_wire.py`. Most cells follow from how the baseline is built.", "",
        render(observed, EXPECTED_W, CONFIGS_W), "",
        f"Cells that differ from the prediction: {differ}. "
        f"Refusals for a reason other than the predicted one: {len(wrong)}.", *wrong, "",
        "## Login-server calls (one process, exact counts)", "", *(await calls()), "",
        "## Revocation and outage (one process)", "",
        "The baseline's user token lives 10 minutes and is reused; each forwarding agent "
        "exchanges a token on every request.", "", *(await revocation()), "",
        "## Time per request over TLS", "", *(await over_tls()), "",
    ]
    OUT.write_text("\n".join(text))
    print("\n".join(text))
    sys.exit(1 if differ or wrong else 0)


if __name__ == "__main__":
    asyncio.run(main())
