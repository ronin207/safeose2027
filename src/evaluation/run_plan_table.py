"""The ten misuse cases of the project plan, against every design the plan compares.

    uv run python src/evaluation/run_plan_table.py

Writes results/plan_cases.md. Scripted agents, no AI model. Every column is run
here in one process except two:

- "TLS only" is read from results/tls_only.json, which src/evaluation/run_tls_only.py
  writes from separate processes over real TLS. Run that script first.
- "Bearer token over TLS (derived)" is still derived by analysis (see
  src/nlip_trail/misuse_bearer.py).

Until 21 November 2026 the TLS-only column was derived as well. That table is kept
in results/archive/2026-11-21-before-completion/results/plan_cases.md and is analysis, not
a run. The other cases we added are in the other result files; this table is the
plan's list and nothing else.
"""

from __future__ import annotations

import asyncio
import json
import platform
import sys
import time
from pathlib import Path

from nlip_trail.misuse import run_case
from nlip_trail.misuse_bearer import BEARER_TLS, run_case_b
from nlip_trail.misuse_wire import run_case_w

OUT = Path(__file__).resolve().parents[2] / "results" / "plan_cases.md"
TLS_RUN = OUT.parent / "tls_only.json"
PLAN = [  # the plan's "Misuse cases (10)", in its order and wording
    ("1. Someone poses as the user", "01_pose_as_user"),
    ("2. A stolen login token is used", "02_stolen_credential_without_key"),
    ("3. A go-between poses as the agent behind it", "03_gobetween_poses_as_agent_behind_it"),
    ("4. An agent that signs nothing rewrites the request", "04_agent_rewrites_and_signs_nothing"),
    ("5. A note is removed", "05_note_removed_to_hide_an_agent"),
    ("6. The first message is sent again", "06_first_message_resent"),
    ("7. A copy is sent to a different agent", "07_copy_sent_to_different_agent"),
    ("8. A forwarding agent's note is removed from the trail",
     "08_note_removed_from_returned_trail"),
    ("9. A revoked agent keeps sending", "09_revoked_neighbour_keeps_sending"),
    ("10. An agent widens the request beyond the user's words", "10_agent_widens_the_request"),
]
WORDS = {"REFUSED": "refused", "ATTRIBUTED": "acted on, credited to the agent",
         "DETECTED": "acted on, change shown but not credited",
         "LATE": "acted on, caught by the user's app afterwards",
         "MISSED": "missed", "NA": "cannot be posed", "TLS": "prevented by TLS"}
TLS_COLUMN = "TLS only (run over real TLS)"
COLUMNS = ["NLIP as shipped", TLS_COLUMN, "Bearer token, no encryption",
           "Bearer token over TLS (derived)",
           "Guidelines: DPoP + detached JWS", "Guidelines: DPoP + RFC 9421", "Ours (second plan)"]


def tls_cells() -> tuple[dict[str, list[str]], str]:
    """Read executed rows and explicit non-applicability reasons. Missing evidence
    is an error; it must never silently become 'cannot be posed'."""
    if not TLS_RUN.exists():
        raise SystemExit(f"{TLS_RUN} is missing; run src/evaluation/run_tls_only.py first")
    data = json.loads(TLS_RUN.read_text())
    absent = data.get("not_posed", {})
    if set(absent) != {"2", "3", "5", "8"} or not all(absent.values()):
        raise ValueError("Missing explicit non-applicability reasons; rerun run_tls_only.py")
    where = {"wire": "a relay on the wire", "endpoint": "an endpoint"}
    cells: dict[str, list[str]] = {}
    for row in data["rows"]:
        if not row["case"].isdigit():
            continue  # controls and observations that are not one of the ten cases
        outcome = {"acted on": "missed", "not acted on": "prevented by TLS"}.get(
            row["outcome"], row["outcome"])
        cells.setdefault(row["case"], []).append(f"{outcome} ({where[row['attacker']]})")
    if set(cells) != {"1", "4", "6", "7", "9", "10"}:
        raise ValueError("TLS evidence has missing or unexpected executed cases")
    for number in absent:
        cells[number] = ["cannot be posed"]
    return cells, data["date"]


async def main() -> None:
    tls, tls_date = tls_cells()
    rows, tally = [], {name: {} for name in COLUMNS if name != TLS_COLUMN}
    for label, case in PLAN:
        shipped = await run_case(case, "shipped", login=True)
        if case.startswith("08"):
            shipped = "NA"  # there is no trail to cut; the run only shows the reply is accepted
        cells = [shipped, None,
                 await run_case_b(case), BEARER_TLS[case], await run_case_w(case, "wire+bind"),
                 await run_case_w(case, "wire9421"), await run_case(case, "full", login=True)]
        for name, cell in zip(COLUMNS, cells):
            if name != TLS_COLUMN:
                tally[name][cell] = tally[name].get(cell, 0) + 1
        words = [WORDS[c] if c else "" for c in cells]
        words[1] = "; ".join(tls[label.split(".")[0]])
        rows.append(f"| {label} | " + " | ".join(words) + " |")
    totals = [f"| {name} | " + " | ".join(str(tally[name].get(k, 0)) for k in WORDS) + " |"
              for name in tally]
    text = [
        "# The plan's ten misuse cases", "",
        f"Generated by `src/evaluation/run_plan_table.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()}. Scripted agents, no AI "
        "model. Every column is run in one process on a network the attacker controls, "
        "except the two named below.", "",
        "The cases and their wording are from the project plan.", "",
        f"**TLS only** is read from `results/tls_only.json` (run on {tls_date} by "
        "`src/evaluation/run_tls_only.py`): NLIP as shipped, separate processes on one machine, "
        "real TLS, certificate checking on. Each cell says where the attacker stood. A relay "
        "on the wire is not a TLS endpoint; an endpoint opens its own TLS connection. "
        "\"Cannot be posed\" means the thing attacked (a login token, a sender identity, a "
        "note, a trail) does not exist in NLIP as shipped, so the case was not executed and "
        "is counted neither as prevented nor as missed. Case 6 has two outcomes because "
        "resending encrypted bytes and resending a known message are different attacks. "
        "Every server certificate in that run names the same host, and one observation "
        "there depends on it: a relay that hands a live connection to a different agent "
        "was acted on. It is not one of the ten cases; see `results/tls_only.md`. This "
        "column has no row in the totals below, because a case can have two outcomes.", "",
        "Until 21 November 2026 this column was derived by analysis from where each "
        "attacker stands. That table is kept in "
        "`results/archive/2026-11-21-before-completion/results/plan_cases.md`. It differs from the "
        "run in cases 2, 3 and 5, which it gave as missed. The first column here, NLIP as "
        "shipped in one process, still shows those three as missed: there the case's "
        "message is sent and acted on, although no token, identity or note is involved.", "",
        "**Bearer token over TLS** is still derived, not run: a case that needs an attacker "
        "between two honest parties is marked as prevented by TLS, the rest are the result "
        "of the first bearer column, which is run without encryption (ECMA-430 and ECMA-434 "
        "rule that out). For NLIP as shipped, case 8 "
        "is shown as cannot be posed because there is no trail; the run itself only shows "
        "the reply being accepted. The two guidelines columns bind "
        "the conversation token to its sender. Signed delegation ancestry and OAuth "
        "Transaction Tokens are compared by analysis only "
        "(`docs/analysis-delegation-ancestry.md`, `docs/analysis-transaction-tokens.md`).", "",
        "Most cells follow from how each design is built. Case 9 in our column holds for an "
        "agent the receiver has no remembered status for; with a remembered status it is "
        "acted on until that expires (`results/second_plan.md`). Case 10 is credited only "
        "when a single agent changed the text. These are service-local/live protocol "
        "observations; external signed audit logs were not inspected for these cells. "
        "The matched later-audit comparison in results/audit_comparison.md supplies both "
        "designs the same parties' disclosed evidence and tests attribution separately. "
        "A MISSED cell here is not a general claim that the HTTP baseline lacks audit evidence.", "",
        "| Case | " + " | ".join(COLUMNS) + " |", "| --- |" + " --- |" * len(COLUMNS), *rows, "",
        "| Design | " + " | ".join(WORDS.values()) + " |", "| --- |" + " --- |" * len(WORDS),
        *totals, "",
    ]
    OUT.write_text("\n".join(text))
    print("\n".join(text))


if __name__ == "__main__":
    asyncio.run(main())
