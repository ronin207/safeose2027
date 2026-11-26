# Author recording script

Deliverable: a 3–5 minute pitch and demo presented by the confirmed authors. This is
recording preparation, not the required video. Do not record claims of completion while
`evaluation/check_completion.py` reports outstanding criteria. Show the final tested code.

## 0:00–0:35 — Problem

Introduce the confirmed authors and affiliations, then say:

“An assistant can pass a user's request through agents operated by different organisations.
Each agent may rewrite the text. Authenticating a connection tells us who sent that message,
but does not, by itself, preserve the user's original words or provide a verifiable record
of the declared forwarding path. Our project implements these checks in NLIP, using UIUC's
security-extension hooks.”

## 0:35–1:15 — Design

Show Alice, assistant, go-between and acting service, with the two organisation boundaries.

“Alice's app signs her original request. Each forwarding agent signs a record linking what
it received to what it sends. The service verifies the declared trail before it acts. It
then signs a receipt, which Alice's app checks against the returned trail. Each organisation's
login server supplies signed credentials and status. Cryptographic checks run outside the
model. The model receives the request text, not the signatures.”

## 1:15–2:40 — Demonstration

Run the final verified demo command:

```sh
uv run python -m nlip_trail.demo --keep
```

Explain each observed output, without substituting an expected outcome for the actual one:

- Honest request: point to the verified original, declared path and service action.
- Unauthenticated request: show the refusal and absence of a new action.
- Recorded rewrite: distinguish the agents whose bytes changed from identifying a harmful
  change in meaning. Do not describe attribution as prevention.
- Revocation: show the actual interval and any requests accepted while status was cached.
  Identify it as this demonstration's observation, not a universal latency bound.

If showing the real-model mode, use the already-installed local model and state that the
agents are instructed to restate requests. Do not portray rewording as an unexpected finding:

```sh
uv run python -m nlip_trail.demo --model qwen3.5:9b --keep
```

## 2:40–3:25 — Evaluation

Show the final result artifacts and their commands. State which cases were executed,
which comparison is analytical, and which attack objects do not exist in a baseline.

“We compare with NLIP as shipped, TLS, bearer tokens, and sender-bound tokens with signed
requests. We separately analyse delegation ancestry and Transaction Tokens. The component
comparisons help distinguish the signed original request from forwarding records and the
service receipt. We report accepted attacks and post-action detection as well as refusals.
Timing measurements include real-model runs; their variability is reported.”

Only add numerical claims after the final result files and code revision are pinned. Do not
use the historical sub-millisecond statement or an unsupported novelty claim.

## 3:25–4:10 — Limits and reproduction

“A valid signature does not prove that a rewrite was correct. An unrecorded helper cannot be
discovered from the signatures. When several agents rewrite, identifying a particular change
requires additional intermediate content and analysis. This prototype supports single chains.
Credential renewal and recovery remain design work. The documentation states the privacy,
availability and deployment limitations.”

Show `setup.sh`, reproduction instructions and the repository location once confirmed.
State the verified environment; do not claim a fresh second machine until its check passes.
End with the concrete artifact reviewers can run, without claiming superiority that the
comparisons do not demonstrate.

## Recording checks

- Actual duration is between 3 and 5 minutes; the timestamps above are targets.
- A confirmed author presents the recording; do not substitute a generated avatar or voice.
- Commands and results are legible, and narration matches the observed run.
- No private keys, login secrets or unpublished personal information appear on screen.
- Preserve the recorded run and the exact code/result revision used.
