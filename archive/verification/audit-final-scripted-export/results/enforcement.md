# First verified refusal after lifecycle changes

Generated 2026-11-21 by `evaluation/run_enforcement.py`.
Scripted agents, separate processes, real TLS on one machine. Each trial starts
with an accepted control. Only the expected refusal reason with no additional
service action counts as a pre-action refusal. Raw observations are in
`results/enforcement.json`. Times start when the change command returns and
end when the app observes refusal, including request and reply latency.

A pre-action refusal can occur at an upstream agent. Its response body is
retained; zero service actions does not mean the service itself rejected it.

| Change | Status cache | Trial | First pre-action refusal | Actions after change | Refused replies after action |
| --- | --- | --- | --- | --- | --- |
| revocation | 10 s | 1 | 8766.0 ms | 111 | 1 |
| revocation | 10 s | 2 | 8741.6 ms | 110 | 0 |
| revocation | 10 s | 3 | 8783.9 ms | 110 | 1 |
| revocation | 2 s | 1 | 1203.3 ms | 15 | 0 |
| revocation | 2 s | 2 | 1271.8 ms | 16 | 1 |
| revocation | 2 s | 3 | 1218.4 ms | 15 | 0 |
| cancellation | 10 s | 1 | 11.4 ms | 0 | 0 |
| cancellation | 10 s | 2 | 12.1 ms | 0 | 0 |
| cancellation | 10 s | 3 | 11.9 ms | 0 | 0 |
| withdrawal | 10 s | 1 | 8.5 ms | 0 | 0 |
| withdrawal | 10 s | 2 | 8.6 ms | 0 | 0 |
| withdrawal | 10 s | 3 | 8.5 ms | 0 | 0 |

Revocation requests are sampled sequentially with a 50 ms pause. This bounds
the observed transition; it does not locate the exact invalidation instant.
Cancellation here is recorded before sending its matching request. In-flight
cancellation races are a separate measurement in `results/timings.md`.
