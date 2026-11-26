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
| revocation | 10 s | 1 | 7622.3 ms | 75 | 1 |
| revocation | 10 s | 2 | 7435.3 ms | 74 | 1 |
| revocation | 10 s | 3 | 6840.9 ms | 65 | 0 |
| revocation | 2 s | 1 | 45.7 ms | 0 | 0 |
| revocation | 2 s | 2 | 48.0 ms | 0 | 0 |
| revocation | 2 s | 3 | 414.8 ms | 4 | 1 |
| cancellation | 10 s | 1 | 25.4 ms | 0 | 0 |
| cancellation | 10 s | 2 | 24.2 ms | 0 | 0 |
| cancellation | 10 s | 3 | 18.4 ms | 0 | 0 |
| withdrawal | 10 s | 1 | 12.7 ms | 0 | 0 |
| withdrawal | 10 s | 2 | 19.1 ms | 0 | 0 |
| withdrawal | 10 s | 3 | 13.0 ms | 0 | 0 |

Revocation requests are sampled sequentially with a 50 ms pause. This bounds
the observed transition; it does not locate the exact invalidation instant.
Cancellation here is recorded before sending its matching request. In-flight
cancellation races are a separate measurement in `results/timings.md`.
