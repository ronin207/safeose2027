# Privacy cost with a warmed local model

Generated 2026-11-21; `qwen3.5:9b`, 5 rounds of four tasks, two forwarding agents, separate processes and verified TLS on one machine.
Both casts receive one recorded warmup before measured requests. Their order alternates.
Each cast forwards the same common task; only privacy carries separately encrypted context.

All 20 requests per cast accepted; privacy receipts and exact service originals verified.
Matching final replies: 20 / 20.
Privacy minus full, paired mean: -13.6 ms (normal-approximation 95% interval -259.4 to +232.2 ms).

full: median 1270.7 ms; range 986.4–2816.9 ms.
privacy: median 1336.6 ms; range 1092.5–2965.1 ms.

This follow-up was added after the first capability run showed a slow initial full request.
That earlier run and its startup observations remain in capabilities.json. This is a local
repeated-task measurement, not an independent population estimate or a general efficiency ranking.
