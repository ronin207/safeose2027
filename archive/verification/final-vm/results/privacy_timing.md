# Privacy cost with a warmed local model

Generated 2026-11-21; `qwen3.5:9b`, 5 rounds of four tasks, two forwarding agents, separate processes and verified TLS on one machine.
Both casts receive one recorded warmup before measured requests. Their order alternates.
Each cast forwards the same common task; only privacy carries separately encrypted context.

All 20 requests per cast accepted; privacy receipts and exact service originals verified.
Matching final replies: 20 / 20.
Privacy minus full, paired mean: +204.7 ms (normal-approximation 95% interval -65.7 to +475.1 ms).

full: median 1225.3 ms; range 927.2–1878.3 ms.
privacy: median 1215.9 ms; range 1001.6–4098.9 ms.

This follow-up was added after the first capability run showed a slow initial full request.
That earlier run and its startup observations remain in capabilities.json. This is a local
repeated-task measurement, not an independent population estimate or a general efficiency ranking.
