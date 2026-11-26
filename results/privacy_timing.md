# Privacy cost with a warmed local model

Generated 2026-11-21; `qwen3.5:9b`, 5 rounds of four tasks, two forwarding agents, separate processes and verified TLS on one machine.
Both casts receive one recorded warmup before measured requests. Their order alternates.
Each cast forwards the same common task; only privacy carries separately encrypted context.

All 20 requests per cast accepted; privacy receipts and exact service originals verified.
Matching final replies: 20 / 20.
Privacy minus full, paired mean: +65.5 ms (normal-approximation 95% interval -21.5 to +152.5 ms).

full: median 1581.7 ms; range 1265.8–1976.1 ms.
privacy: median 1620.8 ms; range 1387.2–2246.8 ms.

This follow-up was added after the first capability run showed a slow initial full request.
That earlier run and its startup observations remain in capabilities.json. This is a local
repeated-task measurement, not an independent population estimate or a general efficiency ranking.

Provenance clarification (22 November JST): the earlier startup observation mentioned above
is historical, preserved under `results/archive/2026-11-21-before-review-fixes/` and
`results/archive/2026-11-21-before-vm-results/`. Current `capabilities.json` is the final
scripted run. The generated unmodified timing report is in the final model export.
