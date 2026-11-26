# Matched later-audit comparison

Generated 2026-11-21 by evaluation/run_audit_comparison.py; 5 rounds, scripted rewrites, in-process real hooks, durable files and fresh verifier processes with socket creation blocked.

All designs receive independently supplied issuer anchors and disclosed evidence from the same four parties. The baseline additionally receives issuer-signed party credentials out of band; these are carried in the trail artifacts. Signed observations and timestamps are claims, not proof of truthful behaviour or trusted historical time. The added sentence is a fixed test label; no semantic model judge is used.

| Case | Design | Later auditor identifies added sentence's first signer |
| --- | --- | --- |
| honest rewrites | full | No added sentence |
| honest rewrites | wire+bind | No added sentence |
| honest rewrites | wire9421 | No added sentence |
| first widens | full | assistant@orga |
| first widens | wire+bind | assistant@orga |
| first widens | wire9421 | assistant@orga |
| second widens | full | gobetween@orgb |
| second widens | wire+bind | gobetween@orgb |
| second widens | wire9421 | gobetween@orgb |

| Design | Durable audit files, median bytes | External verifier inputs, median bytes | NLIP bodies + headers, median bytes | In-process request median ms |
| --- | --- | --- | --- | --- |
| full | 17440 | 486 | 20931 | 13.26 |
| wire+bind | 35602 | 2089 | 7270 | 11.16 |
| wire9421 | 37204 | 2089 | 7657 | 11.27 |

Audit-file bytes include every file emitted by all four parties; baseline figures also include issuer token logs. External inputs are counted separately. NLIP body/header figures exclude TLS framing, HTTP start lines and login-server traffic. Timings include local signed logging but are in-process measurements, not network/model latency or a performance superiority claim.

With all parties' disclosed logs, both baselines identify the same scripted first addition as the trail. The old service-local MISSED cells do not justify a general claim that the baseline cannot support later attribution. With only the user's protocol reply, the trail supplies the signed origin/notes/service receipt automatically; the HTTP baseline requires separate collection of other parties' signed logs. With two changed notes, even the trail needs the intermediate texts to locate the addition. No signature shows that no unrecorded agent participated, and this comparison establishes no novelty over signed delegation ancestry.
