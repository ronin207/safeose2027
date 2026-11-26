# Capability evaluation

Generated 2026-11-21. Separate processes over verified TLS, two NLIP login servers; no paid calls. Runtime source hashes and every request in capabilities.json.

| Mode | Rewriter | Accepted / requests | Median end-to-end ms |
| --- | --- | --- | --- |
| full | scripted | 12 / 12 | 23.8 |
| privacy | scripted | 12 / 12 | 37.2 |
| full | qwen3.5:9b | 12 / 12 | 847.4 |
| privacy | qwen3.5:9b | 12 / 12 | 889.1 |

Six staged adoption configurations and full-policy success/refusal controls are in the JSON.
Partial adoption provides only local hop assurance; full privacy never crosses a legacy gap.
Privacy uses fixed sentence-line policies. Authorized recipients can disclose their own context; the test proves isolation in this application, not control over malicious recipients.

PASS
