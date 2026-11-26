# Capability evaluation

Generated 2026-11-21. Separate processes over verified TLS, two NLIP login servers; no paid calls. Runtime source hashes and every request in capabilities.json.

| Mode | Rewriter | Accepted / requests | Median end-to-end ms |
| --- | --- | --- | --- |
| full | scripted | 12 / 12 | 24.4 |
| privacy | scripted | 12 / 12 | 37.8 |
| full | qwen3.5:9b | 12 / 12 | 835.8 |
| privacy | qwen3.5:9b | 12 / 12 | 854.2 |

Six staged adoption configurations and full-policy success/refusal controls are in the JSON.
Partial adoption provides only local hop assurance; full privacy never crosses a legacy gap.
Privacy uses fixed sentence-line policies. Authorized recipients can disclose their own context; the test proves isolation in this application, not control over malicious recipients.

FAILED: adoption stage ['service']; adoption stage ['gobetween', 'service']; adoption stage ['assistant', 'gobetween', 'service']; adoption stage ['alice', 'assistant', 'service']
