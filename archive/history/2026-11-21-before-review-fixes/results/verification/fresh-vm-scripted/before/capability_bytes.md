# Selective-disclosure message size

JCS-serialized NLIP requests, in-process real hooks; TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, one service-only. The service receives the complete signed original. Full-trail control forwards only the identical common task. This measures added privacy data, not equal information exposure.

| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |
| --- | --- | --- | --- | --- |
| 32 | full | 0 | 1504 | 1226 |
| 32 | full | 1 | 2367 | 2077 |
| 32 | full | 2 | 3223 | 2925 |
| 32 | privacy | 0 | 5312 | 5034 |
| 32 | privacy | 1 | 6174 | 5884 |
| 32 | privacy | 2 | 7024 | 6726 |
| 256 | full | 0 | 1503 | 1225 |
| 256 | full | 1 | 2365 | 2075 |
| 256 | full | 2 | 3222 | 2924 |
| 256 | privacy | 0 | 7701 | 7423 |
| 256 | privacy | 1 | 8563 | 8273 |
| 256 | privacy | 2 | 9421 | 9123 |
| 1024 | full | 0 | 1505 | 1227 |
| 1024 | full | 1 | 2367 | 2077 |
| 1024 | full | 2 | 3223 | 2925 |
| 1024 | privacy | 0 | 15893 | 15615 |
| 1024 | privacy | 1 | 16757 | 16467 |
| 1024 | privacy | 2 | 17612 | 17314 |
