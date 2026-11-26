# Selective-disclosure message size

JCS-serialized NLIP requests, in-process real hooks; TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, one service-only. The service receives the complete signed original. Full-trail control forwards only the identical common task. This measures added privacy data, not equal information exposure.

| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |
| --- | --- | --- | --- | --- |
| 32 | full | 0 | 1506 | 1228 |
| 32 | full | 1 | 2373 | 2083 |
| 32 | full | 2 | 3232 | 2934 |
| 32 | privacy | 0 | 5312 | 5034 |
| 32 | privacy | 1 | 6176 | 5886 |
| 32 | privacy | 2 | 7036 | 6738 |
| 256 | full | 0 | 1509 | 1231 |
| 256 | full | 1 | 2373 | 2083 |
| 256 | full | 2 | 3231 | 2933 |
| 256 | privacy | 0 | 7703 | 7425 |
| 256 | privacy | 1 | 8565 | 8275 |
| 256 | privacy | 2 | 9423 | 9125 |
| 1024 | full | 0 | 1503 | 1225 |
| 1024 | full | 1 | 2369 | 2079 |
| 1024 | full | 2 | 3226 | 2928 |
| 1024 | privacy | 0 | 15893 | 15615 |
| 1024 | privacy | 1 | 16757 | 16467 |
| 1024 | privacy | 2 | 17616 | 17318 |
