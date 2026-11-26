# Selective-disclosure message size

JCS-serialized NLIP requests, in-process real hooks; TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, one service-only. The service receives the complete signed original. Full-trail control forwards only the identical common task. This measures added privacy data, not equal information exposure.

| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |
| --- | --- | --- | --- | --- |
| 32 | full | 0 | 1507 | 1229 |
| 32 | full | 1 | 2369 | 2079 |
| 32 | full | 2 | 3229 | 2931 |
| 32 | privacy | 0 | 5314 | 5036 |
| 32 | privacy | 1 | 6180 | 5890 |
| 32 | privacy | 2 | 7039 | 6741 |
| 256 | full | 0 | 1504 | 1226 |
| 256 | full | 1 | 2367 | 2077 |
| 256 | full | 2 | 3226 | 2928 |
| 256 | privacy | 0 | 7703 | 7425 |
| 256 | privacy | 1 | 8565 | 8275 |
| 256 | privacy | 2 | 9422 | 9124 |
| 1024 | full | 0 | 1509 | 1231 |
| 1024 | full | 1 | 2371 | 2081 |
| 1024 | full | 2 | 3232 | 2934 |
| 1024 | privacy | 0 | 15895 | 15617 |
| 1024 | privacy | 1 | 16761 | 16471 |
| 1024 | privacy | 2 | 17620 | 17322 |
