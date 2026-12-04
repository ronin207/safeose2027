# Selective-disclosure message size

JCS-serialized NLIP requests, in-process real hooks; TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, one service-only. The service receives the complete signed original. Full-trail control forwards only the identical common task. This measures added privacy data, not equal information exposure.

| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |
| --- | --- | --- | --- | --- |
| 32 | full | 0 | 1506 | 1228 |
| 32 | full | 1 | 2373 | 2083 |
| 32 | full | 2 | 3232 | 2934 |
| 32 | privacy | 0 | 5314 | 5036 |
| 32 | privacy | 1 | 6180 | 5890 |
| 32 | privacy | 2 | 7039 | 6741 |
| 256 | full | 0 | 1501 | 1223 |
| 256 | full | 1 | 2369 | 2079 |
| 256 | full | 2 | 3228 | 2930 |
| 256 | privacy | 0 | 7696 | 7418 |
| 256 | privacy | 1 | 8561 | 8271 |
| 256 | privacy | 2 | 9421 | 9123 |
| 1024 | full | 0 | 1509 | 1231 |
| 1024 | full | 1 | 2375 | 2085 |
| 1024 | full | 2 | 3234 | 2936 |
| 1024 | privacy | 0 | 15895 | 15617 |
| 1024 | privacy | 1 | 16759 | 16469 |
| 1024 | privacy | 2 | 17615 | 17317 |
