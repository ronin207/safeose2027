# Selective-disclosure message size

JCS-serialized NLIP requests, in-process real hooks; TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, one service-only. The service receives the complete signed original. Full-trail control forwards only the identical common task. This measures added privacy data, not equal information exposure.

| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |
| --- | --- | --- | --- | --- |
| 32 | full | 0 | 1501 | 1223 |
| 32 | full | 1 | 2365 | 2075 |
| 32 | full | 2 | 3225 | 2927 |
| 32 | privacy | 0 | 5309 | 5031 |
| 32 | privacy | 1 | 6174 | 5884 |
| 32 | privacy | 2 | 7031 | 6733 |
| 256 | full | 0 | 1504 | 1226 |
| 256 | full | 1 | 2367 | 2077 |
| 256 | full | 2 | 3225 | 2927 |
| 256 | privacy | 0 | 7696 | 7418 |
| 256 | privacy | 1 | 8559 | 8269 |
| 256 | privacy | 2 | 9413 | 9115 |
| 1024 | full | 0 | 1504 | 1226 |
| 1024 | full | 1 | 2365 | 2075 |
| 1024 | full | 2 | 3221 | 2923 |
| 1024 | privacy | 0 | 15888 | 15610 |
| 1024 | privacy | 1 | 16755 | 16465 |
| 1024 | privacy | 2 | 17612 | 17314 |
