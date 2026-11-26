# Later audit through deployed TLS agents

2026-11-22T00:20:14+0900

Normal hook files, fresh offline verifier process with sockets blocked, servers stopped.
Credential expiry uses elapsed wall-clock time. Live checks retain their refusal policy.

| Check | Passed |
| --- | --- |
| retained before stop | True |
| live revocation refused | True |
| servers stopped | True |
| live expiry refused | True |
| offline after expiry and revocation | False |
| later revocation signature | True |
| private original verified offline | False |
| recipient openings verified offline | False |
| public record excludes private markers | True |

Raw evidence: `results/verification/later-audit-1795274414161962000`. No private signing/decryption keys exported.
Signatures authenticate recorded claims. Dates remain signer assertions, not independently trusted timestamps.
Outcome: FAIL.
