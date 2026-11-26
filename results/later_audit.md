# Later audit through deployed TLS agents

2026-11-21T15:44:31+0000

Normal hook files, fresh offline verifier process with sockets blocked, servers stopped.
Credential expiry uses elapsed wall-clock time. Live checks retain their refusal policy.

| Check | Passed |
| --- | --- |
| retained before stop | True |
| live revocation refused | True |
| servers stopped | True |
| live expiry refused | True |
| offline after expiry and revocation | True |
| later revocation signature | True |
| private original verified offline | True |
| recipient openings verified offline | True |
| public record excludes private markers | True |

Raw evidence: `results/verification/later-audit-1795275871345606199`. No private signing/decryption keys exported.
Signatures authenticate recorded claims. Dates remain signer assertions, not independently trusted timestamps.
Outcome: PASS.
