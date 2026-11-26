# nlip-trail conformance tests, version 1

24 November 2026. Serves `plan.md` task 3.4: tests another NLIP implementation can run
without this repository's code. Exported by `evaluation/export_vectors.py` from the code
at export time. Status: the files are complete and self-consistent; no independent second
implementation has consumed them yet.

## What you need

- JSON canonical form: RFC 8785 (JCS).
- Signatures: Ed25519. Digests: SHA-256.
- Encoding of keys, signatures and digests: base64url without padding. A value with
  padding, or one that does not re-encode to itself, is `malformed`.

## Rules every vector uses

- A signed object is a flat JSON object with `v` (the integer 1), `typ`, its fields and `sig`.
- The fields and their JSON types per `typ` are in `schemas.json`. The key set must match
  exactly; an extra or missing field is `malformed`. A boolean is not a number.
- The bytes that are signed: the ASCII text `nlip-trail/v1/`, then `typ`, then a line feed,
  then the JCS form of the object without `sig`.
- A key id (`kid`) is the base64url SHA-256 of the 32 raw public-key bytes. A public key
  that does not hash to the stated key id is `bad_key`. A signature that does not verify
  is `bad_signature`.
- Checks run in this order: shape, key id, signature. Report the first failure.

## Static vectors: no clock, no server, one input at a time

| File | Vectors | Input | Verdicts |
| --- | --- | --- | --- |
| `objects.json` | 178 | `object`, `typ`, `public_key`, `kid` | `valid`, `malformed`, `bad_key`, `bad_signature` |
| `lifecycle.json` | 40 | `request`, `typ`, `current_credential` | the above, plus `no_credential`, `key_reused` |
| `messages.json` | 101 | a whole NLIP message, the receiver's name, the time, login-server keys | `accepted` or the first refusal |

`lifecycle.json`, in order: shape of the request; for `renew` and `rotate` the request's
`kid` and `identity` must equal the credential's `kid` and `sub` (else `no_credential`) and
the request must verify under the credential's `pub`; for `enrol` the request must verify
under its own `pub` and `kid`. For `rotate`, the inner `new` object is a `rotate_new`: its
`identity`, `old_kid`, `jti` and `iat` must equal the outer `identity`, `kid`, `jti` and
`iat` (else `malformed`), its `kid` must differ from the outer `kid` (else `key_reused`),
and it must verify under its own `pub` and `kid`.

`messages.json` is the acting service's check of a request before it consults any memory
or server: the sender's proof, then every link of the declared trail back to the user's
signed message. The file gives `receiver`, `now`, `window_seconds`, `max_skew_seconds` and
`login_server_keys` (organisation to public key). A vector with its own `now` uses that
time. The checking rules are those of `nlip_trail/core.py` (`verify_proof`, `verify_trail`,
`Trust.resolve`); they are not restated here, which is the main gap in this version for a
reader who has not seen that file.

`check_static.py` checks `objects.json` and `lifecycle.json` using none of the `nlip_trail`
package. It is by the same author as the implementation: it shows the two files and this
page are sufficient for signed objects, and it is not an independent implementation.

## Tests that need servers, time or more than one request

These cannot be vectors. Each is a procedure against a running login server and cast, with
the refusal code to expect. This repository runs them in `tests/test_lifecycle.py` (one
process) and `tests/test_lifecycle_network.py` (separate processes over TLS).

Login-server operations are HTTP POST with a JSON body to
`/nlip-trail-lifecycle/enrol`, `/renew` and `/rotate`; a refusal is status 403 with
`{"error": CODE}`. Key status is `/nlip-trail/status` as in the second plan.

| # | Procedure | Expect |
| --- | --- | --- |
| S1 | Administrator issues a code for a name; the agent enrols with a fresh key | a credential for that name and key |
| S2 | The same code again, with the same or another key | `code_used` |
| S3 | The code presented under another name of the same organisation | `code_wrong_identity` |
| S4 | A code presented after its lifetime (ten minutes by default) | `code_expired` |
| S5 | Eight redemptions of one code at the same moment | one credential, seven refusals |
| S6 | A code issued for a name that already has a live key | `already_enrolled` |
| S6b | An unused code after another code for the name was used, or after the name was revoked or recovered | `code_used` |
| S7 | An ordinary code for a name whose keys were all revoked | `recovery_required` |
| S8 | Renewal with a live key before expiry | same key, later expiry |
| S9 | The identical renewal request again | `replayed` |
| S10 | Renewal at or after the credential's expiry | `credential_expired` |
| S11 | Renewal or rotation with a revoked, rotated or recovered key | `credential_revoked` |
| S12 | Rotation signed by both keys | a credential for the new key; status of the old key is `revoked` at once |
| S13 | A message signed with the old key after receivers' remembered status is gone | `credential_revoked` |
| S14 | Recovery by the administrator, then enrolment with the recovery code | a credential; every earlier key of the name stays `revoked` |
| S15 | Enrolment of a key that was ever issued before | `key_reused` |
| S16 | A request copied before a receiver restarted, sent again after | `replayed` |
| S17 | Issuing a code, recovery or revocation asked for over the network | no such operation |

Any request older than 60 seconds, or dated more than 5 seconds ahead, is `stale`.

## Not covered

- A login server's own key: not rotated or recovered in this version.
- Selective disclosure (`origin.privacy`, `receipt.privacy_hash`): shapes only.
- The guidelines baseline (DPoP, JWS, RFC 9421) of this repository: not part of these tests.
