# nlip-trail conformance tests, version 1

24 November 2026. Tests another NLIP implementation can run
without this repository's code. Exported by `evaluation/export_vectors.py` from the code
at export time.

Status on 24 November 2026: a second checker written for Node from this README and the
JSON files, without this repository's Python code (`conformance/independent-node/`),
reproduced all 218 verdicts of `objects.json` and
`lifecycle.json`, and reported all 101 of `messages.json` as not implementable from this
page, because the message rules were not written here. This revision adds those rules and
one new file. No independent implementation has yet run the message files against it.

Changes in this revision, all on 24 November 2026:

- Added the section "Checking a whole message". Nothing in it changes a verdict.
- `objects.json`, `lifecycle.json`, `messages.json` and `schemas.json` are byte-for-byte
  the files the second checker read (their SHA-256 values are in
  `results/verification/2026-11-24-codex-third-plan/conformance-first.json`). No vector
  was regenerated and no expected verdict was changed.
- Added `messages-signed-by-sender.json` (29 vectors, with keys of its own, exported by
  `evaluation/export_message_supplement.py`). Reason: in `messages.json` every change to
  the user's message or to a note is made by an outsider, so the sender's proof no longer
  covers the trail and the verdict is always `trail_altered`; the rules that link one note
  to the next were never reached. In the new file the last sender signs a valid proof
  over the wrong trail.
- `schemas.json` does not list the `credential` request added for S21 (it would change a
  file the second checker hashed). Its shape is given in S21.
- Server procedures: S6 reworded; S6b and S18 to S21 added, for behaviour fixed after
  review (stale codes, expiry, lost replies). S6b made precise and S6c to S6e added on
  24 November: the events that end a code are redemption of another code, revocation and
  recovery; renewal and rotation are not among them.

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
| `messages-signed-by-sender.json` | 29 | the same | the same |

`lifecycle.json`, in order: shape of the request; for `renew` and `rotate` the request's
`kid` and `identity` must equal the credential's `kid` and `sub` (else `no_credential`) and
the request must verify under the credential's `pub`; for `enrol` the request must verify
under its own `pub` and `kid`. For `rotate`, the inner `new` object is a `rotate_new`: its
`identity`, `old_kid`, `jti` and `iat` must equal the outer `identity`, `kid`, `jti` and
`iat` (else `malformed`), its `kid` must differ from the outer `kid` (else `key_reused`),
and it must verify under its own `pub` and `kid`.

`messages.json` and `messages-signed-by-sender.json` are specified in full in the section
"Checking a whole message" below.

## Checking a whole message

This is what a receiver decides from one request message alone, given its own name
(`receiver`), the time (`now`, seconds), `window_seconds` (60), `max_skew_seconds` (5) and
the login servers' public keys by organisation (`login_server_keys`). A vector that has its
own `now` uses that one. The steps run in the order written. The first failure is the
verdict; if none fails the verdict is `accepted`. Memory of earlier messages, questions to
a login server and lists of permitted names are not part of these vectors.

Terms. `digest(x)` is the base64url (no padding) SHA-256 of the JCS form of `x`. An
identity is `name@organisation`: exactly one `@`, text on both sides; anything else is
`malformed`. "Check the object" means the shape, key-id and signature rules at the top of
this page.

### Step 1: read the NLIP message

The message is a JSON object with the fields `format`, `subformat`, `content`, and
optionally `messagetype` and `submessages`. Each entry of `submessages` is an object with
`format`, `subformat`, `content` and optionally `label`.

- Field names are matched without regard to letter case (`Format` is `format`;
  `message_type` is also accepted for `messagetype`). Two names that match the same field,
  or any other field, is `malformed`.
- `format` is one of `text`, `token`, `structured`, `binary`, `location`, `generic`,
  matched without regard to case; anything else is `malformed`. From here on its value is
  the lower-case spelling.
- `subformat` is a string. `label` and `messagetype` are a string or null, and null when
  absent. `submessages`, when present, is a non-empty list. `content` is any JSON value.
- Anything that breaks these rules is `malformed`.

The parts of a message, in order, are the primary part (the message's own `format`,
`subformat` and `content`, with `label` null) and then each submessage. A part is written
as the object `{"format", "subformat", "content", "label"}`, with `label` null when absent.

### Step 2: find the trail part

The trail part ("envelope") is a submessage whose `format` is `structured` and whose
`subformat`, compared without regard to case, is `nlip-trail+json`. Its `label` is not
looked at and is covered by no signature.

1. More than one such submessage: `duplicate_envelope`.
2. The primary part is itself such a part: `malformed`.
3. No such submessage: `no_envelope`.
4. Its `content` is not an object: `malformed`. Otherwise that object is the envelope.

### Step 3: the envelope's own shape

- Its fields are among `v`, `creds`, `proof`, `origin`, `notes`, `receipt`, `grant`, and
  include `v`, `creds` and `proof`; `v` is the integer 1; `creds` is a list of at most 19
  entries; `notes`, when present, is a list of at most 16 entries (absent means empty).
  Otherwise `malformed`.
- Every entry of `creds` has the shape of a `cred`, else `malformed`. Two entries with the
  same `kid`: `malformed`. The entries are then looked up by `kid`.

### The three hashes

- **Wire.** `digest({"messagetype": M, "parts": P})`, where `M` is the message's
  `messagetype` or null and `P` is every part in order except the trail part.
- **Content.** The same, but `P` also leaves out every part whose `format` is `token`.
- **Trail.** `digest({"origin": O, "notes": N, "receipt": R, "grant": G})`, where each is
  the envelope's field, with null for an absent `origin`, `receipt` or `grant` and an empty
  list for absent `notes`. `creds` and `proof` are not in it.

### Admitting a signed object ("who signed this, and may I rely on the key")

For a signed object of type `T` that names its signer in field `F` (`proof`: `sender`;
`origin`: `iss`; `note`: `signer`):

1. The object has the shape of a `T`, else `malformed`.
2. Look up its `kid` among the credentials. None: `no_credential`.
3. The credential's `sub` equals the signer's identity, its `org` equals the organisation
   in that identity, and its `kid` equals the object's `kid`. Otherwise
   `credential_mismatch`.
4. `login_server_keys` has a key for that organisation, else `untrusted_org`.
5. The credential's `iss_kid` equals the key id of that login-server key, else
   `untrusted_issuer`.
6. The credential's signature verifies under the login-server key, else `bad_signature`.
7. `cred.iat - max_skew_seconds <= now < cred.exp`, else `credential_expired`.
8. The key id of the credential's `pub` equals the object's `kid`, else `bad_key`.
9. The object's signature verifies under the credential's `pub`, else `bad_signature`.

### Step 4: the sender's proof

1. Admit `proof` (above).
2. `proof.aud` equals `receiver`, else `wrong_audience`.
3. `proof.reply_to` is null, else `wrong_reply`.
4. `now - window_seconds <= proof.iat <= now + max_skew_seconds`, both ends included,
   else `stale`.
5. `proof.wire_hash` equals the wire hash, else `message_altered`.
6. `proof.env_hash` equals the trail hash, else `trail_altered`.

### Step 5: the trail, from the user's message to this receiver

1. The envelope has no `origin`, or it is null: `no_origin`.
2. Admit `origin`.
3. `origin.iat <= now + max_skew_seconds` and `origin.exp > origin.iat`, else `stale`.
4. `now < origin.exp`, else `stale`.
5. Start with: previous object = `origin`; previous party = `origin.iss`; expected next
   party = `origin.aud`; previous output = `digest(origin.content)`; seen = {`origin.iss`}.
6. For each note, with position `n` counting from 1, in order:
   1. Admit the note.
   2. `note.rid` equals `origin.rid`, else `broken_link`.
   3. `note.i` equals `n` and `note.prev` equals `digest` of the whole previous object
      (signature included), else `broken_link`.
   4. `note.signer` equals the expected next party, else `broken_link`.
   5. `note.recv_from` equals the previous party and `note.in_hash` equals the previous
      output, else `broken_link`.
   6. `note.changed` is true exactly when `note.in_hash` differs from `note.out_hash`,
      else `broken_link`.
   7. `note.signer` is not already in seen, else `broken_link`.
   8. `origin.iat - max_skew_seconds <= note.iat <= now + max_skew_seconds`, else `stale`.
   9. Add the signer to seen. Previous object = this note; previous party = its signer;
      expected next party = `note.out_aud`; previous output = `note.out_hash`.
7. The expected next party equals `receiver`, else `wrong_audience`.
8. `receiver` is not in seen, else `broken_link`.
9. The previous output equals the content hash of this message, else `content_mismatch`.
10. The previous party equals `proof.sender`, else `wrong_sender`.

### What the two files exercise

`messages.json`: one honest message from the go-between to the acting service, every
single field of it changed in turn, four edits of the note list, and three times of
checking. One changed message is still `accepted` and carries a `note`: the label of the
trail part, which step 2 does not read. Verdicts reached: `accepted`, `malformed`,
`no_envelope`, `no_credential`, `credential_mismatch`, `untrusted_issuer`, `bad_signature`,
`credential_expired`, `stale`, `message_altered`, `trail_altered`.

`messages-signed-by-sender.json` adds `duplicate_envelope`, `no_origin`, `wrong_audience`,
`wrong_reply`, `broken_link`, `content_mismatch`, the two ends of the time rules, and
letter-case handling in step 1 and step 2.

Named above and reached by no vector in either file: `untrusted_org`, `bad_key` inside a
message, `wrong_sender`, and `broken_link` by rules 6.7 and 8.

Known ambiguity: an "integer" in `schemas.json` (`v`, `note.i`, `receipt.n_notes`) is a
JSON number written without a fraction. This repository's code also refuses `1.0` there,
because its JSON reader keeps the two apart. No vector contains such a value, and an
implementation whose language cannot tell `1` from `1.0` meets every vector.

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
| S6b | An unused code for a name, after another code for that name was redeemed, or after the administrator revoked or recovered the name (also when every key of the name was already revoked) | `code_used` |
| S6c | An unused code for a name, after that name renewed or rotated its key. Renewal and rotation do not end a code. While the name has an unexpired key | `already_enrolled`, and the code stays unused |
| S6d | The same code, presented at or after the credential's expiry and before the code's own expiry (possible only when the credential expires before the code does) | a credential, as in S18 |
| S6e | A refused redemption, renewal or rotation | no code is ended and no key or credential changes |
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
| S18 | Every key of a name has only expired (none revoked); an ordinary code is used at or after expiry | a credential; the expired key is recorded as `expired` and reported `revoked` |
| S19 | The same, one moment before expiry | `already_enrolled` |
| S20 | A name whose keys were revoked, before or after their expiry, uses an ordinary code | `recovery_required` |
| S21 | An enrolment or rotation reaches the login server and its reply is lost; the agent asks `/nlip-trail-lifecycle/credential`, signed with the key it was enrolling (`{"identity","kid","jti","iat"}`, type `credential`) | the issued credential; no second key at the server. A key with no credential: `no_credential`; a revoked one: `credential_revoked` |

Any request older than 60 seconds, or dated more than 5 seconds ahead, is `stale`.

## Not covered

- A login server's own key: not rotated or recovered in this version.
- Selective disclosure (`origin.privacy`, `receipt.privacy_hash`): shapes only.
- The guidelines baseline (DPoP, JWS, RFC 9421) of this repository: not part of these tests.
