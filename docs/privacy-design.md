# Selective disclosure: design and API contract

Nov 21, 2026. Claude wrote the standalone `nlip_trail/privacy.py` and its component tests;
Codex integrated it through `privacy_extension.py`, the existing security hooks and the TLS
deployment. Component and end-to-end hook tests pass. Separate-process measurements are
recorded in `results/capabilities.json`; consult its failure list and generated Markdown
before treating those measurements as successful. This is a research implementation,
not a cryptographic proof or an interoperability certification.

It serves one line of `plan.md`: "each agent receives only the user's sentences it needs, but
every agent learns who the user is, and one request number links the request across agents."

## What each party receives

The user's request is split into lines, one sentence per line. Her app's configured policy
names lines by number. No model decides what is hidden.

| Party | Receives in readable form |
| --- | --- |
| Every forwarding agent | The public lines: the task they work on |
| A recipient named in the policy | The public lines, and its own context lines |
| The acting service | Every line, and the user's signature over the exact text |
| Anyone else on the path | The public lines only |

Example policy, set in the app's configuration:

```json
{"public": [0], "service": "service@orgb", "contexts": {"broker@orga": [1], "gobetween@orgb": [2, 3]}}
```

## What the user signs

One object, `p.origin`. It holds no line of text.

| Field | Purpose |
| --- | --- |
| `rid`, `iss`, `kid`, `aud`, `iat`, `exp` | As in the current signed request |
| `n`, `commits` | One salted commitment per line |
| `public`, `contexts`, `service` | The policy: who gets which line numbers |
| `boxes` | A hash of every encrypted box, by recipient |
| `enc` | The id of the encryption key each box was sealed to |

Beside it travel the public lines with their salts, and one encrypted box per recipient. The
three together are the bundle: `{"origin", "public", "boxes"}`.

- **Commitment.** SHA-256 over a fixed label, the request id, the line number, a random
  16-byte salt, and the line's bytes. A hidden salt prevents practical guessing of a short line ("yes") from its commitment and makes
  the same line give a different value in every request.
- **Box.** A fresh X25519 sender key per box; the key is derived with HKDF-SHA256 from the
  shared secret, both public keys, the request id, the user, the recipient and the kind of box;
  the content is encrypted with ChaCha20-Poly1305 with the same context as associated data.
  The content is padded to a multiple of 256 bytes. This composition uses
  the `cryptography` library. It has not been checked against RFC 9180 and is not called HPKE.
- **Service box.** Holds every line with its salt, and a second signed object, `p.original`:
  the user's signature over the exact full text.
- **Encryption keys.** Each party holds an X25519 key separate from its signing key. It
  publishes `p.enckey`: its name, the encryption key, the asker's fresh nonce and a short
  validity, signed with its identity key. It is a separate object, meant to be returned beside
  the existing `hello` answer, so the existing schema is unchanged.

## API

All functions refuse by raising `core.Refused` with a stable code.

| Call | Who | What it does |
| --- | --- | --- |
| `split_lines(text)`, `join_lines(lines)` | any | Only `\n` ends a line and it stays on the line; joining gives the exact text back |
| `Policy.from_config(dict)` | user's app | Reads the policy; unknown fields are refused |
| `EncKey()`, `.pub`, `.ekid`, `.to_bytes()`, `EncKey.from_bytes(raw)` | every recipient | Its encryption key |
| `EncKey.binding(sign_key, me, nonce, now=)` | every recipient | The signed `p.enckey` answer to one question |
| `check_enc_binding(binding, signer_pub, expect_id=, nonce=, now=)` | user's app | Returns the encryption key, or refuses |
| `seal_request(key, user, first_hop, text, policy, enc_keys, now=, lifetime=, rid=)` | user's app | Returns `Sealed(bundle, public_text)` |
| `check_bundle(bundle, user_pub, now=)` | every party | Signature, time window, every box is the one she signed, public lines match |
| `open_public(bundle)` | every party | The public lines as text |
| `open_context(bundle, me, enc_key)` | a named recipient | Its own `(line number, text)` pairs; an unnamed party gets an empty list |
| `open_original(bundle, me, enc_key, user_pub)` | acting service | `Original(text, lines, signed)`, every line checked |
| `manifest(origin)`, `manifest_hash(origin)` | acting service | For the receipt: line numbers, recipients, one hash of the signed origin |

`user_pub` and `signer_pub` are the keys the caller has already resolved with
`Trust.resolve`. This module checks signatures and content. It does not check credentials,
revocation or roles.

Refusal codes: `malformed`, `policy_invalid`, `no_enc_key`, `bad_enc_key`, `stale_enc_key`,
`wrong_identity`, `expired`, `box_missing`, `box_mismatch`, `not_recipient`, `bad_box`,
`opening_mismatch`, `original_mismatch`, and `bad_key` or `bad_signature` from `core`. No
refusal detail contains a line of the request.

## Integrated protocol

1. Each server receives a separate encryption key at provisioning. The user's app checks
   the existing authenticated discovery response, including the exact identity, endpoint,
   nonce, accepted issuer, role and current credential status. The encryption binding must
   use the same identity signing key and fresh nonce. No plaintext fallback exists.
2. `PrivacyExtension` seals the exact original and replaces outbound application text with
   the common task lines. It signs a normal trail origin over that public content **and**
   the privacy bundle. The inner and outer origins must agree on identity, key, request id,
   audience and lifetime. Forwarding notes bind this complete outer origin.
3. Each agent checks the bundle and opens only its own context. `local_context(session_id)`
   gives those lines to local code, separately from the stateless forwarding model. The
   model receives only the common task and prior public rewrites.
4. Before its handler runs, the service decrypts every original line, checks every opening
   and verifies the user's signature on the exact original. Its local action record retains
   the complete original; its reply includes only the public task and result.
5. The signed receipt includes `privacy_hash`, binding the disclosure manifest. The user's
   reply verifier requires that assertion, the designated service, the same origin and the
   complete returned trail. A missing assertion rejects the reply after execution.
6. `core.py` explicitly permits the optional origin `privacy` and receipt `privacy_hash`
   fields. Ordinary objects retain their exact original schema and bytes. Older strict
   implementations reject the additional fields. A non-privacy extension refuses a private
   request before its handler acts. Privacy mode requires complete participation.

`tests/test_privacy.py` covers the cryptographic component. `tests/test_privacy_integration.py`
checks real hook/agent code, separate recipient contexts, full-wire plaintext absence,
model inputs, exact service original, replay, discovery substitution, tampered bundles and
receipt stripping. `evaluation/run_capabilities.py` adds separate processes with verified
TLS, two login servers and optional local-model rewrites. It preserves every observation
and checks the forwarding-model logs and returned text for the synthetic private markers.
The original received-wire check was in-process; the original capability deployment did not capture every server's
TLS plaintext. These are complementary checks, not interchangeable measurements.

## Usage

Store a fixed workflow policy as JSON, using the format above. Provision with
`python -m nlip_trail.deploy provision STATE --plan 2 --disclosure-policy POLICY.json`,
then use `--mode privacy` for each `serve` and `ask` command. The login servers run as in
the existing second-plan testbed. Encryption keys are stored with mode 0600. No request-time
cryptographic prompt is added. Sentence positions belong to the application's configured
input template; this is not automatic classification of arbitrary free-form prose.

The full source and result hashes distinguish the pre-capability baseline from the new
implementation. Existing evaluation results must be regenerated or labelled historical;
component tests alone do not refresh those measurements.

## What it does not do

- **A recipient can pass on what it was given.** So can its model, if the recipient's own code
  feeds its context lines into the model.
- **The public lines reach every later agent** through each agent's rewrite.
- **The acting service reads everything.** That is required for it to verify the exact
  original before acting.
- **Visible to every party on the path:** who the user is, the request id, the number of
  lines, which recipient gets which line numbers, and the length of each box to the nearest
  256 bytes.
- **A leak can be proved genuine.** Anyone holding the signed origin can check a leaked line
  against its commitment once the salt leaks with it, and the service holds the user's
  signature over the full text.
- **The policy counts lines; it does not read them.** If the user writes her sentences in
  another order, the wrong line is hidden. A request with fewer lines than the policy names
  is refused.
- **No protection after a key is stolen.** Whoever holds a recipient's encryption key can open
  every box ever sealed to it.
- **A recipient that changes its encryption key** after the user's app fetched it cannot open
  the box; the request is refused there (`stale_enc_key`).
- **It does not work across an agent that drops the envelope.** A request sealed this way must
  be refused before such a gap, never sent in the clear.

## Credit, unchecked

Salted per-item commitments with selective opening resemble SD-JWT, and the box resembles
HPKE's base mode. Neither comparison has been checked against the specifications, so neither
is claimed.

## Deployed observation and receipt interpretation

`evaluation/run_disclosure_observation.py` captures actual HTTP bodies at each TLS endpoint
and each forwarding client's onward request/reply. Full-mode positive controls expose fresh
random markers; privacy observations search raw, JSON-escaped and base64 forms. An optional
`ForwardingAgent.context_consumer` callback (default off) records only the local context before
rewriting. The evaluation probe uses synthetic data only. Its evidence shows local non-model
code received/recorded the configured lines, not that the application needs those lines or
uses them well. It does not prevent an authorized recipient from leaking its plaintext.

The `selective_disclosure_verified` report means the user verified a service-signed manifest
attestation, matching origin/trail and designated service. It is not cryptographic proof of
decryption. Correct opening and verification before action rely on the honest service runtime
and are observed in its local action record. The service acts on forwarded public text; the
exact signed original is verified and retained separately, not substituted as the action.
