# Third plan: design only

20 November 2026. `plan.md` says the third plan is built only if the second is finished early,
and is otherwise written as design. This is the design. None of it is built or tested, and the
done-when lines below are the plan's, not results.

What exists today, from the second plan: each organisation's login server holds one signing
key, an administrator enrols an identity and its public key by a command, the credential
carries an expiry (one day by default) that every check enforces, a key can be revoked, and
every party asks the login server whether a key is still good and remembers the answer for a
short time (`nlip_trail/login.py`, `nlip_trail/iam_app/`).

## 3.1 Automated enrolment and issuance

Done when: a new agent joins without manual key setup.

- The agent creates its own key pair and never sends the private key anywhere.
- The organisation's administrator creates a one-time enrolment code for a named identity in
  the login server's admin page, valid for minutes.
- The agent sends the code, its public key, and a signature over both made with the new key.
  The login server checks the code, checks the signature, issues the credential and marks the
  code used.
- Rules stay separate: a new credential does not by itself put the agent on any other
  organisation's list of accepted senders or forwarders (`docs/acceptance-rules.md`).

Open point: the enrolment code is a bearer secret for its few minutes. Binding it to the
agent's host is outside this design.

## 3.2 Renewal, rotation and expiry

Done when: a rotated key keeps working for new requests and old ones expire as stated.

- Renewal: before its credential expires, an agent signs a renewal request with its current
  key. The login server issues a new credential for the same key with a new expiry.
- Rotation: the agent creates a new key and signs the request with both the old and the new
  key. The login server issues a credential for the new key and records the old key as
  "rotated", with the time.
- A third key status is added beside "good" and "revoked": "rotated at T". Receivers accept a
  signature from a rotated key only on a request whose user signature is older than T, until
  the old credential's own expiry. New requests need the new key.
- A request in flight during a rotation therefore still verifies: each note names the key that
  signed it, and the credentials travel with the trail.
- Login-server keys: the login server publishes its current and previous public key. Parties
  already fetch that key once; they would re-fetch it when a signature names an unknown key
  id. This is the weakest part of the design, because a party that accepts a new login-server
  key on first sight trusts the connection it came over.

## 3.3 Authorised recovery

Done when: a recovered agent continues, and a fresh key does not erase its earlier refusals.

- Recovery is for a lost or stolen key. The administrator revokes the old key and enrols the
  agent's new key under the same identity, as in 3.1.
- A revoked key stays revoked for ever in the login server's record. The identity continues;
  the key does not.
- Each party's replay memory and its bound sessions are stored by identity and request id, not
  by key, so a request refused before recovery stays refused after it. Sessions bound to the
  identity continue only after the agent proves the new key, and conversation tokens issued
  before the revocation are dropped.
- Notes signed by the old key before its revocation time remain evidence of what that key
  signed. Whether to trust them is a decision for whoever reads the record, since a stolen key
  could have signed them.

Open point: the login server's own key has no recovery here. Replacing it means every other
organisation updates its rules by hand, as they did to trust it in the first place.

## 3.4 Shared tests other NLIP implementations can run

Done when: another implementation can run them without our code.

- A directory of test vectors in plain JSON: keys, the five signed objects, whole NLIP
  messages carrying a trail, and for each one the expected result and refusal code.
- The vectors come from the cases in `nlip_trail/misuse.py` and the field-by-field mutation
  tests in `tests/test_mutation.py`, exported by a script so they cannot drift from the code.
- A second implementation needs only JCS (RFC 8785), Ed25519 and SHA-256 to check them.
- Not covered by vectors: anything that needs a clock, a login server or two messages in
  order. Those would need a small conformance server, which is beyond this design.

## What this leaves out of Area 02's lifecycle list

Area 02 names issuance, rotation, expiration, revocation and recovery. Built: issuance by an
administrator's command, expiration, revocation. Designed here and not built: automated
issuance, renewal, rotation, recovery.
