# Retained evidence for later checks

22 November 2026. Implements the memo's reliable-record benefit and its promise of
verifiable evidence for later behaviour checks. Live authentication, freshness and
revocation checks remain separate from this offline operation.

Normal deployments with a user-signed origin retain evidence under each party's
`audit/` directory. Hop-only and legacy traffic retain no such origin/trail record
and cannot receive a full-audit verdict. Before
the acting service runs its handler, it atomically saves the signed original,
forwarding notes, credentials and the actual signed status answers used by its
checks. Its own signed acceptance statement binds that request, trail, status snapshot
and the time it claims to have checked them. This lets the offline verifier use the
ingress checks even if the handler takes longer than the status window. The service
also checks its own credential before execution. Failure to save
the record refuses the request before execution. A reused request identifier cannot
replace previously retained evidence, including after replay caches restart. After
execution it adds the signed receipt and the received/result content. A failed
second write leaves an incomplete record; it does not undo the action or turn it
into a claimed pre-action refusal. The user's app also saves the verified returned
trail and reports `audit_saved`. Forwarders retain the exact content objects that
their signed input/output hashes cover. Session cleanup does not delete these files.

Initial writes use private files, exclusive atomic publication and fsync; adding
the receipt uses atomic replacement. This protects against a
partial write being mistaken for a complete JSON record; it is not an assertion
that an operator cannot delete evidence. In selective-disclosure mode, only the
recipient's already-authorized openings are written to its separate `.private.json`
file. The service's private file retains the user's signed exact original. Public
records contain ciphertext boxes, not their hidden plaintext. An auditor receives
private disclosures only when their holder explicitly supplies them.

The verifier needs independently supplied login-server public keys and the
auditor's acceptance rules. It never trusts anchors or rules supplied by a record,
contacts live services, or accepts a caller-supplied past clock. Example:

```sh
.venv/bin/python -m nlip_trail.audit record.json \
  --anchors auditor-anchors.json --rules auditor-rules.json \
  --plan 2 --require-cancellation --require-acceptance
```

`auditor-anchors.json` maps an organisation to its trusted public key (or a list of
trusted historical issuer keys). The auditor obtains these through its own trusted
administration, not from the record being checked. Rules use the existing role
allowlist format. `--plan`, `--require-cancellation` and `--require-acceptance` are the auditor's choices;
editing unsigned labels inside a record cannot relax them. Plan 1 does not require
login-server status answers. A user's record does not include the service's private
cancellation lookup or signed ingress acceptance statement; use the service's
retained record when requiring either. For a user's record, omit both `--require-`
options while still supplying the auditor's own anchors, rules and plan.

To locate a known added sentence, supply the forwarders' disclosed content objects
under `contents` in a separate disclosures JSON and use `--disclosures FILE --added
'the added sentence'`. To verify private material, supply the recipient's private
record under `private` (a list) in that JSON. Content is accepted only when its hash
matches a signed note or receipt; private openings must match the user's signed
commitments. Checking a known sentence's first appearance is not judging whether a
model rewrite was correct or who is to blame.

The JSON verdict separates signed claims, chain integrity, retained issuer-status
claims, the auditor's policy, and supplied disclosures. Missing required evidence
is incomplete; altered signatures or links are invalid. With a signed acceptance
statement, changing its bound status set is invalid rather than merely incomplete.
Supply later issuer-status answers separately through `disclosures.later_statuses`;
do not append them to the accepted snapshot. Neither expiry nor a later
revocation erases an earlier signature mathematically. The live verifier still
refuses expired/revoked credentials. All retained dates remain the signer's claim:
this work does not introduce a timestamp authority or prove when a signature was
made. The executed backdating controls show that any holder of a signing key,
including the service itself, can sign an earlier-dated claim that verifies, also
after revocation. This is signed evidence of claims, not proof of historical time.

Verification commands: `evaluation/run_later_audit.py` exercises normal deployed
TLS files, real elapsed credential expiry, live revocation, stopped servers and a
fresh verifier process with socket operations blocked. `tests/test_audit_offline.py`
checks tampering, trust, policy downgrades, missing evidence, attribution and private
disclosure. `tests/test_audit_retention.py` checks normal persistence and write-failure
behaviour. Current outcomes are recorded in the completion ledger after final runs.
