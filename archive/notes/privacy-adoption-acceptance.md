# Acceptance checks for the two capabilities Takumi selected

Working design checklist, 21 November 2026. Not an amended memo/plan or a result.

## Selective disclosure

- User-side configuration explicitly identifies which exact sentences each role needs;
  the language model does not decide the confidentiality boundary.
- At least one realistic request contains a forwarding task sentence and service-only
  details. The full original is absent from forwarding servers' received plaintext,
  model input, returned receipts and public logs, not merely hidden from their models.
- The acting service verifies the user's signature on the exact complete original and
  its binding to the current request before recording an action.
- User reply verification binds the service's verification assertion to the same original
  and declared trail. A reply cannot accidentally expose service-only plaintext upstream.
- Encrypted content is bound to the intended authenticated recipient and request;
  ciphertext substitution, recipient-key substitution and replays refuse before action.
- No public unsalted commitment enables guessing omitted low-entropy sentences.
- Signing and encryption keys are separate. Encryption-key discovery is authenticated
  and subject to credential/trust status. No automatic cleartext fallback.
- State the limit: once an authorised recipient has plaintext, cryptography cannot stop
  that recipient deliberately leaking it. Do not claim prompts enforce confidentiality.

## Incremental adoption

- Actually run unchanged NLIP agents between upgraded and non-upgraded parties, with
  at least one stage in which the legacy agent strips unknown submessages.
- An operator can enable one party without breaking explicitly permitted legacy traffic.
- Report legacy/unverified, authenticated adjacent hops, and full declared-trail evidence
  distinctly. Never infer missing user identity or a complete path across a legacy gap.
- Strong full mode remains fail-closed on missing/changed proof or receipt.
- Legacy compatibility is explicit policy, not fallback on discovery/credential failure.
- A session that was authenticated cannot become anonymous by removing its envelope;
  anonymous sessions cannot acquire another caller's authenticated state.
- Once a peer is configured/upgraded to required protection, missing capability/evidence
  must fail. No silent downgrade on timeout, invalid credentials, revoked keys or stripping.
- A private/full request cannot cross a metadata-dropping gap by silently revealing its
  original or weakening the verification it requested.

## Required evidence

Scripted positive/negative tests, separate-process TLS runs, real-model honest runs,
message bytes and end-to-end costs for the added capabilities. Preserve the pre-change
measurements and identify them as such. Re-run existing checks after integration.
