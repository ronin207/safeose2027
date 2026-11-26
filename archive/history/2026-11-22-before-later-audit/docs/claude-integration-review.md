# Claude integration review, 21 November 2026

Codex requested a bounded read-only review in Takumi's existing Claude desktop Code chat,
“Advisor fable implementation”. Claude inspected the current integration and saved results;
it did not run tests or benchmarks and made no novelty assessment. It wrote a status paragraph
in STATE.md despite the read-only request, citing its research-loop hook. Codex reiterated
no edits, and Claude agreed. No runtime source was changed by that review.

Findings requiring correction before the final capability acceptance marks:

1. Compatibility mode chooses full/hop ingress from the envelope. The configured full policy
   must also be enforced by receivers, including forwarders, and close the legacy route.
   Explicit compatible policy remains weaker and cannot enforce original-request cancellation.
2. Per-recipient context isolation was observed in-process, while deployed model logs alone
   did not observe raw server ingress/egress or application consumption of local context.
3. Tampered-bundle tests mostly failed at the outer signature; add valid-outer/malformed-inner
   cases and exact discovery refusal codes, preserving component tests.
4. Receipt verification is an authenticated service attestation, not a proof of decryption.
   The honest service verifies the original before acting on forwarded public text; it does
   not act directly on the sealed original.
5. Generated prose should not call tested behavior proof. Actual privacy/legacy deployment
   refusal controls are needed for that stated boundary. Startup-confounded medians are not
   an overhead estimate; retain them alongside the warmed follow-up.

Claude found no plaintext fallback in the inspected code and confirmed the 578-test VM receipt
and runtime hash matches. This is a bounded code review, not an independent audit or proof.

The correction direction was discussed and accepted by Claude: enforce full ingress for all
adopters; re-sign the reduced envelope in the stripping regression; sign malformed-inner
bundles with the user's key to reach inner validation; observe real TLS endpoint bytes with
positive full-mode controls and fresh markers; record per-recipient context through an optional
local callback before rewriting. The callback leaves model input and forwarded text unchanged.
The result is delivery/separation evidence, not evidence that the application needs the lines
or that a model uses them well. Authorized recipients can still leak their own plaintext.

Takumi had already selected implementation and complete verification of both capabilities.
These corrections are within that authorization; no additional scope decision was requested.
Final disposition and executed evidence are tracked in docs/completion.json.

## Follow-up review

Claude reviewed the corrections and native observation files read-only. It concluded both
original blockers were resolved in code and deployed evidence, with no new code blocker.
It confirmed full-policy refusal/closed legacy routes, exact-code regressions, eight endpoint
observations with positive controls, separate recipient callbacks, and matching source hashes.
The remaining completion conditions were a clean full suite in the fresh VM and ledger
reconciliation. It obeyed the explicit no-edit instruction despite another local hook prompt.

Coverage limit retained: both actual unsupported-peer observations name that peer in the
disclosure policy and fail at the user's key discovery. An unsupported forwarder omitted
from that policy has only in-process ingress coverage, not a separate deployed observation.
The tested results therefore do not claim exhaustive path/configuration coverage. Each
scripted/model observation cell used two requests, on one host. Expected outcomes establish
implementation behavior; they are neither new research findings nor a secrecy proof.
