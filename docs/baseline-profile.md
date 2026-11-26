# Main baseline: implemented profile and comparison boundary

22 November 2026 correction for the plan's deciding question. This is our research
implementation of selected controls from NLIP security guidelines at commit
`3ea9103186b609047cd6c0918e3b413695f7b658`, not full guidelines conformance or a claim
about controls shipped by an NLIP vendor.

| Relevant control | Concrete implementation |
| --- | --- |
| Sender-constrained tokens, audience/actor validation, token exchange (3.3, ID-4/5/7) | DPoP, scoped exchanged JWTs, audience and actor/issuer checks, ten-minute token lifetime |
| Main ID-4 versus checklist ID-4 | Main text requires `act` and makes `azp` optional; checklist names `azp`. This profile carries and checks both, with `client_id` bound to the immediate credential holder |
| Token issuance/redemption logging (ID-10) | Retain `sub`, `aud`, `azp`, `jti`, `client_id`, `jkt`; issuer logs are signed and checked against redeemed JWTs in the audit comparison |
| Message signatures, bounded validity, replay (4.2) | Detached JWS with explicit `nbf`, or the plan's RFC 9421 profile with `created` as lower bound; signature/proof replay checks |
| Conversation tokens (3.5) | Bind the in-band session credential to the authenticated caller; `wire` is an explicitly weaker control without that binding |
| Trace propagation and signed audit logs (4.2, 4.6) | Propagate trace context; retain actual signed HTTP bytes/headers and signed local ingress-to-egress associations. Each signed entry is this implementation's one-entry batch |

The RFC 9421 reply covers the request's content digest as well as the reply's digest
and status. That binding is an optional profile choice; we do not attribute it to a
mandatory guideline clause. Trace IDs alone are not authenticated proof of causality.
The signed log association is its signer's claim, checked against actual signed
requests and responses. It adds no forwarding-note field to the NLIP message.

Retaining full signed HTTP messages and signing each input-to-output association
strengthens the guideline's minimum logging requirements. The guidelines name trace
context, token fields and signed log batches; they do not prescribe these exact
message-content and association fields. The separate audit experiment tests this
stronger implemented profile, not a guarantee supplied by the guidelines alone.
Its signed entries also form a local hash chain, allowing detection of interior gaps
in a disclosed journal. Our trail store has no chain across separate request records.
Neither detects an entirely withheld record or journal without an independent reference.

The guidelines also cover key custody, rotation, certificate status, revocation,
decommissioning, SIEM and retention operations. Those requirements invalidate the old
phrase “guidelines as written”; implementing an enterprise deployment of all of them
is outside the selected first/second-plan research comparison. The memo's prior claim
that guidelines covered only lifetimes and refresh is corrected with dated provenance.

The original misuse tables scored the acting service's local record. In particular,
cases 04, 10 and 10b did not inspect external logs. Their `MISSED` entries must not be
read as “this baseline cannot support later attribution.” The separate matched audit
comparison gives both designs independently supplied issuer trust and disclosed
evidence from the same four parties. Our trail and this strengthened baseline profile
can locate the scripted addition when
those records and intermediate texts are supplied. The trail automatically returns
signed origin/notes/receipt to the user; the HTTP baseline collects the corresponding
records separately. Neither set of signatures proves a rewrite correct or reveals
an agent that never recorded itself.

`evaluation/run_audit_comparison.py` retains the exact emitted files and verifier
inputs, runs fresh offline verifier processes, and measures storage and message
bytes separately. Baseline issuer logs and out-of-band credentials are counted
explicitly. In-process logging timings establish no end-to-end efficiency ranking.
This comparison supplies no novelty claim over signed delegation ancestry.
