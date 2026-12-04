# Incremental adoption under explicit deployment policy

Implementation integrated, 21 November 2026. Verification status is in `docs/completion.json`. This addresses the draft
deployment claim at Takumi's explicit instruction. It does not amend the approved acceptance
rules for the full protocol or claim strong verification through an unchanged agent.

An upgraded agent supports the full trail and authenticated adjacent hops. The operator may
also opt into legacy input at `/legacy/nlip`; `/nlip` remains protected. An unchanged client
can use the configured legacy URL without changing its code. A missing envelope at the
protected URL is refused, even when the legacy URL exists. Legacy input authenticates no
sender: anyone able to reach that URL may send it. The URL is a protocol boundary, not an
access-control mechanism.

Outbound legacy peers are named explicitly in deployment configuration. Discovery failure,
invalid credentials, revocation, or missing reply evidence never trigger fallback. Updating
a peer to the protected URL/configuration persists the protection requirement; a downgrade
would require an explicit configuration change. An existing conversation cannot change from
authenticated to anonymous or vice versa; a policy change requires a new conversation.

The deployment has two explicit policies (the configuration field retains the name `user_policy`). `full` requires the original and whole declared trail at every receiver, closes `/legacy/nlip`,
and refuses a known legacy gap before forwarding to it. A credentialed sender that removes the origin and re-signs a hop-only proof is refused with `full_required`. `compatible` permits the configured
legacy links and authenticates adjacent upgraded peers where possible. Its report says either
`authenticated_hop` or `unverified`, with `full_path_verified: false`. Upgrading the remaining
parties allows the same installed extension to process full requests; it does not turn a prior
partial observation into a verified complete path.

Unchanged forwarding agents create new text-only requests and replies. Any security metadata
they discard cannot be reconstructed by a downstream verifier. Such a service records an
unverified requester, or only its authenticated immediate sender where that hop has upgraded.
Neither record implies a verified user, original, or complete path. A user may reject a reply
after an action already occurred; that must not be counted as prevention.

Private requests require the full protocol. A known legacy gap or unsupported recipient
discovery must fail without falling back to plaintext original disclosure. Recipient-specific
private context is separate from the text handed to the forwarding model.

Checks are in `tests/test_compat.py`: staged upgrades with unchanged code, full-mode
success when all adopt, refusal at a legacy gap, envelope stripping, discovery failure,
conversation downgrade, and stripped replies. Separate-process TLS evidence is in `results/capabilities.json` and its generated Markdown;
the first failed route-layout attempt is retained in the dated archive.

## Configure a staged deployment

Provision with `--plan 2 --adopters service --user-policy compatible`, then use `--mode compat`
for every party's normal serve/ask command. Only the named adopter receives an extension;
the other parties run the existing forwarding code with no extension. Their endpoint
configuration points to the explicit legacy route when their next peer has adopted. Add
participants to `shared/adoption.json` and restart them with fresh conversations as they adopt.
Use `--user-policy full` once a complete path is required. Receivers must be configured with `full` to require full trails; this does not require changing their installed extension. Under explicit `compatible`, hop-only or anonymous requests remain allowed and original-request cancellation is unavailable because there is no authenticated origin/request id.

The baseline forwarding code is unchanged by adoption. It is this project's adaptation of
NLIP's sample model client, not a claim that upstream NLIP ships a forwarding agent.
