# Trade-offs: privacy, usability, deployment, accountability

22 November 2026. The two implementation choices below were explicitly selected by Takumi.
The memo has a dated baseline correction; the draft plan is unchanged. Verification status is recorded separately
in `docs/completion.json`; a design description does not establish completion. No usability
study with people or independent cryptographic audit has been performed.

## Privacy

The draft promises that each agent receives only the user's sentences it needs. The
`privacy` profile implements a configured disclosure policy: common task lines for the
forwarding chain, separately encrypted context for each named recipient, and the exact
signed original encrypted to the acting service. The service verifies the original before
acting. Its receipt binds the disclosure manifest and the declared trail; the user's app
requires both. The ordinary `full` profile retains the earlier all-original-visible behavior
and must not be described as providing selective disclosure.

The policy belongs to a fixed application workflow with one sentence per line. It specifies
which lines each agent needs; a language model does not infer the confidentiality boundary.
An agent's local code can access its private context separately, while the stateless model
that writes the forwarded request receives only common text. This implements distinct
recipient disclosures, not merely one common redacted copy for everyone.

Every participating agent still learns the user identity and request id. Recipients, line
counts and indices, approximate encrypted lengths, and the returned path are also visible.
Login servers observe credential checks and the service's per-request cancellation check.
An authorized recipient can deliberately leak its plaintext; stolen recipient keys expose
past boxes sealed to those keys. The system does not provide anonymity or forward secrecy.

The fixed service handler returns only public text. A different service that puts private
content in its reply would disclose it upstream. That application boundary must be preserved.
See `docs/privacy-design.md` for the exact key-discovery, encryption and receipt rules,
`results/capability_bytes.md` for measured sizes, and `results/capabilities.md` for deployment
results. The in-process wire check and TLS/model log checks cover different observation points.

## Usability

The app signs, discovers keys, seals context and verifies replies automatically; no additional
cryptographic action or confirmation is requested per request. The operator must provision
identity keys, trust rules and the workflow's disclosure policy. The application must already
produce the configured sentence-line template. Arbitrary free-form prose is not automatically
classified by sensitivity, and changing sentence order without changing the policy can disclose
the wrong content. This is a configuration constraint, not a demonstrated general usability result.

The user sees the verified path, the agents whose text changed, and what the service acted on.
Several agents can legitimately rewrite a request; change flags alone do not identify the
agent that introduced a specific harmful addition. Cancellation can prevent only requests
whose service-side check occurs after the cancellation is recorded; it cannot undo an action.
`results/enforcement.md` measures pre-recorded cancellation and `results/timings.md` separately
measures the in-flight race. Refusal codes have not been tested with users.

## Deployment

The `compat` profile lets operators upgrade one participant at a time. Upgraded parties
understand full trails and authenticated adjacent hops. Explicitly allowed legacy clients use
`/legacy/nlip`; `/nlip` remains protected. This route shape matters: UIUC's unchanged client
normalizes endpoints to end in `/nlip`. The first TLS attempt used an incompatible route,
failed four adoption cases, and is preserved under
`results/archive/2026-11-21-capability-first-attempt/`.

Legacy input asserts no authenticated user. Partial paths report `authenticated_hop` or
`unverified`, with `full_path_verified: false`. Full policy is enforced at every receiver, closes the legacy route, and refuses a known legacy gap before
forwarding; missing credentials, discovery failures and stripped evidence never trigger a
fallback. Authenticated conversations cannot become anonymous by removing protection.
Once every party has adopted, configuring `full` makes the installed extension require full requests on ingress. Explicit `compatible` still permits weaker requests and cannot enforce original-request cancellation. Privacy
requires complete participation and never falls back to exposing the original.

All profiles remain inside an NLIP submessage and UIUC's security hooks. The forwarding code
still explicitly links its inbound request to its outbound request. The separate legacy route
is an opt-in application endpoint, not a new NLIP standard or an authorization mechanism.
The default full profile remains protected. An operator who enables legacy input knowingly
permits requests without end-to-end authentication at that endpoint.

The design needs one login server per organisation, trusted TLS endpoints, synchronized clocks,
and a single text-only chain. Replay memory is process-local: restarts forget it and replicas
do not share it. Credential status can remain good until the cache expires; a cancellation check
requires fresh service-side contact with the user's login server. An outage cannot extend a
cached answer's expiry. Timings and status-transition delays are measured in the result files;
old measurements are retained under their source versions, not silently applied to new code.

## Accountability

The draft's qualification holds: a signature shows what its signer claimed; it does not decide
blame or prove a rewrite correct. The service verifies every declared link before execution;
a discrepancy in the returned trail is caught by the user after execution. An unrecorded helper
cannot be discovered from signatures. Colluding signers or parties sharing keys can create
consistent false accounts of their own work.

The privacy receipt binds what was disclosed and to whom without publishing private plaintext
or its unsalted hash. Recipient labels do not prove that those recipients kept the content secret.
Normal deployments persist signed evidence before the service acts and retain the reply,
actual signed status answers and hash-checkable intermediate content for offline checks.
Private openings remain in separate recipient-local files. The service's signed acceptance
statement binds its ingress checks even when the handler takes a long time. Local durable
records do not prevent an operator from withholding or deleting evidence, and signed dates
are claims rather than trusted timestamps. See `docs/later-audit.md` for verification and
`results/audit_comparison.md` for the matched comparison with retained signed HTTP logs.
The analysis of delegation ancestry and Transaction Tokens remains explicitly analytical;
these capabilities do not establish strongest novelty or a general efficiency advantage.
