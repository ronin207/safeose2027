# Memo: identity and authentication across NLIP agents (SafeOSE '27, Area 02 entry)

Nov 18, 2026 · @Takumi Otsuka

## Issues

- NLIP’s message format lets a sender state its own name, and UIUC’s open-source NLIP security code never records who sent a request.
- NLIP’s login token works for whoever holds it. The security guidelines recommend tokens tied to the sender, but neither NLIP’s reference code nor UIUC’s framework does this. With a copied session code, we took over another user’s session.
- Nothing in NLIP’s message format marks a message as new, so an old message can be sent again.
- Identity is checked only at the first agent. When a go-between server forwards the request, the user’s side only ever meets the go-between.
- Each agent’s AI model rewrites the request, so the user’s own words are lost after the first agent.
- NLIP’s standards give no way to find an agent’s keys and do not cover issuing, renewing, cancelling or recovering them. The security guidelines also address key rotation, custody, certificate status and revocation/decommissioning, alongside sender-constrained tokens, lifetimes and refresh. The implementation question is how these controls work across NLIP forwarding agents.

Correction, 22 November 2026, authorized by Takumi: the last issue previously said the
guidelines cover only token lifetimes and refresh. The guidelines at commit `3ea9103`
also cover the controls listed above (sections 4.1, 4.2, 4.4, 4.7 and 4.8). The original
approved text is retained in `results/archive/2026-11-22-before-later-audit/memo.md`;
this correction does not change the chosen plan or its promised benefits.

## Proposal

- Make login tokens usable only by their owner, and refuse resent messages.
- The user’s app signs her exact words before any AI model restates them.
- Each agent that passes the request on adds a signed note of what it received, what it sent and whether it changed anything.
- The service checks the user’s signature and the whole trail before acting. The user’s app checks the trail again when the reply comes back.
- Each agent publishes its keys. NLIP’s login server issues, renews, cancels and recovers them, and can cancel a single request.

&#91;embedded content\]

## Benefits

- It addresses what Area 02 lists: identity across organisations, key management from issue to recovery, checking who is who between users and agents, and the trade-offs. How much of this is built depends on the plan chosen below.
- It uses NLIP’s own message format and UIUC’s existing add-on hooks, so it can be added to NLIP systems without changing the message format.
- Verification cost varies with path length and live credential checks; see the [scripted measurements](results/scripted.md) and [real-model measurements](results/models_repeated.md).
- It gives later checks on agent behaviour a reliable record to work from.

Timing correction, 22 November 2026, authorized by Takumi: the earlier "Each check took
under 1 ms" statement is not a general bound for the completed system. The retained
scripted run reports median whole-trail verification of 0.20 ms for one forwarding agent
and 1.77 ms for sixteen. The real-model run reports a 28.5 ms median for its largest
single hook, including login-server waits. These measure different operations; neither is
the end-to-end time added per agent. The previous memo is preserved in
`results/archive/2026-11-22-103202-before-reporting-corrections/memo.md`.

## Potential plans

- Implement sender and session authentication, replay protection, preservation of the signed original request, and verification of the forwarding trail by the acting service before execution and by the user’s app on the reply. Demonstrate a chain of agents across two organisations using preconfigured identities and trusted keys.
- Add authenticated identity and key discovery, rules for accepting other organisations’ credentials, and credential-status checks. Support credential revocation, withdrawal of trust and cancellation of individual requests at participating services.
- Extend credential management with automated enrolment, issuance, renewal, rotation, expiration and recovery. Add broader tests for lifecycle changes and interoperability with other NLIP implementations.

## Feasibility assessment

- The existing prototype supports signed requests, forwarding records and replay protection. It has been tested in one program with simulated agents; running real agents over a network is part of the remaining work. Sender and session binding, complete trail verification before execution, and demo integration also remain unfinished. The prototype supports a single chain of agents; requests that split across several agents are not supported yet.
- The second plan requires issuer-acceptance rules, authenticated discovery, credential-status handling and revocation updates, which remain to be implemented.
- The third plan has the most unfinished work, particularly automated lifecycle management, recovery procedures and interoperability testing before the 30 November deadline.
- The second plan is the recommended target for 30 November, with the completed first plan as the fallback.

## Impacts

- The first plan preserves the authenticated original request and makes recorded transformations attributable to their signers, providing verifiable evidence for audits and later behaviour checks. It cannot show that no unrecorded agent took part.
- The second plan reduces reliance on manually configured keys and enables services to authenticate participants across organisations and respond to changes in credential validity or trust.
- The third plan supports broader credential lifecycle and recovery scenarios. Shared tests help other NLIP implementations check whether they apply compatible verification rules.
- All three plans use NLIP’s existing message format and UIUC’s extension hooks, with cryptographic checks outside the AI model. Each would also consider privacy, usability, deployment and accountability trade-offs.
