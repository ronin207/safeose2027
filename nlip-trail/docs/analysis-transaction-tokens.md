# OAuth Transaction Tokens: comparison by analysis

20 November 2026. The project plan lists OAuth Transaction Tokens as "run if time allows, otherwise by
analysis". This is the analysis. Nothing here was run.

Source: `draft-ietf-oauth-transaction-tokens-11` (30 July 2026), read in part: sections 1, 3 to
9.2.3, 12, 13.1, 13.2, 13.12, 13.13, 13.15 and 14. Not read: sections 10 and 11 (the token
service and the request format), 13.3 to 13.11, 15 to 17, and the identity-chaining draft that
section 14 points to.

Update, 21 November 2026: sections 10–11.5 and the relevant validation/security clauses
were checked in [the pinned draft](https://www.ietf.org/archive/id/draft-ietf-oauth-transaction-tokens-11.html).
The TTS authenticates and authorizes the requesting workload, validates the subject token,
and determines the subject and context. “Not a workload authentication credential” does
not mean the system carries no authenticated user context. The user-impersonation row
below is corrected accordingly. This remains analysis; no Transaction Token implementation
was run and no complete cross-domain identity-chaining system was evaluated.

Update, 22 November 2026, authorized by Takumi: case 7 now distinguishes a token's
domain-wide audience check from acceptance of a request. Section 12.2 permits workload
policy to use the token's data to decide whether to authorize the requested activity;
section 13.12 keeps workload authentication separate. A domain-wide audience alone
does not establish that a copied request will be accepted by another workload.
The prior analysis is preserved in
`results/archive/2026-11-22-103202-before-reporting-corrections/docs/analysis-transaction-tokens.md`.

## What the draft specifies

- One Transaction Token Service per trust domain issues a short-lived signed token for each
  incoming request (sections 3, 5.1).
- The token names the principal (`sub`), a unique transaction id (`txn`), the workload that
  asked for it (`req_wl`), a scope, and `tctx`: values that stay unchanged through the call
  chain, set by the token service from what the requesting workload supplied (section 9.2).
- Every workload checks the signature, that the token is for its trust domain, and that it has
  not expired, and passes the token on unmodified (section 12.2).
- The token travels in the HTTP header `Txn-Token` (section 12.1).

## What the draft says it does not do

- It is not valid outside its trust domain (section 9.2). Crossing domains is left to another
  draft (section 14).
- It is "not resistant to replay"; refusing a second use of the same `txn` is optional and
  per workload (sections 13.1, 13.2).
- It must not be used to authenticate a workload (section 13.12), so sender authentication
  still needs something else.
- When a token is replaced, the call chain must be kept, by a mechanism the draft leaves out
  of scope (section 13.15).

## Against our scenario

Our chain crosses two organisations: Alice and the assistant in OrgA, the go-between and the
service in OrgB. By section 9.2 a Transaction Token issued in OrgA is not accepted in OrgB. It
could cover only the OrgB leg, from the go-between to the service, with OrgB's token service
issuing it when the request enters OrgB.

| Plan's misuse case | Transaction Tokens on the OrgB leg, by analysis | Reason |
| --- | --- | --- |
| 1 Someone poses as the user | Depends on entry authentication and TTS issuance policy | Sections 11.3 and 11.5 require authenticated issuance and subject-token validation; the TTS can carry the user's identity into OrgB. This does not itself provide the user's signature on her exact original words |
| 2 A stolen login token is used | Depends on the credential and sender authentication | Subject-token theft depends on entry authentication; a stolen Txn-Token itself lacks intrinsic replay resistance (13.1), while workload authentication remains separate |
| 3 A go-between poses as the agent behind it | Not addressed | The agent behind it is in another trust domain |
| 4 An agent that signs nothing rewrites the request | Detected inside OrgB only if the request text is put in `tctx` | `tctx` is fixed by the token service from what the go-between supplied, so a go-between that rewrites before asking is not detected |
| 5 A note is removed | Cannot be posed | There are no per-agent notes; the token passes unchanged |
| 6 The first message is sent again | Not addressed | The first message is outside OrgB; inside OrgB the single-use check on `txn` is optional (13.2) |
| 7 A copy is sent to a different agent | The token's audience check alone does not distinguish recipients within the domain; request acceptance depends on workload authentication and policy | The audience names the trust domain, not one workload (9.2). Section 12.2 leaves activity authorization to the workload; 13.12 requires authentication to be handled separately. No executed acceptance outcome is claimed |
| 8 A forwarding agent's note is removed from the trail | Cannot be posed | No trail is returned to the user |
| 9 A revoked agent keeps sending | Not addressed by the token | Left to workload authentication and to the token service's issuance policy |
| 10 An agent widens the request | Same as case 4 | The token names the workload that requested it (`req_wl`), which credits the entry point, not the agent that changed the text |

## What this means for the comparison

- Transaction Tokens solve a neighbouring problem: keeping one request's context fixed across
  the services of a single organisation. What they fix is asserted by that organisation's token
  service. Our design has the user's own key sign her words, so the acting service in another
  organisation can check them without trusting the first organisation's services.
- They do not replace sender authentication or replay protection; the draft says so.
- Like the guidelines baseline, the token is an HTTP header, which UIUC's security hooks at
  commit `a93b66c` do not receive.
- Inside OrgB, a Transaction Token carrying the request text would do part of what our signed
  note does on that leg. We have not built or run that, and the cross-organisation part is the
  subject of a draft we have not read. This is not a claim that our design is better.
