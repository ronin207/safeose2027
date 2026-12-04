# Evidence review for completion

This records the scope of the current review; it does not replace historical reading
records or claim a complete literature survey. The broader question is what authenticated
evidence a service and user can verify across a chain of agents that rewrites requests.

## Area 02 scope

- Official brief checked 21 November 2026 through the web tool:
  https://safe-ose.github.io/hackathons.html (the Area 02 section on the page).
- The brief asks for cross-domain identity/credentials/trust, consideration of credential
  lifecycle, realistic multi-party authentication, and four kinds of trade-off. The project
  uses the memo's second-plan implementation target and third-plan design to address them.
- Takumi's 21 November instruction excluded submission packaging. No claim of hackathon
  submission readiness or adoption into an NLIP standard follows from research completion.

## Delegation ancestry — arXiv:2608.30387v1

- Retrieved 21 November 2026 through the web tool from
  https://arxiv.org/html/2608.30387v1.
- Status: selected primary-text sections read; artifact not executed. This turn read
  the system assumptions, construction and child-key-compromise argument (III–VI-B),
  alongside prior inspection of the deployment limitations. No complete artifact review.
- Correction: `docs/analysis-delegation-ancestry.md` previously claimed equivalent path
  evidence without matching the signed statements. The parent signatures cover different
  information. Its equivalence claim is now explicitly qualified.
- Evidential cap: comparison of the described predicates, not demonstrated interoperability,
  matched performance, or a proof that the two constructions are equivalent.
- Scope-out: behavioural correctness and endpoint collusion are not supplied by these
  signatures. The paper's trusted-runtime assumption must not be silently dropped.
- Teaches us: identify the statement each signer endorses before comparing signature costs.
- Added: a common-assumption, common-unit-cost analysis and a child-output counterexample
  from our verifier predicates. This satisfies an analytical comparison only; it establishes
  neither a measured efficiency ranking nor equivalence of complete evidence. No new
  novelty work or additional implementation is authorised by this ledger.

## OAuth Transaction Tokens — draft-ietf-oauth-transaction-tokens-11

- Genre: normative Internet-Draft, revision 11; retrieved 21 November 2026 through the web
  tool from https://www.ietf.org/archive/id/draft-ietf-oauth-transaction-tokens-11.html.
- Status: selected sections read, below full-text `read` status. Sections 10–11.5 were added
  to the prior reading of issuance context, validation and security clauses. No implementation
  or cross-domain identity-chaining system was executed.
- Correction: the TTS authenticates the workload and validates its subject token. The old
  table's categorical dismissal of authenticated user context was unsupported. The table now
  makes that outcome depend on entry authentication and issuance policy.
- Scope-out: workload authentication remains separate; replay state is optional; cross-domain
  identity chaining is not evaluated here. A user signature on exact original words is a
  different assertion from TTS-issued context.
- Teaches us: distinguish who establishes a context claim from who carries it onward.
- Struggles at: reasoning about a cross-organisation path from a single-domain token alone.
- Evidential cap: requirements of this pinned draft, with explicit configuration assumptions;
  no claim of superiority or a completed survey.

## NLIP sample-agent adaptation — nlip_soln

- Genre: open-source code; the checked local clone reports commit
  `170ec1a422c3def425e07a1471b993b667d139c4`.
- Retrieved/reviewed 21 November 2026 from the existing local git clone in Claude's scratchpad;
  upstream https://github.com/nlip-project/nlip_soln. Selected files reviewed:
  `nlip_soln/genai.py` and `nlip_soln/chat/chatbot.py`; not a whole-repository audit.
- Code observation: the sample extracts text, calls the local model client, and returns NLIP
  text. Our adaptation reuses `GenAI` and `OllamaClient` with the differences declared in
  `nlip_trail/third_party/nlip_soln_genai.py`; it uses UIUC's server for security hooks and
  adds forwarding. It does not reuse the sample's `SafeApplication` server class.
- Scope-out: this does not establish interoperability with the sample server or a second
  NLIP implementation. Tests and current network/model runs verify the adapted path only.

## Report and source-metadata audit — 24 November 2026

Takumi now includes the report, author names/affiliations and open-source repository
preparation. Demo recording and video remain excluded; licence, commits, publishing
and submission await his decision. This supersedes the earlier packaging exclusion
only for those named deliverables. The implementation and optional research scope
are unchanged.

The 16 plan sources were inventoried against primary records for bibliography metadata;
the results, explicit unknowns and links are in
`docs/report-source-metadata-2026-11-24.md`. Retrieval on 24 November used the web
tool for venue pages, RFCs, standards and arXiv; the GitHub connector for pinned
commit metadata and package/README content. Metadata status is **inventoried**, not
a full-text literature review. Undated pages, unknown individual authors and the
unestablished original observation revisions for nlip_sdk/nlip_client remain labeled.

Decision-bearing primary-text passages checked for the report:

- RFC 9421 introduction and §1.3: HTTP signatures are not inherently limited to one
  transport hop. Evidential cap: described standard capability, not a new deployment.
- NLIP guidelines at `3ea9103186b609047cd6c0918e3b413695f7b658`, §§4.1, 4.2 and 4.6:
  identity controls include delegated flows; message signatures and chain-wide logs
  cannot be summarized as connection-only protections. Selected sections read, not
  whole-guideline implementation conformance.
- Ancestry v1, header and construction/child-key-compromise passages: metadata and the
  existing distinction between parent-endorsed child manifest and our outgoing note
  were checked. No artifact run or new equivalence claim. Earlier scope-outs stand.
- Transaction Tokens revision 11, header/context scope: author/date/version and
  single-trust-domain framing checked against the primary body. Earlier analytical
  limits stand; cross-domain identity-chaining work was not studied.
- ECMA-434 §7.1.2: client authentication of the contacted agent is already specified.
  ECMA TR/113 cover corrects the draft bibliography's descriptive “NLIP use cases”
  to the publication title “Explanatory guide to the Natural Language Interaction
  Protocol (NLIP).” No standards-wide absence claim follows from these checks.
- Official hackathon submission/Area 02/judging sections: format and criteria checked.
  This does not authorize excluded recording/video or release actions.

Report claim and numeric audit: an independent review dated 24 November 2026, kept outside this repository.
The broader question stays unchanged. This audit supports bounded engineering
reporting, not closure of a research question, novelty or a new prior-work campaign.
