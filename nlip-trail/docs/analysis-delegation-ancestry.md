# Signed delegation ancestry: comparison by analysis

20 November 2026. The project plan lists signed delegation ancestry, with both organisations signing
each link, as compared "by analysis, under the same assumptions and costs", and says that if
such a design gives equivalent evidence the report says so. This is that analysis. Nothing
here was run: we did not build or execute their design.

Source: L. Liu and H. Yu, "Attesting Outputs and Delegation Ancestry in Multi-Agent AI
Systems", arXiv:2608.30387v1, 31 August 2026.
Read depth, 22 November 2026: v1, the only version listed that day, was read at full text
as Claude's reading ledger measures it (28k characters, pages 1 to 8; page 9 is one
reference), as reported in Takumi's handoff. Their artifact was not opened.

## What their design does

- Problem: evidence after an incident. Which operator released these exact bytes, and did the
  parent operator approve this hand-off to another operator.
- Layer 1: the operator's runtime, not the agent, signs a hash of each released output.
- Layer 2: three ways to record the path. In a signed linked list and a Merkle variant, only
  the child signs its link to the parent. In the co-signed DAG, parent and child both sign one
  statement that covers the parent's record and every field of the child's.
- Their separating result: if a child's key is stolen, the single-signer designs accept a
  record that attaches the child to any visible parent; the co-signed DAG rejects it, because
  the parent never signed. They state this as a definition and a theorem.
- Cost they report: the parent must be online to co-sign, and a refused or late co-signature
  fails the hand-off.

## Correction from primary-text review, 21 November 2026

The earlier categorical equivalence claim below was too broad. Sections V-D and VI-B1
of [the primary text](https://arxiv.org/html/2608.30387v1) specify a parent co-signature
covering the child's complete manifest, including its output commitment. Our parent signs
its outgoing request and intended receiver before the child's output exists. That does not
establish parent consent to the same child manifest. This is an analytical distinction,
not an executed attack or a novelty claim. The artifact has not been run.

The common comparison is limited to recorded adjacency under honest signing runtimes,
trusted key resolution, and uncompromised keys. For the stronger child-key-compromise
property, the signed fields and acceptance predicates must be matched explicitly before
claiming equivalence. The unmatched timing figures below establish no efficiency ordering.

## Common setting used for the analysis

Compare a single declared chain with trusted signing runtimes, trusted key admission,
uncompromised keys except in the explicitly named child-key-compromise case, and an attacker
who can alter the presented messages. Neither comparison assumes the signatures judge the
meaning of a rewrite. Discovery, live status queries and cancellation are additional costs
of our second plan, not free advantages over the paper's registry.

At that common scope, both constructions check signed predecessor relationships. The
specific parent-endorsed statement differs as described above. Comparing full-path
verification requires accounting for every record and cross-organisation endorsement;
both grow with the path length. A constant-factor speed ranking is not established by
the published timings. Removing the parent's endorsement of the child's later record
would change the compared property and cannot count as an equal-security speedup.

## Comparison of the forwarding records

The earlier assessment was “On the path, yes”; this is not a verified equivalence result.
The original analysis is preserved in `results/archive/2026-11-21-before-completion/docs/`.

- In our design the sending agent's own note names the receiver, and the receiver's note must
  name that sender and match the hash of what the sender said it sent
  (`nlip_trail/core.py`, `verify_trail`). Each hand-off is therefore covered by a statement
  from both ends, but the statements signed are not identical to their co-signed manifest.
- The difference is when the parent's statement is made. Theirs is a co-signature at the time
  of the hand-off, which needs a round trip. Ours is made by the sender as it sends, so there
  is no handshake. A stolen child key cannot attach itself to a parent that never addressed it.
  This does not establish the paper's stronger
  manifest-consent property. In our tests this is the case of an agent of another
  organisation hidden from the path (K2 in `results/second_plan.md`) and the broken-link cases.
- Different signing times also change what is endorsed. We do not claim the same evidence
  at lower coordination cost. The project plan already says signed per-agent records are not ours.
- Under the stated uncompromised-key assumptions, our tests refuse removal, transplantation
  and alteration. The paper reports rejection for its defined structural edits in Table V;
  we have not reproduced that table or established a one-to-one mapping of all test inputs.
  Both leave collusion of the two ends of a hand-off, and an agent
  that never records itself, outside what signatures can show. Both state that the record says
  what was signed, not whether it was right.

## What each has that the other does not

| | Theirs | Ours |
| --- | --- | --- |
| The user's own signed request, carried to the acting service | No | Yes |
| Check integrated into the NLIP service before action | Not the evaluated integration; evidence is presented for audit | Yes |
| Signing outside the AI model | Trusted deployer runtime | Agent server and security extension; no independently attested runtime |
| Limit on how many children one parent may have | Yes, with verifier state | No; one onward request per request |
| Declared path length, to catch a shortened path | Yes | The service's signed receipt covers the trail it verified; the user's app compares |
| Key discovery, status and revocation through a login server | Local admission and local key revocation; no login-server discovery or distributed status propagation | Yes |
| A stated security definition and proof | Yes | No |
| Run in a cloud deployment across zones | Yes | No; one machine |
| Inside NLIP's message format and UIUC's hooks | No; A2A and MCP | Yes |

## Comparison at matched assumptions and unit costs

This is a construction-level analysis, not a benchmark or a proof of our implementation.
Use one linear path, the same honest runtime/key-admission assumptions, the same signature
and hash unit costs, and exclude discovery, transport, models and status checks from both
path-verification budgets. Let `f` count our forwarding notes, `n` their attested records,
and `c` their cross-deployer edges; these record counts are not interchangeable.
Our `verify_trail` checks the origin and `f` note signatures, plus predecessor/content hashes;
credential checks are additional. Its path-only budget is `(f+1)S + H_ours(f)`.

In the co-signed DAG, each record carries its issuer's primary signature, and each
cross-deployer edge adds a parent and a child signature over one edge statement
(sections IV.A and V.D). A verifier of `n` records with `c` cross-deployer edges therefore
checks `n + 2c` signatures and `n − 1` parent hashes, plus one output hash per attested
output. This count is our derivation; the paper prints only the linked-list count of one
hash and one signature per hop (section V.B). These are logical record/edge signature
checks and explicit parent/output hashes, not a count of hashing internal to the primitives
or an instrumented count of the unopened artifact.

In our four-party scenario, by our mapping, their three agent/service records have one
cross-deployer edge (`n = 3`, `c = 1`), giving 5 signature checks with no user object.
Our evidence has 4 signatures: the user's original, two forwarding notes and the service
receipt. The receipt adds one check to the path-only budget above. Both counts exclude
credential/status validation and transport proofs; they do not count every verification
repeated across the live request/reply path. A cross-deployer edge in their design needs
the parent online for one co-signature round trip; ours needs no co-signature round trip.
The signed statements differ, so these counts give no ranking at equal guarantees.

The distinguishing counterexample for our construction is a compromised child key after
an honest parent has addressed that child. The attacker can sign a different child output
while retaining the parent's valid outgoing note. `verify_trail` checks receipt of the
parent's bytes and permits a signed rewrite; it never asks the parent to endorse those later
child bytes. Thus our checks do not establish consent to that complete child manifest.
Conversely, an unaddressed child cannot reuse that note: the expected-addressee predicate
fails. These are deductions from the predicates, not two executed cross-implementation tests.

For the common property of authenticated recorded adjacency with uncompromised keys,
the analysis establishes no extra security from our notes over signed ancestry. For complete
child-manifest consent, ours lacks the compared endorsement. For user-original preservation,
session binding and pre-action NLIP enforcement, ours supplies application-specific checks;
this is implementation scope, not evidence that the ancestry construction could not be
extended. A numerical efficiency ranking remains unavailable and is not claimed.

## Historical measurements with unmatched settings

Our historical figures below are retained from the 20 November analysis. The corresponding
files were preserved under `results/archive/2026-11-21-before-completion/results/`
before regeneration; current top-level results must not be cited as their provenance.

| | Theirs, as printed | Ours, as measured |
| --- | --- | --- |
| Evidence size | 2,096 bytes in their live workflow | 2,087 bytes with one forwarding agent, 2,927 with two |
| Path check alone | 499.2 microseconds at depth five | 0.91 ms for two agents, 5.22 ms for sixteen |
| Added to a real-model request | 42.3 ms (5.5%) over no evidence, 30 tasks | Not pinned down: 91 ms (47 to 136) and 27 ms (-80 to +135) over NLIP as shipped in two runs of 60 |

Their figures exclude TLS and any login server and use a local list of keys. Ours include TLS,
login-server questions and the cancellation check. The two sets were measured on different
machines and workloads, so they do not show which is cheaper.

## What the comparison supports

- Both designs record signed relationships along a path. Equivalence of their complete
  evidence is not established; see the correction above. We claim no advantage over it.
- What our entry adds is outside their stated goal: the user's exact words signed and checked
  before the service acts, refusal of a resent request before the service acts, across
  agents that rewrite it, and
  credential discovery, status, revocation and cancellation through NLIP's login server,
  all inside NLIP's message format. That is where
  the project plan says our case rests.

Replay is within their stated objectives at a single verifier with a persistent nonce
store (objective O1, Table III, section III.F); they state no cross-verifier replay store.

## Scope after the draft-capability implementation

This comparison concerns the full signed forwarding-trail profile and its stated evidence.
The added selective-disclosure and gradual-adoption profiles do not establish novelty over
this paper or the wider literature. They use recipient encryption, salted commitments and
explicit compatibility policy; no matched implementation comparison of those additions has
been run. Their measured benefits and costs belong to the NLIP implementation evaluation,
not to a claim of strongest novelty or an equal-security speedup over delegation ancestry.
