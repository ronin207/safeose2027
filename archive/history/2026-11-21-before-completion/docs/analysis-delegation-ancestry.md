# Signed delegation ancestry: comparison by analysis

20 November 2026. `plan.md` lists signed delegation ancestry, with both organisations signing
each link, as compared "by analysis, under the same assumptions and costs", and says that if
such a design gives equivalent evidence the report says so. This is that analysis. Nothing
here was run: we did not build or execute their design.

Source: L. Liu and H. Yu, "Attesting Outputs and Delegation Ancestry in Multi-Agent AI
Systems", arXiv:2608.30387v1, 31 August 2026. Read depth as the reading ledger measures it:
partial. The whole converted text (8 pages with references) was opened on 20 November, and the
ledger counted part of it. Their artifact was not opened.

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

## Is the evidence equivalent to our forwarding notes

On the path, yes.

- In our design the sending agent's own note names the receiver, and the receiver's note must
  name that sender and match the hash of what the sender said it sent
  (`nlip_trail/core.py`, `verify_trail`). Each hand-off is therefore covered by a statement
  from both ends, as in their co-signed DAG.
- The difference is when the parent's statement is made. Theirs is a co-signature at the time
  of the hand-off, which needs a round trip. Ours is made by the sender as it sends, so there
  is no handshake. A stolen child key cannot attach itself to a parent that never addressed it,
  for the same reason as in their design. In our tests this is the case of an agent of another
  organisation hidden from the path (K2 in `results/second_plan.md`) and the broken-link cases.
- This is the same evidence obtained at a different moment. It is not new, and `plan.md`
  already says the idea of a signed record at each agent is not ours.
- A removed middle agent, a note moved to another request, and an altered earlier note are
  rejected in both designs. Both leave collusion of the two ends of a hand-off, and an agent
  that never records itself, outside what signatures can show. Both state that the record says
  what was signed, not whether it was right.

## What each has that the other does not

| | Theirs | Ours |
| --- | --- | --- |
| The user's own signed request, carried to the acting service | No | Yes |
| A check before the service acts | No; evidence for afterwards | Yes |
| Output signed by a runtime separate from the agent | Yes | No; each agent's server signs |
| Limit on how many children one parent may have | Yes, with verifier state | No; one onward request per request |
| Declared path length, to catch a shortened path | Yes | The service's signed receipt covers the trail it verified; the user's app compares |
| Key discovery, status and revocation through a login server | No; a local list of admitted operators, rotation not implemented | Yes |
| A stated security definition and proof | Yes | No |
| Run in a cloud deployment across zones | Yes | No; one machine |
| Inside NLIP's message format and UIUC's hooks | No; A2A and MCP | Yes |

## Costs are not matched

| | Theirs, as printed | Ours, as measured |
| --- | --- | --- |
| Evidence size | 2,096 bytes in their live workflow | 2,087 bytes with one forwarding agent, 2,927 with two |
| Path check alone | 499.2 microseconds at depth five | 0.91 ms for two agents, 5.22 ms for sixteen |
| Added to a real-model request | 42.3 ms (5.5%) over no evidence, 30 tasks | Not pinned down: 91 ms (47 to 136) and 27 ms (-80 to +135) over NLIP as shipped in two runs of 60 |

Their figures exclude TLS and any login server and use a local list of keys. Ours include TLS,
login-server questions and the cancellation check. The two sets were measured on different
machines and workloads, so they do not show which is cheaper.

## What the comparison supports

- For the forwarding path alone, their co-signed design gives equivalent evidence. We claim
  no advantage over it there.
- What our entry adds is outside their stated goal: the user's exact words signed and checked
  before the service acts, replay refusal across agents that rewrite the request, and the key
  lifecycle on NLIP's own login server, all inside NLIP's message format. That is where
  `plan.md` says our case rests.
