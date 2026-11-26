# Trade-offs: privacy, usability, deployment, accountability

Nov 20, 2026. Area 02 asks for these four, and `plan.md` lists one line for each. This
document states what the built system does, from the code and the measurements. Where that
differs from the plan's line, it says so. No trade-off here was studied with people.

## Privacy

Plan's line: "each agent receives only the user's sentences it needs, but every agent learns
who the user is, and one request number links the request across agents."

- **The first half does not hold.** Every agent's server on the path receives the user's whole
  original message, because her signed request travels unchanged to the acting service.
  Nothing trims it per agent. The agent's handler and model do not receive it: the extension
  removes the envelope first, so they see only the wording of the agent before them.
- Every agent learns the user's identity (`alice@orga`), as the plan says.
- One request id is in the user's signed request and in every note, so any two parties on the
  path can link what they saw, as the plan says.
- Each note holds hashes of what its agent received and sent, not the text. An agent sees the
  wording of the agent immediately before it, and its server sees the user's original; it does
  not see the wording of agents further back.
- The reply carries the whole trail back, so the user's app and every agent on the way back
  learn the identities of all agents on the path, including another organisation's internal
  agents.
- Login servers learn about traffic. The acting service asks the user's login server about
  each request, so the user's organisation learns that this request reached that service, and
  when. Parties also ask each login server whether its agents' keys are still good, so an
  organisation learns which other parties are checking its agents.
- The guidelines baseline exposes less of the request: its tokens name the user and the chain
  of agents but carry no request text.

## Usability

Plan's line: "the user does nothing extra."

- Holds for each request. The user's app signs and checks; there is no prompt.
- It leaves out setup. The user's app must hold a key that an administrator enrols at the
  login server. Enrolment by the user or the app is the third plan and is design only.
- What the user gets back: the path, which agents changed the text, and what the service acted
  on. When several agents reword the request, as all 60 real-model requests showed, the app
  can say that the text changed but not which agent added what.
- Cancelling a request works only until the service asks about it. With scripted agents that
  window was under 10 ms (`results/timings.md`). A user cannot rely on it to stop a request
  already sent; it was not measured with real models.
- A refusal reaches the user as a short code. No wording for people has been designed or
  tested.

## Deployment

Plan's line: "agents can adopt it one at a time, inside NLIP's message format."

- **"One at a time" does not hold.** Every party on a path must run the extension in the same
  configuration. A message without the envelope is refused, and a party in a lesser
  configuration refuses a message that carries a trail
  (`tests/test_second_plan.py`, the same-configuration test). Adoption is path by path.
- "Inside NLIP's message format" holds. The envelope is one submessage; the agent's handler and
  model never see it.
- Per agent: one security extension registered on UIUC's hooks, plus one line in the forwarding
  code that links the request received to the request sent, because the hooks do not cover what
  happens inside an agent.
- Per organisation: one login server. Ours is NLIP's development login server with an added
  app; its own files are not changed.
- Size: about 1.3 KB added to the user's message, and about 0.85 KB more per forwarding agent;
  at most 16 forwarding agents (`results/scripted.md`).
- Time with real models: 49 ms per forwarding agent in one run (95% interval 6 to 92), and
  27 to 91 ms per request with two agents across runs (`results/per_agent.md`,
  `results/models_repeated.md`). With scripted agents it is about 1 ms slower per request than
  the guidelines baseline (`results/guidelines.md`).
- Availability: with the cancellation check on, nothing is acted on while the user's login
  server is unreachable. With it off, requests continue until remembered key statuses expire.
- A revoked key keeps working until its remembered status is asked again: remembered for 10
  seconds by default and asked again from 9 seconds on. Measured over TLS: last action 6.0 s
  after the revoke command returned.
  The guidelines baseline stops a revoked forwarding agent on its next request.
- Not covered: each server keeps its memory of seen messages in its own process, so a restart
  forgets it and two copies of one server do not share it. Clocks must agree within seconds.
  Only single chains and text requests are accepted.

## Accountability

Plan's line: "each note shows what its signer claimed; it does not by itself decide who is to
blame."

- Holds as written.
- The acting service's signed receipt records the trail it verified and the content it acted
  on, and the user's app checks the returned trail against it. A note cut from the returned
  trail is caught then, after the action.
- Naming the agent that changed the request works from the notes alone only when a single
  agent changed it. Otherwise it needs the text each agent sent, checked against the hash in
  its note (`tests/test_audit.py`). Nothing in the system keeps those texts.
- An agent that never records itself, or that passes work to a helper and signs the result,
  cannot be found from signatures.
- Two parties that share keys, or the two ends of one hand-off acting together, can sign any
  trail they like.
- The system writes no durable audit log. The service's record and the user's report exist in
  memory and in the demo's log files only.
