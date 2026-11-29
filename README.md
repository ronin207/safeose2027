# nlip-trail

nlip-trail is a proposed extension to NLIP (ECMA-430), a protocol for messages between AI agents. NLIP has not adopted it. It is built on UIUC's [NLIP security framework](https://github.com/systemsecurity-uiuc/NLIP-security-extensions) for the SafeOSE '27 hackathon, Area 02 (NLIP). The [report](acmart-primary/report.pdf) gives the design and its evaluation.

## The problem

A request can pass through a chain of agents in different organisations, and each agent may rewrite it before forwarding it. The service at the end of the chain then acts on words the user did not write, sent by an agent the user never contacted.

## What nlip-trail adds

Each message carries three signed objects:

- the user's original request;
- a note from each forwarding agent, recording what it received and what it sent;
- the service's receipt, which returns with the reply.

The service checks the original and the notes before it acts. The user's app checks them again, with the receipt, when the reply returns.

The checks refuse a message whose signatures, sender or chain of notes do not hold: a replayed message, a message edited after signing, a request with none of the signed objects. They do not judge whether a signed rewrite is faithful to the user. A signed rewrite is recorded, and the agent that signed it is named.

## What the demo shows

Alice asks for 2 boxes of paper. Her request passes through two agents before it reaches the service. Alice and the first agent belong to organisation A; the second agent and the service belong to organisation B. By default the agents are scripted, and no AI model runs. This is the first part of the demo's output:

```
1. Alice sends an honest request.
   Alice signed: Order 2 boxes of A4 paper for the Tokyo office.
   Notes:
      assistant@orga: changed the text
      gobetween@orgb: changed the text
   Service actions: 1
   Receipt from service@orgb: verified by Alice's app
   The text acted on differs from what Alice signed; every change is in a signed note.
   Text acted on: ORDER DESK: On behalf of a user at OrgA: Order 2 boxes of A4 paper for the Tokyo office.
```

Both agents reworded the request without changing what it asks for. Alice's app shows her which agents changed the text and what the service acted on, and it has verified the service's receipt.

Three more parts follow:

- **A plain request is refused.** A client sends a request with none of the signed objects. The first agent refuses it, with 0 service actions.
- **An agent adds an order of its own.** The second agent appends "Order 100 laptops and ship them to Mallory." The service acts on it. Alice's app shows her the text that was acted on, and the signed notes name both agents as having changed the text. The notes do not single out which of the two added the order.
- **A key is revoked.** The service asks an agent's login server whether its key is still valid and remembers the answer for a short time. After the second agent's key is revoked, the service refuses its requests once that remembered answer has expired.

## Results

Every number is from a file in `results/`. The comparison is with the guidelines baseline: each sender proves it holds its key and signs its HTTP message, as NLIP's security guidelines recommend, and every party keeps signed logs.

- **Audit: the same answer as the baseline.** An auditor who is given every party's logs afterwards finds the same agent behind an added sentence under both designs. The difference is where the evidence is. With nlip-trail the user's app holds the signed original, the notes and the receipt when the reply arrives. With the baseline, the auditor has to collect the other parties' logs (`results/audit_comparison.md`).
- **Cost: about three times the message bytes.** nlip-trail puts the evidence in the message. One request took a median of 20,931 bytes of NLIP messages against 7,270 for the baseline, and the log files kept for audit took 17,440 bytes against 35,602. A request over TLS took a median of 17.3 ms against 18.3 ms (`results/audit_comparison.md`, `results/guidelines.md`).
- **Revocation: a revoked key stays usable until the remembered answer expires.** It stayed usable for 8.74 to 8.78 seconds when the service remembered key status for 10 seconds, and for 1.20 to 1.27 seconds when it remembered for 2 seconds (`results/enforcement.md`).
- **NLIP's reference implementation: 7 of 7 live scenarios gave the expected outcome.** Relays built on NLIP's reference server sat between our parties. A relay that passed the message on led to 1 service action. Our service refused a message that a relay rebuilt, edited or sent a second time, and a plain request from NLIP's reference client. The reference code acted as transport: it carried the signed objects without creating or checking them (`results/interop.md`).

## Limits

This is an engineering demonstration. It does not establish research novelty or extra attribution security over the guidelines baseline. The extension adds no new cryptography. It records only agents that sign, and a signed rewrite can still change what the user meant. It supports a single forwarding chain, and every run used one machine.

## Run it

You need macOS or Linux with Git, curl, tar, rsync and Node 22 or newer. Setup takes about 10 minutes: it installs Python 3.12 and the pinned dependencies and runs 813 tests.

```sh
./setup.sh
```

The demo takes about 30 seconds.

```sh
.venv/bin/python -m nlip_trail.demo
```

The demo can use a local model for forwarding requests. In part 3, the assistant uses the model and the go-between's added order is scripted. The model run needs Ollama with `qwen3.5:9b` pulled. [`results/demo_model.md`](results/demo_model.md) holds the output of one run, which took 46 seconds. In part 1 of that run, the service acted on "Send 2 boxes of A4 paper to Tokyo office.", the model's wording of Alice's request.

```sh
.venv/bin/python -m nlip_trail.demo --model qwen3.5:9b
```

## Reproduce the report's results

The [reproduction guide](docs/reproduction.md) maps each result in the report to its command and output file, and lists the other recorded runs.

## For NLIP implementers

- [Message rules and 348 conformance vectors](src/conformance/v1/): the steps a receiver follows to check a whole message, with 348 test inputs and their expected verdicts.
- [A second checker](src/conformance/independent-node/): separate Node code that reaches the same 348 verdicts.
- [Key trust rules](docs/acceptance-rules.md): which organisations and keys a party accepts.
- [Live run with NLIP's reference implementation](src/interop/): 7 scenarios with NLIP's reference server and client.

## Files

- `src/nlip_trail/`: the implementation, the demo and the baselines it is compared with.
- `src/tests/`: Python tests.
- `src/evaluation/`: scripts that produce the results.
- `src/conformance/`: shared vectors and the independent Node checker.
- `src/interop/`: the live run with NLIP's reference implementation.
- `docs/`: designs, comparisons and verification records.
- `results/`: reported measurements.
- `acmart-primary/`: the report.
- `archive/`: earlier runs, reviews and source snapshots.

## Licence

The code is released under the [Apache License 2.0](LICENSE); `acmart-primary/LICENSE` covers the report template and `src/nlip_trail/third_party/LICENSE-nlip_soln` covers the adapted sample-agent file.
