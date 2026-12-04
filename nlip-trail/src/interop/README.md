# Live exchange with NLIP's reference implementation

Our parties run on UIUC's NLIP security framework. This folder puts code built only on NLIP's reference implementation (nlip_sdk 0.1.3, nlip_server 0.1.3 and nlip_client b91edb7, from github.com/nlip-project) on the live path between them, in a separate Python environment that does not import our code or UIUC's.

## Run

```
./setup.sh
./src/interop/setup_reference.sh
.venv/bin/python src/interop/run_interop.py
```

`setup_reference.sh` builds `.venv-nlip-reference/` from `requirements-reference.txt`. The run takes about 20 seconds, writes `results/interop.json`, `results/interop.md` and `results/interop-live-vectors.json`, and exits non-zero if any scenario or Node checker verdict differs from its expected value.

## Pieces

- `relay.py`: an NLIP server built with `nlip_server.setup_server`. It parses each request into nlip_sdk's `NLIP_Message` and sends it on with `NLIP_HTTPX_Client`. `RELAY_MODE` chooses what it sends: the parsed message (`pass`), a new text message with the same text (`rebuild`), the message with its text replaced (`edit`), or the parsed message twice (`twice`).
- `run_interop.py`: provisions our four parties with fresh keys per scenario (first plan, keys configured by hand), points one or two of them at a relay, sends Alice's request and records the result, the service's actions and each relay's log.
- `check_live.mjs`: runs the bodies that the relay sent to the service through the independent Node checker in `src/conformance/independent-node/`, imported without changes.

## Scenarios

| Scenario | What happens | Expected |
| --- | --- | --- |
| pass-both-hops | relays on Alice to assistant and on go-between to service | service acts once; Alice verifies the receipt and the path alice, assistant, gobetween, service |
| rebuild-before-service | relay before the service builds a new message from the text | refused, `no_envelope` |
| edit-before-service | relay before the service replaces the text and keeps the trail | refused, `message_altered` |
| twice-before-service | relay before the service sends the request twice | first acts, second refused, `replayed` |
| reference-client | nlip_client sends a plain request to our service | refused, `no_envelope` |
| redirect-unmapped | relay with nlip_server's `/nlip` to `/nlip/` redirect left in place | nothing reaches the assistant |
| keep-null-label | our parties keep the `"label": null` that nlip_server writes | the service acts, the reply is refused at the go-between |

## Two reference-stack behaviours

1. nlip_server serves `/nlip/` and answers `/nlip` with a 307 redirect. UIUC's client posts to `/nlip` and does not follow redirects, so `relay.py` maps `/nlip` to `/nlip/`.
2. nlip_server writes a top-level `"label": null` in every reply. ECMA-430 clause 5.1 has no top-level label, and UIUC's message model forbids extra fields. `TrailClient` in `src/nlip_trail/agents.py` drops a top-level label only when it is null; an absent label already hashes as null, so no signature changes. `NLIP_TRAIL_KEEP_NULL_LABEL=1` turns this off.

## Limits

No other implementation creates or checks the trail; the relays only carry it. A relay that passes the message on unchanged is not recorded in the trail. Discovery, key status and lifecycle calls do not pass through the relays. Everything ran on one machine. AG2, nlip_agents and the JavaScript port were read but not run.
