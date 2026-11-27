# nlip-trail

Identity and authentication for chains of NLIP agents. Built on UIUC’s
[NLIP security framework](https://github.com/systemsecurity-uiuc/NLIP-security-extensions)
for the SafeOSE ’27 hackathon, Area 02.

## What it does

- Authenticates users and agents across two configured organisations.
- Refuses replayed messages and binds sessions to their sender.
- Preserves the user’s signed original request as agents rewrite it.
- Records each forwarding agent’s signed account of what it received and sent.
- Checks credentials and the declared trail before the service acts, and checks the returned trail at the user’s app.
- Supports credential enrolment, renewal, rotation, expiry, revocation and recovery.

See the [memo](memo.md) for the proposal and the [plan](plan.md) for the acceptance conditions.

## Set up and run

On macOS or Linux, with Git, curl, tar and Node 20 or newer installed:

```sh
./setup.sh
.venv/bin/python -m nlip_trail.demo
```

Setup installs Python 3.12 and the recorded dependencies, then runs the tests.
The demo starts local servers, checks an honest request and misuse cases, and stops
the servers. It uses scripted agents; no AI model is needed.

To run the live exchange with NLIP's reference implementation:

```sh
./src/interop/setup_reference.sh
.venv/bin/python src/interop/run_interop.py
```

This needs Node; it runs 7 scenarios through relays built on NLIP's reference server and with NLIP's reference client, writes `results/interop.*`, and exits 0 when all match.

For individual server commands, model runs and result reproduction, see
[the reproduction guide](docs/reproduction.md).

## Files

- `src/nlip_trail/` — the implementation, demo and comparison designs.
- `src/tests/` — Python tests.
- `src/evaluation/` — scripts that produce the results.
- `src/conformance/` — shared vectors and the independent Node checker.
- `docs/` — designs, comparisons and verification records.
- `results/` — reported measurements.
- `acmart-primary/` — the report.
- `archive/` — earlier runs, reviews and source snapshots.

## Status and limits

The 26 November layout check passed 813 Python tests, 348 vectors in each conformance
checker and three Node tests. The [completion ledger](docs/completion.json) has been
restored unchanged and records historical verification of particular source versions.
It is the historical completion record from 24 November and is expected to report stale
entries against the current tree.
Its gate can remain failing when source or evidence has changed, or evidence is omitted
from the checkout; no hashes were refreshed to make it pass. Those records do not certify
the current checkout. See [results/](results/) for measurements and the
[run register](docs/run-register.md) for historical attempts and the variation run's
exclusion from the report.

This is an engineering demonstration. It does not establish research novelty or
extra attribution security over signed HTTP with retained logs. Signatures do not
prove that a rewrite is correct or reveal an agent that left no record. The
implementation supports a single forwarding chain.

## Licence

The code is released under the [Apache License 2.0](LICENSE); `acmart-primary/LICENSE` covers the report template and `src/nlip_trail/third_party/LICENSE-nlip_soln` covers the adapted sample-agent file.
