# Independent Node conformance implementation — task 3.4

This is a separate Node implementation that verifies our signed objects against the shared conformance vectors.

Run with Node 22 or newer (tested on v22.14.0 and v26.10.0), without Python or any project-runtime dependency:

```sh
node /absolute/path/check.mjs /absolute/path/v1 > verdicts.json
node --test /absolute/path/check.test.mjs
```

The checker accepts an arbitrary directory containing README.md, schemas.json,
objects.json, lifecycle.json, messages.json and messages-signed-by-sender.json.
The test file uses the repository-relative ../v1 directory. Only Node built-ins
are imported. Expected labels are consulted only after computing each verdict.
Runtime errors are not relabelled as protocol refusals. Exit 0 requires every
vector to match; discrepancies return exit 1 and are listed individually.

## Second pass, 24 November 2026 (JST)

Implemented whole-message verification solely from README.md's "Checking a whole
message" (steps 1–5, "The three hashes", "Admitting a signed object"). First full
run: all 348 match (178 objects, 40 lifecycle, 101 messages, 29 sender-signed cases).
Every vector has an actual verdict. No mismatch-driven corrections were needed.
The four original JSON files still match their first-pass SHA-256 values.

A copied checker and six input documents run outside the repository with identical verdicts.
The runner itself requires neither the Python runtime nor any project code.

Neither core.py, check_static.py nor any exporter was opened before the first
full output was saved during this second pass. Historical caveat: this same
conversation had read portions of core.py before the first independent-checker
assignment. It is a separate language/runtime implementation, not a fresh-context
blind or organisationally independent replication. The subsequent lifecycle
review/probes are separate from this checker.

## Limits

This verifies the supplied static vector contract, not the live-server procedures,
complete NLIP interoperability or production deployment. The new credential query
is tested separately in lifecycle probes, not among the 40 static lifecycle cases.
The README permits a JavaScript numeric parser to treat 1 and 1.0 identically; no
vector tests their lexical distinction. Message vectors do not reach untrusted_org,
bad_key, wrong_sender or both cycle-detection branches identified in the README.
Privacy object variants are outside these message vectors. Successful vector
agreement is not a proof that every possible invalid message is rejected.
