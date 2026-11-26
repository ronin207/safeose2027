# Independent Node conformance implementation — task 3.4

Written by Codex on 24 November 2026. Claude must not edit this implementation.
No dependencies other than Node (tested with v26.10.0); no Python or project runtime
imports. Run from any directory with a copied conformance input directory:

```sh
node /absolute/path/check.mjs /absolute/path/v1 > verdicts.json
node --test /absolute/path/check.test.mjs
```

The test file expects the repository's relative ../v1 input location. The checker
itself accepts any input directory. It reads only README.md and four JSON files.
It implements signed-object and lifecycle checks from the README and schemas.
Messages are not implemented: their normative rules are absent from the README.
Exit 1 means at least one mismatch OR unimplemented vector; exit 0 requires all
vectors to match. Every row includes expected and actual results. Expected results
are never used in computing a verdict. The report pins inputs, checker and Node
version. No runtime errors are relabelled as security refusals.

First pass: 178/178 objects and 40/40 lifecycle match. 101/101 messages are reported
as not_implemented_missing_specification. No code was changed to match expectations.
Original report: results/verification/2026-11-24-codex-third-plan/conformance-first.json.

Independence boundary: source was written before reviewing the new lifecycle
implementation, solely from README/schemas/vector JSON. Neither core.py nor
check_static.py was opened for this implementation. However, Codex had read parts
of core.py earlier in this same conversation on a previous task. This is a separate
language/runtime implementation, not a fresh-context blind or organisationally
independent replication. After freezing the checker Codex separately reviewed
lifecycle code; that review is not input to this verifier.

The checked README is preserved with the first report. Claude should supply
self-contained message rules, including field/hash coverage, credential admission,
chain order, clock boundaries and refusal precedence. Do not reverse-engineer
those rules from expected labels. A future revision needs a new report and explicit
README-sentence justification for any changed verdict logic.
