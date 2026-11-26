# README simplification — 26 November 2026 (JST)

Takumi requested a straightforward README in the memo's style. The root README
now contains the purpose, behaviour, setup/demo commands, file guide and limits.
The former manual-server and reproduction sections are preserved verbatim in
`docs/reproduction.md`, with a short introduction explaining the setup files.
`before/` preserves the edited documents. All prior comparison and review detail
remains available in the old README and the existing design/result documents.

No source, setup configuration, specification, result or ledger file changed.
The 813 Python tests and conformance counts in the README refer to the preceding
layout verification, not a new run. Local links and documented command paths were
checked; no test, model or evaluation run was needed for this documentation edit.

`uv.lock` stays because setup uses the recorded dependency resolution.
`.python-version` stays: its interpreter choice duplicates pyproject.toml's 3.12
constraint, but reproduction source inventories and transfer scripts read it.
