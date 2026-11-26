# Memo and plan relocation — 26 November 2026

Takumi authorized moving the two specifications into docs/ as one unit with their
active path readers. Codex performed the whole change; no edit is assigned to Claude.
This serves repository organization (S.repository), without changing plan scope.

Moved, byte for byte:

- memo.md → docs/memo.md
- plan.md → docs/plan.md

Updated the three named evaluation readers, the fresh-VM tar arguments, both gate
test fixture path lists, AGENTS.md and the completion ledger's specification keys
and both file keys in 34 verification records. All recorded digest values remain
unchanged. The tar already includes docs/, so duplicate explicit file arguments
were removed. Other textual mentions and historical run receipts were left as written.
AGENTS.md explains how to interpret old textual references.

Decision: accept 3.1, 3.2, 3.3 and E.third_reproduction becoming stale after the
reader/test source changes. Their existing records describe earlier verification;
the narrow checks here are not a replacement lifecycle or fresh-VM campaign.
No evidence hashes were refreshed. 3.4 remains clean. The gate still exits 1.
There are 172 gate problems after the change, compared with 96 reconstructed from
the saved originals. The 76 added lines name changed reader/test sources; the two
specifications themselves match their recorded hashes at their new paths.

Validation: three existing completion-gate tests passed; bash syntax passed; the
actual reproduction source-collection expressions and fresh-VM embedded manifest
block succeeded. The actual tar arguments succeeded and packaged both files at
their new paths with their original bytes. No VM, model, lifecycle evaluation or
full test suite was run. No commit or publication occurred.

`before/` preserves all eight affected original files. `verification.json` records
the checks and gate delta; `gate-tests.xml` records the narrow test run.
`capture-note.txt` discloses the failed initial text inventory and how the before
gate was reconstructed. The text-reference inventory was captured after the bounded
edits, not misrepresented as an independent pre-edit snapshot.
