# Fresh VM attempt 1 packaging omission

Codex, 24 November 2026 JST. The source transfer excluded results/verification.
The protected test test_the_files_codex_read_were_not_regenerated requires
results/verification/2026-11-24-codex-third-plan/conformance-first.json.
The guest lacked it. Attempt 1 is retained, including the full setup log and JUnit.
Attempt 2 adds that exact historical JSON as a hashed test input, and creates
another new VM. No product, test or conformance source was changed.
