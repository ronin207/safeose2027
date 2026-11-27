# Fresh-environment check

Outcome: FAIL (wrapper/reporting stage). The setup passed 578 tests, and all twelve
individual evaluation scripts generated their output, but the live wrapper was edited
while it was running and then reported a shell parse error at final reporting. This is
not a successful end-to-end reproduction receipt. The failure log is preserved.

The subsequent independent non-timing table comparison is in
`results/verification/2026-11-21/native-comparison.txt`. A fresh VM run will use frozen
scripts; it must independently pass before fresh-machine completion is recorded.
