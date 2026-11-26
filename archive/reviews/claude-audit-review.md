# Claude/Codex review of the audit and baseline corrections

22 November 2026 (JST). Takumi requested implementation and verification of the later-audit
promise and correction of baseline claims within the selected memo/plan research scope.
Claude implemented the offline verifier and its focused tests. Codex integrated normal
deployment retention, service checks, private disclosures, the baseline comparison and
reproduction. An additional Codex reviewer checked the integration independently.

The joint review resolved these concrete issues:

- The normal path discarded signed evidence. It now retains the signed original, notes,
  credentials, actual signed status answers, receipt and hash-checkable intermediate text.
- Historical claim verification was coupled to live expiry/revocation. The offline verifier
  uses independent auditor trust and no current/past-clock override; live refusal remains.
- A service could act with its own expired/revoked/unavailable credential. It now checks its
  own credential before execution in original/full mode.
- Reusing a request ID after restart could replace prior evidence. Initial publication is
  exclusive; only a matching receipt can complete an existing incomplete record.
- Failed pre-action retention consumed replay state. It now leaves that state untouched.
- A long handler made ingress status evidence look stale against its reply date. A local
  service-signed acceptance statement binds the actual ingress checks and their claimed time.
- Unsigned plan/cancellation labels could weaken audit requirements. Those choices now come
  from the auditor, including whether a signed acceptance statement is required.
- Private text needed its actual signed original and commitment openings. These are retained
  separately; a recipient label is explicitly unverified metadata, not proof of decryption.
- Empty audit input could exit successfully. It now reports that no record was verified.
- The original baseline scoring saw only the service's action record. The additional audit
  condition uses disclosed signed HTTP observations and associations from the same parties.
  That strengthens minimum guideline logging and is labelled accordingly; it does not establish
  that the guidelines alone supply this evidence, or any novelty/efficiency superiority.

Claude reviewed the integration fixes and the corrected claims without editing or running
additional experiments. The native 673-test pass and first VM's ambiguous short-marker privacy
failure are preserved as earlier revisions. The final fresh VM passed **699 tests**, with
zero failures/errors/skips and all **91 source hashes** matching before setup. The fifteen
scripted evaluations all returned zero. The old-table comparison returned nonzero for exactly
eight first-request login-call counts, each increased by the service's own status lookup;
232 other rows were unchanged. The original comparison failure and exact review are retained.

Claude independently read the final JUnit, all 91 source hashes, scripted receipt and its
36 result hashes, the before/after tables, all nine deployed audit checks and all 45 matched
comparison rows. It reported no mismatch. Its three scope observations are retained here:
the fresh VM is on this Mac; the real elapsed expiry margin was about 24 milliseconds;
and the deployed check verifies the later revoked status separately rather than passing it
as `later_statuses`. The verifier's later-revocation reporting path is covered by component
tests, not that deployed verdict. No longer elapsed interval or independent replication is
claimed.

Final model evidence and overall acceptance are recorded in `research-completion.md` and
`completion.json`; this review is not itself a substitute for those receipts. No third-plan
implementation, novelty investigation, video or submission work was performed.

Claude then independently recounted the final model receipt and rows: all four commands
passed; 91 source and 36 result hashes matched; 24 accepted/user-verified reports, all with
`audit_saved`; 23 pairs matched by final text (22 also matched both intermediate texts).
It recomputed the per-agent slope as 135.3 ms (8.6–262.0), and privacy cost as 65.5 ms
(−21.5–152.5), with 20 successful pairs and 20 exact verified originals. Disclosure had 14 rows,
eight observations, no failures. It found no promised item missing in this evidence.

Claude noted that per_agent.json stores acceptance totals, not per-request rows, and that
runtime-manifest.json stores hashes, not sizes. Codex therefore read the runtime archive,
verified all 13,426 hashes, summed 42,707,472 bytes, and recounted each chain's service actions
and retained user audit records. Each had 26 full actions/receipts: one initial pencil warmup,
24 measured originals in the exact planned order, and one final eraser flush. Each shipped
control had 25 actions (warmup plus 24). This read-only recount is reproducible with
`results/verification/2026-11-22-audit-final/review-runtime.py`; its verdict is runtime-review.json.
The final documents report positive measured overhead for this run, without a general ranking.

Claude's final document pass found no numeric mismatch and independently recomputed the
ledger's hash checks. Its wording corrections were applied: the 45 comparison requests mean
agreement on 30 added-sentence cases and 15 honest cases with no addition; matched outputs
means final text; each criterion's reviewer is Codex, with Claude's narrower independent
receipt/document checks recorded separately. Claude did not review every criterion's
acceptance condition or read the runtime recount script/result. No missing promised item
was identified within the receipts it reviewed.
