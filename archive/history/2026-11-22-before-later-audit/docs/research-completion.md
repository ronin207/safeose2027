# Research completion against the memo and plan

21 November 2026. The selected first- and second-plan research is complete within the
boundaries below. All 29 research criteria have reviewed, pinned evidence in
[completion.json](completion.json). The original memo, drafted plan and acceptance rules
are unchanged. This does not certify production security, exhaustive interoperability,
or strongest novelty.

| Scope | Accomplished | Evidence |
| --- | --- | --- |
| Plan 1.1 | A new Ubuntu VM ran setup.sh with no existing project environment, dependency cache or host mounts: **586 passed, zero failures/skips** | [Fresh VM](../results/fresh_vm.md), [JUnit](../results/verification/2026-11-21/vm-tests.xml) |
| Plan 1.2–1.9 | Separate TLS agents; adapted NLIP sample model client; signed original/forwarding trail; sender/session binding; replay checks; full declared-trail checks before action; service receipt and user reply check; automatic testbed provisioning | [Model acceptance](../results/models_repeated.md), [scripted cases](../results/scripted.md), pinned tests in the ledger |
| Plan 2.1–2.4 | Agreed trust rules, authenticated cross-organisation discovery, NLIP IAM key status/revocation, trust withdrawal and request cancellation | [Second plan](../results/second_plan.md), [first-refusal measurements](../results/enforcement.md) |
| Required evaluation | Ten misuse cases; DPoP/signed-request, shipped-code, TLS and bearer baselines run; signed ancestry and Transaction Tokens compared by the explicitly permitted analysis route; bytes, repeated model timing, per-agent cost and trade-offs reported | [Ten-case table](../results/plan_cases.md), [per-agent cost](../results/per_agent.md), [ancestry analysis](analysis-delegation-ancestry.md), [Transaction Tokens analysis](analysis-transaction-tokens.md) |
| Two capabilities explicitly selected by Takumi | Configured per-recipient sentence disclosure and staged adoption implemented. Full-policy receivers reject authenticated hop-only downgrades and close legacy ingress. Actual TLS observations verify private context delivery and absence from onward/model text | [Disclosure observations](../results/disclosure_observation.md), [adoption stages](../results/capabilities.md), [Claude review and corrections](claude-integration-review.md) |
| Conditional third plan | Written design for automated enrolment, renewal/rotation, recovery and shared conformance tests | [Design only](third-plan-design.md); these capabilities are **not implemented** |

The final full-trail model run accepted and user-verified all 24 honest requests, with zero
false refusals. At each of one, two and three forwarding agents, all 24 requests were
accepted. The warmed privacy comparison accepted all 20 requests per cast. These are small,
repeated local tasks using qwen3.5:9b, not broad workload evidence.

The fresh VM ran the NLIP agents and login servers. Its model requests reached the existing
Mac Ollama service through a localhost SSH tunnel. The model installation was not fresh,
and this was not separate physical hardware or an independent replication. Final source,
command receipts, results and raw synthetic logs are retained in
[the final VM export](../results/verification/final-vm/manifest.json).

All thirteen scripted evaluations completed on the same frozen source. One initial capability
server startup failed because a local port was already in use; only that evaluation was
retried, successfully. Both attempts remain recorded. Earlier source versions, unsuccessful
attempts and timing results are listed in [the run register](run-register.md).

The extra receiver-downgrade regressions, raw TLS/context observations, warmed privacy
follow-up and evidence-hash gate were verification work supporting the selected capabilities;
they were not additional requirements inserted into the original plan. No video, presentation
script, submission package or publishing work was performed.

The important boundaries remain:

- Revocation can take the agreed ten-second cache lifetime. Final observed first refusals
  were about 8.75–8.79 seconds after the revoke command returned. Pre-recorded cancellation
  and trust withdrawal prevented the next affected action; cancellation after execution
  cannot undo it. Reply rejection after action is reported separately.
- Privacy uses a fixed sentence-line policy. Local non-model code received and recorded its
  own context; this does not establish that an application needs those lines or uses them
  well. Authorized recipients can leak them. The service verifies the exact original before
  acting on forwarded public text. Its receipt is an authenticated attestation, not proof
  of decryption. A policy-unnamed unsupported forwarder has only in-process coverage.
- Explicit compatible mode permits weaker hop-only/anonymous requests and cannot enforce
  original-request cancellation. Every receiver must use full policy to require full trails.
- Signatures establish recorded claims and links, not rewrite correctness or blame. They
  cannot reveal a never-recorded helper. Replay state is process-local.
- Final end-to-end per-agent overhead was +21 ms with a descriptive 95% interval of
  −131 to +173 ms; warmed privacy overhead was +205 ms, −66 to +475 ms. These intervals
  establish no general efficiency advantage. The approved memo's caution remains: a signed
  record per agent is not a new idea. Strongest novelty has not been established.

Check the evidence again with `python3 evaluation/check_completion.py`. It rejects missing
criteria and changed pinned source/evidence; it is bookkeeping enforcement, not a security
proof. New implementation work or new empirical claims require their own verification.
