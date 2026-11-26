# Fresh VM setup verification

New Ubuntu 24.04 ARM64 VM on macOS Virtualization.framework, using Lima 2.3.0.
No host directory mounts, host dependency cache, pre-existing uv, project environment
or vendored checkout. Source hashes were checked inside the guest before setup.
OS provisioning supplied only git, curl, CA certificates and rsync. The single project
command was `./setup.sh --junitxml=/tmp/fresh-vm-tests.xml`; it bootstrapped pinned uv,
Python, dependencies and the NLIP IAM checkout.

Outcome: PASS. 797 passed in 275.17s (0:04:35)

This is a fresh local VM, not separate physical hardware. Model evaluations are separate.
Configuration: `evaluation/fresh_vm.yaml`. Source, environment, setup log and JUnit evidence:
`results/verification/2026-11-24-codex-third-fresh-run2/vm-*`. VM state is retained at `/private/tmp/safeose-vm.1bdQaC`.
