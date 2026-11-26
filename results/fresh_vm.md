# Fresh VM setup verification

New Ubuntu 24.04 ARM64 VM on macOS Virtualization.framework, using Lima 2.3.0.
No host directory mounts, host dependency cache, pre-existing uv, project environment
or vendored checkout. Source hashes were checked inside the guest before setup.
OS provisioning supplied only git, curl, CA certificates and rsync. The single project
command was `./setup.sh --junitxml=/tmp/fresh-vm-tests.xml`; it bootstrapped pinned uv,
Python, dependencies and the NLIP IAM checkout.

Outcome: PASS. 699 passed in 44.73s

This is a fresh local VM, not separate physical hardware. Model evaluations are separate.
Configuration: `evaluation/fresh_vm.yaml`. Source, environment, setup log and JUnit evidence:
`results/verification/2026-11-22-audit-final/vm-*`. VM state is retained at `/private/tmp/safeose-vm.iCEC7f`.
