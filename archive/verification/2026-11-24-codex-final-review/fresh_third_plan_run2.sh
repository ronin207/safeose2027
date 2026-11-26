#!/bin/bash
# A new, isolated local Linux VM for plan task 1.1. No cloud or paid calls.
# Downloads pinned official Lima/Ubuntu assets, never mounts host directories,
# copies source only, and runs setup.sh from an absent environment/vendor tree.
set -euo pipefail
ROOT="/Users/takumi.otsuka/Documents/hackathons/safeose"
LABEL="${SAFE_OSE_VM_LABEL:-2026-11-24-codex-third-fresh-run2}"
[[ "$LABEL" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "Invalid VM evidence label" >&2; exit 2; }
PROOF="$ROOT/results/verification/$LABEL"
KEEP_RUNNING=0
if [ "${1:-}" = --keep-running ]; then KEEP_RUNNING=1; fi
WORK="$(mktemp -d /private/tmp/safeose-vm.XXXXXX)"
export LIMA_HOME="$WORK/lima"
LIMA="$WORK/tool/bin/limactl"
VM_CREATED=0
PASSED=0
mkdir -p "$WORK/tool"
mkdir "$PROOF" # Refuse to overwrite an earlier attempt.
printf '%s\n' "$WORK" > "$PROOF/vm-work-directory.txt"
printf '# Fresh VM check\n\nRUNNING; not completion evidence.\n' > "$PROOF/fresh-vm.md"
finish() {
  code=$?
  if [ "$VM_CREATED" -eq 1 ] && { [ "$KEEP_RUNNING" -eq 0 ] || [ "$PASSED" -eq 0 ]; }; then
    "$LIMA" stop research > "$PROOF/vm-stop.log" 2>&1 || true
  fi
  if [ "$PASSED" -eq 0 ]; then
    printf '# Fresh VM check\n\nFAILED or incomplete (exit %s). See verification logs.\n' "$code" > "$PROOF/fresh-vm.md"
  fi
}
trap finish EXIT
echo "Preparing isolated VM under $WORK"
curl --proto '=https' --tlsv1.2 -fL \
  https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz \
  -o "$WORK/lima.tar.gz"
echo "b7af444bd8f91d3c307477e562f2cf3bd7595d62b9429185e4fa841563578cfc  $WORK/lima.tar.gz" | shasum -a 256 -c -
tar -xzf "$WORK/lima.tar.gz" -C "$WORK/tool"
"$LIMA" --version
VM_CREATED=1
"$LIMA" start --tty=false --name=research "$ROOT/evaluation/fresh_vm.yaml" > "$PROOF/vm-start.log" 2>&1
python3 - "$ROOT" "$PROOF/vm-source.json" <<'PY'
import hashlib,json,sys
from pathlib import Path
root,out=map(Path,sys.argv[1:])
paths=[p for folder in ('nlip_trail','tests','evaluation','conformance') for p in (root/folder).rglob('*')
       if p.is_file() and p.suffix in ('.py','.sh','.yaml','.json','.md','.mjs')]
paths += [root/p for p in ('setup.sh','pyproject.toml','uv.lock','.python-version','memo.md','plan.md','docs/acceptance-rules.md','results/verification/2026-11-24-codex-third-plan/conformance-first.json')]
out.write_text(json.dumps({str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)},indent=2))
PY
COPYFILE_DISABLE=1 tar --exclude __pycache__ --exclude results/archive --exclude results/verification \
  -czf "$WORK/source.tar.gz" -C "$ROOT" nlip_trail tests evaluation setup.sh pyproject.toml \
  uv.lock .python-version memo.md plan.md docs README.md AGENTS.md results conformance .gitignore
"$LIMA" copy "$WORK/source.tar.gz" research:/tmp/source.tar.gz
"$LIMA" copy "$PROOF/vm-source.json" research:/tmp/source.json
"$LIMA" shell research sh -c 'mkdir /tmp/safeose; tar -xzf /tmp/source.tar.gz -C /tmp/safeose'
"$LIMA" shell research mkdir -p /tmp/safeose/results/verification/2026-11-24-codex-third-plan
"$LIMA" copy "$ROOT/results/verification/2026-11-24-codex-third-plan/conformance-first.json" research:/tmp/safeose/results/verification/2026-11-24-codex-third-plan/conformance-first.json
"$LIMA" shell research sh -c '
  set -eu
  uname -a
  cat /etc/os-release
  cd /tmp/safeose
  python3 evaluation/verify_clean_guest.py /tmp/source.json
' > "$PROOF/vm-environment.log" 2>&1
echo "Running setup.sh in the new VM"
if "$LIMA" shell research sh -c 'cd /tmp/safeose && ./setup.sh --junitxml=/tmp/fresh-vm-tests.xml > /tmp/safeose-setup.log 2>&1'; then
  SETUP_CODE=0
else
  SETUP_CODE=$?
fi
"$LIMA" copy research:/tmp/safeose-setup.log "$PROOF/vm-setup.log"
if [ "$SETUP_CODE" -ne 0 ]; then
  "$LIMA" copy research:/tmp/fresh-vm-tests.xml "$PROOF/vm-tests.xml" \
    > "$PROOF/vm-junit-copy.log" 2>&1 || true
  cat "$PROOF/vm-setup.log" >&2
  exit "$SETUP_CODE"
fi
"$LIMA" copy research:/tmp/fresh-vm-tests.xml "$PROOF/vm-tests.xml"
TESTS="$(tail -1 "$PROOF/vm-setup.log")"
cat > "$PROOF/fresh-vm.md" <<EOF
# Fresh VM setup verification

New Ubuntu 24.04 ARM64 VM on macOS Virtualization.framework, using Lima 2.3.0.
No host directory mounts, host dependency cache, pre-existing uv, project environment
or vendored checkout. Source hashes were checked inside the guest before setup.
OS provisioning supplied only git, curl, CA certificates and rsync. The single project
command was \`./setup.sh --junitxml=/tmp/fresh-vm-tests.xml\`; it bootstrapped pinned uv,
Python, dependencies and the NLIP IAM checkout.

Outcome: PASS. $TESTS

This is a fresh local VM, not separate physical hardware. Model evaluations are separate.
Configuration: \`evaluation/fresh_vm.yaml\`. Source, environment, setup log and JUnit evidence:
\`results/verification/$LABEL/vm-*\`. VM state is retained at \`$WORK\`.
EOF

"$LIMA" copy "$ROOT/results/verification/2026-11-24-codex-final-review/node_bootstrap.sh" research:/tmp/node-bootstrap.sh
"$LIMA" shell research sh /tmp/node-bootstrap.sh > "$PROOF/vm-node-install.log" 2>&1
"$LIMA" copy research:/tmp/node-selected.sha256 "$PROOF/vm-node-selected.sha256"
"$LIMA" shell research sh -c 'cd /tmp/safeose && node --version && python3 --version && .venv/bin/python --version' > "$PROOF/vm-toolchain.log" 2>&1
"$LIMA" shell research sh -c 'cd /tmp/safeose && node conformance/independent-node/check.mjs > /tmp/node-conformance.json' 
"$LIMA" copy research:/tmp/node-conformance.json "$PROOF/vm-conformance.json"
"$LIMA" shell research sh -c 'cd /tmp/safeose && node --test conformance/independent-node/check.test.mjs > /tmp/node-tests.log' 
"$LIMA" copy research:/tmp/node-tests.log "$PROOF/vm-node-tests.log"
"$LIMA" shell research sh -c 'cd /tmp/safeose && .venv/bin/python conformance/v1/check_static.py > /tmp/python-conformance.log'
"$LIMA" copy research:/tmp/python-conformance.log "$PROOF/vm-python-conformance.log"
for PROBE in independent_probes retirement_probe cli_probe; do
  "$LIMA" copy "$ROOT/results/verification/2026-11-24-codex-final-review/$PROBE.py" "research:/tmp/$PROBE.py"
  "$LIMA" shell research sh -c "cd /tmp/safeose && PYTHONPATH=. .venv/bin/python /tmp/$PROBE.py > /tmp/$PROBE.json"
  "$LIMA" copy "research:/tmp/$PROBE.json" "$PROOF/vm-$PROBE.json"
done
set +e
"$LIMA" shell research sh -c 'cd /tmp/safeose && .venv/bin/python evaluation/run_third_plan.py codex-third-fresh > /tmp/third-plan.log 2>&1'
THIRD_CODE=$?
set -e
printf '%s\n' "$THIRD_CODE" > "$PROOF/vm-evaluation-exit.txt"
"$LIMA" copy research:/tmp/third-plan.log "$PROOF/vm-third-plan.log"
"$LIMA" copy research:/tmp/safeose/results/third_plan.json "$PROOF/vm-third_plan.json"
"$LIMA" copy research:/tmp/safeose/results/third_plan.md "$PROOF/vm-third_plan.md"
"$LIMA" shell research sh -c 'cd /tmp/safeose && python3 -c "import json,hashlib,pathlib; m=json.load(open(\"/tmp/source.json\")); changed=[p for p,h in m.items() if hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()!=h]; print(json.dumps({\"checked\":len(m),\"changed\":changed})); assert not changed"' > "$PROOF/vm-source-after.json"
if [ "$THIRD_CODE" -ne 0 ]; then exit "$THIRD_CODE"; fi

PASSED=1
cat "$PROOF/fresh-vm.md"
