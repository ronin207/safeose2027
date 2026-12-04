#!/bin/bash
# Copies the project, without its environment or vendored code, into an empty
# directory, runs setup.sh there, regenerates every scripted result file and
# compares each table row that holds no timing with the copy it started from.
# Writes results/fresh_check.md in the project it was started from.
# Usage: src/evaluation/fresh_check.sh EMPTY_DIR     (takes about 30 minutes)
# The real-model results are not regenerated here.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FINAL_WRITTEN=0
printf '# Fresh-environment check\n\nOutcome: RUNNING; not completion evidence.\n' > "$ROOT/results/fresh_check.md"
finish() {
  code=$?
  if [ "$code" -ne 0 ] && [ "$FINAL_WRITTEN" -eq 0 ]; then
    printf '# Fresh-environment check\n\nOutcome: FAIL (exit %s). See command output and setup.log in the requested destination.\n' "$code" > "$ROOT/results/fresh_check.md"
  fi
}
trap finish EXIT
DEST="${1:?Usage: src/evaluation/fresh_check.sh EMPTY_DIR}"
mkdir -p "$DEST"
[ -z "$(ls -A "$DEST")" ] || { echo "$DEST is not empty"; exit 1; }
DEST="$(cd "$DEST" && pwd)"
case "$DEST/" in "$ROOT/"*) echo "Destination must be outside the project" >&2; exit 1;; esac
rsync -a --exclude .git --exclude .venv --exclude .tools --exclude vendor --exclude __pycache__ --exclude '*.egg-info' \
  --exclude .pytest_cache --exclude .notes --exclude demo-state "$ROOT/" "$DEST/project/"
mkdir "$DEST/before" && cp "$DEST/project/results/"*.md "$DEST/before/"
cd "$DEST/project"
if ./setup.sh > "$DEST/setup.log" 2>&1; then
  TESTS="$(tail -1 "$DEST/setup.log")"
else
  cat "$DEST/setup.log" >&2
  echo "FAILED: setup; no successful fresh-check report was produced." >&2
  exit 1
fi
RAN=""
FAILED=0
for s in run_scripted run_tls_only run_plan_table run_second_plan run_timings run_bearer_tls \
         run_guidelines run_reply_cases run_baseline_tls run_enforcement run_capability_bytes run_capabilities run_disclosure_observation \
         run_later_audit run_audit_comparison; do
  if .venv/bin/python "src/evaluation/$s.py" > "$DEST/$s.log" 2>&1; then RAN="$RAN| \`$s.py\` | ran to the end |
"; else FAILED=1; RAN="$RAN| \`$s.py\` | FAILED |
"; fi
done
if ROWS="$(python3 -I src/evaluation/compare_results.py "$DEST/before" "$DEST/project/results" 2>"$DEST/compare.err")"; then
  :
else
  FAILED=1
  cat "$DEST/compare.err" >&2
fi
{
  echo "# Fresh-environment check"
  echo
  echo "Written by \`src/evaluation/fresh_check.sh\` on $(date +%Y-%m-%d). The project was copied, without its"
  echo "Python environment or vendored code, into an empty directory on the same machine"
  echo "($(uname -m) $(uname -s)). This is not a separate machine: uv, git, rsync and the package"
  echo "download cache were already present. The real-model results are not regenerated here."
  echo
  echo "\`./setup.sh\` in the copy: $TESTS"
  echo
  if [ "$FAILED" -eq 0 ]; then
    echo "Outcome: PASS (same-machine check only)."
  else
    echo "Outcome: FAIL. A script failed or a comparison differed; this is not completion evidence."
  fi
  echo "Full command logs: \`$DEST\`."
  echo
  echo "| Script | Result |"
  echo "| --- | --- |"
  printf "%s" "$RAN"
  echo
  echo "| Result file | Table rows holding no timing | Rows that differ from the project's copy |"
  echo "| --- | --- | --- |"
  echo "$ROWS"
} > "$ROOT/results/fresh_check.md"
FINAL_WRITTEN=1
cat "$ROOT/results/fresh_check.md"
exit "$FAILED"
