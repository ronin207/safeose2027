#!/bin/sh
# Copies the project, without its environment or vendored code, into an empty
# directory, runs setup.sh there, regenerates every scripted result file and
# compares each table row that holds no timing with the copy it started from.
# Writes results/fresh_check.md in the project it was started from.
# Usage: evaluation/fresh_check.sh EMPTY_DIR     (takes about 30 minutes)
# The real-model results are not regenerated here.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$1"
mkdir -p "$DEST"
[ -z "$(ls -A "$DEST")" ] || { echo "$DEST is not empty"; exit 1; }
rsync -a --exclude .venv --exclude vendor --exclude __pycache__ --exclude '*.egg-info' \
  --exclude .pytest_cache --exclude .notes --exclude demo-state "$ROOT/" "$DEST/project/"
mkdir "$DEST/before" && cp "$DEST/project/results/"*.md "$DEST/before/"
cd "$DEST/project"
TESTS="$(./setup.sh | tail -1)"
RAN=""
for s in run_scripted run_plan_table run_second_plan run_timings run_bearer_tls run_guidelines \
         run_reply_cases run_baseline_tls; do
  if uv run python "evaluation/$s.py" > "$DEST/$s.log" 2>&1; then RAN="$RAN| \`$s.py\` | ran to the end |
"; else RAN="$RAN| \`$s.py\` | FAILED |
"; fi
done
ROWS="$(python3 -I evaluation/compare_results.py "$DEST/before" "$DEST/project/results" 2>"$DEST/compare.err" || true)"
{
  echo "# Fresh-environment check"
  echo
  echo "Written by \`evaluation/fresh_check.sh\` on $(date +%Y-%m-%d). The project was copied, without its"
  echo "Python environment or vendored code, into an empty directory on the same machine"
  echo "($(uname -m) $(uname -s)). This is not a separate machine: uv, git, rsync and the package"
  echo "download cache were already present. The real-model results are not regenerated here."
  echo
  echo "\`./setup.sh\` in the copy: $TESTS"
  echo
  echo "| Script | Result |"
  echo "| --- | --- |"
  printf "%s" "$RAN"
  echo
  echo "| Result file | Table rows holding no timing | Rows that differ from the project's copy |"
  echo "| --- | --- | --- |"
  echo "$ROWS"
} > "$ROOT/results/fresh_check.md"
cat "$ROOT/results/fresh_check.md"
