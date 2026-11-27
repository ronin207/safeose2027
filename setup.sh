#!/bin/sh
# One command from a fresh machine: installs the pinned environment (uv.lock)
# and runs every test that needs no AI model. Requires git, curl, tar and rsync, and Node 22
# or newer for the interop run and the second checker.
set -eu
cd "$(dirname "$0")"
# Checked first, so that setup stops before any download. Setup installs neither tool.
MISSING=0
# The interop run and the second checker need Node 22 or newer.
NODE_MAJOR=""
if command -v node >/dev/null 2>&1; then
  NODE_MAJOR="$(node --version | sed -E 's/^v([0-9]+).*/\1/')"
fi
case "$NODE_MAJOR" in
  ''|*[!0-9]*) NODE_MAJOR=0 ;;
esac
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "Node 22 or newer is needed for the interop run and the second checker: brew install node on macOS, or see nodejs.org." >&2
  MISSING=1
fi
# Four of the tests copy the project with rsync.
if ! command -v rsync >/dev/null 2>&1; then
  echo "rsync is needed by four of the tests: apt install rsync on Linux." >&2
  MISSING=1
fi
[ "$MISSING" -eq 0 ] || exit 1
if [ "$(uv --version 2>/dev/null | cut -d ' ' -f 2)" != "0.13.5" ]; then
  . ./src/evaluation/bootstrap_uv.sh
fi
uv sync --frozen
# NLIP's development login server is not a Python package; fetch it at the commit we tested.
if [ ! -d src/vendor/nlip-iam ]; then
  mkdir -p src/vendor
  git clone --quiet https://github.com/nlip-project/nlip-iam.git src/vendor/nlip-iam
  git -C src/vendor/nlip-iam checkout --quiet 7b9fa9c073c9acb95aa397984c0c4d409285ba92
fi
# An existing checkout must not silently replace the pinned dependency.
IAM_COMMIT=7b9fa9c073c9acb95aa397984c0c4d409285ba92
if [ "$(git -C src/vendor/nlip-iam rev-parse HEAD)" != "$IAM_COMMIT" ] ||
   ! git -C src/vendor/nlip-iam diff --quiet HEAD --; then
  echo "src/vendor/nlip-iam does not match the pinned commit; preserve your changes and use a clean checkout." >&2
  exit 1
fi
uv run pytest -q -m "not model" "$@"
