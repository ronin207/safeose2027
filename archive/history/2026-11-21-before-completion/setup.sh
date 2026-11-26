#!/bin/sh
# One command from a fresh machine: installs the pinned environment (uv.lock)
# and runs every test that needs no AI model. Requires uv (https://docs.astral.sh/uv/).
set -eu
cd "$(dirname "$0")"
uv sync --frozen
# NLIP's development login server is not a Python package; fetch it at the commit we tested.
if [ ! -d vendor/nlip-iam ]; then
  mkdir -p vendor
  git clone --quiet https://github.com/nlip-project/nlip-iam.git vendor/nlip-iam
  git -C vendor/nlip-iam checkout --quiet 7b9fa9c073c9acb95aa397984c0c4d409285ba92
fi
uv run pytest -q -m "not model" "$@"
