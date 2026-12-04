#!/bin/sh
# Builds .venv-nlip-reference: NLIP's reference implementation only, no code from
# this repository. nlip_client has no PyPI release; it is installed from git at the
# commit we tested, without its path dependency on a sibling nlip_sdk checkout.
set -eu
cd "$(dirname "$0")/../.."
UV="$(command -v uv || ls .tools/uv-*/uv 2>/dev/null | head -n 1)"
[ -n "$UV" ] || { echo "uv not found; run ./setup.sh first" >&2; exit 1; }
"$UV" venv -q -p 3.12 .venv-nlip-reference
VIRTUAL_ENV="$PWD/.venv-nlip-reference" "$UV" pip install -q -r src/interop/requirements-reference.txt
VIRTUAL_ENV="$PWD/.venv-nlip-reference" "$UV" pip install -q --no-deps \
  "nlip-client @ git+https://github.com/nlip-project/nlip_client@b91edb72a387882ecdc912d5949e707d4727b203"
.venv-nlip-reference/bin/python -I -c "import nlip_sdk, nlip_server, nlip_client; print('reference NLIP environment ready')"
