#!/bin/sh
# Sourced by setup.sh only when uv 0.13.5 is unavailable. Project-local install;
# official release asset hashes, retrieved from astral-sh/uv release 0.13.5.
SAFE_UV_VERSION=0.13.5
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) SAFE_UV_TARGET=aarch64-apple-darwin; SAFE_UV_SHA=743f85035a1996ecb350659e01cd9faea9709829be09b1b4b03c73eaf3c9cd73 ;;
  Darwin-x86_64) SAFE_UV_TARGET=x86_64-apple-darwin; SAFE_UV_SHA=b0f52b0e3945b4107d89024ea38e625683011fbfc05a0d98f9fa2d6dcee28c66 ;;
  Linux-aarch64) SAFE_UV_TARGET=aarch64-unknown-linux-gnu; SAFE_UV_SHA=4bb69cf95ed13f23713bb7bc09f241896ea0c75b7c557e615a20604b82f9c403 ;;
  Linux-x86_64) SAFE_UV_TARGET=x86_64-unknown-linux-gnu; SAFE_UV_SHA=f68d291c75783122dad58ab77def0e13f3233f358731db5d6d7e8715603b928f ;;
  *) echo "Install uv $SAFE_UV_VERSION for this platform before setup." >&2; exit 1 ;;
esac
SAFE_UV_DIR="$PWD/.tools/uv-$SAFE_UV_VERSION-$SAFE_UV_TARGET"
mkdir -p "$SAFE_UV_DIR"
SAFE_UV_ARCHIVE="$SAFE_UV_DIR/release.tar.gz"
curl --proto '=https' --tlsv1.2 -fL \
  "https://github.com/astral-sh/uv/releases/download/$SAFE_UV_VERSION/uv-$SAFE_UV_TARGET.tar.gz" \
  -o "$SAFE_UV_ARCHIVE"
if command -v sha256sum >/dev/null 2>&1; then
  SAFE_UV_ACTUAL="$(sha256sum "$SAFE_UV_ARCHIVE" | cut -d ' ' -f 1)"
else
  SAFE_UV_ACTUAL="$(shasum -a 256 "$SAFE_UV_ARCHIVE" | cut -d ' ' -f 1)"
fi
[ "$SAFE_UV_ACTUAL" = "$SAFE_UV_SHA" ] || { echo "uv checksum mismatch" >&2; exit 1; }
tar -xzf "$SAFE_UV_ARCHIVE" --strip-components 1 -C "$SAFE_UV_DIR"
PATH="$SAFE_UV_DIR:$PATH"
export PATH
