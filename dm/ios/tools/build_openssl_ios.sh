#!/bin/bash
# Build the pinned, static OpenSSL libcrypto for the production iOS app.
# Usage: build_openssl_ios.sh <source-and-build-directory>
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
DEST=${1:?usage: build_openssl_ios.sh <source-and-build-directory>}
VERSION=3.5.10
EXPECTED_COMMIT=938b2b47eb2a7c2d12fd0f23aa14b560249883ca
mkdir -p "$(dirname "$DEST")"
if [ ! -d "$DEST/.git" ]; then
  git clone --depth 1 --branch "openssl-$VERSION" https://github.com/openssl/openssl.git "$DEST"
fi
ACTUAL_COMMIT=$(git -C "$DEST" rev-parse HEAD)
if [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ]; then
  echo "OpenSSL source mismatch: expected $EXPECTED_COMMIT, got $ACTUAL_COMMIT" >&2
  exit 1
fi
if [ ! -s "$DEST/libcrypto.a" ] || [ ! -f "$DEST/Makefile" ]; then
  (
    cd "$DEST"
    ./Configure ios64-xcrun no-shared no-apps no-docs no-tests -miphoneos-version-min=26.0 >&2
    make -j"$(sysctl -n hw.ncpu)" >&2
  )
fi
test -s "$DEST/libcrypto.a"
test -f "$DEST/include/openssl/evp.h"
printf '%s\n' "$DEST"
