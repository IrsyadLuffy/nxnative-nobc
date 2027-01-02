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
  # GitHub-hosted runners occasionally lose connectivity mid-checkout.
  # Retry transient transport failures, while keeping the tag/commit pin below.
  for attempt in 1 2 3 4 5; do
    rm -rf "$DEST"
    if git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=30 \
      clone --depth 1 --branch "openssl-$VERSION" \
      https://github.com/openssl/openssl.git "$DEST"; then
      break
    fi
    rm -rf "$DEST"
    if [ "$attempt" -eq 5 ]; then
      echo "Unable to download pinned OpenSSL after $attempt attempts." >&2
      exit 1
    fi
    delay=$((attempt * 10))
    echo "OpenSSL checkout failed; retrying in ${delay}s (attempt $((attempt + 1))/5)." >&2
    sleep "$delay"
  done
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
