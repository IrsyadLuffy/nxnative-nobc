#!/usr/bin/env bash
set -euo pipefail

echo "================================"
echo " NXNative Bitrise Runner Check"
echo "================================"

echo
echo "[1] Operating System"
uname -a
sw_vers

echo
echo "[2] CPU Architecture"
uname -m

echo
echo "[3] Xcode Version"
xcodebuild -version

echo
echo "[4] Swift Version"
swift --version

echo
echo "[5] Xcode Developer Directory"
xcode-select -p

echo
echo "[6] Available Disk Space"
df -h /

echo
echo "[7] Bitrise Environment"
echo "Source directory: ${BITRISE_SOURCE_DIR:-not set}"
echo "Build directory: ${BITRISE_BUILD_DIR:-not set}"

echo
echo "================================"
echo " RUNNER CHECK COMPLETED"
echo "================================"
