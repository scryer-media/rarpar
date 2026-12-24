#!/usr/bin/env bash
# ci.yml, target-checks-linux: "Install build dependencies".
set -euo pipefail
packages=(mold)
case "$TARGET" in
  x86_64-*) packages+=(nasm) ;;
esac
case "$TARGET" in
  *-musl) packages+=(musl-tools) ;;
esac
.github/scripts/release/use-baseline-amd64-packages.sh
.github/scripts/ci/apt-install.sh "${packages[@]}"
