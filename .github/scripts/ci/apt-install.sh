#!/usr/bin/env bash
# ci.yml: install apt packages without waiting on a stalled mirror.
#
# The hosted runners list a regional mirror first, and it sometimes serves
# packages at a few KiB/s for an hour. Downloads here run under a deadline.
# When one passes, the regional mirror is dropped from the runner's mirror
# list, if another mirror remains, and the download is tried again; apt
# resumes the files it has. Packages are unpacked only once a download has
# finished, so a stopped attempt leaves dpkg untouched.
#
# usage: apt-install.sh PACKAGE...
#   APT_INSTALL_DEADLINE  seconds allowed per apt command of an attempt (default 600)
#   APT_MIRRORS_FILE      the mirror list (default /etc/apt/apt-mirrors.txt)
set -euo pipefail
if [ "$#" -eq 0 ]; then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi
deadline=${APT_INSTALL_DEADLINE:-600}
mirrors=${APT_MIRRORS_FILE:-/etc/apt/apt-mirrors.txt}
as_root=()
if [ "$(id -u)" -ne 0 ]; then as_root=(sudo); fi

download() {
  "${as_root[@]}" timeout --kill-after=15 "$deadline" apt-get update &&
    "${as_root[@]}" timeout --kill-after=15 "$deadline" \
      apt-get install -y --no-install-recommends --download-only "$@"
}

drop_regional_mirror() {
  [ -f "$mirrors" ] || return 0
  grep -q azure "$mirrors" || return 0
  # Keep the list as it is unless another mirror remains.
  grep -v azure "$mirrors" | grep -q . || return 0
  echo "apt-install: dropping the regional mirror from $mirrors" >&2
  "${as_root[@]}" sed -i '/azure/d' "$mirrors"
}

for attempt in 1 2 3; do
  if download "$@"; then
    "${as_root[@]}" apt-get install -y --no-install-recommends --no-download "$@"
    exit 0
  fi
  echo "apt-install: download attempt $attempt failed or passed ${deadline} s" >&2
  drop_regional_mirror
done
echo "apt-install: giving up after 3 attempts" >&2
exit 1
