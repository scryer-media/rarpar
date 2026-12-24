#!/usr/bin/env bash
# ci.yml and the Linux build-dependency installers: install apt packages
# without waiting on a slow mirror.
#
# The hosted runners list a regional mirror first, and it sometimes serves
# packages at a few KiB/s for an hour. Downloads here run under a deadline.
# When one passes, the regional mirror is dropped from the runner's mirror
# list, if another mirror remains, and the download is tried again; apt
# resumes the files it has. The third attempt has no deadline, so this never
# gives up on a download plain apt-get would have finished. Packages are
# unpacked only once a download has finished, so a stopped attempt leaves
# dpkg untouched.
#
# usage: apt-install.sh PACKAGE...
#   APT_INSTALL_DEADLINE  seconds allowed per apt command of the first two
#                         attempts (default 600)
#   APT_INSTALL_OPTIONS   more `apt-get install` options, separated by spaces
#   APT_MIRRORS_FILE      the mirror list (default /etc/apt/apt-mirrors.txt)
set -euo pipefail
if [ "$#" -eq 0 ]; then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi
deadline=${APT_INSTALL_DEADLINE:-600}
mirrors=${APT_MIRRORS_FILE:-/etc/apt/apt-mirrors.txt}
read -ra options <<<"${APT_INSTALL_OPTIONS:-}"
as_root=()
if [ "$(id -u)" -ne 0 ]; then as_root=(sudo); fi

# download LIMIT PACKAGE...: a LIMIT of 0 is no deadline.
download() {
  local limit=$1
  shift
  "${as_root[@]}" timeout --kill-after=15 "$limit" apt-get update &&
    "${as_root[@]}" timeout --kill-after=15 "$limit" \
      apt-get install -y --no-install-recommends "${options[@]}" --download-only "$@"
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
  limit=$deadline
  if [ "$attempt" -eq 3 ]; then limit=0; fi
  if download "$limit" "$@"; then
    "${as_root[@]}" apt-get install -y --no-install-recommends "${options[@]}" --no-download "$@"
    exit 0
  fi
  echo "apt-install: download attempt $attempt failed or passed ${limit} s" >&2
  drop_regional_mirror
done
echo "apt-install: giving up after 3 attempts" >&2
exit 1
