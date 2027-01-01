#!/usr/bin/env bash
# Uploads the corpora cflite-run.sh left in the workspace, under the names
# and in the format ClusterFuzzLite downloads them in its next run.
#
# usage: cflite-upload-corpora.sh DIRECTORY
#
# Runs in the clusterfuzzlite-run-fuzzers image as a container step: that has
# ClusterFuzzLite's upload script, and a container step, unlike a `run` step,
# is given the credentials for uploading artifacts.
set -euo pipefail
corpora=$GITHUB_WORKSPACE/$1
upload=/opt/oss-fuzz/infra/cifuzz/filestore/github_actions/upload.js
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0
for corpus in "$corpora"/*/; do
  [ -n "$(find "$corpus" -type f 2>/dev/null | head -n 1)" ] || continue
  name=cifuzz-corpus-$(basename -- "$corpus")
  tar -cf "$work/$name.tar" -C "$corpus" .
  (cd /opt/oss-fuzz && "$upload" "$name" "$work" "$work/$name.tar") || status=1
  rm "$work/$name.tar"
done
exit "$status"
