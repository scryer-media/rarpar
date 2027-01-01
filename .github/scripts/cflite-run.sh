#!/usr/bin/env bash
# Runs ClusterFuzzLite's fuzzers, in the image its run_fuzzers action uses.
#
# The action prints a failing input to the log and uploads it as a
# `crashes-<target>` artifact, and has no setting for either. Run from here,
# the container has no credentials for uploading artifacts, so it can only
# leave its results in the workspace, and run-fuzz.sh holds its output.
#
# usage: cflite-run.sh
#   MODE, SANITIZER, FUZZ_SECONDS, GITHUB_TOKEN and the optional
#   REPORT_TIMEOUTS and PARALLEL_FUZZING are ClusterFuzzLite's own settings.
#
# In batch and prune mode the corpora stay in cifuzz-corpus and
# cifuzz-pruned-corpus, without the inputs the run reported, for
# cflite-upload-corpora.sh.
set -euo pipefail
image=gcr.io/oss-fuzz-base/clusterfuzzlite-run-fuzzers:v1

# With low disk space set, each corpus is deleted once its target has run.
case "$MODE" in
  batch | prune) low_disk_space=false ;;
  *) low_disk_space=true ;;
esac

log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$GITHUB_WORKSPACE:/github/workspace" \
  -v "$GITHUB_EVENT_PATH:/github/workflow/event.json:ro" \
  -w /github/workspace \
  -e GITHUB_WORKSPACE=/github/workspace \
  -e GITHUB_EVENT_PATH=/github/workflow/event.json \
  -e GITHUB_ACTOR -e GITHUB_API_URL -e GITHUB_BASE_REF -e GITHUB_EVENT_NAME \
  -e GITHUB_REF -e GITHUB_REPOSITORY -e GITHUB_SERVER_URL -e GITHUB_SHA \
  -e GITHUB_TOKEN \
  -e CFL_PLATFORM=github -e LANGUAGE=rust -e "LOW_DISK_SPACE=$low_disk_space" \
  -e MODE -e SANITIZER -e FUZZ_SECONDS -e REPORT_TIMEOUTS -e PARALLEL_FUZZING \
  "$image" 2>&1 | tee "$log" || status=$?

# libFuzzer names both a corpus file and a reported input by its SHA-1.
(grep -aoE '(crash|leak|oom|timeout|slow-unit)-[0-9a-f]{40}' "$log" || true) | sort -u |
  while IFS= read -r input; do
    for corpora in cifuzz-corpus cifuzz-pruned-corpus; do
      if [ -d "$GITHUB_WORKSPACE/$corpora" ]; then
        # The container ran as root.
        sudo find "$GITHUB_WORKSPACE/$corpora" -type f -name "${input##*-}" -delete
      fi
    done
  done
exit "$status"
