#!/usr/bin/env python3
"""Render ClusterFuzzLite findings as SARIF for GitHub code scanning.

Why this exists instead of `output-sarif: true`
-----------------------------------------------
CIFuzz can write a SARIF file itself, but the one it writes is not a report
of the run. Its batch runner fuzzes every target in turn without stopping at
the first bug, then serialises *one* result: whichever target it walked last
(`infra/cifuzz/run_fuzzers.py`, `run_fuzz_targets`, marked upstream with
"TODO: Handle multiple crashes"). Target order comes from `os.walk`, so which
target that is depends on the filesystem. That result also carries the stack
trace, which does not belong in a public report of an unfixed failure.

What CIFuzz does get right is the artifact tree: every reproducible finding is
copied to `<workspace>/out/artifacts/<target>/<sanitizer>/<testcase>`. This
script walks that tree and emits one SARIF result per target that has a
testcase, and a clean night uploads an empty run, which is how code scanning
learns that an earlier alert is fixed.

A result says which target failed and nothing else. The kind of failure, the
stack trace and the testcase are in the run's encrypted `fuzz-failure`
artifact (.github/scripts/keep-fuzz-failure.sh). The location is the target's
own source file, so code scanning, which keys alerts on rule and location when
no fingerprint is given, holds one alert per failing target.

Stdlib only: this runs on the batch runner after the fuzzing container has
exited, and nothing may be installed there.

Usage
-----
    cflite_sarif.py --artifacts out/artifacts --output cflite.sarif \
        [--checkout .] [--summary-path "$GITHUB_STEP_SUMMARY"]

The exit status is 0 whether or not findings exist; the SARIF upload is the
report, and a non-zero status here would only hide it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

TOOL_NAME = "ClusterFuzzLite"
TOOL_URI = "https://google.github.io/clusterfuzzlite/"
RULE_ID = "fuzz-failure"
# Reported for a target whose source file is not where the others are.
FALLBACK_LOCATION = ".clusterfuzzlite/build.sh"

_RULE = {
    "id": RULE_ID,
    "name": RULE_ID,
    "shortDescription": {"text": "Fuzz target failed"},
    "fullDescription": {
        "text": (
            "A fuzz target failed on an input. The input and the fuzzer's output "
            "are in the run's encrypted fuzz-failure artifact."
        )
    },
    "helpUri": TOOL_URI,
    "defaultConfiguration": {"level": "error"},
    "properties": {"tags": ["fuzzing", "security"]},
}


def failing_targets(artifacts: Path) -> list[str]:
    """Targets with a file under <artifacts>/<target>/<sanitizer>/."""
    if not artifacts.is_dir():
        return []
    return sorted(
        target.name
        for target in artifacts.iterdir()
        if target.is_dir() and any(path.is_file() for path in target.glob("*/*"))
    )


def locate(target: str, checkout: Path) -> str:
    """The target's source file, relative to the checkout."""
    for path in sorted(checkout.glob(f"crates/*/fuzz/fuzz_targets/{target}.rs")):
        return path.relative_to(checkout).as_posix()
    return FALLBACK_LOCATION


def build_sarif(targets: list[str], checkout: Path, run_url: Optional[str] = None) -> dict:
    results = [
        {
            "ruleId": RULE_ID,
            "ruleIndex": 0,
            "level": "error",
            "message": {
                "text": (
                    f"Fuzz target `{target}` failed. The input and the fuzzer's output are in "
                    "the run's encrypted `fuzz-failure-cflite-batch` artifact."
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": locate(target, checkout), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {"fuzzTarget": target},
        }
        for target in targets
    ]
    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "informationUri": TOOL_URI,
                "rules": [_RULE] if results else [],
            }
        },
        "results": results,
        "columnKind": "utf16CodeUnits",
    }
    if run_url:
        run["properties"] = {"runUrl": run_url}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def render_step_summary(targets: list[str]) -> str:
    if not targets:
        return "### ClusterFuzzLite findings\n\nNone: every target ran to its budget without a reportable unit.\n"
    rows = ["### ClusterFuzzLite findings", "", "Failing targets:", ""]
    rows += [f"- `{target}`" for target in targets]
    rows += ["", "The inputs and the output are in the encrypted `fuzz-failure-cflite-batch` artifact, if the run had a key."]
    return "\n".join(rows) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--artifacts", type=Path, default=Path("out/artifacts"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--checkout", type=Path, default=Path("."), help="where the fuzz targets' sources are")
    parser.add_argument("--run-url", default=None)
    parser.add_argument("--summary-path", type=Path, default=None, help="append the summary here (GITHUB_STEP_SUMMARY)")
    args = parser.parse_args(argv)

    targets = failing_targets(args.artifacts)
    sarif = build_sarif(targets, args.checkout, run_url=args.run_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sarif, indent=2) + "\n")

    summary = render_step_summary(targets)
    print(summary, end="")
    if args.summary_path:
        with args.summary_path.open("a") as handle:
            handle.write(summary)
    print(f"wrote {len(targets)} failing target(s) to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
