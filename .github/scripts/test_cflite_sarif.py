"""Tests for cflite_sarif.py."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cflite_sarif  # noqa: E402

CHECKOUT = Path(__file__).resolve().parents[2]

# What a failing target leaves behind. None of it may reach the report.
TESTCASE = "timeout-8014be61447a8b6e83f58b47b9ae391668897a67"
SUMMARY = """\
artifact_prefix='/tmp/x/'; Test unit written to /tmp/x/timeout-8014be61447a8b6e83f58b47b9ae391668897a67
==116== ERROR: libFuzzer: timeout after 35 seconds
    #12 0x556f9a660f0a in extract_member /src/rarpar/crates/unrar-rs/src/archive/member.rs:4543:35
DEDUP_TOKEN: extract_member--extract
SUMMARY: libFuzzer: timeout
"""
PRIVATE = (TESTCASE, "8014be61", "timeout", "member.rs", "extract_member", "DEDUP", "0x556f9a660f0a")


def write_finding(artifacts: Path, target: str, testcase: str = TESTCASE) -> None:
    directory = artifacts / target / "address"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / testcase).write_bytes(b"\x00")
    (directory / f"{testcase}.summary").write_text(SUMMARY)


class TargetTests(unittest.TestCase):
    def test_every_failing_target_is_listed_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_finding(root, "rar_extract")
            write_finding(root, "rar_extract", "crash-bbbb")
            write_finding(root, "par2_packets")
            # CIFuzz makes the directory of a target that found nothing too.
            (root / "rar_headers" / "address").mkdir(parents=True)
            (root / "notes.txt").write_text("ignored")
            self.assertEqual(cflite_sarif.failing_targets(root), ["par2_packets", "rar_extract"])

    def test_absent_root_is_empty(self):
        self.assertEqual(cflite_sarif.failing_targets(Path("/nonexistent/for/this/test")), [])

    def test_location_is_the_target_source(self):
        self.assertEqual(
            cflite_sarif.locate("rar_extract", CHECKOUT), "crates/unrar-rs/fuzz/fuzz_targets/rar_extract.rs"
        )

    def test_unknown_target_points_at_the_build_script(self):
        self.assertEqual(cflite_sarif.locate("no_such_target", CHECKOUT), ".clusterfuzzlite/build.sh")


class SarifTests(unittest.TestCase):
    def test_one_result_per_target(self):
        run = cflite_sarif.build_sarif(["par2_packets", "rar_extract"], CHECKOUT)["runs"][0]
        self.assertEqual([r["properties"]["fuzzTarget"] for r in run["results"]], ["par2_packets", "rar_extract"])
        rules = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for result in run["results"]:
            self.assertEqual(rules[result["ruleIndex"]], result["ruleId"])
            self.assertNotIn("partialFingerprints", result)

    def test_empty_run_is_valid_sarif(self):
        sarif = cflite_sarif.build_sarif([], CHECKOUT)
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])
        json.dumps(sarif)


class MainTests(unittest.TestCase):
    def run_main(self, root: Path) -> tuple[dict, str]:
        """The SARIF, and everything else the script made public."""
        out = root / "nested" / "cflite.sarif"
        step_summary = root / "summary.md"
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            rc = cflite_sarif.main(
                [
                    "--artifacts", str(root / "artifacts"),
                    "--output", str(out),
                    "--checkout", str(CHECKOUT),
                    "--summary-path", str(step_summary),
                    "--run-url", "https://example.invalid/run/1",
                ]
            )
        self.assertEqual(rc, 0)
        return json.loads(out.read_text()), out.read_text() + step_summary.read_text() + log.getvalue()

    def test_report_names_the_target_and_nothing_about_the_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_finding(Path(tmp) / "artifacts", "rar_extract")
            sarif, public = self.run_main(Path(tmp))
        self.assertEqual(sarif["runs"][0]["properties"]["runUrl"], "https://example.invalid/run/1")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertIn("- `rar_extract`", public)
        for text in PRIVATE:
            self.assertNotIn(text, public)

    def test_no_artifacts_directory_still_writes_empty_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            sarif, _ = self.run_main(Path(tmp))
        self.assertEqual(sarif["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
