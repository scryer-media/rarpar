#!/usr/bin/env python3
"""Fail closed when the wide BLAKE3 kernel loses its safety coverage."""

import argparse
import json
import platform
from pathlib import Path
import sys
import unittest

PREFIX = "tests::"
REQUIRED = {
    PREFIX + name
    for name in (
        "hash_matches_blake3_at_every_tree_shape",
        "hash_matches_blake3_at_the_headline_slice_size",
        "subtree_matches_blake3_at_aligned_offsets",
        "stream_matches_blake3_for_any_piece_sizes",
        "stream_matches_blake3_as_a_subtree",
        "kernel_respects_exact_allocations",
        "kernel_is_sound_at_each_batch_width",
        "kernel_matches_blake3_on_each_path",
        "kernel_runs_on_a_small_stack",
        "kernel_stops_at_guard_page",
        "update_rayon_matches_blake3_at_any_pool_width",
        "every_entry_point_matches_blake3_at_each_boundary",
        "every_entry_point_matches_the_official_test_vectors",
    )
}


def validate_listing(listing):
    suites = [
        suite for suite in listing["rust-suites"].values()
        if suite["package-name"] == "blake3-scryer-media" and suite["kind"] == "lib"
    ]
    if len(suites) != 1 or suites[0]["status"] != "listed":
        raise ValueError("expected one listed blake3-scryer-media lib test binary")
    cases = suites[0]["testcases"]
    for name in sorted(REQUIRED):
        case = cases.get(name)
        if (not case or case["kind"] != "test" or case["ignored"]
                or case["filter-match"]["status"] != "matches"):
            raise ValueError(f"required BLAKE3 test missing, ignored or filtered: {name}")
    return sorted(REQUIRED)


def normalized_arch(value):
    return {"x64": "x86_64", "amd64": "x86_64", "arm64": "aarch64"}.get(
        value.lower(), value.lower()
    )


class CoverageChecks(unittest.TestCase):
    @staticmethod
    def listing(names=REQUIRED):
        return {"rust-suites": {"blake3-scryer-media": {
            "package-name": "blake3-scryer-media", "kind": "lib", "status": "listed",
            "testcases": {name: {
                "kind": "test", "ignored": False, "filter-match": {"status": "matches"},
            } for name in names},
        }}}

    def test_complete_listing_passes(self):
        self.assertEqual(validate_listing(self.listing()), sorted(REQUIRED))

    def test_missing_ignored_and_filtered_tests_are_errors(self):
        name = PREFIX + "kernel_stops_at_guard_page"
        with self.assertRaises(ValueError):
            validate_listing(self.listing(REQUIRED - {name}))
        for field, value in (("ignored", True), ("filter-match", {"status": "mismatch"})):
            listing = self.listing()
            listing["rust-suites"]["blake3-scryer-media"]["testcases"][name][field] = value
            with self.assertRaises(ValueError):
                validate_listing(listing)

    def test_skipped_binary_is_an_error(self):
        listing = self.listing()
        listing["rust-suites"]["blake3-scryer-media"]["status"] = "skipped"
        with self.assertRaises(ValueError):
            validate_listing(listing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listing", type=Path)
    parser.add_argument("--expected-arch")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CoverageChecks)
        return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1
    if not args.listing:
        parser.error("--listing is required")
    arch = normalized_arch(platform.machine())
    if args.expected_arch and arch != normalized_arch(args.expected_arch):
        raise ValueError(f"native runner architecture {arch} != {args.expected_arch}")
    names = validate_listing(json.loads(args.listing.read_text()))
    print(f"BLAKE3 kernel coverage: architecture={arch}, required={len(names)}")
    for name in names:
        print(f"  required, non-ignored, selected: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
