"""Regression tests for D9.4 function-boundary evidence extraction."""

from __future__ import annotations

import unittest

from validate_compiler_diversity import function_boundary_metrics


class FunctionBoundaryMetricsTests(unittest.TestCase):
    def test_empty_inventory_is_valid_and_explicit(self) -> None:
        result = function_boundary_metrics({"functions": []}, "empty-fixture")
        self.assertEqual(result["function_record_count"], 0)
        self.assertEqual(result["missing_or_invalid_boundary_count"], 0)
        self.assertEqual(result["overlap_count"], 0)

    def test_valid_extent_and_discovery_origin_are_counted(self) -> None:
        result = function_boundary_metrics(
            {
                "functions": [
                    {
                        "address": 0x1000,
                        "boundary_end": 0x1020,
                        "recovered_size": 0x20,
                        "discovery": "symbol",
                        "name": "known_function",
                    }
                ]
            },
            "valid-fixture",
        )
        self.assertEqual(result["discovery_origin_counts"], {"symbol": 1})
        self.assertEqual(result["missing_or_invalid_boundary_count"], 0)

    def test_overlapping_extents_are_reported_not_rejected(self) -> None:
        result = function_boundary_metrics(
            {
                "functions": [
                    {
                        "address": 0x1000,
                        "boundary_end": 0x1020,
                        "recovered_size": 0x20,
                        "discovery": "symbol",
                        "name": "first",
                    },
                    {
                        "address": 0x1010,
                        "boundary_end": 0x1030,
                        "recovered_size": 0x20,
                        "discovery": "direct-call",
                        "name": "second",
                    },
                ]
            },
            "overlap-fixture",
        )
        self.assertEqual(result["overlap_count"], 1)
        self.assertEqual(result["overlapping_observed_extents"][0]["overlap_start"], 0x1010)
        self.assertFalse(result["overlap_examples_truncated"])

    def test_inconsistent_extent_is_reported(self) -> None:
        result = function_boundary_metrics(
            {
                "functions": [
                    {
                        "address": 0x2000,
                        "boundary_end": 0x2010,
                        "recovered_size": 0x0F,
                        "discovery": "prologue-heuristic",
                    }
                ]
            },
            "malformed-fixture",
        )
        self.assertEqual(result["missing_or_invalid_boundary_count"], 1)
        self.assertIn("recovered_size", result["boundary_record_issues"][0]["reason"])

    def test_overlap_examples_are_bounded(self) -> None:
        functions = [
            {
                "address": 0x3000 + index,
                "boundary_end": 0x4000,
                "recovered_size": 0x1000 - index,
                "discovery": "symbol",
                "name": f"overlap_{index}",
            }
            for index in range(150)
        ]
        result = function_boundary_metrics({"functions": functions}, "dense-overlap-fixture")
        self.assertEqual(len(result["overlapping_observed_extents"]), 10_000)
        self.assertEqual(result["overlap_count"], 10_000)
        self.assertTrue(result["overlap_examples_truncated"])


if __name__ == "__main__":
    unittest.main()
