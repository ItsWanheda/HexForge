"""Regression tests for D9.9 benchmark methodology and comparison rules."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("benchmark_performance.py")
SPEC = importlib.util.spec_from_file_location("benchmark_performance", MODULE_PATH)
assert SPEC and SPEC.loader
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)


class BenchmarkMathTests(unittest.TestCase):
    def test_empty_summary_is_explicit(self):
        self.assertEqual(bench.summarize([])["sample_count"], 0)
        self.assertIsNone(bench.summarize([])["median_seconds"])

    def test_single_sample_statistics(self):
        result = bench.summarize([2.5])
        self.assertEqual(result["median_seconds"], 2.5)
        self.assertEqual(result["p95_seconds"], 2.5)
        self.assertEqual(result["stdev_seconds"], 0.0)

    def test_median_and_percentile_are_stable(self):
        result = bench.summarize([4.0, 1.0, 3.0, 2.0])
        self.assertEqual(result["median_seconds"], 2.5)
        self.assertEqual(result["p95_seconds"], 3.85)

    def test_percentile_empty(self):
        self.assertIsNone(bench.percentile([], 0.95))

    def test_percentile_interpolates(self):
        self.assertAlmostEqual(bench.percentile([1.0, 3.0], 0.5), 2.0)

    def test_unknown_fixture_pattern_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                bench.make_raw_fixture(Path(directory) / "x.bin", 16, "unknown")

    def test_zero_size_fixture_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                bench.make_raw_fixture(Path(directory) / "x.bin", 0, "nop-ret")

    def test_nop_fixture_exact_size_and_ret(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.bin"
            bench.make_raw_fixture(path, 17, "nop-ret")
            data = path.read_bytes()
            self.assertEqual(len(data), 17)
            self.assertEqual(data[-1], 0xC3)

    def test_mixed_fixture_exact_size(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.bin"
            bench.make_raw_fixture(path, 101, "mixed")
            self.assertEqual(path.stat().st_size, 101)

    def test_malformed_fixture_exact_size(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.bin"
            bench.make_raw_fixture(path, 73, "malformed")
            self.assertEqual(path.stat().st_size, 73)

    def test_fixture_hash_changes_with_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.bin"
            bench.make_raw_fixture(path, 16, "nop-ret")
            first = bench.sha256_file(path)
            bench.make_raw_fixture(path, 16, "mixed")
            self.assertNotEqual(first, bench.sha256_file(path))

    def test_workloads_include_analysis_and_malformed_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.bin"
            commands = bench.workload_commands(Path("hexforge"), path, "nop-ret", 100)
            names = {name for name, _ in commands}
            self.assertIn("raw_disassembly", names)
            self.assertIn("streaming_checksum", names)
            malformed = bench.workload_commands(Path("hexforge"), path, "malformed", 100)
            self.assertEqual({name for name, _ in malformed},
                             {"malformed_structure", "malformed_disasm"})

    def test_run_once_records_launch_failure(self):
        result = bench.run_once(["/path/that/does/not/exist"], 1.0, False)
        self.assertEqual(result["status"], "launch_failed")
        self.assertIsNone(result["peak_rss_bytes"])

    def test_run_once_captures_success_without_pipe_backpressure(self):
        result = bench.run_once(
            [__import__("sys").executable, "-c", "print('benchmark-ok')"], 2.0, False
        )
        self.assertEqual(result["status"], "passed")
        self.assertIn("benchmark-ok", result["stdout_tail"])

    def test_run_once_enforces_wall_clock_timeout(self):
        result = bench.run_once(
            [__import__("sys").executable, "-c", "import time; time.sleep(2)"],
            0.1, False,
        )
        self.assertEqual(result["status"], "timeout")
        self.assertGreaterEqual(result["elapsed_seconds"], 0.1)

    def test_json_shape_metrics_capture_cfg_and_graph_counts(self):
        output = json.dumps({
            "function_count": 1,
            "functions": [{"blocks": [{"instructions": [{}, {}]}]}],
            "cross_reference_analysis": {"node_count": 3, "edge_count": 2},
            "call_graph": {"node_count": 2, "edge_count": 1},
        })
        result = bench.json_shape_metrics(output)
        self.assertEqual(result["function_count"], 1)
        self.assertEqual(result["block_count"], 1)
        self.assertEqual(result["instruction_count"], 2)
        self.assertEqual(result["xref_edge_count"], 2)
        self.assertEqual(result["call_graph_edge_count"], 1)

    def test_json_shape_metrics_reject_invalid_json(self):
        self.assertIsNone(bench.json_shape_metrics("{broken"))

    def test_baseline_comparison_detects_candidate(self):
        key = "a" * 64
        current = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": key, "workload": "stats",
            "timing": {"median_seconds": 1.5}}]}
        baseline = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": key, "workload": "stats",
            "timing": {"median_seconds": 1.0}}]}
        result = bench.compare_baseline(current, baseline, 25.0)
        self.assertEqual(result["regression_candidate_count"], 1)
        self.assertEqual(result["comparisons"][0]["status"], "regression_candidate")

    def test_baseline_comparison_within_threshold(self):
        key = "b" * 64
        current = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": key, "workload": "stats",
            "timing": {"median_seconds": 1.1}}]}
        baseline = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": key, "workload": "stats",
            "timing": {"median_seconds": 1.0}}]}
        result = bench.compare_baseline(current, baseline, 25.0)
        self.assertEqual(result["comparisons"][0]["status"], "within_threshold")

    def test_baseline_hash_mismatch_is_not_compared(self):
        current = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": "c" * 64, "workload": "stats",
            "timing": {"median_seconds": 1.5}}]}
        baseline = {"methodology": bench.METHODOLOGY, "records": [{
            "fixture_sha256": "d" * 64, "workload": "stats",
            "timing": {"median_seconds": 1.0}}]}
        result = bench.compare_baseline(current, baseline, 25.0)
        self.assertEqual(result["comparisons"][0]["status"], "baseline_missing")

    def test_wrong_baseline_methodology_rejected(self):
        with self.assertRaises(ValueError):
            bench.compare_baseline({"records": []}, {"methodology": "other"}, 25.0)


if __name__ == "__main__":
    unittest.main()
