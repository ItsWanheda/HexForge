"""D9.10 evidence-report regression tests."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("build_reliability_report.py")
SPEC = importlib.util.spec_from_file_location("build_reliability_report", MODULE_PATH)
assert SPEC and SPEC.loader
reporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reporter)


class ReliabilityReportTests(unittest.TestCase):
    def test_absent_artifacts_are_not_claimed_as_passed(self):
        with tempfile.TemporaryDirectory() as directory:
            report = reporter.build_report(Path(directory), None, None, None)
        self.assertEqual(report["execution_evidence"]["regression_corpus"]["status"],
                         "not_provided")
        self.assertFalse(report["execution_summary"]["corpus_report_present"])
        self.assertEqual(report["confidence"]["overall"], "not_scored")

    def test_matching_corpus_artifact_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "corpus.json"
            path.write_text(json.dumps({
                "methodology": "d9.8-independent-source-labels-v1",
                "summary": {"passed": 1, "failed": 0},
            }), encoding="utf-8")
            payload, metadata = reporter.load_json(path, "corpus")
            result = reporter.check_artifact(
                payload, metadata, "d9.8-independent-source-labels-v1", "corpus"
            )
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["summary"]["passed"], 1)

    def test_methodology_mismatch_rejected(self):
        result = reporter.check_artifact(
            {"methodology": "wrong"}, {"status": "loaded"},
            "d9.8-independent-source-labels-v1", "corpus",
        )
        self.assertEqual(result["status"], "methodology_mismatch")
        self.assertEqual(result["evidence"], "rejected")

    def test_non_object_json_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "array.json"
            path.write_text("[]", encoding="utf-8")
            payload, metadata = reporter.load_json(path, "corpus")
        self.assertIsNone(payload)
        self.assertEqual(metadata["status"], "invalid")

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.json"
            path.write_text("{broken", encoding="utf-8")
            payload, metadata = reporter.load_json(path, "corpus")
        self.assertIsNone(payload)
        self.assertEqual(metadata["status"], "invalid")

    def test_compiler_report_summary_uses_real_top_level_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "compiler.json"
            path.write_text(json.dumps({
                "methodology": "d9-cross-layer-consistency-v1",
                "compiler_count": 2, "profile_count": 8,
                "validated_profile_count": 6, "unsupported_profile_count": 1,
                "failed_profile_count": 1,
            }), encoding="utf-8")
            payload, metadata = reporter.load_json(path, "compiler")
            result = reporter.check_artifact(
                payload, metadata, "d9-cross-layer-consistency-v1", "compiler"
            )
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(payload["validated_profile_count"], 6)

    def test_performance_report_methodology_accepted(self):
        result = reporter.check_artifact(
            {"methodology": "d9.9-performance-resource-v1", "summary": {"passed": 3}},
            {"status": "loaded"}, "d9.9-performance-resource-v1", "performance",
        )
        self.assertEqual(result["status"], "accepted")

    def test_report_does_not_claim_tests_or_ci_were_run(self):
        with tempfile.TemporaryDirectory() as directory:
            report = reporter.build_report(Path(directory), None, None, None)
        self.assertFalse(report["execution_summary"]["tests_executed_by_this_reporter"])
        self.assertFalse(report["execution_summary"]["ci_executed_by_this_reporter"])

    def test_confidence_not_scored_without_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            report = reporter.build_report(Path(directory), None, None, None)
        self.assertEqual(report["confidence"]["overall"], "not_scored")
        self.assertIn("not defensible", report["confidence"]["reason"])

    def test_implementation_inventory_separate_from_execution_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            report = reporter.build_report(Path(directory), None, None, None)
        self.assertGreaterEqual(len(report["implementation_inventory"]), 8)
        self.assertEqual(report["execution_evidence"]["compiler_matrix"]["evidence"],
                         "unavailable")

    def test_unsupported_cases_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            report = reporter.build_report(Path(directory), None, None, None)
        self.assertTrue(report["unsupported_or_unresolved"])
        self.assertTrue(any("architecture-specific" in item
                            for item in report["unsupported_or_unresolved"]))

    def test_artifact_hash_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "corpus.json"
            path.write_text('{"methodology":"d9.8-independent-source-labels-v1"}',
                            encoding="utf-8")
            payload, metadata = reporter.load_json(path, "corpus")
        self.assertEqual(metadata["sha256"], reporter.sha256(path))
        self.assertEqual(payload["methodology"], "d9.8-independent-source-labels-v1")


if __name__ == "__main__":
    unittest.main()
