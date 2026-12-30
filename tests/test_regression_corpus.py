from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_regression_corpus as corpus


class RegressionCorpusManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        source = self.root / "tests" / "fixtures" / "corpus.c"
        source.parent.mkdir(parents=True)
        source.write_text("int f(void) { return g(); }\nint g(void) { return 1; }\n", encoding="utf-8")
        self.source = source
        self.base_fixture = {
            "id": "sample-corpus-v1",
            "source": "tests/fixtures/corpus.c",
            "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "language": "c",
            "language_standard": "c11",
            "architecture": "compiler-native",
            "optimization": "O0",
            "lto": False,
            "labels": {
                "functions": ["f", "g"],
                "call_edges": [
                    {"from": "f", "to": "g", "accepted_kinds": ["call", "tail_call"]}
                ],
                "closed_world_call_sources": ["f"],
                "data_symbols": ["gdata"],
                "byte_strings": ["corpus marker"],
            },
            "ground_truth": {
                "functions": "source declarations",
                "call_edges": "explicit call in f",
                "data_symbols": "source object declaration",
                "byte_strings": "source string literal",
            },
            "exclusions": [],
            "ambiguities": [],
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_manifest(self, fixtures: list[dict] | None = None, **overrides: object) -> Path:
        document = {
            "schema_version": 1,
            "corpus_id": "unit-test-corpus",
            "fixtures": fixtures if fixtures is not None else [self.base_fixture],
            "unsupported_configurations": [],
        }
        document.update(overrides)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_checked_in_d98_manifest_and_fixture_hash(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        manifest = repository / "tests" / "fixtures" / "regression_corpus.json"
        metadata, fixtures = corpus.load_manifest(repository, manifest)
        self.assertEqual(metadata["schema_version"], 1)
        self.assertEqual(metadata["fixture_count"], 1)
        self.assertEqual(fixtures[0]["id"], "native-c-exported-call-data-v1")

    def test_valid_manifest_is_accepted(self) -> None:
        metadata, fixtures = corpus.load_manifest(self.root, self.write_manifest())
        self.assertEqual(metadata["corpus_id"], "unit-test-corpus")
        self.assertEqual(len(fixtures), 1)
        self.assertEqual(fixtures[0]["_normalized_functions"], ["f", "g"])

    def test_rejects_unknown_schema_version(self) -> None:
        with self.assertRaisesRegex(corpus.CorpusError, "schema_version"):
            corpus.load_manifest(self.root, self.write_manifest(schema_version=2))

    def test_rejects_duplicate_fixture_ids(self) -> None:
        duplicate = dict(self.base_fixture)
        with self.assertRaisesRegex(corpus.CorpusError, "duplicate fixture id"):
            corpus.load_manifest(self.root, self.write_manifest([self.base_fixture, duplicate]))

    def test_rejects_source_hash_mismatch(self) -> None:
        fixture = dict(self.base_fixture, source_sha256="0" * 64)
        with self.assertRaisesRegex(corpus.CorpusError, "SHA-256 mismatch"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_path_traversal(self) -> None:
        fixture = dict(self.base_fixture, source="../outside.c")
        with self.assertRaisesRegex(corpus.CorpusError, "traversal"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_absolute_source_path(self) -> None:
        fixture = dict(self.base_fixture, source=str(self.source.resolve()))
        with self.assertRaisesRegex(corpus.CorpusError, "absolute"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_duplicate_symbols_after_decoration_normalization(self) -> None:
        labels = dict(self.base_fixture["labels"], functions=["f", "_f", "g"])
        fixture = dict(self.base_fixture, labels=labels)
        with self.assertRaisesRegex(corpus.CorpusError, "duplicate function labels"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_call_edge_with_unknown_endpoint(self) -> None:
        labels = dict(self.base_fixture["labels"])
        labels["call_edges"] = [
            {"from": "f", "to": "missing", "accepted_kinds": ["call"]}
        ]
        fixture = dict(self.base_fixture, labels=labels)
        with self.assertRaisesRegex(corpus.CorpusError, "endpoint"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_closed_world_source_without_expected_edge(self) -> None:
        labels = dict(self.base_fixture["labels"], closed_world_call_sources=["g"])
        fixture = dict(self.base_fixture, labels=labels)
        with self.assertRaisesRegex(corpus.CorpusError, "no expected call edge"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))

    def test_rejects_optimization_outside_ground_truth_scope(self) -> None:
        fixture = dict(self.base_fixture, optimization="O2")
        with self.assertRaisesRegex(corpus.CorpusError, "O0"):
            corpus.load_manifest(self.root, self.write_manifest([fixture]))


class RegressionCorpusEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / "fixture.c"
        self.source.write_text("/* labels are authored independently */\n", encoding="utf-8")
        raw = {
            "id": "sample-corpus-v1",
            "source": "fixture.c",
            "source_sha256": hashlib.sha256(self.source.read_bytes()).hexdigest(),
            "language": "c",
            "language_standard": "c11",
            "architecture": "compiler-native",
            "optimization": "O0",
            "lto": False,
            "labels": {
                "functions": ["f", "g"],
                "call_edges": [
                    {"from": "f", "to": "g", "accepted_kinds": ["call", "tail_call"]}
                ],
                "closed_world_call_sources": ["f"],
                "data_symbols": ["gdata"],
                "byte_strings": ["corpus marker"],
            },
            "ground_truth": {"provenance": "unit test source"},
            "exclusions": [],
            "ambiguities": [],
        }
        self.fixture = corpus.validate_fixture(self.root, raw, 0)
        self.binary = self.root / "fixture.bin"
        self.binary.write_bytes(b"\x7fELFcorpus marker\x00")
        self.analysis = {
            "format": "ELF",
            "architecture": "x86-64",
            "function_count": 2,
            "instruction_count": 4,
            "functions": [
                {"name": "_f", "address": 0x1000},
                {"name": "g", "address": 0x2000},
            ],
            "cross_reference_analysis": {
                "truncated": False,
                "nodes": [{"address": 0x3000, "name": "gdata", "kind": "symbol"}],
                "edges": [
                    {
                        "from": 0x1010,
                        "to": 0x2000,
                        "kind": "call",
                        "source_functions": [0x1000],
                    }
                ],
            },
            "analysis_validation": {
                "methodology_version": "d7-cross-layer-v1",
                "is_consistent": True,
            },
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_all_ground_truth_labels_match(self) -> None:
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["function_symbols"]["recall"], 1.0)
        self.assertEqual(result["call_edges"]["precision"], 1.0)
        self.assertEqual(result["call_edges"]["recall"], 1.0)
        self.assertEqual(result["data_symbols"]["recall"], 1.0)

    def test_decorated_c_symbol_name_matches_exact_label(self) -> None:
        self.assertEqual(corpus.normalize_symbol_name("_f@4"), "f")
        self.assertEqual(corpus.normalize_symbol_name("__g"), "g")

    def test_missing_function_symbol_fails(self) -> None:
        self.analysis["functions"] = [self.analysis["functions"][0]]
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["function_symbols"]["false_negatives"], ["g"])

    def test_named_function_without_entry_address_is_not_a_true_positive(self) -> None:
        self.analysis["functions"][0].pop("address")
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["function_symbols"]["recall"], 0.5)
        self.assertEqual(result["function_symbols"]["invalid_entry_addresses"], ["f"])

    def test_missing_expected_call_edge_fails(self) -> None:
        self.analysis["cross_reference_analysis"]["edges"] = []
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["call_edges"]["false_negatives"]), 1)

    def test_unexpected_call_in_closed_world_function_is_false_positive(self) -> None:
        self.analysis["cross_reference_analysis"]["nodes"].append(
            {"address": 0x3000, "name": "other", "kind": "function"}
        )
        self.analysis["cross_reference_analysis"]["edges"].append(
            {
                "from": 0x1014,
                "to": 0x3000,
                "kind": "call",
                "source_functions": [0x1000],
            }
        )
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["call_edges"]["false_positives"], [{"from": "f", "to": "0x3000"}])
        self.assertEqual(result["call_edges"]["precision"], 0.5)

    def test_calls_from_unlabelled_functions_are_outside_precision_scope(self) -> None:
        self.analysis["functions"].append({"name": "outside", "address": 0x3000})
        self.analysis["cross_reference_analysis"]["edges"].append(
            {
                "from": 0x3010,
                "to": 0x2000,
                "kind": "call",
                "source_functions": [0x3000],
            }
        )
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["call_edges"]["false_positives"], [])

    def test_truncated_xrefs_produce_incomplete_not_false_negative(self) -> None:
        xrefs = self.analysis["cross_reference_analysis"]
        xrefs["truncated"] = True
        xrefs["edges"] = []
        xrefs["nodes"] = []
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["call_edges"]["precision"])
        self.assertIsNone(result["call_edges"]["recall"])
        self.assertEqual(result["call_edges"]["false_negatives"], [])

    def test_missing_data_symbol_fails_when_xrefs_are_complete(self) -> None:
        self.analysis["cross_reference_analysis"]["nodes"] = []
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["data_symbols"]["missing_nodes"], ["gdata"])

    def test_missing_byte_string_fails(self) -> None:
        self.binary.write_bytes(b"no labelled marker here")
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["byte_strings"]["missing"], ["corpus marker"])

    def test_missing_d7_consistency_fails(self) -> None:
        self.analysis.pop("analysis_validation")
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")

    def test_wrong_d7_methodology_is_not_accepted(self) -> None:
        self.analysis["analysis_validation"]["methodology_version"] = "d7-other"
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["d7"]["is_consistent"])

    def test_duplicate_named_recovery_is_reported(self) -> None:
        self.analysis["functions"].append({"name": "f", "address": 0x1100})
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["function_symbols"]["duplicate_recoveries"], ["f"])

    def test_malformed_xref_edge_is_ignored_and_expected_edge_fails(self) -> None:
        self.analysis["cross_reference_analysis"]["edges"] = ["not-an-edge"]
        result = corpus.evaluate_labels(self.analysis, self.fixture, self.binary)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["call_edges"]["false_negatives"]), 1)


if __name__ == "__main__":
    unittest.main()
