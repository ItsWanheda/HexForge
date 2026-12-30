"""Regression tests for D9.6 reference-resolution reliability evidence."""

from __future__ import annotations

import copy
import unittest

from validate_compiler_diversity import reference_resolution_metrics


def make_valid_analysis() -> dict:
    edges = [
        {
            "from": 0x1000, "to": 0x2000, "kind": "call",
            "source_functions": [0x1000], "target_function": 0x2000,
            "target_kind": "function", "evidence": "decoded_control_flow",
        },
        {
            "from": 0x1010, "to": 0x3000, "kind": "import",
            "source_functions": [0x1000], "target_function": None,
            "target_kind": "import", "evidence": "import_thunk_reference",
        },
        {
            "from": 0x1010, "to": 0x4000, "kind": "data",
            "source_functions": [0x1000], "target_function": None,
            "target_kind": "string", "evidence": "decoded_memory_reference",
        },
        {
            "from": 0x1011, "to": 0x5000, "kind": "data",
            "source_functions": [0x1000], "target_function": None,
            "target_kind": "symbol", "evidence": "dataflow_symbol_resolution",
        },
        {
            "from": 0x2000, "to": 0x5000, "kind": "data",
            "source_functions": [0x2000], "target_function": None,
            "target_kind": "symbol", "evidence": "dataflow_symbol_resolution",
        },
    ]
    nodes = [
        {
            "address": 0x1000, "kind": "function", "name": "caller",
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 1,
        },
        {
            "address": 0x2000, "kind": "function", "name": "callee",
            "containing_functions": [0x2000], "incoming_count": 1, "outgoing_count": 1,
        },
        {
            "address": 0x1010, "kind": "instruction", "name": None,
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 2,
        },
        {
            "address": 0x1011, "kind": "instruction", "name": None,
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 1,
        },
        {
            "address": 0x3000, "kind": "import", "name": "libc!puts",
            "containing_functions": [], "incoming_count": 1, "outgoing_count": 0,
        },
        {
            "address": 0x4000, "kind": "string", "name": "string:fixture marker",
            "containing_functions": [], "incoming_count": 1, "outgoing_count": 0,
        },
        {
            "address": 0x5000, "kind": "symbol", "name": "shared_global",
            "containing_functions": [], "incoming_count": 2, "outgoing_count": 0,
        },
    ]
    unresolved_flow = {
        "function_addresses": [0x1000], "instruction_address": 0x1012,
        "mnemonic": "call", "operands": "rax", "flow": "call",
    }
    unresolved_memory = {
        "function_address": 0x1000, "instruction_address": 0x1013,
        "operation": "read", "region": "stack", "base_register": "rbp",
        "index_register": None, "relative_offset": "-8",
        "evidence": "base_register_not_resolved",
    }
    confidence_references = [
        {
            "from": edge["from"], "to": edge["to"], "kind": edge["kind"],
            "source_functions": edge["source_functions"],
            "target_kind": edge["target_kind"], "score": 60,
            "level": "medium", "resolved": True, "evidence": [],
        }
        for edge in edges
    ]
    confidence_references.extend([
        {
            "from": 0x1012, "to": None, "kind": "call",
            "source_functions": [0x1000], "target_kind": None, "score": None,
            "level": "unknown", "resolved": False, "evidence": [],
        },
        {
            "from": 0x1013, "to": None, "kind": "data",
            "source_functions": [0x1000], "target_kind": None, "score": None,
            "level": "unknown", "resolved": False, "evidence": [],
        },
    ])
    shared_data = [{
        "address": 0x5000, "symbol": "shared_global",
        "functions": [0x1000, 0x2000], "reference_count": 2,
    }]
    return {
        "limits_reached": False,
        "functions": [{"address": 0x1000}, {"address": 0x2000}],
        "cross_references": [
            {"from": 0x1000, "to": 0x2000, "kind": "call", "target_name": "callee"},
            {"from": 0x1010, "to": 0x3000, "kind": "import", "target_name": "libc!puts"},
            {"from": 0x1010, "to": 0x4000, "kind": "data", "target_name": "string:fixture marker"},
        ],
        "cross_reference_analysis": {
            "schema_version": 1,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "function_relationship_count": 1,
            "constant_use_count": 1,
            "shared_data_reference_count": 1,
            "unresolved_control_flow_count": 1,
            "unresolved_memory_reference_count": 1,
            "nodes": nodes,
            "edges": edges,
            "function_relationships": [{
                "from_function": 0x1000, "to_function": 0x2000,
                "kind": "call", "reference_count": 1, "sites": [0x1000],
            }],
            "constant_uses": [{
                "function_address": 0x1000, "definition_site": 0x1002,
                "use_site": 0x1011, "register": "rax", "value": 0x5000,
            }],
            "shared_data_references": shared_data,
            "unresolved_control_flow": [unresolved_flow],
            "unresolved_memory_references": [unresolved_memory],
            "truncated": False,
        },
        "data_flow": {
            "schema_version": 1,
            "function_count": 2,
            "memory_access_count": 4,
            "functions": [
                {
                    "function": 0x1000,
                    "memory_accesses": [
                        {
                            "instruction": 0x1010, "operation": "read", "region": "read-only",
                            "target": 0x4000, "symbol": "string:fixture marker",
                            "evidence": "decoded_memory",
                        },
                        {
                            "instruction": 0x1011, "operation": "read", "region": "global",
                            "target": 0x5000, "symbol": "shared_global",
                            "evidence": "constant_register",
                        },
                        {
                            "instruction": 0x1013, "operation": "read", "region": "stack",
                            "target": None, "symbol": None,
                            "evidence": "base_register_not_resolved",
                        },
                    ],
                },
                {
                    "function": 0x2000,
                    "memory_accesses": [
                        {
                            "instruction": 0x2000, "operation": "read", "region": "global",
                            "target": 0x5000, "symbol": "shared_global",
                            "evidence": "constant_register",
                        }
                    ],
                },
            ],
            "shared_memory_relationships": shared_data,
            "truncated": False,
        },
        "analysis_confidence": {
            "methodology_version": "d6-evidence-v1",
            "summary": {
                "reference_count": 7, "resolved_reference_count": 5,
                "reference_high": 0, "reference_medium": 5,
                "reference_low": 0, "reference_unknown": 2,
                "unresolved_control_flow_count": 1,
                "unresolved_memory_reference_count": 1,
                "mean_reference_score": 60, "truncated": False,
            },
            "references": confidence_references,
        },
    }


class ReferenceResolutionMetricsTests(unittest.TestCase):
    def test_valid_report_reconciles_edges_nodes_dataflow_and_confidence(self) -> None:
        result = reference_resolution_metrics(make_valid_analysis(), "valid-reference-fixture")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["resolved_reference_count"], 5)
        self.assertEqual(result["function_relationship_count"], 1)
        self.assertEqual(result["function_relationship_site_count"], 1)
        self.assertEqual(result["constant_use_count"], 1)
        self.assertEqual(result["shared_data_reference_count"], 1)
        self.assertEqual(result["import_reference_count"], 1)
        self.assertEqual(result["string_target_reference_count"], 1)
        self.assertEqual(result["symbol_resolved_memory_access_count"], 2)
        self.assertEqual(result["unresolved_memory_access_count"], 1)
        self.assertEqual(result["confidence"]["resolved_reference_count"], 5)

    def test_node_degree_must_match_edge_inventory(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["nodes"][0]["outgoing_count"] = 9
        result = reference_resolution_metrics(analysis, "bad-node-degree")
        self.assertTrue(
            any("outgoing_count" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_duplicate_reference_edges_are_detected(self) -> None:
        analysis = make_valid_analysis()
        edge = copy.deepcopy(analysis["cross_reference_analysis"]["edges"][0])
        analysis["cross_reference_analysis"]["edges"].append(edge)
        analysis["cross_reference_analysis"]["edge_count"] += 1
        result = reference_resolution_metrics(analysis, "duplicate-edge")
        self.assertTrue(
            any("duplicate reference edge" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_function_relationship_sites_must_match_reference_edges(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["function_relationships"][0]["sites"] = [0x1001]
        result = reference_resolution_metrics(analysis, "bad-function-relationship")
        self.assertTrue(
            any("sites disagree" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_confidence_must_cover_every_resolved_edge(self) -> None:
        analysis = make_valid_analysis()
        analysis["analysis_confidence"]["references"].pop(0)
        analysis["analysis_confidence"]["summary"]["reference_count"] -= 1
        result = reference_resolution_metrics(analysis, "missing-confidence-edge")
        self.assertTrue(
            any("D6 resolved reference findings" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_unresolved_reference_cannot_claim_a_target_or_score(self) -> None:
        analysis = make_valid_analysis()
        finding = analysis["analysis_confidence"]["references"][-1]
        finding["score"] = 75
        result = reference_resolution_metrics(analysis, "invented-confidence-target")
        self.assertTrue(
            any("unresolved confidence finding invents" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_dataflow_targetless_accesses_must_match_unresolved_memory_list(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["unresolved_memory_references"] = []
        analysis["cross_reference_analysis"]["unresolved_memory_reference_count"] = 0
        analysis["analysis_confidence"]["references"].pop()
        analysis["analysis_confidence"]["summary"]["reference_count"] -= 1
        analysis["analysis_confidence"]["summary"]["resolved_reference_count"] = 5
        analysis["analysis_confidence"]["summary"]["unresolved_memory_reference_count"] = 0
        analysis["analysis_confidence"]["summary"]["reference_unknown"] = 1
        result = reference_resolution_metrics(analysis, "missing-unresolved-memory")
        self.assertTrue(
            any("disagrees with data-flow" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_unknown_target_classification_is_counted_without_inventing_resolution(self) -> None:
        analysis = make_valid_analysis()
        for edge in analysis["cross_reference_analysis"]["edges"]:
            if edge["to"] == 0x5000:
                edge["target_kind"] = "unknown"
                edge["evidence"] = "dataflow_address_resolution"
        node = next(
            item for item in analysis["cross_reference_analysis"]["nodes"]
            if item["address"] == 0x5000
        )
        node["kind"] = "unknown"
        node["name"] = None
        for finding in analysis["analysis_confidence"]["references"]:
            if finding["to"] == 0x5000:
                finding["target_kind"] = "unknown"
        for function in analysis["data_flow"]["functions"]:
            for access in function["memory_accesses"]:
                if access["target"] == 0x5000:
                    access["symbol"] = None
                    access["evidence"] = "constant_register"
        for reference in analysis["cross_reference_analysis"]["shared_data_references"]:
            reference["symbol"] = None
        for reference in analysis["data_flow"]["shared_memory_relationships"]:
            reference["symbol"] = None
        result = reference_resolution_metrics(analysis, "unknown-but-resolved-target")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["unknown_target_reference_count"], 2)
        self.assertEqual(result["resolved_reference_count"], 5)

    def test_truncation_is_preserved_as_coverage_context(self) -> None:
        analysis = make_valid_analysis()
        analysis["limits_reached"] = True
        analysis["data_flow"]["truncated"] = True
        analysis["cross_reference_analysis"]["truncated"] = True
        analysis["analysis_confidence"]["summary"]["truncated"] = True
        result = reference_resolution_metrics(analysis, "truncated-reference-analysis")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertTrue(result["truncation"]["analysis_limits_reached"])
        self.assertTrue(result["confidence"]["truncated"])


    def test_resolved_dataflow_memory_access_must_have_a_data_edge(self) -> None:
        analysis = make_valid_analysis()
        report = analysis["cross_reference_analysis"]
        removed_key = (0x1011, 0x5000, "data")
        report["edges"] = [
            edge for edge in report["edges"]
            if (edge["from"], edge["to"], edge["kind"]) != removed_key
        ]
        report["edge_count"] -= 1
        next(node for node in report["nodes"] if node["address"] == 0x1011)[
            "outgoing_count"
        ] = 0
        next(node for node in report["nodes"] if node["address"] == 0x5000)[
            "incoming_count"
        ] = 1
        confidence = analysis["analysis_confidence"]
        confidence["references"] = [
            finding for finding in confidence["references"]
            if (finding["from"], finding["to"], finding["kind"]) != removed_key
        ]
        confidence["summary"]["reference_count"] -= 1
        confidence["summary"]["resolved_reference_count"] -= 1
        confidence["summary"]["reference_medium"] -= 1
        result = reference_resolution_metrics(analysis, "missing-memory-edge")
        self.assertTrue(
            any("resolved data-flow memory accesses" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_shared_data_relationships_must_match_dataflow(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["shared_data_references"][0][
            "reference_count"
        ] = 3
        result = reference_resolution_metrics(analysis, "mismatched-shared-data")
        self.assertTrue(
            any("shared-data relationship content" in item["reason"]
                for item in result["structural_issue_examples"])
        )


    def test_direct_and_constant_propagation_control_flow_evidence_are_separate(self) -> None:
        analysis = make_valid_analysis()
        report = analysis["cross_reference_analysis"]
        edge = report["edges"][0]
        edge["evidence"] = "constant_propagation"
        confidence = analysis["analysis_confidence"]["references"]
        for finding in confidence:
            if finding["from"] == edge["from"] and finding["to"] == edge["to"]:
                finding["evidence"] = []
        result = reference_resolution_metrics(analysis, "constant-propagation-call")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["resolved_control_flow_reference_count"], 1)
        self.assertEqual(result["direct_decoded_control_flow_reference_count"], 0)
        self.assertEqual(result["constant_propagation_control_flow_reference_count"], 1)

    def test_truncated_xref_can_have_memory_edges_omitted_by_edge_budget(self) -> None:
        analysis = make_valid_analysis()
        report = analysis["cross_reference_analysis"]
        removed_key = (0x1011, 0x5000, "data")
        report["edges"] = [
            edge for edge in report["edges"]
            if (edge["from"], edge["to"], edge["kind"]) != removed_key
        ]
        report["edge_count"] -= 1
        report["truncated"] = True
        next(node for node in report["nodes"] if node["address"] == 0x1011)[
            "outgoing_count"
        ] = 0
        next(node for node in report["nodes"] if node["address"] == 0x5000)[
            "incoming_count"
        ] = 1
        confidence = analysis["analysis_confidence"]
        confidence["references"] = [
            finding for finding in confidence["references"]
            if (finding["from"], finding["to"], finding["kind"]) != removed_key
        ]
        confidence["summary"]["reference_count"] -= 1
        confidence["summary"]["resolved_reference_count"] -= 1
        confidence["summary"]["reference_medium"] -= 1
        confidence["summary"]["truncated"] = True
        result = reference_resolution_metrics(analysis, "truncated-xref-memory-edge")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["resolved_memory_access_missing_edge_count"], 1)


    def test_cross_reference_schema_version_mismatch_is_reported(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["schema_version"] = 2
        result = reference_resolution_metrics(analysis, "future-xref-schema")
        self.assertTrue(
            any("schema_version" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_missing_reference_report_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "cross_reference_analysis"):
            reference_resolution_metrics({"functions": []}, "missing-xref-analysis")


if __name__ == "__main__":
    unittest.main()
