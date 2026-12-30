"""Regression tests for D9.7 cross-layer consistency evidence."""

from __future__ import annotations

import copy
import unittest

from validate_compiler_diversity import cross_layer_consistency_metrics


def instruction(address: int, flow: str, target: int | None = None) -> dict:
    return {
        "address": address,
        "size": 1,
        "flow": flow,
        "target": target,
        "mnemonic": {"normal": "nop", "call": "call", "return": "ret"}.get(flow, flow),
    }


def function(address: int, name: str, instructions: list[dict]) -> dict:
    end = instructions[-1]["address"] + instructions[-1]["size"]
    block = {
        "start": address,
        "end": end,
        "instruction_count": len(instructions),
        "instructions": instructions,
        "successors": [],
        "edges": [],
    }
    return {
        "address": address,
        "name": name,
        "discovery": "symbol",
        "architecture": "x86_64",
        "boundary_end": end,
        "recovered_size": end - address,
        "declared_size": None,
        "instruction_count": len(instructions),
        "block_count": 1,
        "blocks": [block],
    }


def dataflow_function(owner: int, *, caller: bool = False) -> dict:
    return {
        "function": owner,
        "entry_register_inputs": [],
        "abi_argument_register_inputs": [],
        "register_dependencies": (
            [{"definition": 0x1000, "use": 0x1001, "register": "rax",
              "relation": "reaching_definition"}] if caller else []
        ),
        "constant_values": (
            [{"instruction": 0x1000, "register": "rax", "value": 0x2000,
              "state": "known_constant_before_instruction"}] if caller else []
        ),
        "memory_accesses": [],
        "stack_variables": [],
        "return_value_definitions": (
            [{"return_site": 0x1003, "register": "rax", "definitions": [0x1000]}]
            if caller else
            [{"return_site": 0x2000, "register": "rax", "definitions": []}]
        ),
        "call_argument_flows": (
            [{
                "call_site": 0x1001,
                "callee_function": 0x2000,
                "argument_index": 0,
                "argument_register": "rdi",
                "definition_sites": [0x1000],
            }] if caller else []
        ),
    }


def make_valid_analysis() -> dict:
    functions = [
        function(0x1000, "caller", [
            instruction(0x1000, "normal"),
            instruction(0x1001, "call", 0x2000),
            instruction(0x1002, "call", 0x3000),
            instruction(0x1003, "return"),
        ]),
        function(0x2000, "callee", [
            instruction(0x2000, "return"),
        ]),
    ]
    xref_edges = [
        {
            "from": 0x1001, "to": 0x2000, "kind": "call",
            "source_functions": [0x1000], "target_function": 0x2000,
            "target_kind": "function", "evidence": "decoded_control_flow",
        },
        {
            "from": 0x1002, "to": 0x3000, "kind": "import",
            "source_functions": [0x1000], "target_function": None,
            "target_kind": "import", "evidence": "import_thunk_reference",
        },
    ]
    xref_nodes = [
        {
            "address": 0x1000, "kind": "function", "name": "caller",
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 0,
        },
        {
            "address": 0x1001, "kind": "instruction", "name": None,
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 1,
        },
        {
            "address": 0x1002, "kind": "instruction", "name": None,
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 1,
        },
        {
            "address": 0x1003, "kind": "instruction", "name": None,
            "containing_functions": [0x1000], "incoming_count": 0, "outgoing_count": 0,
        },
        {
            "address": 0x2000, "kind": "function", "name": "callee",
            "containing_functions": [0x2000], "incoming_count": 1, "outgoing_count": 0,
        },
        {
            "address": 0x3000, "kind": "import", "name": "libc!puts",
            "containing_functions": [], "incoming_count": 1, "outgoing_count": 0,
        },
    ]
    confidence_references = [
        {
            "from": edge["from"], "to": edge["to"], "kind": edge["kind"],
            "source_functions": edge["source_functions"],
            "target_kind": edge["target_kind"], "score": score,
            "level": level, "resolved": True, "evidence": [],
        }
        for edge, score, level in zip(xref_edges, (80, 70), ("high", "medium"))
    ]
    call_graph_nodes = [
        {
            "address": 0x1000, "kind": "function", "name": "caller",
            "confidence_score": 80, "confidence_level": "high",
            "fan_in": 0, "fan_out": 2, "component_id": 0x1000,
            "recursive": False, "reachable_from_entry": True,
        },
        {
            "address": 0x2000, "kind": "function", "name": "callee",
            "confidence_score": 80, "confidence_level": "high",
            "fan_in": 1, "fan_out": 0, "component_id": 0x2000,
            "recursive": False, "reachable_from_entry": True,
        },
        {
            "address": 0x3000, "kind": "import", "name": "libc!puts",
            "confidence_score": None, "confidence_level": None,
            "fan_in": 1, "fan_out": 0, "component_id": None,
            "recursive": False, "reachable_from_entry": True,
        },
    ]
    call_graph_edges = [
        {
            "from": 0x1000, "to": 0x2000, "kind": "call",
            "target_kind": "function", "call_sites": [0x1001],
            "reference_count": 1, "confidence_score": 80, "confidence_level": "high",
        },
        {
            "from": 0x1000, "to": 0x3000, "kind": "import",
            "target_kind": "import", "call_sites": [0x1002],
            "reference_count": 1, "confidence_score": 70, "confidence_level": "medium",
        },
    ]
    return {
        "schema_version": "1",
        "format": "ELF",
        "architecture": "x86_64",
        "entrypoint": 0x1000,
        "function_count": 2,
        "block_count": 2,
        "instruction_count": 5,
        "functions": functions,
        "cross_references": [
            {"from": 0x1001, "to": 0x2000, "kind": "call", "target_name": "callee"},
            {"from": 0x1002, "to": 0x3000, "kind": "import", "target_name": "libc!puts"},
        ],
        "cross_reference_analysis": {
            "schema_version": 1,
            "node_count": len(xref_nodes),
            "edge_count": len(xref_edges),
            "function_relationship_count": 1,
            "constant_use_count": 1,
            "shared_data_reference_count": 0,
            "unresolved_control_flow_count": 0,
            "unresolved_memory_reference_count": 0,
            "nodes": xref_nodes,
            "edges": xref_edges,
            "function_relationships": [{
                "from_function": 0x1000, "to_function": 0x2000,
                "kind": "call", "reference_count": 1, "sites": [0x1001],
            }],
            "constant_uses": [{
                "function_address": 0x1000, "definition_site": 0x1000,
                "use_site": 0x1001, "register": "rax", "value": 0x2000,
            }],
            "shared_data_references": [],
            "unresolved_control_flow": [],
            "unresolved_memory_references": [],
            "truncated": False,
        },
        "data_flow": {
            "schema_version": 1,
            "method": "cfg_reaching_definitions_and_constant_propagation",
            "function_count": 2,
            "register_dependency_count": 1,
            "constant_fact_count": 1,
            "memory_access_count": 0,
            "stack_variable_count": 0,
            "functions": [
                dataflow_function(0x1000, caller=True),
                dataflow_function(0x2000),
            ],
            "shared_memory_relationships": [],
            "truncated": False,
            "diagnostics": [],
        },
        "analysis_confidence": {
            "methodology_version": "d6-evidence-v1",
            "summary": {
                "function_count": 2, "function_high": 2, "function_medium": 0,
                "function_low": 0, "function_unknown": 0,
                "reference_count": 2, "resolved_reference_count": 2,
                "reference_high": 1, "reference_medium": 1,
                "reference_low": 0, "reference_unknown": 0,
                "unresolved_control_flow_count": 0,
                "unresolved_memory_reference_count": 0,
                "mean_function_score": 80, "mean_reference_score": 75,
                "observed_instruction_count": 5, "invalid_instruction_count": 0,
                "truncated": False,
            },
            "functions": [
                {"address": 0x1000, "name": "caller", "discovery_source": "symbol",
                 "score": 80, "level": "high", "evidence": []},
                {"address": 0x2000, "name": "callee", "discovery_source": "symbol",
                 "score": 80, "level": "high", "evidence": []},
            ],
            "references": confidence_references,
        },
        "call_graph": {
            "schema_version": 1,
            "entrypoint": 0x1000,
            "function_count": 2, "node_count": 3, "edge_count": 2,
            "function_edge_count": 1, "import_edge_count": 1,
            "component_count": 2, "recursive_function_count": 0,
            "reachable_function_count": 2,
            "root_functions": [0x1000], "leaf_functions": [0x2000],
            "unreachable_functions": [],
            "nodes": call_graph_nodes,
            "edges": call_graph_edges,
            "components": [
                {"id": 0x1000, "functions": [0x1000], "recursive": False},
                {"id": 0x2000, "functions": [0x2000], "recursive": False},
            ],
            "unresolved_call_sites": [],
            "truncated": False,
        },
        "analysis_validation": {
            "schema_version": 1,
            "methodology_version": "d7-cross-layer-v1",
            "is_consistent": True,
            "summary": {
                "checked_functions": 2, "checked_instructions": 5,
                "checked_dataflow_functions": 2, "checked_xrefs": 2,
                "checked_confidence_functions": 2, "checked_confidence_references": 2,
                "errors": 0, "warnings": 0, "truncated": False,
            },
            "findings": [],
        },
        "limits_reached": False,
    }


class CrossLayerConsistencyMetricsTests(unittest.TestCase):
    def test_consistent_cfg_dataflow_xref_callgraph_confidence_and_d7(self) -> None:
        result = cross_layer_consistency_metrics(make_valid_analysis(), "consistent-report")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["function_count"], 2)
        self.assertEqual(result["instruction_count"], 5)
        self.assertEqual(result["call_graph_edge_count"], 2)
        self.assertEqual(result["call_graph_component_count"], 2)
        self.assertTrue(result["d7_is_consistent"])

    def test_call_graph_must_cover_xref_derived_call_edges(self) -> None:
        analysis = make_valid_analysis()
        analysis["call_graph"]["edges"].pop()
        analysis["call_graph"]["edge_count"] -= 1
        result = cross_layer_consistency_metrics(analysis, "missing-callgraph-edge")
        self.assertTrue(
            any("omits xref-derived call sites" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_call_graph_call_sites_must_have_cfg_instruction_ownership(self) -> None:
        analysis = make_valid_analysis()
        analysis["call_graph"]["edges"][0]["call_sites"] = [0x9999]
        analysis["call_graph"]["edges"][0]["reference_count"] = 1
        result = cross_layer_consistency_metrics(analysis, "invalid-call-site")
        self.assertTrue(
            any("not owned by its source function" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_call_graph_edge_confidence_must_match_minimum_d6_site_score(self) -> None:
        analysis = make_valid_analysis()
        analysis["call_graph"]["edges"][0]["confidence_score"] = 99
        result = cross_layer_consistency_metrics(analysis, "wrong-call-confidence")
        self.assertTrue(
            any("confidence score disagrees with D6" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_dataflow_call_argument_must_link_to_a_real_call_xref(self) -> None:
        analysis = make_valid_analysis()
        analysis["data_flow"]["functions"][0]["call_argument_flows"][0][
            "call_site"
        ] = 0x1003
        result = cross_layer_consistency_metrics(analysis, "bad-call-argument-site")
        self.assertTrue(
            any("call instruction" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_return_value_facts_must_link_to_return_instructions(self) -> None:
        analysis = make_valid_analysis()
        analysis["data_flow"]["functions"][0]["return_value_definitions"][0][
            "return_site"
        ] = 0x1001
        result = cross_layer_consistency_metrics(analysis, "bad-return-site")
        self.assertTrue(
            any("return instruction" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_d7_checked_counts_and_consistency_flag_must_match_findings(self) -> None:
        analysis = make_valid_analysis()
        analysis["analysis_validation"]["summary"]["checked_instructions"] = 99
        result = cross_layer_consistency_metrics(analysis, "bad-d7-count")
        self.assertTrue(
            any("checked_instructions" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_d7_warnings_are_counted_separately_from_errors(self) -> None:
        analysis = make_valid_analysis()
        analysis["analysis_validation"]["findings"] = [{
            "code": "xref_source_has_ambiguous_ownership",
            "severity": "warning",
            "address": 0x1001,
            "related_address": 0x2000,
            "detail": "overlapping function ownership",
        }]
        analysis["analysis_validation"]["summary"]["warnings"] = 1
        result = cross_layer_consistency_metrics(analysis, "d7-warning")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["d7_severity_counts"]["warning"], 1)
        self.assertTrue(result["d7_is_consistent"])

    def test_incorrect_scc_partition_is_detected(self) -> None:
        analysis = make_valid_analysis()
        analysis["call_graph"]["components"] = [
            {"id": 0x1000, "functions": [0x1000, 0x2000], "recursive": True}
        ]
        analysis["call_graph"]["component_count"] = 1
        result = cross_layer_consistency_metrics(analysis, "bad-scc")
        self.assertTrue(
            any("strongly connected components" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_unresolved_call_site_must_be_present_in_call_graph(self) -> None:
        analysis = make_valid_analysis()
        analysis["cross_reference_analysis"]["unresolved_control_flow"] = [{
            "function_addresses": [0x1000],
            "instruction_address": 0x1003,
            "mnemonic": "call", "operands": "rax", "flow": "call",
        }]
        analysis["cross_reference_analysis"]["unresolved_control_flow_count"] = 1
        result = cross_layer_consistency_metrics(analysis, "missing-unresolved-call")
        self.assertTrue(
            any("unresolved call inventory disagrees" in item["reason"]
                for item in result["structural_issue_examples"])
        )


    def test_decoded_direct_call_target_must_have_an_xref(self) -> None:
        analysis = make_valid_analysis()
        report = analysis["cross_reference_analysis"]
        report["edges"] = [
            edge for edge in report["edges"]
            if not (edge["from"] == 0x1002 and edge["to"] == 0x3000)
        ]
        report["edge_count"] -= 1
        next(node for node in report["nodes"] if node["address"] == 0x1002)[
            "outgoing_count"
        ] = 0
        next(node for node in report["nodes"] if node["address"] == 0x3000)[
            "incoming_count"
        ] = 0
        result = cross_layer_consistency_metrics(analysis, "direct-call-without-xref")
        self.assertTrue(
            any("direct control-flow target has no matching xref" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_call_graph_truncation_records_missing_edges_without_fabricating_links(self) -> None:
        analysis = make_valid_analysis()
        graph = analysis["call_graph"]
        graph["edges"] = [graph["edges"][0]]
        graph["edge_count"] = 1
        graph["import_edge_count"] = 0
        graph["truncated"] = True
        graph["nodes"] = [node for node in graph["nodes"] if node["address"] != 0x3000]
        graph["node_count"] = 2
        graph["nodes"][0]["fan_out"] = 1
        result = cross_layer_consistency_metrics(analysis, "truncated-callgraph")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["call_graph_missing_site_count"], 1)

    def test_cfg_instruction_count_must_match_nested_instructions(self) -> None:
        analysis = make_valid_analysis()
        analysis["instruction_count"] = 6
        result = cross_layer_consistency_metrics(analysis, "bad-cfg-count")
        self.assertTrue(
            any("top-level instruction_count" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_dataflow_function_inventory_must_cover_recovered_functions(self) -> None:
        analysis = make_valid_analysis()
        analysis["data_flow"]["functions"].pop()
        analysis["data_flow"]["function_count"] -= 1
        result = cross_layer_consistency_metrics(analysis, "missing-dataflow-function")
        self.assertTrue(
            any("do not cover the recovered function inventory" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_call_graph_reachability_must_match_its_edges_and_entrypoint(self) -> None:
        analysis = make_valid_analysis()
        analysis["call_graph"]["nodes"][2]["reachable_from_entry"] = False
        result = cross_layer_consistency_metrics(analysis, "wrong-reachability")
        self.assertTrue(
            any("reachability disagrees" in item["reason"]
                for item in result["structural_issue_examples"])
        )


if __name__ == "__main__":
    unittest.main()
