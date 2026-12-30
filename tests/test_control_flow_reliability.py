"""Regression tests for D9.5 control-flow reliability evidence."""

from __future__ import annotations

import unittest

from validate_compiler_diversity import control_flow_metrics


def make_block(start: int, flow: str = "return", target: int | None = None,
               successors: tuple[int, ...] = (), kinds: tuple[str, ...] = ()) -> dict:
    return {
        "start": start,
        "end": start + 1,
        "instruction_count": 1,
        "instructions": [
            {"address": start, "size": 1, "flow": flow, "target": target}
        ],
        "successors": list(successors),
        "edges": [
            {"to": edge_target, "kind": kind}
            for edge_target, kind in zip(successors, kinds)
        ],
    }


def make_analysis(blocks: list[dict], address: int = 0x1000) -> dict:
    return {
        "block_count": len(blocks),
        "instruction_count": len(blocks),
        "limits_reached": False,
        "functions": [
            {
                "name": "fixture_function",
                "address": address,
                "block_count": len(blocks),
                "instruction_count": len(blocks),
                "blocks": blocks,
            }
        ],
        "call_graph": {
            "edges": [{"kind": "tail_call"}],
            "unresolved_call_sites": [{"instruction_address": 0x2000}],
            "truncated": False,
        },
    }


class ControlFlowMetricsTests(unittest.TestCase):
    def test_valid_conditional_cfg_tracks_reachability_and_typed_edges(self) -> None:
        blocks = [
            make_block(
                0x1000, "conditional_jump", 0x1010,
                (0x1001, 0x1010),
                ("conditional_fallthrough", "conditional_taken"),
            ),
            make_block(0x1001),
            make_block(0x1010),
        ]
        result = control_flow_metrics(make_analysis(blocks), "valid-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["block_count"], 3)
        self.assertEqual(result["edge_count"], 2)
        self.assertEqual(result["reachable_block_count"], 3)
        self.assertEqual(result["unreachable_block_count"], 0)
        self.assertEqual(result["flow_counts"]["conditional_jump"], 1)
        self.assertEqual(result["edge_kind_counts"]["conditional_taken"], 1)

    def test_unreachable_blocks_are_reported_not_rejected(self) -> None:
        blocks = [
            make_block(0x1000, "jump", 0x1001, (0x1001,), ("branch",)),
            make_block(0x1001),
            make_block(0x2000),
        ]
        result = control_flow_metrics(make_analysis(blocks), "unreachable-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["reachable_block_count"], 2)
        self.assertEqual(result["unreachable_block_count"], 1)
        self.assertEqual(result["functions"][0]["unreachable_block_examples"], [0x2000])

    def test_indirect_transfers_traps_and_callgraph_evidence_are_counted(self) -> None:
        blocks = [
            make_block(0x1000, "call", None, (0x1001,), ("fallthrough",)),
            make_block(0x1001, "jump", None),
            make_block(0x1002, "trap"),
        ]
        result = control_flow_metrics(make_analysis(blocks), "indirect-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["unresolved_indirect_call_count"], 1)
        self.assertEqual(result["unresolved_indirect_branch_count"], 1)
        self.assertEqual(result["trap_instruction_count"], 1)
        self.assertEqual(result["call_graph"]["tail_call_edge_count"], 1)
        self.assertEqual(result["call_graph"]["unresolved_call_site_count"], 1)

    def test_multi_successor_blocks_are_candidates_not_proven_switches(self) -> None:
        successors = (0x1001, 0x1002, 0x1003)
        blocks = [
            make_block(
                0x1000, "conditional_jump", 0x1001, successors,
                ("conditional_taken", "branch", "branch"),
            ),
            make_block(0x1001),
            make_block(0x1002),
            make_block(0x1003),
        ]
        result = control_flow_metrics(make_analysis(blocks), "multiway-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["multi_successor_block_count"], 1)
        self.assertEqual(result["functions"][0]["multi_successor_dispatch_candidate_count"], 1)

    def test_successor_outside_function_cfg_is_reported_not_rejected(self) -> None:
        blocks = [
            make_block(0x1000, "jump", 0x9000, (0x9000,), ("branch",)),
        ]
        result = control_flow_metrics(make_analysis(blocks), "external-transfer-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["dangling_successor_count"], 1)
        self.assertEqual(
            result["functions"][0]["successor_targets_not_in_function_cfg_examples"],
            [{"from": 0x1000, "to": 0x9000}],
        )

    def test_mismatched_edge_targets_and_duplicate_successors_are_structural_issues(self) -> None:
        block = make_block(0x1000, "jump", 0x1001, (0x1001, 0x1001), ("branch", "branch"))
        block["edges"] = [{"to": 0x1002, "kind": "branch"}]
        result = control_flow_metrics(make_analysis([block]), "malformed-cfg")
        self.assertGreaterEqual(result["structural_issue_count"], 2)
        reasons = [item["reason"] for item in result["structural_issue_examples"]]
        self.assertTrue(any("duplicate" in reason for reason in reasons))
        self.assertTrue(any("do not match" in reason for reason in reasons))

    def test_duplicate_block_starts_are_detected(self) -> None:
        blocks = [make_block(0x1000), make_block(0x1000)]
        result = control_flow_metrics(make_analysis(blocks), "duplicate-block-cfg")
        self.assertTrue(
            any("duplicate basic-block start" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_non_string_flow_values_are_handled_as_schema_errors(self) -> None:
        block = make_block(0x1000)
        block["instructions"][0]["flow"] = ["jump"]
        result = control_flow_metrics(make_analysis([block]), "invalid-flow-cfg")
        self.assertTrue(
            any("unknown instruction flow kind" in item["reason"]
                for item in result["structural_issue_examples"])
        )


    def test_mips_delay_slot_edge_kinds_are_preserved(self) -> None:
        blocks = [
            make_block(
                0x1000, "conditional_jump", 0x1010,
                (0x1001, 0x1010),
                ("conditional_taken_delay_slot", "conditional_fallthrough_annulled"),
            ),
            make_block(0x1001),
            make_block(0x1010),
        ]
        result = control_flow_metrics(make_analysis(blocks), "mips-delay-slot-cfg")
        self.assertEqual(result["structural_issue_count"], 0)
        self.assertEqual(result["edge_kind_counts"]["conditional_taken_delay_slot"], 1)
        self.assertEqual(result["edge_kind_counts"]["conditional_fallthrough_annulled"], 1)

    def test_top_level_report_totals_must_match_function_cfg_totals(self) -> None:
        analysis = make_analysis([make_block(0x1000)])
        analysis["block_count"] = 7
        result = control_flow_metrics(analysis, "mismatched-report-totals")
        self.assertTrue(
            any("top-level block_count" in item["reason"]
                for item in result["structural_issue_examples"])
        )

    def test_callgraph_arrays_are_required_by_the_report_schema(self) -> None:
        analysis = make_analysis([make_block(0x1000)])
        analysis["call_graph"] = {"truncated": False}
        result = control_flow_metrics(analysis, "missing-callgraph-arrays")
        self.assertGreaterEqual(result["structural_issue_count"], 2)


    def test_analysis_limit_state_is_preserved(self) -> None:
        analysis = make_analysis([make_block(0x1000)])
        analysis["limits_reached"] = True
        result = control_flow_metrics(analysis, "limited-analysis")
        self.assertTrue(result["analysis_limits_reached"])
        self.assertEqual(result["structural_issue_count"], 0)

    def test_missing_function_inventory_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "function inventory"):
            control_flow_metrics({}, "missing-functions")


if __name__ == "__main__":
    unittest.main()
