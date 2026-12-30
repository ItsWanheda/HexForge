#!/usr/bin/env python3
"""Build and validate native binaries with every explicitly selected available C compiler.

The generated programs are inspected statically and are never executed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(command: list[str], description: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(
            f"{description} failed with exit code {result.returncode}: {detail[-6000:]}"
        )
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compiler_kind(command: list[str]) -> str:
    name = Path(command[0]).name.lower()
    if name in {"cl", "cl.exe"}:
        return "msvc"
    if name in {"clang-cl", "clang-cl.exe"}:
        return "clang-cl"
    if "clang" in name:
        return "clang"
    if "gcc" in name or name in {"cc", "cc.exe"}:
        return "gcc-or-compatible"
    return "gnu-compatible"


def compiler_version(command: list[str], kind: str) -> str:
    if kind == "msvc":
        # cl prints its version banner even though an empty invocation exits non-zero.
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    else:
        result = subprocess.run(
            [*command, "--version"], capture_output=True, text=True, check=False
        )
    output = (result.stdout + "\n" + result.stderr).strip()
    if not output:
        return f"version command returned {result.returncode} without output"
    for line in output.splitlines():
        if "compiler version" in line.lower() or "clang version" in line.lower():
            return line.strip()[:500]
    return output.splitlines()[0][:500]


def compiler_target(command: list[str], kind: str) -> str | None:
    if kind not in {"gcc-or-compatible", "clang", "gnu-compatible"}:
        return None
    result = subprocess.run(
        [*command, "-dumpmachine"], capture_output=True, text=True, check=False
    )
    value = result.stdout.strip()
    return value if result.returncode == 0 and value else None


def build_command(
    compiler: list[str], kind: str, source: Path, output: Path,
    optimization: str, lto: bool = False,
) -> list[str]:
    if kind in {"msvc", "clang-cl"}:
        flags = {"O0": "/Od", "O1": "/O1", "O2": "/O2", "O3": "/Ox"}
        if kind == "clang-cl" and optimization in {"Os", "Oz"}:
            flags[optimization] = "/Os" if optimization == "Os" else "/Oz"
        if optimization not in flags:
            raise RuntimeError(f"{kind} does not expose a distinct {optimization} profile")
        command = [*compiler, "/nologo", flags[optimization], "/W3"]
        if lto:
            command.append("/GL" if kind == "msvc" else "/flto")
        if kind == "msvc":
            command.append("/Bv")
        command.extend([str(source), f"/Fe{output}"])
        return [item for item in command if item]
    command = [*compiler, f"-{optimization}", "-g0", "-fno-ident",
               "-Wall", "-Wextra"]
    if lto:
        command.append("-flto")
    command.extend([str(source), "-o", str(output)])
    return command


def optimization_profiles(include_lto: bool) -> list[tuple[str, bool]]:
    profiles = [(level, False) for level in ("O0", "O1", "O2", "O3", "Os", "Oz")]
    if include_lto:
        profiles.extend((("O2", True), ("Os", True)))
    return profiles


def json_command(hexforge: Path, arguments: list[str], description: str) -> dict:
    result = run([str(hexforge), *arguments, "--json"], description)
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{description} emitted invalid JSON: {error}: {result.stdout[:4000]}"
        ) from error
    if not isinstance(value, dict):
        raise RuntimeError(f"{description} did not return a JSON object")
    return value


def function_boundary_metrics(analysis: dict, binary_name: str) -> dict:
    functions = analysis.get("functions")
    if not isinstance(functions, list):
        raise RuntimeError(f"{binary_name}: disassembly omitted the function inventory")

    origin_counts: dict[str, int] = {}
    malformed: list[dict] = []
    intervals: list[tuple[int, int, str]] = []
    for index, function in enumerate(functions):
        if not isinstance(function, dict):
            malformed.append({"index": index, "reason": "function record is not an object"})
            continue
        origin = function.get("discovery")
        if isinstance(origin, str) and origin:
            origin_counts[origin] = origin_counts.get(origin, 0) + 1
        else:
            origin_counts["unknown"] = origin_counts.get("unknown", 0) + 1
        address = function.get("address")
        end = function.get("boundary_end")
        recovered_size = function.get("recovered_size")
        if not isinstance(address, int) or address < 0:
            malformed.append({"index": index, "reason": "missing or invalid start address"})
            continue
        if not isinstance(end, int) or end < address:
            malformed.append({"index": index, "address": address, "reason": "missing or invalid decoded extent"})
            continue
        if recovered_size != end - address:
            malformed.append({
                "index": index, "address": address,
                "reason": "recovered_size does not equal boundary_end - address",
            })
        intervals.append((address, end, str(function.get("name") or f"sub_{address:x}")))

    intervals.sort()
    overlaps: list[dict] = []
    overlap_limit = 10_000
    overlap_count = 0
    overlap_examples_truncated = False
    for left_index, (left_start, left_end, left_name) in enumerate(intervals):
        for right_index in range(left_index + 1, len(intervals)):
            right_start, right_end, right_name = intervals[right_index]
            if right_start >= left_end:
                break
            if min(left_end, right_end) > max(left_start, right_start):
                if overlap_count >= overlap_limit:
                    overlap_examples_truncated = True
                    break
                overlap_count += 1
                overlaps.append({
                    "left": left_name, "right": right_name,
                    "overlap_start": max(left_start, right_start),
                    "overlap_end": min(left_end, right_end),
                })
        if overlap_examples_truncated:
            break

    return {
        "function_record_count": len(functions),
        "discovery_origin_counts": dict(sorted(origin_counts.items())),
        "missing_or_invalid_boundary_count": len(malformed),
        "boundary_record_issues": malformed,
        "overlap_count": overlap_count,
        "overlapping_observed_extents": overlaps,
        "overlap_examples_truncated": overlap_examples_truncated,
        "interpretation": (
            "Overlapping decoded extents are surfaced for review, not automatically rejected: "
            "tail sharing, alternate entries, aliases, and imperfect extent recovery can explain "
            "overlap. Discovery origin is provenance, not proof of a true function boundary."
        ),
    }



def control_flow_metrics(analysis: dict, binary_name: str) -> dict:
    """Measure CFG report integrity and observable control-flow evidence."""
    functions = analysis.get("functions")
    if not isinstance(functions, list):
        raise RuntimeError(f"{binary_name}: disassembly omitted the function inventory")

    flow_names = ("normal", "call", "jump", "conditional_jump", "return", "trap", "invalid")
    flow_totals = {name: 0 for name in flow_names}
    edge_totals: dict[str, int] = {}
    function_results: list[dict] = []
    issue_examples: list[dict] = []
    issue_count = 0
    totals = {
        "block_count": 0, "edge_count": 0, "instruction_count": 0,
        "reachable_block_count": 0, "unreachable_block_count": 0,
        "dangling_successor_count": 0, "unresolved_branch_target_count": 0,
        "unresolved_call_target_count": 0, "direct_control_transfer_count": 0,
        "multi_successor_block_count": 0, "trap_instruction_count": 0,
        "unknown_edge_count": 0,
    }

    def issue(index: int, name: str, reason: str, start: int | None = None) -> None:
        nonlocal issue_count
        issue_count += 1
        if len(issue_examples) < 100:
            item = {"function_index": index, "function": name, "reason": reason}
            if start is not None:
                item["block_start"] = start
            issue_examples.append(item)

    for function_index, function in enumerate(functions):
        if not isinstance(function, dict):
            issue(function_index, f"function_{function_index}", "function record is not an object")
            continue
        name = str(function.get("name") or f"function_{function_index}")
        entry = function.get("address")
        blocks = function.get("blocks")
        if not isinstance(blocks, list):
            issue(function_index, name, "blocks is missing or is not an array")
            continue
        if type(function.get("block_count")) is not int or function["block_count"] != len(blocks):
            issue(function_index, name, "block_count does not match serialized blocks")

        starts: set[int] = set()
        adjacency: dict[int, list[int]] = {}
        edge_counts: dict[str, int] = {}
        flow_counts = {key: 0 for key in flow_names}
        instruction_count = 0
        edge_count = 0
        unresolved_branches = unresolved_calls = direct_transfers = 0
        traps = multi_successor = unknown_edges = 0
        dangling_examples: list[dict] = []

        for block_index, block in enumerate(blocks):
            if not isinstance(block, dict):
                issue(function_index, name, f"block {block_index} is not an object")
                continue
            start, end = block.get("start"), block.get("end")
            if type(start) is not int or start < 0:
                issue(function_index, name, f"block {block_index} has invalid start")
                continue
            if type(end) is not int or end <= start:
                issue(function_index, name, "block has invalid or empty extent", start)
            if start in starts:
                issue(function_index, name, "duplicate basic-block start", start)
            starts.add(start)

            instructions = block.get("instructions")
            if not isinstance(instructions, list):
                issue(function_index, name, "instructions is missing or not an array", start)
                instructions = []
            if (type(block.get("instruction_count")) is not int
                    or block["instruction_count"] != len(instructions)):
                issue(function_index, name, "block instruction_count mismatch", start)

            previous_next: int | None = None
            decoded_ranges: list[tuple[int, int]] = []
            for instruction_index, instruction in enumerate(instructions):
                if not isinstance(instruction, dict):
                    issue(function_index, name, f"instruction {instruction_index} is not an object", start)
                    continue
                address, size = instruction.get("address"), instruction.get("size")
                if type(address) is not int or address < 0:
                    issue(function_index, name, "instruction address is invalid", start)
                    continue
                if type(size) is not int or size <= 0:
                    issue(function_index, name, "instruction size is invalid", start)
                    continue
                next_address = address + size
                decoded_ranges.append((address, next_address))
                if previous_next is not None and address != previous_next:
                    issue(function_index, name, "instructions within block are not contiguous", start)
                previous_next = next_address
                flow = instruction.get("flow")
                known_flow = isinstance(flow, str) and flow in flow_counts
                if not known_flow:
                    issue(function_index, name, f"unknown instruction flow kind {flow!r}", start)
                else:
                    flow_counts[flow] += 1
                target = instruction.get("target")
                if target is not None and (type(target) is not int or target < 0):
                    issue(function_index, name, "instruction target is invalid", start)
                elif known_flow and flow in {"jump", "conditional_jump"}:
                    if target is None:
                        unresolved_branches += 1
                    else:
                        direct_transfers += 1
                elif known_flow and flow == "call":
                    if target is None:
                        unresolved_calls += 1
                    else:
                        direct_transfers += 1
                if known_flow and flow == "trap":
                    traps += 1

            instruction_count += len(instructions)
            if decoded_ranges:
                if decoded_ranges[0][0] != start:
                    issue(function_index, name, "block start differs from first instruction", start)
                if type(end) is int and decoded_ranges[-1][1] != end:
                    issue(function_index, name, "block end differs from last instruction extent", start)

            successors = block.get("successors")
            if not isinstance(successors, list):
                issue(function_index, name, "successors is missing or not an array", start)
                successors = []
            valid_successors = []
            for target in successors:
                if type(target) is not int or target < 0:
                    issue(function_index, name, "successor target is invalid", start)
                else:
                    valid_successors.append(target)
            if len(valid_successors) != len(set(valid_successors)):
                issue(function_index, name, "successors contains duplicate targets", start)
            adjacency[start] = valid_successors
            edge_count += len(valid_successors)
            if len(valid_successors) >= 3:
                multi_successor += 1

            edges = block.get("edges")
            if not isinstance(edges, list):
                issue(function_index, name, "typed edges is missing or not an array", start)
                edges = []
            edge_targets = []
            for edge_index, edge in enumerate(edges):
                if not isinstance(edge, dict):
                    issue(function_index, name, f"edge {edge_index} is not an object", start)
                    continue
                target = edge.get("to")
                if type(target) is not int or target < 0:
                    issue(function_index, name, "typed edge target is invalid", start)
                    continue
                edge_targets.append(target)
                kind = edge.get("kind")
                if not isinstance(kind, str) or not kind:
                    issue(function_index, name, "typed edge kind is invalid", start)
                    continue
                edge_counts[kind] = edge_counts.get(kind, 0) + 1
                if kind == "unknown":
                    unknown_edges += 1
            if edge_targets != valid_successors:
                issue(function_index, name, "typed edge targets do not match successors", start)

        if (type(function.get("instruction_count")) is not int
                or function["instruction_count"] != instruction_count):
            issue(function_index, name, "function instruction_count mismatch")
        entry_block_start = None
        if type(entry) is int:
            for candidate_start, candidate_block in (
                (block.get("start"), block) for block in blocks if isinstance(block, dict)
            ):
                candidate_instructions = candidate_block.get("instructions", [])
                if (
                    type(candidate_start) is int
                    and isinstance(candidate_instructions, list)
                    and any(
                        isinstance(instruction, dict) and instruction.get("address") == entry
                        for instruction in candidate_instructions
                    )
                ):
                    entry_block_start = candidate_start
                    break
        if entry_block_start is None:
            issue(function_index, name, "function entry has no matching decoded instruction")

        for source, targets in adjacency.items():
            for target in targets:
                if target not in starts and len(dangling_examples) < 100:
                    dangling_examples.append({"from": source, "to": target})

        reachable: set[int] = set()
        if entry_block_start is not None:
            pending = [entry_block_start]
            while pending:
                current = pending.pop()
                if current in reachable:
                    continue
                reachable.add(current)
                pending.extend(
                    target for target in adjacency.get(current, [])
                    if target in starts and target not in reachable
                )
        unreachable = starts - reachable
        dangling_count = sum(
            1 for targets in adjacency.values() for target in targets if target not in starts
        )
        result = {
            "name": name, "address": entry, "block_count": len(blocks),
            "edge_count": edge_count, "instruction_count": instruction_count,
            "reachable_block_count": len(reachable),
            "unreachable_block_count": len(unreachable),
            "unreachable_block_examples": sorted(unreachable)[:100],
            "successor_targets_not_in_function_cfg_count": dangling_count,
            "successor_targets_not_in_function_cfg_examples": dangling_examples,
            "flow_counts": dict(sorted(flow_counts.items())),
            "edge_kind_counts": dict(sorted(edge_counts.items())),
            "unresolved_branch_target_count": unresolved_branches,
            "unresolved_call_target_count": unresolved_calls,
            "direct_control_transfer_count": direct_transfers,
            "multi_successor_dispatch_candidate_count": multi_successor,
            "trap_instruction_count": traps, "unknown_edge_count": unknown_edges,
        }
        function_results.append(result)
        totals["block_count"] += len(blocks)
        totals["edge_count"] += edge_count
        totals["instruction_count"] += instruction_count
        totals["reachable_block_count"] += len(reachable)
        totals["unreachable_block_count"] += len(unreachable)
        totals["dangling_successor_count"] += dangling_count
        totals["unresolved_branch_target_count"] += unresolved_branches
        totals["unresolved_call_target_count"] += unresolved_calls
        totals["direct_control_transfer_count"] += direct_transfers
        totals["multi_successor_block_count"] += multi_successor
        totals["trap_instruction_count"] += traps
        totals["unknown_edge_count"] += unknown_edges
        for key, count in flow_counts.items():
            flow_totals[key] += count
        for key, count in edge_counts.items():
            edge_totals[key] = edge_totals.get(key, 0) + count

    if type(analysis.get("block_count")) is not int or analysis["block_count"] != totals["block_count"]:
        issue(-1, "analysis", "top-level block_count does not match function CFG totals")
    if not isinstance(analysis.get("limits_reached"), bool):
        issue(-1, "analysis", "limits_reached is missing or is not a boolean")
    if (
        type(analysis.get("instruction_count")) is not int
        or analysis["instruction_count"] != totals["instruction_count"]
    ):
        issue(-1, "analysis", "top-level instruction_count does not match function CFG totals")

    call_graph = analysis.get("call_graph")
    call_graph_summary = {
        "tail_call_edge_count": 0, "unresolved_call_site_count": 0, "truncated": None,
    }
    if isinstance(call_graph, dict):
        edges = call_graph.get("edges")
        unresolved = call_graph.get("unresolved_call_sites")
        if not isinstance(edges, list):
            issue(-1, "analysis", "call_graph edges is missing or is not an array")
            edges = []
        if not isinstance(unresolved, list):
            issue(-1, "analysis", "call_graph unresolved_call_sites is missing or is not an array")
            unresolved = []
        call_graph_summary["tail_call_edge_count"] = sum(
            isinstance(edge, dict) and edge.get("kind") == "tail_call" for edge in edges
        )
        call_graph_summary["unresolved_call_site_count"] = len(unresolved)
        if isinstance(call_graph.get("truncated"), bool):
            call_graph_summary["truncated"] = call_graph["truncated"]
        else:
            issue(-1, "analysis", "call_graph truncated state is missing or is not a boolean")
    else:
        issue(-1, "analysis", "call_graph is missing or is not an object")

    resolved_control_flow_kinds = {"call", "tail_call", "branch"}
    resolved_control_flow_reference_count = sum(
        count for kind, count in edge_kind_counts.items()
        if kind in resolved_control_flow_kinds
    )
    direct_decoded_control_flow_reference_count = sum(
        1 for edge in arrays["edges"]
        if isinstance(edge, dict)
        and edge.get("kind") in resolved_control_flow_kinds
        and edge.get("evidence") == "decoded_control_flow"
    )
    constant_propagation_control_flow_reference_count = sum(
        1 for edge in arrays["edges"]
        if isinstance(edge, dict)
        and edge.get("kind") in resolved_control_flow_kinds
        and edge.get("evidence") == "constant_propagation"
    )
    decoded_memory_reference_count = sum(
        1 for edge in arrays["edges"]
        if isinstance(edge, dict) and edge.get("evidence") == "decoded_memory_reference"
    )
    dataflow_resolved_reference_count = sum(
        1 for edge in arrays["edges"]
        if isinstance(edge, dict)
        and edge.get("evidence") in {
            "dataflow_symbol_resolution", "dataflow_address_resolution"
        }
    )
    return {
        "methodology": "d9-reference-resolution-reliability-v1",
        "function_count": len(functions), **totals,
        "flow_counts": dict(sorted(flow_totals.items())),
        "edge_kind_counts": dict(sorted(edge_totals.items())),
        "call_graph": call_graph_summary,
        "analysis_limits_reached": analysis["limits_reached"] if isinstance(
            analysis.get("limits_reached"), bool
        ) else None,
        "structural_issue_count": issue_count,
        "structural_issue_examples": issue_examples,
        "functions": function_results,
        "interpretation": (
            "These checks validate report structure and graph reachability, not source-level "
            "semantics. Unreachable blocks and successor targets outside a function CFG are "
            "reported but not automatically rejected: truncation, tail transfers, incomplete "
            "indirect resolution, and optimization can explain them. Three-or-more successors "
            "identify multiway-dispatch candidates, not proven switch statements. Trap "
            "instructions are counted; this CFG schema has no separate language-exception or "
            "landing-pad edge model."
        ),
    }




def reference_resolution_metrics(analysis: dict, binary_name: str) -> dict:
    """Validate and summarize resolved and unresolved reference evidence."""
    function_records = analysis.get("functions")
    if not isinstance(function_records, list):
        raise RuntimeError(f"{binary_name}: disassembly omitted the function inventory")
    function_addresses = {
        function.get("address")
        for function in function_records
        if isinstance(function, dict)
        and type(function.get("address")) is int
        and function["address"] >= 0
    }

    report = analysis.get("cross_reference_analysis")
    if not isinstance(report, dict):
        raise RuntimeError(f"{binary_name}: cross_reference_analysis is missing or invalid")

    required_arrays = (
        "nodes", "edges", "function_relationships", "constant_uses",
        "shared_data_references", "unresolved_control_flow",
        "unresolved_memory_references",
    )
    arrays: dict[str, list] = {}
    issue_examples: list[dict] = []
    issue_count = 0

    def issue(reason: str, index: int | None = None) -> None:
        nonlocal issue_count
        issue_count += 1
        if len(issue_examples) < 100:
            item = {"reason": reason}
            if index is not None:
                item["index"] = index
            issue_examples.append(item)

    def valid_address(value: object) -> bool:
        return type(value) is int and value >= 0

    if type(report.get("schema_version")) is not int or report["schema_version"] != 1:
        issue("cross_reference_analysis schema_version is not 1")

    for key in required_arrays:
        value = report.get(key)
        if not isinstance(value, list):
            issue(f"cross_reference_analysis.{key} is missing or is not an array")
            arrays[key] = []
        else:
            arrays[key] = value

    report_count_fields = {
        "node_count": "nodes",
        "edge_count": "edges",
        "function_relationship_count": "function_relationships",
        "constant_use_count": "constant_uses",
        "shared_data_reference_count": "shared_data_references",
        "unresolved_control_flow_count": "unresolved_control_flow",
        "unresolved_memory_reference_count": "unresolved_memory_references",
    }
    for count_field, array_field in report_count_fields.items():
        value = report.get(count_field)
        if type(value) is not int or value != len(arrays[array_field]):
            issue(f"{count_field} does not match {array_field}")
    if not isinstance(report.get("truncated"), bool):
        issue("cross_reference_analysis.truncated is missing or is not a boolean")

    node_kinds = {
        "function", "instruction", "import", "string",
        "symbol", "code_address", "data_address", "unknown",
    }
    edge_kinds = {"call", "tail_call", "import", "branch", "data"}
    evidence_kinds = {
        "decoded_control_flow", "decoded_memory_reference",
        "import_thunk_reference", "constant_propagation",
        "dataflow_symbol_resolution", "dataflow_address_resolution",
    }

    node_by_address: dict[int, dict] = {}
    node_kind_counts: dict[str, int] = {}
    for index, node in enumerate(arrays["nodes"]):
        if not isinstance(node, dict):
            issue("reference node is not an object", index)
            continue
        address = node.get("address")
        if not valid_address(address):
            issue("reference node has an invalid address", index)
            continue
        if address in node_by_address:
            issue("duplicate reference node address", index)
        else:
            node_by_address[address] = node
        kind = node.get("kind")
        if not isinstance(kind, str) or kind not in node_kinds:
            issue(f"reference node has unknown kind {kind!r}", index)
        else:
            node_kind_counts[kind] = node_kind_counts.get(kind, 0) + 1
        name = node.get("name")
        if name is not None and not isinstance(name, str):
            issue("reference node name must be a string or null", index)
        owners = node.get("containing_functions")
        if not isinstance(owners, list):
            issue("node containing_functions is missing or not an array", index)
            owners = []
        if any(not valid_address(owner) or owner not in function_addresses for owner in owners):
            issue("node contains an invalid or unknown function owner", index)
        valid_node_owners = [owner for owner in owners if valid_address(owner) and owner in function_addresses]
        if len(valid_node_owners) != len(set(valid_node_owners)):
            issue("node containing_functions contains duplicates", index)
        for field in ("incoming_count", "outgoing_count"):
            if type(node.get(field)) is not int or node[field] < 0:
                issue(f"node {field} is invalid", index)

    target_kind_priority = {
        "unknown": 1, "data_address": 2, "code_address": 3,
        "instruction": 4, "symbol": 5, "string": 6, "import": 7, "function": 8,
    }
    incoming_counts: dict[int, int] = {}
    outgoing_counts: dict[int, int] = {}
    edge_keys: set[tuple[int, int, str]] = set()
    edge_kind_counts: dict[str, int] = {}
    target_kind_counts: dict[str, int] = {}
    evidence_counts: dict[str, int] = {}
    expected_relationship_sites: dict[tuple[int, int, str], set[int]] = {}
    legacy_reference_keys: set[tuple[int, int, str]] = set()
    for index, edge in enumerate(arrays["edges"]):
        if not isinstance(edge, dict):
            issue("reference edge is not an object", index)
            continue
        source, target, kind = edge.get("from"), edge.get("to"), edge.get("kind")
        if not valid_address(source) or not valid_address(target):
            issue("reference edge has an invalid source or target address", index)
            continue
        if not isinstance(kind, str) or kind not in edge_kinds:
            issue(f"reference edge has unknown kind {kind!r}", index)
            continue
        key = (source, target, kind)
        if key in edge_keys:
            issue("duplicate reference edge", index)
        edge_keys.add(key)
        edge_kind_counts[kind] = edge_kind_counts.get(kind, 0) + 1
        incoming_counts[target] = incoming_counts.get(target, 0) + 1
        outgoing_counts[source] = outgoing_counts.get(source, 0) + 1

        if source not in node_by_address or target not in node_by_address:
            issue("reference edge endpoint is absent from the node inventory", index)

        source_functions = edge.get("source_functions")
        if not isinstance(source_functions, list):
            issue("edge source_functions is missing or not an array", index)
            source_functions = []
        if any(
            not valid_address(owner) or owner not in function_addresses
            for owner in source_functions
        ):
            issue("edge has an invalid or unknown source function", index)
        valid_source_functions = [
            owner for owner in source_functions
            if valid_address(owner) and owner in function_addresses
        ]
        if len(valid_source_functions) != len(set(valid_source_functions)):
            issue("edge source_functions contains duplicates", index)

        target_function = edge.get("target_function")
        target_kind = edge.get("target_kind")
        if target_function is not None:
            if (
                not valid_address(target_function)
                or target_function not in function_addresses
                or target_function != target
                or target_kind != "function"
            ):
                issue("resolved target_function contradicts destination or target kind", index)
        elif target_kind == "function":
            issue("function target kind has no resolved target_function", index)
        if not isinstance(target_kind, str) or target_kind not in node_kinds:
            issue(f"reference edge has unknown target kind {target_kind!r}", index)
        else:
            target_kind_counts[target_kind] = target_kind_counts.get(target_kind, 0) + 1
            target_node = node_by_address.get(target)
            if (
                target_node is not None
                and isinstance(target_node.get("kind"), str)
                and target_node.get("kind") in target_kind_priority
                and target_kind_priority[target_node["kind"]] < target_kind_priority[target_kind]
            ):
                issue("reference target node classification is weaker than an edge classification", index)
        evidence = edge.get("evidence")
        if not isinstance(evidence, str) or evidence not in evidence_kinds:
            issue(f"reference edge has unknown evidence provenance {evidence!r}", index)
        else:
            evidence_counts[evidence] = evidence_counts.get(evidence, 0) + 1

        if target_function is not None:
            for owner in valid_source_functions:
                relationship_key = (owner, target_function, kind)
                expected_relationship_sites.setdefault(relationship_key, set()).add(source)

    for address, node in node_by_address.items():
        if node.get("incoming_count") != incoming_counts.get(address, 0):
            issue(f"node 0x{address:X} incoming_count disagrees with reference edges")
        if node.get("outgoing_count") != outgoing_counts.get(address, 0):
            issue(f"node 0x{address:X} outgoing_count disagrees with reference edges")

    relationship_keys: set[tuple[int, int, str]] = set()
    function_relationship_site_count = 0
    for index, relationship in enumerate(arrays["function_relationships"]):
        if not isinstance(relationship, dict):
            issue("function relationship is not an object", index)
            continue
        source = relationship.get("from_function")
        target = relationship.get("to_function")
        kind = relationship.get("kind")
        sites = relationship.get("sites")
        count = relationship.get("reference_count")
        if (
            not valid_address(source) or source not in function_addresses
            or not valid_address(target) or target not in function_addresses
            or not isinstance(kind, str) or kind not in edge_kinds
        ):
            issue("function relationship has invalid endpoints or kind", index)
            continue
        key = (source, target, kind)
        if key in relationship_keys:
            issue("duplicate function relationship", index)
        relationship_keys.add(key)
        if not isinstance(sites, list) or any(not valid_address(site) for site in sites):
            issue("function relationship sites are missing or invalid", index)
            sites = []
        valid_sites = [site for site in sites if valid_address(site)]
        if len(valid_sites) != len(set(valid_sites)):
            issue("function relationship sites contains duplicates", index)
        if type(count) is not int or count != len(sites):
            issue("function relationship reference_count disagrees with sites", index)
        function_relationship_site_count += len(sites)
        if set(valid_sites) != expected_relationship_sites.get(key, set()):
            issue("function relationship sites disagree with resolved reference edges", index)
    if relationship_keys != set(expected_relationship_sites):
        issue("function relationship inventory does not cover all resolved function edges")

    constant_register_counts: dict[str, int] = {}
    for index, fact in enumerate(arrays["constant_uses"]):
        if not isinstance(fact, dict):
            issue("constant-use record is not an object", index)
            continue
        if (
            not valid_address(fact.get("function_address"))
            or fact.get("function_address") not in function_addresses
            or not valid_address(fact.get("definition_site"))
            or not valid_address(fact.get("use_site"))
            or not isinstance(fact.get("register"), str)
            or not fact.get("register")
            or not valid_address(fact.get("value"))
        ):
            issue("constant-use record contains invalid function, site, register, or value", index)
            continue
        register = fact["register"]
        constant_register_counts[register] = constant_register_counts.get(register, 0) + 1

    shared_data_reference_count = 0
    for index, reference in enumerate(arrays["shared_data_references"]):
        if not isinstance(reference, dict):
            issue("shared-data reference is not an object", index)
            continue
        owners = reference.get("functions")
        count = reference.get("reference_count")
        if not valid_address(reference.get("address")):
            issue("shared-data reference has an invalid address", index)
        if not isinstance(owners, list) or any(
            not valid_address(owner) or owner not in function_addresses for owner in owners
        ):
            issue("shared-data reference contains invalid function owners", index)
            owners = []
        valid_shared_owners = [owner for owner in owners if valid_address(owner) and owner in function_addresses]
        if len(valid_shared_owners) < 2 or len(valid_shared_owners) != len(set(valid_shared_owners)):
            issue("shared-data reference must identify multiple distinct functions", index)
        if type(count) is not int or count < len(owners):
            issue("shared-data reference count is inconsistent with its owners", index)
        else:
            shared_data_reference_count += count
        if reference.get("symbol") is not None and not isinstance(reference.get("symbol"), str):
            issue("shared-data symbol must be a string or null", index)

    unresolved_flow_counts: dict[str, int] = {}
    expected_unresolved_confidence: dict[tuple[int, str, tuple[int, ...]], int] = {}
    for index, unresolved in enumerate(arrays["unresolved_control_flow"]):
        if not isinstance(unresolved, dict):
            issue("unresolved control-flow record is not an object", index)
            continue
        address = unresolved.get("instruction_address")
        flow = unresolved.get("flow")
        owners = unresolved.get("function_addresses")
        if not valid_address(address) or not isinstance(flow, str) or flow not in {"call", "jump", "conditional_jump"}:
            issue("unresolved control-flow record has invalid address or flow", index)
            continue
        if not isinstance(owners, list):
            issue("unresolved control-flow function_addresses is missing or invalid", index)
            owners = []
        if any(
            not valid_address(owner) or owner not in function_addresses for owner in owners
        ):
            issue("unresolved control-flow record contains invalid function owners", index)
        owners = [owner for owner in owners if valid_address(owner) and owner in function_addresses]
        if any(not isinstance(unresolved.get(field), str) for field in ("mnemonic", "operands")):
            issue("unresolved control-flow mnemonic/operands are invalid", index)
        unresolved_flow_counts[flow] = unresolved_flow_counts.get(flow, 0) + 1
        kind = "call" if flow == "call" else "branch"
        key = (address, kind, tuple(sorted(owners)))
        expected_unresolved_confidence[key] = expected_unresolved_confidence.get(key, 0) + 1

    unresolved_memory_operation_counts: dict[str, int] = {}
    unresolved_memory_evidence_counts: dict[str, int] = {}
    for index, unresolved in enumerate(arrays["unresolved_memory_references"]):
        if not isinstance(unresolved, dict):
            issue("unresolved memory-reference record is not an object", index)
            continue
        function_address = unresolved.get("function_address")
        instruction_address = unresolved.get("instruction_address")
        if (
            not valid_address(function_address)
            or function_address not in function_addresses
            or not valid_address(instruction_address)
        ):
            issue("unresolved memory-reference record has invalid function or instruction address", index)
            continue
        for field in ("operation", "region", "evidence"):
            if not isinstance(unresolved.get(field), str):
                issue(f"unresolved memory-reference {field} is invalid", index)
        if unresolved.get("base_register") is not None and not isinstance(
            unresolved.get("base_register"), str
        ):
            issue("unresolved memory base register must be a string or null", index)
        if unresolved.get("index_register") is not None and not isinstance(
            unresolved.get("index_register"), str
        ):
            issue("unresolved memory index register must be a string or null", index)
        offset = unresolved.get("relative_offset")
        if offset is not None and (
            not isinstance(offset, str) or not offset.lstrip("-").isdigit()
        ):
            issue("unresolved memory relative_offset must be a decimal string or null", index)
        operation = unresolved.get("operation")
        evidence = unresolved.get("evidence")
        if isinstance(operation, str):
            unresolved_memory_operation_counts[operation] = (
                unresolved_memory_operation_counts.get(operation, 0) + 1
            )
        if isinstance(evidence, str):
            unresolved_memory_evidence_counts[evidence] = (
                unresolved_memory_evidence_counts.get(evidence, 0) + 1
            )
        key = (instruction_address, "data", (function_address,))
        expected_unresolved_confidence[key] = expected_unresolved_confidence.get(key, 0) + 1

    raw_references = analysis.get("cross_references")
    raw_reference_count = 0
    if not isinstance(raw_references, list):
        issue("top-level cross_references is missing or is not an array")
        raw_references = []
    for index, raw in enumerate(raw_references):
        if not isinstance(raw, dict):
            issue("top-level cross-reference is not an object", index)
            continue
        source, target, kind = raw.get("from"), raw.get("to"), raw.get("kind")
        if not valid_address(source) or not valid_address(target) or not isinstance(kind, str) or kind not in edge_kinds:
            issue("top-level cross-reference has invalid endpoints or kind", index)
            continue
        raw_reference_count += 1
        legacy_reference_keys.add((source, target, kind))
    if len(legacy_reference_keys) != raw_reference_count:
        issue("top-level cross_references contains duplicate entries")
    if not legacy_reference_keys.issubset(edge_keys):
        issue("cross_reference_analysis edges omit one or more legacy cross_references")

    data_flow = analysis.get("data_flow")
    if not isinstance(data_flow, dict):
        issue("data_flow report is missing or invalid")
        data_flow = {}
    if data_flow.get("schema_version") != 1:
        issue("data_flow schema_version is not 1")
    dataflow_functions = data_flow.get("functions")
    if not isinstance(dataflow_functions, list):
        issue("data_flow.functions is missing or is not an array")
        dataflow_functions = []
    if type(data_flow.get("function_count")) is not int or data_flow["function_count"] != len(dataflow_functions):
        issue("data_flow function_count does not match its function inventory")
    dataflow_function_addresses: set[int] = set()
    dataflow_memory_count = 0
    resolved_memory_count = 0
    unresolved_memory_count = 0
    symbol_resolved_memory_count = 0
    memory_operation_counts: dict[str, int] = {}
    expected_memory_edge_keys: set[tuple[int, int, str]] = set()
    for index, function_data in enumerate(dataflow_functions):
        if not isinstance(function_data, dict):
            issue("data-flow function record is not an object", index)
            continue
        owner = function_data.get("function")
        if not valid_address(owner) or owner not in function_addresses:
            issue("data-flow function has an invalid function address", index)
        else:
            if owner in dataflow_function_addresses:
                issue("data-flow function inventory contains duplicate owners", index)
            dataflow_function_addresses.add(owner)
        accesses = function_data.get("memory_accesses")
        if not isinstance(accesses, list):
            issue("data-flow memory_accesses is missing or is not an array", index)
            accesses = []
        for access_index, access in enumerate(accesses):
            if not isinstance(access, dict):
                issue("memory access is not an object", access_index)
                continue
            dataflow_memory_count += 1
            if not valid_address(access.get("instruction")):
                issue("memory access has an invalid instruction address", access_index)
            if not isinstance(access.get("operation"), str) or not isinstance(
                access.get("region"), str
            ):
                issue("memory access operation or region is invalid", access_index)
            if not isinstance(access.get("evidence"), str):
                issue("memory access evidence is invalid", access_index)
            for optional_register in ("base_register", "index_register"):
                value = access.get(optional_register)
                if value is not None and not isinstance(value, str):
                    issue(f"memory access {optional_register} must be a string or null", access_index)
            if access.get("symbol") is not None and not isinstance(access.get("symbol"), str):
                issue("memory access symbol must be a string or null", access_index)
            if access.get("relative_offset") is not None and type(
                access.get("relative_offset")
            ) is not int:
                issue("memory access relative_offset must be an integer or null", access_index)
            target = access.get("target")
            if target is None:
                unresolved_memory_count += 1
            elif valid_address(target):
                resolved_memory_count += 1
                expected_memory_edge_keys.add((access["instruction"], target, "data"))
                if access.get("symbol") is not None:
                    symbol_resolved_memory_count += 1
            else:
                issue("memory access target must be an address or null", access_index)
            operation = access.get("operation")
            if isinstance(operation, str):
                memory_operation_counts[operation] = memory_operation_counts.get(operation, 0) + 1

    if dataflow_function_addresses != function_addresses:
        issue("data-flow function inventory does not match recovered functions")
    if type(data_flow.get("memory_access_count")) is not int or data_flow["memory_access_count"] != dataflow_memory_count:
        issue("data_flow memory_access_count does not match function memory accesses")
    if type(data_flow.get("truncated")) is not bool:
        issue("data_flow truncated state is missing or is not a boolean")
    if unresolved_memory_count != len(arrays["unresolved_memory_references"]):
        issue("unresolved memory-reference inventory disagrees with data-flow targetless accesses")
    missing_memory_edge_keys = expected_memory_edge_keys - edge_keys
    if missing_memory_edge_keys and report.get("truncated") is not True:
        issue("resolved data-flow memory accesses are missing from reference edges")

    confidence = analysis.get("analysis_confidence")
    if not isinstance(confidence, dict):
        issue("analysis_confidence is missing or invalid")
        confidence = {}
    if confidence.get("methodology_version") != "d6-evidence-v1":
        issue("analysis_confidence methodology_version is not d6-evidence-v1")
    confidence_references = confidence.get("references")
    confidence_summary = confidence.get("summary")
    if not isinstance(confidence_references, list):
        issue("analysis_confidence.references is missing or is not an array")
        confidence_references = []
    if not isinstance(confidence_summary, dict):
        issue("analysis_confidence.summary is missing or invalid")
        confidence_summary = {}

    confidence_level_counts = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
    confidence_resolved_keys: set[tuple[int, int, str]] = set()
    confidence_unresolved: dict[tuple[int, str, tuple[int, ...]], int] = {}
    confidence_score_total = 0
    confidence_scored_count = 0
    for index, finding in enumerate(confidence_references):
        if not isinstance(finding, dict):
            issue("reference-confidence finding is not an object", index)
            continue
        source = finding.get("from")
        target = finding.get("to")
        kind = finding.get("kind")
        level = finding.get("level")
        resolved = finding.get("resolved")
        score = finding.get("score")
        target_kind = finding.get("target_kind")
        owners = finding.get("source_functions")
        if not valid_address(source):
            issue("reference-confidence finding has an invalid source address", index)
            continue
        if not isinstance(level, str) or level not in confidence_level_counts:
            issue(f"reference-confidence finding has unknown level {level!r}", index)
        else:
            confidence_level_counts[level] += 1
        if not isinstance(owners, list) or any(
            not valid_address(owner) or owner not in function_addresses for owner in owners
        ):
            issue("reference-confidence finding has invalid source functions", index)
            owners = []
        valid_confidence_owners = [
            owner for owner in owners if valid_address(owner) and owner in function_addresses
        ]
        if len(valid_confidence_owners) != len(set(valid_confidence_owners)):
            issue("reference-confidence source_functions contains duplicates", index)

        if resolved is True:
            if (
                not valid_address(target)
                or not isinstance(kind, str) or kind not in edge_kinds
                or not isinstance(target_kind, str) or target_kind not in node_kinds
                or type(score) is not int
                or not 0 <= score <= 100
            ):
                issue("resolved reference-confidence finding has incomplete target evidence", index)
                continue
            key = (source, target, kind)
            if key in confidence_resolved_keys:
                issue("duplicate resolved reference-confidence finding", index)
            confidence_resolved_keys.add(key)
            if key not in edge_keys:
                issue("resolved confidence finding has no matching reference edge", index)
            else:
                matching_edge = next(
                    edge for edge in arrays["edges"]
                    if isinstance(edge, dict)
                    and (edge.get("from"), edge.get("to"), edge.get("kind")) == key
                )
                matching_edge_owners = matching_edge.get("source_functions")
                if not isinstance(matching_edge_owners, list):
                    matching_edge_owners = []
                if (
                    set(valid_confidence_owners) != {
                        owner for owner in matching_edge_owners
                        if valid_address(owner) and owner in function_addresses
                    }
                    or target_kind != matching_edge.get("target_kind")
                ):
                    issue("resolved confidence finding disagrees with its reference edge", index)
            confidence_score_total += score
            confidence_scored_count += 1
        elif resolved is False:
            if target is not None or score is not None or target_kind is not None or level != "unknown":
                issue("unresolved confidence finding invents target/score evidence", index)
            if kind is not None and (not isinstance(kind, str) or kind not in edge_kinds):
                issue("unresolved confidence finding has unknown kind", index)
            kind_key = kind if isinstance(kind, str) else ""
            key = (source, kind_key, tuple(sorted(valid_confidence_owners)))
            confidence_unresolved[key] = confidence_unresolved.get(key, 0) + 1
        else:
            issue("reference-confidence resolved flag is not boolean", index)

    if confidence_resolved_keys != edge_keys:
        issue("D6 resolved reference findings do not cover the cross-reference edge inventory")
    if confidence_unresolved != expected_unresolved_confidence:
        issue("D6 unresolved reference findings disagree with unresolved xref inventories")

    if (
        type(confidence_summary.get("reference_count")) is not int
        or confidence_summary["reference_count"] != len(confidence_references)
    ):
        issue("D6 reference_count does not match reference findings")
    if (
        type(confidence_summary.get("resolved_reference_count")) is not int
        or confidence_summary["resolved_reference_count"] != len(confidence_resolved_keys)
    ):
        issue("D6 resolved_reference_count does not match resolved findings")
    if (
        type(confidence_summary.get("unresolved_control_flow_count")) is not int
        or confidence_summary["unresolved_control_flow_count"] != len(arrays["unresolved_control_flow"])
    ):
        issue("D6 unresolved_control_flow_count disagrees with xref unresolved flow")
    if (
        type(confidence_summary.get("unresolved_memory_reference_count")) is not int
        or confidence_summary["unresolved_memory_reference_count"] != len(arrays["unresolved_memory_references"])
    ):
        issue("D6 unresolved_memory_reference_count disagrees with xref unresolved memory")
    for level, count in confidence_level_counts.items():
        field = f"reference_{level}"
        if type(confidence_summary.get(field)) is not int or confidence_summary[field] != count:
            issue(f"D6 {field} does not match reference-confidence findings")
    if type(confidence_summary.get("truncated")) is not bool:
        issue("D6 confidence truncated state is missing or invalid")
    reported_mean = confidence_summary.get("mean_reference_score")
    calculated_mean = (
        confidence_score_total // confidence_scored_count if confidence_scored_count else None
    )
    if reported_mean != calculated_mean:
        issue("D6 mean_reference_score disagrees with resolved reference findings")
    if type(data_flow.get("truncated")) is bool and type(report.get("truncated")) is bool:
        expected_truncated = (
            analysis.get("limits_reached") is True
            or data_flow["truncated"]
            or report["truncated"]
        )
        if confidence_summary.get("truncated") is not expected_truncated:
            issue("D6 confidence truncation state disagrees with upstream analysis")

    shared_memory = data_flow.get("shared_memory_relationships")
    if not isinstance(shared_memory, list):
        issue("data_flow shared_memory_relationships is missing or not an array")
        shared_memory = []
    if len(shared_memory) != len(arrays["shared_data_references"]):
        issue("shared-data reference inventory disagrees with data-flow shared memory")
    else:
        def shared_key(item: dict) -> tuple:
            owners = item.get("functions")
            if not isinstance(owners, list):
                issue("shared-memory function list is missing or invalid")
                owners = []
            symbol = item.get("symbol")
            if symbol is not None and not isinstance(symbol, str):
                issue("shared-memory symbol must be a string or null")
                symbol = None
            return (
                item.get("address") if valid_address(item.get("address")) else -1,
                symbol,
                tuple(sorted(owner for owner in owners if valid_address(owner))),
                item.get("reference_count") if type(item.get("reference_count")) is int else -1,
            )
        dataflow_shared_keys = [
            shared_key(item) for item in shared_memory if isinstance(item, dict)
        ]
        xref_shared_keys = [
            shared_key(item)
            for item in arrays["shared_data_references"]
            if isinstance(item, dict)
        ]
        if (
            len(dataflow_shared_keys) != len(shared_memory)
            or len(xref_shared_keys) != len(arrays["shared_data_references"])
            or sorted(dataflow_shared_keys, key=repr) != sorted(xref_shared_keys, key=repr)
        ):
            issue("shared-data relationship content disagrees with data-flow shared memory")

    return {
        "methodology": "d9-reference-resolution-reliability-v1",
        "node_count": len(arrays["nodes"]),
        "resolved_reference_count": len(arrays["edges"]),
        "raw_reference_count": raw_reference_count,
        "function_relationship_count": len(arrays["function_relationships"]),
        "function_relationship_site_count": function_relationship_site_count,
        "constant_use_count": len(arrays["constant_uses"]),
        "shared_data_reference_count": len(arrays["shared_data_references"]),
        "import_reference_count": target_kind_counts.get("import", 0),
        "string_target_reference_count": target_kind_counts.get("string", 0),
        "symbol_target_reference_count": target_kind_counts.get("symbol", 0),
        "data_address_target_reference_count": target_kind_counts.get("data_address", 0),
        "code_address_target_reference_count": target_kind_counts.get("code_address", 0),
        "unknown_target_reference_count": target_kind_counts.get("unknown", 0),
        "data_reference_count": edge_kind_counts.get("data", 0),
        "resolved_control_flow_reference_count": resolved_control_flow_reference_count,
        "direct_decoded_control_flow_reference_count": direct_decoded_control_flow_reference_count,
        "constant_propagation_control_flow_reference_count": constant_propagation_control_flow_reference_count,
        "decoded_memory_reference_count": decoded_memory_reference_count,
        "dataflow_resolved_reference_count": dataflow_resolved_reference_count,
        "edge_kind_counts": dict(sorted(edge_kind_counts.items())),
        "target_kind_counts": dict(sorted(target_kind_counts.items())),
        "node_kind_counts": dict(sorted(node_kind_counts.items())),
        "evidence_counts": dict(sorted(evidence_counts.items())),
        "unresolved_control_flow_count": len(arrays["unresolved_control_flow"]),
        "unresolved_control_flow_kind_counts": dict(sorted(unresolved_flow_counts.items())),
        "unresolved_memory_reference_count": len(arrays["unresolved_memory_references"]),
        "unresolved_memory_operation_counts": dict(sorted(unresolved_memory_operation_counts.items())),
        "unresolved_memory_evidence_counts": dict(sorted(unresolved_memory_evidence_counts.items())),
        "dataflow_memory_access_count": dataflow_memory_count,
        "resolved_memory_access_count": resolved_memory_count,
        "resolved_memory_access_missing_edge_count": len(missing_memory_edge_keys),
        "unresolved_memory_access_count": unresolved_memory_count,
        "symbol_resolved_memory_access_count": symbol_resolved_memory_count,
        "memory_operation_counts": dict(sorted(memory_operation_counts.items())),
        "confidence": {
            "reference_count": len(confidence_references),
            "resolved_reference_count": len(confidence_resolved_keys),
            "level_counts": dict(sorted(confidence_level_counts.items())),
            "mean_resolved_reference_score": (
                confidence_score_total // confidence_scored_count
                if confidence_scored_count else None
            ),
            "reported_mean_reference_score": confidence_summary.get("mean_reference_score"),
            "truncated": confidence_summary.get("truncated"),
        },
        "truncation": {
            "cross_reference_analysis": report.get("truncated"),
            "data_flow": data_flow.get("truncated"),
            "analysis_limits_reached": analysis.get("limits_reached"),
        },
        "structural_issue_count": issue_count,
        "structural_issue_examples": issue_examples,
        "interpretation": (
            "A resolved edge means HexForge produced a destination address and classified its "
            "target using the available instruction, symbol, import, string, and data-flow evidence. "
            "It does not establish that every reference in the binary was found or that every "
            "target classification is semantically correct. Unknown targets and unresolved memory "
            "or control-flow expressions remain explicit; target names/evidence describe provenance, "
            "not proof. Missing references are especially ambiguous in stripped, optimized, or "
            "partially analyzed binaries. Confidence scores are evidence-strength indices, not "
            "probabilities. Truncation flags qualify all coverage counts."
        ),
    }



def validate_binary(hexforge: Path, binary: Path) -> dict:
    structure = json_command(
        hexforge, ["structure", str(binary)], f"structure {binary.name}"
    )
    if structure.get("recognized") is not True:
        raise RuntimeError(f"HexForge did not recognize compiler output {binary.name}")
    structures = structure.get("structures", [])
    formats = [entry.get("format", "") for entry in structures if isinstance(entry, dict)]
    if not formats:
        raise RuntimeError(f"{binary.name}: structure report contains no parsed format")

    analysis = json_command(
        hexforge, ["disasm", str(binary)], f"disassembly {binary.name}"
    )
    if analysis.get("format") not in {"PE", "ELF", "Mach-O"}:
        raise RuntimeError(
            f"{binary.name}: unsupported disassembly format {analysis.get('format')!r}"
        )
    if not isinstance(analysis.get("architecture"), str) or not analysis["architecture"]:
        raise RuntimeError(f"{binary.name}: disassembly omitted architecture")
    if analysis.get("instruction_count", 0) < 1:
        raise RuntimeError(f"{binary.name}: no instructions were decoded")
    if analysis.get("function_count", 0) < 1:
        raise RuntimeError(f"{binary.name}: no functions were identified")

    boundaries = function_boundary_metrics(analysis, binary.name)
    reference_resolution = reference_resolution_metrics(analysis, binary.name)
    if reference_resolution["structural_issue_count"]:
        raise RuntimeError(
            f"{binary.name}: malformed reference-resolution report: "
            f"{json.dumps(reference_resolution['structural_issue_examples'], sort_keys=True)}"
        )
    control_flow = control_flow_metrics(analysis, binary.name)
    if control_flow["structural_issue_count"]:
        raise RuntimeError(
            f"{binary.name}: malformed CFG report structure: "
            f"{json.dumps(control_flow['structural_issue_examples'], sort_keys=True)}"
        )
    if boundaries["function_record_count"] != analysis.get("function_count"):
        raise RuntimeError(f"{binary.name}: function_count does not match the function inventory")
    if boundaries["missing_or_invalid_boundary_count"]:
        raise RuntimeError(
            f"{binary.name}: malformed recovered function boundary records: "
            f"{json.dumps(boundaries['boundary_record_issues'], sort_keys=True)}"
        )

    validation = analysis.get("analysis_validation")
    if not isinstance(validation, dict):
        raise RuntimeError(f"{binary.name}: D7 analysis_validation is missing")
    if validation.get("methodology_version") != "d7-cross-layer-v1":
        raise RuntimeError(
            f"{binary.name}: unexpected D7 methodology "
            f"{validation.get('methodology_version')!r}"
        )
    if validation.get("is_consistent") is not True:
        summary = validation.get("summary", {})
        raise RuntimeError(
            f"{binary.name}: D7 reported cross-layer inconsistency: "
            f"{json.dumps(summary, sort_keys=True)}"
        )
    summary = validation.get("summary", {})
    if summary.get("checked_functions") != analysis.get("function_count"):
        raise RuntimeError(f"{binary.name}: D7 checked-function count mismatch")
    if summary.get("checked_instructions") != analysis.get("instruction_count"):
        raise RuntimeError(f"{binary.name}: D7 checked-instruction count mismatch")

    return {
        "format": analysis["format"],
        "structure_formats": formats,
        "architecture": analysis["architecture"],
        "function_count": analysis["function_count"],
        "instruction_count": analysis["instruction_count"],
        "function_boundaries": boundaries,
        "control_flow": control_flow,
        "reference_resolution": reference_resolution,
        "d7": {
            "methodology_version": validation["methodology_version"],
            "is_consistent": validation["is_consistent"],
            "summary": summary,
        },
    }


def discover_compilers(explicit: list[str]) -> list[list[str]]:
    candidates: list[list[str]] = []
    if explicit:
        candidates.extend(shlex.split(item) for item in explicit)
    else:
        configured = os.environ.get("CC")
        if configured:
            candidates.append(shlex.split(configured))
        names = (
            ["cl", "clang-cl", "clang", "gcc"]
            if os.name == "nt"
            else ["clang", "gcc", "cc"]
        )
        for name in names:
            resolved = shutil.which(name)
            if resolved:
                candidates.append([resolved])

    unique: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    for command in candidates:
        if not command:
            continue
        resolved = shutil.which(command[0])
        if resolved is None and not Path(command[0]).is_file():
            raise RuntimeError(f"selected compiler was not found: {command[0]}")
        normalized = str(Path(resolved or command[0]).resolve()).casefold()
        identity = (normalized, *command[1:])
        if identity not in seen:
            seen.add(identity)
            unique.append([resolved or command[0], *command[1:]])
    return unique


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hexforge", type=Path, help="HexForge executable path")
    parser.add_argument(
        "--compiler",
        action="append",
        default=[],
        help="compiler command to test; repeat to select multiple compilers",
    )
    parser.add_argument(
        "--include-lto", action="store_true",
        help="also test O2+LTO and Os+LTO where the selected toolchain supports them",
    )
    parser.add_argument(
        "--output-dir", type=Path,
        help="retain generated binaries and compiler-matrix.json in this directory",
    )
    args = parser.parse_args()

    repository = Path(__file__).resolve().parents[1]
    source = repository / "tests" / "fixtures" / "native" / "format_smoke.c"
    executable_name = "hexforge.exe" if os.name == "nt" else "hexforge"
    hexforge = (args.hexforge or repository / "target" / "release" / executable_name).resolve()
    if not source.is_file():
        print(f"compiler-diversity source fixture not found: {source}", file=sys.stderr)
        return 2
    if not hexforge.is_file():
        print(f"HexForge executable not found: {hexforge}", file=sys.stderr)
        return 2

    compilers = discover_compilers(args.compiler)
    if not compilers:
        print("No usable C compiler was found; pass --compiler explicitly.", file=sys.stderr)
        return 2

    temporary = None
    if args.output_dir:
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
    else:
        temporary = tempfile.TemporaryDirectory(prefix="hexforge-d9-compiler-")
        output_dir = Path(temporary.name)

    records: list[dict] = []
    failures: list[dict] = []
    profiles = optimization_profiles(args.include_lto)
    for compiler_index, compiler in enumerate(compilers, start=1):
        kind = compiler_kind(compiler)
        label = Path(compiler[0]).stem.lower().replace(" ", "-")
        compiler_records: list[dict] = []
        for optimization, lto in profiles:
            profile = optimization + ("+LTO" if lto else "")
            binary = output_dir / (
                f"compiler-{compiler_index}-{label}-{optimization.lower()}"
                f"{'-lto' if lto else ''}-fixture"
            )
            if os.name == "nt":
                binary = binary.with_suffix(".exe")
            record = {
                "compiler": compiler[0], "compiler_kind": kind,
                "compiler_version": compiler_version(compiler, kind),
                "target": compiler_target(compiler, kind),
                "optimization": optimization, "lto": lto, "profile": profile,
                "command": None, "source_sha256": sha256(source),
            }
            try:
                if kind == "msvc" and optimization in {"Os", "Oz"}:
                    raise RuntimeError(f"MSVC has no distinct {optimization} profile in this harness")
                command = build_command(compiler, kind, source, binary, optimization, lto)
                record["command"] = command
                built = run(command, f"compile {profile} with {compiler[0]}")
                if not binary.is_file() or binary.stat().st_size == 0:
                    raise RuntimeError(f"compiler did not create a non-empty output: {binary}")
                record["compiler_output"] = (built.stdout + built.stderr)[-6000:]
                record["binary"] = str(binary)
                record["binary_sha256"] = sha256(binary)
                record["analysis"] = validate_binary(hexforge, binary)
                record["status"] = "validated"
            except RuntimeError as error:
                message = str(error)
                capability_probe = optimization == "Oz" or lto
                unsupported_markers = (
                    "unrecognized command-line option", "unknown argument",
                    "unsupported option", "ignoring unknown option",
                    "not supported", "unknown option",
                )
                unsupported = (
                    (kind == "msvc" and optimization in {"Os", "Oz"})
                    or (capability_probe and any(
                        marker in message.lower() for marker in unsupported_markers
                    ))
                )
                record["status"] = "unsupported" if unsupported else "failed"
                record["error"] = message
                if not unsupported:
                    failures.append({"compiler": compiler[0], "profile": profile, "error": message})
            records.append(record)
            compiler_records.append(record)

        baseline = next(
            (item for item in compiler_records
             if item["optimization"] == "O0" and not item["lto"]
             and item["status"] == "validated"),
            None,
        )
        for item in compiler_records:
            if item["status"] != "validated":
                continue
            if baseline is None:
                item["comparison"] = {"status": "baseline_unavailable"}
                continue
            current = item["analysis"]
            reference = baseline["analysis"]
            current_boundaries = current["function_boundaries"]
            baseline_boundaries = reference["function_boundaries"]
            current_cfg = current["control_flow"]
            baseline_cfg = reference["control_flow"]
            current_flows = current_cfg["flow_counts"]
            baseline_flows = baseline_cfg["flow_counts"]
            current_edges = current_cfg["edge_kind_counts"]
            baseline_edges = baseline_cfg["edge_kind_counts"]
            flow_names = sorted(set(current_flows) | set(baseline_flows))
            edge_names = sorted(set(current_edges) | set(baseline_edges))
            item["comparison"] = {
                "baseline_profile": "O0",
                "boundary_record_count_delta": (
                    current_boundaries["function_record_count"]
                    - baseline_boundaries["function_record_count"]
                ),
                "discovery_origin_counts": current_boundaries["discovery_origin_counts"],
                "overlap_count": current_boundaries["overlap_count"],
                "boundary_issue_count": current_boundaries["missing_or_invalid_boundary_count"],
                "function_count_delta": current["function_count"] - reference["function_count"],
                "instruction_count_delta": current["instruction_count"] - reference["instruction_count"],
                "architecture_unchanged": current["architecture"] == reference["architecture"],
                "format_unchanged": current["format"] == reference["format"],
                "control_flow": {
                    "block_count_delta": current_cfg["block_count"] - baseline_cfg["block_count"],
                    "edge_count_delta": current_cfg["edge_count"] - baseline_cfg["edge_count"],
                    "reachable_block_count_delta": (
                        current_cfg["reachable_block_count"] - baseline_cfg["reachable_block_count"]
                    ),
                    "unreachable_block_count_delta": (
                        current_cfg["unreachable_block_count"] - baseline_cfg["unreachable_block_count"]
                    ),
                    "unresolved_branch_target_count_delta": (
                        current_cfg["unresolved_branch_target_count"]
                        - baseline_cfg["unresolved_branch_target_count"]
                    ),
                    "unresolved_call_target_count_delta": (
                        current_cfg["unresolved_call_target_count"]
                        - baseline_cfg["unresolved_call_target_count"]
                    ),
                    "multi_successor_block_count_delta": (
                        current_cfg["multi_successor_block_count"]
                        - baseline_cfg["multi_successor_block_count"]
                    ),
                    "trap_instruction_count_delta": (
                        current_cfg["trap_instruction_count"] - baseline_cfg["trap_instruction_count"]
                    ),
                    "flow_count_deltas": {
                        key: current_flows.get(key, 0) - baseline_flows.get(key, 0)
                        for key in flow_names
                    },
                    "edge_kind_count_deltas": {
                        key: current_edges.get(key, 0) - baseline_edges.get(key, 0)
                        for key in edge_names
                    },
                    "tail_call_edge_count_delta": (
                        current_cfg["call_graph"]["tail_call_edge_count"]
                        - baseline_cfg["call_graph"]["tail_call_edge_count"]
                    ),
                },
                "interpretation": (
                    "Count changes are observations, not defects: optimization may inline, "
                    "outline, merge, eliminate, or restructure control flow. No one-to-one "
                    "function matching or semantic equivalence is inferred from aggregate deltas."
                ),
            }
            current_references = current["reference_resolution"]
            baseline_references = reference["reference_resolution"]
            reference_maps = (
                "edge_kind_counts", "target_kind_counts", "node_kind_counts", "evidence_counts"
            )
            reference_deltas = {
                key: {
                    name: current_references[key].get(name, 0)
                    - baseline_references[key].get(name, 0)
                    for name in sorted(
                        set(current_references[key]) | set(baseline_references[key])
                    )
                }
                for key in reference_maps
            }
            current_mean = current_references["confidence"]["mean_resolved_reference_score"]
            baseline_mean = baseline_references["confidence"]["mean_resolved_reference_score"]
            item["comparison"]["reference_resolution"] = {
                "baseline_profile": "O0",
                "resolved_reference_count_delta": (
                    current_references["resolved_reference_count"]
                    - baseline_references["resolved_reference_count"]
                ),
                "raw_reference_count_delta": (
                    current_references["raw_reference_count"]
                    - baseline_references["raw_reference_count"]
                ),
                "function_relationship_count_delta": (
                    current_references["function_relationship_count"]
                    - baseline_references["function_relationship_count"]
                ),
                "function_relationship_site_count_delta": (
                    current_references["function_relationship_site_count"]
                    - baseline_references["function_relationship_site_count"]
                ),
                "constant_use_count_delta": (
                    current_references["constant_use_count"]
                    - baseline_references["constant_use_count"]
                ),
                "shared_data_reference_count_delta": (
                    current_references["shared_data_reference_count"]
                    - baseline_references["shared_data_reference_count"]
                ),
                "import_reference_count_delta": (
                    current_references["import_reference_count"]
                    - baseline_references["import_reference_count"]
                ),
                "string_target_reference_count_delta": (
                    current_references["string_target_reference_count"]
                    - baseline_references["string_target_reference_count"]
                ),
                "symbol_target_reference_count_delta": (
                    current_references["symbol_target_reference_count"]
                    - baseline_references["symbol_target_reference_count"]
                ),
                "unknown_target_reference_count_delta": (
                    current_references["unknown_target_reference_count"]
                    - baseline_references["unknown_target_reference_count"]
                ),
                "data_reference_count_delta": (
                    current_references["data_reference_count"]
                    - baseline_references["data_reference_count"]
                ),
                "resolved_control_flow_reference_count_delta": (
                    current_references["resolved_control_flow_reference_count"]
                    - baseline_references["resolved_control_flow_reference_count"]
                ),
                "direct_decoded_control_flow_reference_count_delta": (
                    current_references["direct_decoded_control_flow_reference_count"]
                    - baseline_references["direct_decoded_control_flow_reference_count"]
                ),
                "constant_propagation_control_flow_reference_count_delta": (
                    current_references["constant_propagation_control_flow_reference_count"]
                    - baseline_references["constant_propagation_control_flow_reference_count"]
                ),
                "decoded_memory_reference_count_delta": (
                    current_references["decoded_memory_reference_count"]
                    - baseline_references["decoded_memory_reference_count"]
                ),
                "dataflow_resolved_reference_count_delta": (
                    current_references["dataflow_resolved_reference_count"]
                    - baseline_references["dataflow_resolved_reference_count"]
                ),
                "resolved_memory_access_missing_edge_count_delta": (
                    current_references["resolved_memory_access_missing_edge_count"]
                    - baseline_references["resolved_memory_access_missing_edge_count"]
                ),
                "unresolved_control_flow_count_delta": (
                    current_references["unresolved_control_flow_count"]
                    - baseline_references["unresolved_control_flow_count"]
                ),
                "unresolved_memory_reference_count_delta": (
                    current_references["unresolved_memory_reference_count"]
                    - baseline_references["unresolved_memory_reference_count"]
                ),
                "resolved_memory_access_count_delta": (
                    current_references["resolved_memory_access_count"]
                    - baseline_references["resolved_memory_access_count"]
                ),
                "unresolved_memory_access_count_delta": (
                    current_references["unresolved_memory_access_count"]
                    - baseline_references["unresolved_memory_access_count"]
                ),
                "symbol_resolved_memory_access_count_delta": (
                    current_references["symbol_resolved_memory_access_count"]
                    - baseline_references["symbol_resolved_memory_access_count"]
                ),
                "mean_resolved_reference_score_delta": (
                    current_mean - baseline_mean
                    if current_mean is not None and baseline_mean is not None else None
                ),
                "category_count_deltas": reference_deltas,
                "truncation": current_references["truncation"],
                "interpretation": (
                    "Reference-count and classification changes are observations, not automatic "
                    "accuracy failures. Optimization can fold constants, alter relocations, remove "
                    "loads, inline calls, and change symbol/string visibility. No reference absent "
                    "from one output is assumed to be a true false negative without independent "
                    "source/relocation ground truth."
                ),
            }


    report = {
        "schema_version": 1,
        "methodology": "d9-reference-resolution-reliability-v1",
        "source": str(source.relative_to(repository)),
        "source_sha256": sha256(source),
        "hexforge": str(hexforge),
        "compiler_count": len(compilers),
        "profile_count": len(profiles),
        "validated_profile_count": sum(item["status"] == "validated" for item in records),
        "unsupported_profile_count": sum(item["status"] == "unsupported" for item in records),
        "failed_profile_count": len(failures),
        "results": records,
        "interpretation": (
            "Each compiler/optimization profile is analyzed independently. CFG and reference "
            "report structure are reconciled across xref, data-flow, and D6 confidence layers. "
            "Unresolved targets, unknown classifications, truncation, and optimization-driven "
            "changes remain explicit. These checks do not prove source-level semantic completeness."
        ),
    }
    report_path = output_dir / "compiler-matrix.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    if temporary is not None:
        temporary.cleanup()
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
