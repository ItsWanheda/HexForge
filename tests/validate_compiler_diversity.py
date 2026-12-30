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
        "dangling_successor_count": 0, "unresolved_indirect_branch_count": 0,
        "unresolved_indirect_call_count": 0, "direct_control_transfer_count": 0,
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
            "unresolved_indirect_branch_count": unresolved_branches,
            "unresolved_indirect_call_count": unresolved_calls,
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
        totals["unresolved_indirect_branch_count"] += unresolved_branches
        totals["unresolved_indirect_call_count"] += unresolved_calls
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

    return {
        "methodology": "d9-control-flow-reliability-v1",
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
                    "unresolved_indirect_branch_count_delta": (
                        current_cfg["unresolved_indirect_branch_count"]
                        - baseline_cfg["unresolved_indirect_branch_count"]
                    ),
                    "unresolved_indirect_call_count_delta": (
                        current_cfg["unresolved_indirect_call_count"]
                        - baseline_cfg["unresolved_indirect_call_count"]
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

    report = {
        "schema_version": 1,
        "methodology": "d9-control-flow-reliability-v1",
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
            "Each compiler/optimization profile is analyzed independently. CFG structural "
            "invariants are checked; reachability gaps, unresolved indirect transfers, and "
            "optimization-driven graph changes are reported without being treated as semantic "
            "failures. D7 consistency does not prove source-level control-flow equivalence."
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
