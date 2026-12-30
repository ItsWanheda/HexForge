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
                "interpretation": (
                    "Count changes are observations, not defects: optimization may inline, "
                    "outline, merge, or eliminate code. Semantic equivalence requires "
                    "independent ground truth and is not inferred from count deltas."
                ),
            }

    report = {
        "schema_version": 1,
        "methodology": "d9-function-boundary-reliability-v1",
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
            "Each compiler/optimization profile is analyzed independently. Optimization-driven "
            "layout and count changes are not treated as correctness failures. D7 consistency "
            "checks cross-layer invariants, not semantic equivalence to source ground truth."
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
