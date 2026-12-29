#!/usr/bin/env python3
"""Parse the current runner's compiler-produced executable without executing it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    executable_name = "hexforge.exe" if os.name == "nt" else "hexforge"
    hexforge = repository / "target" / "release" / executable_name
    fixture_name = (
        "hexforge-native-fixture.exe" if os.name == "nt" else "hexforge-native-fixture"
    )
    temporary_root = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    fixture = temporary_root / fixture_name

    expected_format = "PE" if os.name == "nt" else "Mach-O" if sys.platform == "darwin" else "ELF"

    if not hexforge.is_file():
        print(f"HexForge release binary not found: {hexforge}", file=sys.stderr)
        return 2
    if not fixture.is_file():
        print(f"native compiler fixture not found: {fixture}", file=sys.stderr)
        return 2

    result = subprocess.run(
        [str(hexforge), "structure", str(fixture), "--json"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        return result.returncode

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        print(f"HexForge returned invalid JSON: {error}", file=sys.stderr)
        print(result.stdout, file=sys.stderr)
        return 1

    formats = [entry.get("format", "") for entry in report.get("structures", [])]
    if report.get("recognized") is not True:
        print(f"HexForge did not recognize the compiler-generated file: {fixture}", file=sys.stderr)
        return 1
    if not any(value == expected_format or value.startswith(expected_format) for value in formats):
        print(
            f"expected {expected_format} parser, received {formats!r}",
            file=sys.stderr,
        )
        return 1

    disassembly = subprocess.run(
        [str(hexforge), "disasm", str(fixture), "--json"],
        check=False,
        capture_output=True,
        text=True,
    )
    if disassembly.returncode != 0:
        print(disassembly.stderr, file=sys.stderr)
        return disassembly.returncode
    try:
        analysis = json.loads(disassembly.stdout)
    except json.JSONDecodeError as error:
        print(f"HexForge returned invalid disassembly JSON: {error}", file=sys.stderr)
        print(disassembly.stdout, file=sys.stderr)
        return 1
    if analysis.get("format") != expected_format:
        print(
            f"disassembler expected {expected_format}, received {analysis.get('format')!r}",
            file=sys.stderr,
        )
        return 1
    if analysis.get("function_count", 0) < 1 or analysis.get("instruction_count", 0) < 1:
        print(
            "native executable produced no discovered functions or decoded instructions",
            file=sys.stderr,
        )
        print(json.dumps(analysis, indent=2), file=sys.stderr)
        return 1

    comparison = subprocess.run(
        [
            str(hexforge),
            "compare",
            str(fixture),
            str(fixture),
            "--disasm",
            "--json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if comparison.returncode != 0:
        print(comparison.stderr, file=sys.stderr)
        return comparison.returncode
    try:
        comparison_report = json.loads(comparison.stdout)
    except json.JSONDecodeError as error:
        print(f"HexForge returned invalid disassembly-comparison JSON: {error}", file=sys.stderr)
        print(comparison.stdout, file=sys.stderr)
        return 1
    change_count = sum(
        comparison_report.get(field, 0)
        for field in ("added_functions", "removed_functions", "changed_functions")
    )
    original_function_count = comparison_report.get("original_function_count")
    modified_function_count = comparison_report.get("modified_function_count")
    if (
        comparison_report.get("command") != "compare"
        or comparison_report.get("mode") != "disassembly"
        or change_count != 0
        or original_function_count != modified_function_count
        or comparison_report.get("unchanged_functions") != original_function_count
        or not isinstance(comparison_report.get("analysis_incomplete"), bool)
    ):
        print(
            "identical native executable inputs produced an inconsistent structural report",
            file=sys.stderr,
        )
        print(json.dumps(comparison_report, indent=2), file=sys.stderr)
        return 1

    print(f"Validated {expected_format} fixture: {fixture.name}")
    print(f"Detected structures: {', '.join(formats)}")
    print(
        f"Disassembly: {analysis['architecture']} | "
        f"{analysis['function_count']} functions | "
        f"{analysis['block_count']} blocks | "
        f"{analysis['instruction_count']} instructions"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
