#!/usr/bin/env python3
"""Validate compiler-produced PE, ELF, and Mach-O files without executing them."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run_json(hexforge: Path, arguments: list[str], description: str) -> dict:
    result = subprocess.run(
        [str(hexforge), *arguments, "--json"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(f"{description} failed: {result.stderr}", file=sys.stderr)
        raise RuntimeError(f"{description} returned {result.returncode}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        print(f"{description} returned invalid JSON: {error}", file=sys.stderr)
        print(result.stdout, file=sys.stderr)
        raise RuntimeError(f"{description} emitted invalid JSON") from error


def validate_structure(hexforge: Path, fixture: Path, expected_format: str) -> dict:
    report = run_json(hexforge, ["structure", str(fixture)], f"structure {fixture.name}")
    formats = [entry.get("format", "") for entry in report.get("structures", [])]
    if report.get("recognized") is not True:
        raise RuntimeError(f"HexForge did not recognize compiler output {fixture}")
    if not any(value == expected_format or value.startswith(expected_format) for value in formats):
        raise RuntimeError(
            f"{fixture.name}: expected {expected_format}, parser results were {formats!r}"
        )
    print(f"Validated {expected_format} structure: {fixture.name}")
    return report


def validate_disassembly(
    hexforge: Path,
    fixture: Path,
    expected_format: str,
    slice_index: int | None = None,
) -> dict:
    arguments = ["disasm", str(fixture)]
    if slice_index is not None:
        arguments.extend(["--slice-index", str(slice_index)])
    report = run_json(hexforge, arguments, f"disasm {fixture.name}")
    if report.get("format") != expected_format:
        raise RuntimeError(
            f"{fixture.name}: expected disassembly format {expected_format}, "
            f"received {report.get('format')!r}"
        )
    if report.get("function_count", 0) < 1 or report.get("instruction_count", 0) < 1:
        raise RuntimeError(
            f"{fixture.name}: compiler output yielded no functions/instructions\n"
            f"{json.dumps(report, indent=2)}"
        )
    architecture = report.get("architecture", "unknown")
    if slice_index is None:
        print(
            f"Validated disassembly: {fixture.name} | {architecture} | "
            f"{report['function_count']} functions | {report['instruction_count']} instructions"
        )
    else:
        print(
            f"Validated Mach-O slice {slice_index}: {fixture.name} | {architecture} | "
            f"{report['function_count']} functions | {report['instruction_count']} instructions"
        )
    return report


def validate_surface(hexforge: Path, fixture: Path, expected_format: str) -> None:
    report = run_json(hexforge, ["surface", str(fixture)], f"surface {fixture.name}")
    formats = report.get("recognized_formats", [])
    if report.get("command") != "surface":
        raise RuntimeError(f"{fixture.name}: surface command returned an unexpected report")
    if not any(value == expected_format or value.startswith(expected_format) for value in formats):
        raise RuntimeError(
            f"{fixture.name}: surface expected {expected_format}, recognized {formats!r}"
        )
    if report.get("performed_execution") is not False or report.get("network_activity") is not False:
        raise RuntimeError(
            f"{fixture.name}: static surface analysis reported execution or network activity"
        )
    if not isinstance(report.get("permission_regions_available"), bool):
        raise RuntimeError(f"{fixture.name}: surface report omitted permission availability")
    print(
        f"Validated static attack surface: {fixture.name} | "
        f"{report.get('imported_symbol_count', 0)} imported symbols"
    )


def validate_self_comparison(hexforge: Path, fixture: Path) -> None:
    report = run_json(
        hexforge,
        ["compare", str(fixture), str(fixture), "--disasm"],
        f"disassembly self-comparison {fixture.name}",
    )
    change_count = sum(
        report.get(field, 0)
        for field in ("added_functions", "removed_functions", "changed_functions")
    )
    original_count = report.get("original_function_count")
    modified_count = report.get("modified_function_count")
    if (
        report.get("command") != "compare"
        or report.get("mode") != "disassembly"
        or change_count != 0
        or original_count != modified_count
        or report.get("unchanged_functions") != original_count
        or not isinstance(report.get("analysis_incomplete"), bool)
    ):
        raise RuntimeError(
            f"identical native executable inputs produced an inconsistent structural report\n"
            f"{json.dumps(report, indent=2)}"
        )
    print(
        f"Validated identical structural comparison: {fixture.name} | "
        f"{original_count} functions | incomplete={report['analysis_incomplete']}"
    )


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    executable_name = "hexforge.exe" if os.name == "nt" else "hexforge"
    hexforge = repository / "target" / "release" / executable_name
    temporary_root = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    expected_format = "PE" if os.name == "nt" else "Mach-O" if sys.platform == "darwin" else "ELF"

    if not hexforge.is_file():
        print(f"HexForge release binary not found: {hexforge}", file=sys.stderr)
        return 2

    native_executable = (
        "hexforge-native-fixture.exe" if os.name == "nt" else "hexforge-native-fixture"
    )
    executable = temporary_root / native_executable
    if not executable.is_file():
        print(f"native compiler fixture not found: {executable}", file=sys.stderr)
        return 2

    try:
        validate_structure(hexforge, executable, expected_format)
        validate_disassembly(hexforge, executable, expected_format)
        validate_self_comparison(hexforge, executable)
        validate_surface(hexforge, executable, expected_format)

        library_extension = ".dll" if os.name == "nt" else ".dylib" if sys.platform == "darwin" else ".so"
        library = temporary_root / f"hexforge-native-library{library_extension}"
        if not library.is_file():
            raise RuntimeError(f"native shared-library fixture not found: {library}")
        validate_structure(hexforge, library, expected_format)
        validate_surface(hexforge, library, expected_format)

        if sys.platform == "darwin":
            universal = temporary_root / "hexforge-universal-fixture.dylib"
            if not universal.is_file():
                raise RuntimeError(f"universal Mach-O fixture not found: {universal}")
            validate_structure(hexforge, universal, "Mach-O")
            architectures = []
            for index in (0, 1):
                report = validate_disassembly(hexforge, universal, "Mach-O", index)
                architectures.append(report["architecture"])
            expected_architectures = {"x86-64", "AArch64"}
            if set(architectures) != expected_architectures:
                raise RuntimeError(
                    f"universal Mach-O did not expose both x86-64 and AArch64 slices: {architectures!r}"
                )

        print(f"Native fixture validation completed for {expected_format}.")
        return 0
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
