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
    repository = Path(__file__).resolve().parents[2]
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

    print(f"Validated {expected_format} fixture: {fixture.name}")
    print(f"Detected structures: {', '.join(formats)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
