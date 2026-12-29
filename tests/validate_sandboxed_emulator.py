#!/usr/bin/env python3
"""Exercise the opt-in QEMU path inside the required bubblewrap/prlimit sandbox."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ELF_BASE = 0x400000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE = (
    b"\x00\x00\x80\xd2"  # movz x0, #0
    b"\xa8\x0b\x80\xd2"  # movz x8, #93 (Linux AArch64 exit syscall)
    b"\x01\x00\x00\xd4"  # svc #0
)


def write_minimal_aarch64_exit(path: Path) -> None:
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    code_offset = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
    entry = ELF_BASE + code_offset
    total_size = code_offset + len(CODE)

    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,  # ET_EXEC
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        entry,
        ELF_HEADER_SIZE,
        0,  # no section table
        0,  # e_flags
        ELF_HEADER_SIZE,
        PROGRAM_HEADER_SIZE,
        1,  # one PT_LOAD
        0,
        0,
        0,
    )
    program_header = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,
        ELF_BASE,
        ELF_BASE,
        total_size,
        total_size,
        0x1000,
    )
    image = header + program_header + CODE
    if len(header) != ELF_HEADER_SIZE or len(program_header) != PROGRAM_HEADER_SIZE:
        raise RuntimeError("internal ELF fixture layout size mismatch")
    path.write_bytes(image)
    path.chmod(0o755)


def run_json(executable: Path, arguments: list[str], label: str) -> dict:
    process = subprocess.run(
        [str(executable), *arguments],
        check=False,
        capture_output=True,
        text=True,
        timeout=40,
    )
    if process.returncode != 0:
        raise RuntimeError(
            f"{label} exited with {process.returncode}\n"
            f"stdout:\n{process.stdout}\nstderr:\n{process.stderr}"
        )
    try:
        report = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{label} did not return valid JSON\n"
            f"stdout:\n{process.stdout}\nstderr:\n{process.stderr}"
        ) from error
    return report


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    executable = repository / "target" / "release" / ("hexforge.exe" if sys.platform == "win32" else "hexforge")
    if not executable.is_file():
        raise RuntimeError(f"HexForge release executable is missing: {executable}")

    for tool in ("qemu-aarch64", "bwrap", "prlimit"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"required sandbox integration tool is missing: {tool}")

    with tempfile.TemporaryDirectory(prefix="hexforge-qemu-sandbox-") as directory:
        root = Path(directory)
        sample = root / "minimal-aarch64-exit.elf"
        sysroot = root / "empty-guest-sysroot"
        sysroot.mkdir()
        write_minimal_aarch64_exit(sample)

        plan = run_json(executable, ["emulate", str(sample), "--json"], "QEMU plan")
        if plan.get("execution_requested") is not False:
            raise RuntimeError("QEMU plan unexpectedly requested execution")
        if plan.get("qemu") != "qemu-aarch64":
            raise RuntimeError(
                f"expected qemu-aarch64 plan, received {plan.get('qemu')!r}"
            )

        report = run_json(
            executable,
            [
                "emulate",
                str(sample),
                "--sysroot",
                str(sysroot),
                "--execute",
                "--timeout-seconds",
                "10",
                "--json",
            ],
            "sandboxed QEMU execution",
        )
        if report.get("command") != "emulate" or report.get("success") is not True:
            raise RuntimeError(f"sandboxed QEMU did not complete successfully: {report!r}")
        if report.get("exit_code") != 0:
            raise RuntimeError(f"guest did not exit with status 0: {report.get('exit_code')!r}")
        policy = report.get("sandbox", {})
        if policy.get("network_namespace") != "unshared / disabled":
            raise RuntimeError("QEMU execution report did not confirm the isolated network namespace")
        if policy.get("sample") != "read-only bind at /sample":
            raise RuntimeError("QEMU execution report did not confirm a read-only sample mount")
        if policy.get("guest_sysroot") != "read-only bind at /sysroot":
            raise RuntimeError("QEMU execution report did not confirm a read-only guest sysroot")
        limits = report.get("limits", {})
        expected_limits = {
            "wall_clock_seconds": 10,
            "cpu_seconds": 10,
            "address_space_bytes": 512 * 1024 * 1024,
            "file_size_bytes": 16 * 1024 * 1024,
            "temporary_filesystem_bytes": 16 * 1024 * 1024,
            "output_bytes_per_stream": 1024 * 1024,
        }
        for name, expected in expected_limits.items():
            if limits.get(name) != expected:
                raise RuntimeError(
                    f"QEMU report limit {name!r}: expected {expected}, got {limits.get(name)!r}"
                )

    print("Validated plan-only and sandboxed QEMU AArch64 execution.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
