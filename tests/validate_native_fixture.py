#!/usr/bin/env python3
"""Validate compiler-produced PE, ELF, and Mach-O files without executing them."""

from __future__ import annotations

import json
import os
import subprocess
import struct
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


def fields_for(report: dict, expected_format: str) -> dict:
    matches = [
        item.get("fields", {})
        for item in report.get("structures", [])
        if item.get("format") == expected_format
    ]
    if len(matches) != 1:
        raise RuntimeError(
            f"expected exactly one {expected_format} structure report, got {len(matches)}"
        )
    return matches[0]


def require_field_contains(
    fields: dict,
    field_name: str,
    expected_value: str,
    fixture: Path,
) -> None:
    actual = fields.get(field_name, "")
    if expected_value not in actual:
        raise RuntimeError(
            f"{fixture.name}: expected {field_name!r} to contain "
            f"{expected_value!r}, received {actual!r}"
        )


def require_field_populated(fields: dict, field_name: str, fixture: Path) -> None:
    actual = fields.get(field_name, "")
    if not actual or "none parsed" in actual.lower() or "none advertised" in actual.lower():
        raise RuntimeError(
            f"{fixture.name}: expected populated {field_name!r} metadata, received {actual!r}"
        )


def validate_pe_content(hexforge: Path, fixture: Path, is_library: bool) -> None:
    report = validate_structure(hexforge, fixture, "PE")
    fields = fields_for(report, "PE")
    require_field_contains(fields, "sections", ".text", fixture)
    if is_library:
        require_field_contains(fields, "exports", "hexforge_fixture_transform", fixture)
    else:
        require_field_populated(fields, "imports", fixture)
    print(
        f"Validated PE content: {fixture.name} | "
        f"{'named exports' if is_library else 'import table'}"
    )


def validate_elf_content(
    hexforge: Path,
    fixture: Path,
    is_library: bool,
) -> None:
    report = validate_structure(hexforge, fixture, "ELF")
    fields = fields_for(report, "ELF")
    require_field_contains(fields, "sections", ".text", fixture)
    if is_library:
        require_field_contains(fields, "dynamic exports", "hexforge_fixture_transform", fixture)
    else:
        require_field_populated(fields, "dynamic imports", fixture)
        require_field_contains(fields, "symbol tables", "hexforge_fixture_transform", fixture)
    print(
        f"Validated ELF content: {fixture.name} | "
        f"{'dynamic exports' if is_library else 'imports and symbols'}"
    )


def validate_macho_content(hexforge: Path, fixture: Path, is_library: bool) -> None:
    report = validate_structure(hexforge, fixture, "Mach-O")
    fields = fields_for(report, "Mach-O")
    require_field_contains(fields, "segments and sections", "__text", fixture)
    if is_library:
        require_field_contains(fields, "exports", "hexforge_fixture_transform", fixture)
    else:
        require_field_populated(fields, "linked dylibs", fixture)
    print(
        f"Validated Mach-O content: {fixture.name} | "
        f"{'named exports' if is_library else 'linked dylibs'}"
    )


def validate_pe_compiler_architecture(
    hexforge: Path,
    fixture: Path,
    expected_machine: str,
    expected_architecture: str,
) -> None:
    report = validate_structure(hexforge, fixture, "PE")
    pe_reports = [
        item for item in report.get("structures", []) if item.get("format") == "PE"
    ]
    if len(pe_reports) != 1:
        raise RuntimeError(
            f"{fixture.name}: expected exactly one PE structure report, got {len(pe_reports)}"
        )
    fields = pe_reports[0].get("fields", {})
    require_field_contains(fields, "machine", f"({expected_machine})", fixture)
    require_field_contains(fields, "sections", ".text", fixture)

    analysis = validate_disassembly(hexforge, fixture, "PE")
    if analysis.get("architecture") != expected_architecture:
        raise RuntimeError(
            f"{fixture.name}: expected {expected_architecture} disassembly, "
            f"received {analysis.get('architecture')!r}"
        )
    validate_self_comparison(hexforge, fixture)
    print(
        f"Validated compiler PE image: {fixture.name} | "
        f"{expected_machine} | {expected_architecture}"
    )


def validate_elf_compiler_object(
    hexforge: Path,
    fixture: Path,
    expected_machine: str,
    expected_byte_order: str,
    expected_class: str = "32-bit (ELF32)",
) -> None:
    report = validate_structure(hexforge, fixture, "ELF")
    elf_reports = [
        item for item in report.get("structures", []) if item.get("format") == "ELF"
    ]
    if len(elf_reports) != 1:
        raise RuntimeError(
            f"{fixture.name}: expected exactly one ELF structure report, got {len(elf_reports)}"
        )
    fields = elf_reports[0].get("fields", {})
    expected_fields = {
        "class": expected_class,
        "byte order": expected_byte_order,
    }
    for field, expected in expected_fields.items():
        if fields.get(field) != expected:
            raise RuntimeError(
                f"{fixture.name}: expected {field}={expected!r}, received {fields.get(field)!r}"
            )
    machine = fields.get("machine", "")
    if f"({expected_machine})" not in machine:
        raise RuntimeError(
            f"{fixture.name}: expected machine {expected_machine!r}, received {machine!r}"
        )
    file_type = fields.get("type", "")
    if "relocatable" not in file_type.lower():
        raise RuntimeError(
            f"{fixture.name}: expected an ELF relocatable object, received {file_type!r}"
        )
    section_headers = fields.get("section headers", "0 entries")
    try:
        section_count = int(section_headers.split(" entries", 1)[0])
    except (TypeError, ValueError) as error:
        raise RuntimeError(
            f"{fixture.name}: invalid section-header summary {section_headers!r}"
        ) from error
    if section_count < 2:
        raise RuntimeError(
            f"{fixture.name}: compiler-generated object has too few section headers ({section_count})"
        )
    require_field_contains(fields, "sections", ".text", fixture)
    relocations = fields.get("relocations", "0 relocation entries")
    try:
        relocation_count = int(relocations.split(" relocation", 1)[0])
    except (TypeError, ValueError) as error:
        raise RuntimeError(
            f"{fixture.name}: invalid relocation summary {relocations!r}"
        ) from error
    if relocation_count < 1:
        raise RuntimeError(
            f"{fixture.name}: expected compiler-generated relocation entries, got {relocations!r}"
        )
    print(
        f"Validated compiler ELF object: {fixture.name} | "
        f"{expected_class} | {expected_byte_order} | {expected_machine} | {section_count} sections"
    )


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
    validation = report.get("analysis_validation")
    if not isinstance(validation, dict):
        raise RuntimeError(
            f"{fixture.name}: disassembly JSON is missing D7 analysis_validation output"
        )
    if validation.get("methodology_version") != "d7-cross-layer-v1":
        raise RuntimeError(
            f"{fixture.name}: unexpected D7 validation methodology "
            f"{validation.get('methodology_version')!r}"
        )
    if validation.get("is_consistent") is not True:
        summary = validation.get("summary", {})
        findings = validation.get("findings", [])
        raise RuntimeError(
            f"{fixture.name}: D7 cross-layer validation failed: "
            f"{summary.get('errors', 'unknown')} errors; "
            f"{json.dumps(findings[:20], indent=2)}"
        )
    summary = validation.get("summary", {})
    if summary.get("checked_functions", 0) != report.get("function_count", 0):
        raise RuntimeError(
            f"{fixture.name}: D7 checked-function count does not match disassembly output"
        )
    if summary.get("checked_instructions", 0) != report.get("instruction_count", 0):
        raise RuntimeError(
            f"{fixture.name}: D7 checked-instruction count does not match disassembly output"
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


def extract_elf_text(fixture: Path, destination: Path) -> None:
    data = fixture.read_bytes()
    if data[:4] != b"\x7fELF" or len(data) < 52:
        raise RuntimeError(f"{fixture.name}: invalid or truncated ELF object")
    elf_class = data[4]
    endian_marker = data[5]
    if endian_marker not in (1, 2):
        raise RuntimeError(f"{fixture.name}: unsupported ELF byte order {endian_marker}")
    endian = "<" if endian_marker == 1 else ">"
    if elf_class == 1:
        shoff = struct.unpack_from(endian + "I", data, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 46)
        section_format = endian + "IIIIIIIIII"
    elif elf_class == 2:
        if len(data) < 64:
            raise RuntimeError(f"{fixture.name}: truncated ELF64 header")
        shoff = struct.unpack_from(endian + "Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 58)
        section_format = endian + "IIQQQQIIQQ"
    else:
        raise RuntimeError(f"{fixture.name}: unsupported ELF class {elf_class}")
    minimum_size = struct.calcsize(section_format)
    if shentsize < minimum_size or shnum == 0 or shstrndx >= shnum:
        raise RuntimeError(f"{fixture.name}: invalid section-header metadata")
    table_end = shoff + shentsize * shnum
    if table_end > len(data):
        raise RuntimeError(f"{fixture.name}: section-header table exceeds file bounds")
    sections = [
        struct.unpack_from(section_format, data, shoff + index * shentsize)
        for index in range(shnum)
    ]
    string_section = sections[shstrndx]
    strings_offset, strings_size = string_section[4], string_section[5]
    strings_end = strings_offset + strings_size
    if strings_end > len(data):
        raise RuntimeError(f"{fixture.name}: section-name table exceeds file bounds")
    strings = data[strings_offset:strings_end]
    for section in sections:
        name_offset, section_type, file_offset, size = (
            section[0], section[1], section[4], section[5]
        )
        if name_offset >= len(strings):
            continue
        name_end = strings.find(b"\x00", name_offset)
        if name_end < 0:
            continue
        name = strings[name_offset:name_end].decode("ascii", errors="replace")
        if name != ".text":
            continue
        if section_type == 8 or file_offset + size > len(data) or size == 0:
            raise RuntimeError(f"{fixture.name}: .text is empty, NOBITS, or out of bounds")
        destination.write_bytes(data[file_offset:file_offset + size])
        return
    raise RuntimeError(f"{fixture.name}: compiler object has no file-backed .text section")


def validate_compiler_architecture_disassembly(
    hexforge: Path,
    fixture: Path,
    architecture: str,
    expected_architecture: str,
    byte_order: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="hexforge-disasm-") as directory:
        raw_text = Path(directory) / "compiler-text.bin"
        extract_elf_text(fixture, raw_text)
        report = run_json(
            hexforge,
            [
                "disasm",
                str(raw_text),
                "--arch",
                architecture,
                "--endian",
                byte_order,
                "--base-address",
                "0x1000",
            ],
            f"compiler architecture disassembly {fixture.name}",
        )
    if report.get("format") != "raw" or report.get("architecture") != expected_architecture:
        raise RuntimeError(
            f"{fixture.name}: expected raw {expected_architecture} analysis, "
            f"received {report.get('format')!r}/{report.get('architecture')!r}"
        )
    if report.get("instruction_count", 0) < 1:
        raise RuntimeError(f"{fixture.name}: compiler-produced .text yielded no instructions")
    print(
        f"Validated compiler disassembly: {fixture.name} | {expected_architecture} | "
        f"{report['instruction_count']} instructions"
    )


def validate_native_decompilation(
    hexforge: Path,
    fixture: Path,
    expected_architecture: str | None = None,
) -> None:
    report = run_json(
        hexforge,
        ["decompile", str(fixture), "--engine", "native"],
        f"native decompilation {fixture.name}",
    )
    if report.get("command") != "decompile" or report.get("engine") != "native":
        raise RuntimeError(f"{fixture.name}: unexpected native decompilation report metadata")
    if report.get("complete") is not False:
        raise RuntimeError(f"{fixture.name}: decompiler must not claim complete source recovery")
    if expected_architecture and report.get("architecture") != expected_architecture:
        raise RuntimeError(
            f"{fixture.name}: native decompiler expected {expected_architecture}, "
            f"received {report.get('architecture')!r}"
        )
    functions = report.get("functions", [])
    target = next(
        (function for function in functions
         if function.get("name", "").lstrip("_").split("@", 1)[0] == "hexforge_fixture_transform"),
        None,
    )
    def has_lifted_semantics(function: dict) -> bool:
        return any(
            instruction.get("operation", {}).get("operation")
            in ("assign", "binary", "compare", "call")
            for block in function.get("llil", {}).get("blocks", [])
            for instruction in block.get("instructions", [])
        )

    if target is None:
        target = next((function for function in functions if has_lifted_semantics(function)), None)
    if target is None:
        raise RuntimeError(
            f"{fixture.name}: no compiler-generated function produced lifted native operations; "
            f"available names={[item.get('name') for item in functions]!r}"
        )
    for stage in ("llil", "mlil", "hlil"):
        if not isinstance(target.get(stage), dict):
            raise RuntimeError(f"{fixture.name}: decompilation omitted {stage.upper()}")
        if not target[stage].get("blocks"):
            raise RuntimeError(f"{fixture.name}: {stage.upper()} contains no blocks")
    pseudocode = target.get("pseudocode", "")
    if not pseudocode.strip() or target.get("name", "") not in pseudocode:
        raise RuntimeError(f"{fixture.name}: pseudocode omitted the selected compiler function")
    operations = [
        instruction.get("operation", {}).get("operation")
        for block in target["llil"]["blocks"]
        for instruction in block.get("instructions", [])
    ]
    if not any(operation in ("assign", "binary", "compare", "call") for operation in operations):
        raise RuntimeError(f"{fixture.name}: no native semantic operations were lifted")
    print(
        f"Validated native decompilation: {fixture.name} | "
        f"{len(functions)} functions | {len(operations)} LLIL instructions"
    )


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
        if os.name == "nt":
            validate_pe_content(hexforge, executable, is_library=False)
        elif sys.platform == "darwin":
            validate_macho_content(hexforge, executable, is_library=False)
        else:
            validate_elf_content(hexforge, executable, is_library=False)
        validate_disassembly(hexforge, executable, expected_format)
        validate_native_decompilation(hexforge, executable)
        validate_self_comparison(hexforge, executable)
        validate_surface(hexforge, executable, expected_format)

        library_extension = ".dll" if os.name == "nt" else ".dylib" if sys.platform == "darwin" else ".so"
        library = temporary_root / f"hexforge-native-library{library_extension}"
        if not library.is_file():
            raise RuntimeError(f"native shared-library fixture not found: {library}")
        if os.name == "nt":
            validate_pe_content(hexforge, library, is_library=True)
        elif sys.platform == "darwin":
            validate_macho_content(hexforge, library, is_library=True)
        else:
            validate_elf_content(hexforge, library, is_library=True)
        validate_surface(hexforge, library, expected_format)

        if os.name == "nt":
            pe32 = temporary_root / "hexforge-native-fixture-x86.exe"
            if not pe32.is_file():
                raise RuntimeError(f"native PE32 fixture not found: {pe32}")
            validate_structure(hexforge, pe32, "PE")
            pe32_analysis = validate_disassembly(hexforge, pe32, "PE")
            if pe32_analysis.get("architecture") != "x86-32":
                raise RuntimeError(
                    f"{pe32.name}: expected x86-32 disassembly, "
                    f"received {pe32_analysis.get('architecture')!r}"
                )
            validate_native_decompilation(hexforge, pe32)

        if sys.platform == "linux":
            pe_architecture_fixtures = (
                ("hexforge-pe-arm.exe", "ARMNT (Thumb-2)", "Thumb"),
                ("hexforge-pe-arm64.exe", "ARM64", "AArch64"),
            )
            for filename, machine, architecture in pe_architecture_fixtures:
                fixture = temporary_root / filename
                if not fixture.is_file():
                    raise RuntimeError(f"cross-architecture PE fixture not found: {fixture}")
                validate_pe_compiler_architecture(
                    hexforge, fixture, machine, architecture
                )
                if architecture == "AArch64":
                    validate_native_decompilation(hexforge, fixture, "AArch64")

            elf_fixtures = (
                ("hexforge-elf32-i386.o", "x86", "little-endian", "32-bit (ELF32)", "x86-32", "x86-32"),
                ("hexforge-elf32-mipsel.o", "MIPS", "little-endian", "32-bit (ELF32)", "mips32", "MIPS32"),
                ("hexforge-elf32-powerpc.o", "PowerPC", "big-endian", "32-bit (ELF32)", "powerpc32", "PowerPC32"),
                ("hexforge-elf32-arm.o", "ARM", "little-endian", "32-bit (ELF32)", "arm", "ARM"),
                ("hexforge-elf64-mipsel.o", "MIPS", "little-endian", "64-bit (ELF64)", "mips64", "MIPS64"),
                ("hexforge-elf64-powerpc.o", "PowerPC64", "big-endian", "64-bit (ELF64)", "powerpc64", "PowerPC64"),
                ("hexforge-elf64-riscv.o", "RISC-V", "little-endian", "64-bit (ELF64)", "riscv64", "RISC-V64"),
                ("hexforge-elf64-aarch64.o", "AArch64", "little-endian", "64-bit (ELF64)", "aarch64", "AArch64"),
            )
            for filename, machine, byte_order, elf_class, architecture, expected_architecture in elf_fixtures:
                object_file = temporary_root / filename
                if not object_file.is_file():
                    raise RuntimeError(f"cross-architecture ELF fixture not found: {object_file}")
                validate_elf_compiler_object(
                    hexforge, object_file, machine, byte_order, elf_class
                )
                validate_compiler_architecture_disassembly(
                    hexforge, object_file, architecture, expected_architecture,
                    "little" if byte_order == "little-endian" else "big"
                )
                if architecture == "aarch64":
                    linked_elf = temporary_root / "hexforge-elf64-aarch64-fixture"
                    if not linked_elf.is_file():
                        raise RuntimeError(f"linked AArch64 ELF fixture not found: {linked_elf}")
                    validate_native_decompilation(hexforge, linked_elf, "AArch64")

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
