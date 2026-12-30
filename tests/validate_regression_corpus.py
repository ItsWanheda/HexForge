#!/usr/bin/env python3
"""Build and evaluate the D9.8 source-labelled regression corpus.

Fixtures are compiled and inspected statically. The runner never executes a
fixture binary; labels are validated from the checked-in source manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_compiler_diversity import (  # noqa: E402
    build_command,
    compiler_kind,
    compiler_target,
    compiler_version,
    discover_compilers,
    json_command,
)


SCHEMA_VERSION = 1
CALL_EDGE_KINDS = {"call", "tail_call", "import"}
SYMBOL_RE = re.compile(r"^[A-Za-z?$][A-Za-z0-9_?$.$@]*$")


class CorpusError(ValueError):
    """Invalid corpus manifest or inconsistent source labels."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_symbol_name(value: str) -> str:
    """Normalize common C symbol decoration without fuzzy matching."""
    name = value.strip()
    if "@" in name and not name.startswith("?"):
        name = name.split("@", 1)[0]
    while name.startswith("_"):
        name = name[1:]
    return name


def _is_symbol(value: object) -> bool:
    return isinstance(value, str) and bool(SYMBOL_RE.fullmatch(value))


def _repo_file(repo_root: Path, relative: object, field: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise CorpusError(f"{field} must be a non-empty POSIX relative path")
    candidate = Path(relative)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise CorpusError(f"{field} must not be absolute or contain traversal components")
    resolved_root = repo_root.resolve()
    candidate_path = (resolved_root / candidate).resolve()
    try:
        candidate_path.relative_to(resolved_root)
    except ValueError as error:
        raise CorpusError(f"{field} resolves outside the repository") from error
    probe = resolved_root
    for part in candidate.parts:
        probe = probe / part
        if probe.is_symlink():
            raise CorpusError(f"{field} must not reference a symbolic link")
    if not candidate_path.is_file():
        raise CorpusError(f"{field} does not identify an existing regular file: {relative}")
    return candidate_path


def validate_fixture(repo_root: Path, fixture: object, index: int) -> dict[str, Any]:
    if not isinstance(fixture, dict):
        raise CorpusError(f"fixtures[{index}] must be an object")
    fixture_id = fixture.get("id")
    if not isinstance(fixture_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,95}", fixture_id):
        raise CorpusError(f"fixtures[{index}].id is missing or invalid")

    source = _repo_file(repo_root, fixture.get("source"), f"{fixture_id}.source")
    expected_hash = fixture.get("source_sha256")
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise CorpusError(f"{fixture_id}.source_sha256 must be a lowercase SHA-256 digest")
    actual_hash = sha256_file(source)
    if actual_hash != expected_hash:
        raise CorpusError(
            f"{fixture_id}: source SHA-256 mismatch: expected {expected_hash}, found {actual_hash}"
        )

    if fixture.get("language") not in {"c"}:
        raise CorpusError(f"{fixture_id}: unsupported or missing language")
    if not isinstance(fixture.get("language_standard"), str) or not fixture["language_standard"]:
        raise CorpusError(f"{fixture_id}: language_standard is required")
    if fixture.get("architecture") not in {"compiler-native"}:
        raise CorpusError(f"{fixture_id}: architecture must be 'compiler-native'")
    if fixture.get("optimization") != "O0" or fixture.get("lto") is not False:
        raise CorpusError(f"{fixture_id}: source labels are defined for O0 without LTO only")

    labels = fixture.get("labels")
    if not isinstance(labels, dict):
        raise CorpusError(f"{fixture_id}.labels must be an object")
    functions = labels.get("functions")
    if not isinstance(functions, list) or not functions:
        raise CorpusError(f"{fixture_id}.labels.functions must be a non-empty array")
    if any(not _is_symbol(item) for item in functions):
        raise CorpusError(f"{fixture_id}: function labels must be valid symbol names")
    normalized_functions = [normalize_symbol_name(item) for item in functions]
    if len(normalized_functions) != len(set(normalized_functions)):
        raise CorpusError(f"{fixture_id}: duplicate function labels after symbol normalization")
    function_names = set(normalized_functions)

    call_edges = labels.get("call_edges")
    if not isinstance(call_edges, list):
        raise CorpusError(f"{fixture_id}.labels.call_edges must be an array")
    expected_edge_keys: set[tuple[str, str]] = set()
    for edge_index, edge in enumerate(call_edges):
        if not isinstance(edge, dict):
            raise CorpusError(f"{fixture_id}: call_edges[{edge_index}] must be an object")
        source_name, target_name = edge.get("from"), edge.get("to")
        if not _is_symbol(source_name) or not _is_symbol(target_name):
            raise CorpusError(f"{fixture_id}: call_edges[{edge_index}] has invalid endpoints")
        source_name = normalize_symbol_name(source_name)
        target_name = normalize_symbol_name(target_name)
        if source_name not in function_names or target_name not in function_names:
            raise CorpusError(f"{fixture_id}: call edge endpoint is not in the function label set")
        key = (source_name, target_name)
        if key in expected_edge_keys:
            raise CorpusError(f"{fixture_id}: duplicate expected call edge {key!r}")
        expected_edge_keys.add(key)
        accepted = edge.get("accepted_kinds")
        if (
            not isinstance(accepted, list)
            or not accepted
            or any(not isinstance(kind, str) or kind not in {"call", "tail_call"} for kind in accepted)
            or len(accepted) != len(set(accepted))
        ):
            raise CorpusError(f"{fixture_id}: call edge accepted_kinds must contain call/tail_call")

    closed_sources = labels.get("closed_world_call_sources")
    if not isinstance(closed_sources, list) or any(
        not _is_symbol(item) or normalize_symbol_name(item) not in function_names
        for item in closed_sources
    ):
        raise CorpusError(f"{fixture_id}: closed_world_call_sources contains an unknown function")
    closed_sources = [normalize_symbol_name(item) for item in closed_sources]
    if len(closed_sources) != len(set(closed_sources)):
        raise CorpusError(f"{fixture_id}: duplicate closed-world call source")
    for source_name in closed_sources:
        if not any(source == source_name for source, _ in expected_edge_keys):
            raise CorpusError(
                f"{fixture_id}: closed-world source {source_name!r} has no expected call edge"
            )

    data_symbols = labels.get("data_symbols")
    if not isinstance(data_symbols, list) or any(not _is_symbol(item) for item in data_symbols):
        raise CorpusError(f"{fixture_id}.labels.data_symbols must be an array of symbol names")
    normalized_data = [normalize_symbol_name(item) for item in data_symbols]
    if len(normalized_data) != len(set(normalized_data)):
        raise CorpusError(f"{fixture_id}: duplicate data-symbol labels")

    byte_strings = labels.get("byte_strings")
    if not isinstance(byte_strings, list) or any(
        not isinstance(item, str) or not item for item in byte_strings
    ):
        raise CorpusError(f"{fixture_id}.labels.byte_strings must be non-empty strings")
    if len(byte_strings) != len(set(byte_strings)):
        raise CorpusError(f"{fixture_id}: duplicate byte-string labels")

    for section in ("ground_truth",):
        if not isinstance(fixture.get(section), dict) or not fixture[section]:
            raise CorpusError(f"{fixture_id}.{section} must document label provenance")
    for section in ("exclusions", "ambiguities"):
        if not isinstance(fixture.get(section), list):
            raise CorpusError(f"{fixture_id}.{section} must be an array")

    validated = dict(fixture)
    validated["_source_path"] = source
    validated["_normalized_functions"] = normalized_functions
    validated["_normalized_data_symbols"] = normalized_data
    validated["_normalized_closed_sources"] = closed_sources
    return validated


def load_manifest(repo_root: Path, manifest_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        raw = manifest_path.read_bytes()
        document = json.loads(raw)
    except OSError as error:
        raise CorpusError(f"cannot read corpus manifest: {error}") from error
    except json.JSONDecodeError as error:
        raise CorpusError(f"invalid corpus manifest JSON: {error}") from error
    if not isinstance(document, dict):
        raise CorpusError("corpus manifest root must be an object")
    if type(document.get("schema_version")) is not int or document["schema_version"] != SCHEMA_VERSION:
        raise CorpusError(f"unsupported corpus manifest schema_version; expected {SCHEMA_VERSION}")
    if not isinstance(document.get("corpus_id"), str) or not document["corpus_id"]:
        raise CorpusError("corpus_id is required")
    fixtures_raw = document.get("fixtures")
    if not isinstance(fixtures_raw, list) or not fixtures_raw:
        raise CorpusError("fixtures must be a non-empty array")

    fixtures: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, fixture in enumerate(fixtures_raw):
        validated = validate_fixture(repo_root, fixture, index)
        fixture_id = validated["id"]
        if fixture_id in seen_ids:
            raise CorpusError(f"duplicate fixture id: {fixture_id}")
        seen_ids.add(fixture_id)
        fixtures.append(validated)

    unsupported = document.get("unsupported_configurations", [])
    if not isinstance(unsupported, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("configuration"), str)
        or not isinstance(item.get("reason"), str)
        for item in unsupported
    ):
        raise CorpusError("unsupported_configurations must contain configuration/reason objects")

    metadata = {
        "schema_version": SCHEMA_VERSION,
        "corpus_id": document["corpus_id"],
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "fixture_count": len(fixtures),
        "unsupported_configurations": unsupported,
    }
    return metadata, fixtures


def evaluate_labels(
    analysis: dict[str, Any],
    fixture: dict[str, Any],
    binary_path: Path,
) -> dict[str, Any]:
    functions = analysis.get("functions")
    if not isinstance(functions, list):
        raise CorpusError(f"{fixture['id']}: disassembly report has no function inventory")
    xrefs = analysis.get("cross_reference_analysis")
    if not isinstance(xrefs, dict) or not isinstance(xrefs.get("nodes"), list) or not isinstance(xrefs.get("edges"), list):
        raise CorpusError(f"{fixture['id']}: disassembly report has no usable cross-reference graph")

    function_records: dict[str, list[dict[str, Any]]] = {}
    address_to_name: dict[int, str] = {}
    for record in functions:
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            continue
        normalized = normalize_symbol_name(record["name"])
        function_records.setdefault(normalized, []).append(record)
        address = record.get("address")
        if type(address) is int and address >= 0:
            address_to_name[address] = normalized

    expected_functions = fixture["_normalized_functions"]
    duplicate_functions = [
        name for name in expected_functions if len(function_records.get(name, [])) > 1
    ]
    function_addresses: dict[str, int] = {}
    invalid_function_addresses: list[str] = []
    for name in expected_functions:
        if not function_records.get(name):
            continue
        addresses = {
            item.get("address") for item in function_records[name]
            if type(item.get("address")) is int and item["address"] >= 0
        }
        if len(addresses) == 1:
            function_addresses[name] = next(iter(addresses))
        else:
            invalid_function_addresses.append(name)
    recovered_functions = [name for name in expected_functions if name in function_addresses]
    missing_functions = [name for name in expected_functions if name not in function_addresses]

    if not isinstance(xrefs.get("truncated"), bool):
        raise CorpusError(f"{fixture['id']}: cross-reference truncation state is missing or invalid")
    truncated = xrefs["truncated"]
    expected_edges = fixture["labels"]["call_edges"]
    closed_sources = set(fixture["_normalized_closed_sources"])
    accepted_by_pair: dict[tuple[str, str], set[str]] = {}
    for edge in expected_edges:
        source_name = normalize_symbol_name(edge["from"])
        target_name = normalize_symbol_name(edge["to"])
        accepted_by_pair[(source_name, target_name)] = set(edge["accepted_kinds"])

    observed_by_source: dict[str, dict[str, set[str]]] = {}
    for edge in xrefs["edges"]:
        if (
            not isinstance(edge, dict)
            or not isinstance(edge.get("kind"), str)
            or edge["kind"] not in CALL_EDGE_KINDS
        ):
            continue
        target = edge.get("to")
        if type(target) is not int:
            continue
        target_name = address_to_name.get(target, f"0x{target:x}")
        owners = edge.get("source_functions")
        if not isinstance(owners, list):
            continue
        for owner in owners:
            if type(owner) is not int or owner < 0:
                continue
            source_name = address_to_name.get(owner)
            if source_name in closed_sources:
                observed_by_source.setdefault(source_name, {}).setdefault(target_name, set()).add(
                    edge["kind"]
                )

    true_positives: list[dict[str, str]] = []
    false_negatives: list[dict[str, str]] = []
    for edge in expected_edges:
        source_name = normalize_symbol_name(edge["from"])
        target_name = normalize_symbol_name(edge["to"])
        if source_name not in function_addresses or target_name not in function_addresses:
            continue
        observed_kinds = observed_by_source.get(source_name, {}).get(target_name, set())
        accepted = accepted_by_pair[(source_name, target_name)]
        if observed_kinds & accepted:
            true_positives.append({"from": source_name, "to": target_name})
        elif not truncated:
            false_negatives.append({"from": source_name, "to": target_name})

    expected_pairs = {
        (normalize_symbol_name(edge["from"]), normalize_symbol_name(edge["to"]))
        for edge in expected_edges
    }
    false_positives: list[dict[str, str]] = []
    for source_name in closed_sources:
        for target_name in observed_by_source.get(source_name, {}):
            if (source_name, target_name) not in expected_pairs:
                false_positives.append({"from": source_name, "to": target_name})

    scored_edges = not truncated and all(
        source in function_addresses and target in function_addresses
        for source, target in expected_pairs
    )
    edge_tp = len(true_positives)
    edge_fp = len(false_positives)
    edge_fn = len(false_negatives)
    edge_precision = (
        edge_tp / (edge_tp + edge_fp)
        if scored_edges and edge_tp + edge_fp else None
    )
    edge_recall = (
        edge_tp / (edge_tp + edge_fn)
        if scored_edges and edge_tp + edge_fn else None
    )

    node_by_name: dict[str, list[dict[str, Any]]] = {}
    for node in xrefs["nodes"]:
        if isinstance(node, dict) and isinstance(node.get("name"), str):
            normalized = normalize_symbol_name(node["name"])
            node_by_name.setdefault(normalized, []).append(node)
    expected_data = fixture["_normalized_data_symbols"]
    recovered_data = [name for name in expected_data if node_by_name.get(name)]
    missing_data = [name for name in expected_data if not node_by_name.get(name)]

    try:
        binary = binary_path.read_bytes()
    except OSError as error:
        raise CorpusError(f"cannot read built binary for byte-label check: {error}") from error
    string_results = [
        {
            "label": value,
            "present": value.encode("utf-8") + b"\x00" in binary,
        }
        for value in fixture["labels"]["byte_strings"]
    ]
    missing_strings = [item["label"] for item in string_results if not item["present"]]

    d7 = analysis.get("analysis_validation")
    d7_consistent = (
        isinstance(d7, dict)
        and d7.get("methodology_version") == "d7-cross-layer-v1"
        and d7.get("is_consistent") is True
    )

    label_errors = []
    if missing_functions:
        label_errors.append("missing required function symbols")
    if duplicate_functions:
        label_errors.append("duplicate recovered function symbols")
    if invalid_function_addresses:
        label_errors.append("required function symbols have missing or invalid entry addresses")
    if false_positives:
        label_errors.append("unexpected direct call edges in a closed-world source function")
    if false_negatives:
        label_errors.append("missing independently labelled direct call edges")
    if missing_data and not truncated:
        label_errors.append("missing required data-symbol nodes")
    if missing_strings:
        label_errors.append("missing source-labelled byte strings")
    if not d7_consistent:
        label_errors.append("D7 cross-layer validation is absent or inconsistent")

    incomplete_reasons = []
    if truncated:
        incomplete_reasons.append("cross-reference graph is explicitly truncated")
    if any(
        source not in function_addresses or target not in function_addresses
        for source, target in expected_pairs
    ):
        incomplete_reasons.append("one or more call-edge endpoints were not recovered as named functions")
    if missing_data and truncated:
        incomplete_reasons.append("data-symbol coverage is unknown because the xref graph is truncated")

    status = "failed" if label_errors else ("incomplete" if incomplete_reasons else "passed")
    return {
        "status": status,
        "label_errors": label_errors,
        "incomplete_reasons": incomplete_reasons,
        "function_symbols": {
            "expected": len(expected_functions),
            "true_positives": len(recovered_functions),
            "false_negatives": missing_functions,
            "duplicate_recoveries": duplicate_functions,
            "invalid_entry_addresses": invalid_function_addresses,
            "recall": len(recovered_functions) / len(expected_functions) if expected_functions else None,
            "precision": None,
            "precision_note": "The source label set is not a closed-world inventory of every compiler/runtime function in the executable.",
        },
        "call_edges": {
            "expected": len(expected_edges),
            "true_positives": true_positives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "precision": edge_precision,
            "recall": edge_recall,
            "scored": scored_edges,
            "closed_world_sources": sorted(closed_sources),
            "truncated": truncated,
        },
        "data_symbols": {
            "expected": len(expected_data),
            "recovered_nodes": recovered_data,
            "missing_nodes": missing_data,
            "recall": len(recovered_data) / len(expected_data) if expected_data else None,
            "precision": None,
            "precision_note": "The manifest labels expected source objects but does not claim a closed-world inventory of all data nodes.",
        },
        "byte_strings": {
            "expected": len(string_results),
            "results": string_results,
            "missing": missing_strings,
        },
        "d7": {
            "methodology_version": d7.get("methodology_version") if isinstance(d7, dict) else None,
            "is_consistent": d7_consistent,
        },
    }


def run_corpus(
    repo_root: Path,
    hexforge: Path,
    compilers: list[list[str]],
    fixtures: list[dict[str, Any]],
    output_dir: Path,
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for compiler_index, compiler in enumerate(compilers, start=1):
        kind = compiler_kind(compiler)
        version = compiler_version(compiler, kind)
        target = compiler_target(compiler, kind)
        compiler_label = Path(compiler[0]).stem.lower().replace(" ", "-")
        for fixture in fixtures:
            binary_name = f"d98-{compiler_index}-{compiler_label}-{fixture['id']}"
            binary = output_dir / binary_name
            if sys.platform == "win32":
                binary = binary.with_suffix(".exe")
            record: dict[str, Any] = {
                "fixture_id": fixture["id"],
                "compiler": compiler[0],
                "compiler_kind": kind,
                "compiler_version": version,
                "compiler_target": target,
                "optimization": fixture["optimization"],
                "lto": fixture["lto"],
                "source": fixture["source"],
                "source_sha256": fixture["source_sha256"],
                "build_command": None,
                "binary": str(binary),
            }
            try:
                command = build_command(
                    compiler, kind, fixture["_source_path"], binary,
                    fixture["optimization"], fixture["lto"],
                )
                record["build_command"] = command
                source_argument = str(fixture["_source_path"])
                standard_flag = "/std:c11" if kind in {"msvc", "clang-cl"} else "-std=c11"
                command.insert(command.index(source_argument), standard_flag)
                built = subprocess.run(
                    command, capture_output=True, text=True, check=False, timeout=120
                )
                if built.returncode != 0:
                    raise RuntimeError(
                        f"compiler exited {built.returncode}: "
                        f"{(built.stderr or built.stdout).strip()[-6000:]}"
                    )
                if not binary.is_file() or binary.stat().st_size == 0:
                    raise RuntimeError("compiler produced no non-empty executable")
                record["compiler_output"] = (built.stdout + built.stderr)[-6000:]
                record["binary_sha256"] = sha256_file(binary)
                analysis = json_command(hexforge, ["disasm", str(binary)], f"D9.8 disasm {binary.name}")
                if analysis.get("format") not in {"ELF", "PE", "Mach-O"}:
                    raise CorpusError(
                        f"{binary.name}: unsupported executable format {analysis.get('format')!r}"
                    )
                if not isinstance(analysis.get("architecture"), str) or not analysis["architecture"]:
                    raise CorpusError(f"{binary.name}: disassembly omitted architecture metadata")
                record["format"] = analysis.get("format")
                record["architecture"] = analysis.get("architecture")
                record["function_count"] = analysis.get("function_count")
                record["instruction_count"] = analysis.get("instruction_count")
                record["labels"] = evaluate_labels(analysis, fixture, binary)
                record["status"] = record["labels"]["status"]
            except (
                OSError, RuntimeError, CorpusError, KeyError, TypeError, IndexError,
                subprocess.TimeoutExpired,
            ) as error:
                record["status"] = "failed"
                record["error"] = str(error)
            records.append(record)

    statuses = [item["status"] for item in records]
    return {
        "schema_version": 1,
        "methodology": "d9.8-independent-source-labels-v1",
        "records": records,
        "summary": {
            "fixture_compiler_runs": len(records),
            "passed": statuses.count("passed"),
            "incomplete": statuses.count("incomplete"),
            "failed": statuses.count("failed"),
            "compiler_count": len(compilers),
            "fixture_count": len(fixtures),
        },
        "interpretation": (
            "Function and data-symbol precision are not reported because the labelled source inventory "
            "is not closed-world for the complete executable. Call-edge precision is reported only for "
            "explicitly closed-world source functions. Truncated xref inventories do not produce false "
            "negative claims. Binaries are analyzed statically and never executed."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hexforge", type=Path, help="HexForge executable path")
    parser.add_argument("--compiler", action="append", default=[], help="compiler command; repeat to select multiple")
    parser.add_argument("--manifest", type=Path, help="corpus manifest (defaults to tests/fixtures/regression_corpus.json)")
    parser.add_argument("--output-dir", type=Path, help="retain binaries and regression-corpus.json")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    manifest_path = (args.manifest or repo_root / "tests" / "fixtures" / "regression_corpus.json").resolve()
    executable_name = "hexforge.exe" if sys.platform == "win32" else "hexforge"
    hexforge = (args.hexforge or repo_root / "target" / "release" / executable_name).resolve()
    try:
        metadata, fixtures = load_manifest(repo_root, manifest_path)
    except CorpusError as error:
        print(f"Invalid D9.8 corpus: {error}", file=sys.stderr)
        return 2
    if not hexforge.is_file():
        print(f"HexForge executable not found: {hexforge}", file=sys.stderr)
        return 2
    try:
        compilers = discover_compilers(args.compiler)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Compiler discovery failed: {error}", file=sys.stderr)
        return 2
    if not compilers:
        print("No usable C compiler found; pass --compiler explicitly.", file=sys.stderr)
        return 2

    temporary = None
    if args.output_dir:
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
    else:
        temporary = tempfile.TemporaryDirectory(prefix="hexforge-d98-corpus-")
        output_dir = Path(temporary.name)

    report = run_corpus(repo_root, hexforge, compilers, fixtures, output_dir)
    report["corpus"] = metadata
    if args.output_dir:
        report_path = output_dir / "regression-corpus.json"
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    failed = report["summary"]["failed"]
    incomplete = report["summary"]["incomplete"]
    if temporary is not None:
        temporary.cleanup()
    if failed:
        return 1
    if incomplete:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
