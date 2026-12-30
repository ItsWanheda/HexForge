#!/usr/bin/env python3
"""D9.9 reproducible performance, scaling, and resource-behavior harness.

Only deterministic synthetic raw inputs are analyzed. HexForge is invoked as a
subprocess; fixture bytes are never executed. psutil is optional and memory
sampling is explicitly marked unavailable when it is not installed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


METHODOLOGY = "d9.9-performance-resource-v1"
DEFAULT_SIZES = (4096, 65536, 1048576, 4194304)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def summarize(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"sample_count": 0, "median_seconds": None, "p95_seconds": None,
                "min_seconds": None, "max_seconds": None, "stdev_seconds": None}
    return {
        "sample_count": len(samples),
        "median_seconds": statistics.median(samples),
        "p95_seconds": percentile(samples, 0.95),
        "min_seconds": min(samples),
        "max_seconds": max(samples),
        "stdev_seconds": statistics.stdev(samples) if len(samples) > 1 else 0.0,
    }


def memory_sampler(process: subprocess.Popen[Any]) -> tuple[Any, str]:
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        return None, "unavailable: install psutil for sampled child RSS"
    try:
        child = psutil.Process(process.pid)
        return child, "sampled_process_rss"
    except (psutil.Error, OSError):
        return None, "unavailable: process exited before sampling"


def json_shape_metrics(output: str) -> dict[str, Any] | None:
    try:
        document = json.loads(output)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict):
        return None
    functions = document.get("functions")
    xrefs = document.get("cross_reference_analysis")
    call_graph = document.get("call_graph")
    block_count = instruction_count = None
    if isinstance(functions, list):
        block_count = 0
        instruction_count = 0
        for function in functions:
            if not isinstance(function, dict):
                continue
            blocks = function.get("blocks")
            if not isinstance(blocks, list):
                continue
            block_count += len(blocks)
            for block in blocks:
                if isinstance(block, dict) and isinstance(block.get("instructions"), list):
                    instruction_count += len(block["instructions"])
    return {
        "function_count": document.get("function_count", len(functions) if isinstance(functions, list) else None),
        "block_count": document.get("block_count", block_count),
        "instruction_count": document.get("instruction_count", instruction_count),
        "xref_node_count": xrefs.get("node_count") if isinstance(xrefs, dict) else None,
        "xref_edge_count": xrefs.get("edge_count") if isinstance(xrefs, dict) else None,
        "call_graph_node_count": call_graph.get("node_count") if isinstance(call_graph, dict) else None,
        "call_graph_edge_count": call_graph.get("edge_count") if isinstance(call_graph, dict) else None,
    }

def run_once(command: list[str], timeout: float, sample_memory: bool) -> dict[str, Any]:
    started = time.perf_counter()
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        try:
            process = subprocess.Popen(command, stdout=stdout_file, stderr=stderr_file)
        except OSError as error:
            return {"status": "launch_failed", "error": str(error),
                    "elapsed_seconds": time.perf_counter() - started,
                    "peak_rss_bytes": None, "memory_measurement": "unavailable"}
        sampler, memory_method = memory_sampler(process) if sample_memory else (
            None, "not_requested"
        )
        peak_rss = None
        timed_out = False
        while process.poll() is None:
            if sampler is not None:
                try:
                    peak_rss = max(peak_rss or 0, sampler.memory_info().rss)
                except Exception:
                    pass
            if time.perf_counter() - started > timeout:
                timed_out = True
                process.kill()
                break
            time.sleep(0.01)
        process.wait()
        elapsed = time.perf_counter() - started
        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout = stdout_file.read().decode("utf-8", errors="replace")
        stderr = stderr_file.read().decode("utf-8", errors="replace")
        status = "timeout" if timed_out else (
            "passed" if process.returncode == 0 else "command_failed"
        )
        return {
            "status": status,
            "return_code": process.returncode,
            "elapsed_seconds": elapsed,
            "stdout_tail": stdout[-2000:],
            "stderr_tail": stderr[-2000:],
            "analysis_shape": json_shape_metrics(stdout),
            "peak_rss_bytes": peak_rss,
            "memory_measurement": memory_method,
        }

def make_raw_fixture(path: Path, size: int, pattern: str) -> None:
    if size < 1:
        raise ValueError("fixture size must be positive")
    if pattern == "nop-ret":
        # x86-64 NOP stream with a terminating RET; explicit entry is supplied.
        data = b"\x90" * max(0, size - 1) + b"\xc3"
    elif pattern == "mixed":
        unit = b"\x90\x90\x48\x31\xc0\x48\xff\xc0\x75\xf6"
        data = (unit * ((size + len(unit) - 1) // len(unit)))[:size]
    elif pattern == "malformed":
        data = b"\x00\xff\x7f\x01" * ((size + 3) // 4)
        data = data[:size]
    else:
        raise ValueError(f"unknown fixture pattern: {pattern}")
    path.write_bytes(data)


def workload_commands(hexforge: Path, fixture: Path, pattern: str,
                      max_instructions: int) -> list[tuple[str, list[str]]]:
    binary = str(hexforge)
    file = str(fixture)
    if pattern == "malformed":
        return [
            ("malformed_structure", [binary, "structure", file, "--json"]),
            ("malformed_disasm", [binary, "disasm", file, "--arch", "x86-64",
                                  "--base-address", "0x1000", "--entry", "0x1000", "--max-instructions",
                                  str(max_instructions), "--json"]),
        ]
    return [
        ("streaming_stats", [binary, "stats", file, "--json"]),
        ("streaming_checksum", [binary, "checksum", file, "--json"]),
        ("strings_scan", [binary, "strings", file, "--max-strings", "64", "--json"]),
        ("raw_disassembly", [binary, "disasm", file, "--arch", "x86-64",
                             "--base-address", "0x1000", "--entry", "0x1000", "--max-instructions",
                             str(max_instructions), "--max-blocks", "8192", "--json"]),
    ]


def run_benchmarks(hexforge: Path, output_dir: Path, sizes: tuple[int, ...],
                   repeats: int, warmups: int, timeout: float,
                   max_instructions: int, sample_memory: bool) -> dict[str, Any]:
    executable_hash = sha256_file(hexforge)
    records: list[dict[str, Any]] = []
    for size in sizes:
        for pattern in ("nop-ret", "mixed", "malformed"):
            fixture = output_dir / f"{pattern}-{size}.bin"
            make_raw_fixture(fixture, size, pattern)
            fixture_hash = sha256_file(fixture)
            for workload, command in workload_commands(
                hexforge, fixture, pattern, max_instructions
            ):
                warmup_results = [run_once(command, timeout, False) for _ in range(warmups)]
                samples = [run_once(command, timeout, sample_memory) for _ in range(repeats)]
                successful = [item for item in samples if item["status"] == "passed"]
                timings = [item["elapsed_seconds"] for item in successful]
                summary = summarize(timings)
                throughput = (
                    size / summary["median_seconds"]
                    if summary["median_seconds"] and workload in {
                        "streaming_stats", "streaming_checksum", "strings_scan"
                    } else None
                )
                peak_values = [
                    item["peak_rss_bytes"] for item in successful
                    if isinstance(item.get("peak_rss_bytes"), int)
                ]
                statuses = [item["status"] for item in samples]
                records.append({
                    "fixture": fixture.name,
                    "fixture_sha256": fixture_hash,
                    "input_bytes": size,
                    "pattern": pattern,
                    "workload": workload,
                    "command": command,
                    "warmups": warmup_results,
                    "samples": samples,
                    "timing": summary,
                    "throughput_bytes_per_second": throughput,
                    "peak_sampled_rss_bytes": max(peak_values) if peak_values else None,
                    "memory_measurement": (
                        "sampled_process_rss" if peak_values else
                        ("unavailable" if sample_memory else "not_requested")
                    ),
                    "status": (
                        "passed" if len(successful) == repeats else
                        ("timeout" if "timeout" in statuses else "failed")
                    ),
                })
    scaling: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in records:
        groups.setdefault((item["pattern"], item["workload"]), []).append(item)
    for (pattern, workload), items in sorted(groups.items()):
        ordered = sorted(items, key=lambda item: item["input_bytes"])
        points = []
        previous = None
        for item in ordered:
            median = item["timing"]["median_seconds"]
            point = {
                "input_bytes": item["input_bytes"],
                "median_seconds": median,
                "throughput_bytes_per_second": item["throughput_bytes_per_second"],
            }
            if previous is not None and median is not None and previous["median_seconds"]:
                point["input_size_ratio"] = item["input_bytes"] / previous["input_bytes"]
                point["latency_ratio"] = median / previous["median_seconds"]
            points.append(point)
            previous = item
        scaling.append({"pattern": pattern, "workload": workload, "points": points})

    return {
        "schema_version": 1,
        "methodology": METHODOLOGY,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "hexforge_path": str(hexforge),
            "hexforge_sha256": executable_hash,
        },
        "configuration": {
            "sizes_bytes": list(sizes), "repeats": repeats, "warmups": warmups,
            "timeout_seconds": timeout, "max_instructions": max_instructions,
            "memory_sampling_requested": sample_memory,
        },
        "records": records,
        "scaling": scaling,
        "summary": {
            "workload_count": len(records),
            "passed": sum(item["status"] == "passed" for item in records),
            "failed": sum(item["status"] == "failed" for item in records),
            "timed_out": sum(item["status"] == "timeout" for item in records),
        },
        "interpretation": (
            "Timings are observations, not pass/fail performance budgets. Compare only "
            "matching fixture hashes, workload commands, HexForge builds, and compatible "
            "environments. Sampled RSS is a polling estimate and may miss short-lived peaks. "
            "No process is permitted to run beyond the configured wall-clock timeout."
        ),
    }


def compare_baseline(current: dict[str, Any], baseline: dict[str, Any],
                     regression_percent: float) -> dict[str, Any]:
    if baseline.get("methodology") != METHODOLOGY:
        raise ValueError("baseline methodology does not match D9.9")
    baseline_records = {
        (item.get("fixture_sha256"), item.get("workload")): item
        for item in baseline.get("records", []) if isinstance(item, dict)
    }
    comparisons = []
    for item in current.get("records", []):
        key = (item.get("fixture_sha256"), item.get("workload"))
        previous = baseline_records.get(key)
        if previous is None:
            comparisons.append({"workload": item.get("workload"),
                                "status": "baseline_missing"})
            continue
        old = previous.get("timing", {}).get("median_seconds")
        new = item.get("timing", {}).get("median_seconds")
        if not isinstance(old, (int, float)) or old <= 0 or not isinstance(new, (int, float)):
            status = "not_comparable"
            delta = None
        else:
            delta = (new - old) / old * 100.0
            status = "regression_candidate" if delta > regression_percent else "within_threshold"
        comparisons.append({
            "fixture_sha256": item.get("fixture_sha256"),
            "workload": item.get("workload"),
            "baseline_median_seconds": old,
            "current_median_seconds": new,
            "delta_percent": delta,
            "threshold_percent": regression_percent,
            "status": status,
            "note": "Candidate only; confirm with repeated runs on the same controlled host.",
        })
    return {
        "threshold_percent": regression_percent,
        "comparisons": comparisons,
        "regression_candidate_count": sum(
            item["status"] == "regression_candidate" for item in comparisons
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hexforge", type=Path, help="built HexForge executable")
    parser.add_argument("--sizes", default="4096,65536,1048576,4194304")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--max-instructions", type=int, default=250000)
    parser.add_argument("--output", type=Path, default=Path("artifacts/d9.9/performance.json"))
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--regression-percent", type=float, default=25.0)
    parser.add_argument("--sample-memory", action="store_true",
                        help="sample child RSS when optional psutil is installed")
    args = parser.parse_args()
    try:
        sizes = tuple(int(value) for value in args.sizes.split(","))
        if not sizes or any(value < 1 or value > 64 * 1024 * 1024 for value in sizes):
            raise ValueError("sizes must be 1..67108864 bytes")
        if len(set(sizes)) != len(sizes):
            raise ValueError("sizes must be unique")
        if not 1 <= args.repeats <= 30 or not 0 <= args.warmups <= 10:
            raise ValueError("repeats must be 1..30 and warmups 0..10")
        if not 0.1 <= args.timeout <= 600 or not 1 <= args.max_instructions <= 2_000_000:
            raise ValueError("timeout or max-instructions outside supported bounds")
        if not 0 <= args.regression_percent <= 1000:
            raise ValueError("regression-percent must be 0..1000")
        hexforge = (args.hexforge or Path("target/release/hexforge")).resolve()
        if not hexforge.is_file():
            raise ValueError(f"HexForge executable not found: {hexforge}")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="hexforge-d99-") as temporary:
            report = run_benchmarks(hexforge, Path(temporary), sizes, args.repeats,
                                    args.warmups, args.timeout, args.max_instructions,
                                    args.sample_memory)
        if args.baseline:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            report["baseline_comparison"] = compare_baseline(
                report, baseline, args.regression_percent
            )
        report_path = args.output.resolve()
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1 if report["summary"]["failed"] or report["summary"]["timed_out"] else 0
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"D9.9 benchmark failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
