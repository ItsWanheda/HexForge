#!/usr/bin/env python3
"""Generate an evidence-bounded D9.10 reliability report.

The report distinguishes implementation inventory from executed evidence.
Optional result artifacts are consumed only when explicitly supplied and are
validated against their methodology/schema markers before being summarized.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

METHODOLOGY = "d9.10-evidence-reliability-report-v1"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path | None, label: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    if path is None:
        return None, {"status": "not_provided", "path": None}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, {"status": "invalid", "path": str(path), "error": str(error)}
    if not isinstance(payload, dict):
        return None, {"status": "invalid", "path": str(path),
                      "error": "top-level JSON value must be an object"}
    return payload, {"status": "loaded", "path": str(path), "sha256": sha256(path)}


def check_artifact(payload: dict[str, Any] | None, metadata: dict[str, Any],
                   methodology: str, label: str) -> dict[str, Any]:
    if payload is None:
        return {**metadata, "evidence": "unavailable"}
    if payload.get("methodology") != methodology:
        return {**metadata, "status": "methodology_mismatch",
                "expected_methodology": methodology,
                "observed_methodology": payload.get("methodology"),
                "evidence": "rejected"}
    return {**metadata, "status": "accepted", "evidence": "artifact_present",
            "summary": payload.get("summary", {})}


def tracked_file(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    if not path.is_file():
        return {"path": relative, "status": "missing"}
    return {"path": relative, "status": "present", "sha256": sha256(path),
            "bytes": path.stat().st_size}


def git_identity(root: Path) -> dict[str, Any]:
    try:
        commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True, timeout=5,
        ).stdout.strip()
        branch = subprocess.run(
            ["git", "-C", str(root), "branch", "--show-current"],
            capture_output=True, text=True, check=True, timeout=5,
        ).stdout.strip()
        return {"commit": commit, "branch": branch, "status": "available"}
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "branch": None, "status": "unavailable"}


def build_report(root: Path, corpus_path: Path | None,
                 compiler_path: Path | None, performance_path: Path | None) -> dict[str, Any]:
    corpus, corpus_meta = load_json(corpus_path, "corpus")
    compiler, compiler_meta = load_json(compiler_path, "compiler")
    performance, performance_meta = load_json(performance_path, "performance")

    corpus_result = check_artifact(
        corpus, corpus_meta, "d9.8-independent-source-labels-v1", "corpus"
    )
    compiler_result = check_artifact(
        compiler, compiler_meta, "d9-cross-layer-consistency-v1", "compiler"
    )
    performance_result = check_artifact(
        performance, performance_meta, "d9.9-performance-resource-v1", "performance"
    )

    corpus_summary = corpus.get("summary", {}) if corpus else {}
    compiler_summary = ({
        "compiler_count": compiler.get("compiler_count"),
        "profile_count": compiler.get("profile_count"),
        "validated_profile_count": compiler.get("validated_profile_count"),
        "unsupported_profile_count": compiler.get("unsupported_profile_count"),
        "failed_profile_count": compiler.get("failed_profile_count"),
    } if compiler else {})
    performance_summary = performance.get("summary", {}) if performance else {}

    # These are implementation records, not proof of executed behavior.
    implementation = [
        {"area": "architecture coverage", "status": "implemented_inventory",
         "source": "docs/ARCHITECTURE_COVERAGE.md",
         "claim": "decoder-mode construction matrix and documented fixture inventory"},
        {"area": "compiler diversity and optimization", "status": "implemented_harness",
         "source": "tests/validate_compiler_diversity.py",
         "claim": "compiler/profile build and static-analysis matrix; execution must be supplied"},
        {"area": "function-boundary reliability", "status": "implemented_metrics_and_tests",
         "source": "tests/validate_compiler_diversity.py",
         "claim": "boundary extents, discovery origins, malformed extents, and overlap observations"},
        {"area": "control-flow reliability", "status": "implemented_metrics_and_tests",
         "source": "tests/validate_compiler_diversity.py",
         "claim": "CFG invariants, reachability, unresolved targets, flow/edge distributions"},
        {"area": "reference-resolution reliability", "status": "implemented_metrics_and_tests",
         "source": "docs/REFERENCE_RESOLUTION_RELIABILITY.md",
         "claim": "xref/data-flow/D6 inventory and provenance consistency; not independent semantic proof"},
        {"area": "cross-layer consistency", "status": "implemented_metrics_and_tests",
         "source": "docs/CROSS_LAYER_CONSISTENCY.md",
         "claim": "CFG/data-flow/xref/call-graph/D6/D7 internal reconciliation"},
        {"area": "independent regression corpus", "status": "foundation_only",
         "source": "docs/REGRESSION_CORPUS.md",
         "claim": "one portable C source-labelled fixture; cross-architecture ground truth incomplete"},
        {"area": "performance and resource behavior", "status": "implemented_harness",
         "source": "docs/PERFORMANCE_RESOURCE_BEHAVIOR.md",
         "claim": "synthetic x86-64 raw workloads; no measured results unless report supplied"},
    ]

    evidence = {
        "regression_corpus": corpus_result,
        "compiler_matrix": compiler_result,
        "performance": performance_result,
    }
    # Accepted report presence is not equivalent to passing its individual records.
    execution = {
        "corpus_report_present": corpus_result.get("status") == "accepted",
        "corpus_summary": corpus_summary,
        "compiler_report_present": compiler_result.get("status") == "accepted",
        "compiler_summary": compiler_summary,
        "performance_report_present": performance_result.get("status") == "accepted",
        "performance_summary": performance_summary,
        "tests_executed_by_this_reporter": False,
        "ci_executed_by_this_reporter": False,
    }
    unresolved = [
        "D9.8 architecture-specific independently labelled fixtures and per-architecture run evidence remain incomplete.",
        "No compiler/optimization matrix result is inferred from the presence of its validator.",
        "D9.5-D9.7 test suites and report validators require actual execution evidence.",
        "Reference-resolution metrics establish report consistency, not universal semantic correctness or completeness.",
        "D9.9 benchmark currently uses synthetic x86-64 raw inputs; memory sampling is optional and approximate.",
        "Unsupported architectures, ABIs, compiler targets, and missing sysroots must remain explicitly unclaimed.",
    ]
    return {
        "schema_version": 1,
        "methodology": METHODOLOGY,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "repository": git_identity(root)},
        "implementation_inventory": implementation,
        "execution_evidence": evidence,
        "execution_summary": execution,
        "coverage": {
            "architecture_decoder_mode_construction": "documented; not semantic validation",
            "compiler_diversity": "harness implemented; executed coverage depends on supplied report",
            "optimization_resilience": "harness implemented; executed coverage depends on supplied report",
            "independent_ground_truth": "portable source fixture only; architecture expansion pending",
            "function_boundary_control_flow_reference_cross_layer": "metrics and tests implemented; execution pending unless reports are supplied",
            "performance": "harness implemented; measurements depend on supplied report",
        },
        "unsupported_or_unresolved": unresolved,
        "confidence": {
            "overall": "not_scored",
            "reason": "No aggregate confidence score is defensible while key regression tests, compiler runs, and architecture-specific independent labels are unexecuted or absent.",
            "policy": "Do not convert implementation presence, internal consistency, or missing measurements into correctness confidence.",
        },
        "interpretation": (
            "This report is an evidence inventory. It does not run HexForge, compile fixtures, "
            "execute tests, or infer success from missing artifacts. Accepted artifacts must be "
            "reviewed at the record level; their presence alone is not a pass."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--corpus-report", type=Path)
    parser.add_argument("--compiler-report", type=Path)
    parser.add_argument("--performance-report", type=Path)
    parser.add_argument("--output", type=Path, default=Path("artifacts/d9.10/reliability.json"))
    args = parser.parse_args()
    try:
        root = args.root.resolve()
        report = build_report(root, args.corpus_report, args.compiler_report,
                              args.performance_report)
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError) as error:
        print(f"D9.10 report generation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
