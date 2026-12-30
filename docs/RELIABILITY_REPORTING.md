# D9.10 — Reliability Reporting

## Purpose

D9.10 consolidates the D9 architecture, compiler, optimization, function-boundary, control-flow, reference, cross-layer, regression-corpus, and performance work into an evidence-bounded report.

The report deliberately separates implementation inventory, execution evidence, observed results, unresolved/unsupported scope, and confidence. A validator existing is not evidence that it ran. Internal report consistency is not independent semantic correctness. A missing report is not a passing report.

## Report generator

The generator is tests/build_reliability_report.py. It does not invoke HexForge, compilers, tests, or CI. It optionally consumes three machine-readable artifacts:

- D9.8 corpus report: d9.8-independent-source-labels-v1
- D9.2–D9.7 compiler/optimization matrix: d9-cross-layer-consistency-v1
- D9.9 performance report: d9.9-performance-resource-v1

Example:

```bash
python tests/build_reliability_report.py \\
  --corpus-report artifacts/d9.8/regression-corpus.json \\
  --compiler-report artifacts/compiler-matrix.json \\
  --performance-report artifacts/d9.9/performance.json \\
  --output artifacts/d9.10/reliability.json
```

Run without optional artifacts to produce an explicit inventory:

```bash
python tests/build_reliability_report.py --output artifacts/d9.10/reliability.json
```

The report records supplied artifact paths and SHA-256 hashes. Artifacts with an unexpected methodology marker are rejected. A matching marker establishes only eligibility for review; it does not mean every contained run passed. Review individual records, failure counts, unsupported profiles, truncation, and incomplete labels.

## Consolidated D9 coverage

| Area | Implemented evidence | Demonstrates | Does not demonstrate |
|---|---|---|---|
| Architecture | D9.1 mode construction checks and fixture inventory | Listed decoder modes can be constructed | Correct semantics for every ISA, endian, ABI, extension, or compiler |
| Compiler diversity | D9.2 matrix runner | Builds and statically analyzes selected compiler outputs when run | Any combination absent from a retained run report |
| Optimization | D9.3 profile matrix | Records profile-specific analysis and deltas when run | Semantic equivalence without independent labels |
| Function boundaries | D9.4 metrics and tests | Boundary extents, origins, malformed extents, overlaps | Complete or universally correct recovery |
| Control flow | D9.5 metrics and tests | CFG invariants, reachability, edge kinds, unresolved targets | Complete source-level control-flow semantics |
| References | D9.6 metrics and tests | Reconciles xref, data-flow, and D6 evidence inventories | Universal precision/recall or complete target discovery |
| Cross-layer | D9.7 metrics and tests | Checks CFG/data-flow/xref/call-graph/D6/D7 agreement | Independent truth of the layers |
| Regression corpus | D9.8 source-labelled fixture and evaluator | Portable C source-label foundation and scoped metrics | Cross-architecture ground truth; current fixture is not byte-exact architecture corpus |
| Performance | D9.9 benchmark harness | Repeatable synthetic x86-64 measurements when run | Performance across all architectures, formats, or production workloads |

## Current evidence state

At the time this milestone was authored:

- D9.1–D9.7 implementation and regression tests are present, but relevant test suites and compiler/optimization runs have not been executed in this implementation sequence.
- D9.8 has one portable source-labelled C fixture and a runner. Tests and actual compiler/HexForge runs have not been executed in this sequence. Architecture-specific independently labelled fixture expansion remains required.
- D9.9 has a benchmark harness and focused tests. Tests and benchmarks have not been executed in this sequence. Its analysis workload is synthetic x86-64 raw input, and RSS sampling is optional/approximate.
- No compiler, architecture, optimization profile, throughput, peak memory, or timeout result is newly certified by this documentation.
- CI is not part of this evidence claim.

These are explicit execution limitations, not inferred failures of HexForge itself.

## Confidence policy

D9.10 intentionally emits confidence.overall = not_scored while key tests, matrix runs, and independent architecture labels are absent.

Do not average D6 confidence scores into a D9 platform reliability score. D6 scores are evidence-strength indices for analysis findings, not statistical probabilities and not a substitute for corpus-level correctness measurements.

A future aggregate reliability score would require executed, versioned tests; reproducible compiler/optimization records; architecture-specific independent labels; precision/recall only for genuinely closed-world labels; explicit treatment of truncation and unsupported modes; controlled-host repeated performance measurements; and transparent weighting/uncertainty rules.

Until those conditions are met, report verified facts and coverage gaps without manufacturing a numeric confidence.

## Known unresolved and unsupported cases

- Architecture-specific D9.8 ground-truth fixtures and run reports remain incomplete.
- Compiler/optimization coverage is established only for exact combinations present in accepted execution reports.
- Function-boundary overlaps may represent aliases, shared tails, or alternate entries; they are reported rather than automatically treated as errors.
- Optimization-driven CFG and reference changes are observations unless independent labels establish a defect.
- Truncated xref/call-graph inventories are coverage limitations, not evidence that omitted edges do not exist.
- Reference consistency does not prove semantic correctness.
- D9.9 results are host-sensitive. RSS polling can miss short-lived peaks, and synthetic x86-64 workloads do not establish architecture-wide performance.
- Missing compilers, linkers, SDKs, sysroots, ABIs, or target libraries remain unsupported until configured and successfully exercised.

## Validation

```bash
python -m unittest discover -s tests -p "test_reliability_report.py" -v
```

Tests cover absent and malformed artifacts, methodology mismatch, accepted artifact hashes, separation of implementation from execution, and the no-confidence-without-evidence rule.

The report generator is read-only with respect to source fixtures and binaries. It writes only the requested JSON report.

## D9 completion criteria

D9.10 reporting implementation is complete when the report faithfully represents available and missing evidence. The broader D9 reliability program is not empirically complete until D9.8 architecture-specific corpus expansion and the required test/compiler/benchmark executions have been performed and retained.

**Final D9 conclusion:** HexForge has a substantial implemented reliability-validation framework. Current evidence does not justify a blanket claim of cross-architecture semantic correctness or a numeric platform reliability score.
