# D9.8 — Independently Labelled Regression Corpus

## Purpose

The D9.2–D9.7 compiler matrix records compiler/optimization behavior and checks the internal consistency of HexForge's reports. Those checks are not independent evidence that a recovered symbol, call edge, or data reference matches the source program.

D9.8 adds a source-labelled corpus with a separate manifest, immutable source hashes, a reproducible O0 build recipe, and an evaluator that compares HexForge output against labels authored from the fixture source—not labels copied from HexForge output.

## Current fixture

`tests/fixtures/native/regression_corpus.c` is a small portable C fixture. The manifest at `tests/fixtures/regression_corpus.json` records:

- Two exported, no-inline functions: `hexforge_regression_leaf` and `hexforge_regression_caller`.
- One explicit direct call from `hexforge_regression_caller` to `hexforge_regression_leaf`. Both `call` and `tail_call` edge kinds are accepted because the call's control-transfer encoding may differ by compiler/target.
- Two exported data objects: `hexforge_regression_global` and `hexforge_regression_marker`.
- The exact NUL-terminated source string literal embedded in the executable.
- Label provenance, closed-world scope, exclusions, and cases that are intentionally ambiguous.

The fixture's source SHA-256 is checked before any build. Each generated executable is independently SHA-256 hashed after compilation. Compiler identity, version, target triple when available, build command, optimization profile, binary hash, HexForge architecture/format, and label results are retained in the report.

## Run

Build HexForge first, then run the corpus validator from the repository root:

```bash
python tests/validate_regression_corpus.py --hexforge target/release/hexforge
```

Select one or more compilers explicitly:

```bash
python tests/validate_regression_corpus.py \
  --hexforge target/release/hexforge \
  --compiler gcc \
  --compiler clang \
  --output-dir artifacts/d9.8
```

A cross-compiler can also be selected explicitly, provided its linker, target libraries, and sysroot are configured in that environment. The runner records `-dumpmachine` where the compiler supports it; it does not claim an architecture was covered merely because a driver exists. `--output-dir` retains built binaries and writes `regression-corpus.json`. Without it, binaries are placed in a temporary directory and removed after the report is emitted.

The runner uses the O0 profile only, with C11 explicitly selected. It statically analyzes every output and never executes a fixture binary.

## Scoring rules

**Function symbols** are scored for recall against the named source functions. Precision is deliberately null: the two source labels are not a closed-world inventory of every function in a linked executable, which can also contain startup, linker, and runtime functions.

**Call edges** are scored against explicit source relationships. Precision is calculated only for sources listed in `closed_world_call_sources`; every direct call/tail-call edge recovered from those functions is expected to be represented in the manifest. Calls from other functions are outside that precision denominator. Recall is calculated only when the required labelled function endpoints exist and the xref graph is not truncated.

**Data symbols** are scored for recovery of the named source objects. Precision is null because the manifest does not label every data object in the executable. Exact byte-string presence is checked directly against the built binary and is independent of the disassembler's string/xref report.

When an xref graph is explicitly truncated, missing call/data labels are not converted into false negatives. The run is reported as `incomplete`, not as a passing or failed full-coverage result. A complete report with a missing required label is `failed`. A fully evaluated run with all required labels present and D7 consistent is `passed`.

The report never infers a missing target or substitutes a nearby address. Unlabelled compiler/runtime functions and data remain outside the ground-truth denominator. The output includes both the raw expected/recovered counts and the precision/recall values that can legitimately be computed.

## Manifest contract

The manifest is JSON with schema version 1. Every fixture declares a stable ID, repository-relative source path, source SHA-256, language/standard, architecture scope, optimization/LTO profile, labels, ground-truth provenance, exclusions, and ambiguities.

Validation rejects duplicate fixture IDs, missing files, path traversal, symbolic-link source paths, source-hash mismatches, malformed symbol names, duplicate normalized labels, unknown call-edge endpoints, invalid closed-world declarations, and profiles outside the labelled O0 scope.

Add new architecture/compiler fixtures as separate records with independent source or binary labels. Do not copy function addresses, xref edges, or CFG results from a HexForge run into the ground-truth manifest. If an architecture needs hand-written assembly, ABI-specific labels, or a different build recipe, add an independently reviewed fixture and a manifest entry that explains those constraints. Unsupported and ambiguous combinations must remain visible rather than being silently counted as tested.

## Evidence boundary and remaining gaps

- The current checked-in corpus is one portable C source fixture and is a foundation for—not yet a complete—cross-architecture corpus. It provides source-level symbol/call/data/string labels, not byte-exact instruction or basic-block labels.
- `compiler-native` means the fixture is built for the selected compiler's configured target. Actual cross-architecture coverage depends on installed cross-compilers, linkers, and sysroots; it must be read from run reports.
- The O0 labels do not establish optimization resilience. D9.3 continues to measure optimized profiles separately; extending ground truth to optimized code requires compiler/relocation-aware mapping and explicit treatment of inlining, cloning, tail calls, and code folding.
- Function/data precision is intentionally unreported where the label set is not closed-world. Exact instruction-boundary, branch-target, indirect-call, exception-edge, and full relocation labels are not claimed by this fixture.
- The 25 D9.8 unit cases cover manifest integrity, symbol normalization, positive/negative labels, closed-world call-edge scoring, truncation, malformed reports, and independent string-byte checks. They were added in this milestone; execution evidence must be recorded separately.

D9.8 supplements, rather than replaces, D9.1 decoder-mode coverage and the D9.2–D9.7 compiler/optimization integrity measurements.


**Milestone closure requirement:** this source-labelled foundation does not close D9.8 by itself. Architecture-specific independently labelled fixtures and reproducible compiler/HexForge run reports must be added before claiming cross-architecture reliability coverage or moving the roadmap to D9.9.
