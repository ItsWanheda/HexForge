# D9.1 — Architecture Coverage Inventory

## Purpose

This inventory establishes an evidence-backed baseline for architecture coverage before adding more compiler and optimization combinations. A decoder constructor accepting a mode is not proof of correct instruction semantics, function recovery, control-flow analysis, or reference resolution.

## Declared decoder modes

The decoder maps the following public modes to Capstone:

| Family | Modes |
|---|---|
| x86 | x86-16, x86-32, x86-64 |
| ARM | ARM, Thumb |
| ARM 64-bit | AArch64 |
| MIPS | MIPS32, MIPS64, MIPS32 Release 6, MIPS64 Release 6 |
| PowerPC | PowerPC32, PowerPC64 |
| RISC-V | RISC-V32, RISC-V64 |

The D9.1 regression test constructs every listed mode with both endian settings. This is a backend-initialization check, not a decoding or semantic-correctness claim. x86 instruction decoding is endian-independent; other architectures may have ABI, instruction-set-extension, or mode restrictions beyond successful backend construction.

## Compiler-produced fixture evidence already present

The current native fixture validator checks compiler-produced ELF relocatable objects and disassembles their extracted .text sections for:

| Architecture | ELF class | Byte order | Evidence |
|---|---:|---|---|
| x86-32 | ELF32 | Little | Object metadata and raw .text disassembly |
| ARM | ELF32 | Little | Object metadata and raw .text disassembly |
| MIPS32 | ELF32 | Little | Object metadata and raw .text disassembly |
| PowerPC32 | ELF32 | Big | Object metadata and raw .text disassembly |
| MIPS64 | ELF64 | Little | Object metadata and raw .text disassembly |
| PowerPC64 | ELF64 | Big | Object metadata and raw .text disassembly |
| RISC-V64 | ELF64 | Little | Object metadata and raw .text disassembly |
| AArch64 | ELF64 | Little | Object metadata and raw .text disassembly |

The Linux fixture path also validates PE ARM/Thumb-2 and AArch64 executable images through structural inspection and disassembly. The fixture validator checks D7 consistency and self-comparison in the relevant paths. These checks establish that the fixtures are recognized and yield analysis output; they do not independently prove every decoded instruction or recovered function is correct.

## Existing semantic implementation surface

The current engine contains architecture-specific flow classification and data-reference logic for x86, ARM/Thumb, AArch64, MIPS, PowerPC, and RISC-V. CFG/data-flow handling also includes architecture-specific behavior. This is implementation evidence, not a substitute for architecture-stratified ground truth. D9.5–D9.7 will evaluate those layers against independently verified expectations.

## Explicit coverage gaps

- No compiler-produced x86-16 fixture is currently listed in the native fixture validator.
- No compiler-produced RISC-V32 fixture is currently listed.
- No compiler-produced MIPS Release 6 fixture is currently listed; Release 6 modes must not inherit legacy MIPS semantic claims without dedicated evidence.
- The present compiler-object set is not a broad endian matrix. PowerPC32/64 fixtures are big-endian; the other listed ELF fixtures are little-endian.
- Compiler, ABI, architecture extension, and optimization diversity are not yet systematically stratified.
- There is not yet a uniform independently labelled corpus for function boundaries, control-flow edges, references, and confidence findings across all architectures.

## Evidence vocabulary

D9 reports these independently:

1. **Mode initializes** — backend construction succeeds for the requested mode and byte order.
2. **Fixture decodes** — a compiler-produced fixture is parsed and produces non-empty disassembly output.
3. **Layer validated** — a specific analysis layer agrees with independently specified expected results.
4. **Unsupported / untested** — no applicable implementation or fixture evidence exists.
5. **Contradictory** — observed outputs violate a stated invariant or independent expected result.
6. **Unknown** — evidence is insufficient to classify the behavior.

Do not promote a mode from “initializes” to “validated” based only on successful decoding.

## D9.1 result

D9.1 adds an exhaustive decoder-construction regression test for every declared architecture mode and both endian settings, and records the existing compiler-fixture baseline and gaps. No claim is made that D9.1 completes semantic validation across every architecture. The next step is D9.2, compiler diversity, while retaining this inventory as the baseline for later optimization and semantic reliability measurements.


## D9.2 — compiler diversity harness

`tests/validate_compiler_diversity.py` builds the same native C fixture independently with each selected compiler and statically validates each resulting executable through HexForge. It supports the MSVC and clang-cl command-line styles as well as GCC/Clang-compatible drivers, including MinGW-w64 when its compiler is available or explicitly supplied.

Example:

```bash
python tests/validate_compiler_diversity.py --compiler gcc --compiler clang
```

On a Visual Studio developer command prompt:

```powershell
python tests/validate_compiler_diversity.py --compiler cl
```

To retain generated binaries and the machine-readable report:

```bash
python tests/validate_compiler_diversity.py --output-dir artifacts/compiler-matrix
```

The report records compiler identity/version, target triple when exposed by the driver, exact build command, source and binary SHA-256, detected format/architecture, function and instruction counts, and D7 validation summary. Each compiler output is evaluated independently. Different compiler-generated layouts and instruction counts are expected and are recorded rather than compared as if compiler output had to be byte-identical.

The harness never launches the generated fixture. It invokes only the compiler and HexForge's static structure/disassembly commands. It returns a non-zero status if any selected compiler fails to build or its output fails static validation.

**Scope boundary:** this harness validates compiler diversity for the host target selected by each compiler driver. It does not itself configure cross-compilation sysroots, SDKs, ABIs, or target-specific linker environments. Those require explicit compiler/toolchain configuration and are tracked separately from host compiler diversity. A compiler is only counted as validated when its generated binary passes the structural, disassembly, and D7 checks.


## D9.3 — optimization resilience harness

The compiler-matrix runner now evaluates each selected compiler at O0, O1, O2, O3, Os, and Oz, plus O2+LTO and Os+LTO when `--include-lto` is requested. Toolchains without a distinct profile are recorded as `unsupported`; they are not silently substituted with a different optimization level. For MSVC, O0/O1/O2/O3 map to the available /Od, /O1, /O2, and /Ox switches; MSVC size-optimization profiles are explicitly unsupported by this harness. clang-cl uses its /Os and /Oz switches. GNU-style drivers receive case-preserving -O* flags and -flto for LTO profiles.

Example:

```bash
python tests/validate_compiler_diversity.py --compiler gcc --compiler clang --include-lto
```

Every successful output is statically inspected through structure and disassembly commands and checked against D7's cross-layer invariants. The report records compiler/version/target, exact command, profile, source and binary hashes, format/architecture, function/instruction counts, D7 results, and count deltas against that compiler's O0 baseline. A missing O0 baseline is reported rather than inferred.

**Interpretation boundary:** changes in recovered function or instruction counts are observations, not automatic failures. Inlining, dead-code elimination, tail-call conversion, outlining, identical-code folding, and linker/LTO transformations can legitimately change binary structure. D7 consistency is not semantic equivalence to source ground truth. This harness does not yet label individual expected functions/edges/references or prove optimization-invariant semantic recovery. Unsupported profiles are distinct from build/analysis failures. Generated binaries are never executed.

**Execution evidence:** the harness extension has not been run in this implementation pass. No compiler/profile is claimed as empirically validated here; actual toolchain execution and independent semantic ground truth remain outstanding.


## D9.4 — function-boundary reliability harness

Each successfully analyzed compiler/optimization output now includes a function-boundary inventory summary: discovery-origin counts, malformed/missing extents, and observed extent overlaps. It checks address/end/recovered-size consistency and surfaces overlaps without treating them as automatic failures. The report compares boundary-record counts to the same compiler's O0 baseline, but does not equate count changes with missed or extra functions.

The overlap scan caps recorded examples and stops after its bounded evidence budget. Discovery origin is provenance, not proof. Since optimized builds may inline, eliminate, outline, merge, or fold functions, source-level function names and addresses are not assumed to map one-to-one across builds.

**Evidence boundary:** these metrics validate report integrity and describe boundary behavior; they do not establish precision/recall against independent ground truth. Compiler matrix execution remains pending.


### D9.5 — control-flow reliability (implemented; execution evidence pending)
- Extended the compiler-diversity runner to validate the serialized function/block/instruction/edge graph and calculate per-function plus aggregate CFG metrics. Structural contradictions such as count mismatches, malformed extents, duplicate block starts/successors, and inconsistent typed edge targets are reported as validation failures.
- Measures CFG reachability, unreachable blocks, successor targets outside the function-local CFG, flow-kind and typed edge-kind counts, unresolved branch/call targets, direct transfers, multi-successor dispatch candidates, traps, and call-graph tail-call/unresolved-call evidence. Reconciles block/instruction totals with the top-level report and records both analysis-level limit state and call-graph truncation.
- Reachability begins at the block containing the function-entry instruction. This does not assume that the entry address is always the block's first byte.
- Compares aggregate CFG metrics against each compiler's O0 profile. These deltas are observations; optimization may restructure, merge, inline, outline, or eliminate code. The harness does not pair function identities across profiles.
- Expanded the native format_smoke.c fixture with loop/conditional-branch, wider-switch, and tail-call-candidate source scenarios. Existing indirect callback and switch cases remain part of the fixture. Compiler output is inspected statically and never executed.
- Multi-successor blocks are candidates, not proven switch dispatch. Unreachable blocks and successor targets outside a function-local graph are surfaced rather than automatically rejected. Trap instructions are counted, but the current CFG JSON has no separate language exception/landing-pad edge graph.
- **Evidence boundary:** no independent source-ground-truth CFG edge labels are present, and no compiler matrix or D9.5 unit tests were executed in this pass. The milestone validates report integrity and adds measurable observations; it does not establish CFG edge precision/recall or source-level semantic correctness.


### D9.6 — reference-resolution reliability (implemented; execution evidence pending)
- Extended the compiler/optimization harness to validate HexForge's D4 cross-reference, data-flow, and D6 reference-confidence JSON together.
- Checks node/edge uniqueness, address and target-kind validity, graph endpoints, incoming/outgoing degree counts, source/target function ownership, target classification hierarchy, function-relationship sites, constant-use records, and shared-data records.
- Reconciles the legacy top-level cross-reference inventory with enriched edges; requires every resolved data-flow memory access to have a corresponding data-reference edge; reconciles unresolved memory accesses with the D4 unresolved-memory list; and checks shared-data relationships across xref and data-flow reports.
- Requires D6 resolved findings to cover every enriched edge and match source owners/target classifications. Unresolved control-flow and memory findings must match D4 unresolved records and must not invent targets or numeric scores. D6 reference counts, levels, mean score, and truncation state are cross-checked.
- Reports edge/target/node/evidence distributions, call/function relationships, constant uses, shared data, import/string/symbol/unknown target classes, resolved and unresolved memory references, unresolved control flow, and D6 confidence summaries.
- Extends the native fixture with an exported string marker and an indirect global-pointer data read. Existing function-pointer callback, global data, and control-flow patterns remain in place. Generated binaries are statically inspected and never executed.
- Compares aggregate reference counts and category distributions against each compiler's O0 baseline. Optimization-driven reference changes are observations, not automatic correctness failures.
- **Evidence boundary:** no independent reference target labels are attached to the fixture, and the D9.6 unit tests/compiler matrix have not been executed in this pass. The checks establish report integrity and cross-layer agreement, not complete reference precision/recall or semantic target correctness.


### D9.6 — reference-resolution reliability (implemented; execution evidence pending)
- Extended the compiler/optimization harness to validate HexForge's D4 cross-reference, data-flow, and D6 reference-confidence JSON together.
- Checks node/edge uniqueness, address and target-kind validity, graph endpoints, incoming/outgoing degree counts, source/target function ownership, target classification hierarchy, function-relationship sites, constant-use records, and shared-data records.
- Reconciles the legacy top-level cross-reference inventory with enriched edges; requires every resolved data-flow memory access to have a corresponding data-reference edge when the xref graph is complete; reconciles unresolved memory accesses with the D4 unresolved-memory list; and checks shared-data relationships across xref and data-flow reports.
- Requires D6 resolved findings to cover every enriched edge and match source owners/target classifications. Unresolved control-flow and memory findings must match D4 unresolved records and must not invent targets or numeric scores. D6 reference counts, levels, mean score, and truncation state are cross-checked.
- Reports edge/target/node/evidence distributions, decoded-control-flow versus constant-propagation control-flow provenance, call/function relationships, constant uses, shared data, import/string/symbol/unknown target classes, resolved and unresolved memory references, unresolved control flow, and D6 confidence summaries.
- Extends the native fixture with an exported string marker and an indirect global-pointer data read. Existing function-pointer callback, global data, and control-flow patterns remain in place. Generated binaries are statically inspected and never executed.
- Compares aggregate reference counts and category distributions against each compiler's O0 baseline. Optimization-driven reference changes are observations, not automatic correctness failures.
- **Evidence boundary:** no independent reference target labels are attached to the fixture, and the 15 D9.6 unit tests/compiler matrix have not been executed in this pass. The checks establish report integrity and cross-layer agreement, not complete reference precision/recall or semantic target correctness.


### D9.7 — cross-layer consistency (implemented; execution evidence pending)
- Added a versioned compiler-matrix check that reconciles CFG, data-flow, xref, call-graph, D6 confidence, and D7 validation inventories.
- Checks nested CFG/function/block/instruction counts; data-flow function coverage and instruction-site ownership for definitions, constants, memory accesses, stack variables, return values, and call arguments.
- Checks xref source and node ownership against CFG-derived instruction ownership, xref kind against decoded flow, recovered function targets, and direct decoded call/branch targets against typed xrefs.
- Re-derives call-graph edges and call-site inventories from D4 xrefs/function relationships, verifies node kinds and fan-in/out, checks unresolved calls, and recomputes roots, leaves, entry-point reachability, SCC membership, recursion, and component metadata.
- Reconciles call-graph function-node scores/levels and edge minimum-site confidence against D6. Reconciles D7 checked counts, finding severities, consistency flag, and truncation state.
- Preserves D7 warnings separately from errors. If xrefs or call graph are explicitly truncated, missing derived links are measured as coverage gaps instead of guessed or automatically classified as contradictions.
- Adds 15 targeted D9.7 regression cases for consistent layers, missing/incorrect edges and sites, confidence mismatch, data-flow site ownership, D7 summary/warnings, SCCs, unresolved calls, direct-transfer xrefs, truncation, and reachability.
- Adds O0 comparison deltas for direct-transfer/xref correspondence, call-graph topology/recursion/reachability, unresolved calls, missing call sites, and D7 findings/errors/warnings.
- **Evidence boundary:** these checks establish serialized cross-layer agreement, not source-level semantic correctness or whole-program completeness. The D9.7 tests and compiler/optimization matrix have not been executed in this implementation pass.


### D9.8 — source-labelled regression corpus foundation (implemented; architecture expansion and execution evidence pending)
- Added `tests/fixtures/regression_corpus.json`, a versioned manifest with a SHA-256-pinned C fixture, named exported function/data labels, an explicit direct-call relationship, a closed-world call-source declaration, exact byte-string labels, provenance, exclusions, and ambiguity notes.
- Added `tests/fixtures/native/regression_corpus.c`. The fixture keeps two source functions out of line, has one direct internal call, reads an exported volatile global and exported marker array, and embeds a known NUL-terminated string. It is compiled at O0 without LTO so the source call labels have a deliberately narrow and reviewable scope.
- Added `tests/validate_regression_corpus.py`. It validates manifest schema, unique IDs, repository-contained non-symlink source paths, source hashes, label names/endpoints, closed-world declarations, and the O0/no-LTO contract before building. It records compiler identity/version/target, exact command, source/binary SHA-256, HexForge format/architecture, and label-scoring results.
- Evaluates recovered source function symbols, explicit call/tail-call edges, named data-symbol nodes, and exact byte-string presence. Call-edge precision is calculated only for functions explicitly marked closed-world; function/data precision remains null because the fixture labels are not exhaustive for all linked executable symbols. Truncated xrefs produce an incomplete result rather than invented false negatives.
- Adds 25 unit cases for manifest integrity, path/hash safeguards, symbol normalization, true/false positives and negatives, closed-world scope, truncation, D7 status, malformed xrefs, data symbols, and raw byte-string evidence.
- Fixture binaries are statically analyzed and never executed. Cross-target builds are possible only where a selected cross-compiler, linker, target libraries, and sysroot are installed and configured; the presence of a compiler driver alone is not coverage.
- **Evidence boundary:** the checked-in source/manifest and validator are implemented, but the 25 tests and a real compiler/HexForge corpus run have not been executed in this pass. No additional architecture/compiler is claimed as empirically validated. Instruction-boundary, branch-target, indirect-call, and optimized-code ground truth remain future corpus extensions.
