# HexForge Reverse-Engineering Platform Roadmap

## Product direction

HexForge is evolving from a binary inspection CLI into a modular, cross-platform reverse-engineering workbench. The core remains Rust, local-first, scriptable, and safe by default. Existing commands and output formats must remain compatible unless a deliberate versioned change is documented.

This roadmap describes the intended capability surface. A capability is not considered implemented until it has code, tests, documentation, and CI coverage.

## Engineering principles

- **Source-preserving analysis, explicit editing:** inspection and analysis never modify the input artifact. Editing and spoofing are explicit operations that write a verified copy to a new output path and never overwrite an existing destination.
- **Offline-first:** core analysis must work without network access. No telemetry or remote submission of samples.
- **Layered architecture:** format parsing, analysis engines, orchestration, and presentation remain separate modules.
- **Defensive parsing:** treat every input as untrusted; enforce bounds, checked arithmetic, resource limits, and graceful errors.
- **Reproducibility:** stable machine-readable schemas, deterministic reports, and recorded tool/version metadata.
- **Extensibility:** analysis capabilities should be composable through a documented library API and, later, a stable plugin interface.
- **Supported CI platforms:** Linux and Windows are required validation platforms. Mach-O parsing remains a format capability, but macOS runners and compiler-built Mach-O fixtures are not release gates.

## Capability map

### 1. Binary foundation
- Hex/ASCII views, configurable offsets and widths, endian-aware integer decoding.
- Pattern search, masks/wildcards, structured match context, and efficient large-file scanning.
- File metadata, hashes, entropy, byte histograms, and region maps.
- Safe handling of sparse, truncated, oversized, and malformed inputs.

### 2. Executable and object formats
- PE: DOS/NT headers, sections, imports/exports, resources, relocations, TLS, certificates, debug data, and load configuration.
- ELF: headers, segments, sections, symbols, relocations, dynamic linking, notes, and build IDs.
- Mach-O: load commands, segments, sections, symbols, dylibs, code-signing metadata, and universal/fat binaries.
- Archive and container formats: ZIP and common package/container metadata, with bounded recursive inspection.
- Format validation and anomaly reporting, distinguishing malformed data from unusual but valid structures.

### 3. Strings and embedded content
- ASCII, UTF-8, UTF-16LE/BE and configurable encodings.
- String references and file offsets, extraction limits, and contextual previews.
- Embedded file/signature detection, carving previews, and nested-container inspection with recursion and size limits.
- Metadata extraction from common document, image, and archive formats.

### 4. Code and program analysis
- CPU architecture and instruction-set identification.
- Disassembly through a well-defined engine abstraction, with architecture and mode selection.
- Function and basic-block discovery, control-flow graphs, cross-references, and call relationships.
- Symbol/import analysis and relocation-aware address mapping.
- Debug-symbol and source-line support where available.
- Decompilation is a later integration target; HexForge must not imply that heuristic pseudocode is equivalent to source recovery.

### 5. Runtime and debugging integrations
- Optional adapters for established debuggers and emulators rather than reimplementing every execution engine.
- Process, thread, module, memory-map, register, and breakpoint inspection where supported.
- Trace import and analysis, crash-dump inspection, and reproducible debugging sessions.
- Dynamic execution must be explicitly opt-in and isolated; never execute an unknown sample as part of ordinary static analysis.

### 6. Comparative and behavioral analysis
- Binary diffing at byte, section, symbol, import, and instruction levels.
- Similarity and structural comparison with transparent scoring.
- Configuration, strings, metadata, and capability changes between builds.
- Timeline and event correlation for user-supplied traces and logs.

### 7. Security-oriented analysis
- Suspicious indicators and heuristics with evidence and confidence labels, not unsupported verdicts.
- Import/API capability summaries, entropy anomalies, packing indicators, and anti-analysis clues.
- YARA-compatible rule evaluation through an optional adapter, with clear rule provenance.
- Report generation for triage and defensive research.

### 8. User experience and automation
- Consistent CLI command hierarchy, help text, exit codes, and JSON schemas.
- Batch processing, stdin/stdout pipelines, response files, and configurable resource limits.
- Human-readable terminal output plus JSON and SARIF/report export where appropriate.
- A reusable Rust library API and optional interactive TUI after core interfaces stabilize.

## Delivery sequence

### Phase A — Foundation and quality gates
1. Audit existing modules, command contracts, parser boundaries, and test coverage.
2. Establish shared address, byte-range, architecture, format, diagnostic, and resource-limit types.
3. Standardize errors and JSON schema/version metadata.
4. Add malformed-input, boundary, property-based, and fuzz regression tests.
5. Benchmark large-file paths and set explicit performance/resource budgets.

### Phase B — Deep static executable analysis
1. Complete PE, ELF, and Mach-O structural models.
2. Add imports, exports, symbols, relocations, resources, and cross-reference foundations.
3. Add structured validation and anomaly findings.
4. Add report output and fixtures from independently generated binaries.

### Phase C — Disassembly and program structure
1. Introduce a disassembly backend abstraction.
2. Add architecture-aware decoding and address mapping.
3. Build basic blocks, functions, control-flow graphs, and cross-references.
4. Add side-by-side comparison and exportable graph data.

### Phase D — Advanced analysis
1. Add binary diffing and structural similarity.
2. Add embedded content and bounded recursive inspection.
3. Add optional YARA and debugger/emulator adapters.
4. Add trace and crash-dump workflows.

### Phase E — Workbench experience
1. Stabilize a public Rust library API.
2. Add batch pipelines and a TUI based on stable core interfaces.
3. Add project/session files and reproducible reports.
4. Evaluate optional decompiler integrations without making them mandatory dependencies.

## Current implementation status

Implementation is active on `feat/hexforge-reverse-engineering-platform`; `main` remains unchanged.

- **Phase A — complete:** shared file/RVA/VA/range models; checked address mapping; architecture and endianness primitives; stable schema-versioned JSON diagnostics; bounded parser-read helpers and resource limits; exhaustive small-domain range/mapping tests; malformed-input tests; generic seekable-reader parser entry points; fuzz-target integration; cross-platform CI; and a reproducible streaming-search benchmark baseline.
- **Phase B — in progress:** PE headers/sections/data directories; per-entry RVA mapping; imports, exports and ordinals; resource trees; base relocations; certificates and CodeView; TLS/load configuration; bound/delay imports and IAT; x64 runtime-function metadata; CLR header; Rich header and overlay estimate. ELF32/ELF64 in both byte orders; extended numbering; program/section headers; static/dynamic symbols; imports/exports; REL/RELA previews; dynamic dependencies; notes/build IDs and ABI tags. Mach-O thin/universal files; checked fat-slice bounds/alignment/overlap; raw CPU type and subtype cross-checks against every embedded thin header, including unselected slices; nested thin-slice parsing through a bounded reader; load commands, segments/sections, dylibs, symbols, relocations, export tries, UUID/build version and CodeDirectory metadata.
- **Phase B compiler-fixture coverage now present:** CI builds native PE executable/DLL with MSVC plus an independent x86 PE32 executable; ELF executable/shared object with the Linux C toolchain plus Clang-generated ELF32 i386, ARM, MIPS little-endian, and big-endian PowerPC relocatable objects, plus ELF64 MIPS little-endian, big-endian PowerPC, RISC-V, and AArch64 relocatable objects; Mach-O executable/dylib with the Apple toolchain; and a universal x86-64/arm64 Mach-O dylib. Validation checks PE imports/exports and PE32 disassembly; ELF executable symbols/imports, shared-library exports, and ELF32/ELF64 class/machine/endianness/section/relocation records and raw disassembly of compiler-produced `.text` sections across x86, ARM, MIPS32/64, PowerPC32/64, RISC-V64 and AArch64; Mach-O sections, linked dylibs and exports; structural self-comparison; static surface output; and both universal slices. Generated artifacts are parsed but never launched.
- **Phase B exit gates still open:** expand the independent compiler corpus beyond the currently validated x86 PE32/PE32+, x86-64 ELF, ELF32 i386/MIPS/PowerPC, and x86-64/arm64 Mach-O combinations (especially additional PE machine variants and further compiler-produced object coverage where a suitable toolchain is available); keep malformed-input and fuzz regression coverage for every expanded directory/load-command path; and continue reviewing/documenting unsupported structures. macOS runner validation is intentionally out of scope; Mach-O parser behavior remains covered by deterministic parser fixtures and tests where available. Import/export/section/symbol/relocation assertions are now part of the native fixture validator rather than format-recognition-only checks. Metadata-only signature inspection is not signature verification. Phase C work has started in parallel; it does not waive or mark Phase B complete.
- **Phase C — complete (conservative analysis boundaries documented):** Capstone-backed decoding for x86-16/32/64, ARM, Thumb, AArch64, MIPS32/64, PowerPC32/64 and RISC-V32/64; PE/ELF/Mach-O image loading and architecture metadata; entry-point, symbol, direct/indirect call and bounded prologue-based function discovery; bounded functions, basic blocks, CFGs, calls, direct/indirect branches, tail calls and cross-references; architecture-aware data-reference tracking for x86, ARM/Thumb, AArch64, MIPS32/64, PowerPC32/64 and RISC-V; register-base effective-address resolution and 32/64-bit MIPS/PowerPC address construction; bounded straight-line and CFG-edge constant propagation for indirect control-flow/data targets across MIPS, PowerPC, RISC-V, ARM/Thumb and AArch64; conservative join intersection (a register value survives only when all known incoming paths agree) and invalidation across calls until ABI clobber sets are modelled; text, assembly, JSON with typed conditional-taken/fallthrough/branch CFG edges, labeled Graphviz CFG and call-graph output; structural `compare --disasm` reports with explicit resource-limit state; and function records that expose confidence plus machine-readable evidence for entry-point, symbol, call-derived and prologue-heuristic boundaries. Independent compiler-produced ELF/PE fixtures and synthetic regression tests cover architecture decoding, indirect-flow/data-reference resolution, CFG joins, call clobbers, function boundaries and comparison limits. Raw-image disassembly remains available when the caller supplies the required architecture/address settings.
**Phase C documented limits:** targets that depend on unavailable values or unsupported instruction/addressing forms remain unresolved; the analyser does not guess. CFG dataflow clears all tracked values across calls until architecture-specific ABI caller-saved sets are modelled, which can reduce indirect-target resolution but avoids stale constants. Prologue-only boundaries remain low confidence because code can resemble embedded data; reports include the matched signature, sequential decode checks, missing corroboration and this uncertainty. Effective-address tracking is limited to the supported decoded forms and known constants. Structural comparison is limited to PE/ELF/Mach-O and pairs functions by address or unique non-heuristic symbol name. These are explicit coverage limits, not unfinished release gates.
- **Advanced disassembly intelligence D1-D5 — implementation added:** D1 strengthens control-flow and CFG edge semantics; D2 exposes register dependencies, constant facts, memory accesses, return-value provenance, call arguments and shared-memory relationships; D3 adds function-boundary evidence, numeric discovery scores and observed decoded extents; D4 adds bidirectional address/function xrefs, import/symbol/string/data classification, mapped ASCII/UTF-8 and UTF-16 string recovery from raw and executable-file data mappings, constant-use links, shared data, and explicit unresolved references; D5 adds typed call-graph nodes/edges, import and unresolved-target nodes, call-site aggregation, fan-in/fan-out, SCC recursion, roots/leaves, entrypoint reachability, shortest paths, and Graphviz output. Regression tests and feature documentation were added for these capabilities. Test execution and CI were not performed during this implementation pass; no test or CI success is claimed.
- **D6 — evidence-based analysis confidence added:** per-function boundary confidence is computed from discovery provenance, instruction-byte/flow validity, sequence depth, CFG block/successor consistency, declared-size agreement, incoming decoded and constant-resolved call sites, distinct caller diversity, overlapping instruction ownership, and analysis-coverage limitations. Resolved references receive separate provenance/target-identity/ownership/flow-consistency scores. Unresolved control-flow and memory targets remain explicit `unknown` findings with null scores. Evidence contributions include polarity, applied points, observation count and explanation; correlation groups cap repeated or overlapping evidence. Confidence is a deterministic 0–100 evidence-strength index, not a probability, and no whole-binary scalar is emitted. Call-graph function nodes use the D6 score. Regression tests and `docs/ANALYSIS_CONFIDENCE.md` were added. Tests and CI have not been executed for this pass.
- **D7 — cross-layer validation added:** `src/disasm/validation.rs` validates consistency across recovered functions, decoded instruction extents/flow, data-flow facts, xref edges, and D6 confidence findings. It reports stable error/warning codes with addresses and explanations, checks resolved reference-to-xref agreement, rejects numeric scores on unresolved references, detects orphaned facts and confidence findings, and marks resource-limited analysis as partial without misclassifying partial coverage as an error. `AnalysisReport::validation_report()` exposes the validation API and top-level disassembly JSON includes versioned `analysis_validation`. The independent compiler-fixture validator now gates PE/ELF disassembly fixtures on D7 consistency and cross-checks checked function/instruction counts; existing Linux and Windows CI jobs run that validator. Unit tests cover clean empty-layer consistency, JSON output, and partial-analysis reporting. CI has not yet been rerun on this commit, so no passing result is claimed. D7 validates cross-layer invariants, not semantic ground truth; empirical D6 score calibration against a labelled corpus remains unclaimed.
- **D8 — ground-truth confidence evaluation added:** `src/disasm/calibration.rs` provides a bounded, strict versioned dataset parser and deterministic evaluation of D6 scores against independently supplied correct/incorrect labels. It reports overall and per-finding-kind ROC-AUC/average precision, empirical correctness by score band with Wilson 95% intervals, threshold confusion metrics at 50/80, and score-band monotonicity violations. Null/unknown scores remain counted but are excluded from ranking; out-of-range scores are rejected by the dataset parser. The report explicitly treats D6 values as evidence-strength indices, not probabilities; it does not fit probability mappings or alter D6 weights. Synthetic unit tests validate metric arithmetic and schema rejection only. No real-world calibration or accuracy claim is made until an independently labelled corpus is supplied and evaluated. See `docs/CONFIDENCE_CALIBRATION.md`.
- **Phase D — complete (Linux/Windows CI and sandboxed runtime validation passed):** structural `compare --disasm` plus explainable multi-signal binary similarity (SHA-256 equality, byte-histogram cosine, sampled four-byte shingle Jaccard, and parsed structure-feature Jaccard); bounded recursive ZIP inspection for stored/DEFLATE members with CRC, traversal, size and depth checks; optional YARA CLI adapter with argument-array invocation and independent runtime/stdout/stderr caps; GDB/LLDB post-mortem core adapter with bounded batch execution, output caps, and no live-process attach or target launch; Chrome Trace Event JSON/JSONL timeline and process/thread/address summaries; bounded Windows minidump stream/thread/module/memory/exception inspection; and plan-first QEMU user-mode ELF emulation. QEMU execution is explicit opt-in and Linux-only; it refuses to run without bubblewrap/prlimit and uses an unshared network namespace, read-only host tool/sysroot/sample mounts, 16 MiB temporary storage, and CPU/address-space/file-size/open-file/wall-clock/output limits. CI installs QEMU and bubblewrap, then executes a minimal AArch64 guest through the actual sandbox and verifies its exit status and reported isolation/resource policy. Linux and Windows quality matrices, native ELF/PE format fixtures, Rust 1.87 MSRV, dependency audit, fuzz smoke, benchmark compilation and the sandbox integration all pass on the final feature head. YARA and GDB/LLDB remain optional external tools and their command paths require those tools to be installed by the operator.
- **Phase E — in progress (E1–E4 complete; E5 next):** the public API, persistent project/session layer, native/Ghidra decompilation, interactive terminal workbench, and resumable batch pipelines are implemented and verified. Controlled dynamic analysis and runtime/static correlation are the remaining milestone.
- **E3 — complete (Linux/Windows CI, Rust 1.87 MSRV, dependency audit, and compiler-produced fixture validation passed):** a native multi-stage decompilation pipeline consumes the shared Capstone function/CFG model; serializable LLIL, MLIL, and HLIL preserve instruction addresses, basic blocks, typed successor edges, calls, conditional branches, returns, variables, and opaque instruction evidence; native x86-16/32/64 lifting handles common moves, address calculations, arithmetic/bitwise operations, comparisons, stack operations, direct/indirect calls and branches; a conservative AArch64 subset handles register moves, address calculations, immediate/register arithmetic and logic, comparisons, loads/stores, conditional branches, and AAPCS64 x0–x7 argument/x0 return conventions; register/frame-slot variable recovery, x64 register and frame-based stack arguments, provisional width-based integer types, project-supplied prototypes/labels/structures, and block-local constant propagation/folding with invalidation on calls, opaque instructions, and memory writes are available; constant facts are not carried across basic-block boundaries or joins; bounded HLIL recovery emits linear `if`/`else` diamonds and pre-tested loops with verified single linear back-edges, while nested, do-while, irreducible, and ambiguous flow remains explicit CFG blocks/gotos; an optional no-build-dependency Ghidra headless adapter performs bounded static decompilation in a temporary project and never executes the imported sample; the CLI exposes native/auto/Ghidra selection and C/LLIL/MLIL/HLIL output; project sessions persist SHA-256-bound decompilation snapshots and invalidate them when the target changes. Tests cover raw x86 machine code, hand-built CFG/loop/data-flow cases, API/CLI/project integration, the bounded Ghidra adapter, independently compiler-produced ELF/PE files, and native AArch64 decompilation of an ARM64 PE executable. Explicit limits remain: native semantic lifting outside x86 and the documented AArch64 subset is opaque; inferred types and function boundaries are heuristic; decompilation is reconstructed pseudocode, not original source; Ghidra coverage depends on the operator's installed distribution.
- **E4 — complete (Linux/Windows CI, Rust 1.87 MSRV, dependency audit, and fuzz smoke passed):** the cross-platform, line-oriented project workbench verifies the `.hfp` target, runs saved analysis settings, and provides function selection/search, disassembly, pseudocode and LLIL/MLIL/HLIL views, xrefs, labels, prototypes, comments, bookmarks, structure import/listing/removal, target verification, and guarded copy-only patching with persisted provenance. The bounded batch runner accepts versioned JSON manifests (4 MiB/128-job limits, up to 16 workers), resolves paths relative to the manifest, applies saved per-project options, isolates failures, and emits deterministic JSON or NDJSON reports. Fail-fast marks undispatched jobs cancelled while allowing already-running jobs to finish. Append-only checkpoints are tied to the manifest SHA-256 and reuse a prior success only when the canonical binary path and binary SHA-256 still match; project-backed jobs also require an unchanged project-file SHA-256. Output/report files are create-new and never overwrite existing files. Integration tests cover annotation persistence, verified patch-copy provenance, project snapshots, concurrent manifest order, NDJSON output, fail-fast behavior, checkpoint resume/invalidation, duplicate project protection, invalid schemas, and cross-platform no-overwrite behavior. The final tested feature head is `53ae05edcaa88c0ee847458a4490fe37f239df33`.
- **E5 — next: controlled dynamic analysis and runtime correlation:** unify the existing optional QEMU and GDB/LLDB integration points behind a project-bound runtime-session model; add explicit opt-in launch/attach profiles, breakpoints and stepping, register/memory/thread inspection, bounded trace capture/replay, and crash/core import; correlate runtime PCs, coverage, calls and memory observations with static functions, CFGs, xrefs, IL, symbols and project annotations; persist reproducible run profiles and runtime artifacts in `.hfp` sessions; add an optional adapter/extension interface without making debugger or emulator binaries mandatory dependencies. All sample execution remains explicit opt-in, sandboxed, time/resource bounded, network-isolated by default, and separate from passive analysis; tests use synthetic local fixtures and never auto-run unknown samples.
- **E1 — complete:** public path and byte-backed image-loader contracts; architecture-provider profile and metadata provider; low-level decoder backend plus high-level disassembler contract and Capstone adapter; ordered, extensible analysis-pass pipeline and default workbench; shared executable/instruction/CFG/function/xref model exports; schema-versioned JSON/text report serialization for structure, analysis, and patch results; bounded copy-only patch-set API with optional expected-byte guards, non-overlap/range validation, no-overwrite output creation, streamed hashing, and post-write SHA-256 verification; end-to-end loader/disassembly/pass-order/patch regression tests; API guide and compilable example. The underlying analysis uses the existing Capstone and format parsers rather than parallel implementations.
- **E2 — complete:** versioned `.hfp` project documents; target identity with size/SHA-256 and exact-hash relinking; explicit changed-target acceptance with artifact revision history and stale-snapshot invalidation; persisted analysis configuration and report snapshots; user labels, address/file-offset comments, bookmarks, prototypes, structure definitions, manual cross-references, and patch history; project save/load with schema-0 migration, future-version rejection, 16 MiB input/output cap, annotation/resource validation, create-new destinations, same-directory atomic replacement, lock-file exclusion and optimistic revision-digest conflicts; workbench project analysis that verifies target identity before running; CLI create/show/verify/analyze/relink/accept-target and annotation commands; corruption, migration, stale-target, concurrency, patch-provenance and CLI integration tests.
- **Editing and static surface workbench — in progress:** bounded byte/bit, signed/unsigned integer, UTF-8/UTF-16 text, and repeated-byte fill edits; expected-byte guards; dry-run; copy-only output; post-write verification and SHA-256 reporting are implemented. Format-aware metadata spoof fields cover PE TimeDateStamp/Subsystem/DLL Characteristics, ELF OSABI/ABI version, and thin Mach-O LC_UUID; unsupported/fat layouts are rejected rather than guessed. Inspection remains read-only by default; only explicit edit/patch/spoof commands create modified copies. The `surface`/`intrusion-audit` aliases group static import capabilities and writable-executable regions; they do not execute samples, connect to targets, or perform active exploitation. This is a local defensive workbench, not an unauthorized intrusion tool.

See [Executable Format Analysis](EXECUTABLE_ANALYSIS.md) for implemented scope, limitations, and the Phase B checklist.

## Definition of done

Every feature must include:
- Unit tests and representative integration fixtures.
- Malformed-input and resource-exhaustion tests where parsing is involved.
- Documentation, examples, and CLI help updates.
- Stable JSON behavior or an explicitly versioned schema change.
- CI coverage on supported operating systems.
- Benchmarks for performance-sensitive paths.
- Clear limitations and evidence for any heuristic finding.

## Explicit non-goals

- Automatically running unknown binaries.
- Uploading samples or analysis data to remote services by default.
- Claiming complete decompilation or perfect malware detection.
- Replacing every mature debugger, emulator, disassembler, or decompiler instead of integrating proven engines.
- Modifying source artifacts during inspection.


### D9.1 — architecture coverage inventory and decoder-mode baseline (implemented)
- Added an exhaustive regression test that initializes every declared DisasmArchitecture mode (x86-16/32/64, ARM, Thumb, AArch64, MIPS32/64 and Release 6 variants, PowerPC32/64, and RISC-V32/64) with both little- and big-endian settings. This verifies backend construction only; it does not claim that every instruction, endian/ABI combination, or analysis layer is semantically validated.
- Audited the existing compiler-fixture validator. Its checked-in ELF object corpus exercises x86-32, ARM, MIPS32, PowerPC32, MIPS64, PowerPC64, RISC-V64, and AArch64 decoding from compiler-produced .text sections. The Linux PE fixture path additionally validates ARM/Thumb-2 and AArch64 images. The existing native fixture checks include structural inspection, disassembly output, D7 consistency, and self-comparison where the validator specifies them.
- Explicit gaps remain: no compiler-produced x86-16 or RISC-V32 fixture in the current validator; no compiler-produced MIPS Release 6 fixture; no broad big-endian compiler corpus (PowerPC fixtures are big-endian, while the other listed ELF fixtures are little-endian); and no uniform per-architecture semantic ground-truth corpus for function boundaries, indirect control flow, references, or D6 confidence.
- Architecture support is therefore reported by evidence layer, not as a single supported/unsupported flag. Decoder initialization, compiler-fixture decoding, executable-image parsing, and semantic-analysis validation are distinct claims.


### D9.2 — compiler diversity harness (implemented; execution evidence pending)
- Added `tests/validate_compiler_diversity.py`, a reusable native compiler-matrix runner for GCC-compatible drivers, Clang, clang-cl, MSVC, and MinGW-w64 when installed or explicitly selected.
- Each compiler independently builds the existing portable native C fixture. HexForge then inspects the generated executable and validates format recognition, non-empty function/instruction analysis, D7 methodology/version, D7 consistency, and checked function/instruction counts.
- The report records compiler identity and version, target triple when exposed, exact build command, compiler output, source/binary SHA-256, detected format and architecture, function/instruction counts, and D7 summary. It does not require byte-identical outputs or identical instruction/function counts across compilers.
- Generated binaries are analyzed statically and never executed. Optional output retention writes the generated binaries and `compiler-matrix.json` to a user-selected directory.
- **Evidence boundary:** the harness has been added but has not been run in this implementation pass. No compiler is claimed as newly validated by this commit. Existing repository fixture history already records MSVC and Clang-generated objects, but this new harness's compiler-specific results remain pending actual local execution. Cross-target sysroot/SDK/ABI setup is outside this host-driver harness and must be supplied explicitly for cross-compilers.


### D9.3 — optimization resilience (harness implemented; execution evidence pending)
- Extended the compiler-matrix runner to cover O0/O1/O2/O3/Os/Oz and optional O2+LTO/Os+LTO for each selected compiler.
- Records exact commands, compiler identity/version/target, hashes, profile status (validated/unsupported/failed), structural/disassembly metrics, D7 consistency, and per-compiler deltas against O0 when that baseline is available.
- Does not silently substitute unsupported optimization levels. MSVC size-optimization profiles are reported unsupported; clang-cl uses /Os and /Oz; GNU-style drivers receive the corresponding case-preserving -O flags. LTO is opt-in because it depends on the installed compiler/linker plugin.
- Count changes are not treated as correctness failures. Legitimate optimization transformations can alter function boundaries and instruction layout; D7 consistency does not establish semantic equivalence to source ground truth.
- **Evidence boundary:** this harness has not been executed in this implementation pass. No compiler/profile is newly claimed as validated. Independent labels for expected function boundaries, CFG edges, and references are still required to establish semantic resilience.

### D9.4 — function-boundary reliability (implemented; execution evidence pending)
- Extended static compiler/optimization analysis to extract function discovery origins and observed boundary extents from each function record.
- Checks that start/end values are valid and that recovered size agrees with the reported decoded extent. Malformed boundary records are reported as validation failures.
- Reports origin counts and overlapping observed extents. Overlap is review evidence, not an automatic defect; examples are capped to keep output bounded.
- Compares boundary-record counts with the same compiler's O0 baseline while explicitly avoiding one-to-one source-function assumptions across optimized builds.
- **Evidence boundary:** no independent compiler-neutral boundary ground-truth mapping is present yet. These checks validate report integrity and characterize observed recovery; they do not establish boundary precision/recall or semantic correctness. The harness has not been executed in this pass.


### D9.5 — control-flow reliability (implemented; execution evidence pending)
- Added structured CFG integrity and reliability metrics to the compiler/optimization matrix, using the existing JSON serializer's function/block/instruction/edge schema and call-graph schema.
- Validates block/function counts, instruction extents and ordering, entry instruction presence, unique block starts and successors, and exact typed-edge/successor correspondence.
- Records reachability, unreachable blocks, non-local successor targets, unresolved branch and call targets, direct transfers, flow/edge kind distributions, multi-successor dispatch candidates, traps, tail-call edges, unresolved call sites, and both analysis-level limit state and call-graph truncation. Cross-checks CFG totals against top-level analysis counts.
- Adds regression tests for valid and malformed CFGs, branch/call/trap evidence, unreachable blocks, external successors, multi-successor candidates, and non-string flow values.
- Extends the native source fixture with loop/conditional flow, a wider switch, and a tail-call candidate. The compiler may lower these constructs differently; source patterns are not treated as expected machine-level edges.
- Compares aggregate CFG metrics against O0 without assuming stable function identities or treating optimization-driven graph changes as defects. MIPS-specific typed delay-slot edge labels are preserved as observed categories.
- **Evidence boundary:** no independent CFG ground-truth labels are present. Tests and compiler matrices have not been executed in this implementation pass. The current CFG schema counts trap instructions but does not model language exception/landing-pad edges separately; switch classification remains heuristic; unresolved branch/call targets remain unresolved rather than guessed.



### D9.6 — reference-resolution reliability (implemented; execution evidence pending)
- Added cross-layer validation of D4 cross-reference nodes/edges, function relationships and unresolved records, data-flow memory accesses/shared-memory relationships, and D6 reference-confidence findings.
- Validates unique addresses and edges, node degree counts, edge endpoints, target-kind hierarchy, source/target function ownership, function relationship sites, constant-use fields, and shared-data consistency.
- Verifies that every legacy top-level cross-reference is represented in the enriched edge graph, every resolved data-flow memory access has a data edge when the xref report is complete, and unresolved memory accesses remain explicitly represented. Missing correspondence in a truncated xref graph is measured as a coverage gap.
- Requires D6 resolved-reference findings to cover and agree with every enriched edge. D6 unresolved findings must match D4 unresolved control-flow/memory inventories and retain null targets/scores with unknown level. Counts, confidence levels, mean score, and truncation state are reconciled.
- Records target/node/edge/evidence distributions; decoded-control-flow versus constant-propagation control-flow provenance; import, string, symbol, code/data/unknown target classes; function relationships/sites; constant uses; shared-data links; resolved and unresolved memory accesses; unresolved flow; and D6 confidence.
- Adds an exported reference-string marker and pointer-based indirect data read to the native fixture, preserving prior data and control-flow cases. Compiler outputs remain static-analysis inputs and are never executed.
- Adds 15 regression cases covering valid reports, node degrees, duplicate edges, function-site reconciliation, D6 coverage, targetless references, unknown target classification, truncation, missing memory edges, shared-data mismatches, direct/inferred provenance metrics, and missing report data, plus a schema-version mismatch.
- Compares aggregate reference metrics and category distributions with each compiler's O0 profile. Compiler/optimization changes are recorded rather than treated as semantic errors without independent labels.
- **Evidence boundary:** independent cross-compiler reference ground truth is not yet attached. The targeted tests and compiler matrix have not been executed in this implementation pass; D9.6 adds report integrity and measured observations, not reference precision/recall proof.

### D9.7 — cross-layer consistency (implemented; execution evidence pending)
- Added cross-layer reconciliation of CFG, data-flow, xref, call graph, D6 confidence, and D7 validation JSON.
- Checks nested function/block/instruction totals, one-to-one data-flow function coverage, and per-function instruction ownership for register dependencies, constants, memory, stack accesses, return-value facts, and call-argument flows.
- Requires xref source/owner information to agree with CFG-derived instruction ownership; checks xref kind against decoded flow and verifies that decoded direct calls/branches have matching typed xrefs unless xref truncation is explicit.
- Re-derives call-graph edges/sites from xrefs and function relationships. Verifies call-site ownership, edge/reference counts, endpoint node kinds, fan-in/out, unresolved call parity, roots/leaves, entry-point reachability, SCC membership, recursion, and component metadata.
- Reconciles call-graph D6 function/edge confidence with per-function and per-site D6 evidence. Reconciles D7 checked counts, severity counts, consistency flag, and truncation state; D7 warnings remain distinct from errors.
- Explicit truncation is retained as coverage context. Missing call-graph sites in truncated graphs and missing direct-transfer xrefs in truncated xref reports are measured rather than replaced with guessed relationships.
- Adds 15 focused D9.7 regression cases and O0 compiler-profile deltas for direct-transfer/xref links, call-graph topology, recursion, reachability, unresolved calls, missing sites, and D7 findings/errors/warnings.
- **Evidence boundary:** the validator measures internal report consistency; it does not establish source-level semantic correctness or whole-program completeness. D9.7 tests and compiler/optimization runs have not been executed in this implementation pass.

### D9.8 — Regression corpus foundation (implemented; cross-architecture expansion and execution evidence pending)
- Added a SHA-256-pinned, source-labelled C regression fixture and versioned manifest covering exported function symbols, one explicit closed-world direct-call edge, exported data symbols, and a NUL-terminated string.
- Added a manifest/build/evaluation runner that records compiler provenance and binary hashes, builds only the declared O0/no-LTO profile, analyzes outputs statically, and computes only defensible precision/recall metrics. Function/data precision is withheld for non-closed-world inventories; call precision is restricted to explicitly closed-world source functions; truncated xrefs yield incomplete coverage.
- Added 25 focused tests for manifest/path/hash integrity, label validation, symbol decoration, positive/negative call-edge cases, data/string labels, truncation, and malformed report handling.
- **Evidence boundary:** implementation and tests are committed, but the tests and an actual compiler/HexForge run have not been executed in this pass. The current fixture is portable C with source-level labels, not a byte-exact machine-code corpus. No architecture/compiler is newly claimed as validated without a run report.

- **D9.8 follow-on required before milestone closure:** add independently labelled architecture-specific fixtures (including prebuilt/hand-assembled cases where a cross-linker/sysroot is unavailable), bind each fixture to an expected architecture and analysis mode, and run/retain at least one reproducible result per claimed architecture/compiler combination. The current portable source fixture is a foundation, not proof of cross-architecture coverage.

### D9.9 — performance and resource behavior (harness implemented; execution evidence pending)
- Added `tests/benchmark_performance.py`, a deterministic subprocess benchmark harness for streaming statistics/checksum/string scans, raw x86-64 disassembly/CFG workloads, and malformed-input structure/disassembly handling.
- Generates SHA-256-identified NOP/RET, mixed-instruction, and malformed raw fixtures at configurable sizes (default 4 KiB through 4 MiB; bounded to 64 MiB per fixture).
- Records warm-ups and repeated raw timings, median/p95/min/max/standard deviation, streaming throughput, input-size scaling points, JSON-derived function/block/instruction/xref/call-graph counts, exact commands, per-run statuses, platform metadata, and HexForge executable/input hashes.
- Applies hard per-process wall-clock timeouts and explicit disassembly instruction/block caps. Timeout, launch failure, and command failure remain distinct.
- Optional sampled child RSS is available with psutil; reports explicitly mark memory unavailable when the optional dependency is absent. Sampling is approximate and does not claim to capture short-lived peaks.
- Adds baseline comparison by fixture SHA-256 and workload, with configurable latency-regression candidate thresholds. Candidates require controlled-host confirmation; timing variation is not automatically a defect.
- Adds 21 focused tests for measurement summaries, percentiles, fixture determinism/sizing/hashes, workload selection, launch failures, and baseline comparison.
- **Evidence boundary:** the harness, tests, and documentation are committed, but tests and benchmarks have not been executed in this implementation pass. No throughput, memory, scaling, or timeout result is claimed as measured. Current analysis workloads use synthetic x86-64 raw input; architecture-stratified executable workloads remain dependent on D9.8 corpus expansion.

### Remaining D9 sequence
- **D9.10 — Reliability reporting (reporting implementation complete; empirical D9 evidence still incomplete):** added `tests/build_reliability_report.py` and `docs/RELIABILITY_REPORTING.md`. The generator separates implementation inventory from execution evidence, accepts only recognized D9.8/D9.2–D9.7/D9.9 methodology markers, hashes supplied artifacts, and preserves missing/invalid/mismatched evidence as unavailable or rejected rather than passing. It reports architecture/compiler/corpus/analysis/performance scope, unresolved and unsupported cases, and deliberately emits `confidence.overall = not_scored` while independent architecture labels and executed reports are absent. Added 12 focused regression tests. D9.8 architecture-specific corpus expansion and execution of the D9 regression suites/compiler matrix/benchmarks remain open before the overall D9 program can be called empirically complete.
