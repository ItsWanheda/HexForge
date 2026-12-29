# HexForge Reverse-Engineering Platform Roadmap

## Product direction

HexForge is evolving from a binary inspection CLI into a modular, cross-platform reverse-engineering workbench. The core remains Rust, local-first, scriptable, and safe by default. Existing commands and output formats must remain compatible unless a deliberate versioned change is documented.

This roadmap describes the intended capability surface. A capability is not considered implemented until it has code, tests, documentation, and CI coverage.

## Engineering principles

- **Read-only by default:** analysis never modifies the input artifact. Any future patching or rewriting operation must be explicit, separately named, and write to a new output unless the user opts in.
- **Offline-first:** core analysis must work without network access. No telemetry or remote submission of samples.
- **Layered architecture:** format parsing, analysis engines, orchestration, and presentation remain separate modules.
- **Defensive parsing:** treat every input as untrusted; enforce bounds, checked arithmetic, resource limits, and graceful errors.
- **Reproducibility:** stable machine-readable schemas, deterministic reports, and recorded tool/version metadata.
- **Extensibility:** analysis capabilities should be composable through a documented library API and, later, a stable plugin interface.
- **Cross-platform:** preserve Linux, Windows, and macOS support where platform capabilities allow.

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

Work is active on `feat/hexforge-reverse-engineering-platform`; `main` remains unchanged.

- **Phase A — complete:** shared file/RVA/VA/range types, architecture and endianness enums, parser resource-limit defaults, generic seekable-reader entry points, stable structured parser diagnostics in `structure --json`, truncation/resource-limit regression coverage, exhaustive small-domain reference tests for byte ranges and RVA mapping, a parser fuzz target with automated bounded smoke runs, and cross-platform CI. The streaming-search benchmark is compiled on all supported CI platforms and executed in release mode on Linux. Its throughput is reported for comparison, not enforced as a hardware-independent threshold.
- **Phase B — in progress:** PE headers/sections/data directories, imports/exports, RVA mapping, resource-tree previews, base-relocation previews, certificate metadata, CodeView/PDB references, TLS callback metadata, and selected load-configuration fields. ELF headers/segments/sections, symbol import/export previews, relocation previews, dynamic dependencies, notes/build IDs and ABI tags. Mach-O thin/fat metadata, load commands, sections, dylibs, symbols, imports/exports, relocation previews, export-trie entries, UUID/build-version and CodeDirectory metadata. This phase is not marked complete until malformed-input tests, representative fixtures, full CI, and documented limitations are all green.
- **Phases C–E — not started:** disassembly/CFG, advanced analysis/adapters, and workbench/session interfaces remain future implementation targets.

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
