# Design Notes

This document describes the HexForge v0.2.0 development architecture and implementation boundaries.

## Project structure

- src/main.rs: application entry point, process exit-code mapping, and top-level error handling.
- src/lib.rs: crate entry point shared by the CLI, library consumers, and fuzz targets.
- src/api/: public workbench contracts for loaders, architecture providers, disassemblers, staged decompilation IL, the optional Ghidra headless adapter, reports, persistent projects, and copy-only patching.
- src/io_utils.rs: read-only file opening, interrupted-read retry, and short-read filling.
- src/cli.rs: Clap command definitions, enums, and numeric argument parsing.
- src/binary.rs: reusable pattern parsing and bounded-memory byte search.
- src/commands/: focused command implementations for inspection, searching, statistics, strings, null regions, repeated patterns, histograms, offset maps, checksums, structure inspection, comparison, export, the project-backed terminal workbench, and bounded batch execution.
- src/formats/: bounded format readers for ELF, PE, Mach-O, PNG, and ZIP, plus PDF header recognition. executable.rs performs detailed read-only executable table analysis; model.rs contains shared address, range, architecture, endianness, diagnostic, and resource-limit types.
- src/output.rs: versioned JSON serialization and text rendering for aggregate file-level reports.
- tests/: command integration tests and binary-analysis regression tests.

## Public library API

The `hexforge::api` module is the supported high-level library entry point. Its loader and architecture-provider traits feed an ordered analysis pipeline; the built-in Capstone pass uses the same CFG/function/xref analyser as the CLI. Shared executable, instruction, function, block, and cross-reference models are re-exported through `api::model`. Reports expose versioned JSON and text serialization.

The patch API accepts bounded same-length replacements, checks optional expected bytes, writes only to a new path, and verifies the resulting copy with SHA-256. It never writes to the source artifact.

## Decompilation

The decompiler consumes the existing Capstone-backed AnalysisReport; it does not duplicate image loading, function discovery, or CFG construction. The native path lifts x86 and a conservative AArch64 instruction subset into LLIL, lowers to MLIL and HLIL, preserves typed successor edges, and recognizes bounded linear CFG diamonds as `if`/`else` regions and pre-tested loops with verified linear back-edges. Structured regions carry header and join/exit metadata; nested, do-while, irreducible, and ambiguous flow remains block/goto based. Register and frame-slot naming plus ABI argument inference are heuristic. MLIL folds known constants within each basic block and invalidates facts at calls, opaque instructions, and memory writes; it does not propagate constants across CFG edges or joins. Unrecognized instructions remain opaque. Architectures outside the native x86 and conservative AArch64 subsets retain control-flow but do not receive native semantic lifting.

An optional Ghidra headless adapter provides broader native decompilation when the operator installs Ghidra. It runs only analysis/decompilation in a temporary project, is time-bounded, caps output, and never executes the imported artifact. The native API and CLI remain usable without Ghidra. See [API.md](API.md) for usage and the E1 completion boundary.

## Persistent project model

The `api::project` module stores a complete local analysis session in a versioned JSON `.hfp` file. Project state is separate from target bytes and includes a SHA-256 artifact fingerprint, reproducible analysis options, a saved analysis-report snapshot, user annotations, artifact revision history, and verified patch provenance.

Annotations are intentionally separated from parser-derived report records. Labels, comments, bookmarks, user prototypes, structure definitions, and manually-entered cross-references survive a new analysis pass. A snapshot is marked current only when its saved artifact hash matches the project's current fingerprint. Moved targets can be relinked only by exact hash/size; accepting changed content is explicit and invalidates the old snapshot while preserving annotations for review.

Persistence is bounded to 16 MiB, validates collection and string limits, migrates the documented schema-0 project shape to schema 1, rejects unknown future schema versions, and rejects malformed/corrupt files. Saves use a lock file, same-directory temporary writes, and atomic replacement. A SHA-256 revision token prevents a stale in-memory project from overwriting a newer on-disk revision. New destinations use create-new semantics.

See [API.md](API.md) for the public contracts, project migration format, annotation operations, CLI workflows, and E2 boundary.

## Read-only input model

Commands open source files for reading only. No analysis command executes or patches an inspected file. Export creates a separate output file with create-new semantics and refuses to overwrite an existing destination.

## Byte representation and offsets

A file is an ordered sequence of unsigned 8-bit values. Offsets are zero-based byte positions. Range end offsets printed by map are inclusive.

The hex viewer's ASCII column is a convenience view for printable 7-bit ASCII. It is not a UTF-8 or UTF-16 decoder.

## Pattern search and repeat detection

Search parses patterns to bytes and reads the source in chunks. It retains up to pattern-length minus one bytes between reads so that a match split across a buffer boundary is not missed. Patterns may overlap and are byte-aligned.

Repeated-pattern detection examines sliding windows of a configurable fixed length (2-64 bytes). It counts overlapping occurrences and records a small number of example offsets per sequence. The unique candidate table is capped at 100,000 entries. Once full, new unseen sequences are skipped and the output includes a warning; results are not silently described as complete.

## Strings

ASCII extraction accepts bytes 0x20 through 0x7E. UTF-16LE and UTF-16BE scans pair bytes from offset zero and treat zero or control code units as string delimiters. UTF-16 text is decoded lossily so malformed surrogate sequences do not abort the scan.

A per-string byte cap bounds retained memory for unusually long strings. The output marks a string as truncated when the cap is exceeded. The number of retained output strings is separately bounded. UTF-16 scans ignore an unmatched trailing byte.

## Null-byte analysis

The null scanner records contiguous runs of 0x00 bytes, including runs split across read-buffer boundaries. It counts all qualifying regions but stores at most the configured number of region records for display.

## Magic-byte database and structure readers

The signature database is a curated collection of common file-header markers. Signature matching is a heuristic and is not exhaustive.

Executable structural analysis is deeper but deliberately bounded:
- PE: DOS/COFF and PE32/PE32+ headers, sections, data directories, imports/exports with RVA mapping and ordinal checks, bounded resource trees, base-relocation records, WIN_CERTIFICATE metadata, CodeView PDB references, TLS callback pointers, and selected load-configuration fields.
- ELF: ELF32/ELF64 in either byte order, program/section headers and names, static/dynamic symbol previews, dynamic imports/exports, REL/RELA relocation previews, dynamic dependencies from section tables or PT_DYNAMIC, PT_NOTE/SHT_NOTE records, GNU build IDs, and GNU ABI tags.
- Mach-O: thin and universal headers, load-command traversal, segments/sections, linked dylibs, nlist symbol/import/export previews, section relocations, export-trie entries, UUID/build-version metadata, and CodeDirectory metadata from code-signature blobs.
- PNG: initial IHDR length, dimensions, bit depth, and color type.
- ZIP: selected leading record fields.
- PDF: header version marker.

The executable parser caps table traversal at 4,096 records, limits individual table reads to 16 MiB (with smaller limits for detailed symbol/dynamic tables), caps string reads at 4 KiB, and caps several previews (imports, resources, notes, exports and relocations). It uses checked range arithmetic before following file offsets. PE RVA mapping is restricted to headers or the raw-backed portion of a section; virtual zero-fill is never treated as file content. Mach-O export tries are traversed with depth/node/output bounds.

This remains static structural analysis rather than a complete validator. It does not decompress payloads, execute code, apply relocations, resolve every symbol or architecture-specific relocation, parse all PE load-configuration substructures, verify Authenticode or Apple code signatures, validate code-signature hashes, or establish file safety. Code-signature and certificate output is metadata only. Resource and export-trie listings are bounded previews, not guaranteed exhaustive results. A field that is not parsed is not inferred from a missing value. Truncated or malformed structures are reported with validation notes where possible.

## Histograms and offset maps

The histogram reuses the complete 256-bin byte-frequency analysis and scales terminal bars relative to the highest count.

The offset map reads fixed-size segments (up to 16 MiB each) and calculates a local byte histogram, Shannon entropy, zero-byte percentage, and printable-ASCII percentage. It scans the complete input even when only a limited number of segment rows are retained for output.

## Checksums

CRC32 and SHA-256 are calculated in one streaming pass over the file. CRC32 is useful for detecting accidental changes but is not collision resistant. SHA-256 is a cryptographic digest, but a digest only establishes identity relative to a trusted, independently obtained expected value; it is not a digital signature.

## Endianness

The endian command reads 2, 4, or 8 bytes at the requested offset and interprets them as signed or unsigned integers in the selected byte order. Signed output applies two's-complement interpretation.

## Resource boundaries

- Inspection uses a row-sized buffer.
- Search uses a fixed read buffer plus pattern overlap; patterns are capped at 1 MiB and retained match offsets are capped at 1,000,000.
- Comparison uses two fixed read buffers and a bounded list of at most 1,000,000 differences.
- Signature inspection reads a short prefix. Executable structure inspection seeks to bounded header and table ranges; each individual table read is capped at 16 MiB and strings at 4 KiB.
- Entropy and byte statistics use a 256-entry counter table and a fixed read buffer.
- String extraction uses a fixed read buffer, a 64 MiB total retained-output budget across all selected encodings, bounded retained strings, and a per-string byte cap.
- Null analysis retains only the configured number of region records.
- Repeat detection retains at most 100,000 unique candidate patterns and a small offset sample per pattern.
- Histogram uses the 256 frequency bins.
- Offset mapping uses one configured segment buffer and a bounded list of displayed rows.
- Checksums use a fixed buffer and constant-size digest state.

## JSON output and process status

Supported commands accept the global `--json` option and emit one schema-versioned JSON object to standard output. The JSON serializer escapes quotes, backslashes, and control characters and maps non-finite floating-point values to JSON null. Inspect JSON rows are written incrementally through a buffered writer; other reports retain only the data already bounded by their command limits.

Exit status 0 denotes success, 1 denotes runtime/I/O failure, 2 denotes CLI or invalid-option input, and 3 denotes a non-empty comparison when `--fail-on-diff` is enabled.

## Current limitations

HexForge does not yet perform arbitrary bit-offset searches, wildcard matching, full relocation application, complete symbol resolution, recursive directory scans, disassembly, malware verdicts, or in-place editing. Focused commands emit versioned JSON to standard output with `--json`. The aggregate export-to-file schema remains focused on file-level statistics, entropy, and signatures.


## Structured parser diagnostics

The `structure --json` response keeps the existing version-1 `structures` and human-readable `fields` shape and adds a stable `diagnostics` array plus `diagnostic_count`. Each diagnostic contains:
- `format`: the parser family that emitted the note.
- `code`: a stable machine-readable code such as `FORMAT_TRUNCATED`, `FORMAT_RANGE_INVALID`, `FORMAT_STRUCTURE_INVALID`, or `PARSER_RESOURCE_LIMIT`.
- `severity`: `info`, `warning`, or `error`.
- `file_offset`: a numeric byte offset when known, otherwise JSON `null`.
- `message`: the parser's evidence-backed explanation.

Diagnostics are derived only from parser validation fields. Resource-limit notices are warnings rather than claims that the input is malformed. Parser diagnostics do not establish whether a file is safe or malicious. The text output preserves the existing field display and adds the diagnostic code and severity.

## Performance baselines

Run `cargo bench --locked --bench binary_engine` to measure the streaming byte-search engine on a deterministic 8 MiB sample with short and longer signatures. The harness reports scanned MiB/s and match totals. CI compiles the benchmark on Linux, Windows, and macOS, then executes the release-mode measurement on Linux. The result is informational: compare runs only on equivalent hardware and toolchains; CI does not enforce a hardware-dependent throughput threshold.


## Range invariants and fuzzing

The address model includes deterministic exhaustive reference-model tests over small input domains. These compare half-open byte-range membership and RVA-to-file-offset mapping against simple checked arithmetic, including virtual zero-fill and file-backed limits, without introducing a property-testing dependency.

The parser fuzz target is `fuzz/fuzz_targets/binary_inputs.rs`. Run it locally with a nightly toolchain and cargo-fuzz:

```sh
cargo install cargo-fuzz --locked
cargo fuzz run binary_inputs -- -max_total_time=30 -timeout=5 -max_len=65536
```

The parser-fuzz workflow runs a bounded smoke session when parser code or the fuzz target changes, and also supports weekly and manual runs. Fuzzing is supplementary to deterministic regression tests; a clean bounded run is not proof that all malformed inputs are handled correctly.
