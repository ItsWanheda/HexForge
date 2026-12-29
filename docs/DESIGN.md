# Design Notes

This document describes the HexForge v0.2.0 development architecture and implementation boundaries.

## Project structure

- src/main.rs: application entry point, process exit-code mapping, and top-level error handling.
- src/lib.rs: public library surface shared by the CLI and fuzz targets.
- src/io_utils.rs: read-only file opening, interrupted-read retry, and short-read filling.
- src/cli.rs: Clap command definitions, enums, and numeric argument parsing.
- src/binary.rs: reusable pattern parsing and bounded-memory byte search.
- src/commands/: focused command implementations for inspection, searching, statistics, strings, null regions, repeated patterns, histograms, offset maps, checksums, structure inspection, comparison, and export.
- src/formats/: bounded format readers for ELF, PE, Mach-O, PNG, and ZIP, plus PDF header recognition. executable.rs performs detailed read-only executable table analysis; model.rs contains shared address, range, architecture, endianness, diagnostic, and resource-limit types.
- src/output.rs: versioned JSON serialization and text rendering for aggregate file-level reports.
- tests/: command integration tests and binary-analysis regression tests.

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
- PE: DOS and COFF headers, PE32/PE32+ optional-header fields, section headers, data-directory inventory, imports, imported names, named exports, and RVA-to-file-offset mapping.
- ELF: both classes and byte orders, program headers/load segments, section headers and names, symbol-table previews, relocation counts, and DT_NEEDED shared-library dependencies.
- Mach-O: thin and universal headers, load-command traversal, segment/section summaries, linked dylibs, symbol-table previews, code-signature and export-trie locations.
- PNG: initial IHDR length, dimensions, bit depth, and color type.
- ZIP: selected leading record fields.
- PDF: header version marker.

The executable parser caps table traversal at 4,096 records (with a smaller cap for universal Mach-O slices), caps an individual table read at 16 MiB, and caps a string read at 4 KiB. It uses checked range arithmetic before following file offsets. PE RVA mapping is restricted to headers or the raw-backed portion of a section; virtual zero-fill is never treated as file content.

This remains static structural analysis rather than a complete validator. It does not decompress payloads, execute code, validate every architecture-specific relocation, fully traverse PE resources, verify Authenticode or Apple code signatures, decode every Mach-O export-trie node, or establish file safety. A field that is not parsed is not inferred from a missing value. Truncated or malformed structures are reported with validation notes where possible.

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

HexForge does not yet perform arbitrary bit-offset searches, wildcard matching, complete PE resource traversal, full relocation application, full Mach-O export-trie decoding, recursive directory scans, disassembly, malware verdicts, or in-place editing. Focused commands emit versioned JSON to standard output with `--json`. The aggregate export-to-file schema remains focused on file-level statistics, entropy, and signatures.
